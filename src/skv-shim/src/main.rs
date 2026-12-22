use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand};

mod agent;
mod client;
mod config;
mod connect;
mod connection;
mod instance;
mod endpoint;
mod logging;
mod protocol;
mod ssh_config;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod win;

#[derive(Parser)]
#[command(
    name = "skv-shim",
    version,
    about = "Local OpenSSH Agent that forwards signing requests to skv-server",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Path to the skv-shim configuration file
    #[arg(long, value_name = "path")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Configure skv-server and start or restart the current user's background Agent
    Connect(connection::ConnectArgs),
    /// Add or update a host block and include the managed config in ~/.ssh/config
    Add(AddArgs),
    /// Remove a host block and clean up the managed Include from ~/.ssh/config
    Remove(RemoveArgs),
    /// Refresh IdentityAgent in all managed host blocks
    Refresh(RefreshArgs),
}

#[derive(Args)]
struct AddArgs {
    /// Host pattern to add or update in the managed SSH config
    #[arg(value_name = "host")]
    host: String,

    /// Path to the skv-shim configuration file
    #[arg(long, value_name = "path")]
    config: Option<PathBuf>,
}

#[derive(Args)]
struct RemoveArgs {
    /// Host pattern to remove from the managed SSH config
    #[arg(value_name = "host")]
    host: String,

    /// Path to the skv-shim configuration file
    #[arg(long, value_name = "path")]
    config: Option<PathBuf>,
}

#[derive(Args)]
struct RefreshArgs {
    /// Path to the skv-shim configuration file
    #[arg(long, value_name = "path")]
    config: Option<PathBuf>,
}

fn parse_cli() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if !error.use_stderr() {
                error.exit();
            }
            // clap can echo rejected argument values. Never print a connect invocation.
            if std::env::args_os().skip(1).any(|arg| {
                arg == "connect" || arg.to_string_lossy().starts_with("--auth-key")
            }) {
                eprintln!("error: invalid connect arguments\n\nUsage: skv-shim connect --help");
                std::process::exit(error.exit_code());
            }
            let rendered = error.render().to_string();
            let _ = error.print();
            if !rendered.contains("Usage:") {
                let _ = writeln!(
                    io::stderr().lock(),
                    "\n{}",
                    Cli::command().render_usage()
                );
            }
            std::process::exit(error.exit_code());
        }
    }
}

fn main() -> ExitCode {
    let cli = parse_cli();
    match cli.command {
        None => run(cli.config),
        Some(Commands::Connect(args)) => {
            let remove_env = args.auth_key_env.clone();
            let result = connection::parse_args(args).and_then(|config| {
                runtime()?.block_on(connect::activate(config, remove_env.as_deref()))
            });
            report(result)
        }
        Some(Commands::Add(args)) => {
            run_config_command(args.config, |shim| ssh_config::add(shim, &args.host))
        }
        Some(Commands::Remove(args)) => {
            run_config_command(args.config, |shim| ssh_config::remove(shim, &args.host))
        }
        Some(Commands::Refresh(args)) => {
            run_config_command(args.config, |shim| ssh_config::refresh(shim))
        }
    }
}

fn run_config_command<F>(explicit: Option<PathBuf>, action: F) -> ExitCode
where
    F: FnOnce(&config::ShimConfig) -> Result<(), String>,
{
    report(load(explicit.as_deref()).and_then(|shim| action(&shim)))
}

fn load(explicit: Option<&std::path::Path>) -> Result<config::ShimConfig, String> {
    match explicit {
        Some(path) => config::load_from(path).map_err(|e| format!("{}: {e}", path.display())),
        None => connection::load_selected(),
    }
}

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            sfo_log::error!(
                target: "skv_shim",
                "event=command result=failure error={error}"
            );
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn shutdown() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    // Install both handlers before the socket becomes visible.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => (),
            _ = terminate.recv() => (),
        }
    })
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not initialize runtime".to_owned())
}

fn run(explicit: Option<PathBuf>) -> ExitCode {
    let _ = logging::init();
    report(runtime().and_then(|runtime| runtime.block_on(serve(explicit))))
}

async fn serve(explicit: Option<PathBuf>) -> Result<(), String> {
    #[cfg(unix)]
    let shutdown = shutdown().map_err(|error| error.to_string())?;
    #[cfg(windows)]
    let shutdown = async {
        // A detached process has no console. It still receives the private
        // stop event from connect.
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    tokio::select! {
        _ = shutdown => Ok(()),
        result = run_agent(explicit) => result,
    }
}

async fn run_agent(explicit: Option<PathBuf>) -> Result<(), String> {
    if explicit.is_some() {
        return listen(explicit.as_deref(), None).await;
    }
    let instance = {
        // An unset home cannot be repaired by a file change. An inaccessible
        // directory can, and must not cause the login process to disappear.
        config::default_config_path().map_err(|e| e.to_string())?;
        let mut warned = false;
        let dir = loop {
            match connection::directory() {
                Ok(path) => break path,
                Err(_) => {
                    if !warned {
                        sfo_log::warn!(
                            target: "skv_shim",
                            "event=startup result=waiting reason=unsafe_configuration_directory"
                        );
                        eprintln!("skv-shim: waiting for a safe configuration directory");
                        warned = true;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        };
        instance::Instance::acquire(&dir)?
    };
    tokio::select! {
        _ = instance.stopped() => Ok(()),
        result = listen(None, Some(&instance)) => result,
    }
}

async fn listen(
    explicit: Option<&std::path::Path>,
    managed: Option<&instance::Instance>,
) -> Result<(), String> {
    let mut warned = false;
    let config = loop {
        match load(explicit).and_then(|config| {
            endpoint::name(&config).map_err(|e| e.to_string())?;
            Ok(config)
        }) {
            Ok(config) => break config,
            Err(error) if explicit.is_some() => return Err(error),
            Err(_) => {
                if !warned {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=startup result=waiting reason=invalid_configuration"
                    );
                    eprintln!("skv-shim: waiting for valid configuration; use skv-shim connect --help");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };

    let client = Arc::new(
        client::AgentClient::new(&config)
            .map_err(|_| "could not initialize HTTP client".to_owned())?,
    );
    let bound = endpoint::bind(&config).map_err(|error| {
        sfo_log::error!(
            target: "skv_shim",
            "event=startup result=failure error={error}"
        );
        error.to_string()
    })?;
    let description = bound.description();
    if let Some(instance) = managed {
        instance.ready(&connect::fingerprint(&config)?)?;
    }
    drop(config);
    sfo_log::info!(
        target: "skv_shim",
        "event=agent result=listening endpoint={description}"
    );
    eprintln!("skv-shim: listening on {description}");
    eprintln!("skv-shim: {}", endpoint::setup_hint(&description));
    loop {
        match bound.accept().await {
            Ok(stream) => {
                let client = client.clone();
                tokio::spawn(async move {
                    if let Err(error) = agent::handle_connection(stream, client).await {
                        sfo_log::warn!(
                            target: "skv_shim",
                            "event=connection result=failure error={error}"
                        );
                    }
                });
            }
            Err(error) => {
                sfo_log::warn!(
                    target: "skv_shim",
                    "event=agent result=accept_failed error={error}"
                );
                eprintln!("skv-shim: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}
