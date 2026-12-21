use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand};

mod agent;
mod client;
mod config;
mod endpoint;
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
    let path = match config::resolve_path(explicit.as_deref()) {
        Ok(path) => path,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            return ExitCode::FAILURE;
        }
    };
    let shim = match config::load_from(&path) {
        Ok(shim) => shim,
        Err(error) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}: {}: {error}",
                env!("CARGO_PKG_NAME"),
                path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    match action(&shim) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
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

fn run(explicit: Option<PathBuf>) -> ExitCode {
    let path = match config::resolve_path(explicit.as_deref()) {
        Ok(path) => path,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            return ExitCode::FAILURE;
        }
    };
    let config = match config::load_from(&path) {
        Ok(config) => config,
        Err(error) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}: {}: {error}",
                env!("CARGO_PKG_NAME"),
                path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let client = match client::AgentClient::new(&config) {
        Ok(client) => Arc::new(client),
        Err(_) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}: could not initialize HTTP client",
                env!("CARGO_PKG_NAME")
            );
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            let _ = writeln!(
                io::stderr().lock(),
                "{}: could not initialize runtime",
                env!("CARGO_PKG_NAME")
            );
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        #[cfg(unix)]
        let shutdown = shutdown().map_err(|error| error.to_string())?;
        #[cfg(windows)]
        let shutdown = tokio::signal::ctrl_c();
        tokio::pin!(shutdown);
        let bound = match endpoint::bind(&config) {
            Ok(bound) => bound,
            Err(error) => return Err(error.to_string()),
        };
        let description = bound.description();
        eprintln!("{}: listening on {description}", env!("CARGO_PKG_NAME"));
        eprintln!(
            "{}: {}",
            env!("CARGO_PKG_NAME"),
            endpoint::setup_hint(&description)
        );
        loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                accepted = bound.accept() => {
                    match accepted {
                        Ok(stream) => {
                            let client = client.clone();
                            tokio::spawn(async move {
                                let _ = agent::handle_connection(stream, client).await;
                            });
                        }
                        Err(error) => {
                            eprintln!("{}: {error}", env!("CARGO_PKG_NAME"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            ExitCode::FAILURE
        }
    }
}
