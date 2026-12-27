//! Pageant compatibility belongs to the default, per-user instance only.
mod pipe;
mod window;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::{agent, client::AgentClient, config, connect, connection, instance, win};

#[derive(clap::Subcommand, Clone, Copy, PartialEq)]
pub(crate) enum Action {
    /// Enable Pageant, restarting the background Agent when necessary
    Enable,
    /// Disable Pageant, restarting the background Agent when necessary
    Disable,
    /// Show the saved preference and live listener state
    Status,
}

pub(crate) async fn command(action: Action) -> Result<(), String> {
    let dir = connection::directory()?;
    let _guard = instance::transaction(&dir)?;
    let snapshot = connection::snapshot(&dir)?;
    let original = snapshot.as_ref().map(|bytes| bytes.as_slice());
    let settings = original.map(config::parse_settings)
        .transpose().map_err(|e| e.0)?.unwrap_or_default();
    let saved = settings.pageant_enabled;
    let desired = match action {
        Action::Enable => true,
        Action::Disable => false,
        Action::Status => saved,
    };
    let updated = (desired != saved)
        .then(|| connection::encode(settings.connection.as_ref(), desired))
        .transpose()?;
    let save = || match &updated {
        Some(bytes) => connection::save(&dir, original, Some(bytes)),
        None => Ok(()),
    };

    let pending = || {
        print_preference(desired);
        println!("Background Agent not ready; preference will apply on startup");
        Ok(())
    };
    let Some(current) = instance::ready_or_save(&dir, save)? else {
        return pending();
    };

    let live = if action != Action::Status && (saved != desired || current.pageant != Some(desired)) {
        let connection = settings.connection.as_ref().map(connect::fingerprint)
            .transpose()?.unwrap_or_default();
        let restart = connect::Restart {
            dir: &dir,
            current: Some(&current),
            original,
            previous: &connection,
            expected: &connection,
            remove_env: None,
        };
        // After stopping for disable, neither a failed save nor a failed
        // activation may relaunch an Agent with Pageant enabled.
        let rollback = desired.then_some(|| {
            if let Some(bytes) = updated.as_ref() {
                connection::save(&dir, Some(bytes), original)?;
            }
            Ok(())
        });
        let started = restart.run(save, rollback, std::future::ready(Ok(()))).await?;
        if started.fingerprint.is_empty() {
            return pending();
        }
        started.pageant
    } else {
        current.pageant
    };

    print_preference(desired);
    let listening = live.ok_or("Pageant state unknown; restart the older background Agent")?;
    let state = if listening { "listening" } else { "stopped" };
    println!("Named pipe: {state}\nWindow IPC: {state}");
    if listening != desired {
        return Err("Pageant preference not active; check for a conflicting agent and retry".into());
    }
    Ok(())
}

fn print_preference(enabled: bool) {
    println!("Pageant: {}", if enabled { "enabled" } else { "disabled" });
}

struct Listeners {
    window: window::Window,
    name: String,
    pipe: NamedPipeServer,
    sessions: JoinSet<()>,
}

impl Listeners {
    fn start(client: Arc<AgentClient>) -> Result<Self, String> {
        let name = pipe::name()?;
        let pipe = win::create_private_pipe(&name, true)
            .map_err(|_| "Pageant pipe unavailable")?;
        let window = window::start(client)?;
        Ok(Self { window, name, pipe, sessions: JoinSet::new() })
    }

    async fn run(&mut self, client: &Arc<AgentClient>) -> io::Result<()> {
        while self.window.is_alive() {
            tokio::select! {
                connected = self.pipe.connect() => {
                    connected?;
                    let next = win::create_private_pipe(&self.name, false)?;
                    let stream = std::mem::replace(&mut self.pipe, next);
                    let client = client.clone();
                    self.sessions.spawn(async move {
                        let _ = agent::handle_connection(stream, client).await;
                    });
                }
                _ = self.sessions.join_next(), if !self.sessions.is_empty() => {}
                _ = sleep(Duration::from_secs(1)) => {}
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Service {
    active: Option<Listeners>,
}

impl Service {
    pub(crate) fn start(&mut self, dir: &Path, client: &Arc<AgentClient>, fingerprint: &str) -> bool {
        // A pending command may have updated the preference after the first
        // configuration read. Never use a preference from a different identity.
        let result = connection::snapshot(dir).and_then(|bytes| {
            let bytes = bytes.ok_or("config.yaml disappeared")?;
            let settings = config::parse_settings(&bytes).map_err(|e| e.0)?;
            if !settings.pageant_enabled {
                return Ok(None);
            }
            let config = settings.connection.ok_or("missing connection")?;
            if connect::fingerprint(&config)? != fingerprint {
                return Err("connection changed before Pageant startup".into());
            }
            Listeners::start(client.clone()).map(Some)
        });
        match result {
            Ok(pair) => self.active = pair,
            Err(_) => sfo_log::warn!(target: "skv_shim", "event=pageant result=activation_failed"),
        }
        self.active.is_some()
    }

    pub(crate) async fn serve(&mut self, client: &Arc<AgentClient>) {
        if let Some(pair) = &mut self.active {
            let _ = pair.run(client).await;
            self.stop().await;
            sfo_log::warn!(target: "skv_shim", "event=pageant result=listener_stopped");
        } else {
            std::future::pending::<()>().await;
        }
    }

    pub(crate) async fn stop(&mut self) {
        if let Some(pair) = &mut self.active {
            pair.sessions.shutdown().await;
        }
        self.active = None;
    }
}
