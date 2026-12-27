use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};

use crate::client::AgentClient;
use crate::config::ShimConfig;
use crate::{connection, endpoint, instance, protocol};

pub(crate) fn fingerprint(config: &ShimConfig) -> Result<String, String> {
    let mut hash = Sha256::new();
    // Pageant can be toggled without changing the connection identity.
    hash.update(&*connection::fingerprint_bytes(config)?);
    // The default Unix socket can differ between login environments.
    hash.update(endpoint::name(config).map_err(|e| e.to_string())?);
    Ok(format!("{:x}", hash.finalize()))
}

// Probe the Agent protocol, not just the listener. Only probe once the managed
// instance reports that it has actually bound this endpoint for this config.
async fn probe(name: &str, config: &ShimConfig) -> Result<(), String> {
    let exchange = async {
        #[cfg(unix)]
        let mut stream = tokio::net::UnixStream::connect(name).await?;
        #[cfg(windows)]
        let mut stream = tokio::net::windows::named_pipe::ClientOptions::new().open(name)?;
        protocol::write_frame(&mut stream, &[protocol::SSH_AGENTC_REQUEST_IDENTITIES]).await?;
        let response = protocol::read_frame(&mut stream).await?;
        Ok::<_, std::io::Error>(matches!(response.as_deref(),
            Some([protocol::SSH_AGENT_IDENTITIES_ANSWER, _, _, _, _, ..])))
    };
    match timeout(Duration::from_millis(config.request_timeout_ms + 1000), exchange).await {
        Ok(Ok(true)) => Ok(()),
        _ => Err("background Agent could not list keys".to_owned()),
    }
}

async fn start(
    dir: &Path,
    remove_env: Option<&str>,
    expected: &str,
) -> Result<instance::Snapshot, String> {
    let mut child = instance::spawn(remove_env, Some(expected))?;
    let pid = child.id().to_string();
    let result = timeout(Duration::from_secs(10), async {
        loop {
            if child.try_wait().map_err(|_| "could not check background Agent")?.is_some() {
                return Err("background Agent failed to start; check the endpoint".to_owned());
            }
            if let Some(current) = instance::poll_startup(dir)? {
                if current.id.split(':').next() != Some(pid.as_str()) {
                    return Err("another managed Agent started; retry".into());
                }
                if expected == current.fingerprint {
                    return Ok(current);
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap_or_else(|_| Err("background Agent startup timed out".into()));
    if result.is_err() && child.try_wait().map_err(|_| "could not check background Agent")?.is_none() {
        // Only signal our own child. If startup stalled before publication,
        // reap it by its process handle before attempting recovery.
        if let Ok(Some(current)) = instance::poll_startup(dir) {
            if current.id.split(':').next() == Some(pid.as_str())
                && instance::stop_if_current(dir, Some(&current)).await.is_ok()
            {
                return result;
            }
        }
        if child.kill().is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
            return Err("could not stop failed Agent startup".into());
        }
        child.wait().map_err(|_| "could not reap failed Agent startup")?;
    }
    result
}

fn selected_fingerprint() -> Option<String> {
    connection::load_selected().and_then(|cfg| fingerprint(&cfg)).ok()
}

// Both commands serialize with instance::transaction. Only connect changes
// credentials and performs a remote probe after local readiness.
pub(crate) struct Restart<'a> {
    pub dir: &'a Path,
    pub current: Option<&'a instance::Snapshot>,
    pub original: Option<&'a [u8]>,
    pub previous: &'a str,
    pub expected: &'a str,
    pub remove_env: Option<&'a str>,
}

impl Restart<'_> {
    fn check_original(&self) -> Result<(), String> {
        if connection::snapshot(self.dir)?.as_ref().map(|v| v.as_slice()) != self.original {
            return Err("configuration changed during restart; retry".into());
        }
        Ok(())
    }

    pub async fn run(
        self,
        apply: impl FnOnce() -> Result<(), String>,
        rollback: Option<impl FnOnce() -> Result<(), String>>,
        verify: impl Future<Output = Result<(), String>>,
    ) -> Result<instance::Snapshot, String> {
        // The live snapshot identifies which process to stop. Only the saved
        // settings can be reloaded if activation fails.
        self.check_original()?;
        instance::stop_if_current(self.dir, self.current).await?;
        if let Err(error) = self.check_original().and_then(|_| apply()) {
            if rollback.is_none() || selected_fingerprint().as_deref().unwrap_or_default() != self.previous {
                return Err(error);
            }
            start(self.dir, self.remove_env, self.previous).await
                .map_err(|_| "save failed and Agent could not restart with saved settings")?;
            return Err(error);
        }
        let error = match start(self.dir, self.remove_env, self.expected).await {
            Ok(started) => match verify.await {
                Ok(()) => return Ok(started),
                Err(error) => {
                    instance::stop_if_current(self.dir, Some(&started)).await?;
                    error
                }
            },
            Err(error) => error,
        };
        if instance::snapshot(self.dir)?.is_some() {
            return Err("activation failed and another Agent is running; check settings".into());
        }
        let Some(rollback) = rollback else { return Err(error) };
        rollback().map_err(|_| "activation failed and settings could not be restored")?;
        start(self.dir, self.remove_env, self.previous).await
            .map_err(|_| "activation failed and Agent could not restart with saved settings")?;
        Err(error)
    }
}

pub(crate) async fn activate(config: ShimConfig, remove_env: Option<&str>) -> Result<(), String> {
    let name = endpoint::name(&config).map_err(|e| e.to_string())?;
    let expected = fingerprint(&config)?;
    let dir = connection::directory()?;
    let _transaction = instance::transaction(&dir)?;
    let saved = connection::snapshot(&dir)?;
    let original = saved.as_ref().map(|v| v.as_slice());
    let settings = original.map(crate::config::parse_settings)
        .transpose().map_err(|e| e.0)?.unwrap_or_default();
    let previous = settings.connection.as_ref().map(fingerprint).transpose()?;
    let bytes = connection::encode(Some(&config), settings.pageant_enabled)?;
    let current = instance::snapshot(&dir)?;

    // Don't take a working Agent down for credentials the server won't accept.
    let client = AgentClient::new(&config)
        .map_err(|_| "could not initialize HTTP client")?;
    if let Err(error) = client.list_keys().await {
        if current.is_none() && instance::snapshot(&dir)?.is_none() && selected_fingerprint().is_none() {
            start(&dir, remove_env, "").await?;
        }
        return Err(error.to_string());
    }

    // A human can edit the files independently of the transaction lock.
    if instance::snapshot(&dir)? != current
        || connection::snapshot(&dir)? != saved
        || selected_fingerprint() != previous
    {
        return Err("configuration or Agent changed during connect; retry".into());
    }
    let changed = saved.is_none() || previous.as_deref() != Some(&expected);
    if !changed && current.as_ref().is_some_and(|s| s.fingerprint == expected) {
        probe(&name, &config).await?;
    } else {
        let restart = Restart {
            dir: &dir,
            current: current.as_ref(),
            original,
            previous: previous.as_deref().unwrap_or_default(),
            expected: &expected,
            remove_env,
        };
        restart.run(
            || {
                if selected_fingerprint() != previous {
                    return Err("configuration changed while stopping the Agent; retry".into());
                }
                if changed {
                    connection::save(&dir, original, Some(&bytes))?;
                }
                Ok(())
            },
            Some(|| {
                if changed {
                    connection::save(&dir, Some(&bytes), original)?;
                }
                Ok(())
            }),
            probe(&name, &config),
        ).await?;
    }
    println!("skv-shim: listening on {name}");
    println!("skv-shim: {}", endpoint::setup_hint(&name));
    Ok(())
}
