use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};

use crate::client::AgentClient;
use crate::config::ShimConfig;
use crate::{connection, endpoint, instance, protocol};

pub(crate) fn fingerprint(config: &ShimConfig) -> Result<String, String> {
    let mut hash = Sha256::new();
    hash.update(&*connection::encode(config)?);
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

async fn start(dir: &Path, remove_env: Option<&str>, expected: Option<&str>) -> Result<(), String> {
    let mut child = instance::spawn(remove_env)?;
    timeout(Duration::from_secs(10), async {
        loop {
            if child.try_wait().map_err(|_| "could not check background Agent")?.is_some() {
                return Err("background Agent failed to start; check the endpoint".to_owned());
            }
            if let Some(current) = instance::running(dir)? {
                if expected.is_none_or(|value| value == current) {
                    return Ok(());
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    }).await.map_err(|_| "background Agent startup timed out".to_owned())?
}

pub(crate) async fn activate(config: ShimConfig, remove_env: Option<&str>) -> Result<(), String> {
    let name = endpoint::name(&config).map_err(|e| e.to_string())?;
    let expected = fingerprint(&config)?;
    let bytes = connection::encode(&config)?;
    let dir = connection::directory()?;
    let _transaction = instance::transaction(&dir)?;
    let saved = connection::snapshot(&dir)?;
    let current = instance::running(&dir)?;
    let selected = || connection::load_selected().and_then(|cfg| fingerprint(&cfg)).ok();
    let previous = selected();

    // Don't take a working Agent down for credentials the server won't accept.
    let client = AgentClient::new(&config)
        .map_err(|_| "could not initialize HTTP client")?;
    if let Err(error) = client.list_keys().await {
        if current.is_none() && instance::running(&dir)?.is_none() && selected().is_none() {
            start(&dir, remove_env, Some("")).await?;
        }
        return Err(error.to_string());
    }

    // A human can edit the files independently of the transaction lock.
    // Never stop an Agent if a rollback would load a different identity.
    if instance::running(&dir)? != current
        || connection::snapshot(&dir)? != saved
        || selected() != previous
    {
        return Err("configuration or Agent changed during connect; retry".into());
    }
    if let Some(active) = current.as_deref().filter(|s| !s.is_empty()) {
        if previous.as_deref() != Some(active) {
            return Err("configuration on disk differs from the running Agent; restore the file or restart the Agent first".into());
        }
    }
    let changed = saved.is_none() || previous.as_deref() != Some(&expected);
    if !changed && current.as_deref() == Some(&expected) {
        probe(&name, &config).await?;
    } else {
        // Release the old endpoint first. A waiting process must not race the
        // replacement by loading the new file before we have stopped it.
        instance::stop(&dir).await?;
        if changed {
            if let Err(err) = connection::save(&dir, Some(&bytes)) {
                start(&dir, remove_env, current.as_deref()).await
                    .map_err(|_| "save failed and previous Agent could not be restarted")?;
                return Err(err);
            }
        }
        let activation = async {
            start(&dir, remove_env, Some(&expected)).await?;
            probe(&name, &config).await
        }.await;
        if let Err(err) = activation {
            instance::stop(&dir).await?;
            if changed {
                connection::save(&dir, saved.as_ref().map(|v| v.as_slice()))
                    .map_err(|_| "activation failed and previous configuration could not be restored")?;
            }
            start(&dir, remove_env, current.as_deref()).await
                .map_err(|_| "activation failed and previous Agent could not be restarted")?;
            return Err(err);
        }
    }
    println!("skv-shim: listening on {name}");
    println!("skv-shim: {}", endpoint::setup_hint(&name));
    Ok(())
}
