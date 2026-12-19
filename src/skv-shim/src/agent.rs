use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{AgentClient, ClientError};
use crate::protocol::{
    AgentRequest, decode_request, failure_response, identities_answer, read_frame, sign_response,
    success_response, valid_sign_flags, verify_signature, write_frame,
};

struct LocalBinding {
    id: String,
    expires_at: u64,
}

fn expired(expires_at: u64) -> bool {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return true;
    };
    now.as_secs() >= expires_at
}

pub(crate) async fn handle_connection<S>(
    mut stream: S,
    client: Arc<AgentClient>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut binding: Option<LocalBinding> = None;
    let mut bind_attempted = false;
    loop {
        let Some(payload) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        let response = match decode_request(&payload) {
            Ok(AgentRequest::RequestIdentities) => match client.list_keys().await {
                Ok(keys) => identities_answer(&keys),
                Err(_) => failure_response(),
            },
            Ok(AgentRequest::SessionBind {
                host_key,
                session_id,
                signature,
                is_forwarding,
            }) => {
                bind_attempted = true;
                if binding
                    .as_ref()
                    .is_some_and(|active| !expired(active.expires_at))
                {
                    failure_response()
                } else {
                    binding = None;
                    match client
                        .bind(&host_key, &session_id, &signature, is_forwarding)
                        .await
                    {
                        Ok(created) => {
                            binding = Some(LocalBinding {
                                id: created.id,
                                expires_at: created.expires_at,
                            });
                            success_response()
                        }
                        Err(_) => failure_response(),
                    }
                }
            }
            Ok(AgentRequest::Sign {
                key_blob,
                data,
                flags,
            }) => {
                if !valid_sign_flags(&key_blob, flags) {
                    failure_response()
                } else {
                    let active_id = match &binding {
                        Some(active) if !expired(active.expires_at) => Some(active.id.clone()),
                        _ => {
                            binding = None;
                            None
                        }
                    };
                    if let Some(active_id) = active_id {
                        match client.sign(Some(&active_id), &key_blob, &data, flags).await {
                            Ok(signature) if verify_signature(&key_blob, &data, &signature, flags) => {
                                sign_response(&signature)
                            }
                            Ok(_) => failure_response(),
                            Err(error) => {
                                if matches!(
                                    error,
                                    ClientError::Transport
                                        | ClientError::InvalidResponse
                                        | ClientError::ResponseTooLarge
                                ) {
                                    binding = None;
                                }
                                failure_response()
                            }
                        }
                    } else if bind_attempted {
                        failure_response()
                    } else {
                        match client.sign(None, &key_blob, &data, flags).await {
                            Ok(signature) if verify_signature(&key_blob, &data, &signature, flags) => {
                                sign_response(&signature)
                            }
                            _ => failure_response(),
                        }
                    }
                }
            }
            Err(_) => failure_response(),
        };
        write_frame(&mut stream, &response).await?;
    }
}
