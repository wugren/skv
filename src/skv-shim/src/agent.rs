use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{AgentClient, ClientError};
use crate::logging;
use crate::protocol::{
    AgentRequest, DecodeError, decode_request, failure_response, identities_answer, key_algorithm,
    read_frame, sign_response, success_response, valid_sign_flags, verify_signature, write_frame,
};

struct LocalBinding {
    id: String,
    expires_at: u64,
}

struct KeyDetails {
    key_id: String,
    comment: String,
}

fn expired(expires_at: u64) -> bool {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return true;
    };
    now.as_secs() >= expires_at
}

fn key_label(key_blob: &[u8], details: Option<&KeyDetails>) -> String {
    let algorithm = key_algorithm(key_blob).unwrap_or("unknown");
    let fingerprint = logging::key_fingerprint(key_blob);
    match details {
        Some(details) => format!(
            "algorithm={algorithm} fingerprint={fingerprint} key_id={} comment={}",
            logging::safe_text(&details.key_id),
            logging::safe_text(&details.comment)
        ),
        None => format!("algorithm={algorithm} fingerprint={fingerprint}"),
    }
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
    let mut known_keys: HashMap<Vec<u8>, KeyDetails> = HashMap::new();
    loop {
        let Some(payload) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        let response = match decode_request(&payload) {
            Ok(AgentRequest::RequestIdentities) => match client.list_keys().await {
                Ok(keys) => {
                    known_keys.clear();
                    for key in &keys {
                        known_keys.insert(
                            key.key_blob.clone(),
                            KeyDetails {
                                key_id: key.key_id.clone(),
                                comment: key.comment.clone(),
                            },
                        );
                    }
                    sfo_log::info!(
                        target: "skv_shim",
                        "event=identities result=success count={}",
                        keys.len()
                    );
                    identities_answer(&keys)
                }
                Err(error) => {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=identities result=failure {}",
                        error.log_fields()
                    );
                    failure_response()
                }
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
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=session_bind result=failure forwarding={is_forwarding} reason=binding_already_active"
                    );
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
                            sfo_log::info!(
                                target: "skv_shim",
                                "event=session_bind result=success forwarding={is_forwarding}"
                            );
                            success_response()
                        }
                        Err(error) => {
                            sfo_log::warn!(
                                target: "skv_shim",
                                "event=session_bind result=failure forwarding={is_forwarding} {}",
                                error.log_fields()
                            );
                            failure_response()
                        }
                    }
                }
            }
            Ok(AgentRequest::Sign {
                key_blob,
                data,
                flags,
            }) => {
                let label = key_label(&key_blob, known_keys.get(&key_blob));
                let binding_expired = binding
                    .as_ref()
                    .is_some_and(|active| expired(active.expires_at));
                let mode = if binding
                    .as_ref()
                    .is_some_and(|active| !expired(active.expires_at))
                    || bind_attempted
                {
                    "bound"
                } else {
                    "unbound"
                };
                if !valid_sign_flags(&key_blob, flags) {
                    sfo_log::warn!(
                        target: "skv_shim",
                        "event=sign result=failure mode={mode} key={label} flags={flags} reason=invalid_sign_flags"
                    );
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
                                sfo_log::info!(
                                    target: "skv_shim",
                                    "event=sign result=success mode=bound key={label} flags={flags}"
                                );
                                sign_response(&signature)
                            }
                            Ok(_) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=bound key={label} flags={flags} reason=signature_verification_failed"
                                );
                                failure_response()
                            }
                            Err(error) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=bound key={label} flags={flags} {}",
                                    error.log_fields()
                                );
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
                        let reason = if binding_expired {
                            "binding_expired"
                        } else {
                            "no_active_binding"
                        };
                        sfo_log::warn!(
                            target: "skv_shim",
                            "event=sign result=failure mode=bound key={label} flags={flags} reason={reason}"
                        );
                        failure_response()
                    } else {
                        match client.sign(None, &key_blob, &data, flags).await {
                            Ok(signature) if verify_signature(&key_blob, &data, &signature, flags) => {
                                sfo_log::info!(
                                    target: "skv_shim",
                                    "event=sign result=success mode=unbound key={label} flags={flags}"
                                );
                                sign_response(&signature)
                            }
                            Ok(_) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=unbound key={label} flags={flags} reason=signature_verification_failed"
                                );
                                failure_response()
                            }
                            Err(error) => {
                                sfo_log::warn!(
                                    target: "skv_shim",
                                    "event=sign result=failure mode=unbound key={label} flags={flags} {}",
                                    error.log_fields()
                                );
                                failure_response()
                            }
                        }
                    }
                }
            }
            Err(error) => {
                let reason = match error {
                    DecodeError::Unsupported => "unsupported_request",
                    DecodeError::Malformed => "malformed_request",
                };
                sfo_log::warn!(
                    target: "skv_shim",
                    "event=request result=failure reason={reason}"
                );
                failure_response()
            }
        };
        write_frame(&mut stream, &response).await?;
    }
}
