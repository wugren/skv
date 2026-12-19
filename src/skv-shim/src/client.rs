use std::fmt;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

use crate::config::ShimConfig;
use crate::protocol::{AgentKey, key_algorithm};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_KEY_BLOB: usize = 64 * 1024;
const MAX_SIGNATURE_BLOB: usize = 64 * 1024;
const KEYS_PATH: &str = "/api/agent/v1/keys";
const BINDINGS_PATH: &str = "/api/agent/v1/bindings";
const SIGN_PATH: &str = "/api/agent/v1/sign";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ClientError {
    Transport,
    Http(u16),
    InvalidResponse,
    ResponseTooLarge,
}

impl fmt::Display for ClientError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport => out.write_str("agent server request failed"),
            Self::Http(status) => write!(out, "agent server returned HTTP {status}"),
            Self::InvalidResponse => out.write_str("agent server returned an invalid response"),
            Self::ResponseTooLarge => out.write_str("agent server response exceeded 1 MiB"),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub id: String,
    pub expires_at: u64,
}

pub(crate) struct AgentClient {
    http: reqwest::Client,
    base: Url,
    auth_key: Zeroizing<String>,
}

impl AgentClient {
    pub(crate) fn new(config: &ShimConfig) -> Result<Self, ClientError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_millis(config.connect_timeout_ms))
            .timeout(Duration::from_millis(config.request_timeout_ms))
            .build()
            .map_err(|_| ClientError::Transport)?;
        Ok(Self {
            http,
            base: config.server_url.clone(),
            auth_key: config.auth_key.clone(),
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, ClientError> {
        let mut url = self.base.clone();
        let prefix = url.path().trim_end_matches('/').to_owned();
        url.set_path(&format!("{prefix}{path}"));
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    fn authorize(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder, ClientError> {
        let mut value = format!("Bearer {}", &*self.auth_key)
            .parse::<reqwest::header::HeaderValue>()
            .map_err(|_| ClientError::Transport)?;
        value.set_sensitive(true);
        Ok(builder
            .header(AUTHORIZATION, value)
            .header(ACCEPT, "application/json"))
    }

    async fn send(&self, builder: reqwest::RequestBuilder) -> Result<Value, ClientError> {
        let response = builder.send().await.map_err(|_| ClientError::Transport)?;
        if response.status().as_u16() != 200 {
            return Err(ClientError::Http(response.status().as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(ClientError::ResponseTooLarge);
        }
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| ClientError::Transport)?;
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(ClientError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let value: Value = serde_json::from_slice(&body).map_err(|_| ClientError::InvalidResponse)?;
        let object = value.as_object().ok_or(ClientError::InvalidResponse)?;
        if object.len() != 1 {
            return Err(ClientError::InvalidResponse);
        }
        object
            .get("result")
            .cloned()
            .ok_or(ClientError::InvalidResponse)
    }

    pub(crate) async fn list_keys(&self) -> Result<Vec<AgentKey>, ClientError> {
        let url = self.endpoint(KEYS_PATH)?;
        let builder = self.authorize(self.http.get(url))?;
        let result = self.send(builder).await?;
        let object = result.as_object().ok_or(ClientError::InvalidResponse)?;
        if object.len() != 1 {
            return Err(ClientError::InvalidResponse);
        }
        let keys = object
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(ClientError::InvalidResponse)?;
        let mut parsed = Vec::with_capacity(keys.len());
        for item in keys {
            let item = item.as_object().ok_or(ClientError::InvalidResponse)?;
            if item.len() != 4 {
                return Err(ClientError::InvalidResponse);
            }
            let algorithm = item
                .get("algorithm")
                .and_then(Value::as_str)
                .ok_or(ClientError::InvalidResponse)?;
            if item.get("key_id").and_then(Value::as_str).is_none() {
                return Err(ClientError::InvalidResponse);
            }
            let blob_text = item
                .get("public_key_blob")
                .and_then(Value::as_str)
                .ok_or(ClientError::InvalidResponse)?;
            let key_blob = decode_b64(blob_text, MAX_KEY_BLOB)?;
            if key_algorithm(&key_blob) != Some(algorithm) {
                return Err(ClientError::InvalidResponse);
            }
            let comment = match item.get("comment") {
                Some(Value::Null) => String::new(),
                Some(Value::String(text)) => text.clone(),
                _ => return Err(ClientError::InvalidResponse),
            };
            parsed.push(AgentKey { key_blob, comment });
        }
        Ok(parsed)
    }

    pub(crate) async fn bind(
        &self,
        host_key: &[u8],
        session_id: &[u8],
        signature: &[u8],
        is_forwarding: bool,
    ) -> Result<Binding, ClientError> {
        let url = self.endpoint(BINDINGS_PATH)?;
        let body = json!({
            "host_key_blob": encode_b64(host_key),
            "ssh_session_id": encode_b64(session_id),
            "host_signature": encode_b64(signature),
            "is_forwarding": is_forwarding,
        });
        let builder = self
            .authorize(self.http.post(url))
            .map_err(|_| ClientError::Transport)?
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string());
        let result = self.send(builder).await?;
        let object = result.as_object().ok_or(ClientError::InvalidResponse)?;
        if object.len() != 2 {
            return Err(ClientError::InvalidResponse);
        }
        let id = object
            .get("binding_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .ok_or(ClientError::InvalidResponse)?
            .to_owned();
        let expires_at = object
            .get("expires_at")
            .and_then(Value::as_u64)
            .ok_or(ClientError::InvalidResponse)?;
        Ok(Binding { id, expires_at })
    }

    pub(crate) async fn sign(
        &self,
        binding_id: Option<&str>,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, ClientError> {
        let url = self.endpoint(SIGN_PATH)?;
        let mut body = serde_json::Map::new();
        if let Some(binding_id) = binding_id {
            body.insert("binding_id".to_owned(), json!(binding_id));
        }
        body.insert("public_key_blob".to_owned(), json!(encode_b64(key_blob)));
        body.insert("data".to_owned(), json!(encode_b64(data)));
        body.insert("flags".to_owned(), json!(flags));
        let builder = self
            .authorize(self.http.post(url))
            .map_err(|_| ClientError::Transport)?
            .header(CONTENT_TYPE, "application/json")
            .body(Value::Object(body).to_string());
        let result = self.send(builder).await?;
        let object = result.as_object().ok_or(ClientError::InvalidResponse)?;
        if object.len() != 1 {
            return Err(ClientError::InvalidResponse);
        }
        let text = object
            .get("signature_blob")
            .and_then(Value::as_str)
            .ok_or(ClientError::InvalidResponse)?;
        decode_b64(text, MAX_SIGNATURE_BLOB)
    }
}

pub(crate) fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(text: &str, max_len: usize) -> Result<Vec<u8>, ClientError> {
    if text.is_empty() || text.len() > max_len.saturating_mul(4).div_ceil(3) {
        return Err(ClientError::InvalidResponse);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| ClientError::InvalidResponse)?;
    if bytes.is_empty() || bytes.len() > max_len || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(ClientError::InvalidResponse);
    }
    Ok(bytes)
}
