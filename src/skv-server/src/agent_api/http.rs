use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderValue, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::{self, DeserializeOwned, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Value};
use sfo_http::http_server::{Request, Response};
use sfo_http::hyper_server::{HyperRequest, HyperResponse};
use zeroize::Zeroizing;

pub(crate) const MAX_HTTP_BODY: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AgentFailure {
    BadRequest,
    AuthFailed,
    Denied,
    Replay,
    TooLarge,
    UnsupportedMediaType,
    VaultLocked,
    Unavailable,
}

impl AgentFailure {
    fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::AuthFailed => StatusCode::UNAUTHORIZED,
            Self::Denied => StatusCode::FORBIDDEN,
            Self::Replay => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::VaultLocked => StatusCode::from_u16(423).expect("423 is a valid HTTP status"),
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "INVALID_REQUEST",
            Self::AuthFailed => "AUTH_FAILED",
            Self::Denied => "DENIED",
            Self::Replay => "REPLAY",
            Self::TooLarge => "TOO_LARGE",
            Self::UnsupportedMediaType => "UNSUPPORTED_MEDIA_TYPE",
            Self::VaultLocked => "VAULT_LOCKED",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    pub(super) fn into_response(self) -> HyperResponse {
        let status = self.status();
        let body = serde_json::json!({"error": {"code": self.code()}});
        let bytes = body.to_string().into_bytes();
        let mut response = HyperResponse::new(status);
        response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let _ = response.set_content_type("application/json");
        if self == Self::AuthFailed {
            response.insert_header(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer"),
            );
        }
        response.set_body(bytes);
        response
    }
}

pub(super) fn success_response(result: Value) -> HyperResponse {
    let bytes = serde_json::json!({"result": result}).to_string().into_bytes();
    if bytes.len() > MAX_HTTP_BODY {
        return AgentFailure::Unavailable.into_response();
    }
    let mut response = HyperResponse::new(StatusCode::OK);
    response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let _ = response.set_content_type("application/json");
    response.set_body(bytes);
    response
}

pub(super) fn parse_bearer(request: &HyperRequest) -> Result<Zeroizing<String>, AgentFailure> {
    let values = request.header_all(header::AUTHORIZATION);
    let [value] = values.as_slice() else {
        return Err(AgentFailure::AuthFailed);
    };
    let text = value.to_str().map_err(|_| AgentFailure::AuthFailed)?;
    let (scheme, token) = text.split_once(' ').ok_or(AgentFailure::AuthFailed)?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(AgentFailure::AuthFailed);
    }
    if token
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte == b',')
    {
        return Err(AgentFailure::AuthFailed);
    }
    Ok(Zeroizing::new(token.to_owned()))
}

pub(super) async fn read_body_limited(
    request: &mut HyperRequest,
    max: usize,
) -> Result<Vec<u8>, AgentFailure> {
    let lengths = request.header_all(header::CONTENT_LENGTH);
    if lengths.len() > 1 {
        return Err(AgentFailure::BadRequest);
    }
    let declared = match lengths.first() {
        Some(value) => {
            let text = value.to_str().map_err(|_| AgentFailure::BadRequest)?;
            let length: u64 = text
                .trim()
                .parse()
                .map_err(|_| AgentFailure::BadRequest)?;
            Some(length)
        }
        None => None,
    };
    let mut body = request
        .take_http_body()
        .map_err(|_| AgentFailure::BadRequest)?;
    // Drain a bounded overshoot so the client can receive 413 instead of a reset
    // while still writing the body.
    let drain_cap = max.saturating_add(1024 * 1024);
    let mut total = 0usize;
    let mut overflow = false;
    let mut buffer = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| AgentFailure::BadRequest)?;
        if !frame.is_data() {
            return Err(AgentFailure::BadRequest);
        }
        let chunk = frame.into_data().unwrap_or_default();
        total = total.saturating_add(chunk.len());
        if overflow {
            if total > drain_cap {
                return Err(AgentFailure::TooLarge);
            }
            continue;
        }
        if buffer.len().saturating_add(chunk.len()) > max {
            overflow = true;
            if total > drain_cap {
                return Err(AgentFailure::TooLarge);
            }
            continue;
        }
        buffer.extend_from_slice(&chunk);
    }
    if overflow || declared.is_some_and(|length| length > max as u64) {
        return Err(AgentFailure::TooLarge);
    }
    Ok(buffer)
}

struct UniqueObject(Map<String, Value>);

impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = UniqueObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object without duplicate fields")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON field"));
                    }
                    let value = access.next_value::<Value>()?;
                    map.insert(key, value);
                }
                Ok(UniqueObject(map))
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

pub(super) async fn read_json_object(
    request: &mut HyperRequest,
) -> Result<Map<String, Value>, AgentFailure> {
    let content_type = request
        .content_type()
        .ok_or(AgentFailure::UnsupportedMediaType)?;
    let essence = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(AgentFailure::UnsupportedMediaType);
    }
    let body = read_body_limited(request, MAX_HTTP_BODY).await?;
    let UniqueObject(map) =
        serde_json::from_slice::<UniqueObject>(&body).map_err(|_| AgentFailure::BadRequest)?;
    Ok(map)
}

pub(super) fn take_string(
    map: &mut Map<String, Value>,
    field: &str,
    max_len: usize,
) -> Result<String, AgentFailure> {
    let value = map.remove(field).ok_or(AgentFailure::BadRequest)?;
    let text = value.as_str().ok_or(AgentFailure::BadRequest)?;
    if text.is_empty() || text.len() > max_len {
        return Err(AgentFailure::BadRequest);
    }
    Ok(text.to_owned())
}

pub(super) fn take_bool(
    map: &mut Map<String, Value>,
    field: &str,
) -> Result<bool, AgentFailure> {
    map.remove(field)
        .ok_or(AgentFailure::BadRequest)?
        .as_bool()
        .ok_or(AgentFailure::BadRequest)
}

pub(super) fn take_u32(
    map: &mut Map<String, Value>,
    field: &str,
) -> Result<u32, AgentFailure> {
    let value = map
        .remove(field)
        .ok_or(AgentFailure::BadRequest)?
        .as_u64()
        .ok_or(AgentFailure::BadRequest)?;
    u32::try_from(value).map_err(|_| AgentFailure::BadRequest)
}

pub(super) fn ensure_empty(map: &Map<String, Value>) -> Result<(), AgentFailure> {
    if map.is_empty() {
        Ok(())
    } else {
        Err(AgentFailure::BadRequest)
    }
}

pub(super) fn decode_blob(
    text: &str,
    max_len: usize,
) -> Result<Vec<u8>, AgentFailure> {
    if text.is_empty() || text.len() > max_len.saturating_mul(4).div_ceil(3) {
        return Err(AgentFailure::BadRequest);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| AgentFailure::BadRequest)?;
    if bytes.is_empty() || bytes.len() > max_len || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(AgentFailure::BadRequest);
    }
    Ok(bytes)
}

pub(super) fn take_blob(
    map: &mut Map<String, Value>,
    field: &str,
    max_len: usize,
) -> Result<Vec<u8>, AgentFailure> {
    let text = take_string(map, field, max_len.saturating_mul(2))?;
    decode_blob(&text, max_len)
}

pub(super) fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoQuery {}

pub(super) fn reject_query<T: DeserializeOwned>(request: &HyperRequest) -> Result<(), AgentFailure> {
    request
        .query::<T>()
        .map(|_| ())
        .map_err(|_| AgentFailure::BadRequest)
}
