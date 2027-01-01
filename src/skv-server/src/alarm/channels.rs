use super::{
    AlarmLoader, AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService,
    ChannelName,
};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use hmac::{Hmac, Mac};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox,
    transport::smtp::authentication::Credentials,
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NETWORK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = 8192;
const MAX_SMTP_USERNAME: usize = 256;
const MAX_SMTP_PASSWORD: usize = 4096;
const MAX_FEISHU_SECRET: usize = 256;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WebhookConfig {
    webhook: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FeishuConfig {
    webhook: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

fn normalize_feishu_secret(
    secret: Option<String>,
) -> Result<Option<String>, AlarmManagerError> {
    let Some(secret) = secret else {
        return Ok(None);
    };
    let trimmed = secret.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_FEISHU_SECRET
        || trimmed.chars().any(char::is_control)
    {
        return Err(AlarmManagerError::InvalidConfig);
    }
    Ok(Some(trimmed.to_owned()))
}

fn feishu_signature(timestamp: &str, secret: &str) -> Result<String, AlarmSendError> {
    let string_to_sign = format!("{timestamp}\n{secret}");
    let mut mac = Hmac::<Sha256>::new_from_slice(string_to_sign.as_bytes())
        .map_err(|_| AlarmSendError::InvalidConfiguration)?;
    mac.update(&[]);
    Ok(BASE64_STANDARD.encode(mac.finalize().into_bytes()))
}

fn feishu_payload(text: String, secret: Option<&str>) -> Result<Value, AlarmSendError> {
    let mut payload = json!({"msg_type": "text", "content": {"text": text}});
    if let Some(secret) = secret {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AlarmSendError::InvalidConfiguration)?
            .as_secs()
            .to_string();
        let sign = feishu_signature(&timestamp, secret)?;
        payload["timestamp"] = Value::String(timestamp);
        payload["sign"] = Value::String(sign);
    }
    Ok(payload)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SmtpConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) from: String,
    pub(crate) recipients: Vec<String>,
    pub(crate) username: String,
    pub(crate) password: String,
}

impl SmtpConfig {
    fn validate(&self) -> Result<(), AlarmManagerError> {
        let valid_host = !self.host.is_empty()
            && self.host.len() <= 253
            && self.host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        let valid_mailbox = |value: &str| {
            value.len() <= 320
                && !value.chars().any(char::is_control)
                && value.parse::<Mailbox>().is_ok()
        };
        let valid_username = !self.username.is_empty()
            && self.username.len() <= MAX_SMTP_USERNAME
            && !self.username.chars().any(char::is_control);
        let valid_password = !self.password.is_empty()
            && self.password.len() <= MAX_SMTP_PASSWORD
            && !self.password.chars().any(char::is_control);
        if !valid_host
            || self.port == 0
            || !valid_mailbox(&self.from)
            || !(1..=64).contains(&self.recipients.len())
            || !self.recipients.iter().all(|address| valid_mailbox(address))
            || !valid_username
            || !valid_password
        {
            return Err(AlarmManagerError::InvalidConfig);
        }
        Ok(())
    }
}

#[async_trait]
pub(super) trait DeliveryIo: Send + Sync {
    async fn post(&self, url: Url, payload: Value) -> Result<Value, AlarmSendError>;

    async fn smtp(&self, config: &SmtpConfig, message: Message) -> Result<(), AlarmSendError>;
}

struct NetworkIo;

#[async_trait]
impl DeliveryIo for NetworkIo {
    async fn post(&self, url: Url, payload: Value) -> Result<Value, AlarmSendError> {
        static HTTP: OnceLock<Result<Client, AlarmSendError>> = OnceLock::new();
        let client = HTTP
            .get_or_init(|| {
                Client::builder()
                    .timeout(NETWORK_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .https_only(true)
                    .no_proxy()
                    .build()
                    .map_err(|_| AlarmSendError::InvalidConfiguration)
            })
            .as_ref()
            .map_err(|error| *error)?;
        let mut response = client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    AlarmSendError::Timeout
                } else if error.is_connect() {
                    AlarmSendError::Transient
                } else {
                    AlarmSendError::Transport
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(if matches!(status.as_u16(), 429 | 502 | 503 | 504) {
                AlarmSendError::Transient
            } else {
                AlarmSendError::Rejected
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            if error.is_timeout() {
                AlarmSendError::Timeout
            } else {
                AlarmSendError::Transport
            }
        })? {
            if body.len() + chunk.len() > MAX_RESPONSE {
                return Err(AlarmSendError::Rejected);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| AlarmSendError::Rejected)
    }

    async fn smtp(
        &self,
        config: &SmtpConfig,
        message: Message,
    ) -> Result<(), AlarmSendError> {
        // Pin the checked address so a second DNS lookup cannot redirect SMTP
        // into a private network. TLS still verifies the configured host name.
        use lettre::transport::smtp::client::{Tls, TlsParameters};
        let address = tokio::net::lookup_host((config.host.as_str(), config.port))
            .await.map_err(|_| AlarmSendError::Transport)?
            .find(|addr| match addr.ip().to_canonical() {
                std::net::IpAddr::V4(ip) => !(ip.is_private() || ip.is_link_local()
                    || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
                    || ip.octets()[0] == 0 || ip.octets()[0] >= 240
                    || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))),
                std::net::IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
            }).ok_or(AlarmSendError::InvalidConfiguration)?;
        let params = TlsParameters::new(config.host.clone()).map_err(|_| AlarmSendError::InvalidConfiguration)?;
        let tls = if config.port == 465 {
            Tls::Wrapper(params)
        } else {
            Tls::Required(params)
        };
        let credentials =
            Credentials::new(config.username.clone(), config.password.clone());
        let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(address.ip().to_string())
            .tls(tls)
            .port(config.port)
            .timeout(Some(NETWORK_TIMEOUT))
            .credentials(credentials)
            .build();
        transport.send(message).await.map(|_| ()).map_err(|error| {
            if error.is_timeout() {
                AlarmSendError::Timeout
            } else if error.is_transient() {
                AlarmSendError::Transient
            } else if error.is_permanent() {
                AlarmSendError::Rejected
            } else {
                AlarmSendError::Transport
            }
        })
    }
}

fn encode<T: Serialize>(config: &T) -> Result<Vec<u8>, AlarmManagerError> {
    serde_json::to_vec(config).map_err(|_| AlarmManagerError::InvalidConfig)
}

fn decode<T: DeserializeOwned>(config: &[u8]) -> Result<T, AlarmManagerError> {
    serde_json::from_slice(config).map_err(|_| AlarmManagerError::InvalidConfig)
}

#[derive(Clone, Copy)]
pub(super) enum WebhookKind {
    FeishuLark,
    WeCom,
}

impl WebhookKind {
    pub(super) fn validate_url(&self, value: &str) -> Result<Url, AlarmSendError> {
        let url = Url::parse(value).map_err(|_| AlarmSendError::InvalidConfiguration)?;
        let owned_endpoint = match self {
            Self::FeishuLark => {
                matches!(
                    url.host_str(),
                    Some("open.feishu.cn" | "open.larksuite.com")
                ) && url.query().is_none()
                    && url
                        .path()
                        .strip_prefix("/open-apis/bot/v2/hook/")
                        .is_some_and(|token| {
                            !token.is_empty()
                                && token
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
            }
            Self::WeCom => {
                let mut args = url.query_pairs();
                url.host_str() == Some("qyapi.weixin.qq.com")
                    && url.path() == "/cgi-bin/webhook/send"
                    && args
                        .next()
                        .is_some_and(|(key, value)| key == "key" && !value.is_empty())
                    && args.next().is_none()
            }
        };
        if !owned_endpoint
            || url.scheme() != "https"
            || url.port_or_known_default() != Some(443)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(AlarmSendError::InvalidConfiguration);
        }
        Ok(url)
    }

    fn validate_config(self, value: &str) -> Result<(), AlarmManagerError> {
        self.validate_url(value)
            .map(|_| ())
            .map_err(|_| AlarmManagerError::InvalidConfig)
    }

    async fn send(
        &self,
        io: &dyn DeliveryIo,
        webhook: &str,
        secret: Option<&str>,
        message: &AlarmMessage,
    ) -> Result<(), AlarmSendError> {
        let url = self.validate_url(webhook)?;
        let text = format!("{}\n{}", message.title(), message.body());
        let payload = match self {
            Self::FeishuLark => feishu_payload(text, secret)?,
            Self::WeCom => json!({"msgtype": "text", "text": {"content": text}}),
        };
        let reply = io.post(url, payload).await?;
        let code = match self {
            Self::FeishuLark => reply.get("code").or_else(|| reply.get("StatusCode")),
            Self::WeCom => reply.get("errcode"),
        };
        if code.and_then(Value::as_i64) == Some(0) {
            Ok(())
        } else {
            Err(AlarmSendError::Rejected)
        }
    }
}

pub(crate) struct FeishuLarkAlarm {
    name: ChannelName,
    config: FeishuConfig,
    io: Arc<dyn DeliveryIo>,
}

impl FeishuLarkAlarm {
    const KIND: &'static str = "feishu_lark";

    pub(crate) fn new(
        name: ChannelName,
        webhook: impl Into<String>,
        secret: Option<String>,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(name, webhook.into(), secret, Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        name: ChannelName,
        webhook: String,
        secret: Option<String>,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        WebhookKind::FeishuLark.validate_config(&webhook)?;
        let secret = normalize_feishu_secret(secret)?;
        Ok(Self {
            name,
            config: FeishuConfig { webhook, secret },
            io,
        })
    }

    fn load(
        name: ChannelName,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        let config = decode::<FeishuConfig>(config)?;
        Ok(Box::new(Self::new(name, config.webhook, config.secret)?))
    }
}

#[async_trait]
impl AlarmService for FeishuLarkAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&FEISHU_REGISTRATION, Self::KIND, Self::load)
    }

    fn name(&self) -> &ChannelName {
        &self.name
    }

    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        encode(&self.config)
    }

    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError> {
        WebhookKind::FeishuLark
            .send(
                self.io.as_ref(),
                &self.config.webhook,
                self.config.secret.as_deref(),
                message,
            )
            .await
    }
}

pub(crate) struct WeComAlarm {
    name: ChannelName,
    config: WebhookConfig,
    io: Arc<dyn DeliveryIo>,
}

impl WeComAlarm {
    const KIND: &'static str = "wecom";

    pub(crate) fn new(
        name: ChannelName,
        webhook: impl Into<String>,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(name, webhook.into(), Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        name: ChannelName,
        webhook: String,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        WebhookKind::WeCom.validate_config(&webhook)?;
        Ok(Self {
            name,
            config: WebhookConfig { webhook },
            io,
        })
    }

    fn load(
        name: ChannelName,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        let config = decode::<WebhookConfig>(config)?;
        Ok(Box::new(Self::new(name, config.webhook)?))
    }
}

#[async_trait]
impl AlarmService for WeComAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&WECOM_REGISTRATION, Self::KIND, Self::load)
    }

    fn name(&self) -> &ChannelName {
        &self.name
    }

    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        encode(&self.config)
    }

    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError> {
        WebhookKind::WeCom
            .send(self.io.as_ref(), &self.config.webhook, None, message)
            .await
    }
}

pub(crate) struct EmailAlarm {
    name: ChannelName,
    config: SmtpConfig,
    io: Arc<dyn DeliveryIo>,
}

impl EmailAlarm {
    const KIND: &'static str = "email";

    pub(crate) fn new(
        name: ChannelName,
        config: SmtpConfig,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(name, config, Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        name: ChannelName,
        config: SmtpConfig,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        config.validate()?;
        Ok(Self { name, config, io })
    }

    fn load(
        name: ChannelName,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        Ok(Box::new(Self::new(name, decode(config)?)?))
    }
}

#[async_trait]
impl AlarmService for EmailAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&EMAIL_REGISTRATION, Self::KIND, Self::load)
    }

    fn name(&self) -> &ChannelName {
        &self.name
    }

    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        encode(&self.config)
    }

    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError> {
        let invalid = |_| AlarmSendError::InvalidConfiguration;
        let mut builder = Message::builder()
            .from(self.config.from.parse().map_err(invalid)?)
            .subject(message.title());
        for address in &self.config.recipients {
            builder = builder.to(address.parse().map_err(invalid)?);
        }
        let message = builder
            .body(message.body().to_owned())
            .map_err(|_| AlarmSendError::InvalidConfiguration)?;
        self.io.smtp(&self.config, message).await
    }
}

type BuiltinRegistration = OnceLock<Result<(), AlarmManagerError>>;

static FEISHU_REGISTRATION: BuiltinRegistration = OnceLock::new();
static WECOM_REGISTRATION: BuiltinRegistration = OnceLock::new();
static EMAIL_REGISTRATION: BuiltinRegistration = OnceLock::new();

fn register_builtin(
    registration: &BuiltinRegistration,
    kind: &'static str,
    loader: AlarmLoader,
) -> Result<(), AlarmManagerError> {
    let mut registered_now = false;
    (*registration.get_or_init(|| {
        registered_now = true;
        AlarmManager::register_loader(kind, loader)
    }))?;
    if !registered_now {
        return Err(AlarmManagerError::DuplicateChannel);
    }
    Ok(())
}

fn ensure_builtin_registered<T: AlarmService>(
    registration: &BuiltinRegistration,
) -> Result<(), AlarmManagerError> {
    match T::register() {
        Err(AlarmManagerError::DuplicateChannel)
            if registration.get().is_some_and(Result::is_ok) =>
        {
            Ok(())
        }
        result => result,
    }
}

pub(super) fn register_builtin_loaders() -> Result<(), AlarmManagerError> {
    ensure_builtin_registered::<FeishuLarkAlarm>(&FEISHU_REGISTRATION)?;
    ensure_builtin_registered::<WeComAlarm>(&WECOM_REGISTRATION)?;
    ensure_builtin_registered::<EmailAlarm>(&EMAIL_REGISTRATION)
}
