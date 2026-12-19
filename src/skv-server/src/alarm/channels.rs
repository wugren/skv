use super::{
    AlarmId, AlarmLoader, AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError,
    AlarmService, valid_name,
};
use async_trait::async_trait;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox,
    transport::smtp::authentication::Credentials,
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

const NETWORK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = 8192;

#[derive(Clone, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct SecretRef(String);

impl SecretRef {
    pub(crate) fn new(name: impl Into<String>) -> Result<Self, AlarmManagerError> {
        Self::try_from(name.into())
    }

    fn value(&self) -> Result<String, AlarmSendError> {
        std::env::var(&self.0)
            .ok()
            .filter(|value| !value.is_empty() && value.len() <= 4096)
            .ok_or(AlarmSendError::MissingCredential)
    }
}

impl TryFrom<String> for SecretRef {
    type Error = AlarmManagerError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = name.strip_prefix("SKV_ALARM_").is_some_and(|suffix| {
            !suffix.is_empty()
                && name.len() <= 96
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        });
        valid
            .then_some(Self(name))
            .ok_or(AlarmManagerError::InvalidConfig)
    }
}

impl From<SecretRef> for String {
    fn from(reference: SecretRef) -> Self {
        reference.0
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WebhookConfig {
    webhook: SecretRef,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SmtpConfig {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) from: String,
    pub(crate) recipients: Vec<String>,
    pub(crate) credentials: SecretRef,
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
        if !valid_host
            || self.port == 0
            || !valid_mailbox(&self.from)
            || !(1..=64).contains(&self.recipients.len())
            || !self.recipients.iter().all(|address| valid_mailbox(address))
        {
            return Err(AlarmManagerError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SmtpSecret {
    username: String,
    password: String,
}

#[async_trait]
pub(super) trait DeliveryIo: Send + Sync {
    fn secret(&self, reference: &SecretRef) -> Result<String, AlarmSendError>;

    async fn post(&self, url: Url, payload: Value) -> Result<Value, AlarmSendError>;

    async fn smtp(
        &self,
        config: &SmtpConfig,
        credentials: SmtpSecret,
        message: Message,
    ) -> Result<(), AlarmSendError>;
}

struct NetworkIo;

#[async_trait]
impl DeliveryIo for NetworkIo {
    fn secret(&self, reference: &SecretRef) -> Result<String, AlarmSendError> {
        reference.value()
    }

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
        credentials: SmtpSecret,
        message: Message,
    ) -> Result<(), AlarmSendError> {
        let builder = if config.port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
        };
        let transport = builder
            .map_err(|_| AlarmSendError::InvalidConfiguration)?
            .port(config.port)
            .timeout(Some(NETWORK_TIMEOUT))
            .credentials(Credentials::new(credentials.username, credentials.password))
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

fn validate_name(name: &str) -> Result<(), AlarmManagerError> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(AlarmManagerError::InvalidConfig)
    }
}

enum WebhookKind {
    FeishuLark,
    WeCom,
}

impl WebhookKind {
    fn validate_url(&self, value: &str) -> Result<Url, AlarmSendError> {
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

    async fn send(
        &self,
        io: &dyn DeliveryIo,
        config: &WebhookConfig,
        message: &AlarmMessage,
    ) -> Result<(), AlarmSendError> {
        let url = self.validate_url(&io.secret(&config.webhook)?)?;
        let text = format!("{}\n{}", message.title(), message.body());
        let payload = match self {
            Self::FeishuLark => json!({"msg_type": "text", "content": {"text": text}}),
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
    id: AlarmId,
    name: String,
    config: WebhookConfig,
    io: Arc<dyn DeliveryIo>,
}

impl FeishuLarkAlarm {
    const KIND: &'static str = "feishu_lark";

    pub(crate) fn new(
        id: AlarmId,
        name: impl Into<String>,
        webhook: SecretRef,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(id, name.into(), webhook, Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        id: AlarmId,
        name: String,
        webhook: SecretRef,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        validate_name(&name)?;
        Ok(Self {
            id,
            name,
            config: WebhookConfig { webhook },
            io,
        })
    }

    fn load(
        id: AlarmId,
        name: String,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        Ok(Box::new(Self::new(
            id,
            name,
            decode::<WebhookConfig>(config)?.webhook,
        )?))
    }
}

#[async_trait]
impl AlarmService for FeishuLarkAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&FEISHU_REGISTRATION, Self::KIND, Self::load)
    }

    fn id(&self) -> &AlarmId {
        &self.id
    }

    fn name(&self) -> &str {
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
            .send(self.io.as_ref(), &self.config, message)
            .await
    }
}

pub(crate) struct WeComAlarm {
    id: AlarmId,
    name: String,
    config: WebhookConfig,
    io: Arc<dyn DeliveryIo>,
}

impl WeComAlarm {
    const KIND: &'static str = "wecom";

    pub(crate) fn new(
        id: AlarmId,
        name: impl Into<String>,
        webhook: SecretRef,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(id, name.into(), webhook, Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        id: AlarmId,
        name: String,
        webhook: SecretRef,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        validate_name(&name)?;
        Ok(Self {
            id,
            name,
            config: WebhookConfig { webhook },
            io,
        })
    }

    fn load(
        id: AlarmId,
        name: String,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        Ok(Box::new(Self::new(
            id,
            name,
            decode::<WebhookConfig>(config)?.webhook,
        )?))
    }
}

#[async_trait]
impl AlarmService for WeComAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&WECOM_REGISTRATION, Self::KIND, Self::load)
    }

    fn id(&self) -> &AlarmId {
        &self.id
    }

    fn name(&self) -> &str {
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
            .send(self.io.as_ref(), &self.config, message)
            .await
    }
}

pub(crate) struct EmailAlarm {
    id: AlarmId,
    name: String,
    config: SmtpConfig,
    io: Arc<dyn DeliveryIo>,
}

impl EmailAlarm {
    const KIND: &'static str = "email";

    pub(crate) fn new(
        id: AlarmId,
        name: impl Into<String>,
        config: SmtpConfig,
    ) -> Result<Self, AlarmManagerError> {
        Self::with_io(id, name.into(), config, Arc::new(NetworkIo))
    }

    pub(super) fn with_io(
        id: AlarmId,
        name: String,
        config: SmtpConfig,
        io: Arc<dyn DeliveryIo>,
    ) -> Result<Self, AlarmManagerError> {
        validate_name(&name)?;
        config.validate()?;
        Ok(Self {
            id,
            name,
            config,
            io,
        })
    }

    fn load(
        id: AlarmId,
        name: String,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        Ok(Box::new(Self::new(id, name, decode(config)?)?))
    }
}

#[async_trait]
impl AlarmService for EmailAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        register_builtin(&EMAIL_REGISTRATION, Self::KIND, Self::load)
    }

    fn id(&self) -> &AlarmId {
        &self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        encode(&self.config)
    }

    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError> {
        let credentials: SmtpSecret =
            serde_json::from_str(&self.io.secret(&self.config.credentials)?)
                .map_err(|_| AlarmSendError::InvalidConfiguration)?;
        if credentials.username.is_empty() || credentials.password.is_empty() {
            return Err(AlarmSendError::MissingCredential);
        }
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
        self.io.smtp(&self.config, credentials, message).await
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
