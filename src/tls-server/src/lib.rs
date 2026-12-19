//! TLS 1.3 application channels on already upgraded WebSocket connections.
//!
//! Require binary WebSocket messages and a full raw-public-key handshake. Each
//! TLS stream carries length-prefixed JSON and, during negotiated transfers,
//! binary chunks. Neither message boundaries nor TLS records define frames.

mod transfer;

use std::{fmt, future::ready, io, sync::Arc, time::Duration};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use p256::{PublicKey, ecdsa::Signature, pkcs8::EncodePublicKey};
use rustls::{
    ServerConfig, SignatureAlgorithm, SignatureScheme,
    pki_types::CertificateDer,
    server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage},
    sign::{CertifiedKey, Signer, SigningKey},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};
use zeroize::{Zeroize, Zeroizing};

const ALPN: &[u8] = b"tls-channel/1";
const MAX_WS_BYTES: usize = 128 * 1024;
const MAX_JSON_BYTES: usize = 64 * 1024;
const MAX_ID: u64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub max_in_flight: usize,
    /// Per-stage deadline for the handshake, first authentication and each write.
    pub handshake_timeout: Duration,
    /// Deadline to receive a complete request, including its length prefix.
    pub idle_timeout: Duration,
    pub max_frame: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_in_flight: 8,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(120),
            max_frame: MAX_JSON_BYTES,
        }
    }
}

/// Deliberately excludes underlying errors which may contain message contents.
#[derive(Debug)]
pub enum Error {
    Configuration,
    Capacity,
    Handshake,
    Timeout,
    Transport,
    Protocol,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS channel {self:?}")
    }
}

impl std::error::Error for Error {}

pub struct Response {
    pub status: u16,
    pub data: Value,
}

pub enum TransferResponse {
    Json(Response),
    Bytes(Vec<u8>),
}

/// The host must revalidate the session, reject unknown operations and authorize
/// the named operation on each call. Handle takes ownership of sensitive payloads.
#[async_trait]
pub trait Handler: Send + Sync {
    type Session: Send + Sync;
    type Grant: Send;

    async fn authenticate(&self, token: &str) -> Result<Self::Session, Response>;
    async fn authorize(&self, session: &Self::Session, op: &str) -> Result<Self::Grant, Response>;
    async fn handle(&self, grant: Self::Grant, op: &str, payload: Value) -> Response;

    /// Check the session, operation and declared byte counts without reserving
    /// application resources. Called again after upload and during binary output.
    async fn authorize_transfer(
        &self,
        _session: &Self::Session,
        _op: &str,
        _meta: usize,
        _bytes: usize,
    ) -> Result<Self::Grant, Response> {
        Err(Response { status: 403, data: Value::Null })
    }

    /// The metadata is valid UTF-8. Both parts have been received in full.
    async fn transfer(
        &self,
        _grant: Self::Grant,
        _op: &str,
        _meta: Zeroizing<Vec<u8>>,
        _bytes: Zeroizing<Vec<u8>>,
    ) -> TransferResponse {
        TransferResponse::Json(Response { status: 403, data: Value::Null })
    }
}

type SignCallback = dyn Fn(&[u8]) -> Option<[u8; 64]> + Send + Sync;

#[derive(Clone)]
struct Identity(Arc<SignCallback>);

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TLS server identity")
    }
}

impl SigningKey for Identity {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme()).then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
}

impl Signer for Identity {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        // rustls constructs CertificateVerify. Restrict use of the host's
        // signing capability to this context and the provider's transcript sizes.
        let digest = message.strip_prefix(&[0x20; 64])
            .and_then(|rest| rest.strip_prefix(b"TLS 1.3, server CertificateVerify\0"));
        if !matches!(digest.map(<[u8]>::len), Some(32 | 48)) {
            return Err(rustls::Error::General("invalid signing context".into()));
        }
        (self.0)(message)
            .and_then(|raw| Signature::from_slice(&raw).ok())
            .map(|signature| signature.to_der().as_bytes().to_vec())
            .ok_or_else(|| rustls::Error::General("server signing failed".into()))
    }
}

/// Clone to share identity and capacity across all accepted sockets.
#[derive(Clone)]
pub struct Server {
    tls: TlsAcceptor,
    limits: Limits,
    connections: Arc<Semaphore>,
    operations: Arc<Semaphore>,
    transfers: Arc<Semaphore>,
}

impl Server {
    /// `sign` performs ECDSA P-256/SHA-256 on the supplied message and returns
    /// the 64-byte big-endian r || s signature. The private key stays with the host.
    pub fn new(
        public_key: [u8; 65],
        sign: impl Fn(&[u8]) -> Option<[u8; 64]> + Send + Sync + 'static,
        limits: Limits,
    ) -> Result<Self, Error> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&limits.max_connections)
            || !(1..=Semaphore::MAX_PERMITS).contains(&limits.max_in_flight)
            || !(1..=MAX_JSON_BYTES).contains(&limits.max_frame)
            || limits.handshake_timeout.is_zero()
            || limits.idle_timeout.is_zero()
        {
            return Err(Error::Configuration);
        }
        let public = PublicKey::from_sec1_bytes(&public_key).map_err(|_| Error::Configuration)?;
        let spki = public.to_public_key_der().map_err(|_| Error::Configuration)?;
        let key = CertifiedKey::new(
            vec![CertificateDer::from(spki.into_vec())],
            Arc::new(Identity(Arc::new(sign))),
        );
        let resolver = AlwaysResolvesServerRawPublicKeys::new(Arc::new(key));
        // The browser profile uses ring on both ends, with classical TLS 1.3 groups.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Configuration)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            limits,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            operations: Arc::new(Semaphore::new(limits.max_in_flight)),
            transfers: Arc::new(Semaphore::new(2)),
        })
    }

    /// The host must cap both WebSocket frame and message sizes at 128 KiB
    /// or less during upgrade, before any allocation by the message decoder.
    pub async fn serve<S, H>(&self, ws: WebSocketStream<S>, handler: H) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        H: Handler,
    {
        let _slot = self.connections.try_acquire().map_err(|_| Error::Capacity)?;
        let config = ws.get_config();
        if config.max_message_size.is_none_or(|size| size > MAX_WS_BYTES)
            || config.max_frame_size.is_none_or(|size| size > MAX_WS_BYTES)
        {
            return Err(Error::Configuration);
        }
        let messages = ws.filter_map(|message| ready(match message {
            Ok(Message::Binary(bytes)) => Some(Ok(bytes)),
            Ok(Message::Ping(_) | Message::Pong(_)) => None,
            _ => Some(Err(io::Error::from(io::ErrorKind::InvalidData))),
        }))
        .sink_map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
        .with(|bytes| ready(Ok::<_, io::Error>(Message::Binary(bytes))));
        let stream = SinkWriter::new(StreamReader::new(CopyToBytes::new(messages)));
        let deadline = self.limits.handshake_timeout;
        let mut tls = timeout(deadline, self.tls.accept(stream))
            .await.map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Handshake)?;
        if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
            return Err(Error::Handshake);
        }

        let (mut last, authentication) = timeout(deadline, async {
            let request = self.receive(&mut tls, 0).await?;
            if request.op != "auth" {
                return Err(Error::Protocol);
            }
            let token = request.payload.as_str().filter(|s| !s.is_empty()).ok_or(Error::Protocol)?;
            Ok((request.id, handler.authenticate(token).await))
        }).await.map_err(|_| Error::Timeout)??;
        let session = match authentication {
            Ok(session) => {
                self.reply(&mut tls, last, Response { status: 200, data: Value::Null }).await?;
                session
            }
            Err(response) => return self.reply(&mut tls, last, response).await,
        };

        loop {
            let mut request = timeout(self.limits.idle_timeout, self.receive(&mut tls, last))
                .await.map_err(|_| Error::Timeout)??;
            if request.op == "auth" {
                return Err(Error::Protocol);
            }
            last = request.id;
            if request.op == "$transfer" {
                if !self.serve_transfer(&mut tls, &session, &handler, request).await? {
                    return Ok(());
                }
                continue;
            }
            // A slow reader never holds an operation permit. Once accepted, the
            // handler runs to completion even if the peer goes away meanwhile.
            let response = match self.operations.try_acquire() {
                Ok(_permit) => match handler.authorize(&session, &request.op).await {
                    Ok(grant) => handler.handle(grant, &request.op, request.payload.take()).await,
                    Err(response) => response,
                },
                Err(_) => Response { status: 429, data: Value::Null },
            };
            drop(request);
            let revoked = response.status == 401;
            self.reply(&mut tls, last, response).await?;
            if revoked {
                return Ok(());
            }
        }
    }

    async fn receive(&self, io: &mut (impl AsyncRead + Unpin), last: u64) -> Result<Request, Error> {
        let size = io.read_u32().await.map_err(|_| Error::Transport)? as usize;
        if !(1..=self.limits.max_frame).contains(&size) {
            return Err(Error::Protocol);
        }
        let mut bytes = Zeroizing::new(vec![0u8; size]);
        io.read_exact(&mut bytes).await.map_err(|_| Error::Transport)?;
        // serde's struct visitor also accepts positional arrays.
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return Err(Error::Protocol);
        }
        let request: Request = serde_json::from_slice(&bytes).map_err(|_| Error::Protocol)?;
        if request.id <= last || request.id > MAX_ID || !(1..=128).contains(&request.op.len()) {
            return Err(Error::Protocol);
        }
        Ok(request)
    }

    async fn reply(
        &self,
        io: &mut (impl AsyncWrite + Unpin),
        id: u64,
        response: Response,
    ) -> Result<(), Error> {
        let Response { status, data } = response;
        let reply = Reply { id, status, data };
        let mut buffer = Zeroizing::new(vec![0u8; self.limits.max_frame + 4]);
        let mut body = &mut buffer[4..];
        serde_json::to_writer(&mut body, &reply).map_err(|_| Error::Protocol)?;
        let size = self.limits.max_frame - body.len();
        drop(reply);
        buffer[..4].copy_from_slice(&(size as u32).to_be_bytes());
        timeout(self.limits.handshake_timeout, async {
            io.write_all(&buffer[..4 + size]).await?;
            io.flush().await
        }).await.map_err(|_| Error::Timeout)?.map_err(|_| Error::Transport)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    op: String,
    payload: Value,
}

#[derive(Serialize)]
struct Reply {
    id: u64,
    status: u16,
    data: Value,
}

fn clear_strings(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(clear_strings),
        Value::Object(fields) => fields.values_mut().for_each(clear_strings),
        _ => {}
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.op.zeroize();
        clear_strings(&mut self.payload);
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        clear_strings(&mut self.data);
    }
}
