//! Standalone TLS peer for exercising the server without a browser or host.
use std::{future::ready, io, sync::Arc};

use futures_util::{SinkExt, StreamExt};
use p256::{PublicKey, pkcs8::EncodePublicKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::verify_tls13_signature_with_raw_key,
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, duplex};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        protocol::{Role, WebSocketConfig},
    },
};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

#[derive(Debug)]
struct Pin(SubjectPublicKeyInfoDer<'static>);

impl ServerCertVerifier for Pin {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        assert!(chain.is_empty());
        assert_eq!(key.as_ref(), self.0.as_ref());
        Ok(ServerCertVerified::assertion())
    }

    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        _: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            msg,
            &self.0,
            sig,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        panic!("TLS 1.2 negotiated")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

type Socket = WebSocketStream<DuplexStream>;

pub async fn sockets() -> (Socket, Socket) {
    let (a, b) = duplex(256 * 1024);
    let config = WebSocketConfig::default()
        .max_frame_size(Some(128 * 1024))
        .max_message_size(Some(128 * 1024));
    (
        Socket::from_raw_socket(a, Role::Server, Some(config)).await,
        Socket::from_raw_socket(b, Role::Client, None).await,
    )
}

#[allow(deprecated)]
pub async fn connect(ws: Socket, key: [u8; 65]) -> impl AsyncRead + AsyncWrite + Unpin {
    let spki = PublicKey::from_sec1_bytes(&key)
        .unwrap()
        .to_public_key_der()
        .unwrap();
    let mut cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin(spki.into_vec().into())))
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"tls-channel/1".to_vec()];
    let bytes = ws
        .map(|message| match message.unwrap() {
            Message::Binary(data) => Ok::<_, io::Error>(data),
            _ => panic!("expected binary TLS data"),
        })
        .sink_map_err(io::Error::other)
        .with(|bytes| ready(Ok::<_, io::Error>(Message::Binary(bytes))));
    let stream = SinkWriter::new(StreamReader::new(CopyToBytes::new(bytes)));
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect("test.invalid".try_into().unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"tls-channel/1"[..]));
    tls
}
