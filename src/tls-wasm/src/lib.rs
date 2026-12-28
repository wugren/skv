//! Pinned TLS 1.3 endpoint for the browser WebSocket adapter.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod key_import;

use std::io::{Read, Write};
use std::sync::Arc;

use p256::pkcs8::EncodePublicKey;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const ALPN: &[u8] = b"tls-channel/1";
const MAX_MESSAGE: usize = 128 * 1024;
const MAX_RECORD_PLAINTEXT: usize = 16 * 1024;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    // Copy from a borrowed WASM view while the original allocation is guarded.
    #[wasm_bindgen(catch, js_namespace = Uint8Array, js_name = from)]
    fn copy_plaintext(bytes: &[u8]) -> Result<JsValue, JsValue>;
}

// ring supports wasm32-unknown-unknown and uses Web Crypto for randomness.
// This channel negotiates classical key exchange only.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// RFC 7250. The caller has already authenticated this key outside TLS.
#[derive(Debug)]
struct Pin(SubjectPublicKeyInfoDer<'static>);

impl ServerCertVerifier for Pin {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() || end_entity.as_ref() != self.0.as_ref() {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if signature.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(Error::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature_with_raw_key(
            message,
            &self.0,
            signature,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[wasm_bindgen]
pub struct TlsClient(ClientConnection);

#[wasm_bindgen]
impl TlsClient {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<TlsClient, JsValue> {
        if key.len() != 65 || key[0] != 4 {
            return Err("identity".into());
        }
        let spki = p256::PublicKey::from_sec1_bytes(key)
            .map_err(|_| "identity")?
            .to_public_key_der()
            .map_err(|_| "identity")?;
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "TLS configuration")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin(spki.into_vec().into())))
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::disabled();
        // The raw key identifies the endpoint. No DNS identity is sent or cached.
        config.enable_sni = false;
        let name = ServerName::try_from("channel.invalid").map_err(|_| "server name")?;
        let mut connection =
            ClientConnection::new(Arc::new(config), name).map_err(|_| "TLS startup")?;
        connection.set_buffer_limit(Some(MAX_MESSAGE));
        Ok(Self(connection))
    }

    pub fn ready(&self) -> bool {
        !self.0.is_handshaking() && self.0.alpn_protocol() == Some(ALPN)
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = receive)]
    pub fn receive_js(&mut self, input: &[u8]) -> Result<JsValue, JsValue> {
        // Returning Vec directly would let the generated glue free it unwiped.
        let plaintext = self.read_plaintext(input)?;
        copy_plaintext(&plaintext)
    }
}

impl TlsClient {
    /// Native callers take ownership of the decoded bytes.
    pub fn receive(&mut self, input: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut plaintext = self.read_plaintext(input)?;
        Ok(std::mem::take(&mut *plaintext))
    }

    /// Read as a stream. One WebSocket message can contain part of a record
    /// or several records. Consume plaintext between reads for backpressure.
    fn read_plaintext(&mut self, mut input: &[u8]) -> Result<Zeroizing<Vec<u8>>, JsValue> {
        if input.is_empty() || input.len() > MAX_MESSAGE {
            return Err("invalid TLS input length".into());
        }
        // Complete records were drained on the previous call. At most one
        // partial record can add plaintext beyond this message's length.
        // Never discard an unwiped allocation through Vec growth.
        let limit = input.len() + MAX_RECORD_PLAINTEXT;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(limit));
        while !input.is_empty() {
            if self.0.read_tls(&mut input).map_err(|_| "TLS input")? == 0 {
                return Err("TLS closed".into());
            }
            let state = self.0.process_new_packets().map_err(|error| match error {
                Error::InvalidCertificate(_) => "identity",
                _ => "TLS record",
            })?;
            if !self.0.is_handshaking() && !self.ready() {
                return Err("TLS protocol mismatch".into());
            }
            let start = plaintext.len();
            if state.plaintext_bytes_to_read() > limit - start {
                return Err("invalid TLS plaintext length".into());
            }
            plaintext.resize(start + state.plaintext_bytes_to_read(), 0);
            self.0
                .reader()
                .read_exact(&mut plaintext[start..])
                .map_err(|_| "TLS plaintext")?;
        }
        Ok(plaintext)
    }
}

#[wasm_bindgen]
impl TlsClient {
    pub fn send(&mut self, plaintext: Vec<u8>) -> Result<(), JsValue> {
        let plaintext = Zeroizing::new(plaintext);
        if !self.ready() || plaintext.len() > 65536 + 4 {
            return Err("invalid TLS write".into());
        }
        self.0
            .writer()
            .write_all(&plaintext)
            .map_err(|_| "TLS write".into())
    }

    /// Called after construction, receive (including key updates) and send.
    pub fn drain(&mut self) -> Result<Vec<u8>, JsValue> {
        let mut output = Vec::new();
        while self.0.wants_write() {
            self.0.write_tls(&mut output).map_err(|_| "TLS output")?;
        }
        Ok(output)
    }
}
