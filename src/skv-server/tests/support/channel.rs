//! Native test driver for the same pinned TLS client used by the console.
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use serde_json::{Value, json};
use skv_server::account::b64url_decode_exact;
use tls_wasm::TlsClient;
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

pub struct Channel {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    tls: TlsClient,
    id: u64,
    pending: Vec<u8>,
}

impl Channel {
    pub async fn connect(base: &str, pair: &Value) -> Result<Self, StatusCode> {
        let proof: [u8; 65] =
            b64url_decode_exact(pair["proof_public_key"].as_str().unwrap()).unwrap();
        let url = format!(
            "ws://{}/api/admin/v1/secure-channel",
            base.strip_prefix("http://").unwrap()
        );
        let mut channel = timeout(Duration::from_secs(10), async {
            let (socket, _) = connect_async(url).await.unwrap();
            let mut connection = Self {
                socket,
                tls: TlsClient::new(&proof).unwrap(),
                id: 0,
                pending: Vec::new(),
            };
            connection.flush().await;
            while !connection.tls.ready() {
                assert!(connection.receive().await.is_empty());
            }
            connection
        })
        .await
        .expect("channel handshake timed out");
        let (status, data) = channel.request("auth", pair["session"].clone()).await;
        assert!(data.is_null());
        if status != StatusCode::OK {
            return Err(status);
        }
        Ok(channel)
    }

    async fn flush(&mut self) {
        let bytes = self.tls.drain().unwrap();
        if !bytes.is_empty() {
            self.socket
                .send(Message::Binary(bytes.into()))
                .await
                .unwrap();
        }
    }

    async fn receive(&mut self) -> Vec<u8> {
        let Message::Binary(bytes) = self.socket.next().await.expect("channel closed").unwrap()
        else {
            panic!("expected TLS bytes");
        };
        let plaintext = self.tls.receive(&bytes).unwrap();
        self.flush().await;
        plaintext
    }

    async fn send_frame(&mut self, body: &[u8]) {
        assert!((1..=65536).contains(&body.len()));
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        self.tls.send(frame).unwrap();
        self.flush().await;
    }

    // TLS records may split a frame or coalesce a descriptor and several chunks.
    async fn read_frame(&mut self) -> Vec<u8> {
        let mut buffer = std::mem::take(&mut self.pending);
        while buffer.len() < 4 {
            buffer.extend(self.receive().await);
        }
        let len = u32::from_be_bytes(buffer[..4].try_into().unwrap()) as usize;
        assert!((1..=65536).contains(&len));
        while buffer.len() < 4 + len {
            buffer.extend(self.receive().await);
        }
        self.pending = buffer.split_off(4 + len);
        buffer.drain(..4);
        buffer
    }

    async fn reply(&mut self) -> (StatusCode, Value) {
        let mut reply: Value = serde_json::from_slice(&self.read_frame().await).unwrap();
        assert_eq!(reply["id"], self.id);
        let status = u16::try_from(reply["status"].as_u64().unwrap()).unwrap();
        (
            StatusCode::from_u16(status).unwrap(),
            reply.get_mut("data").unwrap().take(),
        )
    }

    pub async fn request(&mut self, op: &str, payload: Value) -> (StatusCode, Value) {
        timeout(Duration::from_secs(45), async {
            self.id += 1;
            let body =
                serde_json::to_vec(&json!({"id": self.id, "op": op, "payload": payload})).unwrap();
            self.send_frame(&body).await;
            self.reply().await
        })
        .await
        .expect("channel request timed out")
    }
}

// Some test binaries include this driver for ordinary requests only.
#[allow(dead_code)]
impl Channel {
    pub const CHUNK: usize = 32 * 1024;

    pub async fn offer(&mut self, op: &str, meta: usize, bytes: usize) -> StatusCode {
        let (status, data) = self
            .request("$transfer", json!({"op": op, "meta": meta, "bytes": bytes}))
            .await;
        assert!(data.is_null());
        status
    }

    pub async fn chunk(&mut self, upload: &[u8], offset: usize) {
        let end = (offset + Self::CHUNK).min(upload.len());
        let mut frame = vec![u8::from(end == upload.len())];
        frame.extend(self.id.to_be_bytes());
        frame.extend((offset as u32).to_be_bytes());
        frame.extend_from_slice(&upload[offset..end]);
        self.send_frame(&frame).await;
    }

    pub async fn result(&mut self) -> (StatusCode, Value, Vec<u8>) {
        timeout(Duration::from_secs(120), async {
            let (status, descriptor) = self.reply().await;
            if status != StatusCode::PARTIAL_CONTENT {
                return (status, descriptor, Vec::new());
            }
            let length = usize::try_from(descriptor["length"].as_u64().unwrap()).unwrap();
            assert!((1..=32 * 1024 * 1024).contains(&length));
            let code = u16::try_from(descriptor["status"].as_u64().unwrap()).unwrap();
            let status = StatusCode::from_u16(code).unwrap();
            let mut data = Vec::with_capacity(length);
            while data.len() < length {
                let frame = self.read_frame().await;
                let remaining = length - data.len();
                assert_eq!(frame.len(), 13 + remaining.min(Self::CHUNK));
                assert_eq!(frame[0], u8::from(remaining <= Self::CHUNK));
                assert_eq!(frame[1..9], self.id.to_be_bytes());
                assert_eq!(frame[9..13], (data.len() as u32).to_be_bytes());
                data.extend_from_slice(&frame[13..]);
            }
            match descriptor["kind"].as_str().unwrap() {
                "bytes" => (status, Value::Null, data),
                "json" => (status, serde_json::from_slice(&data).unwrap(), Vec::new()),
                _ => panic!("unknown transfer kind"),
            }
        })
        .await
        .expect("channel result timed out")
    }

    pub async fn transfer(
        &mut self,
        op: &str,
        meta: &str,
        file: &[u8],
    ) -> (StatusCode, Value, Vec<u8>) {
        let status = self.offer(op, meta.len(), file.len()).await;
        if status != StatusCode::CONTINUE {
            return (status, Value::Null, Vec::new());
        }
        let upload = [meta.as_bytes(), file].concat();
        for offset in (0..upload.len()).step_by(Self::CHUNK) {
            self.chunk(&upload, offset).await;
        }
        self.result().await
    }
}
