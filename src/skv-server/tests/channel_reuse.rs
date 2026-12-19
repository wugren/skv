//! T-003. Drive the packaged JS and WASM with a synthetic, revocable host.
#[path = "../../tls-server/tests/support/mod.rs"]
mod support;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};
use tls_server::{Handler, Limits, Response, Server, TransferResponse};
use tokio::net::TcpListener;
use tokio_tungstenite::{accept_async_with_config, tungstenite::protocol::WebSocketConfig};
use zeroize::Zeroizing;

#[derive(Default)]
struct Authority {
    epoch: AtomicUsize,
    authentications: AtomicUsize,
    operations: AtomicUsize,
    transfers: AtomicUsize,
    sockets: AtomicUsize,
}

#[derive(Clone)]
struct Host(Arc<Authority>);

fn deny(status: u16) -> Response {
    Response {
        status,
        data: Value::Null,
    }
}

#[async_trait::async_trait]
impl Handler for Host {
    type Session = usize;
    type Grant = usize;

    async fn authenticate(&self, token: &str) -> Result<usize, Response> {
        self.0.authentications.fetch_add(1, SeqCst);
        let epoch = self.0.epoch.load(SeqCst);
        if token == format!("test-token-secret-{epoch}") {
            Ok(epoch)
        } else {
            Err(deny(401))
        }
    }

    async fn authorize(&self, epoch: &usize, op: &str) -> Result<usize, Response> {
        if *epoch != self.0.epoch.load(SeqCst) {
            return Err(deny(401));
        }
        match op {
            "echo" | "size" | "refresh" | "logout" | "expire" => Ok(*epoch),
            _ => Err(deny(403)),
        }
    }

    async fn handle(&self, grant: usize, op: &str, payload: Value) -> Response {
        self.0.operations.fetch_add(1, SeqCst);
        let data = match op {
            "echo" => json!([grant, payload]),
            "size" => json!(payload.as_str().unwrap().len()),
            // The mock authority advances deterministically instead of sleeping
            // for a token lifetime. Existing sessions retain the previous epoch.
            "refresh" | "logout" | "expire" => {
                assert_eq!(self.0.epoch.fetch_add(1, SeqCst), grant);
                json!(op)
            }
            _ => panic!("unauthorized operation reached the host"),
        };
        Response { status: 200, data }
    }

    async fn authorize_transfer(
        &self,
        epoch: &usize,
        op: &str,
        _: usize,
        _: usize,
    ) -> Result<usize, Response> {
        if *epoch != self.0.epoch.load(SeqCst) {
            return Err(deny(401));
        }
        match op {
            "binary" | "json" | "invalid" | "disconnect" => Ok(*epoch),
            _ => Err(deny(403)),
        }
    }

    async fn transfer(
        &self,
        grant: usize,
        op: &str,
        meta: Zeroizing<Vec<u8>>,
        bytes: Zeroizing<Vec<u8>>,
    ) -> TransferResponse {
        self.0.transfers.fetch_add(1, SeqCst);
        let text = std::str::from_utf8(&meta).unwrap();
        match op {
            "binary" => {
                assert!(text == "test-payload-secret");
                TransferResponse::Bytes(bytes.to_vec())
            }
            "json" => TransferResponse::Json(Response {
                status: 503,
                data: json!([grant, text]),
            }),
            // A null 206 descriptor or an empty outbound file cannot complete.
            // The host has already run, so the browser must not retry either.
            "invalid" => TransferResponse::Json(deny(206)),
            "disconnect" => TransferResponse::Bytes(vec![]),
            _ => panic!("unexpected transfer"),
        }
    }
}

async fn listen(server: Server, host: Host) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            host.0.sockets.fetch_add(1, SeqCst);
            let host = host.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let config = WebSocketConfig::default()
                    .max_frame_size(Some(128 * 1024))
                    .max_message_size(Some(128 * 1024));
                let ws = accept_async_with_config(stream, Some(config))
                    .await
                    .unwrap();
                if let Err(error) = server.serve(ws, host).await {
                    log::info!("{error}");
                }
            });
        }
    });
    addr
}

struct Capture(Mutex<String>);
static LOGS: Capture = Capture(Mutex::new(String::new()));

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        self.0.lock().unwrap().push_str(&record.args().to_string());
    }

    fn flush(&self) {}
}

#[tokio::test]
async fn reuse_isolation_revocation_and_key_rotation() {
    log::set_logger(&LOGS).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let state = Arc::new(Authority::default());
    let (server, key) = support::endpoint(13, Limits::default());
    let (rotated, next_key) = support::endpoint(14, Limits::default());
    let addr = listen(server, Host(state.clone())).await;
    let next_addr = listen(rotated, Host(state.clone())).await;
    let output = tokio::task::spawn_blocking(move || {
        Command::new("node")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .arg("tests/channel_reuse.mjs")
            .args([
                format!("ws://{addr}/"),
                STANDARD.encode(key),
                format!("ws://{next_addr}/"),
                STANDARD.encode(next_key),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let logs = LOGS.0.lock().unwrap();
    for text in [stdout.as_ref(), stderr.as_ref(), logs.as_str()] {
        assert!(!text.contains("test-token-secret-"));
        assert!(!text.contains("test-payload-secret"));
    }
    assert!(output.status.success(), "{stdout}\n{stderr}");
    // Three live sessions, three rejected reconnects, one failed handshake
    // (old pin), one new login and three explicit calls after lost streams.
    assert_eq!(state.sockets.load(SeqCst), 11);
    assert_eq!(state.authentications.load(SeqCst), 10);
    assert_eq!(state.operations.load(SeqCst), 17);
    // Two completed, two lost after dispatch. Neither cancellation reached us.
    assert_eq!(state.transfers.load(SeqCst), 4);
    assert_eq!(state.epoch.load(SeqCst), 3);
}
