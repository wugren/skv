//! T-001 / T-002. A separate TLS peer encodes the wire contract independently.
#[path = "support/client.rs"]
mod client;
mod support;

use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tls_server::{Error, Handler, Limits, Response, Server, TransferResponse};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

const CHUNK: usize = 32768;
const MIB: usize = 1024 * 1024;

#[derive(Default)]
struct State {
    calls: AtomicUsize,
    revoked_a: AtomicBool,
    delivery_checks: AtomicUsize,
}

#[derive(Clone, Default)]
struct Host(Arc<State>);

fn failure(status: u16) -> Response {
    Response { status, data: Value::Null }
}

#[async_trait::async_trait]
impl Handler for Host {
    type Session = u8;
    type Grant = u8;

    async fn authenticate(&self, token: &str) -> Result<u8, Response> {
        match token {
            "a" | "b" => Ok(token.as_bytes()[0]),
            _ => Err(failure(401)),
        }
    }

    async fn authorize(&self, owner: &u8, op: &str) -> Result<u8, Response> {
        if matches!(op, "initialize" | "unlock") { Ok(*owner) } else { Err(failure(403)) }
    }

    async fn handle(&self, owner: u8, op: &str, payload: Value) -> Response {
        Response { status: 200, data: json!([owner, op, payload]) }
    }

    async fn authorize_transfer(
        &self,
        owner: &u8,
        op: &str,
        meta: usize,
        bytes: usize,
    ) -> Result<u8, Response> {
        if *owner == b'a' && self.0.revoked_a.load(SeqCst) {
            return Err(failure(401));
        }
        if op == "expire" && self.0.calls.load(SeqCst) > 0
            && self.0.delivery_checks.fetch_add(1, SeqCst) >= 2
        {
            return Err(failure(401));
        }
        if !matches!(op, "echo" | "report" | "empty" | "large" | "expire" | "revoke") {
            return Err(failure(403));
        }
        if meta == 0 || (op == "echo" && bytes == 0) {
            return Err(failure(400));
        }
        Ok(*owner)
    }

    async fn transfer(
        &self,
        owner: u8,
        op: &str,
        meta: Zeroizing<Vec<u8>>,
        mut bytes: Zeroizing<Vec<u8>>,
    ) -> TransferResponse {
        self.0.calls.fetch_add(1, SeqCst);
        assert!(meta.iter().all(|byte| *byte == owner));
        let output = match op {
            "echo" => std::mem::take(&mut *bytes),
            "empty" => vec![],
            "large" => vec![owner; 32 * MIB + 1],
            "expire" => vec![owner; 3 * CHUNK],
            "revoke" => {
                self.0.revoked_a.store(true, SeqCst);
                vec![owner]
            }
            "report" => return TransferResponse::Json(Response {
                status: 503,
                data: json!({"completed":true, "key_ids":["界".repeat(meta.len())]}),
            }),
            _ => unreachable!(),
        };
        TransferResponse::Bytes(output)
    }
}

struct Fixture {
    server: Server,
    key: [u8; 65],
    host: Host,
}

type Task = JoinHandle<Result<(), Error>>;

impl Fixture {
    fn new(limits: Limits) -> Self {
        let (server, key) = support::endpoint(17, limits);
        Self { server, key, host: Host::default() }
    }

    async fn open(&self, token: &str) -> (impl AsyncRead + AsyncWrite + Unpin + use<>, Task) {
        let (socket, peer) = client::sockets().await;
        let server = self.server.clone();
        let host = self.host.clone();
        let task = tokio::spawn(async move { server.serve(socket, host).await });
        let mut tls = client::connect(peer, self.key).await;
        request(&mut tls, 1, "auth", json!(token), 200, Value::Null).await;
        (tls, task)
    }
}

async fn closed(task: Task) -> Result<(), Error> {
    timeout(Duration::from_secs(5), task).await.unwrap().unwrap()
}

async fn send(io: &mut (impl AsyncWrite + Unpin), body: &[u8]) {
    io.write_u32(body.len() as u32).await.unwrap();
    io.write_all(body).await.unwrap();
    io.flush().await.unwrap();
}

async fn receive(io: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let length = io.read_u32().await.unwrap() as usize;
    assert!((1..=65536).contains(&length));
    let mut data = vec![0; length];
    io.read_exact(&mut data).await.unwrap();
    data
}

async fn reply(io: &mut (impl AsyncRead + Unpin), id: u64, status: u16, data: Value) {
    let raw = receive(io).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap(),
        json!({"id":id, "status":status, "data":data}),
    );
}

async fn request(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u64,
    op: &str,
    payload: Value,
    status: u16,
    data: Value,
) {
    send(io, &serde_json::to_vec(&json!({"id":id,"op":op,"payload":payload})).unwrap()).await;
    reply(io, id, status, data).await;
}

async fn offer(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: u64,
    op: &str,
    meta: usize,
    bytes: usize,
    status: u16,
) {
    let body = json!({"op":op,"meta":meta,"bytes":bytes});
    request(io, id, "$transfer", body, status, Value::Null).await;
}

fn chunk(id: u64, offset: usize, flag: u8, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![flag];
    frame.extend(id.to_be_bytes());
    frame.extend((offset as u32).to_be_bytes());
    frame.extend_from_slice(data);
    frame
}

async fn upload(io: &mut (impl AsyncWrite + Unpin), id: u64, data: &[u8]) {
    for (index, block) in data.chunks(CHUNK).enumerate() {
        let offset = index * CHUNK;
        let flag = u8::from(offset + block.len() == data.len());
        send(io, &chunk(id, offset, flag, block)).await;
    }
}

async fn download(io: &mut (impl AsyncRead + Unpin), id: u64, data: &[u8]) {
    for (index, block) in data.chunks(CHUNK).enumerate() {
        let offset = index * CHUNK;
        let flag = u8::from(offset + block.len() == data.len());
        let received = receive(io).await;
        assert!(received == chunk(id, offset, flag, block), "invalid frame at {offset}");
    }
}

#[tokio::test]
async fn t001_exact_chunks_maximum_upload_and_long_json() {
    let f = Fixture::new(Limits::default());
    let (mut io, _task) = f.open("a").await;
    let mut id = 1;
    for length in [1, CHUNK - 1, CHUNK, CHUNK + 1, 32 * MIB] {
        id += 1;
        let meta = if length == 32 * MIB { 16 * MIB } else { 1 };
        let mut input = vec![b'a'; meta];
        input.extend((0..length).map(|i| (i % 251) as u8));
        offer(&mut io, id, "echo", meta, length, 100).await;
        upload(&mut io, id, &input).await;
        reply(&mut io, id, 206, json!({"kind":"bytes","status":200,"length":length})).await;
        download(&mut io, id, &input[meta..]).await;
    }
    id += 1;
    let meta = 3 * CHUNK + 1;
    offer(&mut io, id, "report", meta, 0, 100).await;
    upload(&mut io, id, &vec![b'a'; meta]).await;
    let expected = serde_json::to_vec(&json!({"completed":true,"key_ids":["界".repeat(meta)]})).unwrap();
    reply(&mut io, id, 206, json!({"kind":"json","status":503,"length":expected.len()})).await;
    download(&mut io, id, &expected).await;
    assert_eq!(f.host.0.calls.load(SeqCst), 6);
}

#[tokio::test]
async fn t001_declared_bounds_and_invalid_host_outputs() {
    let f = Fixture::new(Limits::default());
    let (mut io, _task) = f.open("a").await;
    offer(&mut io, 2, "echo", 0, 0, 400).await;
    offer(&mut io, 3, "echo", 1, 0, 400).await;
    offer(&mut io, 4, "echo", 1, 32 * MIB + 1, 413).await;
    offer(&mut io, 5, "echo", 16 * MIB + 1, 32 * MIB, 413).await;
    offer(&mut io, 6, "echo", 48 * MIB + 1, 0, 413).await;
    offer(&mut io, 7, "unlock", 1, 0, 403).await;
    request(&mut io, 8, "echo", json!("a"), 403, Value::Null).await;
    assert_eq!(f.host.0.calls.load(SeqCst), 0);
    for op in ["empty", "large"] {
        let (mut io, task) = f.open("a").await;
        offer(&mut io, 2, op, 1, 0, 100).await;
        upload(&mut io, 2, b"a").await;
        assert!(matches!(closed(task).await, Err(Error::Protocol)));
    }
}

#[tokio::test]
async fn t001_bad_headers_lengths_and_interruption_never_dispatch() {
    let f = Fixture::new(Limits::default());
    let block = vec![b'a'; CHUNK];
    for (preceding, bad) in [
        (false, chunk(3, 0, 0, &block)),      // wrong request
        (false, chunk(2, CHUNK, 1, b"x")),   // gap
        (true, chunk(2, 0, 0, &block)),       // duplicate
        (true, chunk(2, CHUNK, 1, b"xx")),   // overrun
        (true, chunk(2, CHUNK, 0, b"x")),    // missing final
        (true, chunk(2, CHUNK, 2, b"x")),    // invalid flag
        (false, chunk(2, 0, 1, &block)),      // premature final
        (false, chunk(2, 0, 0, b"a")),       // short intermediate
        (false, chunk(2, 0, 0, b"")),        // empty
    ] {
        let (mut io, task) = f.open("a").await;
        offer(&mut io, 2, "echo", CHUNK, 1, 100).await;
        if preceding {
            send(&mut io, &chunk(2, 0, 0, &block)).await;
        }
        send(&mut io, &bad).await;
        assert!(matches!(closed(task).await, Err(Error::Protocol)));
    }
    let (mut io, task) = f.open("a").await;
    offer(&mut io, 2, "echo", 1, 1, 100).await;
    upload(&mut io, 2, &[255, 0]).await;
    assert!(matches!(closed(task).await, Err(Error::Protocol)));
    let (mut io, task) = f.open("a").await;
    offer(&mut io, 2, "echo", CHUNK, 1, 100).await;
    send(&mut io, &chunk(2, 0, 0, &block)).await;
    drop(io);
    assert!(matches!(closed(task).await, Err(Error::Transport)));
    assert_eq!(f.host.0.calls.load(SeqCst), 0);
}

#[tokio::test]
async fn t001_upload_deadline_releases_both_slots() {
    let f = Fixture::new(Limits { idle_timeout: Duration::from_millis(300), ..Limits::default() });
    for _ in 0..2 {
        let (mut first, one) = f.open("a").await;
        let (mut second, two) = f.open("b").await;
        offer(&mut first, 2, "echo", 1, 1, 100).await;
        offer(&mut second, 2, "echo", 1, 1, 100).await;
        assert!(matches!(closed(one).await, Err(Error::Timeout)));
        assert!(matches!(closed(two).await, Err(Error::Timeout)));
    }
    assert_eq!(f.host.0.calls.load(SeqCst), 0);
}

#[tokio::test]
async fn t002_parallel_sessions_and_ordinary_calls_under_saturation() {
    let f = Fixture::new(Limits { max_in_flight: 1, ..Limits::default() });
    let (mut pending, _one) = f.open("a").await;
    let (mut active, _two) = f.open("b").await;
    let (mut regular, _three) = f.open("b").await;
    offer(&mut pending, 2, "echo", 1, 1, 100).await;
    // Larger than the in-memory socket, so the sender holds its transfer
    // permit during the following requests until the peer reads the result.
    offer(&mut active, 2, "echo", 1, MIB, 100).await;
    upload(&mut active, 2, &vec![b'b'; MIB + 1]).await;
    reply(&mut active, 2, 206, json!({"kind":"bytes","status":200,"length":MIB})).await;
    offer(&mut regular, 2, "echo", 1, 1, 429).await;
    for (id, op) in [(3, "initialize"), (4, "unlock")] {
        request(&mut regular, id, op, json!("demo"), 200, json!([b'b', op, "demo"])).await;
    }
    assert_eq!(f.host.0.calls.load(SeqCst), 1);
    upload(&mut pending, 2, b"ax").await;
    reply(&mut pending, 2, 206, json!({"kind":"bytes","status":200,"length":1})).await;
    download(&mut pending, 2, b"x").await;
    offer(&mut regular, 5, "echo", 1, 1, 100).await;
    download(&mut active, 2, &vec![b'b'; MIB]).await;
    upload(&mut regular, 5, b"by").await;
    reply(&mut regular, 5, 206, json!({"kind":"bytes","status":200,"length":1})).await;
    download(&mut regular, 5, b"y").await;
    assert_eq!(f.host.0.calls.load(SeqCst), 3);
}

#[tokio::test]
async fn t002_session_loss_before_dispatch_or_during_delivery() {
    let f = Fixture::new(Limits::default());
    let (mut old, task) = f.open("a").await;
    offer(&mut old, 2, "echo", CHUNK, 1, 100).await;
    send(&mut old, &chunk(2, 0, 0, &vec![b'a'; CHUNK])).await;
    let (mut new, other) = f.open("b").await;
    offer(&mut new, 2, "echo", CHUNK, 1, 100).await;
    send(&mut new, &chunk(2, CHUNK, 1, b"x")).await;
    assert!(matches!(closed(other).await, Err(Error::Protocol)));
    f.host.0.revoked_a.store(true, SeqCst);
    send(&mut old, &chunk(2, CHUNK, 1, b"x")).await;
    reply(&mut old, 2, 401, Value::Null).await;
    closed(task).await.unwrap();
    assert_eq!(f.host.0.calls.load(SeqCst), 0);

    let f = Fixture::new(Limits::default());
    let (mut peer, task) = f.open("a").await;
    offer(&mut peer, 2, "revoke", 1, 0, 100).await;
    upload(&mut peer, 2, b"a").await;
    reply(&mut peer, 2, 401, Value::Null).await;
    closed(task).await.unwrap();
    let f = Fixture::new(Limits::default());
    let (mut peer, task) = f.open("a").await;
    offer(&mut peer, 2, "expire", 1, 0, 100).await;
    upload(&mut peer, 2, b"a").await;
    reply(&mut peer, 2, 206, json!({"kind":"bytes","status":200,"length":3*CHUNK})).await;
    assert!(receive(&mut peer).await == chunk(2, 0, 0, &vec![b'a'; CHUNK]));
    assert!(matches!(closed(task).await, Err(Error::Protocol)));
    assert_eq!(f.host.0.delivery_checks.load(SeqCst), 3);
}
