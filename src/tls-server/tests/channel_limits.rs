//! T-001. Exercise the channel state machine in memory with a synthetic authority.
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
use tls_server::{Error, Handler, Limits, Response, Server};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
    task::JoinHandle,
    time::timeout,
};

const MAX_ID: u64 = (1 << 53) - 1;
const MAX_FRAME: usize = 64 * 1024;

#[derive(Default)]
struct State {
    expired: AtomicBool,
    calls: AtomicUsize,
    started: Notify,
    release: Notify,
}

#[derive(Clone, Default)]
struct Host(Arc<State>);

fn response(status: u16) -> Response {
    Response {
        status,
        data: Value::Null,
    }
}

#[async_trait::async_trait]
impl Handler for Host {
    type Session = String;
    type Grant = ();

    async fn authenticate(&self, token: &str) -> Result<String, Response> {
        match token {
            "one" | "two" => Ok(token.to_owned()),
            _ => Err(response(401)),
        }
    }

    async fn authorize(&self, owner: &String, op: &str) -> Result<(), Response> {
        if self.0.expired.load(SeqCst) {
            Err(response(401))
        } else if op == owner || op == "block" || op == "x".repeat(128) {
            Ok(())
        } else {
            Err(response(403))
        }
    }

    async fn handle(&self, (): (), op: &str, payload: Value) -> Response {
        if op == "block" {
            self.0.started.notify_one();
            self.0.release.notified().await;
        }
        self.0.calls.fetch_add(1, SeqCst);
        Response {
            status: 200,
            data: json!(payload.as_str().map(str::len)),
        }
    }
}

struct Fixture {
    server: Server,
    public: [u8; 65],
    host: Host,
}

type Task = JoinHandle<Result<(), Error>>;

impl Fixture {
    fn new(limits: Limits) -> Self {
        let (server, public) = support::endpoint(9, limits);
        Self {
            server,
            public,
            host: Host::default(),
        }
    }

    fn calls(&self) -> usize {
        self.host.0.calls.load(SeqCst)
    }

    async fn open(&self) -> (impl AsyncRead + AsyncWrite + Unpin + use<>, Task) {
        let (ws, peer) = client::sockets().await;
        let server = self.server.clone();
        let host = self.host.clone();
        let task = tokio::spawn(async move { server.serve(ws, host).await });
        (client::connect(peer, self.public).await, task)
    }
}

fn request(id: u64, op: &str, payload: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({ "id": id, "op": op, "payload": payload })).unwrap()
}

async fn send(io: &mut (impl AsyncWrite + Unpin), body: &[u8]) {
    io.write_u32(body.len() as u32).await.unwrap();
    io.write_all(body).await.unwrap();
    io.flush().await.unwrap();
}

async fn reply(io: &mut (impl AsyncRead + Unpin), id: u64, status: u16, data: Value) {
    let len = io.read_u32().await.unwrap() as usize;
    assert!((1..=MAX_FRAME).contains(&len));
    let mut buf = vec![0; len];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&buf).unwrap(),
        json!({ "id": id, "status": status, "data": data })
    );
}

async fn login(io: &mut (impl AsyncRead + AsyncWrite + Unpin), token: &str, status: u16) {
    send(io, &request(1, "auth", token)).await;
    reply(io, 1, status, Value::Null).await;
}

#[tokio::test]
async fn auth_and_grants_are_bound_to_one_live_session() {
    let f = Fixture::new(Limits::default());
    let (mut io, done) = f.open().await;
    send(&mut io, &request(1, "one", "")).await;
    assert!(matches!(done.await.unwrap(), Err(Error::Protocol)));
    let (mut io, done) = f.open().await;
    login(&mut io, "invalid", 401).await;
    done.await.unwrap().unwrap();

    let (mut io, done) = f.open().await;
    login(&mut io, "one", 200).await;
    for (id, op) in [(2, "two"), (3, "unknown")] {
        send(&mut io, &request(id, op, "")).await;
        reply(&mut io, id, 403, Value::Null).await;
    }
    send(&mut io, &request(4, "auth", "two")).await;
    assert!(matches!(done.await.unwrap(), Err(Error::Protocol)));
    let (mut io, done) = f.open().await;
    login(&mut io, "two", 200).await;
    f.host.0.expired.store(true, SeqCst);
    send(&mut io, &request(2, "two", "")).await;
    reply(&mut io, 2, 401, Value::Null).await;
    done.await.unwrap().unwrap();
    assert_eq!(f.calls(), 0);
}

#[tokio::test]
async fn maximum_valid_frame_and_id_work_once() {
    let f = Fixture::new(Limits::default());
    let (mut io, done) = f.open().await;
    login(&mut io, "one", 200).await;
    let op = "x".repeat(128);
    let len = MAX_FRAME - request(MAX_ID, &op, "").len();
    let body = request(MAX_ID, &op, &"a".repeat(len));
    assert_eq!(body.len(), MAX_FRAME);
    send(&mut io, &body).await;
    reply(&mut io, MAX_ID, 200, json!(len)).await;
    send(&mut io, &request(MAX_ID, "one", "")).await;
    assert!(matches!(done.await.unwrap(), Err(Error::Protocol)));
    assert_eq!(f.calls(), 1);
}

#[tokio::test]
async fn malformed_or_oversized_frames_never_dispatch() {
    let f = Fixture::new(Limits::default());
    for body in [
        request(0, "one", ""),
        request(MAX_ID + 1, "one", ""),
        request(2, "", ""),
        request(2, &"x".repeat(129), ""),
        br#"[2,"one",null]"#.to_vec(),
        br#"{"id":2,"op":"one","payload":null,"extra":true}"#.to_vec(),
        vec![0xff],
        vec![],
    ] {
        let (mut io, done) = f.open().await;
        login(&mut io, "one", 200).await;
        send(&mut io, &body).await;
        assert!(matches!(done.await.unwrap(), Err(Error::Protocol)));
    }
    let (mut io, done) = f.open().await;
    login(&mut io, "one", 200).await;
    io.write_u32(MAX_FRAME as u32 + 1).await.unwrap();
    io.flush().await.unwrap();
    assert!(matches!(done.await.unwrap(), Err(Error::Protocol)));
    assert_eq!(f.calls(), 0);
}

#[tokio::test]
async fn shared_limits_and_disconnect_do_not_cancel_or_replay_accepted_work() {
    let f = Fixture::new(Limits {
        max_connections: 2,
        max_in_flight: 1,
        ..Limits::default()
    });
    let (mut a, first) = f.open().await;
    let (mut b, second) = f.open().await;
    login(&mut a, "one", 200).await;
    login(&mut b, "two", 200).await;
    let (extra, _peer) = client::sockets().await;
    assert!(matches!(
        f.server.serve(extra, f.host.clone()).await,
        Err(Error::Capacity)
    ));

    send(&mut a, &request(2, "block", "")).await;
    timeout(Duration::from_secs(3), f.host.0.started.notified())
        .await
        .unwrap();
    send(&mut b, &request(2, "two", "")).await;
    reply(&mut b, 2, 429, Value::Null).await;
    assert_eq!(f.calls(), 0);
    drop(a);
    f.host.0.release.notify_one();
    assert!(matches!(first.await.unwrap(), Err(Error::Transport)));
    assert_eq!(f.calls(), 1);

    send(&mut b, &request(3, "two", "ok")).await;
    reply(&mut b, 3, 200, json!(2)).await;
    let (mut c, third) = f.open().await;
    login(&mut c, "one", 200).await;
    drop((b, c));
    for task in [second, third] {
        assert!(matches!(task.await.unwrap(), Err(Error::Transport)));
    }
    assert_eq!(f.calls(), 2);
}

#[tokio::test]
async fn timeouts_release_the_only_connection_slot() {
    let f = Fixture::new(Limits {
        max_connections: 1,
        handshake_timeout: Duration::from_millis(500),
        idle_timeout: Duration::from_millis(150),
        ..Limits::default()
    });
    let (ws, _silent) = client::sockets().await;
    assert!(matches!(
        f.server.serve(ws, f.host.clone()).await,
        Err(Error::Timeout)
    ));
    let (_unauthenticated, task) = f.open().await;
    assert!(matches!(task.await.unwrap(), Err(Error::Timeout)));
    let (mut io, task) = f.open().await;
    login(&mut io, "one", 200).await;
    io.write_all(&[0, 0]).await.unwrap();
    io.flush().await.unwrap();
    assert!(matches!(task.await.unwrap(), Err(Error::Timeout)));
    let (mut io, task) = f.open().await;
    login(&mut io, "two", 200).await;
    drop(io);
    assert!(matches!(task.await.unwrap(), Err(Error::Transport)));
    assert_eq!(f.calls(), 0);
}
