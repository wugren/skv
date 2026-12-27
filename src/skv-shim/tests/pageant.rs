//! Run in an isolated Windows session. Verify both endpoints are free before
//! launching a managed instance, and never stop an agent outside the temp profile.
#![cfg(windows)]

use std::fs::{self, File};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::json;
use tokio::runtime::Runtime;

mod support;
use support::{config, connection, endpoint, win};

#[allow(dead_code)]
#[path = "../src/agent.rs"]
mod agent;
#[allow(dead_code)]
#[path = "../src/client.rs"]
mod client;
#[allow(dead_code)]
#[path = "../src/connect.rs"]
mod restart;
#[allow(dead_code)]
#[path = "../src/instance.rs"]
mod instance;
#[path = "pageant/ipc.rs"]
mod ipc;
#[allow(dead_code)]
#[path = "../src/logging.rs"]
mod logging;
#[path = "../src/pageant/pipe.rs"]
mod pipe;
#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;
#[path = "pageant/remote.rs"]
mod remote;

use ipc::{Mapping, Transport, connect, exchange, window};
use protocol::push_string;
use remote::{Login, Server, reply};

// Exercise private exchange checks without a second Windows login or desktop.
#[allow(dead_code)]
mod window_unit {
    include!("../src/pageant/window.rs");

    pub(super) fn accepts(data: &COPYDATASTRUCT, client: Arc<AgentClient>, user: UserSid) -> bool {
        let (_tx, stop) = watch::channel(false);
        let rt = tokio::runtime::Runtime::new().unwrap();
        Handler {
            runtime: rt.handle().clone(),
            client,
            user,
            stop,
        }
        .exchange(data)
        .is_some()
    }
}

static DESKTOP: Mutex<()> = Mutex::new(());
const FLAG: &str = "pageant.enabled";
const EMPTY: &[u8] = &[12, 0, 0, 0, 0];

fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shim or HTTP request"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn reserve_pipe(rt: &Runtime) -> tokio::net::windows::named_pipe::NamedPipeServer {
    let _entered = rt.enter();
    win::create_private_pipe(&pipe::name().unwrap(), true).expect("Pageant pipe must be free")
}

struct Profile {
    root: tempfile::TempDir,
    dir: PathBuf,
    socket: String,
    rt: Runtime,
}

impl Profile {
    fn new() -> Self {
        let profile = Self::isolated();
        assert!(window().is_null(), "Pageant window already exists");
        drop(reserve_pipe(&profile.rt));
        profile
    }
    fn isolated() -> Self {
        let rt = Runtime::new().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("skv-shim");
        let socket = format!(
            r"\\.\pipe\skv-test-{}",
            root.path().file_name().unwrap().to_str().unwrap()
        );
        Self {
            root,
            dir,
            socket,
            rt,
        }
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_skv-shim"));
        cmd.env("APPDATA", self.root.path())
            .env("HOME", self.root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }
    fn pageant(&self, action: &str, success: bool) -> String {
        let output = self.command().args(["pageant", action]).output().unwrap();
        let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(!text.contains("skv_ak_"));
        assert_eq!(output.status.success(), success, "{action}: {text}");
        text
    }
    fn check(&self, action: &str, enabled: bool, live: bool) {
        let output = self.pageant(action, enabled == live);
        assert!(output.contains(if enabled {
            "Pageant: enabled"
        } else {
            "Pageant: disabled"
        }));
        let state = if live { "listening" } else { "stopped" };
        for endpoint in ["Named pipe", "Window IPC"] {
            assert!(output.contains(&format!("{endpoint}: {state}")));
        }
        if enabled != live {
            assert!(output.contains("not active"));
        }
    }
    fn start(&self, server: &Server) {
        let command = self
            .command()
            .args([
                "connect",
                "--server-url",
                &server.url,
                "--auth-key-env",
                "DEMO_KEY",
                "--socket-path",
                &self.socket,
            ])
            .env("DEMO_KEY", &server.token)
            .spawn()
            .unwrap();
        for _ in 0..2 {
            server.list(json!({"result":{"keys":[]}}));
        }
        let output = command.wait_with_output().unwrap();
        assert!(output.status.success());
    }
    fn pid(&self) -> u32 {
        instance::ready_id(&self.dir)
            .unwrap()
            .unwrap()
            .split(':')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }
    fn stop(&self) {
        self.rt.block_on(instance::stop(&self.dir)).unwrap();
    }
    fn released(&self) {
        assert!(window().is_null());
        drop(reserve_pipe(&self.rt));
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if self.dir.join("instance.lock").exists() {
            let result = self.rt.block_on(instance::stop(&self.dir));
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }
}

#[test]
fn unit_t001_preference() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::isolated();
    let path = p.dir.join("config.yaml");
    for args in [
        &["pageant"][..],
        &["pageant", "on"],
        &["pageant", "enable", "extra"],
        &["--config", "demo", "pageant", "enable"],
    ] {
        assert!(!p.command().args(args).output().unwrap().status.success());
        assert!(!path.exists());
    }
    p.pageant("enable", true);
    let saved = fs::read(&path).unwrap();
    let settings = config::parse_settings(&saved).unwrap();
    assert!(settings.pageant_enabled && settings.connection.is_none());
    // Deny delete sharing to force a real failed update.
    let held = File::options()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    assert!(p.pageant("disable", false).contains("could not replace"));
    drop(held);
    assert!(fs::read(&path).unwrap() == saved);
    let alias = p.dir.join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(p.pageant("enable", false).contains("unsafe"));
    fs::remove_file(alias).unwrap();
    for bytes in [&b""[..], b"1", b"1\nx", b"0\n"] {
        fs::write(&path, bytes).unwrap();
        p.pageant("enable", false);
        p.pageant("disable", false);
        p.pageant("status", false);
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::write(&path, saved).unwrap();
    p.pageant("disable", true);
    assert!(!config::parse_settings(&fs::read(&path).unwrap()).unwrap().pageant_enabled);
    assert!(!p.dir.join(FLAG).exists());
}

#[test]
fn unit_t002_message_boundaries() {
    let server = Server::new();
    let config =
        support::parse(&["--server-url", &server.url, "--auth-key", &server.token]).unwrap();
    let client = Arc::new(client::AgentClient::new(&config).unwrap());
    let user = win::current_user_sid().unwrap();
    for size in [4096, protocol::MAX_FRAME + 4096, 8192] {
        let mut mapping = Mapping::new(size);
        let login = Login::new();
        let mut frame = vec![];
        push_string(&mut frame, &login.request);
        frame.resize(size, 0x5a);
        mapping.bytes().copy_from_slice(&frame);
        let mut descriptor = mapping.descriptor();
        let accepts = |d: &_, sid| window_unit::accepts(d, client.clone(), sid);
        if size != 8192 {
            assert!(!accepts(&descriptor, user.clone()));
            assert_eq!(mapping.bytes(), frame);
            continue;
        }
        let mut other = user.clone();
        // Keep a structurally valid SID, change only the account RID.
        *other.bytes.last_mut().unwrap() ^= 1;
        assert!(!accepts(&descriptor, other));
        descriptor.dwData ^= 1;
        assert!(!accepts(&descriptor, user.clone()));
        descriptor = mapping.descriptor();
        descriptor.cbData -= 1;
        assert!(!accepts(&descriptor, user.clone()));
        mapping.name[14] = b'/';
        assert!(!accepts(&mapping.descriptor(), user.clone()));
        assert_eq!(mapping.bytes(), frame);
    }
    // Reject oversized stream frames before reading any request body.
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        use tokio::io::AsyncWriteExt;
        let (mut sender, receiver) = tokio::io::duplex(16);
        sender
            .write_u32(protocol::MAX_FRAME as u32 + 1)
            .await
            .unwrap();
        drop(sender);
        let err = agent::handle_connection(receiver, client.clone())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    });
    let mut mapping = Mapping::new(8192);
    let d = mapping.descriptor();
    let accepts = || window_unit::accepts(&d, client.clone(), user.clone());
    for len in [0u32, 8189, u32::MAX] {
        let mut frame = len.to_be_bytes().to_vec();
        frame.resize(8192, 13);
        mapping.bytes().copy_from_slice(&frame);
        assert!(!accepts());
        assert_eq!(mapping.bytes(), frame);
    }
    for opcode in [17, 27, 255, 13] {
        mapping.bytes().fill(0x5a);
        mapping.bytes()[..5].copy_from_slice(&[0, 0, 0, 1, opcode]);
        assert!(accepts());
        assert_eq!(&mapping.bytes()[..5], &[0, 0, 0, 1, 5]);
        assert!(mapping.bytes()[5..].iter().all(|b| *b == 0x5a));
    }
    server.idle();
}

fn openssh_list(pipe: &File, server: &Server) {
    thread::scope(|s| {
        let job = s.spawn(|| exchange(pipe, &[11]));
        server.list(json!({"result":{"keys":[]}}));
        assert_eq!(job.join().unwrap().unwrap(), EMPTY);
    });
}

#[test]
fn unit_restart_distinguishes_concurrent_changes() {
    support::isolated("unit_restart_distinguishes_concurrent_changes", || {
        let dir = connection::directory().unwrap();
        let original = connection::encode(None, false).unwrap();
        let update = connection::encode(None, true).unwrap();
        connection::save(&dir, None, Some(&original)).unwrap();
        let stale = instance::Snapshot {
            id: "previous".into(),
            fingerprint: "old-connection".into(),
            pageant: Some(false),
        };
        let rt = Runtime::new().unwrap();
        let attempt = || {
            let restart = restart::Restart {
                dir: &dir,
                current: Some(&stale),
                original: Some(&original),
                previous: "",
                expected: "",
                remove_env: None,
            };
            rt.block_on(restart.run(
                || panic!("must not apply"),
                Some(|| panic!("must not roll back")),
                std::future::ready(Ok(())),
            )).unwrap_err()
        };
        // The pre-existing mismatch passes the file check, but the old instance is gone.
        assert!(attempt().contains("Agent changed before restart"));
        connection::save(&dir, Some(&original), Some(&update)).unwrap();
        assert!(attempt().contains("configuration changed during restart"));
        assert!(connection::snapshot(&dir).unwrap().unwrap().as_slice() == update.as_slice());
    });
}

#[test]
fn dv_pageant_with_changed_settings() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let profile = Profile::isolated();
    let first = Server::new();
    let second = Server::new();
    profile.start(&first);
    let pid = profile.pid();
    let path = profile.dir.join("config.yaml");
    let saved = fs::read_to_string(&path).unwrap();
    let edited = saved.replace(&first.url, &second.url).replace(&first.token, &second.token);
    fs::write(&path, &edited).unwrap();
    profile.check("status", false, false);
    profile.check("disable", false, false);
    assert_eq!(profile.pid(), pid);
    openssh_list(&connect(&profile.socket), &first);

    // A desktop with an existing Pageant still allows the OpenSSH restart.
    let available = window().is_null();
    profile.check("enable", true, available);
    let next = profile.pid();
    assert_ne!(next, pid);
    openssh_list(&connect(&profile.socket), &second);
    let enabled = fs::read_to_string(&path).unwrap();
    assert!(enabled.contains(&second.url) && enabled.contains(&second.token));
    fs::write(&path, enabled.replace(&second.url, &first.url).replace(&second.token, &first.token)).unwrap();
    profile.check("disable", false, false);
    assert_ne!(profile.pid(), next);
    openssh_list(&connect(&profile.socket), &first);
    assert!(fs::read_to_string(&path).unwrap() == saved);

    // A failed disable must not start the enabled connection left on disk.
    fs::write(&path, &enabled).unwrap();
    let held = File::options().read(true).share_mode(1).open(&path).unwrap();
    assert!(profile.pageant("disable", false).contains("could not replace"));
    drop(held);
    assert!(fs::read_to_string(&path).unwrap() == enabled);
    assert!(instance::running(&profile.dir).unwrap().is_none());
}

#[test]
fn dv_pageant_without_saved_connection() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let profile = Profile::isolated();
    profile.start(&Server::new());
    let path = profile.dir.join("config.yaml");
    fs::remove_file(&path).unwrap();
    assert!(profile.pageant("enable", true).contains("preference will apply on startup"));
    let settings = config::parse_settings(&fs::read(&path).unwrap()).unwrap();
    assert!(settings.pageant_enabled && settings.connection.is_none());
    assert_eq!(instance::running(&profile.dir).unwrap().as_deref(), Some(""));
}

#[test]
fn dv_unified_pageant_connect() {
    fn assert_quoted(bytes: &[u8], token: &str) {
        let expected = format!("auth_key: \"{token}\"");
        assert!(std::str::from_utf8(bytes).unwrap().lines().any(|line| line == expected));
    }

    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::isolated();
    // Exercise persistence with a conflicting listener, without using its IPC.
    let _reservation = {
        let _entered = p.rt.enter();
        win::create_private_pipe(&pipe::name().unwrap(), true).ok()
    };
    let path = p.dir.join("config.yaml");
    let legacy = p.dir.join("connection.yaml");
    let marker = p.dir.join(FLAG);
    p.pageant("status", true);
    let old = format!("server_url: https://old.invalid\nauth_key: {}\n", support::token());
    fs::write(&legacy, &old).unwrap();
    fs::write(&marker, b"1\n").unwrap();
    assert!(p.pageant("status", true).contains("Pageant: disabled"));
    assert!(!path.exists());
    p.pageant("enable", true);
    let pending = config::parse_settings(&fs::read(&path).unwrap()).unwrap();
    assert!(pending.pageant_enabled && pending.connection.is_none());

    let first = Server::new();
    let second = Server::new();
    for server in [&first, &second] {
        p.start(server);
        let saved = fs::read(&path).unwrap();
        assert_quoted(&saved, &server.token);
        let settings = config::parse_settings(&saved).unwrap();
        assert!(settings.pageant_enabled);
        assert!(settings.connection.unwrap().auth_key.as_str() == server.token);
        p.check("status", true, false);
        assert!(fs::read(&path).unwrap() == saved);
    }
    let before = config::parse(&fs::read(&path).unwrap()).unwrap();
    let pid = p.pid();
    p.check("disable", false, false);
    assert_ne!(pid, p.pid());
    let disabled = fs::read(&path).unwrap();
    assert_quoted(&disabled, &second.token);
    assert!(disabled == *connection::encode(Some(&before), false).unwrap());
    p.check("status", false, false);
    assert!(fs::read(&path).unwrap() == disabled);
    p.check("enable", true, false);
    assert_quoted(&fs::read(&path).unwrap(), &second.token);
    openssh_list(&connect(&p.socket), &second);
    assert!(fs::read_to_string(legacy).unwrap() == old);
    assert_eq!(fs::read(marker).unwrap(), b"1\n");
}

#[test]
fn dv_t003_persistence() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::new();
    assert!(p.pageant("status", true).contains("Pageant: disabled"));
    for action in ["enable", "enable", "status"] {
        let output = p.pageant(action, true);
        assert!(output.contains("Pageant: enabled") && output.contains("apply on startup"));
    }
    p.released();
    let first = Server::new();
    p.start(&first);
    p.check("status", true, true);
    let old_pid = p.pid();
    let second = Server::new();
    p.start(&second);
    assert_ne!(old_pid, p.pid());
    p.check("status", true, true);
    first.idle();

    // Observe the lifetime lock directly. Waiting for the old process or the
    // stop helper's polling interval would mask delayed listener cleanup.
    let mut session = connect(&pipe::name().unwrap());
    assert_eq!(exchange(&session, &[17]).unwrap(), [5]);
    let login = Login::new();
    let pending = Transport::Window(p.pid()).request(&login.request);
    let held = second.sign(&login);
    let lock = connection::open_private(&p.dir.join("instance.lock")).unwrap();
    assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
    let dir = p.dir.clone();
    let stopping = p.rt.spawn(async move { instance::stop(&dir).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) => assert!(Instant::now() < deadline),
            Err(e) => panic!("cannot observe lifetime lock: {e}"),
        }
    }
    assert!(window().is_null(), "window survived the managed owner");
    assert!(session.write_all(&[0, 0, 0, 1, 11]).is_err());
    drop(session);
    drop(reserve_pipe(&p.rt));
    drop(lock);
    p.rt.block_on(stopping).unwrap().unwrap();
    until(|| pending.is_finished());
    assert!(pending.join().unwrap().is_none());
    drop(held);
    second.idle();

    let mut child = p.command().spawn().unwrap();
    until(|| instance::ready_id(&p.dir).ok().flatten().is_some());
    assert_eq!(p.pid(), child.id());
    p.check("status", true, true);
    let pending = Transport::Window(p.pid()).request(&[11]);
    second.list(json!({"result":{"keys":[]}}));
    assert_eq!(pending.join().unwrap().unwrap(), EMPTY);
    let config = p.dir.join("config.yaml");
    let settings = config::parse_settings(&fs::read(&config).unwrap()).unwrap();
    assert!(settings.pageant_enabled);
    let saved = connection::encode(settings.connection.as_ref(), false).unwrap();
    for action in ["disable", "disable", "status"] {
        p.check(action, false, false);
        assert!(fs::read(&config).unwrap() == *saved);
    }
    p.stop();
    assert!(child.wait().unwrap().success());
    assert!(!p.dir.join(FLAG).exists());
    p.released();
}

#[test]
fn dv_t004_restart_on_toggle() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::new();
    let server = Server::new();
    p.start(&server);
    let pid = p.pid();
    p.check("status", false, false);
    p.released();
    let ssh = connect(&p.socket);
    openssh_list(&ssh, &server);
    let mut bind = vec![27];
    for field in [
        &b"session-bind@openssh.com"[..],
        b"host",
        b"session",
        b"proof",
    ] {
        push_string(&mut bind, field);
    }
    bind.push(0);
    thread::scope(|s| {
        let job = s.spawn(|| exchange(&ssh, &bind));
        let (conn, _) = server.receive("POST /api/agent/v1/bindings");
        reply(conn, 403, json!({"error":{"code":"DENIED"}}));
        assert_eq!(job.join().unwrap().unwrap(), [5]);
    });
    let login = Login::new();
    assert_eq!(exchange(&ssh, &login.request).unwrap(), [5]);
    p.check("enable", true, true);
    assert_ne!(p.pid(), pid);
    assert!(exchange(&ssh, &[11]).is_none());
    // A recognized bind with a malformed forwarding flag must block
    // unbound signing on this same Pageant connection without visiting HTTP.
    *bind.last_mut().unwrap() = 2;
    let pipe = connect(&pipe::name().unwrap());
    let request = login.request.clone();
    let attempt = thread::spawn(move || {
        assert_eq!(exchange(&pipe, &bind).unwrap(), [5]);
        assert_eq!(exchange(&pipe, &request).unwrap(), [5]);
    });
    until(|| {
        server.idle();
        attempt.is_finished()
    });
    attempt.join().unwrap();
    server.idle();
    for use_window in [false, true] {
        p.check("enable", true, true);
        let active = p.pid();
        p.check("enable", true, true);
        assert_eq!(p.pid(), active);
        let transport = if use_window {
            Transport::Window(active)
        } else {
            Transport::Pipe
        };
        let session = connect(&pipe::name().unwrap());
        assert_eq!(exchange(&session, &[17]).unwrap(), [5]);
        let job = transport.request(&login.request);
        let held = server.sign(&login);
        p.check("disable", false, false);
        drop(held);
        assert!(job.join().unwrap().is_none());
        assert!(exchange(&session, &[11]).is_none());
        drop(session);
        p.released();
        assert_ne!(p.pid(), active);
        openssh_list(&connect(&p.socket), &server);
        server.idle();
    }
}

#[test]
fn dv_t005_conflicts() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::new();
    let server = Server::new();
    p.start(&server);
    let conflict = reserve_pipe(&p.rt);
    p.check("enable", true, false);
    p.check("status", true, false);
    assert!(window().is_null());
    openssh_list(&connect(&p.socket), &server);
    drop(conflict);
    p.check("enable", true, true);
    p.check("disable", false, false);
    let conflict = ipc::Conflict::new();
    p.check("enable", true, false);
    p.check("status", true, false);
    conflict.assert_owned();
    drop(reserve_pipe(&p.rt));
    openssh_list(&connect(&p.socket), &server);
    drop(conflict);
    p.check("enable", true, true);
    p.check("status", true, true);
    p.check("disable", false, false);
    p.released();
}

#[test]
fn integration_t006_pageant() {
    let _guard = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let p = Profile::new();
    let server = Server::new();
    p.start(&server);
    p.check("enable", true, true);
    let login = Login::new();
    let mut list = vec![12, 0, 0, 0, 1];
    push_string(&mut list, &login.key);
    push_string(&mut list, b"demo");
    let mut signed = vec![14];
    push_string(&mut signed, &login.signature);
    for transport in [Transport::Pipe, Transport::Window(p.pid())] {
        let job = transport.request(&[11]);
        server.list(login.list("demo"));
        assert_eq!(job.join().unwrap().unwrap(), list);
        for outcome in ["allowed", "denied", "corrupt"] {
            let job = transport.request(&login.request);
            let stream = server.sign(&login);
            if outcome == "denied" {
                reply(
                    stream,
                    403,
                    json!({"error":{"code":"DENIED","message":"sensitive-error-marker"}}),
                );
            } else {
                let mut signature = login.signature.clone();
                if outcome == "corrupt" {
                    *signature.last_mut().unwrap() ^= 1;
                }
                reply(
                    stream,
                    200,
                    json!({"result":{"signature_blob":B64.encode(signature)}}),
                );
            }
            let result = job.join().unwrap().unwrap();
            if outcome == "allowed" {
                assert!(result == signed);
            } else {
                assert_eq!(result, [5]);
            }
        }
        server.idle();
    }
    let oversized = Transport::Window(p.pid()).request(&[11]);
    server.list(login.list(&"x".repeat(8192)));
    assert_eq!(oversized.join().unwrap().unwrap(), [5]);
    p.stop();
    let logs: String = fs::read_dir(p.dir.join("logs"))
        .unwrap()
        .filter_map(|e| fs::read_to_string(e.unwrap().path()).ok())
        .collect();
    assert_eq!(
        logs.matches("event=sign result=success mode=unbound")
            .count(),
        2
    );
    assert_eq!(
        logs.matches("event=sign result=failure mode=unbound")
            .count(),
        4
    );
    assert_eq!(logs.matches("http_status=403 error_code=DENIED").count(), 2);
    assert_eq!(
        logs.matches("reason=signature_verification_failed").count(),
        2
    );
    for secret in [
        server.token.clone(),
        String::from_utf8(remote::USER.to_vec()).unwrap(),
        B64.encode(&login.data),
        B64.encode(&login.signature),
        "sensitive-error-marker".into(),
    ] {
        assert!(!logs.contains(&secret));
    }
}
