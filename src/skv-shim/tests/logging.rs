use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TOKEN: &str =
    "skv_ak_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn key_blob(seed: u8) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut blob = Vec::new();
    push_string(&mut blob, b"ssh-ed25519");
    push_string(&mut blob, key.verifying_key().as_bytes());
    blob
}

fn signature_blob(seed: u8, data: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let signature = key.sign(data);
    let mut blob = Vec::new();
    push_string(&mut blob, b"ssh-ed25519");
    push_string(&mut blob, &signature.to_bytes());
    blob
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct MockState {
    reject_keys: AtomicBool,
    reject_sign: AtomicBool,
    reject_bind: AtomicBool,
    expired_bind: AtomicBool,
    corrupt_sign: AtomicBool,
    paths: Mutex<Vec<String>>,
}

struct MockServer {
    addr: SocketAddr,
    state: Arc<MockState>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockState {
            reject_keys: AtomicBool::new(false),
            reject_sign: AtomicBool::new(false),
            reject_bind: AtomicBool::new(false),
            expired_bind: AtomicBool::new(false),
            corrupt_sign: AtomicBool::new(false),
            paths: Mutex::new(Vec::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = state.clone();
        let thread_stop = stop.clone();
        let join = thread::spawn(move || {
            for stream in listener.incoming() {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                handle_http(&mut stream, &thread_state);
            }
        });
        Self {
            addr,
            state,
            stop,
            join: Some(join),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn request_count(&self, path: &str) -> usize {
        self.state
            .paths
            .lock()
            .unwrap()
            .iter()
            .filter(|item| item.as_str() == path)
            .count()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut temp).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&temp[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
    };
    let head = std::str::from_utf8(&buffer[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let path = lines.next()?.split_whitespace().nth(1)?.to_owned();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().ok()?;
            }
        }
    }
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut temp).ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..read]);
    }
    let body_end = (body_start + content_length).min(buffer.len());
    Some((path, buffer[body_start..body_end].to_vec()))
}

fn write_reply(stream: &mut TcpStream, status: u16, value: Value) {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Status",
    };
    let body = value.to_string();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn handle_http(stream: &mut TcpStream, state: &MockState) {
    let Some((path, body)) = read_http_request(stream) else {
        return;
    };
    state.paths.lock().unwrap().push(path.clone());
    match path.as_str() {
        "/api/agent/v1/keys" => {
            if state.reject_keys.load(Ordering::SeqCst) {
                write_reply(stream, 403, json!({"error": {"code": "AUTH_FAILED"}}));
                return;
            }
            let blob = key_blob(77);
            write_reply(
                stream,
                200,
                json!({"result": {"keys": [{
                    "key_id": "a".repeat(32),
                    "algorithm": "ssh-ed25519",
                    "public_key_blob": URL_SAFE_NO_PAD.encode(&blob),
                    "comment": "shim-comment",
                }]}}),
            );
        }
        "/api/agent/v1/bindings" => {
            if state.reject_bind.load(Ordering::SeqCst) {
                write_reply(stream, 403, json!({"error": {"code": "DENIED"}}));
                return;
            }
            let expires_at = if state.expired_bind.load(Ordering::SeqCst) {
                1
            } else {
                now_secs() + 300
            };
            write_reply(
                stream,
                200,
                json!({"result": {
                    "binding_id": URL_SAFE_NO_PAD.encode([7u8; 32]),
                    "expires_at": expires_at,
                }}),
            );
        }
        "/api/agent/v1/sign" => {
            if state.reject_sign.load(Ordering::SeqCst) {
                write_reply(stream, 403, json!({"error": {"code": "DENIED"}}));
                return;
            }
            let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let data = value
                .get("data")
                .and_then(Value::as_str)
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .unwrap_or_default();
            let seed = if state.corrupt_sign.load(Ordering::SeqCst) {
                78
            } else {
                77
            };
            let signature = signature_blob(seed, &data);
            write_reply(
                stream,
                200,
                json!({"result": {"signature_blob": URL_SAFE_NO_PAD.encode(&signature)}}),
            );
        }
        _ => write_reply(stream, 404, json!({"error": {"code": "NOT_FOUND"}})),
    }
}

struct ShimProcess {
    child: Child,
    socket: String,
    stderr_path: PathBuf,
}

impl ShimProcess {
    fn start(root: &Path, server: &MockServer) -> Self {
        Self::start_with_rust_log(root, server, None)
    }

    fn start_with_rust_log(root: &Path, server: &MockServer, rust_log: Option<&str>) -> Self {
        let socket = if cfg!(windows) {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            format!(r"\\.\pipe\skv-log-test-{}-{nonce}", std::process::id())
        } else {
            root.join("agent.sock").display().to_string()
        };
        let config = root.join("config.yaml");
        fs::write(
            &config,
            format!(
                "server_url: {}\nauth_key: {TOKEN}\nsocket_path: '{socket}'\n",
                server.url()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let stderr_path = root.join("messages");
        let mut command = Command::new(env!("CARGO_BIN_EXE_skv-shim"));
        command
            .arg("--config")
            .arg(&config)
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("APPDATA", root)
            .env("XDG_CONFIG_HOME", root)
            .env_remove("XDG_RUNTIME_DIR");
        match rust_log {
            Some(value) => {
                command.env("RUST_LOG", value);
            }
            None => {
                command.env_remove("RUST_LOG");
            }
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
            socket,
            stderr_path,
        }
    }

    fn wait_for_listening(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let output = fs::read_to_string(&self.stderr_path).unwrap_or_default();
            if output.contains("listening on") {
                return output;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("shim exited early ({status}): {output}");
            }
            assert!(Instant::now() < deadline, "shim did not start: {output}");
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn connect_agent(&self) -> AgentStream {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(stream) = AgentStream::connect(&self.socket) {
                return stream;
            }
            assert!(
                Instant::now() < deadline,
                "could not connect to {}",
                self.socket
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for ShimProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum AgentStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Pipe(fs::File),
}

impl AgentStream {
    fn connect(name: &str) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(name).map(Self::Unix)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(0)
                .open(name)
                .map(Self::Pipe)
        }
    }
}

impl Read for AgentStream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buffer),
            #[cfg(windows)]
            Self::Pipe(stream) => stream.read(buffer),
        }
    }
}

impl Write for AgentStream {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buffer),
            #[cfg(windows)]
            Self::Pipe(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
            #[cfg(windows)]
            Self::Pipe(stream) => stream.flush(),
        }
    }
}

fn agent_request(stream: &mut AgentStream, payload: &[u8]) -> Vec<u8> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).unwrap();
    let mut response = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut response).unwrap();
    response
}

fn identities_payload() -> Vec<u8> {
    vec![11]
}

fn bind_payload(host_key: &[u8], session: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut payload = vec![27];
    push_string(&mut payload, b"session-bind@openssh.com");
    push_string(&mut payload, host_key);
    push_string(&mut payload, session);
    push_string(&mut payload, signature);
    payload.push(0);
    payload
}

fn sign_payload(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut payload = vec![13];
    push_string(&mut payload, key_blob);
    push_string(&mut payload, data);
    payload.extend_from_slice(&flags.to_be_bytes());
    payload
}

fn log_directory(root: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        root.join("Library/Application Support/skv-shim/logs")
    } else {
        root.join("skv-shim/logs")
    }
}

fn logs_text(root: &Path) -> String {
    let Ok(entries) = fs::read_dir(log_directory(root)) else {
        return String::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    files.sort();
    files
        .into_iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

fn wait_for_log(root: &Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = logs_text(root);
        if text.contains(needle) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "missing log {needle:?} in: {text}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn prepare_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

#[test]
fn dv_t001_logging_lifecycle_and_failure_fallback() {
    let server = MockServer::start();
    let root = prepare_root();
    let mut shim = ShimProcess::start_with_rust_log(root.path(), &server, Some("off"));
    let stderr = shim.wait_for_listening();
    assert!(stderr.contains("skv-shim: listening on"));
    let log = wait_for_log(root.path(), "event=agent result=listening endpoint=");
    assert!(log.contains(&shim.socket));
    let directory = log_directory(root.path());
    assert!(directory.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    drop(shim);

    let blocked = prepare_root();
    let base = if cfg!(target_os = "macos") {
        blocked.path().join("Library/Application Support/skv-shim")
    } else {
        blocked.path().join("skv-shim")
    };
    fs::create_dir_all(&base).unwrap();
    fs::write(base.join("logs"), b"not a directory").unwrap();
    let mut shim = ShimProcess::start(blocked.path(), &server);
    let stderr = shim.wait_for_listening();
    assert!(stderr.contains("skv-shim: listening on"));
    let mut stream = shim.connect_agent();
    let blob = key_blob(77);
    let response = agent_request(&mut stream, &sign_payload(&blob, b"fallback-sign-data", 0));
    assert_eq!(response.first(), Some(&14));
}

#[test]
fn dv_t002_004_sign_logs_and_privacy() {
    let server = MockServer::start();
    let root = prepare_root();
    let mut shim = ShimProcess::start_with_rust_log(root.path(), &server, Some("debug"));
    shim.wait_for_listening();
    wait_for_log(root.path(), "event=agent result=listening");

    let blob = key_blob(77);
    let expected_fingerprint = fingerprint(&blob);
    let host_marker = b"HOST-SECRET-MARKER";
    let session_marker = b"SESSION-SECRET-MARKER";
    let auth_signature_marker = b"SIGNATURE-AUTH-MARKER";
    let data_marker = b"TOP-SECRET-SIGNED-DATA";
    let expected_signature = URL_SAFE_NO_PAD.encode(signature_blob(77, data_marker));

    let mut stream = shim.connect_agent();
    let identities = agent_request(&mut stream, &identities_payload());
    assert_eq!(identities.first(), Some(&12));
    wait_for_log(root.path(), "event=identities result=success count=1");

    let bound = agent_request(
        &mut stream,
        &bind_payload(host_marker, session_marker, auth_signature_marker),
    );
    assert_eq!(bound, vec![6]);
    wait_for_log(
        root.path(),
        "event=session_bind result=success forwarding=false",
    );

    let signed = agent_request(&mut stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(signed.first(), Some(&14));
    let log = wait_for_log(root.path(), "event=sign result=success mode=bound");
    assert!(log.contains("algorithm=ssh-ed25519"), "{log}");
    assert!(
        log.contains(&format!("fingerprint={expected_fingerprint}")),
        "{log}"
    );
    assert!(log.contains(&format!("key_id={}", "a".repeat(32))), "{log}");
    assert!(log.contains("comment=shim-comment"), "{log}");
    assert!(log.contains("flags=0"), "{log}");

    let invalid = agent_request(&mut stream, &sign_payload(&blob, data_marker, 1));
    assert_eq!(invalid, vec![5]);
    wait_for_log(root.path(), "reason=invalid_sign_flags");

    server.state.reject_sign.store(true, Ordering::SeqCst);
    let rejected = agent_request(&mut stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(rejected, vec![5]);
    wait_for_log(
        root.path(),
        "event=sign result=failure mode=bound key=algorithm=ssh-ed25519",
    );
    wait_for_log(
        root.path(),
        "reason=server_rejected http_status=403 error_code=DENIED",
    );
    server.state.reject_sign.store(false, Ordering::SeqCst);

    server.state.corrupt_sign.store(true, Ordering::SeqCst);
    let corrupt = agent_request(&mut stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(corrupt, vec![5]);
    wait_for_log(root.path(), "reason=signature_verification_failed");
    server.state.corrupt_sign.store(false, Ordering::SeqCst);

    let mut unbound_stream = shim.connect_agent();
    let unbound = agent_request(&mut unbound_stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(unbound.first(), Some(&14));
    wait_for_log(root.path(), "event=sign result=success mode=unbound");

    server.state.reject_bind.store(true, Ordering::SeqCst);
    let rejected_bind = agent_request(
        &mut unbound_stream,
        &bind_payload(host_marker, session_marker, auth_signature_marker),
    );
    assert_eq!(rejected_bind, vec![5]);
    wait_for_log(
        root.path(),
        "event=session_bind result=failure forwarding=false",
    );
    let no_binding = agent_request(&mut unbound_stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(no_binding, vec![5]);
    wait_for_log(root.path(), "reason=no_active_binding");
    server.state.reject_bind.store(false, Ordering::SeqCst);

    server.state.expired_bind.store(true, Ordering::SeqCst);
    let expired_bind = agent_request(
        &mut unbound_stream,
        &bind_payload(host_marker, session_marker, auth_signature_marker),
    );
    assert_eq!(expired_bind, vec![6]);
    let expired_sign = agent_request(&mut unbound_stream, &sign_payload(&blob, data_marker, 0));
    assert_eq!(expired_sign, vec![5]);
    wait_for_log(root.path(), "reason=binding_expired");

    let log = logs_text(root.path());
    assert!(!log.contains(TOKEN), "token leaked: {log}");
    assert!(
        !log.contains("TOP-SECRET-SIGNED-DATA"),
        "data leaked: {log}"
    );
    assert!(!log.contains(&URL_SAFE_NO_PAD.encode(data_marker)));
    assert!(
        !log.contains(&expected_signature),
        "signature leaked: {log}"
    );
    for marker in [
        host_marker.as_slice(),
        session_marker.as_slice(),
        auth_signature_marker.as_slice(),
    ] {
        let text = String::from_utf8_lossy(marker);
        assert!(!log.contains(text.as_ref()), "binding marker leaked: {log}");
        assert!(!log.contains(&URL_SAFE_NO_PAD.encode(marker)));
    }
    for line in log.lines().filter(|line| !line.trim().is_empty()) {
        assert!(
            line.contains("[skv_shim:"),
            "unexpected logger target: {line}"
        );
    }
    assert!(server.request_count("/api/agent/v1/sign") >= 4);
}

#[test]
fn dv_t003_identities_and_bind_logs() {
    let server = MockServer::start();
    server.state.reject_keys.store(true, Ordering::SeqCst);
    let root = prepare_root();
    let mut shim = ShimProcess::start(root.path(), &server);
    shim.wait_for_listening();
    wait_for_log(root.path(), "event=agent result=listening");

    let host_marker = b"HOST-SECRET-MARKER";
    let session_marker = b"SESSION-SECRET-MARKER";
    let auth_signature_marker = b"SIGNATURE-AUTH-MARKER";
    let mut stream = shim.connect_agent();
    let failed = agent_request(&mut stream, &identities_payload());
    assert_eq!(failed, vec![5]);
    wait_for_log(
        root.path(),
        "event=identities result=failure reason=server_rejected http_status=403 error_code=AUTH_FAILED",
    );

    server.state.reject_keys.store(false, Ordering::SeqCst);
    let listed = agent_request(&mut stream, &identities_payload());
    assert_eq!(listed.first(), Some(&12));
    wait_for_log(root.path(), "event=identities result=success count=1");

    server.state.reject_bind.store(true, Ordering::SeqCst);
    let failed_bind = agent_request(
        &mut stream,
        &bind_payload(host_marker, session_marker, auth_signature_marker),
    );
    assert_eq!(failed_bind, vec![5]);
    let log = wait_for_log(root.path(), "event=session_bind result=failure");
    assert!(log.contains("forwarding=false"), "{log}");
    assert!(
        log.contains("reason=server_rejected http_status=403 error_code=DENIED"),
        "{log}"
    );

    server.state.reject_bind.store(false, Ordering::SeqCst);
    let bound = agent_request(
        &mut stream,
        &bind_payload(host_marker, session_marker, auth_signature_marker),
    );
    assert_eq!(bound, vec![6]);
    wait_for_log(
        root.path(),
        "event=session_bind result=success forwarding=false",
    );

    let log = logs_text(root.path());
    for marker in [
        host_marker.as_slice(),
        session_marker.as_slice(),
        auth_signature_marker.as_slice(),
    ] {
        let text = String::from_utf8_lossy(marker);
        assert!(!log.contains(text.as_ref()), "binding marker leaked: {log}");
        assert!(!log.contains(&URL_SAFE_NO_PAD.encode(marker)));
    }
    assert!(!log.contains(TOKEN));
}
