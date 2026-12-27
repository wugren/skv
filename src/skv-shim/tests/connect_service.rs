use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Reuse the authenticated stop path for cleanup, including during unwinding.
// All service requests below use a separate client on the actual OS endpoint.
#[allow(dead_code)]
#[path = "../src/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../src/connection.rs"]
mod connection;
#[allow(dead_code, unused_imports)]
#[path = "../src/endpoint.rs"]
mod endpoint;
#[allow(dead_code)]
#[path = "../src/instance.rs"]
mod instance;
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../src/win.rs"]
mod win;

const LIMIT: Duration = Duration::from_secs(15);
const EMPTY_LIST: &[u8] = &[12, 0, 0, 0, 0];
const FAILURE: &[u8] = &[5];

fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for shim");
        thread::sleep(Duration::from_millis(20));
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all().build().unwrap().block_on(future)
}

struct Server {
    listener: TcpListener,
    url: String,
    key: String,
}

impl Server {
    fn new(identity: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let key = format!("skv_ak_{identity:032x}_{}", "A".repeat(52));
        Self { listener, url, key }
    }

    // Each response is issued by the test so it can pause a specific request
    // across a competing command or a process replacement without timing races.
    fn receive(&self) -> TcpStream {
        let deadline = Instant::now() + LIMIT;
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "missing loopback list request");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut lines = BufReader::new((&stream).take(8192)).lines();
        assert!(lines.next().unwrap().unwrap() == "GET /api/agent/v1/keys HTTP/1.1");
        let mut authorized = false;
        for line in lines {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some((header, value)) = line.split_once(':') {
                if header.eq_ignore_ascii_case("authorization") {
                    assert!(!authorized && value.trim() == format!("Bearer {}", self.key));
                    authorized = true;
                }
            }
        }
        assert!(authorized, "missing expected test identity");
        stream
    }

    fn reply(&self, status: u16) {
        let mut stream = self.receive();
        let body = r#"{"result":{"keys":[]}}"#;
        write!(stream, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    }

    fn idle(&self) {
        assert!(matches!(self.listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "unexpected request to loopback server");
    }
}

struct Process(Child);

impl Process {
    fn finish(mut self, success: bool) -> String {
        until(|| self.0.try_wait().unwrap().is_some());
        let mut stdout = self.0.stdout.take().unwrap();
        let mut stderr = self.0.stderr.take().unwrap();
        let reader = thread::spawn(move || {
            let mut text = String::new();
            stdout.read_to_string(&mut text).unwrap();
            stderr.read_to_string(&mut text).unwrap();
            text
        });
        until(|| reader.is_finished());
        let text = reader.join().unwrap();
        assert!(!text.contains("skv_ak_"), "token appeared in process output");
        assert_eq!(self.0.wait().unwrap().success(), success);
        text
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Profile {
    root: tempfile::TempDir,
    dir: PathBuf,
    socket: String,
}

impl Profile {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        #[cfg(target_os = "macos")]
        let dir = base.join("Library/Application Support/skv-shim");
        #[cfg(not(target_os = "macos"))]
        let dir = base.join("skv-shim");
        #[cfg(unix)]
        let socket = {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
            base.join("agent.sock").to_str().unwrap().to_owned()
        };
        #[cfg(windows)]
        let socket = format!(r"\\.\pipe\skv-test-{}", base.file_name().unwrap().to_str().unwrap());
        Self { root, dir, socket }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_skv-shim"));
        for name in ["APPDATA", "HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"] {
            command.env(name, self.root.path());
        }
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    fn connect(&self, server: &Server) -> Process {
        self.connect_at(server, &self.socket, 10000)
    }

    fn connect_at(&self, server: &Server, socket: &str, timeout: u64) -> Process {
        Process(self.command()
            .args(["connect", "--server-url", &server.url, "--auth-key", &server.key,
                "--socket-path", socket, "--request-timeout-ms", &timeout.to_string()])
            .spawn().unwrap())
    }

    fn generated(&self) -> PathBuf {
        self.dir.join("config.yaml")
    }

    fn pid(&self) -> u32 {
        let record = fs::read_to_string(self.dir.join("instance.state")).unwrap();
        record.split([':', '\n']).next().unwrap().parse().unwrap()
    }

    fn launch(&self, ready: bool) -> Process {
        let mut child = Process(self.command().spawn().unwrap());
        until(|| {
            assert!(child.0.try_wait().unwrap().is_none(), "startup failed");
            instance::running(&self.dir).ok().flatten().is_some_and(|s| !s.is_empty() == ready)
        });
        assert_eq!(self.pid(), child.0.id());
        child
    }

    fn activate(&self, server: &Server) -> u32 {
        let command = self.connect(server);
        server.reply(200); // credential validation
        server.reply(200); // bound Agent's readiness probe
        assert!(command.finish(true).contains(&self.socket));
        self.list(server);
        self.pid()
    }

    fn list(&self, server: &Server) {
        let client = request(&self.socket);
        server.reply(200);
        assert_eq!(client.join().unwrap().unwrap(), EMPTY_LIST);
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if self.dir.join("instance.lock").exists() {
            let stopped = block_on(instance::stop(&self.dir));
            if !thread::panicking() {
                stopped.unwrap();
            }
        }
    }
}

fn request(socket: &str) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    let socket = socket.to_owned();
    thread::spawn(move || block_on(async {
        tokio::time::timeout(LIMIT, async {
            #[cfg(unix)]
            let mut stream = tokio::net::UnixStream::connect(socket).await?;
            #[cfg(windows)]
            let mut stream = loop {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(&socket) {
                    Ok(stream) => break stream,
                    Err(e) if e.raw_os_error() == Some(231) => {
                        // The server is preparing its next pipe after accept.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(e) => return Err(e),
                }
            };
            stream.write_all(&[0, 0, 0, 1, 11]).await?;
            let len = stream.read_u32().await?;
            assert!(len <= 5);
            let mut response = vec![0; len as usize];
            stream.read_exact(&mut response).await?;
            Ok(response)
        }).await.expect("Agent did not respond")
    }))
}

#[test]
fn integration_t006_managed_start_restart_and_persistence() {
    let profile = Profile::new();
    let first = Server::new(1);
    let second = Server::new(2);
    let original = profile.activate(&first);
    let replacement = profile.activate(&second);
    assert_ne!(original, replacement);
    first.idle();

    block_on(instance::stop(&profile.dir)).unwrap();
    let restarted = profile.launch(true);
    profile.list(&second);
    block_on(instance::stop(&profile.dir)).unwrap();
    restarted.finish(true);

    fs::remove_file(profile.generated()).unwrap();
    let waiting = profile.launch(false);
    let active = profile.activate(&first);
    assert_ne!(waiting.0.id(), active);
    waiting.finish(true);
}

#[test]
fn dv_connect_with_changed_or_missing_settings() {
    let profile = Profile::new();
    let old = Server::new(1);
    let target = Server::new(2);
    let pid = profile.activate(&old);
    let path = profile.generated();
    let saved = fs::read_to_string(&path).unwrap();
    let edited = saved.replace(&old.url, &target.url).replace(&old.key, &target.key);
    fs::write(&path, &edited).unwrap();
    // The requested connection is already on disk, but the live Agent is stale.
    let replacement = profile.activate(&target);
    assert_ne!(replacement, pid);
    assert!(fs::read_to_string(&path).unwrap() == edited);
    fs::remove_file(&path).unwrap();
    assert_ne!(profile.activate(&old), replacement);
    assert!(fs::read_to_string(&path).unwrap() == saved);
}

#[test]
fn integration_t007_rejection_outage_rollback_and_retry() {
    let profile = Profile::new();
    let good = Server::new(1);
    let other = Server::new(2);

    let denied = profile.connect(&other);
    other.reply(401);
    denied.finish(false);
    assert!(!profile.generated().exists());
    assert_eq!(instance::running(&profile.dir).unwrap().as_deref(), Some(""));

    // The first preflight succeeds but the new Agent's own request fails.
    let command = profile.connect(&other);
    other.reply(200);
    other.reply(401);
    command.finish(false);
    assert!(!profile.generated().exists());
    assert_eq!(instance::running(&profile.dir).unwrap().as_deref(), Some(""));
    let pid = profile.activate(&good);
    let saved = fs::read_to_string(profile.generated()).unwrap();

    let denied = profile.connect(&other);
    other.reply(403);
    denied.finish(false);
    let slow = profile.connect_at(&other, &profile.socket, 250);
    let held = other.receive();
    slow.finish(false);
    drop(held);
    let mut offline = Server::new(3);
    offline.url = "http://127.0.0.1:0".to_owned();
    profile.connect(&offline).finish(false);
    assert!(fs::read_to_string(profile.generated()).unwrap() == saved);
    assert_eq!(profile.pid(), pid);

    // Even after a request failure the running service must ignore manual edits.
    let disk = Server::new(3);
    let edited = saved.replace(&good.url, &disk.url).replace(&good.key, &disk.key);
    fs::write(profile.generated(), &edited).unwrap();
    let failed = request(&profile.socket);
    good.reply(401);
    assert_eq!(failed.join().unwrap().unwrap(), FAILURE);
    let disconnected = request(&profile.socket);
    drop(good.receive());
    assert_eq!(disconnected.join().unwrap().unwrap(), FAILURE);
    thread::sleep(Duration::from_millis(2200));
    profile.list(&good);
    other.idle();
    // A failed preflight must leave both the live and saved connections alone.
    let attempt = profile.connect(&other);
    other.reply(403);
    attempt.finish(false);
    assert_eq!(pid, profile.pid());
    assert!(fs::read_to_string(profile.generated()).unwrap() == edited);
    profile.list(&good);
    disk.idle();

    // After replacement, recovery must use the saved connection, not the old PID's fingerprint.
    let attempt = profile.connect(&other);
    other.reply(200);
    other.reply(401);
    assert!(attempt.finish(false).contains("could not list keys"));
    assert!(fs::read_to_string(profile.generated()).unwrap() == edited);
    profile.list(&disk);
    let pid = profile.activate(&good);

    let attempt = profile.connect(&other);
    let mut probe = other.receive();
    fs::remove_file(profile.generated()).unwrap();
    write!(probe, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{{\"result\":{{\"keys\":[]}}}}").unwrap();
    drop(probe);
    assert!(attempt.finish(false).contains("changed during connect"));
    assert_eq!(pid, profile.pid());
    assert!(!profile.generated().exists());
    profile.list(&good);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new().create_new(true).write(true).mode(0o600)
            .open(profile.generated()).unwrap();
    }
    fs::write(profile.generated(), &saved).unwrap();

    // A real second instance owns the requested endpoint. Failed replacement
    // must restore both the original file bytes and its working service.
    let occupied = Profile::new();
    let owner = occupied.activate(&other);
    let conflict = profile.connect_at(&other, &occupied.socket, 10000);
    other.reply(200);
    conflict.finish(false);
    assert!(fs::read_to_string(profile.generated()).unwrap() == saved);
    profile.list(&good);
    assert_eq!(occupied.pid(), owner);
    occupied.list(&other);
    profile.activate(&other);
}

#[test]
fn integration_t008_concurrency_and_identity_isolation() {
    let profile = Profile::new();
    let old = Server::new(1);
    let next = Server::new(2);
    let pid = profile.activate(&old);
    assert_eq!(profile.activate(&old), pid);
    let formatted = format!("# retained comment\n{}", fs::read_to_string(profile.generated()).unwrap());
    fs::write(profile.generated(), &formatted).unwrap();
    assert_eq!(profile.activate(&old), pid);
    assert!(fs::read_to_string(profile.generated()).unwrap() == formatted);

    // Explicit --config processes under the same profile are independent.
    let explicit = Profile::new();
    let stored = fs::read_to_string(profile.generated()).unwrap();
    let mut config: serde_json::Value = serde_saphyr::from_str(&stored).unwrap();
    config["socket_path"] = explicit.socket.clone().into();
    let path = profile.dir.join("explicit.yaml");
    connection::open_private(&path).unwrap()
        .write_all(&serde_json::to_vec(&config).unwrap()).unwrap();
    let mut unrelated = Process(profile.command().arg("--config").arg(path).spawn().unwrap());
    until(|| {
        assert!(unrelated.0.try_wait().unwrap().is_none());
        #[cfg(unix)]
        return std::path::Path::new(&explicit.socket).exists();
        #[cfg(windows)]
        return fs::OpenOptions::new().read(true).write(true).open(&explicit.socket).is_ok();
    });
    explicit.list(&old);

    let inflight = request(&profile.socket);
    let held = old.receive();
    let winner = profile.connect(&next);
    let mut preflight = next.receive();
    let loser = profile.connect(&old);
    assert!(loser.finish(false).contains("in progress"));
    assert_eq!(profile.pid(), pid);
    assert!(fs::read_to_string(profile.generated()).unwrap() == stored);
    old.idle();
    write!(preflight, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{{\"result\":{{\"keys\":[]}}}}").unwrap();
    drop(preflight);
    next.reply(200);
    winner.finish(true);
    assert_ne!(profile.pid(), pid);
    assert!(inflight.join().unwrap().is_err(), "old client survived replacement");
    drop(held);
    profile.list(&next);
    next.idle();
    assert!(unrelated.0.try_wait().unwrap().is_none());
    explicit.list(&old);
}
