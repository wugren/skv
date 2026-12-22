use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;
use zeroize::Zeroizing;

use crate::agent;
use crate::client::{AgentClient, ClientError};
use crate::config::{self, ShimConfig};
use crate::endpoint;
use crate::protocol::{self, AgentRequest, DecodeError};

fn valid_token() -> String {
    format!("skv_ak_{}_{}", "a".repeat(32), "A".repeat(52))
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.as_bytes()).unwrap()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn config_for(url: &str) -> ShimConfig {
    ShimConfig {
        server_url: Url::parse(url).unwrap(),
        auth_key: Zeroizing::new(valid_token()),
        socket_path: None,
        connect_timeout_ms: 2_000,
        request_timeout_ms: 5_000,
    }
}

fn push_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[derive(Clone)]
struct MockRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockRequest {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

enum MockReply {
    Json(u16, Value),
    Raw {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Close,
}

struct MockServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<MockRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    async fn start(
        handler: impl Fn(&MockRequest) -> MockReply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let task_requests = requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let requests = task_requests.clone();
                tokio::spawn(async move {
                    let Some(request) = read_http_request(&mut stream).await else {
                        return;
                    };
                    requests.lock().unwrap().push(request.clone());
                    let reply = handler(&request);
                    let _ = write_reply(&mut stream, reply).await;
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests(&self) -> Vec<MockRequest> {
        self.requests.lock().unwrap().clone()
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<MockRequest> {
    let mut buffer = Vec::new();
    let mut temp = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut temp).await.ok()?;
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
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_owned();
    let path = request_line.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut temp).await.ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..read]);
    }
    let body_end = (body_start + content_length).min(buffer.len());
    Some(MockRequest {
        method,
        path,
        headers,
        body: buffer[body_start..body_end].to_vec(),
    })
}

async fn write_reply(stream: &mut TcpStream, reply: MockReply) -> std::io::Result<()> {
    let (status, headers, body) = match reply {
        MockReply::Close => return Ok(()),
        MockReply::Json(status, value) => (
            status,
            vec![("Content-Type".to_owned(), "application/json".to_owned())],
            value.to_string().into_bytes(),
        ),
        MockReply::Raw {
            status,
            headers,
            body,
        } => (status, headers, body),
    };
    let reason = match status {
        200 => "OK",
        302 => "Found",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut response = format!("HTTP/1.1 {status} {reason}\r\n");
    let mut has_length = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_length {
        response.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    response.push_str("Connection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

fn ed_key(seed: u8) -> (Ed25519SigningKey, Vec<u8>) {
    let key = Ed25519SigningKey::from_bytes(&[seed; 32]);
    let mut blob = Vec::new();
    push_string(&mut blob, b"ssh-ed25519");
    push_string(&mut blob, key.verifying_key().as_bytes());
    (key, blob)
}

fn ed_signature_blob(seed: u8, data: &[u8]) -> Vec<u8> {
    let key = Ed25519SigningKey::from_bytes(&[seed; 32]);
    let signature = key.sign(data);
    let mut blob = Vec::new();
    push_string(&mut blob, b"ssh-ed25519");
    push_string(&mut blob, &signature.to_bytes());
    blob
}

#[tokio::test]
async fn unit_t001_frames_and_requests() {
    use tokio::io::duplex;

    let (mut writer, mut reader) = duplex(512 * 1024);
    let payload = vec![11u8];
    let framed = {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    };
    // Split length prefix and payload across several writes.
    writer.write_all(&framed[..2]).await.unwrap();
    writer.flush().await.unwrap();
    writer.write_all(&framed[2..5]).await.unwrap();
    writer.write_all(&framed[5..]).await.unwrap();
    assert_eq!(protocol::read_frame(&mut reader).await.unwrap(), Some(payload.clone()));

    // Coalesced frames.
    let first = [1u8, 2, 3];
    let second = [4u8];
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&(first.len() as u32).to_be_bytes());
    coalesced.extend_from_slice(&first);
    coalesced.extend_from_slice(&(second.len() as u32).to_be_bytes());
    coalesced.extend_from_slice(&second);
    writer.write_all(&coalesced).await.unwrap();
    assert_eq!(protocol::read_frame(&mut reader).await.unwrap(), Some(first.to_vec()));
    assert_eq!(protocol::read_frame(&mut reader).await.unwrap(), Some(second.to_vec()));

    // Length boundaries: 0 and MAX+1 are invalid; 1 and MAX are accepted.
    for invalid in [0u32, (protocol::MAX_FRAME as u32) + 1] {
        let (mut writer, mut reader) = duplex(16);
        writer.write_all(&invalid.to_be_bytes()).await.unwrap();
        let error = protocol::read_frame(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
    {
        let (mut writer, mut reader) = duplex(protocol::MAX_FRAME + 16);
        let writer_task = tokio::spawn(async move {
            let max_payload = vec![9u8; protocol::MAX_FRAME];
            writer
                .write_all(&(max_payload.len() as u32).to_be_bytes())
                .await
                .unwrap();
            writer.write_all(&max_payload).await.unwrap();
            writer.flush().await.unwrap();
        });
        let frame = protocol::read_frame(&mut reader).await.unwrap().unwrap();
        assert_eq!(frame.len(), protocol::MAX_FRAME);
        writer_task.await.unwrap();
    }
    {
        let (mut writer, mut reader) = duplex(16);
        writer.write_all(&1u32.to_be_bytes()).await.unwrap();
        writer.write_all(&[protocol::SSH_AGENT_FAILURE]).await.unwrap();
        assert_eq!(
            protocol::read_frame(&mut reader).await.unwrap(),
            Some(vec![protocol::SSH_AGENT_FAILURE])
        );
    }

    // Valid requests.
    assert_eq!(
        protocol::decode_request(&[protocol::SSH_AGENTC_REQUEST_IDENTITIES]),
        Ok(AgentRequest::RequestIdentities)
    );
    let mut sign = vec![protocol::SSH_AGENTC_SIGN_REQUEST];
    push_string(&mut sign, b"key");
    push_string(&mut sign, b"data");
    sign.extend_from_slice(&7u32.to_be_bytes());
    assert_eq!(
        protocol::decode_request(&sign),
        Ok(AgentRequest::Sign {
            key_blob: b"key".to_vec(),
            data: b"data".to_vec(),
            flags: 7
        })
    );
    let mut bind = vec![protocol::SSH_AGENTC_EXTENSION];
    push_string(&mut bind, protocol::EXTENSION_SESSION_BIND);
    push_string(&mut bind, b"host");
    push_string(&mut bind, b"session");
    push_string(&mut bind, b"signature");
    bind.push(0);
    assert_eq!(
        protocol::decode_request(&bind),
        Ok(AgentRequest::SessionBind {
            host_key: b"host".to_vec(),
            session_id: b"session".to_vec(),
            signature: b"signature".to_vec(),
            is_forwarding: false,
        })
    );
    // Unsupported management/forwarding requests fail without side effects.
    for message_type in [17u8, 18, 19, 20, 21, 22, 23, 25, 26, 1] {
        assert_eq!(
            protocol::decode_request(&[message_type]),
            Err(DecodeError::Unsupported)
        );
    }
    let mut unknown_extension = vec![protocol::SSH_AGENTC_EXTENSION];
    push_string(&mut unknown_extension, b"restrict-destination-v00@openssh.com");
    assert_eq!(
        protocol::decode_request(&unknown_extension),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        protocol::decode_request(&[protocol::SSH_AGENTC_SIGN_REQUEST, 0, 0]),
        Err(DecodeError::Malformed)
    );
    assert_eq!(protocol::decode_request(&[]), Err(DecodeError::Malformed));
    let mut bad_bool = bind.clone();
    *bad_bool.last_mut().unwrap() = 2;
    assert_eq!(protocol::decode_request(&bad_bool), Err(DecodeError::Malformed));
}

#[test]
fn dv_t016_config_validation_and_permissions() {
    let token = valid_token();
    let minimal = format!("server_url: https://skv.example.invalid\nauth_key: \"{token}\"\n");
    let parsed = config::parse(minimal.as_bytes()).unwrap();
    assert_eq!(parsed.server_url.as_str(), "https://skv.example.invalid/");
    assert_eq!(&*parsed.auth_key, &token);
    assert!(parsed.socket_path.is_none());
    assert_eq!(parsed.connect_timeout_ms, 5_000);
    assert_eq!(parsed.request_timeout_ms, 15_000);
    let full = format!(
        "server_url: http://127.0.0.1:8080/base/\nauth_key: {token}\nsocket_path: /tmp/agent.sock\nconnect_timeout_ms: 100\nrequest_timeout_ms: 200\n"
    );
    let parsed = config::parse(full.as_bytes()).unwrap();
    assert_eq!(parsed.connect_timeout_ms, 100);
    assert_eq!(parsed.request_timeout_ms, 200);
    assert_eq!(parsed.socket_path, Some(PathBuf::from("/tmp/agent.sock")));

    let prefixed = format!("Bearer {token}");
    let bad_key_cases = [
        format!("server_url: https://x.invalid\nauth_key: {prefixed}\n"),
        format!("server_url: https://x.invalid\nauth_key: \"{}\"\n", format!("{token} ")),
        format!("server_url: https://x.invalid\nauth_key: \"{}\"\n", format!("{token}\n")),
        format!("server_url: https://x.invalid\nauth_key: \"{}\"\n", token.to_ascii_uppercase()),
        "server_url: https://x.invalid\nauth_key: 42\n".to_string(),
        "server_url: https://x.invalid\nauth_key: \"\"\n".to_string(),
        "server_url: https://x.invalid\n".to_string(),
        format!("auth_key: {token}\n"),
        "server_url: http://example.invalid\nauth_key: placeholder\n".to_string(),
        "server_url: ftp://example.invalid\nauth_key: placeholder\n".to_string(),
        format!("server_url: https://x.invalid\nauth_key: {token}\nunknown: 1\n"),
        format!("server_url: https://x.invalid\nauth_key: {token}\nconnect_timeout_ms: 0\n"),
        format!("server_url: https://x.invalid\nauth_key: {token}\nrequest_timeout_ms: 999999999\n"),
        format!("server_url: https://x.invalid\nauth_key: {token}\nsocket_path: 5\n"),
        format!("server_url: https://user:pass@x.invalid\nauth_key: {token}\n"),
        format!("server_url: https://x.invalid?a=1\nauth_key: {token}\n"),
        format!("- {token}\n"),
    ];
    for case in bad_key_cases {
        let error = config::parse(case.as_bytes()).unwrap_err().to_string();
        assert!(!error.contains(&token), "error leaked token: {error}");
        assert!(
            !error.contains(&format!("Bearer {token}")),
            "error leaked header: {error}"
        );
    }
    for (text, needle) in [
        (format!("server_url: https://x.invalid\nauth_key: \"{token} \"\n"), "auth_key"),
        ("server_url: https://x.invalid\nauth_key: 42\n".to_string(), "auth_key"),
        ("server_url: http://example.invalid\nauth_key: placeholder\n".to_string(), "server_url"),
        (format!("server_url: https://x.invalid\nauth_key: {token}\nconnect_timeout_ms: 0\n"), "connect_timeout_ms"),
    ] {
        let error = config::parse(text.as_bytes()).unwrap_err().to_string();
        assert!(error.contains(needle), "missing field name {needle}: {error}");
    }

    let example = include_str!("../config.example.yaml").replace(
        "\"<服务端签发的客户端授权key>\"",
        &format!("\"{token}\""),
    );
    let parsed_example = config::parse(example.as_bytes()).unwrap();
    assert_eq!(parsed_example.connect_timeout_ms, 5_000);
    assert_eq!(parsed_example.request_timeout_ms, 15_000);
    assert!(parsed_example.socket_path.is_none());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, minimal.as_bytes()).unwrap();
    #[cfg(windows)]
    {
        // The default inherited Windows ACL includes non-user principals and is accepted.
        assert!(config::load_from(&path).is_ok());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(config::load_from(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(config::load_from(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(config::load_from(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(config::load_from(&path).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(config::load_from(&path).is_ok());
    }
}

#[cfg(windows)]
#[tokio::test]
async fn dv_t002_endpoint_concurrency_conflicts_and_cleanup() {
    use tokio::net::windows::named_pipe::ClientOptions;

    let unique = format!(
        r"\\.\pipe\skv-agent-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut config = config_for("https://skv.example.invalid");
    config.socket_path = Some(PathBuf::from(&unique));
    let endpoint = endpoint::bind(&config).unwrap();
    assert_eq!(endpoint.description(), unique);
    assert!(endpoint::bind(&config).is_err());
    let mut invalid = config_for("https://skv.example.invalid");
    invalid.socket_path = Some(PathBuf::from(r"C:\not-a-pipe\agent.sock"));
    assert!(endpoint::bind(&invalid).is_err());
    let acl_name = format!("{unique}-acl");
    let private_pipe = crate::win::create_private_pipe(&acl_name, true).unwrap();
    assert_pipe_private_acl(&private_pipe);
    assert!(crate::win::create_private_pipe(&acl_name, true).is_err());
    drop(private_pipe);

    let mut clients = Vec::new();
    for index in 0..4u8 {
        let name = unique.clone();
        clients.push(tokio::spawn(async move {
            let mut stream = None;
            for _ in 0..100 {
                match ClientOptions::new().open(&name) {
                    Ok(candidate) => {
                        stream = Some(candidate);
                        break;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
            let mut stream = stream.expect("pipe client could not connect");
            stream.write_all(&[index]).await.unwrap();
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply).await.unwrap();
            reply[0]
        }));
    }
    for _ in 0..4 {
        let mut stream = endpoint.accept().await.unwrap();
        tokio::spawn(async move {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
        });
    }
    let mut replies = Vec::new();
    for client in clients {
        replies.push(client.await.unwrap());
    }
    replies.sort();
    assert_eq!(replies, vec![0, 1, 2, 3]);
    drop(endpoint);
    let rebound = endpoint::bind(&config).unwrap();
    drop(rebound);
}

#[cfg(unix)]
#[tokio::test]
async fn dv_t002_endpoint_concurrency_conflicts_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixStream;

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("agent.sock");
    let mut config = config_for("https://skv.example.invalid");
    config.socket_path = Some(socket.clone());
    let endpoint = endpoint::bind(&config).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(endpoint::bind(&config).is_err());
    let mut relative = config_for("https://skv.example.invalid");
    relative.socket_path = Some(PathBuf::from("relative.sock"));
    assert!(endpoint::bind(&relative).is_err());
    let unsafe_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(unsafe_dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut unsafe_config = config_for("https://skv.example.invalid");
    unsafe_config.socket_path = Some(unsafe_dir.path().join("agent.sock"));
    assert!(endpoint::bind(&unsafe_config).is_err());

    let mut clients = Vec::new();
    for index in 0..2u8 {
        let path = socket.clone();
        clients.push(tokio::spawn(async move {
            let mut stream = UnixStream::connect(path).await.unwrap();
            stream.write_all(&[index]).await.unwrap();
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply).await.unwrap();
            reply[0]
        }));
    }
    for _ in 0..2 {
        let mut stream = endpoint.accept().await.unwrap();
        tokio::spawn(async move {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
        });
    }
    let mut replies = Vec::new();
    for client in clients {
        replies.push(client.await.unwrap());
    }
    replies.sort();
    assert_eq!(replies, vec![0, 1]);
    drop(endpoint);
    assert!(!socket.exists());
}

#[tokio::test]
async fn integration_t003_shim_single_bearer() {
    let key_blob = ed_key(77).1;
    let key_id = "a".repeat(32);
    let key_blob_for_response = key_blob.clone();
    let server = MockServer::start(move |_| {
        MockReply::Json(
            200,
            json!({"result": {"keys": [{
                "key_id": key_id,
                "algorithm": "ssh-ed25519",
                "public_key_blob": b64(&key_blob_for_response),
                "comment": "shim",
            }]}}),
        )
    })
    .await;
    let client = AgentClient::new(&config_for(&server.url("/"))).unwrap();
    let keys = client.list_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_blob, key_blob);
    assert_eq!(keys[0].comment, "shim");
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/api/agent/v1/keys");
    assert_eq!(
        request.header_values("authorization"),
        vec![format!("Bearer {}", valid_token()).as_str()]
    );
    assert!(request.header_values("auth").is_empty());
    assert!(request
        .headers
        .iter()
        .any(|(name, value)| name == "accept" && value == "application/json"));
}

#[tokio::test]
async fn integration_t006_transport_guard() {
    // Redirects are returned as errors and never followed to another address.
    let target = MockServer::start(|_| MockReply::Json(200, json!({"result": {"keys": []}}))).await;
    let location = target.url("/redirect-target");
    let redirect = MockServer::start(move |_| MockReply::Raw {
        status: 302,
        headers: vec![("Location".to_owned(), location.clone())],
        body: Vec::new(),
    })
    .await;
    let client = AgentClient::new(&config_for(&redirect.url("/"))).unwrap();
    assert_eq!(
        client.list_keys().await.unwrap_err(),
        ClientError::Http { status: 302, code: None }
    );
    assert_eq!(redirect.requests().len(), 1);
    assert!(target.requests().is_empty());

    // Lost response is a transport failure and is not retried.
    let loss = MockServer::start(|_| MockReply::Close).await;
    let client = AgentClient::new(&config_for(&loss.url("/"))).unwrap();
    assert_eq!(client.list_keys().await.unwrap_err(), ClientError::Transport);
    assert_eq!(loss.requests().len(), 1);

    // Oversized response is rejected before parsing.
    let oversize = MockServer::start(|_| MockReply::Raw {
        status: 200,
        headers: vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Content-Length".to_owned(), "1048577".to_owned()),
        ],
        body: Vec::new(),
    })
    .await;
    let client = AgentClient::new(&config_for(&oversize.url("/"))).unwrap();
    assert_eq!(
        client.list_keys().await.unwrap_err(),
        ClientError::ResponseTooLarge
    );

    // Plain TCP cannot satisfy TLS verification.
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let client = AgentClient::new(&config_for(&format!("https://{addr}"))).unwrap();
    let error = client.list_keys().await.unwrap_err();
    assert!(matches!(error, ClientError::Transport), "unexpected: {error:?}");
    tls_task.abort();
}

#[tokio::test]
async fn integration_t006_binding_isolation_and_signature_verification() {
    let token = valid_token();
    let (_, key_blob) = ed_key(77);
    let corrupt = Arc::new(AtomicBool::new(false));
    let corrupt_handler = corrupt.clone();
    let key_blob_handler = key_blob.clone();
    let server = MockServer::start(move |request| match request.path.as_str() {
        "/api/agent/v1/keys" => MockReply::Json(
            200,
            json!({"result": {"keys": [{
                "key_id": "a".repeat(32),
                "algorithm": "ssh-ed25519",
                "public_key_blob": b64(&key_blob_handler),
                "comment": "shim",
            }]}}),
        ),
        "/api/agent/v1/bindings" => MockReply::Json(
            200,
            json!({"result": {
                "binding_id": b64(&[7u8; 32]),
                "expires_at": now_secs() + 300,
            }}),
        ),
        "/api/agent/v1/sign" => {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let data = decode_b64(body["data"].as_str().unwrap());
            let seed = if corrupt_handler.load(Ordering::SeqCst) { 78 } else { 77 };
            let signature = ed_signature_blob(seed, &data);
            MockReply::Json(
                200,
                json!({"result": {"signature_blob": b64(&signature)}}),
            )
        }
        _ => MockReply::Json(404, json!({"error": {"code": "DENIED"}})),
    })
    .await;
    let client = Arc::new(AgentClient::new(&config_for(&server.url("/"))).unwrap());
    let sign_count = |path: &str| {
        server
            .requests()
            .iter()
            .filter(|request| request.path == path)
            .count()
    };
    let last_sign_body = || -> Value {
        let request = server
            .requests()
            .into_iter()
            .rev()
            .find(|request| request.path == "/api/agent/v1/sign")
            .unwrap();
        serde_json::from_slice(&request.body).unwrap()
    };

    let (mut local_one, agent_one) = tokio::io::duplex(1024 * 1024);
    let task_one = tokio::spawn(agent::handle_connection(agent_one, client.clone()));

    let identities = roundtrip(&mut local_one, &[protocol::SSH_AGENTC_REQUEST_IDENTITIES]).await;
    assert_eq!(identities[0], protocol::SSH_AGENT_IDENTITIES_ANSWER);
    let mut cursor = TestCursor::new(&identities[1..]);
    assert_eq!(cursor.u32().unwrap(), 1);
    assert_eq!(cursor.string().unwrap(), key_blob.as_slice());
    assert_eq!(cursor.string().unwrap(), b"shim");
    assert!(cursor.finish());

    // A connection that never attempts session-bind uses the unbound sign path.
    let data_one = b"login-data-one";
    let sign_one = make_sign_payload(&key_blob, data_one, 0);
    let signed = roundtrip(&mut local_one, &sign_one).await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    let mut cursor = TestCursor::new(&signed[1..]);
    let signature = cursor.string().unwrap();
    assert!(cursor.finish());
    assert!(protocol::verify_signature(&key_blob, data_one, signature, 0));
    assert_eq!(sign_count("/api/agent/v1/sign"), 1);
    assert!(last_sign_body().get("binding_id").is_none());

    let bind = make_bind_payload(&key_blob, b"session-one", b"signature");
    assert_eq!(roundtrip(&mut local_one, &bind).await, vec![protocol::SSH_AGENT_SUCCESS]);
    assert_eq!(sign_count("/api/agent/v1/bindings"), 1);
    assert_eq!(roundtrip(&mut local_one, &bind).await, vec![protocol::SSH_AGENT_FAILURE]);

    let signed = roundtrip(&mut local_one, &sign_one).await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    let mut cursor = TestCursor::new(&signed[1..]);
    let signature = cursor.string().unwrap();
    assert!(cursor.finish());
    assert!(protocol::verify_signature(&key_blob, data_one, signature, 0));
    assert_eq!(sign_count("/api/agent/v1/sign"), 2);
    assert_eq!(last_sign_body()["binding_id"], b64(&[7u8; 32]));

    assert_eq!(
        roundtrip(&mut local_one, &make_sign_payload(&key_blob, data_one, 1)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    assert_eq!(sign_count("/api/agent/v1/sign"), 2);

    corrupt.store(true, Ordering::SeqCst);
    let data_two = b"login-data-two";
    assert_eq!(
        roundtrip(&mut local_one, &make_sign_payload(&key_blob, data_two, 0)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    assert_eq!(sign_count("/api/agent/v1/sign"), 3);

    corrupt.store(false, Ordering::SeqCst);
    let data_three = b"login-data-three";
    let signed = roundtrip(
        &mut local_one,
        &make_sign_payload(&key_blob, data_three, 0),
    )
    .await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    let mut cursor = TestCursor::new(&signed[1..]);
    let signature = cursor.string().unwrap();
    assert!(protocol::verify_signature(&key_blob, data_three, signature, 0));

    drop(local_one);
    let _ = task_one.await;

    // A new local connection starts without a binding and can use unbound signing.
    let (mut local_two, agent_two) = tokio::io::duplex(1024 * 1024);
    let task_two = tokio::spawn(agent::handle_connection(agent_two, client.clone()));
    let data_four = b"login-data-four";
    let signed = roundtrip(
        &mut local_two,
        &make_sign_payload(&key_blob, data_four, 0),
    )
    .await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    assert!(last_sign_body().get("binding_id").is_none());
    assert_eq!(
        roundtrip(
            &mut local_two,
            &make_bind_payload(&key_blob, b"session-two", b"signature"),
        )
        .await,
        vec![protocol::SSH_AGENT_SUCCESS]
    );
    let signed = roundtrip(
        &mut local_two,
        &make_sign_payload(&key_blob, data_four, 0),
    )
    .await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    assert_eq!(last_sign_body()["binding_id"], b64(&[7u8; 32]));
    drop(local_two);
    let _ = task_two.await;

    let requests = server.requests();
    assert!(!requests.is_empty());
    for request in requests {
        assert_eq!(
            request.header_values("authorization"),
            vec![format!("Bearer {token}").as_str()]
        );
        assert!(request.header_values("auth").is_empty());
    }
}

#[tokio::test]
async fn unit_t017_unbound_signing_and_no_downgrade() {
    let (_, key_blob) = ed_key(77);
    let reject_sign = Arc::new(AtomicBool::new(false));
    let reject_handler = reject_sign.clone();
    let corrupt_sign = Arc::new(AtomicBool::new(false));
    let corrupt_handler = corrupt_sign.clone();
    let key_blob_handler = key_blob.clone();
    let server = MockServer::start(move |request| match request.path.as_str() {
        "/api/agent/v1/keys" => MockReply::Json(
            200,
            json!({"result": {"keys": [{
                "key_id": "a".repeat(32),
                "algorithm": "ssh-ed25519",
                "public_key_blob": b64(&key_blob_handler),
                "comment": "shim",
            }]}}),
        ),
        "/api/agent/v1/bindings" => {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let session = decode_b64(body["ssh_session_id"].as_str().unwrap());
            if session == b"reject" {
                MockReply::Json(403, json!({"error": {"code": "DENIED"}}))
            } else {
                let expires_at = if session == b"expired" {
                    now_secs().saturating_sub(1)
                } else {
                    now_secs() + 300
                };
                MockReply::Json(
                    200,
                    json!({"result": {
                        "binding_id": b64(&[7u8; 32]),
                        "expires_at": expires_at,
                    }}),
                )
            }
        }
        "/api/agent/v1/sign" => {
            if reject_handler.load(Ordering::SeqCst) {
                return MockReply::Json(403, json!({"error": {"code": "DENIED"}}));
            }
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let data = decode_b64(body["data"].as_str().unwrap());
            let seed = if corrupt_handler.load(Ordering::SeqCst) { 78 } else { 77 };
            let signature = ed_signature_blob(seed, &data);
            MockReply::Json(
                200,
                json!({"result": {"signature_blob": b64(&signature)}}),
            )
        }
        _ => MockReply::Json(404, json!({"error": {"code": "DENIED"}})),
    })
    .await;
    let client = Arc::new(AgentClient::new(&config_for(&server.url("/"))).unwrap());
    let sign_count = || {
        server
            .requests()
            .iter()
            .filter(|request| request.path == "/api/agent/v1/sign")
            .count()
    };
    let last_sign_body = || -> Value {
        let request = server
            .requests()
            .into_iter()
            .rev()
            .find(|request| request.path == "/api/agent/v1/sign")
            .unwrap();
        serde_json::from_slice(&request.body).unwrap()
    };

    // Unbound signing succeeds, HTTP failures return agent failure, and a connection
    // that never attempted binding may retry signing.
    let (mut local, agent_stream) = tokio::io::duplex(1024 * 1024);
    let task = tokio::spawn(agent::handle_connection(agent_stream, client.clone()));
    let data = b"unbound-data";
    let signed = roundtrip(&mut local, &make_sign_payload(&key_blob, data, 0)).await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    let mut cursor = TestCursor::new(&signed[1..]);
    let signature = cursor.string().unwrap();
    assert!(cursor.finish());
    assert!(protocol::verify_signature(&key_blob, data, signature, 0));
    assert!(last_sign_body().get("binding_id").is_none());

    reject_sign.store(true, Ordering::SeqCst);
    assert_eq!(
        roundtrip(&mut local, &make_sign_payload(&key_blob, b"rejected-data", 0)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    reject_sign.store(false, Ordering::SeqCst);
    let signed = roundtrip(&mut local, &make_sign_payload(&key_blob, b"after-failure", 0)).await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    corrupt_sign.store(true, Ordering::SeqCst);
    assert_eq!(
        roundtrip(&mut local, &make_sign_payload(&key_blob, b"corrupt-signature", 0)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    corrupt_sign.store(false, Ordering::SeqCst);
    let calls_before_flags = sign_count();
    assert_eq!(
        roundtrip(&mut local, &make_sign_payload(&key_blob, b"flags-data", 1)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    assert_eq!(sign_count(), calls_before_flags);
    drop(local);
    let _ = task.await;

    // A rejected bind attempt permanently disables unbound signing on that connection;
    // a later successful bind restores bound signing.
    let (mut local, agent_stream) = tokio::io::duplex(1024 * 1024);
    let task = tokio::spawn(agent::handle_connection(agent_stream, client.clone()));
    assert_eq!(
        roundtrip(&mut local, &make_bind_payload(&key_blob, b"reject", b"signature")).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    let calls_before = sign_count();
    assert_eq!(
        roundtrip(&mut local, &make_sign_payload(&key_blob, b"no-downgrade", 0)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    assert_eq!(sign_count(), calls_before);
    assert_eq!(
        roundtrip(&mut local, &make_bind_payload(&key_blob, b"good", b"signature")).await,
        vec![protocol::SSH_AGENT_SUCCESS]
    );
    let signed = roundtrip(&mut local, &make_sign_payload(&key_blob, b"bound-data", 0)).await;
    assert_eq!(signed[0], protocol::SSH_AGENT_SIGN_RESPONSE);
    assert_eq!(last_sign_body()["binding_id"], b64(&[7u8; 32]));
    drop(local);
    let _ = task.await;

    // An expired binding does not fall back to unbound signing.
    let (mut local, agent_stream) = tokio::io::duplex(1024 * 1024);
    let task = tokio::spawn(agent::handle_connection(agent_stream, client.clone()));
    assert_eq!(
        roundtrip(&mut local, &make_bind_payload(&key_blob, b"expired", b"signature")).await,
        vec![protocol::SSH_AGENT_SUCCESS]
    );
    let calls_before = sign_count();
    assert_eq!(
        roundtrip(&mut local, &make_sign_payload(&key_blob, b"expired-data", 0)).await,
        vec![protocol::SSH_AGENT_FAILURE]
    );
    assert_eq!(sign_count(), calls_before);
    drop(local);
    let _ = task.await;
}

fn make_sign_payload(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut payload = vec![protocol::SSH_AGENTC_SIGN_REQUEST];
    push_string(&mut payload, key_blob);
    push_string(&mut payload, data);
    payload.extend_from_slice(&flags.to_be_bytes());
    payload
}

fn make_bind_payload(host_key: &[u8], session: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut payload = vec![protocol::SSH_AGENTC_EXTENSION];
    push_string(&mut payload, protocol::EXTENSION_SESSION_BIND);
    push_string(&mut payload, host_key);
    push_string(&mut payload, session);
    push_string(&mut payload, signature);
    payload.push(0);
    payload
}

async fn roundtrip(stream: &mut DuplexStream, payload: &[u8]) -> Vec<u8> {
    protocol::write_frame(stream, payload).await.unwrap();
    protocol::read_frame(stream).await.unwrap().unwrap()
}

struct TestCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TestCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        let raw = self.bytes.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let value = self.bytes.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(value)
    }

    fn finish(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

#[tokio::test]
async fn dv_t013_old_server_no_admin_fallback() {
    let server = MockServer::start(|request| {
        assert!(request.path.starts_with("/api/agent/v1/"));
        MockReply::Json(404, json!({"error": {"code": "NOT_FOUND"}}))
    })
    .await;
    let client = AgentClient::new(&config_for(&server.url("/"))).unwrap();
    assert_eq!(
        client.list_keys().await.unwrap_err(),
        ClientError::Http {
            status: 404,
            code: Some("NOT_FOUND".to_owned())
        }
    );
    assert_eq!(
        client
            .bind(b"host", b"session", b"signature", false)
            .await
            .unwrap_err(),
        ClientError::Http {
            status: 404,
            code: Some("NOT_FOUND".to_owned())
        }
    );
    assert_eq!(
        client
            .sign(Some(&"A".repeat(43)), b"key", b"data", 0)
            .await
            .unwrap_err(),
        ClientError::Http {
            status: 404,
            code: Some("NOT_FOUND".to_owned())
        }
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert!(request.path.starts_with("/api/agent/v1/"));
        assert!(!request.path.starts_with("/api/admin"));
    }
}

#[cfg(windows)]
fn assert_pipe_private_acl(server: &tokio::net::windows::named_pipe::NamedPipeServer) {
    use std::ffi::OsStr;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetAclInformation, OWNER_SECURITY_INFORMATION,
    };
    let sid = crate::win::current_user_sid().unwrap();
    let sid_wide: Vec<u16> = OsStr::new(&sid.text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut own = ptr::null_mut();
        assert_ne!(ConvertStringSidToSidW(sid_wide.as_ptr(), &mut own), 0);
        let mut owner = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: *mut std::ffi::c_void = ptr::null_mut();
        let status = GetSecurityInfo(
            server.as_raw_handle() as _,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        );
        assert_eq!(status, 0);
        assert!(!owner.is_null());
        assert_ne!(EqualSid(owner, own), 0);
        assert!(!dacl.is_null());
        let mut info = ACL_SIZE_INFORMATION::default();
        assert_ne!(
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ),
            0
        );
        assert!(info.AceCount >= 1);
        for index in 0..info.AceCount {
            let mut ace = ptr::null_mut();
            assert_ne!(GetAce(dacl, index, &mut ace), 0);
            assert_eq!(*(ace as *const u8), 0);
            let ace_sid = (ace as *const u8).add(8).cast_mut().cast::<std::ffi::c_void>();
            assert_ne!(EqualSid(ace_sid, own), 0);
        }
        LocalFree(descriptor as _);
        LocalFree(own as _);
    }
}

#[test]
fn unit_t006_managed_rsa_verify_response() {
    use rsa::{Pkcs1v15Sign, sha2::{Digest, Sha256, Sha512}, traits::PublicKeyParts};

    // The shim uses the verification-only dependency configuration.
    struct TestRng;
    impl rsa::rand_core::TryRng for TestRng {
        type Error = std::io::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut bytes = [0; 4];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u32::from_ne_bytes(bytes))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut bytes = [0; 8];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u64::from_ne_bytes(bytes))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::getrandom(dest).map_err(|_| std::io::Error::other("test randomness"))
        }
    }
    impl rsa::rand_core::TryCryptoRng for TestRng {}

    let key = rsa::PrivateKey::new(&mut TestRng, 2048).unwrap();
    let mut blob = vec![];
    push_string(&mut blob, b"ssh-rsa");
    push_string(&mut blob, &key.e_bytes());
    let mut n = vec![0];
    n.extend_from_slice(&key.n_bytes());
    push_string(&mut blob, &n);
    assert_eq!(protocol::key_algorithm(&blob), Some("ssh-rsa"));
    let mut malformed = blob.clone();
    malformed.push(0);
    assert!(protocol::key_algorithm(&malformed).is_none());
    for flags in [0, 1, 3, 5, 6, 8, u32::MAX] {
        assert!(!protocol::valid_sign_flags(&blob, flags));
    }
    let data = b"synthetic-userauth";
    let sha256 = key.sign_with_rng(&mut TestRng, Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data)).unwrap();
    let sha512 = key.sign_with_rng(&mut TestRng, Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(data)).unwrap();
    for (flags, raw) in [(2, sha256), (4, sha512)] {
        assert!(protocol::valid_sign_flags(&blob, flags));
        assert!(!protocol::valid_sign_flags(&ed_key(9).1, flags));
        for (header, name) in [(0, "ssh-rsa"), (2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
            let mut response = Vec::new();
            push_string(&mut response, name.as_bytes());
            push_string(&mut response, &raw);
            for requested in [0, 2, 4, 6, 8] {
                assert_eq!(
                    protocol::verify_signature(&blob, data, &response, requested),
                    requested == flags && header == flags
                );
            }
            assert!(!protocol::verify_signature(&blob, b"altered", &response, flags));
            *response.last_mut().unwrap() ^= 1;
            assert!(!protocol::verify_signature(&blob, data, &response, flags));
        }
    }
}
