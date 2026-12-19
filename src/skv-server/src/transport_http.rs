//! sfo-http 0.9.0 cannot upgrade an HTTP connection. Route only a fresh
//! WebSocket request here, leaving all other streams intact for sfo-http.
use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, StatusCode, header, uri::Authority};
use skv_server::HyperHttpServer;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
    },
};

const CHANNEL_REQUEST: &[u8] = b"GET /api/admin/v1/secure-channel ";
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WS_BYTES: usize = 128 * 1024;

async fn is_channel(stream: &TcpStream) -> io::Result<bool> {
    let mut prefix = [0; CHANNEL_REQUEST.len()];
    loop {
        let n = stream.peek(&mut prefix).await?;
        if n == 0 || !CHANNEL_REQUEST.starts_with(&prefix[..n]) {
            return Ok(false);
        }
        if n == prefix.len() {
            return Ok(true);
        }
        // A fragmented prefix remains readable until consumed. Avoid polling
        // the same bytes continuously while waiting for the next segment.
        sleep(Duration::from_millis(10)).await;
    }
}

fn valid_origin(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(authority) = host.parse::<Authority>() else {
        return false;
    };
    if host.contains('@')
        || authority.host().is_empty()
        || (host != authority.host() && authority.port_u16().is_none())
    {
        return false;
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        // Native clients authenticate inside TLS just like browser clients.
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let loopback = authority.host().eq_ignore_ascii_case("localhost")
        || matches!(authority.host(), "127.0.0.1" | "[::1]");
    origin.eq_ignore_ascii_case(&format!("https://{host}"))
        || (loopback && origin.eq_ignore_ascii_case(&format!("http://{host}")))
}

fn validate_upgrade(request: &Request, response: Response) -> Result<Response, ErrorResponse> {
    // Tungstenite validates the HTTP method, version and upgrade tokens.
    let headers = request.headers();
    let duplicate = [
        header::HOST,
        header::ORIGIN,
        header::CONNECTION,
        header::UPGRADE,
        header::CONTENT_LENGTH,
        header::SEC_WEBSOCKET_KEY,
        header::SEC_WEBSOCKET_VERSION,
    ]
    .into_iter()
    .any(|name| headers.get_all(name).iter().nth(1).is_some());
    let valid_key = headers.get(header::SEC_WEBSOCKET_KEY).is_some_and(|value| {
        value.as_bytes().len() == 24
            && STANDARD.decode(value.as_bytes()).is_ok_and(|key| key.len() == 16)
    });
    let status = if duplicate
        || !valid_key
        || headers.contains_key(header::TRANSFER_ENCODING)
        || headers.get(header::CONTENT_LENGTH).is_some_and(|v| v != "0")
    {
        StatusCode::BAD_REQUEST
    } else if !valid_origin(headers) {
        StatusCode::FORBIDDEN
    } else {
        return Ok(response);
    };
    let mut error = ErrorResponse::new(None);
    *error.status_mut() = status;
    Err(error)
}

pub(crate) async fn run<Fut>(
    server: HyperHttpServer,
    addr: SocketAddr,
    handler: impl Fn(WebSocketStream<TcpStream>) -> Fut + Send + Sync + 'static,
) -> io::Result<JoinHandle<()>>
where
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    log::info!(target: "skv_server", "Listening on http://{}", listener.local_addr()?);
    let server = Arc::new(server);
    let handler = Arc::new(handler);
    let prefixes = Arc::new(Semaphore::new(128));
    let upgrades = Arc::new(Semaphore::new(32));
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(prefix) = prefixes.clone().try_acquire_owned() else {
                continue;
            };
            let server = server.clone();
            let handler = handler.clone();
            let upgrades = upgrades.clone();
            tokio::spawn(async move {
                let route = timeout(UPGRADE_TIMEOUT, is_channel(&stream)).await;
                drop(prefix);
                match route {
                    Ok(Ok(false)) => {
                        let _ = server.serve_connection(stream).await;
                        return;
                    }
                    Ok(Ok(true)) => {}
                    _ => return,
                }
                let Ok(permit) = upgrades.try_acquire_owned() else {
                    return;
                };
                let config = WebSocketConfig::default()
                    .max_frame_size(Some(MAX_WS_BYTES))
                    .max_message_size(Some(MAX_WS_BYTES));
                let upgrade = accept_hdr_async_with_config(stream, validate_upgrade, Some(config));
                let socket = timeout(UPGRADE_TIMEOUT, upgrade).await;
                drop(permit);
                if let Ok(Ok(socket)) = socket {
                    handler(socket).await;
                }
            });
        }
    }))
}
