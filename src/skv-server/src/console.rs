//! Fixed assets only. The management API authenticates each request independently.
use http::{HeaderValue, Method, StatusCode, header};
use sfo_http::{
    http_server::{HttpServer, Response},
    hyper_server::{HyperHttpServer, HyperResponse},
};

pub(crate) fn register(server: &mut HyperHttpServer) {
    const JS: &str = "text/javascript; charset=utf-8";
    for (path, mime, content) in [
        ("/console/wasm/secure-channel.js", JS, include_bytes!("../console/wasm/secure-channel.js").as_slice()),
        ("/console/wasm/tls.js", JS, include_bytes!("../console/wasm/tls.js").as_slice()),
        ("/console/wasm/tls_bg.wasm", "application/wasm", include_bytes!("../console/wasm/tls_bg.wasm").as_slice()),
        ("/", "text/html; charset=utf-8", include_bytes!("../console/index.html").as_slice()),
        ("/console/console.css", "text/css; charset=utf-8", include_bytes!("../console/console.css").as_slice()),
        ("/console/app.js", JS, include_bytes!("../console/app.js").as_slice()),
        ("/console/ui.js", JS, include_bytes!("../console/ui.js").as_slice()),
        ("/console/keys.js", JS, include_bytes!("../console/keys.js").as_slice()),
        ("/console/clients.js", JS, include_bytes!("../console/clients.js").as_slice()),
        ("/console/reports.js", JS, include_bytes!("../console/reports.js").as_slice()),
        ("/console/alarms.js", JS, include_bytes!("../console/alarms.js").as_slice()),
    ] {
        server.serve(path, Method::GET, move |_| async move {
            let mut response = HyperResponse::new(StatusCode::OK);
            response.set_content_type(mime)?;
            response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response.insert_header(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            response.insert_header(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
            response.insert_header(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'",
                ),
            );
            response.set_body(content.to_vec());
            Ok(response)
        });
    }
}
