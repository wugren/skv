//! Fixed assets only. The management API authenticates each request independently.
use http::{HeaderValue, Method, StatusCode, header};
use sfo_http::{
    http_server::{HttpServer, Response},
    hyper_server::{HyperHttpServer, HyperResponse},
};

use skv_server::account::{AppRuntime, b64url_encode, sha256};
use serde_json::json;

pub(crate) fn register(
    server: &mut HyperHttpServer,
    app: Option<(&AppRuntime, [u8; 65])>,
) -> Result<(), &'static str> {
    let ui = include_str!("../console/ui.js");
    let (mode, ancestors, ui) = match app {
        None => (json!({"mode":"local"}), "'none'".to_owned(), ui.to_owned()),
        Some((app, key)) => {
            // The console bundle itself is the trusted code-delivery boundary. Never
            // learn this pin from the login response, an HTTP Host, or a query string.
            let binding = json!({
                "zone_host": app.zone_host,
                "instance_hash": b64url_encode(&sha256(app.instance_id.as_bytes())),
                "proof_public_key": b64url_encode(&key),
            });
            let marker = "const skvTrust = null;";
            if ui.matches(marker).count() != 1 { return Err("missing console trust anchor"); }
            (
                json!({"mode":"buckyos", "app_id":app.app_id}),
                format!("https://sys.{}", app.zone_host),
                ui.replace(marker, &format!("const skvTrust = Object.freeze({binding});")),
            )
        }
    };
    let policy = HeaderValue::from_str(&format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'none'; object-src 'none'; frame-ancestors {ancestors}; form-action 'none'"
    )).map_err(|_| "invalid console embedding origin")?;
    let mode = mode.to_string();
    const JS: &str = "text/javascript; charset=utf-8";
    for (path, mime, content) in [
        ("/account/auth_config", "application/json", mode.as_bytes()),
        #[cfg(feature = "buckyos-web")]
        ("/console/wasm/buckyos.js", JS, include_bytes!("../console/wasm/buckyos.js").as_slice()),
        ("/console/wasm/secure-channel.js", JS, include_bytes!("../console/wasm/secure-channel.js").as_slice()),
        ("/console/wasm/tls.js", JS, include_bytes!("../console/wasm/tls.js").as_slice()),
        ("/console/wasm/tls_bg.wasm", "application/wasm", include_bytes!("../console/wasm/tls_bg.wasm").as_slice()),
        ("/", "text/html; charset=utf-8", include_bytes!("../console/index.html").as_slice()),
        ("/icon.svg", "image/svg+xml", include_bytes!("../console/icon.svg").as_slice()),
        ("/console/console.css", "text/css; charset=utf-8", include_bytes!("../console/console.css").as_slice()),
        ("/console/app.js", JS, include_bytes!("../console/app.js").as_slice()),
        ("/console/i18n.js", JS, include_bytes!("../console/i18n.js").as_slice()),
        ("/console/locales/en.js", JS, include_bytes!("../console/locales/en.js").as_slice()),
        ("/console/locales/zh-TW.js", JS, include_bytes!("../console/locales/zh-TW.js").as_slice()),
        ("/console/locales/ja.js", JS, include_bytes!("../console/locales/ja.js").as_slice()),
        ("/console/locales/ko.js", JS, include_bytes!("../console/locales/ko.js").as_slice()),
        ("/console/locales/fr.js", JS, include_bytes!("../console/locales/fr.js").as_slice()),
        ("/console/locales/de.js", JS, include_bytes!("../console/locales/de.js").as_slice()),
        ("/console/locales/es.js", JS, include_bytes!("../console/locales/es.js").as_slice()),
        ("/console/locales/ru.js", JS, include_bytes!("../console/locales/ru.js").as_slice()),
        ("/console/locales/ar.js", JS, include_bytes!("../console/locales/ar.js").as_slice()),
        ("/console/ui.js", JS, ui.as_bytes()),
        ("/console/keys.js", JS, include_bytes!("../console/keys.js").as_slice()),
        ("/console/key-decrypt.js", JS, include_bytes!("../console/key-decrypt.js").as_slice()),
        ("/console/clients.js", JS, include_bytes!("../console/clients.js").as_slice()),
        ("/console/reports.js", JS, include_bytes!("../console/reports.js").as_slice()),
        ("/console/alarms.js", JS, include_bytes!("../console/alarms.js").as_slice()),
    ] {
        let content: std::sync::Arc<[u8]> = content.into();
        let policy = policy.clone();
        server.serve(path, Method::GET, move |_| {
            let content = content.clone();
            let policy = policy.clone();
            async move {
                let mut response = HyperResponse::new(StatusCode::OK);
                response.set_content_type(mime)?;
                response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.insert_header(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
                response.insert_header(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
                response.insert_header(header::CONTENT_SECURITY_POLICY, policy);
                response.set_body(content.to_vec());
                Ok(response)
            }
        });
    }
    Ok(())
}
