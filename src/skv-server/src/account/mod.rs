//! Management authentication assembled around the published sfo-account server.

use std::sync::Arc;

use sfo_account::AccountServer;

use crate::HyperHttpServer;

mod config;
mod buckyos;
mod sso;
mod contract;
mod credentials;
mod events;
mod http;
mod manager;
mod proof;
mod rate_limit;
mod signing_key;

#[cfg(test)]
mod tests;

pub use config::{AdminAccountConfig, AdminAuthError, AdminLoginRateLimitConfig};
pub use buckyos::AppRuntime;
pub use sso::{register_app, AppLoginListener};
pub use credentials::AdminIdentity;
pub use events::{LoginEvent, LoginEventListener, LoginOutcome};
pub use http::AdminAuthenticator;
pub use proof::{
    FramePart, ProofKey, b64url_decode_canonical, b64url_decode_exact, b64url_encode, framed,
    hkdf_sha256, hmac_sha256, sha256,
};
use manager::AdminAccountManager;

/// Registers the library's account routes on the caller's shared server.
/// The returned authenticator shares the same account manager as the routes.
pub fn register(
    server: &mut HyperHttpServer,
    config: AdminAccountConfig,
    limits: AdminLoginRateLimitConfig,
) -> Result<AdminAuthenticator, AdminAuthError> {
    let manager = AdminAccountManager::new(config, limits)?;
    Ok(register_with_routes(server, &manager, None))
}

/// Registers the same native routes and observes completed POST /account/login requests.
pub fn register_with_login_listener(
    server: &mut HyperHttpServer,
    config: AdminAccountConfig,
    limits: AdminLoginRateLimitConfig,
    listener: Arc<dyn LoginEventListener>,
) -> Result<AdminAuthenticator, AdminAuthError> {
    let manager = AdminAccountManager::new(config, limits)?;
    Ok(register_with_routes(server, &manager, Some(listener)))
}

fn register_with_routes(
    server: &mut HyperHttpServer,
    manager: &AdminAccountManager,
    listener: Option<Arc<dyn LoginEventListener>>,
) -> AdminAuthenticator {
    let mut routes = contract::ContractRoutes {
        server,
        manager: manager.clone(),
        listener,
    };
    AccountServer::register_server_with_login_rate_limiter(
        &mut routes,
        manager.sessions.clone(),
        Some(manager.limits.clone()),
    );
    AdminAuthenticator::new(manager.sessions.clone(), manager.proof())
}

#[cfg(test)]
fn register_with_manager(
    server: &mut HyperHttpServer,
    manager: &AdminAccountManager,
) -> AdminAuthenticator {
    register_with_routes(server, manager, None)
}
