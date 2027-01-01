use std::net::IpAddr;

/// Result of one completed login attempt, without credentials or tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginEvent {
    pub outcome: LoginOutcome,
    /// Direct connection peer. Forwarded headers are never used here.
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    Succeeded { subject: &'static str },
    Failed,
}

#[async_trait::async_trait]
pub trait LoginEventListener: Send + Sync + 'static {
    async fn prepare_login(&self, _subject: &str, _source: Option<IpAddr>) -> bool { true }
    /// Called once before returning the native response. Bound any I/O waits.
    async fn on_login(&self, event: LoginEvent);
}

pub(super) fn mark_success(_subject: &'static str) {}
