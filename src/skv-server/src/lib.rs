//! Shared HTTP service and administrator route registration for skv-server.

pub mod account;

pub use sfo_http::{http_server::HttpServerConfig, hyper_server::HyperHttpServer};
