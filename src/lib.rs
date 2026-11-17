//! ikepass: per-device, time-limited IKEv2 VPN approval via OIDC.
//!
//! See docs/design.md for the overall design.

pub mod cli;
pub mod config;
pub mod crypto;
pub mod domain;
pub mod http;
pub mod server;
pub mod storage;
pub mod telemetry;
pub mod tls;
