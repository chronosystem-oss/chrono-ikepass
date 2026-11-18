//! ikepass: per-device, time-limited IKEv2 VPN approval via OIDC.
//!
//! See docs/design.md for the overall design.

pub mod approvals;
pub mod audit;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod dae;
pub mod devices;
pub mod domain;
pub mod http;
pub mod i18n;
pub mod oidc;
pub mod outbox;
pub mod profile;
pub mod radius;
pub mod scheduler;
pub mod server;
pub mod storage;
pub mod telemetry;
pub mod tls;
pub mod users;
