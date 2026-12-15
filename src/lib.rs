/*
 * chrono-ikepass
 * lib.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! ikepass: per-device, time-limited `IKEv2` VPN approval via OIDC.
//!
//! See docs/design.md for the overall design.

pub mod admin;
pub mod approvals;
pub mod audit;
pub mod audit_export;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod dae;
pub mod devices;
pub mod domain;
pub mod http;
pub mod i18n;
pub mod keys;
pub mod notify;
pub mod oidc;
pub mod operator;
pub mod outbox;
pub mod profile;
pub mod radius;
pub mod scheduler;
pub mod server;
pub mod storage;
pub mod telemetry;
pub mod theme;
pub mod timezone;
pub mod tls;
pub mod users;
