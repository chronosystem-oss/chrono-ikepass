/*
 * chrono-ikepass
 * audit_export.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Copies audit rows as JSON Lines to stdout or the local syslog (design §8.3, `[audit]
//! export`), next to the database. The last copied `seq` is kept in `audit_export`, so a
//! restart continues where it stopped (at least once: a row may repeat after a crash). The
//! first run starts after the newest existing row.

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sqlx::SqlitePool;

use crate::audit::{self, Filter};
use crate::config::{AuditExport, Config, SyslogFacility};
use crate::telemetry::names;

const POLL: Duration = Duration::from_secs(2);
const BATCH: i64 = 500;
/// Severity "informational" (RFC 5424).
const SEVERITY_INFO: u8 = 6;

/// Where lines go.
pub trait Sink: Send {
    fn write_line(&mut self, line: &str) -> std::io::Result<()>;
}

pub struct Stdout;

impl Sink for Stdout {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        let mut out = std::io::stdout().lock();
        out.write_all(line.as_bytes())?;
        out.write_all(b"\n")?;
        out.flush()
    }
}

/// The local syslog daemon over its Unix datagram socket, in the format `syslog(3)` uses:
/// `<PRI>Mmm dd hh:mm:ss ikepass[pid]: message`.
#[cfg(unix)]
pub struct Syslog {
    socket: std::os::unix::net::UnixDatagram,
    facility: SyslogFacility,
}

#[cfg(unix)]
impl Syslog {
    pub fn connect(path: &Path, facility: SyslogFacility) -> std::io::Result<Self> {
        let socket = std::os::unix::net::UnixDatagram::unbound()?;
        socket.connect(path)?;
        Ok(Self { socket, facility })
    }
}

/// `<PRI>` plus the BSD timestamp and tag.
pub fn syslog_line(facility: SyslogFacility, now: time::OffsetDateTime, message: &str) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "<{}>{} {:>2} {:02}:{:02}:{:02} ikepass[{}]: {message}",
        u16::from(facility.code()) * 8 + u16::from(SEVERITY_INFO),
        MONTHS[usize::from(u8::from(now.month())) - 1],
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        std::process::id()
    )
}

#[cfg(unix)]
impl Sink for Syslog {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        let msg = syslog_line(self.facility, time::OffsetDateTime::now_utc(), line);
        self.socket.send(msg.as_bytes()).map(|_| ())
    }
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Exported {
    pub written: usize,
    /// A write failed; the cursor stays at the last row written.
    pub failed: bool,
}

/// Copies rows after the stored cursor to `sink`.
pub async fn export_pending(pool: &SqlitePool, sink: &mut dyn Sink) -> Result<Exported, sqlx::Error> {
    let cursor: Option<i64> = sqlx::query_scalar("SELECT last_seq FROM audit_export WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    let Some(mut last) = cursor else {
        let max: Option<i64> = sqlx::query_scalar("SELECT MAX(seq) FROM audit_log")
            .fetch_one(pool)
            .await?;
        sqlx::query("INSERT OR IGNORE INTO audit_export (id, last_seq) VALUES (1, ?1)")
            .bind(max.unwrap_or(0))
            .execute(pool)
            .await?;
        return Ok(Exported::default());
    };
    let mut written = 0;
    loop {
        let rows = audit::list(
            pool,
            &Filter {
                after_seq: Some(last),
                limit: BATCH,
                ascending: true,
                ..Filter::default()
            },
        )
        .await?;
        if rows.is_empty() {
            break;
        }
        let mut failed = false;
        for r in &rows {
            if let Err(e) = sink.write_line(&r.to_json().to_string()) {
                tracing::warn!(error = %e, seq = r.seq, "audit export failed; will retry");
                metrics::counter!(names::AUDIT_EXPORT_TOTAL, "result" => "error").increment(1);
                failed = true;
                break;
            }
            metrics::counter!(names::AUDIT_EXPORT_TOTAL, "result" => "ok").increment(1);
            last = r.seq;
            written += 1;
        }
        sqlx::query("UPDATE audit_export SET last_seq = ?1 WHERE id = 1")
            .bind(last)
            .execute(pool)
            .await?;
        if failed {
            return Ok(Exported { written, failed });
        }
        if (rows.len() as i64) < BATCH {
            break;
        }
    }
    Ok(Exported {
        written,
        failed: false,
    })
}

fn open_sink(cfg: &Config) -> Option<Box<dyn Sink>> {
    match cfg.audit.export {
        AuditExport::None => None,
        AuditExport::Stdout => Some(Box::new(Stdout)),
        #[cfg(unix)]
        AuditExport::Syslog => match Syslog::connect(&cfg.audit.syslog_socket, cfg.audit.syslog_facility) {
            Ok(s) => Some(Box::new(s)),
            Err(e) => {
                tracing::warn!(error = %e, socket = %cfg.audit.syslog_socket.display(), "cannot open the syslog socket");
                None
            }
        },
        #[cfg(not(unix))]
        AuditExport::Syslog => None,
    }
}

/// Background task (only started when `[audit] export` is not `none`).
pub async fn run(pool: SqlitePool, cfg: Arc<Config>) {
    let mut sink: Option<Box<dyn Sink>> = None;
    loop {
        if sink.is_none() {
            sink = open_sink(&cfg);
        }
        if let Some(s) = sink.as_mut() {
            match export_pending(&pool, s.as_mut()).await {
                // Reconnect next time (the syslog daemon may have restarted).
                Ok(e) if e.failed => sink = None,
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "audit export pass failed"),
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_format() {
        let t = time::OffsetDateTime::from_unix_timestamp(1_794_128_703).unwrap();
        let line = syslog_line(SyslogFacility::Authpriv, t, "{\"a\":1}");
        let pid = std::process::id();
        assert_eq!(line, format!("<86>Nov  8 09:05:03 ikepass[{pid}]: {{\"a\":1}}"));
    }
}
