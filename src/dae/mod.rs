/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! RFC 5176 Disconnect-Request client (design §2.7, §2.8).
//!
//! Requests are queued in `dae_requests` inside the transaction that makes a session
//! unwanted (revoke, approval revoke, rotation, scheduler) and sent by [`run_worker`]
//! after commit, so an HTTP response never waits for a NAS and a restart resends what
//! was not finished. Each request is sent once and retransmitted 3 times (after 1 s,
//! 2 s and 4 s), then given up after 4 more seconds. A request is not sent before its
//! `next_attempt_at`, which [`hold_in_tunnel`] moves forward.

pub mod packet;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sqlx::{SqliteConnection, SqlitePool};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::{Config, NasConfig, NotifyEvent};
use crate::outbox;
use crate::storage::now_ms;
use crate::telemetry::names;
use packet::{Disconnect, ERROR_SESSION_CONTEXT_NOT_FOUND, Reply};

/// Time to wait for an answer after each transmission (design §2.8: 3 retransmissions
/// after 1 s, 2 s and 4 s).
pub const DEFAULT_WAITS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(4),
];
/// Upper bound between worker passes when nothing wakes it.
const IDLE_POLL: Duration = Duration::from_secs(30);
const MIN_PASS: Duration = Duration::from_millis(100);
const BATCH: i64 = 64;

/// Why a session is being disconnected (audit and `dae_requests.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    DeviceRevoked,
    ApprovalRevoked,
    Rotated,
    ApprovalExpired,
    CredentialExpired,
    /// An administrator disconnected the session (M5).
    AdminDisconnect,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Cause::DeviceRevoked => "device_revoked",
            Cause::ApprovalRevoked => "approval_revoked",
            Cause::Rotated => "rotated",
            Cause::ApprovalExpired => "approval_expired",
            Cause::CredentialExpired => "credential_expired",
            Cause::AdminDisconnect => "admin_disconnect",
        }
    }
}

/// Where and how to reach one NAS's DAE port.
pub struct Target {
    pub address: SocketAddr,
    secret: SecretString,
}

impl Target {
    pub fn new(address: SocketAddr, secret: SecretString) -> Self {
        Self { address, secret }
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("address", &self.address)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// DAE client state shared by the HTTP handlers, the scheduler and the worker.
pub struct Dae {
    targets: BTreeMap<String, Target>,
    wake: Notify,
    waits: Vec<Duration>,
}

impl fmt::Debug for Dae {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dae")
            .field("targets", &self.targets)
            .field("waits", &self.waits)
            .finish_non_exhaustive()
    }
}

impl Dae {
    /// `secrets` is keyed by `[[nas]].name` (see [`crate::config::Secrets::dae`]).
    pub fn new(nas: &[NasConfig], secrets: &BTreeMap<String, SecretString>) -> Self {
        let targets = nas
            .iter()
            .filter_map(|n| {
                let secret = secrets.get(&n.name)?.clone();
                Some((n.name.clone(), Target::new(n.dae_address, secret)))
            })
            .collect();
        Self {
            targets,
            wake: Notify::new(),
            waits: DEFAULT_WAITS.to_vec(),
        }
    }

    /// Shorter waits (tests).
    pub fn with_waits(mut self, waits: Vec<Duration>) -> Self {
        if !waits.is_empty() {
            self.waits = waits;
        }
        self
    }

    /// Tells the worker that new requests were committed.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn target(&self, nas: &str) -> Option<&Target> {
        self.targets.get(nas)
    }
}

/// Queues a Disconnect-Request for every open session of `device_id` that has none
/// pending. Call inside the transaction that made the sessions unwanted, then
/// [`Dae::wake`] after commit. Returns the number of rows queued.
pub async fn enqueue_device(
    conn: &mut SqliteConnection,
    device_id: Uuid,
    cause: Cause,
) -> Result<u64, sqlx::Error> {
    let now = now_ms();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM sessions s WHERE s.device_id = ?1 AND s.stopped_at IS NULL \
         AND NOT EXISTS (SELECT 1 FROM dae_requests q WHERE q.session_id = s.id AND q.done_at IS NULL)",
    )
    .bind(device_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut n = 0;
    for id in ids {
        n += insert(conn, id, cause, now).await?;
    }
    Ok(n)
}

/// Queues one session (scheduler). The caller decides whether it is due.
pub async fn enqueue_session(
    conn: &mut SqliteConnection,
    session_id: Uuid,
    cause: Cause,
) -> Result<u64, sqlx::Error> {
    insert(conn, session_id, cause, now_ms()).await
}

async fn insert(
    conn: &mut SqliteConnection,
    session_id: Uuid,
    cause: Cause,
    now: i64,
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "INSERT INTO dae_requests (id, session_id, device_id, nas_id, user_name, acct_session_id, reason, \
         created_at, next_attempt_at) \
         SELECT ?1, s.id, s.device_id, s.nas_id, d.login_name, s.acct_session_id, ?3, ?4, ?4 \
         FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.id = ?2 AND s.stopped_at IS NULL",
    )
    .bind(Uuid::now_v7())
    .bind(session_id)
    .bind(cause.as_str())
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

/// Delays the unsent requests queued since `since` (ms) for open sessions whose
/// Framed-IP-Address is `client` by `delay`: the request that queued them came through
/// that tunnel, and cutting it at once would lose the response and the next page
/// (design §2.8). Call in the queueing transaction. Returns the rows delayed.
pub async fn hold_in_tunnel(
    conn: &mut SqliteConnection,
    client: Option<&str>,
    since: i64,
    delay: Duration,
) -> Result<u64, sqlx::Error> {
    let Some(client) = client.and_then(|c| c.parse::<IpAddr>().ok()) else {
        return Ok(0);
    };
    if delay.is_zero() {
        return Ok(0);
    }
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT q.id, s.framed_ip FROM dae_requests q JOIN sessions s ON s.id = q.session_id \
         WHERE q.done_at IS NULL AND q.attempts = 0 AND q.created_at >= ?1 \
         AND s.stopped_at IS NULL AND s.framed_ip IS NOT NULL",
    )
    .bind(since)
    .fetch_all(&mut *conn)
    .await?;
    let not_before = now_ms() + i64::try_from(delay.as_millis()).unwrap_or(i64::MAX / 2);
    let mut n = 0;
    for (id, framed) in rows {
        if framed.trim().parse::<IpAddr>().ok() != Some(client) {
            continue;
        }
        n += sqlx::query("UPDATE dae_requests SET next_attempt_at = MAX(next_attempt_at, ?2) WHERE id = ?1")
            .bind(id)
            .bind(not_before)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    }
    Ok(n)
}

/// A datagram path to one NAS. [`UdpSocket`] in production; an in-memory fake in tests.
pub trait Link {
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn recv(&self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

impl Link for UdpSocket {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        UdpSocket::send(self, packet).await.map(|_| ())
    }
    async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        let n = UdpSocket::recv(self, &mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// Final state of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ack,
    Nak {
        error_cause: Option<u32>,
    },
    Timeout,
    /// Could not even try (unknown NAS, socket error, packet too large).
    Error(String),
}

impl Outcome {
    pub fn label(&self) -> &'static str {
        match self {
            Outcome::Ack => "ack",
            Outcome::Nak { .. } => "nak",
            Outcome::Timeout => "timeout",
            Outcome::Error(_) => "error",
        }
    }

    /// The NAS no longer has the session: as good as an ACK for ikepass.
    pub fn session_gone(&self) -> bool {
        matches!(
            self,
            Outcome::Nak {
                error_cause: Some(ERROR_SESSION_CONTEXT_NOT_FOUND)
            }
        )
    }
}

/// Sends `request` and waits `waits[i]` after the i-th transmission. Stops at an ACK or a
/// NAK that says the session is gone; any other NAK is retransmitted like a missing
/// answer (design §2.8). Replies that do not verify are ignored. Returns the outcome and
/// the number of packets sent.
pub async fn exchange<L: Link>(
    link: &L,
    request: &[u8],
    secret: &[u8],
    waits: &[Duration],
) -> (Outcome, u32) {
    let mut sent = 0;
    let mut last_nak = None;
    for wait in waits {
        let deadline = tokio::time::Instant::now() + *wait;
        match link.send(request).await {
            Ok(()) => sent += 1,
            Err(e) => tracing::debug!(error = %e, "DAE send failed"),
        }
        loop {
            match tokio::time::timeout_at(deadline, link.recv()).await {
                Err(_) => break,
                Ok(Ok(bytes)) => match packet::parse_reply(&bytes, request, secret) {
                    Ok(Reply::Ack) => return (Outcome::Ack, sent),
                    Ok(Reply::Nak { error_cause }) => {
                        let o = Outcome::Nak { error_cause };
                        if o.session_gone() {
                            return (o, sent);
                        }
                        last_nak = Some(error_cause);
                        tokio::time::sleep_until(deadline).await;
                        break;
                    }
                    Err(e) => tracing::warn!(error = %e, "ignoring an invalid DAE reply"),
                },
                // ICMP port unreachable surfaces here on a connected socket: like no answer.
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "DAE receive failed");
                    tokio::time::sleep_until(deadline).await;
                    break;
                }
            }
        }
    }
    match last_nak {
        Some(error_cause) => (Outcome::Nak { error_cause }, sent),
        None => (Outcome::Timeout, sent),
    }
}

fn random_identifier() -> u8 {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    b[0]
}

/// Builds and sends one Disconnect-Request over UDP.
pub async fn send_one(
    target: &Target,
    user_name: &str,
    acct_session_id: &str,
    waits: &[Duration],
) -> (Outcome, u32) {
    let ts = u32::try_from(now_ms() / 1000).unwrap_or(u32::MAX);
    let secret = target.secret.expose_secret().as_bytes();
    let request = match packet::build_disconnect(
        &Disconnect {
            identifier: random_identifier(),
            user_name,
            acct_session_id: Some(acct_session_id),
            event_timestamp: ts,
        },
        secret,
    ) {
        Ok(p) => p,
        Err(e) => return (Outcome::Error(e.to_string()), 0),
    };
    let bind: SocketAddr = if target.address.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => return (Outcome::Error(format!("bind: {e}")), 0),
    };
    // Connected: only datagrams from the NAS's DAE address are delivered.
    if let Err(e) = sock.connect(target.address).await {
        return (Outcome::Error(format!("connect: {e}")), 0);
    }
    exchange(&sock, &request, secret, waits).await
}

#[derive(Debug, sqlx::FromRow)]
struct Pending {
    id: Uuid,
    session_id: Uuid,
    device_id: Uuid,
    nas_id: String,
    user_name: String,
    acct_session_id: String,
    reason: String,
}

/// Sends every due request, records the results and loops until none is left.
/// Returns the number of requests finished.
pub async fn process_due(dae: &Arc<Dae>, pool: &SqlitePool, cfg: &Config) -> Result<usize, sqlx::Error> {
    let mut total = 0;
    loop {
        let batch: Vec<Pending> = sqlx::query_as(
            "SELECT id, session_id, device_id, nas_id, user_name, acct_session_id, reason FROM dae_requests \
             WHERE done_at IS NULL AND next_attempt_at <= ?1 ORDER BY next_attempt_at LIMIT ?2",
        )
        .bind(now_ms())
        .bind(BATCH)
        .fetch_all(pool)
        .await?;
        if batch.is_empty() {
            return Ok(total);
        }
        let mut tasks = JoinSet::new();
        for p in batch {
            let dae = dae.clone();
            tasks.spawn(async move {
                let outcome = match dae.target(&p.nas_id) {
                    Some(t) => send_one(t, &p.user_name, &p.acct_session_id, &dae.waits).await,
                    None => (Outcome::Error("nas_not_configured".into()), 0),
                };
                (p, outcome)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let Ok((p, (outcome, sent))) = joined else {
                continue;
            };
            record(pool, cfg, &p, &outcome, sent).await?;
            total += 1;
        }
    }
}

async fn record(
    pool: &SqlitePool,
    cfg: &Config,
    p: &Pending,
    outcome: &Outcome,
    sent: u32,
) -> Result<(), sqlx::Error> {
    let now = now_ms();
    let error_cause = match outcome {
        Outcome::Nak { error_cause } => *error_cause,
        _ => None,
    };
    let detail = match outcome {
        Outcome::Error(e) => Some(e.clone()),
        _ => None,
    };
    metrics::counter!(names::DAE_TOTAL, "result" => outcome.label()).increment(1);
    let ok = matches!(outcome, Outcome::Ack) || outcome.session_gone();
    if ok {
        tracing::info!(nas = %p.nas_id, device = %p.device_id, result = outcome.label(), "DAE disconnect answered");
    } else {
        tracing::warn!(nas = %p.nas_id, device = %p.device_id, result = outcome.label(), ?error_cause, "DAE disconnect failed");
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "UPDATE dae_requests SET done_at = ?2, result = ?3, attempts = attempts + ?4, error_cause = ?5 WHERE id = ?1",
    )
    .bind(p.id)
    .bind(now)
    .bind(outcome.label())
    .bind(i64::from(sent))
    .bind(error_cause.map(i64::from))
    .execute(&mut *tx)
    .await?;
    if outcome.session_gone() {
        sqlx::query(
            "UPDATE sessions SET stopped_at = ?2, terminate_cause = 'NAS-Session-Not-Found' \
             WHERE id = ?1 AND stopped_at IS NULL",
        )
        .bind(p.session_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    audit::append(
        &mut tx,
        &Entry::new(Actor::System, "dae.send", AuditResult::from_success(ok))
            .actor(p.nas_id.clone())
            .target(p.device_id.to_string())
            .details(json!({
                "nas": p.nas_id,
                "login_name": p.user_name,
                "acct_session_id": p.acct_session_id,
                "reason": p.reason,
                "result": outcome.label(),
                "error_cause": error_cause,
                "packets": sent,
                "error": detail,
            })),
    )
    .await?;
    if !ok {
        outbox::enqueue(
            &mut tx,
            cfg,
            NotifyEvent::DaeFailed,
            outbox::UserTo::default(),
            &json!({
                "event": "dae_failed",
                "device_id": p.device_id.to_string(),
                "login_name": p.user_name,
                "nas": p.nas_id,
                "reason": p.reason,
                "result": outcome.label(),
                "error_cause": error_cause,
                "at": now,
            }),
        )
        .await?;
    }
    tx.commit().await
}

/// How long until the earliest unfinished request is due, at most [`IDLE_POLL`].
pub async fn next_pass_in(pool: &SqlitePool) -> Result<Duration, sqlx::Error> {
    let next: Option<i64> =
        sqlx::query_scalar("SELECT MIN(next_attempt_at) FROM dae_requests WHERE done_at IS NULL")
            .fetch_one(pool)
            .await?;
    Ok(match next {
        // A floor so that a row the pass could not finish does not spin the loop.
        Some(at) => {
            Duration::from_millis(u64::try_from(at - now_ms()).unwrap_or(0)).clamp(MIN_PASS, IDLE_POLL)
        }
        None => IDLE_POLL,
    })
}

/// Background task: sends queued requests when woken, when a delayed one falls due and
/// every 30 s.
pub async fn run_worker(dae: Arc<Dae>, pool: SqlitePool, cfg: Arc<Config>) {
    loop {
        if let Err(e) = process_due(&dae, &pool, &cfg).await {
            tracing::warn!(error = %e, "DAE worker pass failed");
        }
        let wait = next_pass_in(&pool).await.unwrap_or(IDLE_POLL);
        tokio::select! {
            () = dae.wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::sync::mpsc;

    use super::*;

    const SECRET: &[u8] = b"dae-secret-0123456789";

    /// Answers the n-th transmission (1-based) with `reply` (or every one with `always`).
    struct FakeNas {
        sent: Mutex<Vec<(tokio::time::Instant, Vec<u8>)>>,
        answer_on: Option<usize>,
        always: bool,
        reply: (u8, Option<u32>),
        tx: mpsc::UnboundedSender<Vec<u8>>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    impl FakeNas {
        fn new(answer_on: Option<usize>, always: bool, reply: (u8, Option<u32>)) -> Self {
            let (tx, rx) = mpsc::unbounded_channel();
            Self {
                sent: Mutex::new(Vec::new()),
                answer_on,
                always,
                reply,
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }
        }
        fn times(&self) -> Vec<Duration> {
            let s = self.sent.lock().unwrap();
            let t0 = s[0].0;
            s.iter().map(|(t, _)| *t - t0).collect()
        }
    }

    impl Link for FakeNas {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the Link trait is async; this fake never waits"
        )]
        async fn send(&self, packet: &[u8]) -> io::Result<()> {
            let n = {
                let mut s = self.sent.lock().unwrap();
                s.push((tokio::time::Instant::now(), packet.to_vec()));
                s.len()
            };
            if self.always || self.answer_on == Some(n) {
                let r = packet::build_reply(packet, self.reply.0, self.reply.1, false, SECRET).unwrap();
                self.tx.send(r).unwrap();
            }
            Ok(())
        }
        async fn recv(&self) -> io::Result<Vec<u8>> {
            let mut rx = self.rx.lock().await;
            rx.recv().await.ok_or_else(|| io::Error::other("closed"))
        }
    }

    fn request() -> Vec<u8> {
        packet::build_disconnect(
            &Disconnect {
                identifier: 9,
                user_name: "alice+k7mq@vpn.example.com",
                acct_session_id: Some("s-1"),
                event_timestamp: 1_795_000_000,
            },
            SECRET,
        )
        .unwrap()
    }

    fn secs(v: [u64; 4]) -> Vec<Duration> {
        v.map(Duration::from_secs).to_vec()
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_retransmits_after_1_2_4_seconds() {
        let nas = FakeNas::new(None, false, (packet::DISCONNECT_ACK, None));
        let req = request();
        let started = tokio::time::Instant::now();
        let (o, sent) = exchange(&nas, &req, SECRET, &DEFAULT_WAITS).await;
        assert_eq!(o, Outcome::Timeout);
        assert_eq!(sent, 4);
        assert_eq!(nas.times(), secs([0, 1, 3, 7]));
        assert_eq!(started.elapsed(), Duration::from_secs(11));
        // Retransmissions are byte-identical (same identifier and authenticator).
        assert!(nas.sent.lock().unwrap().iter().all(|(_, p)| *p == req));
    }

    #[tokio::test(start_paused = true)]
    async fn ack_on_the_third_transmission_stops() {
        let nas = FakeNas::new(Some(3), false, (packet::DISCONNECT_ACK, None));
        let started = tokio::time::Instant::now();
        let (o, sent) = exchange(&nas, &request(), SECRET, &DEFAULT_WAITS).await;
        assert_eq!((o, sent), (Outcome::Ack, 3));
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn session_not_found_is_final_other_naks_are_retried() {
        let nas = FakeNas::new(Some(1), false, (packet::DISCONNECT_NAK, Some(503)));
        let (o, sent) = exchange(&nas, &request(), SECRET, &DEFAULT_WAITS).await;
        assert!(o.session_gone());
        assert_eq!(sent, 1);

        let nas = FakeNas::new(None, true, (packet::DISCONNECT_NAK, Some(506)));
        let (o, sent) = exchange(&nas, &request(), SECRET, &DEFAULT_WAITS).await;
        assert_eq!(
            o,
            Outcome::Nak {
                error_cause: Some(506)
            }
        );
        assert_eq!(sent, 4);
        assert_eq!(nas.times(), secs([0, 1, 3, 7]));
    }

    #[tokio::test(start_paused = true)]
    async fn forged_replies_are_ignored() {
        struct Forger(FakeNas);
        impl Link for Forger {
            async fn send(&self, packet: &[u8]) -> io::Result<()> {
                let r = packet::build_reply(packet, packet::DISCONNECT_ACK, None, false, b"not-the-secret")
                    .unwrap();
                self.0.tx.send(r).unwrap();
                self.0.send(packet).await
            }
            async fn recv(&self) -> io::Result<Vec<u8>> {
                self.0.recv().await
            }
        }
        let f = Forger(FakeNas::new(Some(2), false, (packet::DISCONNECT_ACK, None)));
        let (o, sent) = exchange(&f, &request(), SECRET, &DEFAULT_WAITS).await;
        assert_eq!((o, sent), (Outcome::Ack, 2));
    }

    #[tokio::test]
    async fn over_udp_with_a_real_socket() {
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = nas.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, from) = nas.recv_from(&mut buf).await.unwrap();
            let req = buf[..n].to_vec();
            assert_eq!(packet::verify_request(&req, SECRET), Ok(true));
            let r = packet::build_reply(&req, packet::DISCONNECT_ACK, None, true, SECRET).unwrap();
            nas.send_to(&r, from).await.unwrap();
            packet::request_fields(&req).unwrap()
        });
        let target = Target::new(
            addr,
            SecretString::from(String::from_utf8(SECRET.to_vec()).unwrap()),
        );
        let (o, sent) = send_one(&target, "bob+k7mq@vpn.example.com", "acct-9", &DEFAULT_WAITS).await;
        assert_eq!((o, sent), (Outcome::Ack, 1));
        let fields = server.await.unwrap();
        assert_eq!(
            fields[0],
            (packet::ATTR_USER_NAME, b"bob+k7mq@vpn.example.com".to_vec())
        );
        assert_eq!(fields[1], (packet::ATTR_ACCT_SESSION_ID, b"acct-9".to_vec()));
        assert!(!format!("{target:?}").contains("dae-secret"));
    }
}
