//! Admin UI (design §4.4, §8.5): devices (search, allow / reject, revoke), open sessions
//! (disconnect), the audit log (filters, CSV) and the effective configuration.
//!
//! Only sessions of members of `oidc.admin_groups` get in; anyone else gets 403 on every
//! route. State changes are POST with the CSRF token, like the user pages.

use askama::Template;
use axum::Form;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::error::{AppError, Code};
use super::i18n::{self, Lang, Ui};
use super::notice::{self, Notice};
use super::session::{self, Authed};
use super::{AppState, hold_own_tunnel};
use crate::admin::{self, AdminError, By, DeviceFilter};
use crate::audit::{self, Filter};
use crate::config::{Config, Locale};
use crate::notify::render::{fmt_ms, rfc3339_ms};
use crate::timezone::DisplayZone;

const PAGE: i64 = 100;
const AUDIT_PAGE: i64 = 200;
/// Rows in one CSV download.
pub const CSV_MAX_ROWS: i64 = 10_000;

/// A signed-in administrator.
pub struct AdminAuthed(pub Authed);

impl AdminAuthed {
    fn by(&self) -> By {
        By::Admin {
            user_id: self.0.user.id,
            ip: self.0.ip.clone(),
        }
    }
}

impl FromRequestParts<AppState> for AdminAuthed {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let a = Authed::from_request_parts(parts, state).await?;
        if !a.session.is_admin {
            return Err(AppError::new(Code::Forbidden)
                .with_detail("not_admin")
                .into_response());
        }
        Ok(Self(a))
    }
}

fn render(page: impl Template, locale: Locale) -> Result<Response, AppError> {
    let body = page.render().map_err(AppError::internal)?;
    let mut resp = Html(body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    i18n::mark(&mut resp, locale);
    Ok(resp)
}

fn admin_error(e: AdminError) -> AppError {
    match e {
        AdminError::NotFound => Code::DeviceNotFound.into(),
        AdminError::NotPending => Code::DeviceNotActive.into(),
        AdminError::SessionNotFound => Code::SessionNotFound.into(),
        AdminError::Device(d) => AppError::internal(d),
        AdminError::Db(d) => AppError::internal(d),
    }
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub(super) async fn index(_admin: AdminAuthed) -> Response {
    Redirect::to("/admin/devices").into_response()
}

// --- devices ----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(super) struct DevicesQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    page: u32,
    #[serde(default)]
    notice: String,
}

pub(super) struct DeviceView {
    id: Uuid,
    user: String,
    email: Option<String>,
    label: String,
    os: String,
    status: String,
    revoked: Option<String>,
    login_name: String,
    approval: String,
    last_connect: String,
    expires: String,
    pending: bool,
    live: bool,
    sessions: i64,
    sessions_label: String,
    /// Badge style of the status: `ok`, `wait` or `off`.
    tone: &'static str,
}

#[derive(Template)]
#[template(path = "admin_devices.html")]
struct DevicesPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    section: &'static str,
    q: String,
    statuses: Vec<(&'static str, &'a str, bool)>,
    devices: Vec<DeviceView>,
    pending: usize,
    pending_note: String,
    next_page: Option<String>,
    notices: Vec<Notice>,
}

const STATUSES: [&str; 4] = ["pending_admin", "active", "revoked", "expired"];

pub(super) async fn devices(
    State(state): State<AppState>,
    admin: AdminAuthed,
    Lang(locale): Lang,
    Query(q): Query<DevicesQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let zone = &state.config.ui.time_zone;
    let status = if STATUSES.contains(&q.status.as_str()) {
        q.status.clone()
    } else {
        String::new()
    };
    let search: String = q.q.chars().take(100).collect();
    let rows = admin::list_devices(
        &state.pool,
        &DeviceFilter {
            q: search.clone(),
            status: status.clone(),
            limit: PAGE + 1,
            offset: i64::from(q.page) * PAGE,
        },
    )
    .await?;
    let more = rows.len() as i64 > PAGE;
    let views: Vec<DeviceView> = rows
        .into_iter()
        .take(PAGE as usize)
        .map(|d| DeviceView {
            pending: d.status == "pending_admin",
            tone: match d.status.as_str() {
                "active" => "ok",
                "pending_admin" => "wait",
                _ => "off",
            },
            live: d.status == "active" || d.status == "pending_admin",
            status: t.status(&d.status).to_owned(),
            revoked: d.revoked_at.map(|at| {
                format!(
                    "{} ({}, {})",
                    fmt_ms(zone, Some(at)),
                    d.revoke_reason.as_deref().unwrap_or("-"),
                    d.revoked_by.as_deref().unwrap_or("-")
                )
            }),
            os: t.os_name(&d.os).to_owned(),
            approval: d
                .approval_until
                .map(|u| fmt_ms(zone, Some(u)))
                .unwrap_or_else(|| t.get("not-approved").to_owned()),
            last_connect: fmt_ms(zone, d.last_connect_at),
            expires: fmt_ms(zone, Some(d.expires_at)),
            sessions_label: t.fmt("admin-open-sessions", &[("n", &d.open_sessions.to_string())]),
            sessions: d.open_sessions,
            id: d.id,
            user: d.user,
            email: d.email,
            label: d.label,
            login_name: d.login_name,
        })
        .collect();
    let pending = views.iter().filter(|d| d.pending).count();
    render(
        DevicesPage {
            t,
            brand: &state.theme.brand,
            lang_next: Some("/admin/devices".into()),
            signed_in: true,
            csrf: &admin.0.session.csrf_token,
            section: "devices",
            statuses: STATUSES.iter().map(|s| (*s, t.status(s), *s == status)).collect(),
            pending_note: t.fmt("admin-pending-note", &[("n", &pending.to_string())]),
            pending,
            next_page: more.then(|| {
                format!(
                    "/admin/devices?q={}&status={}&page={}",
                    enc(&search),
                    enc(&status),
                    q.page + 1
                )
            }),
            q: search,
            devices: views,
            notices: notice::parse(t, &q.notice),
        },
        locale,
    )
}

#[derive(Deserialize)]
pub(super) struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

async fn device_action(
    state: &AppState,
    admin: &AdminAuthed,
    headers: &HeaderMap,
    form: &CsrfForm,
    id: Uuid,
    action: &'static str,
) -> Result<Response, AppError> {
    session::verify_csrf(
        headers,
        &state.config.server.public_url,
        &admin.0.session,
        &form.csrf,
    )?;
    let by = admin.by();
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = crate::storage::now_ms();
    let changed = match action {
        "device_allow" => admin::allow(&mut tx, &state.config, &by, id).await,
        "device_reject" => admin::reject(&mut tx, &state.config, &by, id).await,
        _ => admin::revoke(&mut tx, &state.config, &by, id).await,
    }
    .map_err(admin_error)?;
    let held = changed && hold_own_tunnel(state, &mut tx, admin.0.ip.as_deref(), since).await?;
    tx.commit().await?;
    if changed {
        admin::count(action, &by);
        state.dae.wake();
        state.notifier.wake();
        tracing::info!(device = %id, admin = %admin.0.user.id, action, "admin action");
    }
    let done = match action {
        "device_allow" => "admin-allowed",
        "device_reject" => "admin-rejected",
        _ => "admin-revoked",
    };
    Ok(Redirect::to(&notice::to("/admin/devices", &[done], held)).into_response())
}

pub(super) async fn allow(
    State(state): State<AppState>,
    admin: AdminAuthed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    device_action(&state, &admin, &headers, &f, id, "device_allow").await
}

pub(super) async fn reject(
    State(state): State<AppState>,
    admin: AdminAuthed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    device_action(&state, &admin, &headers, &f, id, "device_reject").await
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    admin: AdminAuthed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    device_action(&state, &admin, &headers, &f, id, "device_revoke").await
}

// --- sessions ---------------------------------------------------------------------------

pub(super) struct SessionView {
    id: Uuid,
    user: String,
    label: String,
    login_name: String,
    nas: String,
    framed_ip: String,
    calling_station: String,
    started: String,
    flags: String,
    disconnecting: bool,
}

#[derive(Template)]
#[template(path = "admin_sessions.html")]
struct SessionsPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    section: &'static str,
    q: String,
    sessions: Vec<SessionView>,
    notices: Vec<Notice>,
}

#[derive(Deserialize, Default)]
pub(super) struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    notice: String,
}

pub(super) async fn sessions(
    State(state): State<AppState>,
    admin: AdminAuthed,
    Lang(locale): Lang,
    Query(q): Query<SearchQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let zone = &state.config.ui.time_zone;
    let search: String = q.q.chars().take(100).collect();
    let rows = admin::list_sessions(&state.pool, &search).await?;
    let sessions = rows
        .into_iter()
        .map(|s| SessionView {
            id: s.id,
            user: s.user,
            label: s.label,
            login_name: s.login_name,
            nas: s.nas_id,
            framed_ip: s.framed_ip.unwrap_or_else(|| "-".into()),
            calling_station: s.calling_station.unwrap_or_default(),
            started: fmt_ms(zone, Some(s.started_at)),
            flags: serde_json::from_str::<Vec<String>>(&s.flags)
                .unwrap_or_default()
                .join(", "),
            disconnecting: s.disconnecting,
        })
        .collect();
    render(
        SessionsPage {
            t,
            brand: &state.theme.brand,
            lang_next: Some("/admin/sessions".into()),
            signed_in: true,
            csrf: &admin.0.session.csrf_token,
            section: "sessions",
            q: search,
            sessions,
            notices: notice::parse(t, &q.notice),
        },
        locale,
    )
}

pub(super) async fn disconnect(
    State(state): State<AppState>,
    admin: AdminAuthed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(
        &headers,
        &state.config.server.public_url,
        &admin.0.session,
        &f.csrf,
    )?;
    let by = admin.by();
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = crate::storage::now_ms();
    let queued = admin::disconnect(&mut tx, &by, id).await.map_err(admin_error)?;
    let held = queued > 0 && hold_own_tunnel(&state, &mut tx, admin.0.ip.as_deref(), since).await?;
    tx.commit().await?;
    admin::count("session_disconnect", &by);
    if queued > 0 {
        state.dae.wake();
    }
    Ok(Redirect::to(&notice::to("/admin/sessions", &["admin-disconnected"], held)).into_response())
}

// --- audit ------------------------------------------------------------------------------

#[derive(Deserialize, Default, Clone)]
pub(super) struct AuditQuery {
    #[serde(default)]
    action: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    result: String,
    /// `YYYY-MM-DD` in `[ui] time_zone`, inclusive.
    #[serde(default)]
    from: String,
    /// `YYYY-MM-DD` in `[ui] time_zone`, inclusive.
    #[serde(default)]
    to: String,
    #[serde(default)]
    before: Option<i64>,
}

/// `YYYY-MM-DD` of the day after `date`.
fn next_day(date: &str) -> Option<String> {
    let d: jiff::civil::Date = date.trim().parse().ok()?;
    d.tomorrow().ok().map(|d| d.to_string())
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

impl AuditQuery {
    fn clean(mut self, zone: &DisplayZone) -> Self {
        self.action = short(self.action.trim(), 64);
        self.actor = short(self.actor.trim(), 64);
        self.target = short(self.target.trim(), 64);
        if !["ok", "fail", "reject"].contains(&self.result.as_str()) {
            self.result.clear();
        }
        if zone.day_start_ms(&self.from).is_none() {
            self.from.clear();
        }
        if zone.day_start_ms(&self.to).is_none() {
            self.to.clear();
        }
        self
    }

    fn filter(&self, zone: &DisplayZone, limit: i64) -> Filter {
        Filter {
            before_seq: self.before,
            action: self.action.clone(),
            actor: self.actor.clone(),
            target: self.target.clone(),
            result: self.result.clone(),
            from_ms: zone.day_start_ms(&self.from),
            // The next day's start, not +24h: a DST day is 23 or 25 hours long.
            to_ms: next_day(&self.to).and_then(|d| zone.day_start_ms(&d)),
            limit,
            ..Filter::default()
        }
    }

    fn query_string(&self) -> String {
        format!(
            "action={}&actor={}&target={}&result={}&from={}&to={}",
            enc(&self.action),
            enc(&self.actor),
            enc(&self.target),
            enc(&self.result),
            enc(&self.from),
            enc(&self.to)
        )
    }

    fn as_json(&self) -> Value {
        json!({
            "action": self.action, "actor": self.actor, "target": self.target,
            "result": self.result, "from": self.from, "to": self.to,
        })
    }
}

pub(super) struct AuditView {
    seq: i64,
    ts: String,
    action: String,
    /// The action in words, when the locale has it (`audit-action-radius-reject`).
    action_label: Option<String>,
    result_label: String,
    /// Badge style: `ok`, `fail` or `wait` (reject).
    tone: &'static str,
    actor: String,
    target: String,
    ip: String,
    details: String,
    /// Indented details for the collapsed block on the phone cards.
    details_pretty: String,
    /// Label, value, monospace: the details worth reading without opening the JSON.
    facts: Vec<(String, String, bool)>,
    /// `同じ拒否 ×12（20:05:13〜20:06:10）` for a row that stands for merged rejects.
    repeated: Option<String>,
}

/// The `repeated`, `first_at`, `last_at` details of a merged `radius.reject` row.
fn repeated_label(t: &Ui, zone: &DisplayZone, d: &Value) -> Option<String> {
    let count = d.get("repeated")?.as_u64()?;
    let (from, to) = zone.format_span_ms(d.get("first_at")?.as_i64()?, d.get("last_at")?.as_i64()?)?;
    Some(t.fmt(
        "audit-repeated",
        &[("count", &count.to_string()), ("from", &from), ("to", &to)],
    ))
}

/// Details shown as label / value on the phone cards, in this order.
const AUDIT_FACTS: [(&str, &str, bool); 6] = [
    ("login_name", "col-login", true),
    ("reason", "audit-reason", true),
    ("nas", "admin-col-nas", false),
    ("calling_station", "audit-client", false),
    ("class", "audit-class", true),
    ("label", "col-name", false),
];

impl AuditView {
    fn new(t: &Ui, zone: &DisplayZone, r: audit::Row) -> Self {
        let parsed: Value = serde_json::from_str(&r.details).unwrap_or(Value::Null);
        let actor = match r.actor_id {
            Some(id) => format!("{} {id}", r.actor_type),
            None => r.actor_type,
        };
        let target = r.target.unwrap_or_default();
        let ip = r.ip.unwrap_or_default();
        let mut facts: Vec<(String, String, bool)> = AUDIT_FACTS
            .iter()
            .filter_map(|(key, label, mono)| {
                let v = match parsed.get(key)? {
                    Value::String(s) if !s.is_empty() => s.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => return None,
                };
                Some((t.get(label).to_owned(), v, *mono))
            })
            .collect();
        if !target.is_empty() {
            facts.insert(
                1.min(facts.len()),
                (t.get("audit-device").to_owned(), target.clone(), true),
            );
        }
        if !ip.is_empty() {
            facts.push((t.get("admin-col-ip").to_owned(), ip.clone(), false));
        }
        facts.push((t.get("admin-col-actor").to_owned(), actor.clone(), false));
        let repeated = repeated_label(t, zone, &parsed);
        let label_id = format!("audit-action-{}", r.action.replace('.', "-"));
        let result_id = format!("audit-result-{}", r.result);
        Self {
            seq: r.seq,
            ts: zone.format_ms(r.ts),
            action_label: t.has(&label_id).then(|| t.get(&label_id).to_owned()),
            result_label: if t.has(&result_id) {
                t.get(&result_id).to_owned()
            } else {
                r.result.clone()
            },
            tone: match r.result.as_str() {
                "ok" => "ok",
                "reject" => "wait",
                _ => "fail",
            },
            action: r.action,
            actor,
            target,
            ip,
            details_pretty: serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| r.details.clone()),
            details: r.details,
            facts,
            repeated,
        }
    }
}

#[derive(Template)]
#[template(path = "admin_audit.html")]
struct AuditPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    section: &'static str,
    f: AuditQuery,
    rows: Vec<AuditView>,
    older: Option<String>,
    csv_link: String,
}

pub(super) async fn audit_page(
    State(state): State<AppState>,
    admin: AdminAuthed,
    Lang(locale): Lang,
    Query(q): Query<AuditQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let zone = &state.config.ui.time_zone;
    let q = q.clean(zone);
    let rows = audit::list(&state.pool, &q.filter(zone, AUDIT_PAGE + 1)).await?;
    let older = (rows.len() as i64 > AUDIT_PAGE)
        .then(|| rows.get(AUDIT_PAGE as usize - 1).map(|r| r.seq))
        .flatten()
        .map(|seq| format!("/admin/audit?{}&before={seq}", q.query_string()));
    let views = rows
        .into_iter()
        .take(AUDIT_PAGE as usize)
        .map(|r| AuditView::new(t, zone, r))
        .collect();
    let csv_link = format!("/admin/audit.csv?{}", q.query_string());
    render(
        AuditPage {
            t,
            brand: &state.theme.brand,
            lang_next: Some("/admin/audit".into()),
            signed_in: true,
            csrf: &admin.0.session.csrf_token,
            section: "audit",
            f: q,
            rows: views,
            older,
            csv_link,
        },
        locale,
    )
}

/// One CSV cell (RFC 4180) that a spreadsheet will not run as a formula: a cell starting
/// with `=`, `+`, `-`, `@`, tab or CR gets a leading `'` (OWASP "CSV Injection").
pub fn csv_cell(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) || guarded.starts_with(' ') || guarded.ends_with(' ') {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn audit_csv(rows: &[audit::Row]) -> String {
    let mut out =
        String::from("\u{feff}seq,ts,actor_type,actor_id,action,target,result,ip,details,hash,repeated\r\n");
    for r in rows {
        // Merged radius.reject rows: the attempts the row stands for (design §8.3).
        let repeated = serde_json::from_str::<Value>(&r.details)
            .ok()
            .and_then(|d| d.get("repeated")?.as_u64())
            .map(|n| n.to_string())
            .unwrap_or_default();
        let cells = [
            r.seq.to_string(),
            rfc3339_ms(r.ts),
            r.actor_type.clone(),
            r.actor_id.clone().unwrap_or_default(),
            r.action.clone(),
            r.target.clone().unwrap_or_default(),
            r.result.clone(),
            r.ip.clone().unwrap_or_default(),
            r.details.clone(),
            hex::encode(&r.hash),
            repeated,
        ];
        let line: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

pub(super) async fn audit_csv_download(
    State(state): State<AppState>,
    admin: AdminAuthed,
    Query(q): Query<AuditQuery>,
) -> Result<Response, AppError> {
    let zone = &state.config.ui.time_zone;
    let q = q.clean(zone);
    let mut f = q.filter(zone, CSV_MAX_ROWS);
    f.before_seq = None;
    let rows = audit::list(&state.pool, &f).await?;
    let by = admin.by();
    admin::record_export(&state.pool, &by, q.as_json(), rows.len()).await;
    admin::count("audit_export", &by);
    let name = format!(
        "attachment; filename=\"ikepass-audit-{}.csv\"",
        crate::storage::now_ms() / 1000
    );
    let mut resp = audit_csv(&rows).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&name) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

// --- policy -----------------------------------------------------------------------------

/// The effective configuration as TOML. Secrets are never in the configuration (only the
/// names of the environment variables that hold them); webhook URLs are cut to their
/// origin because their paths often carry a token.
pub fn policy_toml(cfg: &Config) -> String {
    let mut v = serde_json::to_value(cfg).unwrap_or(Value::Null);
    if let Some(hooks) = v.pointer_mut("/notify/webhook").and_then(Value::as_array_mut) {
        for h in hooks {
            if let Some(url) = h.get("url").and_then(Value::as_str) {
                let origin = url::Url::parse(url)
                    .map(|u| format!("{}/…", u.origin().ascii_serialization()))
                    .unwrap_or_default();
                h["url"] = json!(origin);
            }
        }
    }
    fn strip_nulls(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.retain(|_, x| !x.is_null());
                m.values_mut().for_each(strip_nulls);
            }
            Value::Array(a) => a.iter_mut().for_each(strip_nulls),
            _ => {}
        }
    }
    strip_nulls(&mut v);
    toml::to_string_pretty(&v).unwrap_or_else(|e| format!("# cannot render: {e}"))
}

#[derive(Template)]
#[template(path = "admin_policy.html")]
struct PolicyPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    section: &'static str,
    toml: String,
}

pub(super) async fn policy(
    State(state): State<AppState>,
    admin: AdminAuthed,
    Lang(locale): Lang,
) -> Result<Response, AppError> {
    render(
        PolicyPage {
            t: i18n::ui(locale),
            brand: &state.theme.brand,
            lang_next: Some("/admin/policy".into()),
            signed_in: true,
            csrf: &admin.0.session.csrf_token,
            section: "policy",
            toml: policy_toml(&state.config),
        },
        locale,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_rejects_show_their_count() {
        let tokyo = DisplayZone::parse("Asia/Tokyo").unwrap();
        // 2026-11-18 11:05:13 / 11:06:10 UTC
        let d = json!({ "reason": "no_approval", "repeated": 12,
            "first_at": 1_794_999_913_000i64, "last_at": 1_794_999_970_000i64 });
        assert_eq!(
            repeated_label(i18n::ui(Locale::Ja), &tokyo, &d).unwrap(),
            "同じ拒否 ×12（20:05:13〜20:06:10）"
        );
        assert_eq!(
            repeated_label(i18n::ui(Locale::En), &tokyo, &d).unwrap(),
            "Same rejection ×12 (20:05:13 – 20:06:10)"
        );
        assert!(repeated_label(i18n::ui(Locale::Ja), &tokyo, &json!({ "reason": "x" })).is_none());

        let row = |details: &str| audit::Row {
            seq: 1,
            ts: 0,
            actor_type: "radius".into(),
            actor_id: None,
            action: "radius.reject".into(),
            target: None,
            result: "reject".into(),
            ip: None,
            details: details.into(),
            hash: vec![0],
        };
        let csv = audit_csv(&[row(&d.to_string()), row("{}")]);
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].ends_with(",hash,repeated"));
        assert!(lines[1].ends_with(",00,12"), "{}", lines[1]);
        assert!(lines[2].ends_with(",00,"), "{}", lines[2]);
    }

    #[test]
    fn csv_cells_cannot_become_formulas() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("=1+2"), "'=1+2");
        assert_eq!(csv_cell("+cmd"), "'+cmd");
        assert_eq!(csv_cell("-2"), "'-2");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("\tx"), "'\tx");
        assert_eq!(csv_cell("\rx"), "\"'\rx\"");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(
            csv_cell("=HYPERLINK(\"x\",\"y\")"),
            "\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\""
        );
        assert_eq!(csv_cell("{\"a\":1}"), "\"{\"\"a\"\":1}\"");
        assert_eq!(csv_cell(""), "");
    }

    #[test]
    fn audit_cards() {
        let row = |action: &str, result: &str| {
            audit::Row {
            seq: 7,
            ts: 1_795_016_400_000,
            actor_type: "radius".into(),
            actor_id: Some("gw1".into()),
            action: action.into(),
            target: Some("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b".into()),
            result: result.into(),
            ip: None,
            details: r#"{"login_name":"alice+k7mq@vpn.example.com","reason":"not_approved","nas":"gw1","calling_station":null}"#.into(),
            hash: vec![],
        }
        };
        let t = i18n::ui(crate::config::Locale::Ja);
        let tokyo = DisplayZone::parse("Asia/Tokyo").unwrap();
        let v = AuditView::new(t, &tokyo, row("radius.reject", "reject"));
        assert_eq!(v.ts, "2026-11-19 00:40 JST");
        assert_eq!(v.action_label.as_deref(), Some("VPN 接続を拒否"));
        assert_eq!((v.tone, v.result_label.as_str()), ("wait", "拒否"));
        let labels: Vec<&str> = v.facts.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(labels, ["ログイン名", "端末", "理由", "ゲートウェイ", "実行者"]);
        assert!(
            v.details_pretty.contains("\n  \"login_name\""),
            "{}",
            v.details_pretty
        );
        let unknown = AuditView::new(t, &tokyo, row("future.thing", "fail"));
        assert_eq!((unknown.action_label, unknown.tone), (None, "fail"));
    }

    #[test]
    fn dates_in_the_display_zone() {
        let utc = DisplayZone::utc();
        let q = AuditQuery {
            from: "1970-01-02".into(),
            to: "1970-01-02".into(),
            ..AuditQuery::default()
        }
        .clean(&utc);
        let f = q.filter(&utc, 10);
        assert_eq!((f.from_ms, f.to_ms), (Some(86_400_000), Some(172_800_000)));
        let bad = AuditQuery {
            from: "2026-02-30".into(),
            to: "x".into(),
            ..AuditQuery::default()
        }
        .clean(&utc);
        assert!(bad.from.is_empty() && bad.to.is_empty());
        // New York 2026-03-08 has 23 hours (DST starts): 05:00 UTC to 04:00 UTC next day.
        let ny = DisplayZone::parse("America/New_York").unwrap();
        let q = AuditQuery {
            from: "2026-03-08".into(),
            to: "2026-03-08".into(),
            ..AuditQuery::default()
        };
        let f = q.filter(&ny, 10);
        assert_eq!(f.to_ms.unwrap() - f.from_ms.unwrap(), 23 * 3_600_000);
    }
}
