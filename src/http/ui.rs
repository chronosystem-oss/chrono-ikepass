/*
 * chrono-ikepass
 * ui.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Signed-in user pages: device list, issuance, detail, rename, approve, revoke, rotate,
//! pickup (design §4.3).

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use secrecy::ExposeSecret;
use serde::Deserialize;
use uuid::Uuid;

use super::client_ip::ClientIp;
use super::error::{AppError, Code};
use super::i18n::{self, Lang, Ui};
use super::notice::{self, Notice};
use super::session::{self, Authed};
use super::{AppState, hold_own_tunnel};
use crate::approvals::{self, ApprovalError};
use crate::config::Locale;
use crate::devices::{self, Device, DeviceError, IssueRequest, PickupError, PickupStep};
use crate::domain::device::{DeviceStatus, Os, RevokeReason};
use crate::domain::purpose::Purpose;
use crate::profile::{self, Format, android};
use crate::storage::now_ms;
use crate::timezone::DisplayZone;

fn render(page: impl Template, locale: Locale) -> Result<Response, AppError> {
    let body = page.render().map_err(AppError::internal)?;
    let mut resp = Html(body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    i18n::mark(&mut resp, locale);
    Ok(resp)
}

fn see_other(path: &str) -> Response {
    Redirect::to(path).into_response()
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[derive(Template)]
#[template(path = "reauth.html")]
struct ReauthPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    message: String,
    login: String,
    back: &'a str,
}

/// A POST that needs a recent sign-in (`purpose`) without one (design §4.3).
///
/// Not a redirect: CSP `form-action 'self'` also covers the redirects that follow a form
/// submission, so a 303 to `/login` and on to the `IdP`'s origin is blocked by Safari and
/// Chrome without a word. This page links to `/login` instead (a GET navigation, which
/// form-action does not cover). The sign-in returns to `back` with the `reauth-<action>`
/// notice; the action itself is not replayed, the user presses its button again.
fn fresh_auth_needed(
    state: &AppState,
    auth: &Authed,
    headers: &HeaderMap,
    locale: Locale,
    purpose: Purpose,
    action: &str,
    back: &str,
) -> Result<Response, AppError> {
    let login = format!(
        "/login?purpose={purpose}&next={}",
        enc(&notice::to(back, &[&format!("reauth-{action}")], false))
    );
    if super::error::wants_json(headers.get(header::ACCEPT)) {
        return Err(AppError::new(Code::FreshAuthRequired).with_action(login));
    }
    let t = i18n::ui(locale);
    let label = t.get(notice::button(action));
    let mut resp = render(
        ReauthPage {
            t,
            brand: &state.theme.brand,
            lang_next: None,
            signed_in: true,
            csrf: &auth.session.csrf_token,
            message: t.fmt("reauth-message", &[("action", label)]),
            login,
            // The form for a new device itself sends a stale session to sign in.
            back: if back == "/devices/new" { "/devices" } else { back },
        },
        locale,
    )?;
    *resp.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
    Ok(resp)
}

/// Refusal log detail for [`Code::NoVpnClass`].
const NO_CLASS: &str = "no_vpn_class (no [[class_map]] rule matched the groups at the last sign-in)";

fn device_error(e: DeviceError) -> AppError {
    match e {
        DeviceError::InvalidLabel | DeviceError::InvalidOs | DeviceError::BadIdempotencyKey => {
            Code::BadRequest.into()
        }
        DeviceError::NoVpnClass => AppError::new(Code::NoVpnClass).with_detail(NO_CLASS),
        DeviceError::Limit => Code::DeviceLimit.into(),
        DeviceError::NotFound => Code::DeviceNotFound.into(),
        DeviceError::NotActive => Code::DeviceNotActive.into(),
        DeviceError::IdempotencyConflict => Code::IdempotencyConflict.into(),
        other => AppError::internal(other),
    }
}

pub(super) struct DeviceView {
    id: Uuid,
    label: String,
    os_name: &'static str,
    status: &'static str,
    login_name: String,
    created: String,
    expires: String,
    approval: String,
    /// Time left on the approval, e.g. `left: 8h 12m`.
    approval_left: Option<String>,
    approved: bool,
    /// Active with a valid credential: may be (re-)approved.
    can_approve: bool,
    live: bool,
    replaces: Option<Uuid>,
    /// Badge style of the status: `ok`, `wait` or `off`.
    tone: &'static str,
}

impl DeviceView {
    fn new(t: &'static Ui, zone: &DisplayZone, d: Device, now: i64) -> Self {
        let live = d.status.is_live();
        let can_approve = d.status == DeviceStatus::Active && d.expires_at > now;
        let until = d.approval_until.filter(|u| can_approve && *u > now);
        Self {
            approval_left: until.map(|u| t.fmt("remaining", &[("time", &t.duration(u - now))])),
            approved: until.is_some(),
            can_approve,
            id: d.id,
            os_name: t.os_name(d.os),
            status: t.status(d.status),
            created: zone.format_ms(d.created_at),
            expires: zone.format_ms(d.expires_at),
            approval: until.map_or_else(|| t.get("none").into(), |u| zone.format_ms(u)),
            label: d.label,
            login_name: d.login_name,
            tone: status_tone(d.status),
            live,
            replaces: d.replaces_device_id,
        }
    }
}

#[derive(Template)]
#[template(path = "devices.html")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "template context; each flag is read by the template"
)]
struct DevicesPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    devices: Vec<DeviceView>,
    has_class: bool,
    at_limit: bool,
    any_live: bool,
    is_admin: bool,
    notices: Vec<Notice>,
}

/// `?notice=` set by a redirect after an action.
#[derive(Deserialize, Default)]
pub(super) struct NoticeQuery {
    #[serde(default)]
    notice: String,
}

impl NoticeQuery {
    fn notices(&self, t: &Ui) -> Vec<Notice> {
        notice::parse(t, &self.notice)
    }
}

pub(super) async fn list(
    State(state): State<AppState>,
    auth: Authed,
    Lang(locale): Lang,
    Query(n): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let mut conn = state.pool.acquire().await?;
    let rows = devices::list(&mut conn, auth.user.id).await?;
    let now = now_ms();
    let live = rows.iter().filter(|d| d.status.is_live()).count();
    render(
        DevicesPage {
            t,
            brand: &state.theme.brand,
            lang_next: Some("/devices".into()),
            signed_in: true,
            csrf: &auth.session.csrf_token,
            has_class: auth.user.vpn_class.is_some(),
            at_limit: live >= state.config.policy.max_devices_per_user as usize,
            any_live: live > 0,
            is_admin: auth.session.is_admin,
            notices: n.notices(t),
            devices: rows
                .into_iter()
                .map(|d| DeviceView::new(t, &state.config.ui.time_zone, d, now))
                .collect(),
        },
        locale,
    )
}

#[derive(Template)]
#[template(path = "device_new.html")]
struct NewDevicePage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    idempotency_key: String,
    /// (value, label, selected)
    os_options: Vec<(&'static str, &'static str, bool)>,
    notices: Vec<Notice>,
}

/// Best guess from the User-Agent; the user can change it.
/// Badge style of a status: `ok`, `wait` or `off`.
pub(super) fn status_tone(s: DeviceStatus) -> &'static str {
    match s {
        DeviceStatus::Active => "ok",
        DeviceStatus::PendingAdmin => "wait",
        DeviceStatus::Revoked | DeviceStatus::Expired => "off",
    }
}

fn suggest_os(headers: &HeaderMap) -> Os {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if ua.contains("iPhone") || ua.contains("iPod") {
        Os::Ios
    } else if ua.contains("iPad") {
        Os::Ipados
    } else if ua.contains("Android") {
        Os::Android
    } else if ua.contains("Macintosh") {
        Os::Macos
    } else if ua.contains("Windows") {
        Os::Windows
    } else {
        Os::Other
    }
}

fn issue_login() -> Response {
    see_other("/login?purpose=issue&next=/devices/new")
}

pub(super) async fn new_form(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Lang(locale): Lang,
    Query(n): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    if auth.user.vpn_class.is_none() {
        return Err(AppError::new(Code::NoVpnClass).with_detail(NO_CLASS));
    }
    let mut conn = state.pool.acquire().await?;
    if devices::count_live(&mut conn, auth.user.id).await?
        >= i64::from(state.config.policy.max_devices_per_user)
    {
        return Err(Code::DeviceLimit.into());
    }
    if !auth.session.is_fresh_for(Purpose::Issue, now_ms()) {
        return Ok(issue_login());
    }
    render(
        NewDevicePage {
            t,
            brand: &state.theme.brand,
            lang_next: Some("/devices/new".into()),
            signed_in: true,
            csrf: &auth.session.csrf_token,
            idempotency_key: Uuid::now_v7().to_string(),
            os_options: {
                let suggested = suggest_os(&headers);
                Os::ALL
                    .iter()
                    .map(|o| (o.as_str(), t.os_name(*o), *o == suggested))
                    .collect()
            },
            notices: n.notices(t),
        },
        locale,
    )
}

#[derive(Deserialize)]
pub(super) struct IssueForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    idempotency_key: String,
}

fn idem_key<'a>(headers: &'a HeaderMap, form: &'a str) -> &'a str {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().trim_matches('"'))
        .filter(|v| !v.is_empty())
        .unwrap_or(form)
}

async fn issue_common(
    state: &AppState,
    auth: &Authed,
    req: IssueRequest,
    key: &str,
) -> Result<Response, AppError> {
    let now = now_ms();
    if !auth.session.is_fresh_for(Purpose::Issue, now) {
        return Err(AppError::new(Code::FreshAuthRequired).with_action("/login?purpose=issue"));
    }
    state
        .limits
        .issue
        .check(&auth.user.id.to_string())
        .map_err(AppError::rate_limited)?;
    let ctx = context(state, auth);
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let issued = devices::issue(&mut tx, &state.config, &state.keyring, &ctx, &req, key)
        .await
        .map_err(device_error)?;
    tx.commit().await?;
    if !issued.replayed {
        tracing::info!(device = %issued.device_id, user = %auth.user.id, "device issued");
    }
    Ok(see_other(&format!("/p/{}", issued.token.expose())))
}

pub(super) async fn issue(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Lang(locale): Lang,
    Form(f): Form<IssueForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    if !auth.session.is_fresh_for(Purpose::Issue, now_ms()) {
        return fresh_auth_needed(
            &state,
            &auth,
            &headers,
            locale,
            Purpose::Issue,
            "issue",
            "/devices/new",
        );
    }
    let key = idem_key(&headers, &f.idempotency_key).to_owned();
    let os = devices::check_os(&f.os).map_err(device_error)?;
    let req = IssueRequest {
        label: f.label,
        os,
        replaces: None,
    };
    issue_common(&state, &auth, req, &key).await
}

#[derive(Template)]
#[template(path = "device.html")]
struct DevicePage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    d: DeviceView,
    idempotency_key: String,
    notices: Vec<Notice>,
}

async fn owned(state: &AppState, auth: &Authed, id: Uuid) -> Result<Device, AppError> {
    let mut conn = state.pool.acquire().await?;
    devices::get(&mut conn, auth.user.id, id)
        .await?
        .ok_or_else(|| Code::DeviceNotFound.into())
}

pub(super) async fn detail(
    State(state): State<AppState>,
    auth: Authed,
    Path(id): Path<Uuid>,
    Lang(locale): Lang,
    Query(n): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let d = owned(&state, &auth, id).await?;
    render(
        DevicePage {
            t,
            brand: &state.theme.brand,
            lang_next: Some(format!("/devices/{id}")),
            signed_in: true,
            csrf: &auth.session.csrf_token,
            d: DeviceView::new(t, &state.config.ui.time_zone, d, now_ms()),
            idempotency_key: Uuid::now_v7().to_string(),
            notices: n.notices(t),
        },
        locale,
    )
}

#[derive(Template)]
#[template(path = "device_review.html")]
struct ReviewPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    d: DeviceView,
}

/// Design §8.6: the "not you? revoke" link of the issuance email lands here after sign-in.
/// Opening it changes nothing; revoking takes the button (POST + CSRF).
pub(super) async fn review(
    State(state): State<AppState>,
    auth: Authed,
    Path(id): Path<Uuid>,
    Lang(locale): Lang,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let d = owned(&state, &auth, id).await?;
    render(
        ReviewPage {
            t,
            brand: &state.theme.brand,
            lang_next: Some(format!("/devices/{id}/review")),
            signed_in: true,
            csrf: &auth.session.csrf_token,
            d: DeviceView::new(t, &state.config.ui.time_zone, d, now_ms()),
        },
        locale,
    )
}

#[derive(Deserialize)]
pub(super) struct RenameForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    label: String,
}

pub(super) async fn rename(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<RenameForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    devices::rename(&mut tx, &auth.user, id, &f.label, auth.ip.clone())
        .await
        .map_err(device_error)?;
    tx.commit().await?;
    Ok(see_other(&notice::to(
        &format!("/devices/{id}"),
        &["renamed"],
        false,
    )))
}

#[derive(Deserialize)]
pub(super) struct RevokeForm {
    #[serde(default)]
    csrf: String,
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<RevokeForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = now_ms();
    let changed = devices::revoke(
        &mut tx,
        &state.config,
        &auth.user,
        id,
        RevokeReason::User,
        auth.ip.clone(),
    )
    .await
    .map_err(device_error)?;
    let held = changed && hold_own_tunnel(&state, &mut tx, auth.ip.as_deref(), since).await?;
    tx.commit().await?;
    if changed {
        state.dae.wake();
    }
    Ok(see_other(&notice::to("/devices", &["revoked"], held)))
}

pub(super) async fn revoke_all(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Form(f): Form<RevokeForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = now_ms();
    let ids = devices::revoke_all(&mut tx, &state.config, &auth.user, auth.ip.clone())
        .await
        .map_err(device_error)?;
    let held = !ids.is_empty() && hold_own_tunnel(&state, &mut tx, auth.ip.as_deref(), since).await?;
    tx.commit().await?;
    if !ids.is_empty() {
        state.dae.wake();
    }
    let done: &[&str] = if ids.is_empty() { &[] } else { &["revoked-all"] };
    Ok(see_other(&notice::to("/devices", done, held)))
}

#[derive(Deserialize)]
pub(super) struct RotateForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    idempotency_key: String,
}

/// Design §2.9: a new device replaces the old one. Revoking the old device on the new
/// device's first connection (M2/M3) or after `rotation_grace_days` (scheduler) is not in M1.
pub(super) async fn rotate(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Lang(locale): Lang,
    Form(f): Form<RotateForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let old = owned(&state, &auth, id).await?;
    if !auth.session.is_fresh_for(Purpose::Issue, now_ms()) {
        let back = format!("/devices/{id}");
        return fresh_auth_needed(&state, &auth, &headers, locale, Purpose::Issue, "rotate", &back);
    }
    let key = idem_key(&headers, &f.idempotency_key).to_owned();
    let req = IssueRequest {
        label: old.label,
        os: old.os,
        replaces: Some(id),
    };
    issue_common(&state, &auth, req, &key).await
}

fn approval_error(e: ApprovalError) -> AppError {
    match e {
        ApprovalError::NotFound => Code::DeviceNotFound.into(),
        ApprovalError::NotActive => Code::DeviceNotActive.into(),
        ApprovalError::NoVpnClass => AppError::new(Code::NoVpnClass).with_detail(NO_CLASS),
        ApprovalError::Db(e) => AppError::internal(e),
    }
}

/// Country / ASN of the browser when `[geo]` is on.
fn geo_of(state: &AppState, ip: Option<&str>) -> crate::radius::geo::GeoInfo {
    match (state.radius.geo(), ip.and_then(|i| i.parse().ok())) {
        (Some(g), Some(ip)) if state.config.geo.enabled => g.lookup(ip),
        _ => crate::radius::geo::GeoInfo::default(),
    }
}

fn context<'a>(state: &AppState, auth: &'a Authed) -> devices::Context<'a> {
    devices::Context {
        geo: geo_of(state, auth.ip.as_deref()),
        user: &auth.user,
        session_id: auth.session.id,
        ip: auth.ip.clone(),
        auth_time: auth.session.auth_time,
        acr: auth.session.acr.clone(),
        amr: auth.session.amr_list(),
        operator: None,
    }
}

#[derive(Deserialize)]
pub(super) struct ApprovalForm {
    #[serde(default)]
    csrf: String,
    /// `/devices` when the button is on the list; anything else returns to the device.
    #[serde(default)]
    next: String,
}

impl ApprovalForm {
    fn back(&self, id: Uuid) -> String {
        if self.next == "/devices" {
            self.next.clone()
        } else {
            format!("/devices/{id}")
        }
    }
}

/// Design §2.5: approves one device after a fresh sign-in (`approval_max_age_secs` /
/// `acr_values`). Without one the browser gets the sign-in page of [`fresh_auth_needed`]
/// and comes back to press the button again.
pub(super) async fn approve(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Lang(locale): Lang,
    Form(f): Form<ApprovalForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    if !approvals::session_may_approve(&auth.session, &state.config.policy, now_ms()) {
        // The device must exist and be the caller's before sending them to the IdP.
        owned(&state, &auth, id).await?;
        let back = f.back(id);
        return fresh_auth_needed(
            &state,
            &auth,
            &headers,
            locale,
            Purpose::Approve,
            "approve",
            &back,
        );
    }
    state
        .limits
        .approve
        .check(&auth.user.id.to_string())
        .map_err(AppError::rate_limited)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let created = approvals::approve(&mut tx, &state.config, &context(&state, &auth), id)
        .await
        .map_err(approval_error)?;
    tx.commit().await?;
    tracing::info!(device = %id, user = %auth.user.id, until = created.expires_at, "device approved");
    Ok(see_other(&notice::to(&f.back(id), &["approved"], false)))
}

/// Design §2.8: ends the approval and disconnects the device; the device stays active.
pub(super) async fn revoke_approval(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(f): Form<ApprovalForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = now_ms();
    let ended = approvals::revoke(&mut tx, &context(&state, &auth), id)
        .await
        .map_err(approval_error)?;
    let held = ended > 0 && hold_own_tunnel(&state, &mut tx, auth.ip.as_deref(), since).await?;
    tx.commit().await?;
    if ended > 0 {
        state.dae.wake();
    }
    Ok(see_other(&notice::to(&f.back(id), &["approval-revoked"], held)))
}

/// What the pickup page shows for the device's OS (design §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PickupKind {
    Ios,
    MacOs,
    Windows,
    Android,
    Other,
}

impl PickupKind {
    fn for_os(os: Os) -> Self {
        match os {
            Os::Ios | Os::Ipados => PickupKind::Ios,
            Os::Macos => PickupKind::MacOs,
            Os::Windows => PickupKind::Windows,
            Os::Android => PickupKind::Android,
            Os::Other => PickupKind::Other,
        }
    }
}

#[derive(Template)]
#[template(path = "pickup.html")]
struct PickupPage<'a> {
    t: &'a Ui,
    brand: &'a crate::theme::Brand,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
    /// (URL, button label) of the profile download.
    download: Option<(String, &'a str)>,
    steps: Vec<String>,
    /// Windows: the command that runs the script.
    command: Option<String>,
    /// Windows: what to do when the script could not save the password.
    fallback: Option<&'a str>,
    android_fields: Vec<android::Field>,
    server: &'a str,
    remote_id: &'a str,
    login_name: &'a str,
    secret: &'a str,
    /// Issued, or issued to replace a device (rotate).
    notices: Vec<Notice>,
}

fn steps(t: &Ui, kind: PickupKind, vpn: &crate::config::VpnConfig, file: &str) -> Vec<String> {
    let ids: &[&str] = match kind {
        PickupKind::Ios => &["steps-ios-1", "steps-ios-2", "steps-ios-3", "steps-ios-4"],
        PickupKind::MacOs => &["steps-macos-1", "steps-macos-2", "steps-macos-3", "steps-macos-4"],
        PickupKind::Windows if vpn.windows_embed_secret => &[
            "steps-windows-1",
            "steps-windows-2",
            "steps-windows-3",
            "steps-windows-4",
            "steps-windows-5",
            "steps-windows-6",
        ],
        // S-4: the script has no password; it is pasted at the first connection.
        PickupKind::Windows => &[
            "steps-windows-1",
            "steps-windows-2",
            "steps-windows-3",
            "steps-windows-nosecret-4",
            "steps-windows-nosecret-5",
            "steps-windows-nosecret-6",
        ],
        PickupKind::Android => &["android-intro"],
        PickupKind::Other => &["steps-other-1"],
    };
    ids.iter()
        .map(|id| t.fmt(id, &[("file", file), ("name", &vpn.display_name)]))
        .collect()
}

/// `powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\ikepass-alice-k7mq.ps1"`.
/// The file name is ASCII letters, digits, `.` and `-` only ([`profile::file_stem`]).
fn windows_command(file: &str) -> String {
    format!("powershell -ExecutionPolicy Bypass -File \"$HOME\\Downloads\\{file}\"")
}

fn pickup_error(e: PickupError) -> AppError {
    match e {
        PickupError::Used => Code::TokenUsed.into(),
        PickupError::Expired => Code::TokenExpired.into(),
        PickupError::WrongSession => AppError::new(Code::Forbidden).with_detail("pickup_other_session"),
        PickupError::NotActive => Code::DeviceNotActive.into(),
        PickupError::Device(d) => device_error(d),
    }
}

async fn release(
    state: &AppState,
    ip: Option<Extension<ClientIp>>,
    auth: Option<Authed>,
    token: &str,
    step: PickupStep,
) -> Result<(Authed, devices::Released), AppError> {
    let ip = ip.map_or_else(|| "unknown".into(), |c| c.0.0.to_string());
    state.limits.pickup.check(&ip).map_err(AppError::rate_limited)?;
    // Bound to the browser session that issued it (design §2.4).
    let auth = auth.ok_or(Code::AuthRequired)?;
    if token.len() != 43 {
        return Err(Code::TokenExpired.into());
    }
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let released = devices::pickup(
        &mut tx,
        &state.keyring,
        token,
        auth.session.id,
        &auth.user,
        step,
        auth.ip.clone(),
    )
    .await
    .map_err(pickup_error)?;
    tx.commit().await?;
    Ok((auth, released))
}

fn no_store(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

pub(super) async fn pickup_page(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    auth: Option<Authed>,
    Path(token): Path<String>,
    Lang(locale): Lang,
) -> Result<Response, AppError> {
    let t = i18n::ui(locale);
    let (auth, released) = release(&state, ip, auth, &token, PickupStep::Page).await?;
    let vpn = &state.config.vpn;
    let device = &released.device;
    let secret = released.secret.expose_secret();
    let kind = PickupKind::for_os(device.os);
    let format = Format::for_os(device.os);
    let file = match format {
        Some(Format::PowerShell) => profile::windows::filename(&device.login_name),
        _ => String::new(),
    };
    let download = format.map(|f| {
        let label = match f {
            Format::MobileConfig => t.get("download-profile"),
            Format::PowerShell => t.get("download-script"),
        };
        (format!("/p/{token}/{}", f.path()), label)
    });
    let android_fields = if kind == PickupKind::Android {
        android::fields(&profile::Input {
            device_id: device.id,
            lineage_id: device.lineage_id(),
            login_name: &device.login_name,
            secret,
            vpn,
            t,
        })
    } else {
        Vec::new()
    };
    let page = PickupPage {
        t,
        brand: &state.theme.brand,
        // Reloading would hit the single-use token; switch the language before issuing.
        lang_next: None,
        signed_in: true,
        csrf: &auth.session.csrf_token,
        download,
        steps: steps(t, kind, vpn, &file),
        command: (kind == PickupKind::Windows).then(|| windows_command(&file)),
        fallback: (kind == PickupKind::Windows).then(|| {
            if vpn.windows_embed_secret {
                t.get("windows-fallback")
            } else {
                t.get("windows-paste")
            }
        }),
        android_fields,
        server: &vpn.server_address,
        remote_id: &vpn.remote_identifier,
        login_name: &device.login_name,
        secret,
        notices: notice::text(
            t,
            if device.replaces_device_id.is_some() {
                "rotated"
            } else {
                "issued"
            },
        )
        .into_iter()
        .collect(),
    };
    let body = zeroize::Zeroizing::new(page.render().map_err(AppError::internal)?);
    let mut resp = no_store(Html(body.to_string()).into_response());
    i18n::mark(&mut resp, locale);
    Ok(resp)
}

async fn pickup_profile(
    state: AppState,
    ip: Option<Extension<ClientIp>>,
    auth: Option<Authed>,
    token: String,
    locale: Locale,
    expected: Format,
) -> Result<Response, AppError> {
    let (_, released) = release(&state, ip, auth, &token, PickupStep::Profile).await?;
    let format = Format::for_os(released.device.os).ok_or(Code::TokenExpired)?;
    // The payload is gone after this download, so a wrong path (e.g. install.ps1 for an
    // iPhone) still serves the device's own format rather than an error that wastes it.
    if format != expected {
        tracing::debug!(
            asked = expected.as_str(),
            served = format.as_str(),
            "profile path differs from device OS"
        );
    }
    let out = profile::render(
        format,
        &profile::Input {
            device_id: released.device.id,
            lineage_id: released.device.lineage_id(),
            login_name: &released.device.login_name,
            secret: released.secret.expose_secret(),
            vpn: &state.config.vpn,
            t: i18n::ui(locale),
        },
    )
    .map_err(AppError::internal)?;
    let disposition = format!("attachment; filename=\"{}\"", out.filename);
    let mut resp = out.body.to_vec().into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(out.content_type));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(no_store(resp))
}

pub(super) async fn pickup_mobileconfig(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    auth: Option<Authed>,
    Path(token): Path<String>,
    Lang(locale): Lang,
) -> Result<Response, AppError> {
    pickup_profile(state, ip, auth, token, locale, Format::MobileConfig).await
}

pub(super) async fn pickup_ps1(
    State(state): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    auth: Option<Authed>,
    Path(token): Path<String>,
    Lang(locale): Lang,
) -> Result<Response, AppError> {
    pickup_profile(state, ip, auth, token, locale, Format::PowerShell).await
}

pub(super) async fn static_css() -> Response {
    asset("text/css; charset=utf-8", crate::theme::APP_CSS)
}

pub(super) async fn static_js() -> Response {
    asset("text/javascript; charset=utf-8", crate::theme::APP_JS)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

/// Scripts never run in a theme SVG, also when it is opened on its own; its own `<style>`
/// still applies. The other security headers come from the public router.
pub(crate) const SVG_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox";

/// `GET /theme/{name}`: a file of `[ui] theme_dir`, from memory (see [`crate::theme`]).
pub(super) async fn theme_file(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(f) = state.theme.file(&name) else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let etag = format!("\"{}\"", f.version);
    let fresh = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    let mut resp = if fresh {
        axum::http::StatusCode::NOT_MODIFIED.into_response()
    } else {
        f.body.clone().into_response()
    };
    let h = resp.headers_mut();
    if !fresh {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(f.content_type));
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    if f.content_type == "image/svg+xml" {
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(SVG_CSP));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_exist_in_every_locale() {
        let vpn = crate::config::VpnConfig {
            domain: "vpn.example.com".into(),
            server_address: "vpn.example.com".into(),
            remote_identifier: "vpn.example.com".into(),
            display_name: "Example VPN".into(),
            on_demand: false,
            include_all_networks: false,
            windows_split_routes: Vec::new(),
            windows_embed_secret: true,
        };
        for l in crate::i18n::LOCALES {
            let t = i18n::ui(l);
            for kind in [
                PickupKind::Ios,
                PickupKind::MacOs,
                PickupKind::Windows,
                PickupKind::Android,
                PickupKind::Other,
            ] {
                for s in steps(t, kind, &vpn, "f.ps1") {
                    assert!(!s.starts_with("steps-") && !s.starts_with("android-"), "{s}");
                }
            }
            let w = steps(t, PickupKind::Windows, &vpn, "ikepass-a-b.ps1").join(" ");
            assert!(w.contains("ikepass-a-b.ps1") && w.contains("Example VPN"), "{w}");
            let mut paste = vpn.clone();
            paste.windows_embed_secret = false;
            let p = steps(t, PickupKind::Windows, &paste, "ikepass-a-b.ps1");
            assert_ne!(p, steps(t, PickupKind::Windows, &vpn, "ikepass-a-b.ps1"));
            assert!(p.iter().all(|s| !s.starts_with("steps-")), "{p:?}");
        }
    }

    #[test]
    fn windows_command_line() {
        assert_eq!(
            windows_command("ikepass-alice-k7mq.ps1"),
            r#"powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\ikepass-alice-k7mq.ps1""#
        );
    }
}
