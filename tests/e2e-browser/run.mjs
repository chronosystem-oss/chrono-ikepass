/*
 * chrono-ikepass
 * run.mjs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

// Drives real browsers through the user and admin pages, the normal paths and the error paths,
// the way a person on an iPhone or a desktop does it, and records what the browser sent with
// each form POST. Every scenario runs in a fresh browser with its own client address (nginx
// passes X-E2E-Client on as X-Forwarded-For), so the per-IP limits of one scenario do not
// touch another. Pages are in Japanese (the browser's language); error pages are checked
// against locales/ja.
//
//   node run.mjs <out-dir> webkit chromium
//
// Env: E2E_BASE_URL (ikepass behind nginx), E2E_IDP_ORIGIN, E2E_INTERNAL_URL and
// E2E_RADIUS_TOKEN (the rlm_rest listener), E2E_DB (the SQLite file, read and aged with the
// sqlite3 command), E2E_CONFIG ("a": the default config; "b": require_admin_approval,
// max_devices_per_user = 2, windows_embed_secret = false; "c": reauth = "acr_values"),
// E2E_ONLY (comma separated scenario names). One result file per scenario: <out-dir>/<config>-<engine>-<name>.json.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium, devices, webkit } from "playwright";

const BASE = process.env.E2E_BASE_URL ?? "https://vpn.localtest.me:8443";
const IDP = process.env.E2E_IDP_ORIGIN ?? "https://idp.localtest.me:9443";
const INTERNAL = process.env.E2E_INTERNAL_URL;
const RADIUS_AUTH = "Basic " + Buffer.from(`freeradius:${process.env.E2E_RADIUS_TOKEN ?? ""}`).toString("base64");
const DB = process.env.E2E_DB;
const CONFIG = process.env.E2E_CONFIG ?? "a";
const ONLY = (process.env.E2E_ONLY ?? "").split(",").filter(Boolean);
const [outDir, ...names] = process.argv.slice(2);
const engines = { webkit, chromium };
const profiles = { webkit: devices["iPhone 15"], chromium: devices["Desktop Chrome"] };

// The Japanese catalogue: error pages and labels are checked against its text.
const JA = Object.fromEntries(
  readFileSync(new URL("../../locales/ja/ikepass.ftl", import.meta.url), "utf8")
    .split("\n")
    .map((l) => /^([a-z0-9-]+) = (.*)$/.exec(l))
    .filter(Boolean)
    .map((m) => [m[1], m[2]]),
);
const slug = (code) => code.replace(/^E_/, "").toLowerCase().replaceAll("_", "-");

function check(ok, message) {
  if (!ok) throw new Error(message);
}

function cookieNames(cookie) {
  return (cookie ?? "").split(";").map((c) => c.trim().split("=")[0]).filter(Boolean);
}

function errorCode(html) {
  return /\bE_[A-Z_]+\b/.exec(html ?? "")?.[0] ?? null;
}

function sql(query) {
  return execFileSync("sqlite3", ["-cmd", ".timeout 5000", DB, query]).toString().trim();
}

const q = (s) => `'${String(s).replaceAll("'", "''")}'`;
const userId = (user) => `(SELECT id FROM users WHERE sub = ${q(`sub-${user}`)})`;
const uuid = (hex) => `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
const hexId = (id) => `X'${id.replaceAll("-", "")}'`;
const loginOf = (id) => sql(`SELECT login_name FROM devices WHERE id = ${hexId(id)}`);
const statusOf = (id) => sql(`SELECT status FROM devices WHERE id = ${hexId(id)}`);
const devicesOf = (user) => Number(sql(`SELECT COUNT(*) FROM devices WHERE user_id = ${userId(user)}`));

// --- page helpers -----------------------------------------------------------------------

async function signIn(page, user) {
  await page.waitForURL((u) => u.origin === IDP);
  await page.fill("#username", user);
  await page.fill("#password", "pw");
  await page.click("#kc-login");
}

/// Clicks and returns the response of the page it leads to (after redirects).
async function navClick(page, selector) {
  const [resp] = await Promise.all([page.waitForNavigation(), page.locator(selector).first().click()]);
  await page.waitForLoadState();
  return resp;
}

/// Submits a form built in the page, as a page of ikepass would (e.g. with another id).
async function postForm(page, action, fields) {
  const [resp] = await Promise.all([
    page.waitForNavigation(),
    page.evaluate(
      ([action, fields]) => {
        const f = document.createElement("form");
        f.method = "post";
        f.action = action;
        for (const [k, v] of Object.entries(fields)) {
          const i = document.createElement("input");
          i.type = "hidden";
          i.name = k;
          i.value = v;
          f.appendChild(i);
        }
        document.body.appendChild(f);
        f.submit();
      },
      [action, fields],
    ),
  ]);
  await page.waitForLoadState();
  return resp;
}

const csrfOf = (page) => page.getAttribute('input[name="csrf"]', "value");

/// The error page: status, code, and the Japanese title and message.
async function expectError(page, resp, status, code) {
  const html = await page.content();
  check(resp, `no response for ${code}`);
  check(resp.status() === status, `expected ${status} ${code}, got ${resp.status()} ${errorCode(html)} at ${page.url()}`);
  check(html.includes(`<code>${code}</code>`), `no ${code} on the page at ${page.url()}`);
  const title = JA[`error-${slug(code)}-title`];
  const message = JA[`error-${slug(code)}-message`];
  check((await page.textContent("h1")).trim() === title, `title is not "${title}"`);
  check((await page.textContent("main")).includes(message), `message "${message}" missing`);
  check((await page.getAttribute("html", "lang")) === "ja", "the error page is not in Japanese");
}

async function notices(page) {
  return page.locator("[data-notice]").evaluateAll((els) => els.map((e) => [e.getAttribute("data-notice"), e.className]));
}

async function expectNotice(page, code, tone = "success") {
  await page.waitForSelector(`[data-notice="${code}"]`, { timeout: 5000 }).catch(() => {});
  const got = await notices(page);
  const hit = got.find(([c]) => c === code);
  check(hit, `expected notice ${code} at ${page.url()}, got [${got.map((g) => g[0])}]`);
  check(hit[1].includes(`alert-${tone}`), `notice ${code} is not alert-${tone}`);
  check((await page.getAttribute(`[data-notice="${code}"]`, "role")) === "status", `notice ${code} has no role=status`);
}

/// Plain sign-in from the landing page (the IdP's SSO may skip its form).
async function signInPlain(page, user) {
  await page.goto(`${BASE}/`);
  await page.click('a[href="/login"]');
  await page.waitForURL((u) => u.origin === IDP || u.href === `${BASE}/devices`);
  if (new URL(page.url()).origin === IDP) await signIn(page, user);
  await page.waitForURL(`${BASE}/devices`);
}

async function signInForIssue(page, user) {
  await page.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await signIn(page, user);
  await page.waitForURL(`${BASE}/devices/new`);
}

/// Fills the form for a new device and submits; the browser is on the pickup page after.
async function issue(page, label, os) {
  if (new URL(page.url()).pathname !== "/devices/new") {
    await page.goto(`${BASE}/devices/new`);
    await page.waitForURL(`${BASE}/devices/new`);
  }
  await page.fill("#label", label);
  await page.check(`input[name="os"][value="${os}"]`);
  const resp = await navClick(page, 'form[action="/devices"] button[type="submit"]');
  check(/\/p\/[A-Za-z0-9_-]{43}$/.test(page.url()), `POST /devices answered ${resp?.status()} ${errorCode(await page.content())}`);
  return uuid(sql(`SELECT lower(hex(id)) FROM devices WHERE user_id = ${userId(page.__user)} ORDER BY created_at DESC LIMIT 1`));
}

/// Downloads the profile of the pickup page. Playwright's WebKit ignores a click on
/// <a download> (no request is made), so WebKit opens the link as a navigation, which is how
/// Safari treats a profile without the attribute.
async function download(page, result, link) {
  let d = await Promise.all([page.waitForEvent("download", { timeout: 5000 }), page.click(link)])
    .then(([d]) => ((result.download_via = "click"), d))
    .catch(() => null);
  if (!d) {
    const href = new URL(await page.getAttribute(link, "href"), page.url()).toString();
    [d] = await Promise.all([page.waitForEvent("download"), page.goto(href).catch(() => {})]);
    result.download_via = "navigation";
  }
  const file = join(outDir, `${CONFIG}-${result.browser}-${result.scenario}-${d.suggestedFilename()}`);
  await d.saveAs(file);
  return readFileSync(file, "utf8");
}

// rlm_rest `body = 'json'` request to the internal listener.
async function radius(endpoint, attrs) {
  const body = Object.fromEntries(Object.entries(attrs).map(([k, [type, v]]) => [k, { type, value: [v] }]));
  const r = await fetch(`${INTERNAL}/internal/v1/radius/${endpoint}`, {
    method: "POST",
    headers: { authorization: RADIUS_AUTH, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  check(r.status < 300, `radius ${endpoint}: ${r.status}`);
}

/// A VPN session of the device, as the gateway reports it.
async function openSession(login, framedIp) {
  const nas = { "NAS-IP-Address": ["ipaddr", "127.0.0.1"], "NAS-Identifier": ["string", "gw1"] };
  const station = "198.51.100.200[4500]";
  await radius("post-auth", { ...nas, "User-Name": ["string", login], "Calling-Station-Id": ["string", station] });
  await radius("accounting", {
    ...nas,
    "User-Name": ["string", login],
    "Acct-Status-Type": ["integer", "Start"],
    "Acct-Session-Id": ["string", `e2e-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`],
    "Framed-IP-Address": ["ipaddr", framedIp],
    "Calling-Station-Id": ["string", station],
  });
}

/// Another person in their own browser (and client address), e.g. the owner of a device.
async function otherBrowser(browser, result, user) {
  const ctx = await browser.newContext(result.contextOptions);
  const page = await ctx.newPage();
  page.__user = user;
  await page.setExtraHTTPHeaders({ "x-e2e-client": `198.18.${result.n}.2` });
  return { ctx, page };
}

// --- scenarios: normal paths ------------------------------------------------------------

// Landing, sign-in, the list, "add a device" with the step-up, iOS, the pickup page and the
// .mobileconfig.
async function issueIos(page, result) {
  await page.goto(`${BASE}/`);
  await page.click('a[href="/login"]');
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices`);
  check((await page.textContent("h1")).trim() === JA["devices"], "not the device list");
  await page.click('a[href="/devices/new"]');
  await signIn(page, result.user); // prompt=login for issuance
  await page.waitForURL(`${BASE}/devices/new`);
  await issue(page, "iPhone", "ios");
  await expectNotice(page, "issued");
  const text = await download(page, result, 'a[href$="/profile.mobileconfig"]');
  check(text.includes("com.apple.vpn.managed"), "the downloaded profile is not a VPN payload");
  result.profile_bytes = text.length;
}

async function issueMacos(page, result) {
  await signInForIssue(page, result.user);
  await issue(page, "Mac", "macos");
  const text = await download(page, result, 'a[href$="/profile.mobileconfig"]');
  check(text.includes("com.apple.vpn.managed"), "the downloaded profile is not a VPN payload");
}

// Windows: the script holds the password unless [vpn] windows_embed_secret = false (config b),
// where the page says to paste it at the first connection.
async function issueWindows(page, result) {
  await signInForIssue(page, result.user);
  await issue(page, "Laptop", "windows");
  const secret = (await page.textContent("code.secret")).trim();
  check((await page.textContent("code.command")).includes("powershell"), "no command line");
  const text = await download(page, result, 'a[href$="/install.ps1"]');
  check(text.includes("Add-VpnConnection"), "the script does not add a VPN connection");
  const embed = CONFIG === "a";
  check(text.includes(secret) === embed, `the script ${embed ? "lacks" : "holds"} the password`);
  if (!embed) check((await page.textContent("main")).includes(JA["windows-paste"]), "no paste hint");
  result.embedded = embed;
}

// Android: no file; the fields are copied one by one.
async function issueAndroid(page, result, context) {
  if (result.browser === "chromium") await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: BASE });
  await signInForIssue(page, result.user);
  await issue(page, "Pixel", "android");
  check((await page.locator("ol.fields > li").count()) >= 5, "too few Android fields");
  const button = page.locator("ol.fields button.copy").first();
  await button.click();
  await page.waitForFunction((el) => el.textContent === el.getAttribute("data-done"), await button.elementHandle(), { timeout: 3000 });
  check((await button.textContent()) === JA["copied"], "the button does not say copied");
}

// Presses a button whose POST needs a recent sign-in. CSP form-action also applies to the
// redirects after a form submission, so a 303 chain to the IdP's origin would be blocked
// (the page silently stays); ikepass answers with a page that links to /login instead.
async function pressNeedingSignIn(page, result, form, purpose, back, action) {
  await page.click(`${form} button[type="submit"]`);
  const where = await Promise.race([
    page.waitForSelector("#reauth-login", { timeout: 8000 }).then(() => "interstitial"),
    page.waitForURL((u) => u.origin === IDP, { timeout: 8000 }).then(() => "idp"),
  ]).catch(() => "stuck");
  result.steps.push({ pressed: form, where, url: page.url() });
  check(where === "interstitial", `${form}: ${where} at ${page.url()}`);
  check((await page.textContent("h1")).trim() === JA["reauth-title"], "not the sign-in page");
  const href = await page.getAttribute("#reauth-login", "href");
  const want = `/login?purpose=${purpose}&next=${encodeURIComponent(`${back}?notice=reauth-${action}`)}`;
  check(href === want, `login link ${href}, expected ${want}`);
  await page.click("#reauth-login");
  await signIn(page, result.user); // prompt=login
  // static/app.js drops ?notice= from the address once the page is shown.
  await page.waitForURL((u) => u.origin === new URL(BASE).origin && u.pathname === back);
  await expectNotice(page, `reauth-${action}`);
}

// A session without a recent sign-in: approve, then renew, each through the sign-in page and
// pressed again on return.
async function freshAuth(page, result) {
  result.console = [];
  result.steps = [];
  page.on("console", (m) => result.console.push(`${m.type()}: ${m.text()}`));
  await signInForIssue(page, result.user);
  await issue(page, "phone", "ios");
  // The IdP's SSO cookie skips its form: a session without a step-up.
  await page.goto(`${BASE}/login`);
  await page.waitForURL(`${BASE}/devices`);
  const device = await page.getAttribute("li.device .device-name a", "href");
  const id = device.split("/").pop();
  const approvals = () => Number(sql(`SELECT COUNT(*) FROM approvals WHERE device_id = ${hexId(id)}`));
  const before = approvals();
  await page.goto(`${BASE}${device}`);

  await pressNeedingSignIn(page, result, `form[action="${device}/approve"]`, "approve", device, "approve");
  check(approvals() === before, "returning from the sign-in approved");
  await navClick(page, `form[action="${device}/approve"] button[type="submit"]`);
  await expectNotice(page, "approved");
  check(approvals() === before + 1, "pressing again did not approve");

  await pressNeedingSignIn(page, result, `form[action="${device}/rotate"]`, "issue", device, "rotate");
  await navClick(page, `form[action="${device}/rotate"] button[type="submit"]`);
  check(/\/p\/[A-Za-z0-9_-]{43}$/.test(page.url()), `rotate did not reach the pickup page: ${page.url()}`);
  await expectNotice(page, "rotated");
  check(sql(`SELECT COUNT(*) FROM devices WHERE replaces_device_id = ${hexId(id)}`) === "1", "no replacing device");
}

// Approve again, cancel the approval, rename, revoke one, revoke all.
async function deviceActions(page, result) {
  await signInForIssue(page, result.user);
  const id = await issue(page, "phone", "ios");
  await page.goto(`${BASE}/devices/${id}`);
  // The issuance step-up approved it; the button now reads "approve again".
  const label = (await page.textContent(`form[action="/devices/${id}/approve"] button`)).trim();
  check(label === JA["extend-approval"], `not approved after issuance (${label})`);
  await navClick(page, `form[action="/devices/${id}/approve"] button`);
  await expectNotice(page, "approved");
  await navClick(page, `form[action="/devices/${id}/approval/revoke"] button`);
  await expectNotice(page, "approval-revoked");
  check(!(await notices(page)).some(([c]) => c === "disconnect-soon"), "disconnect-soon from outside the tunnel");
  check(sql(`SELECT COUNT(*) FROM approvals WHERE device_id = ${hexId(id)} AND revoked_at IS NULL`) === "0", "approval still open");

  await page.fill("#label", "work phone");
  await navClick(page, `form[action="/devices/${id}/rename"] button`);
  await expectNotice(page, "renamed");
  check((await page.textContent("h1")).trim() === "work phone", "the new name is not shown");

  const second = await issue(page, "tablet", "ipados");
  await page.goto(`${BASE}/devices/${second}`);
  await navClick(page, `form[action="/devices/${second}/revoke"] button`);
  check(new URL(page.url()).pathname === "/devices", "revoke did not return to the list");
  await expectNotice(page, "revoked");
  check(statusOf(second) === "revoked", "not revoked");

  await navClick(page, 'form[action="/devices/revoke-all"] button');
  await expectNotice(page, "revoked-all");
  check(statusOf(id) === "revoked", "revoke-all left a device");
  check(sql(`SELECT COUNT(*) FROM devices WHERE user_id = ${userId(result.user)} AND status = 'active'`) === "0", "an active device is left");
  check(!(await page.isVisible('form[action="/devices/revoke-all"]')), "revoke-all is still offered");
}

// Cancelling the approval from inside the device's own tunnel: the disconnect waits a few
// seconds and the page says so (the request comes from the session's Framed-IP-Address).
async function inTunnel(page, result) {
  await signInForIssue(page, result.user);
  const id = await issue(page, "phone", "ios");
  const framed = `10.64.30.${result.n}`;
  await openSession(loginOf(id), framed);
  await page.setExtraHTTPHeaders({ "x-e2e-client": framed });
  await page.goto(`${BASE}/devices/${id}`);
  await navClick(page, `form[action="/devices/${id}/approval/revoke"] button`);
  await expectNotice(page, "approval-revoked");
  await expectNotice(page, "disconnect-soon", "warning");
  const delay = Number(
    sql(
      `SELECT MAX(next_attempt_at - created_at) FROM dae_requests WHERE session_id IN (SELECT id FROM sessions WHERE device_id = ${hexId(id)})`,
    ),
  );
  check(delay >= 2000, `the disconnect was not delayed (${delay} ms)`);
}

// The language switch in the header: Japanese (the browser's language), English, back.
async function language(page, result) {
  await signInPlain(page, result.user);
  check((await page.getAttribute("html", "lang")) === "ja", "not Japanese at first");
  check((await page.textContent("h1")).trim() === JA["devices"], "Japanese heading missing");
  await navClick(page, 'form.lang button[value="en"]');
  check((await page.getAttribute("html", "lang")) === "en", "did not switch to English");
  check((await page.textContent("h1")).trim() === "Your devices", `English heading: ${await page.textContent("h1")}`);
  check(new URL(page.url()).pathname === "/devices", "the switch left the page");
  await navClick(page, 'form.lang button[value="ja"]');
  check((await page.getAttribute("html", "lang")) === "ja", "did not switch back");
}

async function logout(page, result, context) {
  await signInPlain(page, result.user);
  await navClick(page, 'form[action="/logout"] button');
  check(new URL(page.url()).pathname === "/", `logout went to ${page.url()}`);
  check(await page.isVisible('a[href="/login"]'), "no sign-in link after logout");
  const cookies = await context.cookies(BASE);
  check(!cookies.some((c) => c.name === "__Host-ikepass-session"), "the session cookie is still set");
  check(sql(`SELECT COUNT(*) FROM web_sessions WHERE user_id = ${userId(result.user)}`) === "0", "the session row is still there");
  // The list asks to sign in again.
  const asked = page.waitForRequest((r) => r.url().startsWith(`${BASE}/login`));
  await page.goto(`${BASE}/devices`).catch(() => {});
  await asked;
}

// Administrator: devices (search, filter, revoke), sessions (disconnect), the audit log
// (filter, CSV) and the policy page. A user in another browser owns the devices.
async function admin(page, result, context, browser) {
  const owner = `user-${result.user}`;
  const { ctx, page: up } = await otherBrowser(browser, result, owner);
  await signInForIssue(up, owner);
  const target = await issue(up, "phone", "ios");
  const other = await issue(up, "laptop", "macos");
  await ctx.close();
  await openSession(loginOf(other), `10.64.40.${result.n}`);

  await signInPlain(page, result.user);
  await page.goto(`${BASE}/admin`);
  check(new URL(page.url()).pathname === "/admin/devices", "/admin does not lead to the devices");
  await page.fill('form.filters input[name="q"]', owner);
  await page.selectOption('form.filters select[name="status"]', "active");
  await navClick(page, "form.filters button");
  const params = new URL(page.url()).searchParams;
  check(params.get("q") === owner && params.get("status") === "active", `filter URL ${page.url()}`);
  const listed = await page.textContent("main");
  check(listed.includes(loginOf(target)) && listed.includes(loginOf(other)), "the user's devices are not listed");
  await page.selectOption('form.filters select[name="status"]', "revoked");
  await navClick(page, "form.filters button");
  check(!(await page.textContent("main")).includes(loginOf(target)), "the revoked filter shows an active device");

  await page.goto(`${BASE}/admin/devices?q=${owner}`);
  await navClick(page, `form[action="/admin/devices/${target}/revoke"] button:visible`);
  await expectNotice(page, "admin-revoked");
  check(statusOf(target) === "revoked", "admin revoke did not revoke");

  await page.goto(`${BASE}/admin/sessions?q=${owner}`);
  check((await page.textContent("main")).includes(loginOf(other)), "the session is not listed");
  await navClick(page, 'form[action^="/admin/sessions/"] button:visible');
  await expectNotice(page, "admin-disconnected");
  const queued = sql(`SELECT COUNT(*) FROM dae_requests WHERE session_id IN (SELECT id FROM sessions WHERE device_id = ${hexId(other)})`);
  check(Number(queued) >= 1, "no Disconnect-Request queued");

  await page.goto(`${BASE}/admin/audit`);
  // On a phone the filters are folded away: open them as a person would.
  if (!(await page.isVisible('form.filters input[name="action"]'))) await page.click("details.filter-panel > summary");
  await page.fill('form.filters input[name="action"]', "device.revoke");
  await navClick(page, "form.filters button");
  check(new URL(page.url()).searchParams.get("action") === "device.revoke", "audit filter not applied");
  check((await page.textContent("main")).includes(target), "the admin revoke is not in the audit log");
  const csvHref = await page.getAttribute("p.filter-csv a", "href");
  check(csvHref.startsWith("/admin/audit.csv") && csvHref.includes("action=device.revoke"), `CSV link ${csvHref}`);
  const csv = await page.request.get(`${BASE}${csvHref}`);
  check(csv.status() === 200 && csv.headers()["content-type"].startsWith("text/csv"), `CSV ${csv.status()} ${csv.headers()["content-type"]}`);
  const body = await csv.text();
  check(body.split("\n")[0].includes("action") && body.includes("device.revoke") && body.includes(target), "CSV content");

  // A phone retrying after its approval ended: identical rejects become one row with a count
  // (the e2e config sets a 1 s window).
  const retrier = `nobody+${Math.random().toString(16).slice(2, 10)}@vpn.example.com`;
  const rejectOnce = () =>
    radius("post-auth-reject", {
      "User-Name": ["string", retrier],
      "NAS-IP-Address": ["ipaddr", "127.0.0.1"],
      "NAS-Identifier": ["string", "gw1"],
      "Calling-Station-Id": ["string", "198.51.100.201[4500]"],
    });
  await rejectOnce();
  await rejectOnce();
  await new Promise((r) => setTimeout(r, 1200));
  await rejectOnce();
  const rejectRows = sql(`SELECT COUNT(*) FROM audit_log WHERE action = 'radius.reject' AND json_extract(details, '$.login_name') = '${retrier}'`);
  check(Number(rejectRows) === 2, `merged rejects: ${rejectRows} rows`);
  await page.goto(`${BASE}/admin/audit?action=radius.reject`);
  const merged = await page.locator(".repeated:visible").first().textContent();
  check(/^同じ拒否 ×2（\d\d:\d\d:\d\d〜\d\d:\d\d:\d\d）$/.test(merged ?? ""), `merged label ${merged}`);
  const rcsv = await (await page.request.get(`${BASE}/admin/audit.csv?action=radius.reject`)).text();
  check(rcsv.split("\n")[0].trim().endsWith(",repeated") && rcsv.split("\n").some((l) => l.includes(retrier) && l.trim().endsWith(",2")), "CSV repeated column");

  const policy = await page.goto(`${BASE}/admin/policy`);
  check(policy.status() === 200 && (await page.textContent("pre.policy")).includes("max_devices_per_user"), "policy page");
}

// Config b: new devices wait for an administrator; allow one, reject the other.
async function adminPending(page, result, context, browser) {
  const owner = `user-${result.user}`;
  const { ctx, page: up } = await otherBrowser(browser, result, owner);
  await signInForIssue(up, owner);
  const allowMe = await issue(up, "phone", "ios");
  const rejectMe = await issue(up, "tablet", "ipados");
  await ctx.close();
  check(statusOf(allowMe) === "pending_admin" && statusOf(rejectMe) === "pending_admin", "not pending");

  await signInPlain(page, result.user);
  await page.goto(`${BASE}/admin/devices?status=pending_admin&q=${owner}`);
  await navClick(page, `form[action="/admin/devices/${allowMe}/allow"] button:visible`);
  await expectNotice(page, "admin-allowed");
  check(statusOf(allowMe) === "active", "allow did not activate");
  await page.goto(`${BASE}/admin/devices?status=pending_admin&q=${owner}`);
  await navClick(page, `form[action="/admin/devices/${rejectMe}/reject"] button:visible`);
  await expectNotice(page, "admin-rejected");
  const rejected = statusOf(rejectMe);
  check(rejected !== "pending_admin" && rejected !== "active", `reject left ${rejected}`);
}

// --- scenarios: error paths -------------------------------------------------------------

// A forged form token, then none: 403 E_CSRF and nothing issued. scripts/e2e-browser.sh then
// checks the refusal log names the route and the failed check, and holds no token.
async function forgedToken(page, result) {
  await signInForIssue(page, result.user);
  await page.fill("#label", "forged");
  await page.check('input[name="os"][value="ios"]');
  await page.evaluate(() => (document.querySelector('form[action="/devices"] input[name="csrf"]').value = "forged-token"));
  let resp = await navClick(page, 'form[action="/devices"] button[type="submit"]');
  await expectError(page, resp, 403, "E_CSRF");
  await page.goto(`${BASE}/devices/new`);
  await page.fill("#label", "missing");
  await page.check('input[name="os"][value="ios"]');
  await page.evaluate(() => document.querySelector('form[action="/devices"] input[name="csrf"]').remove());
  resp = await navClick(page, 'form[action="/devices"] button[type="submit"]');
  await expectError(page, resp, 403, "E_CSRF");
  check(devicesOf(result.user) === 0, "a device was issued");
}

// A form on another site (the IdP's origin: same registrable domain, so the Lax cookie goes
// along) posting to ikepass with a valid token: refused on the Origin.
async function crossOrigin(page, result) {
  await signInForIssue(page, result.user);
  const id = await issue(page, "phone", "ios");
  await page.goto(`${BASE}/devices`);
  const csrf = await csrfOf(page);
  await page.goto(`${IDP}/elsewhere`).catch(() => {});
  const resp = await postForm(page, `${BASE}/devices/${id}/revoke`, { csrf });
  result.origin_sent = (await resp.request().allHeaders())["origin"];
  await expectError(page, resp, 403, "E_CSRF");
  check(statusOf(id) === "active", "the cross-site POST revoked the device");
}

// An old sign-in tab resumed after a newer one replaced the flow cookie: ikepass restarts the
// sign-in once.
async function staleTab(page, result, context) {
  await page.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await page.waitForURL((u) => u.origin === IDP);
  const other = await context.newPage();
  await other.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await other.waitForURL((u) => u.origin === IDP);
  await other.close();
  await page.fill("#username", result.user);
  await page.fill("#password", "pw");
  const callback = page.waitForResponse((r) => r.url().startsWith(`${BASE}/oidc/callback`));
  await page.click("#kc-login");
  result.callback_status = (await callback).status();
  check(result.callback_status === 303, `callback answered ${result.callback_status}`);
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices/new`);
}

// The same twice: the restarted sign-in is not restarted again (403, no loop).
async function secondRestart(page, result, context) {
  await page.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await page.waitForURL((u) => u.origin === IDP);
  for (let round = 0; round < 2; round++) {
    const other = await context.newPage();
    await other.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
    await other.waitForURL((u) => u.origin === IDP);
    await other.close();
    await page.fill("#username", result.user);
    await page.fill("#password", "pw");
    const [resp] = await Promise.all([
      page.waitForResponse((r) => r.url().startsWith(`${BASE}/oidc/callback`)),
      page.click("#kc-login"),
    ]);
    if (round === 0) {
      check(resp.status() === 303, `first restart answered ${resp.status()}`);
      await page.waitForSelector("#kc-login");
    } else {
      await page.waitForLoadState();
      await expectError(page, resp, 403, "E_CSRF");
    }
  }
  check(sql(`SELECT COUNT(*) FROM users WHERE sub = ${q(`sub-${result.user}`)}`) === "0", "a user was created");
}

// The pickup page is shown once (reload: 410 E_TOKEN_USED), and a profile link past its
// expiry is 410 E_TOKEN_EXPIRED.
async function pickupOnce(page, result) {
  await signInForIssue(page, result.user);
  await issue(page, "phone", "ios");
  let resp = await page.reload();
  await expectError(page, resp, 410, "E_TOKEN_USED");
  const id = await issue(page, "mac", "macos");
  const href = await page.getAttribute('a[href$="/profile.mobileconfig"]', "href");
  sql(`UPDATE download_tokens SET expires_at = 0 WHERE device_id = ${hexId(id)}`);
  resp = await page.goto(`${BASE}${href}`);
  await expectError(page, resp, 410, "E_TOKEN_EXPIRED");
}

// Another user's device id, opened and posted to: 404 every time, nothing changes.
async function idor(page, result, context, browser) {
  const owner = `owner-${result.user}`;
  const { ctx, page: op } = await otherBrowser(browser, result, owner);
  await signInForIssue(op, owner);
  const id = await issue(op, "phone", "ios");
  await ctx.close();
  const approvals = sql(`SELECT COUNT(*) FROM approvals WHERE device_id = ${hexId(id)}`);

  await signInForIssue(page, result.user);
  let resp = await page.goto(`${BASE}/devices/${id}`);
  await expectError(page, resp, 404, "E_DEVICE_NOT_FOUND");
  resp = await page.goto(`${BASE}/devices/${id}/review`);
  await expectError(page, resp, 404, "E_DEVICE_NOT_FOUND");
  for (const action of ["approve", "approval/revoke", "rename", "rotate", "revoke"]) {
    await page.goto(`${BASE}/devices`);
    const csrf = await csrfOf(page);
    resp = await postForm(page, `/devices/${id}/${action}`, { csrf, label: "mine now", idempotency_key: `k-idor-${action}-${result.n}` });
    await expectError(page, resp, 404, "E_DEVICE_NOT_FOUND");
  }
  check(statusOf(id) === "active", "the device changed state");
  check(sql(`SELECT label FROM devices WHERE id = ${hexId(id)}`) === "phone", "the device was renamed");
  check(sql(`SELECT COUNT(*) FROM approvals WHERE device_id = ${hexId(id)}`) === approvals, "approvals changed");
  check(sql(`SELECT COUNT(*) FROM devices WHERE replaces_device_id = ${hexId(id)}`) === "0", "rotated");
}

// A signed-in user outside admin_groups: every admin page and action is 403.
async function nonAdmin(page, result) {
  page.__user = `user-${result.user}`;
  await signInPlain(page, page.__user);
  check(!(await page.isVisible('a[href="/admin/devices"]')), "the admin link is shown");
  for (const path of ["/admin", "/admin/devices", "/admin/sessions", "/admin/audit", "/admin/audit.csv", "/admin/policy"]) {
    const resp = await page.goto(`${BASE}${path}`);
    await expectError(page, resp, 403, "E_FORBIDDEN");
  }
  const any = uuid(sql("SELECT lower(hex(id)) FROM devices WHERE status = 'active' LIMIT 1"));
  for (const action of ["allow", "reject", "revoke"]) {
    await page.goto(`${BASE}/devices`);
    const csrf = await csrfOf(page);
    const resp = await postForm(page, `/admin/devices/${any}/${action}`, { csrf });
    await expectError(page, resp, 403, "E_FORBIDDEN");
  }
  check(statusOf(any) === "active", "a non-admin changed a device");
}

// S-7: an email domain outside [oidc] allowed_email_domains.
async function emailDomain(page, result) {
  const user = `${result.user}@evil.test`;
  await page.goto(`${BASE}/`);
  await page.click('a[href="/login"]');
  await page.waitForURL((u) => u.origin === IDP);
  await page.fill("#username", user);
  await page.fill("#password", "pw");
  const [resp] = await Promise.all([page.waitForResponse((r) => r.url().startsWith(`${BASE}/oidc/callback`)), page.click("#kc-login")]);
  await page.waitForLoadState();
  await expectError(page, resp, 403, "E_ACCOUNT_NOT_ALLOWED");
  check(sql(`SELECT COUNT(*) FROM users WHERE sub = ${q(`sub-${user}`)}`) === "0", "a user was created");
  const denied = sql(`SELECT COUNT(*) FROM audit_log WHERE action = 'login.denied' AND details LIKE ${q(`%sub-${user}%`)}`);
  check(denied === "1", `login.denied audit rows: ${denied}`);
}

// Signed in without a group of [[class_map]]: the list says so and "add a device" is refused.
async function noClass(page, result) {
  page.__user = `nogroup-${result.user}`;
  await signInPlain(page, page.__user);
  check((await page.textContent("main")).includes(JA["no-class"]), "no explanation on the list");
  check(!(await page.isVisible('a[href="/devices/new"]')), "the add button is shown");
  const resp = await page.goto(`${BASE}/devices/new`);
  await expectError(page, resp, 403, "E_NO_VPN_CLASS");
}

// /login 20 times a minute per client address, the 21st is 429; issuance 5 an hour per user.
async function rateLimits(page, result) {
  let resp;
  for (let i = 0; i < 21; i++) resp = await page.goto(`${BASE}/login`);
  await expectError(page, resp, 429, "E_RATE_LIMITED");
  check(Number(resp.headers()["retry-after"]) > 0, "no Retry-After");

  await page.setExtraHTTPHeaders({ "x-e2e-client": `198.18.${result.n}.9` });
  await signInForIssue(page, result.user);
  for (let i = 0; i < 5; i++) await issue(page, `d${i}`, "ios");
  await page.goto(`${BASE}/devices`);
  await navClick(page, 'form[action="/devices/revoke-all"] button');
  await page.goto(`${BASE}/devices/new`);
  await page.fill("#label", "sixth");
  await page.check('input[name="os"][value="ios"]');
  resp = await navClick(page, 'form[action="/devices"] button[type="submit"]');
  await expectError(page, resp, 429, "E_RATE_LIMITED");
  check(devicesOf(result.user) === 5, "a sixth device was issued");
}

// The IdP answers error=access_denied (the user cancelled or was refused there).
async function idpError(page, result) {
  const user = `deny-${result.user}`;
  await page.goto(`${BASE}/login`);
  await page.waitForURL((u) => u.origin === IDP);
  await page.fill("#username", user);
  await page.fill("#password", "pw");
  const [resp] = await Promise.all([page.waitForResponse((r) => r.url().startsWith(`${BASE}/oidc/callback`)), page.click("#kc-login")]);
  await page.waitForLoadState();
  await expectError(page, resp, 401, "E_AUTH_REQUIRED");
  check(await page.isVisible('a.btn-primary[href="/login"]'), "no way to sign in again");
  const rows = sql(`SELECT COUNT(*) FROM audit_log WHERE action = 'login' AND result = 'fail' AND details LIKE '%idp_error:access_denied%'`);
  check(Number(rows) >= 1, "no audit row");
}

// policy.reauth = "acr_values" (config c): "add a device" asks the IdP only for the second
// factor of its step-up (acr_values, no prompt=login); a wrong code stays at the IdP, the right
// one issues the device with the stepped-up acr.
async function stepUp(page, result) {
  await signInPlain(page, result.user);
  const [login] = await Promise.all([
    page.waitForRequest((r) => r.url().startsWith(`${IDP}/`) && r.url().includes("/auth?")),
    page.click('a[href="/devices/new"]'),
  ]);
  const params = new URL(login.url()).searchParams;
  check(params.get("acr_values") === "mfa-fresh" && !params.has("prompt") && !params.has("max_age"), `step-up request ${login.url()}`);
  await page.waitForSelector("#otp");
  check((await page.locator("#password").count()) === 0, "the IdP asked for the password again");
  await page.fill("#otp", "000000");
  await page.click("#kc-login");
  await page.waitForSelector("#error");
  check(page.url().startsWith(IDP), "a wrong code left the IdP");
  await page.fill("#otp", "123456");
  await page.click("#kc-login");
  await page.waitForURL(`${BASE}/devices/new`);
  const id = await issue(page, "iPhone", "ios");
  await expectNotice(page, "issued");
  const acr = sql(`SELECT acr FROM approvals WHERE device_id = ${hexId(id)}`);
  check(acr === "mfa-fresh", `approval acr ${acr}`);
}

// The IdP ignores acr_values and answers from its SSO session: the old auth_time and the plain
// acr are refused, nothing is issued.
async function stepUpIgnored(page, result) {
  page.__user = `noacr-${result.user}`;
  await signInPlain(page, page.__user);
  const [resp] = await Promise.all([
    page.waitForResponse((r) => r.url().startsWith(`${BASE}/oidc/callback`)),
    page.click('a[href="/devices/new"]'),
  ]);
  await page.waitForLoadState();
  await expectError(page, resp, 401, "E_FRESH_AUTH_REQUIRED");
  check(devicesOf(page.__user) === 0, "a device was issued");
  const rows = sql(`SELECT COUNT(*) FROM audit_log WHERE action = 'login' AND result = 'fail' AND details LIKE '%id_token:%'`);
  check(Number(rows) >= 1, "no audit row");
}

// The web session ended while a page was open: a POST is 401 and changes nothing; opening a
// page goes through the sign-in again.
async function expiredSession(page, result) {
  await signInForIssue(page, result.user);
  const id = await issue(page, "phone", "ios");
  await page.goto(`${BASE}/devices/${id}`);
  sql(`UPDATE web_sessions SET expires_at = 0 WHERE user_id = ${userId(result.user)}`);
  await page.fill("#label", "too late");
  const resp = await navClick(page, `form[action="/devices/${id}/rename"] button`);
  await expectError(page, resp, 401, "E_AUTH_REQUIRED");
  check(sql(`SELECT label FROM devices WHERE id = ${hexId(id)}`) === "phone", "renamed after the session ended");
  const asked = page.waitForRequest((r) => r.url().startsWith(`${BASE}/login?next=`));
  await page.goto(`${BASE}/devices/${id}`).catch(() => {});
  await asked;
  await page.waitForURL(`${BASE}/devices/${id}`); // the IdP's SSO signs in again
}

// Config b: two devices is the limit.
async function deviceLimit(page, result) {
  await signInForIssue(page, result.user);
  await issue(page, "one", "ios");
  await issue(page, "two", "ios");
  await page.goto(`${BASE}/devices`);
  check((await page.textContent("main")).includes(JA["limit-reached"]), "no limit note on the list");
  const resp = await page.goto(`${BASE}/devices/new`);
  await expectError(page, resp, 409, "E_DEVICE_LIMIT");
  check(devicesOf(result.user) === 2, "device count");
}

async function notFound(page, result) {
  await signInPlain(page, result.user);
  let resp = await page.goto(`${BASE}/no-such-page`);
  await expectError(page, resp, 404, "E_NOT_FOUND");
  resp = await page.goto(`${BASE}/devices/00000000-0000-7000-8000-000000000000`);
  await expectError(page, resp, 404, "E_DEVICE_NOT_FOUND");
}

// Page widths. Desktop (1400 px): every signed-in page uses the admin pages' column, the device
// cards sit side by side, and the audit log is cards whose facts and JSON are not squeezed.
// Phone (390 px): one column, no sideways scrolling, folded filters.
async function layout(page, result, context, browser) {
  await signInForIssue(page, result.user);
  const first = await issue(page, "phone", "ios");
  await issue(page, "a-device-with-a-rather-long-name-for-the-layout", "windows");
  await issue(page, "tablet", "android");
  if (INTERNAL) {
    await radius("post-auth-reject", {
      "User-Name": ["string", "a-very-long-login-name-for-the-layout-check+q7xz@vpn.example.com"],
      "NAS-IP-Address": ["ipaddr", "127.0.0.1"],
      "NAS-Identifier": ["string", "gw1"],
      "Calling-Station-Id": ["string", "203.0.113.77[4500]"],
    });
  }
  const box = (p, sel) => p.locator(sel).first().evaluate((e) => e.getBoundingClientRect().toJSON());
  const noSideScroll = async (p) => {
    const [sw, cw] = await p.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
    check(sw <= cw, `${new URL(p.url()).pathname} scrolls sideways (${sw} > ${cw})`);
  };
  const paths = ["/devices", "/devices/new", `/devices/${first}`, "/admin/devices", "/admin/sessions", "/admin/audit", "/admin/policy"];
  result.layout = {};

  for (const [kind, options, tag] of [
    ["desktop", { viewport: { width: 1400, height: 900 } }, 3],
    ["phone", { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }, 4],
  ]) {
    const ctx = await browser.newContext({ ...options, locale: "ja-JP", ignoreHTTPSErrors: true });
    const p = await ctx.newPage();
    p.__user = result.user;
    await p.setExtraHTTPHeaders({ "x-e2e-client": `198.18.${result.n}.${tag}` });
    // The issuance sign-in, so /devices/new opens without another one.
    await signInForIssue(p, result.user);
    const widths = {};
    for (const path of paths) {
      await p.goto(`${BASE}${path}`);
      await p.waitForLoadState();
      check(new URL(p.url()).pathname === path, `${path} led to ${p.url()}`);
      const main = await box(p, "main");
      const bar = await box(p, ".topbar-inner");
      widths[path] = `${Math.round(main.x)}+${Math.round(main.width)}`;
      check(
        Math.abs(main.x - bar.x) <= 1 && Math.abs(main.width - bar.width) <= 1,
        `${kind} ${path}: main ${main.x}+${main.width}, top bar ${bar.x}+${bar.width}`,
      );
      await noSideScroll(p);
    }
    check(new Set(Object.values(widths)).size === 1, `${kind}: the pages differ in width ${JSON.stringify(widths)}`);
    const column = Number(widths["/devices"].split("+")[1]);

    await p.goto(`${BASE}/devices`);
    const cards = await p.locator("li.device").evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
    check(cards.length >= 3, `${cards.length} device cards`);

    await p.goto(`${BASE}/admin/audit`);
    check((await p.locator("table.audit").count()) === 0, "the audit log is still a table");
    const rows = await p.locator("ol.rowcards.audit > li").evaluateAll((els) =>
      els.slice(0, 20).map((e) => {
        const r = e.getBoundingClientRect();
        return { h: r.height, w: r.width };
      }),
    );
    check(rows.length >= 3, `${rows.length} audit cards`);
    const tallest = Math.max(...rows.map((r) => r.h));
    const dds = await p.locator("ol.rowcards.audit .facts dd").evaluateAll((els) => els.map((e) => e.getBoundingClientRect().width));
    const narrowest = Math.min(...dds);
    const raw = p.locator("ol.rowcards.audit details.raw").first();
    await raw.locator("summary").click();
    const pre = (await raw.locator("pre").evaluate((e) => e.getBoundingClientRect().toJSON())).width;
    await noSideScroll(p);
    result.layout[kind] = { column, cards: cards.length, audit_cards: rows.length, tallest, narrowest_fact: narrowest, raw_json: pre };

    if (kind === "desktop") {
      check(column >= 1100, `desktop column ${column} px`);
      check(Math.abs(cards[1].y - cards[0].y) < 1 && cards[1].x >= cards[0].x + cards[0].width, "the device cards are not side by side");
      check(tallest <= 220, `an audit card is ${tallest} px tall`);
      check(narrowest >= 240, `an audit fact is squeezed to ${narrowest} px`);
      check(pre >= 900, `the raw JSON is ${pre} px wide`);
    } else {
      check(column <= 390, `phone column ${column} px`);
      check(cards[1].y >= cards[0].y + cards[0].height, "the device cards are not stacked");
      check(rows.every((r) => r.w <= 390), "an audit card is wider than the phone");
      check(narrowest >= 150, `an audit fact is squeezed to ${narrowest} px`);
      check(!(await p.isVisible('form.filters input[name="action"]')), "the filters are open on a phone");
    }
    // Filters (folded where the browser cannot keep them open) and the CSV link.
    if (!(await p.isVisible('form.filters input[name="action"]'))) await p.click("details.filter-panel > summary");
    await p.fill('form.filters input[name="action"]', "device.issue");
    await navClick(p, "form.filters button");
    check(new URL(p.url()).searchParams.get("action") === "device.issue", `${kind}: audit filter not applied`);
    check((await p.locator("ol.rowcards.audit > li").count()) >= 1, `${kind}: no filtered rows`);
    check((await p.getAttribute("p.filter-csv a", "href")).includes("action=device.issue"), `${kind}: CSV link`);
    await ctx.close();
  }
}

// --- runner -----------------------------------------------------------------------------

// [name, configs it runs under, function]
export const SCENARIOS = [
  ["issue-ios", "a", issueIos],
  ["issue-macos", "a", issueMacos],
  ["issue-windows", "a", issueWindows],
  ["issue-windows-noembed", "b", issueWindows],
  ["issue-android", "a", issueAndroid],
  ["fresh-auth", "a", freshAuth],
  ["device-actions", "a", deviceActions],
  ["in-tunnel", "a", inTunnel],
  ["language", "a", language],
  ["logout", "a", logout],
  ["admin", "a", admin],
  ["admin-pending", "b", adminPending],
  ["forged-token", "a", forgedToken],
  ["cross-origin", "a", crossOrigin],
  ["stale-tab", "a", staleTab],
  ["second-restart", "a", secondRestart],
  ["pickup-once", "a", pickupOnce],
  ["idor", "a", idor],
  ["non-admin", "a", nonAdmin],
  ["email-domain", "a", emailDomain],
  ["no-class", "a", noClass],
  ["rate-limits", "a", rateLimits],
  ["idp-error", "a", idpError],
  ["expired-session", "a", expiredSession],
  ["device-limit", "b", deviceLimit],
  ["step-up", "c", stepUp],
  ["step-up-ignored", "c", stepUpIgnored],
  ["not-found", "a", notFound],
  ["layout", "a", layout],
];

async function run(engine, name, n, steps) {
  const browser = await engines[engine].launch();
  const contextOptions = { ...profiles[engine], locale: "ja-JP", ignoreHTTPSErrors: true, acceptDownloads: true };
  const context = await browser.newContext(contextOptions);
  const page = await context.newPage();
  const user = `${name.replaceAll("-", "")}-${engine}-${CONFIG}-${Date.now().toString(36)}`;
  page.__user = user;
  // Its own client address: 198.18.<n>.1 (198.18.0.0/15 is for network benchmarks).
  await page.setExtraHTTPHeaders({ "x-e2e-client": `198.18.${n}.1` });
  const posts = [];
  const navigations = [];
  const pending = new Map();
  page.on("request", async (req) => {
    pending.set(req, `${req.method()} ${req.url().slice(0, 120)}`);
    if (!req.url().startsWith(BASE)) return;
    if (req.isNavigationRequest()) navigations.push(`${req.method()} ${new URL(req.url()).pathname}`);
    if (req.method() !== "POST") return;
    const h = await req.allHeaders();
    posts.push({
      path: new URL(req.url()).pathname,
      origin: h["origin"] ?? null,
      sec_fetch_site: h["sec-fetch-site"] ?? null,
      sec_fetch_mode: h["sec-fetch-mode"] ?? null,
      referer: h["referer"] ?? null,
      cookies: cookieNames(h["cookie"]),
    });
  });
  for (const ev of ["requestfinished", "requestfailed"]) page.on(ev, (req) => pending.delete(req));
  const result = { scenario: name, config: CONFIG, browser: engine, version: browser.version(), user, n, contextOptions, posts, navigations };
  const started = Date.now();
  try {
    await steps(page, result, context, browser);
    result.ok = true;
  } catch (e) {
    result.ok = false;
    result.error = String(e.message ?? e).split("\n")[0];
    result.final_url = page.url();
    result.final_code = errorCode(await page.content().catch(() => ""));
    // What the browser was still waiting for, to tell a stalled request from a slow page.
    result.pending = [...pending.values()];
    await page.screenshot({ path: join(outDir, `${CONFIG}-${engine}-${name}-failure.png`), fullPage: true }).catch(() => {});
  } finally {
    result.ms = Date.now() - started;
    delete result.contextOptions;
    await browser.close();
  }
  return result;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  mkdirSync(outDir, { recursive: true });
  let failed = false;
  // n numbers the client address: each config has its own range.
  let n = { a: 1, b: 101, c: 201 }[CONFIG];
  for (const engine of names) {
    for (const [name, configs, steps] of SCENARIOS) {
      const i = n++;
      if (!configs.includes(CONFIG) || (ONLY.length && !ONLY.includes(name))) continue;
      const r = await run(engine, name, i, steps);
      writeFileSync(join(outDir, `${CONFIG}-${engine}-${name}.json`), JSON.stringify(r, null, 2));
      console.log(`${r.ok ? "PASS" : "FAIL"} ${CONFIG} ${engine} ${name} (${r.ms} ms)${r.ok ? "" : `: ${r.error}`}`);
      failed ||= !r.ok;
    }
  }
  process.exit(failed ? 1 : 0);
}
