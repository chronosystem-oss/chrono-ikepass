// Drives a real browser through sign-in, issuance and the profile download, the way a user on
// an iPhone does it, and records what the browser sent with each form POST.
//
//   node run.mjs <out-dir> webkit chromium
//
// Env: E2E_BASE_URL (ikepass behind nginx), E2E_IDP_ORIGIN.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium, devices, webkit } from "playwright";

const BASE = process.env.E2E_BASE_URL ?? "https://vpn.localtest.me:8443";
const IDP = process.env.E2E_IDP_ORIGIN ?? "https://idp.localtest.me:9443";
const [outDir, ...names] = process.argv.slice(2);
const engines = { webkit, chromium };
const profiles = { webkit: devices["iPhone 15"], chromium: devices["Desktop Chrome"] };

function cookieNames(cookie) {
  return (cookie ?? "").split(";").map((c) => c.trim().split("=")[0]).filter(Boolean);
}

function errorCode(html) {
  return /\bE_[A-Z_]+\b/.exec(html ?? "")?.[0] ?? null;
}

async function signIn(page, user) {
  await page.waitForURL((u) => u.origin === IDP);
  await page.fill("#username", user);
  await page.fill("#password", "pw");
  await page.click("#kc-login");
}

async function scenario(name, user, steps) {
  const browser = await engines[name].launch();
  const context = await browser.newContext({ ...profiles[name], ignoreHTTPSErrors: true, acceptDownloads: true });
  const page = await context.newPage();
  const posts = [];
  const navigations = [];
  page.on("request", async (req) => {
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
  const result = { browser: name, version: browser.version(), user, posts, navigations };
  try {
    await steps(page, context, result);
    result.ok = true;
  } catch (e) {
    result.ok = false;
    result.error = String(e.message ?? e).split("\n")[0];
    result.final_url = page.url();
    result.final_code = errorCode(await page.content().catch(() => ""));
  } finally {
    await browser.close();
  }
  return result;
}

// The reported sequence: sign in, open "add device" (step-up sign-in), choose iOS, submit,
// open the pickup page, download the profile.
async function issueFlow(page, context, result) {
  await page.goto(`${BASE}/`);
  await page.click('a[href="/login"]');
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices`);
  await page.click('a[href="/devices/new"]');
  await signIn(page, result.user); // prompt=login for issuance
  await page.waitForURL(`${BASE}/devices/new`);
  await page.fill("#label", "iPhone");
  await page.check('input[name="os"][value="ios"]');
  const [resp] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === "POST" && r.url() === `${BASE}/devices`),
    page.click('form[action="/devices"] button[type="submit"]'),
  ]);
  result.issue_status = resp.status();
  await page.waitForLoadState();
  if (!/\/p\/[A-Za-z0-9_-]{43}$/.test(page.url())) {
    throw new Error(`POST /devices answered ${resp.status()} ${errorCode(await page.content())}`);
  }
  // Playwright's WebKit ignores a click on <a download> (no request is made), so WebKit opens
  // the link as a navigation, which is how Safari treats a profile without the attribute.
  const link = 'a[href$="/profile.mobileconfig"]';
  let download = await Promise.all([page.waitForEvent("download", { timeout: 5000 }), page.click(link)])
    .then(([d]) => ((result.download_via = "click"), d))
    .catch(() => null);
  if (!download) {
    const href = new URL(await page.getAttribute(link, "href"), page.url()).toString();
    [download] = await Promise.all([page.waitForEvent("download"), page.goto(href).catch(() => {})]);
    result.download_via = "navigation";
  }
  const file = join(outDir, `${result.browser}.mobileconfig`);
  await download.saveAs(file);
  const text = readFileSync(file, "utf8");
  if (!text.includes("com.apple.vpn.managed")) throw new Error("the downloaded profile is not a VPN payload");
  result.profile_bytes = text.length;
}

// An old sign-in tab is resumed after a newer sign-in in another tab replaced the flow cookie:
// the IdP sends the old tab back with the old state. ikepass restarts the sign-in once.
async function staleTabFlow(page, context, result) {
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
  // The restart goes back to the IdP's form (prompt=login); signing in there finishes.
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices/new`);
}

// A forged form token is refused with E_CSRF; scripts/e2e-browser.sh then checks the refusal
// log names the route and the failed check.
async function forgedTokenFlow(page, context, result) {
  await page.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices/new`);
  await page.fill("#label", "forged");
  await page.check('input[name="os"][value="ios"]');
  await page.evaluate(() => (document.querySelector('form[action="/devices"] input[name="csrf"]').value = "forged-token"));
  const [resp] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === "POST" && r.url() === `${BASE}/devices`),
    page.click('form[action="/devices"] button[type="submit"]'),
  ]);
  result.issue_status = resp.status();
  const code = errorCode(await resp.text());
  if (resp.status() !== 403 || code !== "E_CSRF") throw new Error(`expected 403 E_CSRF, got ${resp.status()} ${code}`);
}

// A notice on the page: the code of the first alert-success / alert-warning.
async function notices(page) {
  return page.locator("[data-notice]").evaluateAll((els) => els.map((e) => e.getAttribute("data-notice")));
}

async function expectNotice(page, code) {
  const got = await notices(page);
  if (!got.includes(code)) throw new Error(`expected notice ${code} at ${page.url()}, got [${got}]`);
}

// Presses a button whose POST needs a fresh sign-in. CSP form-action also applies to the
// redirects after a form submission, so a 303 chain to the IdP's origin would be blocked
// (the page silently stays); ikepass answers with a page that links to /login instead.
async function pressNeedingSignIn(page, result, form, purpose, back) {
  const from = page.url();
  await page.click(`${form} button[type="submit"]`);
  const where = await Promise.race([
    page.waitForSelector("#reauth-login", { timeout: 8000 }).then(() => "interstitial"),
    page.waitForURL((u) => u.origin === IDP, { timeout: 8000 }).then(() => "idp"),
  ]).catch(() => "stuck");
  result.steps.push({ pressed: form, where, url: page.url() });
  if (where !== "interstitial") throw new Error(`${form}: ${where} at ${page.url()} (was ${from})`);
  const href = await page.getAttribute("#reauth-login", "href");
  const want = `/login?purpose=${purpose}&next=${encodeURIComponent(`${back}?notice=reauth-${result.action}`)}`;
  if (href !== want) throw new Error(`login link ${href}, expected ${want}`);
  await page.click("#reauth-login");
  await signIn(page, result.user); // prompt=login
  // static/app.js drops ?notice= from the address once the page is shown.
  await page.waitForURL((u) => u.origin === new URL(BASE).origin && u.pathname === back);
  await expectNotice(page, `reauth-${result.action}`);
}

// A device page opened by a session that is no longer fresh (signed in again without a step-up):
// approve, then rotate, each through the sign-in page and pressed again on return.
async function freshAuthFlow(page, context, result) {
  result.console = [];
  result.steps = [];
  page.on("console", (m) => result.console.push(`${m.type()}: ${m.text()}`));
  await page.goto(`${BASE}/login?purpose=issue&next=/devices/new`);
  await signIn(page, result.user);
  await page.waitForURL(`${BASE}/devices/new`);
  await page.fill("#label", "phone");
  await page.check('input[name="os"][value="ios"]');
  await Promise.all([page.waitForURL(/\/p\/[A-Za-z0-9_-]{43}$/), page.click('form[action="/devices"] button[type="submit"]')]);
  // The IdP's SSO cookie skips its form: a session without a step-up.
  await page.goto(`${BASE}/login`);
  await page.waitForURL(`${BASE}/devices`);
  const device = await page.getAttribute("li.device .device-name a", "href");
  await page.goto(`${BASE}${device}`);

  result.action = "approve";
  await pressNeedingSignIn(page, result, `form[action="${device}/approve"]`, "approve", device);
  await Promise.all([
    page.waitForResponse((r) => r.url() === `${BASE}${device}?notice=approved`),
    page.click(`form[action="${device}/approve"] button[type="submit"]`),
  ]);
  await page.waitForSelector('[data-notice="approved"]');
  await expectNotice(page, "approved");

  result.action = "rotate";
  await pressNeedingSignIn(page, result, `form[action="${device}/rotate"]`, "issue", device);
  await Promise.all([page.waitForURL(/\/p\/[A-Za-z0-9_-]{43}$/), page.click(`form[action="${device}/rotate"] button[type="submit"]`)]);
  await expectNotice(page, "rotated");
}

mkdirSync(outDir, { recursive: true });
let failed = false;
let started = 0;
// /login and /oidc/callback allow 20 a minute per client IP, and every browser here is the
// same client behind nginx: each batch waits for the window of the previous one to pass.
const batches = names.flatMap((name) => [
  [
    ["issue", `alice-${name}`, issueFlow],
    ["stale-tab", `bob-${name}`, staleTabFlow],
    ["forged-token", `carol-${name}`, forgedTokenFlow],
  ].map((s) => [name, ...s]),
  [["fresh-auth", `dave-${name}`, freshAuthFlow]].map((s) => [name, ...s]),
]);
for (const batch of batches) {
  const wait = started + 61_000 - Date.now();
  if (started && wait > 0) await new Promise((r) => setTimeout(r, wait));
  started = Date.now();
  for (const [name, label, user, steps] of batch) {
    const r = await scenario(name, user, steps);
    r.scenario = label;
    writeFileSync(join(outDir, `${name}-${label}.json`), JSON.stringify(r, null, 2));
    console.log(JSON.stringify(r));
    console.log(`${r.ok ? "PASS" : "FAIL"} ${name} ${label}`);
    failed ||= !r.ok;
  }
}
process.exit(failed ? 1 : 0);
