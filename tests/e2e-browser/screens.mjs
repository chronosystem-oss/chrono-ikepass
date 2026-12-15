/*
 * chrono-ikepass
 * screens.mjs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

// Screenshots of the user and admin pages, light and dark, for reviewing the layout and a theme.
//
//   node screens.mjs <out-dir> <engine> <user>
//
// webkit is shot at an iPhone viewport (390x844), chromium at a desktop one (1400x900).
// Env: E2E_BASE_URL, E2E_IDP_ORIGIN, E2E_LOCALE (en by default), E2E_INTERNAL_URL and
// E2E_RADIUS_TOKEN (the rlm_rest listener, to fill the sessions and the audit log).
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { chromium, devices, webkit } from "playwright";

const BASE = process.env.E2E_BASE_URL ?? "https://vpn.localtest.me:8443";
const IDP = process.env.E2E_IDP_ORIGIN ?? "https://idp.localtest.me:9443";
const LOCALE = process.env.E2E_LOCALE ?? "en";
const INTERNAL = process.env.E2E_INTERNAL_URL;
const RADIUS_AUTH = "Basic " + Buffer.from(`freeradius:${process.env.E2E_RADIUS_TOKEN ?? ""}`).toString("base64");
const [outDir, name, user] = process.argv.slice(2);
const engines = { webkit, chromium };
const contexts = {
  webkit: {
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
    isMobile: true,
    hasTouch: true,
    userAgent: devices["iPhone 15"].userAgent,
  },
  chromium: { viewport: { width: 1400, height: 900 }, deviceScaleFactor: 1 },
};
const size = name === "webkit" ? "iphone" : "desktop";

async function signInIfAsked(page) {
  await page.waitForLoadState();
  if (new URL(page.url()).origin !== IDP) return;
  await page.fill("#username", user);
  await page.fill("#password", "pw");
  await page.click("#kc-login");
  await page.waitForURL((u) => u.origin === new URL(BASE).origin);
  await page.waitForLoadState();
}

const shots = [];
async function shoot(page, label) {
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    // <picture> swaps to logo-dark asynchronously; wait until the new image has loaded.
    await page.waitForTimeout(200);
    await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
    const file = join(outDir, `${size}-${name}-${label}-${scheme}.png`);
    await page.screenshot({ path: file, fullPage: true });
    shots.push(file);
  }
  await page.emulateMedia({ colorScheme: "light" });
}

async function issue(page, label, os) {
  await page.goto(`${BASE}/devices/new`);
  await signInIfAsked(page);
  await page.waitForURL(`${BASE}/devices/new`);
  await page.fill("#label", label);
  await page.check(`input[name="os"][value="${os}"]`);
  await Promise.all([page.waitForURL(/\/p\/[A-Za-z0-9_-]{43}$/), page.click('form[action="/devices"] button[type="submit"]')]);
  await page.waitForLoadState();
}

// rlm_rest `body = 'json'` request to the internal listener.
async function radius(endpoint, attrs) {
  const body = Object.fromEntries(Object.entries(attrs).map(([k, [type, v]]) => [k, { type, value: [v] }]));
  const r = await fetch(`${INTERNAL}/internal/v1/radius/${endpoint}`, {
    method: "POST",
    headers: { authorization: RADIUS_AUTH, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (r.status >= 500) throw new Error(`radius ${endpoint}: ${r.status}`);
}

// Accepts and sessions for the user's devices, and refusals (an unknown long login name, an
// unknown gateway, a known device), so the admin tables have every kind of row.
async function seedRadius(logins) {
  const nas = { "NAS-IP-Address": ["ipaddr", "127.0.0.1"], "NAS-Identifier": ["string", "gw1"] };
  for (const [i, login] of logins.entries()) {
    const station = `198.51.100.${20 + i}[4500]`;
    await radius("post-auth", { ...nas, "User-Name": ["string", login], "Calling-Station-Id": ["string", station] });
    await radius("accounting", {
      ...nas,
      "User-Name": ["string", login],
      "Acct-Status-Type": ["integer", "Start"],
      "Acct-Session-Id": ["string", `e2e-${Date.now()}-${i}`],
      "Framed-IP-Address": ["ipaddr", `10.64.10.${10 + i}`],
      "Calling-Station-Id": ["string", station],
    });
  }
  const long = "a-very-long-login-name-for-the-layout-check+q7xz@vpn.example.com";
  await radius("post-auth-reject", { ...nas, "User-Name": ["string", long], "Calling-Station-Id": ["string", "203.0.113.77[4500]"] });
  await radius("post-auth-reject", {
    "NAS-IP-Address": ["ipaddr", "127.0.0.1"],
    "NAS-Identifier": ["string", "gw-unknown"],
    "User-Name": ["string", logins[0]],
  });
  await radius("post-auth-reject", { ...nas, "User-Name": ["string", logins[1]], "Calling-Station-Id": ["string", "192.0.2.200[4500]"] });
}

mkdirSync(outDir, { recursive: true });
const browser = await engines[name].launch();
// No transitions: a colour still fading in would be captured after switching the scheme.
const context = await browser.newContext({ ...contexts[name], locale: LOCALE, reducedMotion: "reduce", ignoreHTTPSErrors: true });
const page = await context.newPage();
try {
  await page.goto(`${BASE}/`);
  await shoot(page, "landing");
  await page.click('a[href="/login"]');
  await signInIfAsked(page);
  await page.waitForURL(`${BASE}/devices`);
  await shoot(page, "devices-empty");

  await page.click('a[href="/devices/new"]');
  await signInIfAsked(page);
  await page.waitForURL(`${BASE}/devices/new`);
  await page.fill("#label", "iPhone");
  await shoot(page, "add-device");
  await page.check('input[name="os"][value="ios"]');
  await Promise.all([page.waitForURL(/\/p\/[A-Za-z0-9_-]{43}$/), page.click('form[action="/devices"] button[type="submit"]')]);
  await shoot(page, "pickup-ios");

  await issue(page, "Laptop", "windows");
  await shoot(page, "pickup-windows");
  await issue(page, "Pixel", "android");
  await page.click("details.secret summary").catch(() => {});
  await shoot(page, "pickup-android");

  // The database outlives the ikepass restarts between engines: count the failed DAE rows
  // already there.
  const daeFails = async () => {
    await page.goto(`${BASE}/admin/audit?action=dae.send&result=fail`);
    await signInIfAsked(page);
    await page.waitForURL(/\/admin\/audit/);
    return page.locator("ol.rowcards.audit > li").count();
  };
  const failsBefore = INTERNAL ? await daeFails() : 0;
  await page.goto(`${BASE}/devices`);
  const logins = await page.locator("li.device .device-head code").allTextContents();
  if (INTERNAL) await seedRadius(logins);

  // One device approved, one cancelled, from the list. The cancel disconnects its session:
  // the DAE request to the absent gateway ends as a failed dae.send in the audit log.
  await page.goto(`${BASE}/devices`);
  await Promise.all([
    page.waitForURL(`${BASE}/devices`),
    page.click('li.device:nth-child(2) form[action$="/approval/revoke"] button'),
  ]);
  await shoot(page, "devices");

  await page.click("li.device:first-child .device-name a");
  await page.waitForURL(/\/devices\/[0-9a-f-]{36}$/);
  await shoot(page, "device");

  // A plain sign-in (the IdP's SSO skips its form) leaves no recent sign-in: renewing the
  // credentials shows the sign-in page, and coming back asks to press the button again.
  const device = new URL(page.url()).pathname;
  await page.goto(`${BASE}/login`);
  await page.waitForURL(`${BASE}/devices`);
  await page.goto(`${BASE}${device}`);
  await Promise.all([page.waitForSelector("#reauth-login"), page.click(`form[action="${device}/rotate"] button[type="submit"]`)]);
  await shoot(page, "reauth");
  await page.click("#reauth-login");
  await signInIfAsked(page);
  await page.waitForSelector('[data-notice="reauth-rotate"]');
  await shoot(page, "notice-reauth");
  await Promise.all([
    page.waitForSelector('[data-notice="renamed"]'),
    page.click(`form[action="${device}/rename"] button[type="submit"]`),
  ]);
  await shoot(page, "notice-renamed");

  await page.goto(`${BASE}/p/${"A".repeat(43)}`);
  await shoot(page, "error");

  await page.goto(`${BASE}/admin/devices`);
  await signInIfAsked(page);
  await page.waitForURL(`${BASE}/admin/devices`);
  await shoot(page, "admin-devices");
  await page.goto(`${BASE}/admin/sessions`);
  await shoot(page, "admin-sessions");
  if (INTERNAL) {
    // DAE gives up after 1+2+4+4 s.
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline && (await daeFails()) <= failsBefore) {
      await page.waitForTimeout(2000);
    }
  }
  await page.goto(`${BASE}/admin/audit`);
  await shoot(page, "admin-audit");
  const raw = page.locator("details.raw:visible").first();
  if ((await raw.count()) > 0) {
    await raw.locator("summary").click();
    await shoot(page, "admin-audit-open");
  }
  await page.goto(`${BASE}/admin/policy`);
  await shoot(page, "admin-policy");
  console.log(`PASS screens ${name} (${shots.length} files)`);
} catch (e) {
  console.log(`FAIL screens ${name}: ${String(e.message ?? e).split("\n")[0]} at ${page.url()}`);
  await page.screenshot({ path: join(outDir, `${size}-${name}-failure.png`), fullPage: true }).catch(() => {});
  process.exitCode = 1;
} finally {
  await browser.close();
}
