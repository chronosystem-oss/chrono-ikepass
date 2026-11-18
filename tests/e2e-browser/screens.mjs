// Screenshots of the user pages, light and dark, for reviewing the layout and a theme.
//
//   node screens.mjs <out-dir> <engine> <user>
//
// webkit is shot at an iPhone viewport (390x844), chromium at a desktop one (1280x800).
// Env: E2E_BASE_URL, E2E_IDP_ORIGIN, E2E_LOCALE (en by default).
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { chromium, devices, webkit } from "playwright";

const BASE = process.env.E2E_BASE_URL ?? "https://vpn.localtest.me:8443";
const IDP = process.env.E2E_IDP_ORIGIN ?? "https://idp.localtest.me:9443";
const LOCALE = process.env.E2E_LOCALE ?? "en";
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
  chromium: { viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1 },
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

  // One device approved, one cancelled, from the list.
  await page.goto(`${BASE}/devices`);
  await Promise.all([
    page.waitForURL(`${BASE}/devices`),
    page.click('li.device:nth-child(2) form[action$="/approval/revoke"] button'),
  ]);
  await shoot(page, "devices");

  await page.click("li.device:first-child .device-name a");
  await page.waitForURL(/\/devices\/[0-9a-f-]{36}$/);
  await shoot(page, "device");

  await page.goto(`${BASE}/p/${"A".repeat(43)}`);
  await shoot(page, "error");
  console.log(`PASS screens ${name} (${shots.length} files)`);
} catch (e) {
  console.log(`FAIL screens ${name}: ${String(e.message ?? e).split("\n")[0]} at ${page.url()}`);
  await page.screenshot({ path: join(outDir, `${size}-${name}-failure.png`), fullPage: true }).catch(() => {});
  process.exitCode = 1;
} finally {
  await browser.close();
}
