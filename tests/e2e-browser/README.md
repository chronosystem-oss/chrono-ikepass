# Browser end-to-end test

Drives real browser engines (WebKit at an iPhone size, Chromium at a desktop size) through every
user and admin page, the normal paths and the error paths, the way a person does it. Each
scenario runs in a fresh browser in Japanese and checks what the page shows (error pages: status,
`E_` code, the Japanese title and message; notices: `alert-success` / `alert-warning` with
`role="status"`) and, with `sqlite3`, what changed in the database and the audit log.

| Scenario | Config | What it does |
|---|---|---|
| issue-ios | a | landing, sign-in, list, add a device (step-up), pickup page, `.mobileconfig` |
| issue-macos / issue-windows / issue-android | a | the same for each OS: profile, `.ps1` with the password, Android fields and a copy button |
| issue-windows-noembed | b | `.ps1` without the password and the paste hint |
| fresh-auth | a | approve and renew from a session without a recent sign-in: the sign-in page (not a redirect, CSP form-action), the IdP, back with "press it again", press, notice / pickup page |
| device-actions | a | approve again, cancel the approval, rename, revoke one, revoke all, each with its notice |
| in-tunnel | a | cancel the approval from the device's own Framed-IP-Address: disconnect-soon notice, delayed DAE |
| language / logout | a | the language switch both ways; sign out (cookie and row gone, the list asks to sign in) |
| admin | a | devices search and status filter, revoke, sessions and disconnect, audit filter and CSV, policy |
| admin-pending | b | allow one pending device, reject another |
| forged-token | a | wrong and missing form token: 403 `E_CSRF`, nothing issued, a `request refused` log line without the token |
| cross-origin | a | a form on another origin with a valid token: 403 `E_CSRF`, nothing changed |
| stale-tab / second-restart | a | an old sign-in tab restarts once; a second time is 403 `E_CSRF` |
| pickup-once | a | reload: 410 `E_TOKEN_USED`; an expired link: 410 `E_TOKEN_EXPIRED` |
| idor | a | another user's device: view and every POST 404 `E_DEVICE_NOT_FOUND`, nothing changed |
| non-admin | a | every admin page and action 403 `E_FORBIDDEN` |
| email-domain | a | an address outside `allowed_email_domains`: 403 `E_ACCOUNT_NOT_ALLOWED`, `login.denied` audited |
| no-class | a | no group of `[[class_map]]`: the note on the list, 403 `E_NO_VPN_CLASS` |
| rate-limits | a | the 21st `/login` a minute: 429 `E_RATE_LIMITED` with Retry-After; the 6th issuance an hour: 429 |
| idp-error | a | the IdP answers `error=access_denied`: 401 `E_AUTH_REQUIRED`, audited |
| expired-session | a | a POST after the session ended: 401, nothing changed; a page goes through the sign-in |
| device-limit | b | at two devices: 409 `E_DEVICE_LIMIT` |
| step-up | c | "add a device" with `reauth = "acr_values"`: the request has `acr_values` and no `prompt`, the IdP asks only for the second factor, a wrong code stays there, the device is issued with `acr` = `mfa-fresh` |
| step-up-ignored | c | the IdP ignores `acr_values` and answers from its session: 401 `E_FRESH_AUTH_REQUIRED`, nothing issued, audited |
| not-found | a | an unknown path: 404 `E_NOT_FOUND`; an unknown device: 404 `E_DEVICE_NOT_FOUND` |
| layout | a | at 1400 px every signed-in page has the admin pages' column (same x and width as the top bar), the device cards sit side by side, the audit log is cards with no squeezed fact, a bounded height and full-width JSON; at 390 px one column, no sideways scroll, folded filters; filters and the CSV link work at both |

Config a is the defaults; config b adds `require_admin_approval`, `max_devices_per_user = 2` and
`windows_embed_secret = false`; config c sets `reauth = "acr_values"` with
`acr_values = ["mfa-fresh"]`, which the test IdP treats like a Keycloak step-up level. Each scenario plays its own client address: it sends
`X-E2E-Client`, which the test nginx passes on as `X-Forwarded-For` (not part of the install.md
configuration), so the per-IP rate limits of one scenario do not reach another. The test IdP
picks groups and answers by the user name (see the head of `idp.mjs`).

`report.mjs` prints the scenario x engine table; any FAIL or missing result fails the run. After
a full run (both engines, every scenario) passes, `target/e2e-browser.pass` holds the hash that
`scripts/e2e-stamp.sh` prints for the UI files (templates, static, locales, src,
tests/e2e-browser), so a check can tell whether the current tree was tested.

```text
Playwright (webkit = Safari's engine, chromium)
   │ https, HTTP/2
   ▼
nginx (Docker, TLS, Host / X-Forwarded-For / X-Forwarded-Proto)  https://vpn.localtest.me:8443
   │ http/1.1
   ▼
ikepass on the host ([tls] mode = "proxy", trusted_proxies = ["127.0.0.1"])
   │ https (oidc.ca_file)
   ▼
idp.mjs  https://idp.localtest.me:9443/realms/e2e
```

`idp.mjs` is a minimal OpenID Provider that answers like Keycloak: its own login form, a POST back
to it, then `302` to `/oidc/callback` with `state`, `session_state`, `iss` and `code`; an SSO cookie
skips the form unless `prompt=login`.

Afterwards `screens.mjs` captures each user page (landing, device list, add device, pickup for
iOS / Windows / Android, device detail, the sign-in-again page with the notice on return, a rename
notice, error) and the admin pages (devices, sessions, audit log,
policy) in light and dark: WebKit at an iPhone viewport (390x844) and Chromium at 1400x900, once
without a theme and once with `examples/theme/`. Before the admin pages it sends RADIUS accepts,
accounting starts and refusals to the internal listener, so the tables have sessions and every
kind of audit row (cancelling an approval leaves a failed `dae.send`, about 11 s later).

## Run

```sh
scripts/e2e-browser.sh             # webkit and chromium, scenarios and screenshots
E2E_ONLY=idor,admin scripts/e2e-browser.sh   # some scenarios
scripts/e2e-browser.sh webkit      # one engine
IKEPASS_E2E_KEEP=1 scripts/e2e-browser.sh   # leave nginx, the IdP and ikepass running
IKEPASS_E2E_SCREENS=0 scripts/e2e-browser.sh      # no screenshots
IKEPASS_E2E_SCREENS_ONLY=1 scripts/e2e-browser.sh # only screenshots
# your own theme, in Japanese, times in Tokyo:
IKEPASS_E2E_SCREENS_ONLY=1 IKEPASS_E2E_THEME_DIR=/path/to/theme IKEPASS_E2E_THEME_NAME=mine \
  IKEPASS_E2E_PRODUCT_NAME="Example VPN" IKEPASS_E2E_LOCALE=ja IKEPASS_E2E_TIME_ZONE=Asia/Tokyo \
  scripts/e2e-browser.sh
```

Needs Docker, Node 20+, `sqlite3` and DNS for `*.localtest.me` (a public name that resolves to 127.0.0.1).
The first run installs Playwright and its browsers. `cargo test` does not run this.

Results land in `target/e2e-browser/`:

| File | Content |
|---|---|
| `out/<config>-<engine>-<scenario>.json` | the result, navigations, and for each form POST: Origin, Sec-Fetch-Site, Sec-Fetch-Mode, Referer, cookie names; on failure the requests still pending and `-failure.png` |
| `nginx.log` | method, path, status, protocol, Origin and Sec-Fetch-Site as ikepass received them |
| `ikepass.log` | the server log (`request refused`, `sign-in restarted`) |
| `../e2e-screens/<theme>/<iphone-webkit\|desktop-chromium>-<page>-<light\|dark>.png` | the screenshots (`default`, `sample` or `IKEPASS_E2E_THEME_NAME`) |

Playwright's WebKit does not act on a click on `<a download>`, so for WebKit the profile link is
opened as a navigation.
