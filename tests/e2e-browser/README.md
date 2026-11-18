# Browser end-to-end test

Drives real browser engines through the user flow, the way a person on an iPhone does it:

1. open `/`, sign in at the OpenID Provider
2. "Add a device" (step-up sign-in with `prompt=login`), choose iOS, submit
3. the pickup page, then download the `.mobileconfig`

It also resumes an older sign-in tab after a newer one replaced the flow cookie (the sign-in must
restart once instead of a 403) and submits a forged form token (403 `E_CSRF` and a
`request refused` log line without the token).

`fresh-auth` signs in again without a step-up and presses "Approve" and "Renew credentials" on the
device page. Both need a recent sign-in: the page that links to `/login` must appear (a redirect
of the POST to the IdP's origin would be blocked by CSP `form-action 'self'`), the sign-in must
come back with the "press it again" notice, and pressing again must approve (notice) and reach
the pickup page. The browser console is kept in the result file. `/login` and `/oidc/callback`
allow 20 a minute per IP, so this scenario runs in its own minute.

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
policy) in light and dark: WebKit at an iPhone viewport (390x844) and Chromium at 1280x800, once
without a theme and once with `examples/theme/`. Before the admin pages it sends RADIUS accepts,
accounting starts and refusals to the internal listener, so the tables have sessions and every
kind of audit row (cancelling an approval leaves a failed `dae.send`, about 11 s later).

## Run

```sh
scripts/e2e-browser.sh             # webkit and chromium (about 1.5 minutes)
scripts/e2e-browser.sh webkit      # one engine
IKEPASS_E2E_KEEP=1 scripts/e2e-browser.sh   # leave nginx, the IdP and ikepass running
IKEPASS_E2E_SCREENS=0 scripts/e2e-browser.sh      # no screenshots
IKEPASS_E2E_SCREENS_ONLY=1 scripts/e2e-browser.sh # only screenshots
# your own theme, in Japanese, times in Tokyo:
IKEPASS_E2E_SCREENS_ONLY=1 IKEPASS_E2E_THEME_DIR=/path/to/theme IKEPASS_E2E_THEME_NAME=mine \
  IKEPASS_E2E_PRODUCT_NAME="Example VPN" IKEPASS_E2E_LOCALE=ja IKEPASS_E2E_TIME_ZONE=Asia/Tokyo \
  scripts/e2e-browser.sh
```

Needs Docker, Node 20+ and DNS for `*.localtest.me` (a public name that resolves to 127.0.0.1).
The first run installs Playwright and its browsers. `cargo test` does not run this.

Results land in `target/e2e-browser/`:

| File | Content |
|---|---|
| `out/<engine>-<scenario>.json` | navigations, and for each form POST: Origin, Sec-Fetch-Site, Sec-Fetch-Mode, Referer, cookie names |
| `nginx.log` | method, path, status, protocol, Origin and Sec-Fetch-Site as ikepass received them |
| `ikepass.log` | the server log (`request refused`, `sign-in restarted`) |
| `../e2e-screens/<theme>/<iphone-webkit\|desktop-chromium>-<page>-<light\|dark>.png` | the screenshots (`default`, `sample` or `IKEPASS_E2E_THEME_NAME`) |

Playwright's WebKit does not act on a click on `<a download>`, so for WebKit the profile link is
opened as a navigation.
