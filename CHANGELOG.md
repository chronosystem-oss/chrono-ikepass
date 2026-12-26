# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The Japanese audit view says ログイン and ログアウト for sign-in and sign-out, the same words as the
  rest of the Japanese UI

## [0.1.0] - 2026-12-15

First release.

### Naming

- The product is now called Chrono IKEPass and the repository is `chronosystem-oss/chrono-ikepass`.
  The crate, binary, systemd unit, configuration paths and package names stay `ikepass`

### Changed

- Closed sets (device status, OS, revoke reason, sign-in purpose, audit result, admin token scope,
  notification channel) are enums with the stored spellings unchanged; SQL takes them as binds.
  Clippy pedantic, `unwrap_used` / `expect_used` / `panic` and `unsafe_code = "forbid"` are enforced,
  and `scripts/check.sh` with `lefthook.yml` is the local gate (fmt, clippy, test, deny, audit)
- Minimum supported Rust version (MSRV) raised from 1.95 to 1.100; the toolchain is pinned to 1.100.1
  in `rust-toolchain.toml` and the CI MSRV job follows
- Dependencies updated to the latest releases that satisfy the 7-day publish cooldown, including
  metrics 0.25, metrics-exporter-prometheus 0.19, jiff 1.1, sqlx 0.9.1 and rustls 0.23.48. serde is
  held at 1.0.228 because 1.0.229 was yanked and 1.0.230 is inside the cooldown; maxminddb 0.34 is
  skipped for the same reason
- lettre 0.11.26 (and email-encoding 0.4.4) is taken inside the cooldown on purpose: it fixes five
  RUSTSEC advisories (SMTP command and header injection, path traversal, DoS) that `cargo deny` and
  `cargo audit` reported against 0.11.24

### Fixed

- On a desktop the signed-in user pages (device list, device, add a device, pickup) use the same
  column as the admin pages, so the header and content line up when switching between them; the
  device cards sit side by side and the device page puts its sections in two columns. Phones are
  unchanged
- The admin audit log is cards at every width: on a desktop the table squeezed the details JSON
  into a column a few characters wide. Wide cards show the facts in columns and the JSON in a
  full-width block under them

- A device that keeps retrying after its approval ended (iOS reconnects every few seconds) no
  longer fills the audit log with identical `radius.reject` rows: rejects with the same login
  name, reason and NAS within `[radius] reject_audit_window_secs` (default 60, 0 writes every
  reject) are written as one row with `repeated`, `first_at` and `last_at`. The count is written
  when the next identical reject comes after the window, by the scheduler once the window has
  ended, and on a graceful shutdown. `ikepass_radius_rejects_total` still counts every attempt.
  The admin audit page shows "Same rejection ×12 (20:05:13 – 20:06:10)" and the CSV has a
  `repeated` column at the end

- The browser e2e no longer runs into 30 s page timeouts: the test nginx used Docker Desktop's
  IPv6 host address too (ikepass listens on IPv4), and opened a connection per request through
  Docker Desktop's host proxy, which now and then left one unanswered; it keeps connections
  alive and retries a connect that went unanswered
- Device issuance from Safari and Chrome was refused with 403 `E_CSRF`: the page templates still
  set `<meta name="referrer" content="no-referrer">`, so browsers sent `Origin: null` on form
  posts. The meta tag is gone, and `Origin: null` is accepted together with
  `Sec-Fetch-Site: same-origin` (the form token is still required)
- Resuming an older sign-in tab no longer ends on a 403 page: the sign-in restarts once
- Revoking an approval or a device from a phone connected through the VPN no longer ends on
  "cannot open the page": when the request comes from the Framed-IP-Address of a session being
  disconnected, that session's Disconnect-Request waits `[radius] dae_in_tunnel_delay_secs`
  (default 3, 0 turns it off) so the response and the next page get through, and the page says
  the VPN will be disconnected in a few seconds. Admin revoke and disconnect do the same. The
  DAE worker now wakes when a delayed request falls due
- Approving a device or renewing its credentials without a recent sign-in did nothing in Safari
  and Chrome: the POST was redirected to `/login` and on to the IdP, and CSP `form-action 'self'`
  also covers the redirects after a form submission, so the browser stopped silently. Such a
  POST (and issuance) now answers 401 with a page that explains the sign-in and links to it;
  after signing in the user is back on the page and asked to press the button again

### Added

- `[oidc] id_token_algs` (optional) lists the only ID token signature algorithms accepted, for
  example `["ML-DSA-65"]` to refuse a downgrade to a classical signature; empty keeps every
  supported algorithm
- iOS / macOS 26 profiles add a hybrid ML-KEM-768 key exchange (RFC 9370, transform 36) to the
  IKE and Child SAs, so traffic recorded today cannot be decrypted later with a quantum computer.
  The contrib gateway accepts it on its first proposals with `ke1_mlkem768-ke1_none`; older Apple
  systems, Windows and Android keep negotiating as before. Gateways must run strongSwan 6.0 or
  later with an ML-KEM provider (OpenSSL 3.5 or the `ml` plugin).

- `[policy] reauth = "acr_values"`: issuing and approving ask the IdP only for `acr_values`
  (no `prompt=login`), so an IdP step-up such as a Keycloak Level of Authentication condition
  with Max Age 0 asks for the second factor alone instead of the whole sign-in. The ID token must
  still carry one of `acr_values` and an `auth_time` from after the request. The default
  (`prompt_login`) is unchanged; `config check` refuses `acr_values` mode without `acr_values`
  (docs/install.md 5.1)

- `ikepass admin device issue --user <name> --groups g1,g2 --os <os> [--email] [--label]
  [--approve-hours N]` issues a device on the host as the web flow does (class from
  `class_map`, `max_devices_per_user`, sealed NT hash, notifications) and prints the login name,
  the secret, the server address and the remote identifier as JSON on stdout, once. A missing
  user is created without an IdP account (it cannot sign in to the web pages); an existing one
  is reused. `ikepass admin device revoke <id>`, `ikepass admin approval revoke <device-id>`
  (Disconnect-Requests are queued for the running server, sent within 30 s) and
  `ikepass admin device list --user <name> [--json]` complete it. Every change is audited with
  actor type `cli` and the operator's login name (`SUDO_USER`); migration 0007 rebuilds
  `audit_log` to allow it, keeping every row and hash

- `scripts/e2e-browser.sh` covers every user and admin page in WebKit and Chromium: 26 scenarios
  of normal and error paths (each error page checked for status, code and Japanese text, and the
  database for what did or did not change) under two configs, a scenario x engine table, and
  `target/e2e-browser.pass` with `scripts/e2e-stamp.sh`'s hash of the UI files after a full pass
- An error page for unknown paths (404 `E_NOT_FOUND`) instead of an empty response
- Notices after every action at the top of the resulting page (`?notice=` with known codes only,
  shown as catalogue text with `role="status"`): approved, approval cancelled, renamed, revoked,
  all revoked, signed in again (press the button again), admin allow / reject / revoke /
  disconnect; the pickup page says whether the credentials were created or renewed.
  `static/app.js` removes the parameter from the address bar
- `request refused` log lines (info) for 403 responses, naming the route and the failed check
- `scripts/e2e-browser.sh`: WebKit and Chromium through nginx to ikepass and a test IdP
- `[ui]` theming: `theme_dir` (served under `/theme/`: `theme.css` after the built-in
  stylesheet, `logo.svg` / `logo-dark.svg`, a favicon, fonts), `product_name` and `logo_alt`.
  `config check` validates the directory; `examples/theme/` is a sample
- `[ui] time_zone` (IANA name, default `UTC`): times on the pages and in the emails are shown
  in that zone, e.g. `2026-11-19 00:40 JST`; the audit log's date filter follows it. The tz
  database is built in (jiff), so static builds need no tzdata. The audit CSV, the API, webhooks
  and the CLI stay UTC
- Screenshots of every user page (iPhone and desktop, light and dark, with and without a theme)
  from `scripts/e2e-browser.sh` into `target/e2e-screens/`

### Changed

- docs/install.md §7 and contrib/strongswan/swanctl.conf: the gateway's IKE certificate must be
  RSA. Android's built-in IKEv2 client rejects an ECDSA server signature in IKE_AUTH (seen on
  the Android 14 and 16 emulators), and certbot issues ECDSA by default
- `tests/device-android/`: adb automation of Android's built-in VPN client (add, connect,
  DAE disconnect, refusals) with devices issued by `ikepass admin device issue`; not part of
  `cargo test`

- Admin pages on phones: the audit log, devices and sessions show one card per row (time and a
  coloured result badge, the action in words, the main details, the JSON folded away) instead of
  a wide table; filters stack, paging links are full-width buttons. Desktop keeps the tables,
  with readable action and ID columns. The audit result filter also offers `reject`
- The screenshot run of `scripts/e2e-browser.sh` covers the admin pages, with RADIUS accepts,
  refusals and sessions sent to the internal listener first
- New look for the web pages: cards, badges and button styles after shadcn/ui, built for phones
  first, dark mode from the system setting. Still one hand-written stylesheet without a build step
- The device list shows whether each device is approved and the time left, with the approve and
  cancel buttons on the list itself
- "End approval and disconnect" is now "Cancel approval and disconnect" (ja「承認を取り消して切断」),
  with a note on how it differs from revoking

### Added

- Browser sign-in with any OpenID Connect provider (authorization code + PKCE, `prompt=login` /
  `max_age` / `acr_values` re-authentication before issuing or approving a device)
- Per-device credentials (random 24-character secret, stored as an AES-256-GCM encrypted NT hash)
  with a one-time, session-bound, 10-minute pickup page
- Per-device, time-limited approvals (default 9 hours) and credential lifetimes (default 180 days),
  renewal with automatic retirement of the old credential
- Device settings: Apple `.mobileconfig` (iOS, iPadOS, macOS), a PowerShell script for Windows 10/11
  without administrator rights (with or without the embedded password), and an Android copy screen
- FreeRADIUS `rlm_rest` API (authorize, post-auth, post-auth-reject, accounting) with
  Session-Timeout, Class (IdP group → address pool) and Acct-Interim-Interval
- RFC 5176 Disconnect-Request (DAE) on revocation, on approval end and from the admin UI
- Scheduler: expiry, post-expiry disconnects, stale sessions, retention, credential reminders
- Notifications by email (SMTP STARTTLS / SMTPS) and signed webhooks (Standard Webhooks) with retries
- Admin UI (devices, sessions, audit log and CSV, policy view) and admin API with scoped tokens
- Hash-chained audit log with `audit verify`, JSON Lines export to stdout / syslog, `audit export`
- Optional country / ASN mismatch flags from MMDB files
- Prometheus metrics, `/healthz`, `/readyz`, `ikepass healthcheck`
- `keys status` / `keys rotate` for data key rotation
- English and Japanese user interface
- Static musl binaries (x86_64, aarch64), container image (distroless, non-root), .deb and .rpm
  packages, a hardened systemd unit, FreeRADIUS / strongSwan / Prometheus examples
- Admin sessions end after 1 hour (`[session] admin_absolute_secs`), other sessions after 8 hours
- Sign-in restrictions: `[oidc] allowed_email_domains` (verified email domain, exact or `.subdomain`),
  `allow_unverified_email` and `[oidc.required_claims]` (e.g. Google `hd`, Entra ID `tid`). Refusals
  show `E_ACCOUNT_NOT_ALLOWED`, write a `login.denied` audit row and count
  `ikepass_login_denied_total`; `config check` warns when `default_class` is set without them

[Unreleased]: https://github.com/chronosystem-oss/chrono-ikepass/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/chronosystem-oss/chrono-ikepass/releases/tag/v0.1.0
