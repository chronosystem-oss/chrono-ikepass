# Chrono IKEPass

Self-hosted, per-device, time-limited VPN access for the IKEv2 clients built into iOS, macOS,
Windows and Android. Users approve each device in the browser through your existing OpenID Connect
login. No MDM, no client app, no device certificates.

The crate, binary, systemd unit, configuration paths and packages are all named `ikepass`.

## Status

Pre-release (v0.1.0 in preparation). Not yet recommended for production.

| Area | State |
|---|---|
| Server (HTTP, OIDC, RADIUS, DAE, scheduler, audit) | Unit and integration tests; end to end in containers with FreeRADIUS and strongSwan, including a strongSwan client that proposes each OS's algorithms |
| Browser UI | Playwright e2e in WebKit and Chromium behind nginx |
| Android 13, 14, 16 | Emulator runs over adb on 2026-11-18: connect, revoke, DAE and wrong password pass. Not covered: OEM skins, cellular / Wi-Fi changes, sleep, the copy buttons ([results](docs/real-device-tests.md#6-android-emulator-results-2026-11-18)) |
| iOS / iPadOS, macOS, Windows | Profiles and scripts are generated and snapshot-tested; not yet run on real devices. The plan is in [docs/real-device-tests.md](docs/real-device-tests.md) |
| Release artifacts | Packaging and a release workflow exist; nothing has been published yet |

## Why

Small and medium organisations often have an IdP with MFA but no MDM, and want staff to reach
internal systems over a VPN without running a PKI or shipping a client app. The usual choices
each miss something:

| Option | What is missing |
|---|---|
| Per-user VPN password or shared PSK | No MFA, no per-device revocation, no expiry |
| Certificates per device | Needs a PKI and an MDM or manual installs |
| RADIUS with an MFA push on every connect | The push has to fit inside the RADIUS timeout, which is fragile; no prior approval |
| Vendor SSO clients (OpenVPN, FortiClient, WireGuard-based) | A client app to distribute; lock-in to one vendor |
| Entra Conditional Access with Always On VPN | Needs Intune |

Chrono IKEPass moves the approval out of the connection: the user signs in with MFA in a browser
and approves one device for a few hours; the gateway then only has to ask "is this device
approved?". A survey of existing tools and the gap this fills is in
[docs/prior-art.md](docs/prior-art.md) (Japanese).

It is not an IdP, not a VPN server (IKE, ESP, routing and firewall stay with your gateway), not an
MDM (it does not check device health) and not a mesh VPN.

## How it works

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant B as Browser
  participant K as ikepass
  participant I as OIDC IdP
  participant D as Device (built-in IKEv2 client)
  participant S as strongSwan
  participant R as FreeRADIUS (rlm_rest)

  U->>B: open the ikepass page, add a device
  B->>I: sign in (MFA stays with the IdP)
  I-->>K: ID token (checked: nonce, auth_time, acr)
  K-->>B: profile or script with a random per-device credential (shown once)
  U->>D: install the profile
  U->>B: approve the device (fresh sign-in by default)
  D->>S: IKEv2, EAP-MSCHAPv2
  S->>R: RADIUS Access-Request
  R->>K: authorize (internal API)
  K-->>R: NT hash only if the device is active and approved
  R-->>S: Access-Accept (Session-Timeout, Class)
  Note over K,S: Revoke or approval end: Disconnect-Request (RFC 5176) to the gateway
```

- The device login name looks like `alice+k7mq@vpn.example.com`; the password is random and shown once
- An approval is per device and expires (9 hours by default)
- The IdP group is mapped to a RADIUS Class, so the gateway can hand out group-specific address pools
- If ikepass is down, new logins are rejected (fail-closed); established tunnels continue until their Session-Timeout

Details: [docs/design.md](docs/design.md) (Japanese).

## Features

| For | What it does |
|---|---|
| Users | Sign in with the organisation account; add, rename, renew and revoke their own devices; English and Japanese UI; email on a new device, revocation and expiry |
| Admins | List, search and revoke all devices; list and disconnect live sessions; optional admin approval of new devices; audit view and CSV export; admin API with scoped tokens; IdP groups decide who may use the VPN and who administers |
| Security | Per-device random credential; device secrets AES-256-GCM encrypted at rest with rotatable data keys; OIDC with PKCE, state and nonce; ID token algorithm pinning (`id_token_algs`) and ML-DSA-65 ID token signatures; sign-in limits by email domain and required claims; tamper-evident audit log (hash chain, `ikepass audit verify`); optional country / ASN mismatch flags from GeoIP files; hybrid ML-KEM-768 key exchange in iOS / macOS 26 profiles |
| Operations | One static binary with SQLite; container image, `.deb`, `.rpm` and a hardened systemd unit; Prometheus metrics and example alert rules; `/healthz` and `/readyz`; audit export to stdout or syslog; retention settings; online backup; key rotation (`ikepass keys rotate`); theming; email and signed webhook notifications |

## Supported clients

| Client | How the device gets its settings | Notes |
|---|---|---|
| iOS / iPadOS 18+ | `.mobileconfig` downloaded in Safari | Unsigned profile; the password is inside the profile |
| macOS 15+ | The same `.mobileconfig` | Installed in System Settings, Device Management |
| Windows 10 / 11 | PowerShell script, no administrator rights | Creates the connection for the user and connects once with `rasdial` to save the credential (whether Windows reuses it for later connections is still to be checked on a real device). `windows_embed_secret = false` keeps the password out of the script; `windows_split_routes` gives a split tunnel |
| Android 13+ | Copy screen: the user fills in Settings, Network, VPN field by field | The IKE server certificate must be RSA; Android rejects ECDSA |

The gateway is strongSwan 5.9+ with `eap-radius` (tested with 6.0.x), or another IKEv2 gateway that
relays EAP-MSCHAPv2 to RADIUS and accepts RFC 5176 Disconnect-Request.

## Requirements

| Item | Requirement |
|---|---|
| Host | Linux x86_64 or aarch64; systemd for the packaged unit |
| DNS and certificate | One public FQDN for the web UI and the IKE identity, with a certificate from a public CA |
| Identity provider | Any OIDC provider with the authorization code flow and PKCE (S256), ideally with a groups claim. install.md has examples for Keycloak, Microsoft Entra ID, Google and Okta |
| FreeRADIUS | 3.2.5 or later with `rlm_rest` |
| Gateway | strongSwan as above |
| Network | Inbound TCP 443 and UDP 500 / 4500; ikepass, FreeRADIUS and the gateway on one host or a management network |
| Time | NTP |

## Quick start

On a host named `vpn.example.com` with its certificate, FreeRADIUS and strongSwan:

1. Install the package (`sudo dnf install ./ikepass-<version>.x86_64.rpm` or
   `sudo apt install ./ikepass_<version>_amd64.deb`), or use the static binary or the container image
2. Edit `/etc/ikepass/config.toml`: `public_url`, `[oidc]`, `[vpn]`, `[[class_map]]`, `[[nas]]`
3. Create the data keys (`/etc/ikepass/keys.toml`, mode 0400) and the secrets file
   (`/etc/ikepass/env`) as in install.md section 4
4. `sudo sh -c 'set -a; . /etc/ikepass/env; exec setpriv --reuid=ikepass --regid=ikepass --init-groups ikepass config check'` (the env file is
   root-only, so root reads it and then drops to `ikepass`; see install.md section 4.2)
5. Configure FreeRADIUS and strongSwan from `/usr/share/ikepass/contrib/`
6. `sudo systemctl enable --now ikepass`, then sign in with an account in `admin_groups`

The full walkthrough, with IdP, FreeRADIUS, strongSwan, TLS and reverse-proxy settings, is
[docs/install.md](docs/install.md). A complete test deployment is described in
[docs/real-device-tests.md](docs/real-device-tests.md).

## Configuration

One TOML file (`/etc/ikepass/config.toml`) with no secrets in it. Secrets come from environment
variables named by `*_env` keys, and any key can be overridden with `IKEPASS__SECTION__KEY`.
[examples/config.example.toml](examples/config.example.toml) lists every key with comments.

| Section | Controls |
|---|---|
| `[server]`, `[tls]` | Listeners, public URL, TLS by ikepass or behind a reverse proxy |
| `[oidc]` | Issuer, client, groups and username claims, admin groups, allowed email domains, required claims, `id_token_algs` |
| `[vpn]` | Login-name domain, IKE server name, profile options (on demand, split routes, Windows password handling) |
| `[policy]` | Approval hours (9), credential days (180), devices per user (5), admin approval, re-authentication |
| `[[class_map]]`, `[[nas]]` | IdP group to RADIUS Class; gateways and their DAE secrets |
| `[notify]`, `[audit]`, `[geo]`, `[ui]` | Email and webhooks, audit export, GeoIP flags, theme and time zone |

## Security model

- The IdP authenticates people and enforces MFA; ikepass checks `auth_time` and `acr` (`amr` is
  recorded with each approval and enforced only if listed in `[oidc.required_claims]`), and by
  default asks for a fresh sign-in when a device is issued and when it is approved
- The VPN secret is a random 119-bit value per device, not a user password. EAP-MSCHAPv2 is weak
  against a captured exchange, so it only runs inside IKEv2 after the server has proved its
  certificate; the exposure is one device, and only while its approval is alive
- Residual risks are written down, not hidden: for example a phishing proxy that relays the IdP
  login (use passkeys and `acr_values`), IdP-side deactivation that takes effect at the next
  sign-in (no SCIM yet), and one ikepass instance per SQLite database

See [docs/threat-model.md](docs/threat-model.md) (STRIDE, Japanese) and [SECURITY.md](SECURITY.md)
(vulnerability reports; the private channel is still to be added before publication).

## Documentation

| Document | For |
|---|---|
| [docs/install.md](docs/install.md) | Installation, configuration, IdP / FreeRADIUS / strongSwan set-up, TLS, backups, upgrades, troubleshooting |
| [docs/operations.md](docs/operations.md) | Monitoring and alerts, audit, retention, key and secret rotation, incidents, release verification |
| [docs/user-guide.md](docs/user-guide.md) | End users: adding, approving and connecting a device on each OS |
| [docs/real-device-tests.md](docs/real-device-tests.md) | Test deployment and the per-OS test plan, with the Android emulator results |
| [docs/design.md](docs/design.md), [docs/threat-model.md](docs/threat-model.md), [docs/prior-art.md](docs/prior-art.md), [docs/dev-notes.md](docs/dev-notes.md) | Design, threat model, survey of existing tools, implementation notes (Japanese) |
| [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md) | Development, changes |

## Building from source

Rust 1.100.1 is pinned in `rust-toolchain.toml` (MSRV 1.100); a C compiler is needed for SQLite,
`ring` and `aws-lc-sys` (ML-DSA). There is no OpenSSL; TLS is rustls.

```sh
cargo build --release --locked                                          # target/release/ikepass
cargo zigbuild --release --locked --target x86_64-unknown-linux-musl    # static binary (also aarch64)
cargo deb --no-build --no-strip --target x86_64-unknown-linux-musl      # .deb
cargo generate-rpm --target x86_64-unknown-linux-musl                   # .rpm
docker build -t ikepass:dev .                                           # container image
```

Static builds use `cargo-zigbuild` with `ziglang`; the packages use `cargo-deb` and
`cargo-generate-rpm`. The checks (fmt, clippy, tests, `cargo deny`, `cargo audit`, and the
FreeRADIUS and strongSwan integration scripts) are listed in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

## Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in
the Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.
