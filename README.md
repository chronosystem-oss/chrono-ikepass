# ikepass

Per-device, time-limited VPN access for the operating systems' built-in IKEv2 clients,
approved through your existing OpenID Connect login. No MDM, no client app, no PKI for devices.

**Status: pre-release (v0.1.0 in preparation).** The server side is tested end to end with
FreeRADIUS and strongSwan in containers; tests on real devices are pending
(docs/real-device-tests.md). Not yet recommended for production.

## Features

- Users sign in with your IdP (Keycloak, Microsoft Entra ID, Okta, Google via a broker, any OIDC
  provider) and add each device once; MFA stays with the IdP
- Each device gets its own random credential, delivered once as an Apple `.mobileconfig`, a
  PowerShell script for Windows (no administrator rights) or an Android copy screen
- A device connects only while approved: an approval is per device and time-limited (9 hours by
  default) and needs a fresh sign-in
- Revocation and approval end disconnect immediately (RFC 5176 Disconnect-Request)
- IdP groups map to RADIUS Class, so the gateway can assign group-specific address pools
- Fail-closed: if ikepass is down, new VPN logins are rejected
- Email and signed webhook notifications (new device, revocation, expiry reminders, admin events)
- Admin UI and API, hash-chained audit log with export and verification, Prometheus metrics
- English and Japanese UI
- One static binary (Rust, rustls, SQLite); container image, .deb / .rpm, hardened systemd unit

## How it works

```mermaid
flowchart LR
  subgraph user [User]
    browser[Browser]
    device[Device<br/>built-in IKEv2 client]
  end
  idp[OIDC identity provider]
  subgraph host [VPN host]
    ikepass[ikepass]
    fr[FreeRADIUS<br/>rlm_rest]
    swan[strongSwan<br/>eap-radius]
  end
  browser -- 1. sign in, add device, approve --> ikepass
  ikepass -- OIDC --> idp
  device -- 2. IKEv2 + EAP-MSCHAPv2 --> swan
  swan -- RADIUS --> fr
  fr -- 3. is this device approved? --> ikepass
  ikepass -- 4. Disconnect-Request on revoke / expiry --> swan
```

1. The user signs in and adds a device; ikepass creates a login name such as
   `alice+k7mq@vpn.example.com` and a random password and hands them over once
2. The device connects with the OS's IKEv2 client; the gateway relays EAP-MSCHAPv2 to FreeRADIUS
3. FreeRADIUS asks ikepass: the NT hash is returned only for an active device with a valid
   approval; the Access-Accept carries Session-Timeout = the approval's remaining time and Class
4. When the approval ends or the device is revoked, ikepass disconnects the session

The VPN server itself (IKE, ESP, routing, firewall) stays with the gateway; ikepass decides only
who may connect and for how long. See docs/design.md for the full design and
docs/threat-model.md for the security analysis.

## Quick start

On a Linux host with a public name `vpn.example.com`, its certificate, FreeRADIUS 3.2.5+ and
strongSwan:

```sh
sudo apt install ./ikepass_0.1.0-1_amd64.deb      # or the static binary / container image
sudoedit /etc/ikepass/config.toml                  # public_url, [oidc], [vpn], [[class_map]], [[nas]]
printf 'k1 = "base64:%s"\n' "$(head -c32 /dev/urandom | base64)" \
  | sudo install -m 0400 -o ikepass -g ikepass /dev/stdin /etc/ikepass/keys.toml
sudo install -m 0600 /dev/null /etc/ikepass/env    # IKEPASS_RADIUS_TOKEN, IKEPASS_OIDC_CLIENT_SECRET, IKEPASS_DAE_SECRET_GW1
sudo -u ikepass sh -c 'set -a; . /etc/ikepass/env; ikepass config check'
sudo systemctl enable --now ikepass
```

Then set up FreeRADIUS and strongSwan from `/usr/share/ikepass/contrib/`. The full walkthrough,
including IdP examples, is docs/install.md.

| Document | For |
|---|---|
| docs/install.md | Installation, configuration, IdP / FreeRADIUS / strongSwan set-up, TLS, backups, upgrades, troubleshooting |
| docs/operations.md | Monitoring and alerts, audit, retention, key and secret rotation, incidents |
| docs/user-guide.md | End users: adding, approving and connecting a device on each OS |
| docs/real-device-tests.md | The real-device test plan for each OS |
| docs/design.md, docs/threat-model.md, docs/dev-notes.md, docs/prior-art.md | Design, threat model, implementation notes, survey of existing tools (Japanese) |
| CONTRIBUTING.md, SECURITY.md, CHANGELOG.md | Development, vulnerability reports, changes |

## Requirements

| Component | Version |
|---|---|
| Linux | x86_64 or aarch64 (static musl binary) |
| FreeRADIUS | 3.2.5 or later with rlm_rest |
| VPN gateway | strongSwan 5.9+ (tested with 6.0.1) or another IKEv2 gateway with EAP-RADIUS and RFC 5176 |
| Devices | iOS / iPadOS / macOS, Windows 10 / 11, Android 11+ built-in IKEv2 clients (real-device tests pending) |
| Building | Rust 1.100+, a C compiler |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
