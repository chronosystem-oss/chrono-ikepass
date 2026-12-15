# Installing Chrono IKEPass

This guide sets up Chrono IKEPass (`ikepass`) with FreeRADIUS and strongSwan on one Linux host. All names
and addresses are placeholders: `vpn.example.com`, `idp.example.com`, `192.0.2.0/24`,
`10.64.0.0/16`. Replace them with yours.

- [1. Overview](#1-overview)
- [2. Requirements](#2-requirements)
- [3. Install ikepass](#3-install-ikepass)
- [4. Configure ikepass](#4-configure-ikepass)
- [5. Set up the identity provider](#5-set-up-the-identity-provider)
- [6. Set up FreeRADIUS](#6-set-up-freeradius)
- [7. Set up strongSwan](#7-set-up-strongswan)
- [8. TLS and reverse proxies](#8-tls-and-reverse-proxies)
- [9. First start and first administrator](#9-first-start-and-first-administrator)
- [10. Backups](#10-backups)
- [11. Upgrades](#11-upgrades)
- [12. Troubleshooting](#12-troubleshooting)

## 1. Overview

```mermaid
flowchart LR
  user[User's browser] -- HTTPS 443 --> ikepass
  ikepass -- OIDC --> idp[Identity provider]
  device[Device: built-in IKEv2 client] -- IKEv2 500/4500 --> swan[strongSwan]
  swan -- RADIUS 127.0.0.1:1812/1813 --> fr[FreeRADIUS]
  fr -- rlm_rest HTTPS 127.0.0.1:8443 --> ikepass
  ikepass -- DAE UDP 127.0.0.1:3799 --> swan
```

| Listener | Default | Purpose | Expose to |
|---|---|---|---|
| public | `0.0.0.0:443` | User and admin web UI, admin API, `/healthz`, `/readyz` | Users (directly or through a reverse proxy) |
| internal | `127.0.0.1:8443` | rlm_rest API for FreeRADIUS (HTTP Basic token) | FreeRADIUS only (loopback or a management network with `[internal_tls]`) |
| metrics | `127.0.0.1:9464` | Prometheus `/metrics`, `/healthz` | Your monitoring only |

The VPN gateway, FreeRADIUS and ikepass should run on the same host or on a management
network (docs/threat-model.md §5 P4). ikepass is fail-closed: when it is down, new VPN
connections are rejected and established ones continue until their Session-Timeout.

## 2. Requirements

| Item | Requirement |
|---|---|
| OS | Linux x86_64 or aarch64 (static musl binary; any distribution). systemd for the packaged unit |
| Public DNS name | One FQDN for both the web UI and the IKE server identity, e.g. `vpn.example.com` |
| Certificate | From a public CA (e.g. Let's Encrypt) for that FQDN. Devices verify the IKE server with their system trust store |
| Identity provider | Any OpenID Connect provider with the authorization code flow, PKCE (S256) and, ideally, a groups claim |
| FreeRADIUS | 3.2.5 or later (BlastRADIUS fixes) with `rlm_rest` (Debian/Ubuntu: `freeradius freeradius-rest`) |
| VPN gateway | strongSwan 5.9 or later with `eap-radius` (tested with 6.0.1), or another IKEv2 gateway that relays EAP-MSCHAPv2 to RADIUS and accepts RFC 5176 Disconnect-Request |
| Firewall | Inbound TCP 443 (web), UDP 500 and 4500 (IKE). Nothing else from outside |
| Clock | NTP. Approvals, OIDC tokens and DAE timestamps depend on it |

## 3. Install ikepass

Pick one.

### 3.1 Static binary

```sh
version=0.1.0
target=x86_64-unknown-linux-musl     # or aarch64-unknown-linux-musl
curl -LO https://github.com/OWNER/ikepass/releases/download/v$version/ikepass-$version-$target.tar.gz
curl -LO https://github.com/OWNER/ikepass/releases/download/v$version/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf ikepass-$version-$target.tar.gz
sudo install -m 0755 ikepass-$version-$target/ikepass /usr/bin/ikepass
sudo install -m 0644 ikepass-$version-$target/packaging/ikepass.service /etc/systemd/system/
sudo install -m 0644 ikepass-$version-$target/packaging/ikepass.sysusers /usr/lib/sysusers.d/ikepass.conf
sudo systemd-sysusers ikepass.conf          # creates the ikepass user and group
sudo install -d -m 0750 -o root -g ikepass /etc/ikepass
sudo install -m 0640 -o root -g ikepass ikepass-$version-$target/examples/config.example.toml /etc/ikepass/config.toml
```

`OWNER` is the publishing account (set at publication). The release also contains
`ikepass.cdx.json` (CycloneDX SBOM) and, when signing is enabled, `SHA256SUMS.cosign.bundle`
(`cosign verify-blob --bundle SHA256SUMS.cosign.bundle --certificate-identity-regexp ... SHA256SUMS`).

### 3.2 Debian / Ubuntu or RHEL / Fedora package

```sh
sudo apt install ./ikepass_0.1.0-1_amd64.deb        # Debian / Ubuntu
sudo dnf install ./ikepass-0.1.0-1.x86_64.rpm       # RHEL / Alma / Rocky / Fedora
```

The package installs `/usr/bin/ikepass`, the systemd unit, `/etc/ikepass/config.toml`
(a copy of the example, kept on upgrade), the `ikepass` system user (systemd-sysusers) and
the FreeRADIUS / strongSwan / Prometheus examples under `/usr/share/ikepass/contrib/`. It does
not enable or start the service. Removing the package keeps the configuration; purging a .deb
deletes only the packaged `config.toml`. The keys, `/etc/ikepass/env` and the database in
`/var/lib/ikepass` are never deleted by the package.

### 3.3 Container image

```yaml
# compose.yaml
services:
  ikepass:
    image: ghcr.io/OWNER/ikepass:0.1.0
    network_mode: host           # FreeRADIUS and strongSwan on the host reach 127.0.0.1:8443;
                                 # public_listen must then be >= 1024 (see below)
    volumes:
      - ./config/config.toml:/etc/ikepass/config.toml:ro
      - ./config/tls:/etc/ikepass/tls:ro
      - data:/var/lib/ikepass
    env_file: ./env              # secrets; see 4.2
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    restart: unless-stopped
volumes:
  data: {}
```

- The image is distroless (no shell), runs as `65532:65532`, and has a `HEALTHCHECK` that runs
  `ikepass healthcheck` (GET `/healthz` on the metrics listener inside the container)
- The process is not root and has no capabilities, so it can bind 443 only inside its own network
  namespace (Docker sets `net.ipv4.ip_unprivileged_port_start=0` there; bridge mode with
  `ports: ["443:443"]` works). With `network_mode: host` the host's limit applies even with
  `cap_add: [NET_BIND_SERVICE]` (checked): set `public_listen = "0.0.0.0:4443"` and either put a
  reverse proxy on 443 (section 8.2) or redirect the port:
  `nft add rule ip nat prerouting tcp dport 443 redirect to :4443`
- Files mounted from the host must be readable by uid 65532. For the data keys, prefer
  `[crypto] keys_env = "IKEPASS_KEYS"` in a container (`IKEPASS_KEYS=k2026a=base64:...` in the env file)
- FreeRADIUS has to reach the internal listener and ikepass has to reach strongSwan's DAE port.
  With `network_mode: host` (above) both stay on loopback as in a package install. With a bridge
  network, publish 443 only and put the internal listener on a private address with
  `[internal_tls]` (mTLS recommended); set `[[nas]] dae_address` to an address the container can reach
- `scripts/container-smoke.sh` in the source tree shows a minimal working run

### 3.4 From source

```sh
cargo build --release --locked          # Rust 1.100 or later and a C compiler (SQLite, ring)
# static: cargo zigbuild --release --target x86_64-unknown-linux-musl
```

## 4. Configure ikepass

### 4.1 The configuration file

`/etc/ikepass/config.toml` (see `examples/config.example.toml` for every key with comments).
The file holds no secrets: secret values live in environment variables named by `*_env` keys.
Any key can be overridden with `IKEPASS__<SECTION>__<KEY>`, e.g. `IKEPASS__POLICY__APPROVAL_HOURS=12`.

| Section | What to set first |
|---|---|
| `[server]` | `public_url` (the HTTPS URL users open), `default_locale` (`en` or `ja`) |
| `[tls]` | `cert_file` / `key_file`, or `mode = "proxy"` with `trusted_proxies` (section 8) |
| `[storage]` | `url = "sqlite:///var/lib/ikepass/ikepass.db"` (default) |
| `[crypto]` | `primary` key id and `key_file` (4.3) |
| `[oidc]` | `issuer`, `client_id`, `client_secret_env`, `groups_claim`, `username_claim`, `admin_groups`, `id_token_algs` (section 5) |
| `[vpn]` | `domain` (the part after `@` in login names), `server_address` and `remote_identifier` (the IKE FQDN, equal to the certificate name), `display_name` |
| `[policy]` | `approval_hours` (9), `credential_days` (180), `max_devices_per_user` (5), `require_admin_approval` (false), `default_class` |
| `[[class_map]]` | IdP group → RADIUS Class; first match wins. The Class selects the strongSwan connection and pool |
| `[radius]` | `token_env` (the shared HTTP Basic password for FreeRADIUS); `dae_in_tunnel_delay_secs` (default 3) delays the disconnect of the tunnel a revoke was clicked through, so the page still loads |
| `[[nas]]` | At least one: `nas_identifier` (= strongSwan `nas_identifier`), `dae_address`, `dae_secret_env` |
| `[notify]` | Who gets which email (`notify_user_on`, `notify_admin_on`, `admin_emails`), `[notify.smtp]`, `[[notify.webhook]]` |
| `[session]` | Browser sign-in lifetime: 8 h absolute, 1 h idle; admin sessions 1 h absolute |
| `[geo]` | Optional country / ASN mismatch flags from MMDB files (GeoLite2 or DB-IP Lite) |
| `[audit]` | `export = "syslog"` or `"stdout"` to copy audit rows out of the database |
| `[ui]` | Optional: `theme_dir`, `product_name`, `logo_alt` (4.4), `time_zone` (4.5) |

Check it at any time; exit status 78 means invalid:

```sh
sudo sh -c 'set -a; . /etc/ikepass/env; exec setpriv --reuid=ikepass --regid=ikepass --init-groups ikepass config check'
```

### 4.2 Secrets (`/etc/ikepass/env`)

```sh
sudo install -m 0600 -o root -g root /dev/null /etc/ikepass/env
sudo tee /etc/ikepass/env >/dev/null <<EOF
IKEPASS_RADIUS_TOKEN=$(openssl rand -base64 33)
IKEPASS_OIDC_CLIENT_SECRET=<from the identity provider>
IKEPASS_DAE_SECRET_GW1=$(openssl rand -base64 24)
IKEPASS_SMTP_PASSWORD=<if [notify.smtp] uses AUTH>
EOF
```

systemd reads the file as root before dropping privileges, so it can stay root-only. For the same
reason the `ikepass` user cannot source it: the commands in this guide that need the secrets
(`config check`, `admin device issue`) start as root, load the file, and then switch to `ikepass`
with `setpriv` (util-linux), which keeps the audit actor (`SUDO_USER`) and the data-key file
ownership intact.
`IKEPASS_RADIUS_TOKEN` must also reach FreeRADIUS (section 6) and `IKEPASS_DAE_SECRET_GW1`
must equal strongSwan's DAE secret (section 7).

### 4.3 Data keys (`/etc/ikepass/keys.toml`)

Device secrets are stored as NT hashes encrypted with AES-256-GCM. The keys live outside
the database:

```sh
printf 'k2026a = "base64:%s"\n' "$(head -c32 /dev/urandom | base64)" \
  | sudo install -m 0400 -o ikepass -g ikepass /dev/stdin /etc/ikepass/keys.toml
```

and `[crypto] primary = "k2026a"`, `key_file = "/etc/ikepass/keys.toml"`. ikepass refuses a key
file readable by others. Back the keys up separately from the database (section 10). Rotation:
docs/operations.md.

### 4.4 Theming

The pages use a neutral look that follows the browser's light / dark setting. To match your
organisation's other sites, point `[ui] theme_dir` at a directory and optionally rename the
product:

```toml
[ui]
theme_dir = "/etc/ikepass/theme"
product_name = "Example VPN"     # top bar and page titles; default "VPN device approval" / 「VPN 端末の承認」
logo_alt = "Example Corp"        # alternative text of the logo; default product_name
```

| File in `theme_dir` | Effect |
|---|---|
| `theme.css` | Loaded after the built-in stylesheet on every page. Override the colour variables, for light and inside `@media (prefers-color-scheme: dark)` |
| `logo.svg` or `logo.png` | Shown before the product name in the top bar (height 24 px) |
| `logo-dark.svg` or `logo-dark.png` | Used instead of the logo in dark mode |
| `favicon.svg`, `favicon.png` or `favicon.ico` | The browser tab icon (first one found) |
| other `*.css`, `*.svg`, `*.png`, `*.ico`, `*.woff2` | Served as `/theme/<name>` for `url(...)` in `theme.css` (fonts, images) |

The variables, as in shadcn/ui: `--background`, `--foreground`, `--canvas` (page behind the cards),
`--card`, `--card-foreground`, `--primary`, `--primary-foreground`, `--muted`, `--muted-foreground`,
`--accent`, `--accent-foreground`, `--destructive`, `--destructive-foreground`, `--border`,
`--input` (field and outline-button borders), `--ring` (focus), `--success`, `--warning`,
`--radius`, `--font-sans`, `--font-mono`. A variable set outside the dark block also applies in
dark mode, so set each one you change in both. `examples/theme/` (installed under
`/usr/share/ikepass/examples/theme/`) is a complete example. Keep text on `--primary`,
`--destructive` and the cards at 4.5:1 contrast and `--input` / `--ring` at 3:1.

```sh
sudo install -d -m 0750 -o root -g ikepass /etc/ikepass/theme
sudo install -m 0640 -o root -g ikepass theme.css logo.svg favicon.ico /etc/ikepass/theme/
sudo restorecon -R /etc/ikepass/theme   # SELinux
sudo sh -c 'set -a; . /etc/ikepass/env; exec setpriv --reuid=ikepass --regid=ikepass --init-groups ikepass config check'
sudo systemctl restart ikepass
```

What ikepass does with the directory:

- It reads the files once at start-up into memory and serves only those; changes need a
  restart. Requests never reach the file system, so no URL can name another file.
- Only regular files directly in the directory whose name is ASCII letters, digits, `.`, `_`
  and `-` with one of the extensions above. Subdirectories, symlinks, hidden files and other
  extensions are skipped with a warning (`config check` lists them). Each file at most 1 MiB,
  at most 64 files and 8 MiB in all; `theme.css` must be UTF-8. A larger file or a missing
  directory is a configuration error.
- Responses carry the type for the extension, `X-Content-Type-Options: nosniff`,
  `Cache-Control: public, max-age=86400`, an `ETag` and `Cross-Origin-Resource-Policy:
  same-origin`. Pages link the files with `?v=<hash>`, so a changed file is fetched again
  after the restart.
- SVG files get their own `Content-Security-Policy: default-src 'none'; style-src
  'unsafe-inline'; img-src data:; sandbox`: scripts in an SVG never run (also when the file is
  opened directly), its own `<style>` still applies. The pages keep their policy
  (`default-src 'self'`), so `theme.css` cannot load anything from another origin, and there are
  no inline styles or scripts.

### 4.5 Time zone

Times on the pages (approval end, credential expiry, the admin tables, the audit log) and in the
emails are shown in UTC unless `[ui] time_zone` names an IANA time zone:

```toml
[ui]
time_zone = "Asia/Tokyo"   # shown as "2026-11-19 00:40 JST"; default "UTC"
```

The tz database is built into the binary, so the host needs no tzdata and a static build shows
the same names everywhere; a newer ikepass release brings newer zone rules. `config check`
rejects unknown names (POSIX TZ strings and fixed offsets such as `+09:00` are not accepted).
The audit log's date filter uses the same zone. Machine-readable output does not depend on it:
the audit CSV, `/api/v1/audit`, webhook bodies, the syslog / stdout audit export and the
`ikepass` CLI use UTC RFC 3339 (`2026-11-18T15:40:00.000Z`); `/api/v1/devices` keeps Unix
milliseconds (`*_at` fields).
## 5. Set up the identity provider

Register ikepass as a confidential web client.

| Setting | Value |
|---|---|
| Redirect URI | `https://vpn.example.com/oidc/callback` (exactly `<public_url>/oidc/callback`) |
| Grant | Authorization code, PKCE S256 |
| Client authentication | Client secret (`client_secret_post` or `client_secret_basic`) |
| Scopes | `openid email profile` plus whatever makes the IdP send groups |
| ID token signing | RS256/384/512, PS256/384/512, ES256/384 or EdDSA |

ikepass uses these claims:

| Claim | Config | Used for |
|---|---|---|
| `sub` | - | The user's identity |
| username | `username_claim` (default `preferred_username`; falls back to `email`) | The login name base: the local part, lowercased, `[a-z0-9._-]`, at most 32 characters. `alice@example.com` → `alice+k7mq@vpn.example.com` |
| groups | `groups_claim` (default `groups`; dotted paths such as `realm_access.roles` work) | `admin_groups` and `[[class_map]]`. Read from the ID token, else from the userinfo endpoint |
| `auth_time`, `acr`, `amr` | `issuance_max_age_secs`, `approval_max_age_secs`, `acr_values`, `reauth` | Re-authentication before issuing or approving a device |
| `email`, `email_verified` | `allowed_email_domains`, `allow_unverified_email` | Who may sign in (below). Read from the ID token, else from the userinfo endpoint; both from the same source |
| any | `required_claims` | Who may sign in (below), e.g. Google `hd` or Entra ID `tid` |

Group membership is read at sign-in only. A user removed from a group keeps the old Class
for approvals made before, and an admin keeps admin rights until the admin session ends
(1 hour by default, `[session] admin_absolute_secs`).

MFA is the IdP's job. To resist phishing relays, require passkeys / WebAuthn at the IdP and
request that level with `acr_values` (docs/threat-model.md §5 P1).

### Restricting who may sign in

By default ikepass trusts every account the IdP signs in. If the IdP admits accounts from
outside your organisation (a Google client with user type External, a multi-tenant Entra app,
social login in a broker) and `default_class` is set, those accounts can issue devices
(docs/threat-model.md R15). Restrict sign-in at the IdP, in ikepass, or both:

```toml
[oidc]
allowed_email_domains = ["example.com", ".example.com"]  # empty (default) = no restriction
allow_unverified_email = false                           # default
[oidc.required_claims]                                   # optional; every listed claim must match
hd = "example.com"                                       # a string or a list of strings
```

| Rule | Behaviour |
|---|---|
| Domain match | The part after the last `@` of `email`, lowercased, must equal an entry. `example.com` matches only `example.com`; `.example.com` matches any subdomain (`eu.example.com`) but not `example.com` itself. No other suffix matching. Entries are lowercase DNS names (punycode for IDNs) |
| `email` missing | Refused when `allowed_email_domains` is set |
| `email_verified` | Must be `true` (or the string `"true"`). Missing counts as false. `allow_unverified_email = true` accepts a missing or false value, for IdPs that never send it |
| `required_claims` | Each claim (ID token, else userinfo) must equal one of the values; for an array claim, any element. Booleans and numbers compare as text (`"true"`, `"42"`) |
| Refusal | No user or session is written. The browser shows "Account not allowed" (`E_ACCOUNT_NOT_ALLOWED`, 403); the audit log gets `login.denied` with `reason` (`email_domain` / `required_claim`), `cause` (`missing` / `unverified` / `not_allowed`), the email's domain or the claim name, never the address; `ikepass_login_denied_total{reason}` counts it |

`ikepass config check` rejects malformed entries and warns when `default_class` is set while
neither `allowed_email_domains` nor `required_claims` is. It is only a warning so that
installs restricting sign-in at the IdP keep starting.

The check runs at every sign-in, including the step-up before issuing or approving a device.
The RADIUS path does not look at email: devices issued earlier keep working until their
current approval ends (9 hours by default), and the next approval needs a sign-in, which is
refused. To cut them off at once, revoke their devices in the admin UI.

| IdP | `email_verified` | Suggested settings |
|---|---|---|
| Google | Always sent. `hd` is sent only for Workspace / Cloud Identity accounts | `allowed_email_domains` and `required_claims.hd` (section 5.3) |
| Microsoft Entra ID | Not sent by default; `email` is a mail attribute that is not proof of owning the domain | The tenant-specific issuer already limits sign-in to your tenant (guests included). Exclude guests with Enterprise applications → ikepass → Properties → Assignment required = Yes. `required_claims.tid = "<tenant id>"` adds a check in ikepass. Set `allowed_email_domains` with `allow_unverified_email = true` only if you manage every address in the tenant |
| Keycloak | Sent from the user's "Email verified" flag | `allowed_email_domains`. Users whose email is not verified are refused; turn on "Verify email" in the realm, or set the flag for imported users |
| Okta | Sent | `allowed_email_domains` |

### 5.1 Keycloak

1. Clients → Create client: OpenID Connect, client id `ikepass`, Client authentication **on**,
   Standard flow **on**, Direct access grants **off**
2. Valid redirect URIs: `https://vpn.example.com/oidc/callback`. Advanced → Proof Key for Code
   Exchange: `S256`
3. Client scopes → Create client scope `groups` (type Default). Mappers → By configuration →
   Group Membership: name `groups`, Token Claim Name `groups`, Full group path **off**,
   Add to ID token **on**, Add to userinfo **on**. Add the scope to the `ikepass` client
4. Credentials → copy the client secret into `IKEPASS_OIDC_CLIENT_SECRET`

```toml
[oidc]
issuer = "https://idp.example.com/realms/example"
client_id = "ikepass"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile", "groups"]
groups_claim = "groups"           # or "realm_access.roles" to use realm roles instead
username_claim = "preferred_username"
admin_groups = ["vpn-admins"]
```

For a step-up with Keycloak's step-up authentication flows, map a level to an ACR value
(Realm settings → ACR to LoA mapping) and set `acr_values = ["<that acr>"]`.

By default issuing and approving send `prompt=login`, so the user goes through the whole sign-in
again (password and second factor). To ask only for the second factor, let Keycloak's step-up
decide what to ask and leave `prompt=login` out:

```toml
[policy]
reauth = "acr_values"
acr_values = ["mfa-fresh"]
```

The browser flow needs two Level of Authentication levels: level 1 is the whole sign-in as it is
today (Max Age = the SSO session max), level 2 is the second factor again with Max Age 0 (valid
for this request only), and Realm settings → ACR to LoA mapping maps `mfa-fresh` to 2. A sign-in
that requests no acr runs level 1 only, so other clients see no change. ikepass then requires
`acr` = `mfa-fresh` and an `auth_time` from after the request; Keycloak renews `auth_time` when a
level is asked again. An IdP that ignores `acr_values` (answers from its session) fails one of the
two, and the user sees "Sign in again" (`E_FRESH_AUTH_REQUIRED`).

Without an SSO session, level 1 runs and then level 2 would ask for the second factor a second
time. A level-2 sub-flow that runs only when the level-1 sub-flow did not run in this request
(Condition - sub-flow executed, check result "not executed"), next to one that runs Allow access
when it did, avoids that:

| Execution | Requirement |
|---|---|
| Cookie | Alternative |
| forms | Alternative |
| ├ level 1 (Condition - Level of Authentication 1, Max Age 36000) | Conditional |
| │ ├ Username Password Form | Required |
| │ └ 2nd factor (Condition, OTP Form) | Conditional |
| └ level 2 (Condition - Level of Authentication 2, Max Age 0) | Conditional |
|   ├ 2nd factor (Condition - sub-flow executed: level 1, not executed; OTP Form) | Conditional |
|   └ done (Condition - sub-flow executed: level 1, executed; Allow access) | Conditional |

### 5.2 Microsoft Entra ID

1. App registrations → New registration. Redirect URI (Web): `https://vpn.example.com/oidc/callback`
2. Certificates & secrets → New client secret → `IKEPASS_OIDC_CLIENT_SECRET`
3. Token configuration → Add groups claim → **Groups assigned to the application** (avoids the
   200-group overage, where Entra replaces the claim with a link that ikepass does not follow),
   ID token: Group ID. Then Enterprise applications → ikepass → Users and groups → assign the groups
4. Token configuration → Add optional claim (ID): `preferred_username`, `email`

```toml
[oidc]
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
client_id = "<application (client) id>"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile"]
groups_claim = "groups"           # values are group object ids (GUIDs)
username_claim = "preferred_username"   # the UPN; ikepass uses its local part
admin_groups = ["<object id of the VPN admins group>"]

[[class_map]]
idp_group = "<object id of the staff group>"
class = "vg:staff"
```

Use the tenant-specific issuer, not `common` or `organizations`. Entra ID does not send
`email_verified`, so `allowed_email_domains` alone refuses everyone; prefer Assignment
required and `[oidc.required_claims] tid = "<tenant-id>"` (see "Restricting who may sign in").

### 5.3 Google (Workspace or Cloud Identity)

Google's ID tokens carry no groups claim. Two workable set-ups:

- Put a broker that can add groups (Keycloak, Dex, authentik...) between ikepass and Google, and
  configure ikepass against the broker
- Or use Google directly with `default_class = "vg:staff"` (everyone gets one Class) and no
  admin UI (`admin_groups` cannot match). Manage devices with the admin API token (section 9)

When using Google directly, set the OAuth consent screen's user type to **Internal** and also
restrict sign-in in ikepass. An External client accepts any Google account, and with a
non-empty `default_class` such an account could issue a device. `hd` (the Workspace domain) is
the stronger check: a personal Google account can be registered with a work address, and
its `email` then passes the domain list but it carries no `hd`.

```toml
[oidc]
issuer = "https://accounts.google.com"
client_id = "<client id>.apps.googleusercontent.com"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile"]
username_claim = "email"
admin_groups = []
allowed_email_domains = ["example.com"]

[oidc.required_claims]
hd = "example.com"
```

### 5.4 Okta

1. Applications → Create App Integration → OIDC, Web Application. Sign-in redirect URI:
   `https://vpn.example.com/oidc/callback`. Grant type: Authorization Code. Assign the groups
2. Groups claim: with the org authorization server, Sign On → OpenID Connect ID Token →
   Groups claim type **Filter**, name `groups`, Matches regex `^vpn-.*` (only the groups ikepass
   needs). With a custom authorization server, add a `groups` claim of value type Groups to the ID token

```toml
[oidc]
issuer = "https://example.okta.com"   # or https://example.okta.com/oauth2/default
client_id = "<client id>"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile", "groups"]
groups_claim = "groups"
username_claim = "preferred_username"
admin_groups = ["vpn-admins"]
```

### 5.5 An OP that sends a flat groups array

Some OPs map directory groups to per-client roles and return them as a flat array under a
custom scope (here `groups`). Point `groups_claim` at it. When the OP signs ID tokens with
ML-DSA-65 only, pin the algorithm so a downgrade to a classical signature is refused:

```toml
[oidc]
issuer = "https://id.example.com"
client_id = "ikepass"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile", "groups"]
groups_claim = "groups"
username_claim = "preferred_username"
admin_groups = ["ikepass-admins"]
id_token_algs = ["ML-DSA-65"]
```

When the OP answers `acr_values` with a fresh second step (for example `urn:example:mfa`), set
`acr_values = ["urn:example:mfa"]` and `reauth = "acr_values"` under `[policy]`
(section 5.1 shows the re-authentication keys).

`id_token_algs` lists the only algorithms accepted; empty (the default) accepts every supported
one. A token signed with another algorithm is refused before the key is looked up.

## 6. Set up FreeRADIUS

The files are in `contrib/freeradius/` (packages: `/usr/share/ikepass/contrib/freeradius/`).
Paths below are Debian/Ubuntu (`/etc/freeradius/3.0`); RHEL uses `/etc/raddb`.

```sh
R=/etc/freeradius/3.0
C=/usr/share/ikepass/contrib/freeradius
sudo install -m 0640 -o root -g freerad $C/mods-available/ikepass   $R/mods-available/ikepass
sudo install -m 0640 -o root -g freerad $C/mods-available/eap       $R/mods-available/eap
sudo install -m 0640 -o root -g freerad $C/mods-available/mschap    $R/mods-available/mschap
sudo install -m 0640 -o root -g freerad $C/sites-available/ikepass  $R/sites-available/ikepass
sudo ln -sf ../mods-available/ikepass  $R/mods-enabled/ikepass
sudo ln -sf ../sites-available/ikepass $R/sites-enabled/ikepass
sudo rm -f $R/sites-enabled/default $R/sites-enabled/inner-tunnel   # only the ikepass server listens
```

| File | Change |
|---|---|
| `clients.conf` | Replace the localhost clients with the `strongswan` client from `contrib/freeradius/clients.conf`. Set a random secret (`openssl rand -base64 33`) and keep `require_message_authenticator = yes` |
| `mods-available/ikepass` | `connect_uri` = ikepass's internal listener. With `[internal_tls]`, put ikepass's internal CA in `${certdir}/ikepass-ca.pem`; the certificate name must match the host in `connect_uri`. Without `[internal_tls]` (plain HTTP on loopback), change `https://` to `http://` and remove the `tls` blocks |
| `mods-available/eap` | Replaces the stock file: only EAP-MSCHAPv2 (no TLS-based EAP) |
| `mods-available/mschap` | Replaces the stock file: MPPE keys on, strong encryption required |

FreeRADIUS needs `IKEPASS_RADIUS_TOKEN` in its environment:

```ini
# systemctl edit freeradius
[Service]
EnvironmentFile=/etc/freeradius/ikepass.env     # IKEPASS_RADIUS_TOKEN=... (mode 0600, root)
```

Then `sudo freeradius -C` (config check; exit 0 = OK) and `sudo systemctl restart freeradius`.

`freeradius -X` and `-CX` print the loaded module configuration with `$ENV{...}` expanded,
including `password = "<IKEPASS_RADIUS_TOKEN>"` (seen with 3.2.10). Do not paste that output
into tickets or keep it in log storage; if it leaked, rotate the token (docs/operations.md).

## 7. Set up strongSwan

The files are in `contrib/strongswan/`. With the `charon-systemd` / swanctl packages:

```sh
sudo install -m 0640 contrib/strongswan/eap-radius.conf /etc/strongswan.d/charon/eap-radius.conf
sudo install -m 0640 contrib/strongswan/swanctl.conf    /etc/swanctl/conf.d/ikepass.conf
sudo ln -s /etc/letsencrypt/live/vpn.example.com/fullchain.pem /etc/swanctl/x509/vpn.example.com.pem
sudo ln -s /etc/letsencrypt/live/vpn.example.com/privkey.pem   /etc/swanctl/private/vpn.example.com.pem
sudo swanctl --load-all
```

| Setting | Value | Why |
|---|---|---|
| `eap-radius.conf` `secret` | The FreeRADIUS `clients.conf` secret | |
| `eap-radius.conf` `nas_identifier` | `[[nas]] nas_identifier` | ikepass matches the NAS by this |
| `eap-radius.conf` `class_group = yes` | | The RADIUS Class becomes a group for `remote.groups` |
| `eap-radius.conf` `dae { secret }` | The value of `[[nas]] dae_secret_env` | Revocations disconnect at once |
| `swanctl.conf` `over_time = 30s` | Must stay below 60 s | strongSwan sends AUTH_LIFETIME = Session-Timeout − over_time. The default (24 min) makes every short approval an immediate reauthentication |
| `swanctl.conf` `unique = replace` | | A device reconnecting replaces its old IKE_SA |
| `swanctl.conf` one connection per Class | `remote.groups = vg:<class>`, its own `pools` | Group-based address pools; firewall per pool on the gateway |
| `proposals` / `esp_proposals` | Keep every listed proposal | Each OS proposes different algorithms (design §7.1) |
| `local.id` / certificate | `vpn.example.com` = `[vpn] remote_identifier` | Devices verify this identity |
| Certificate key type | RSA (`certbot certonly --key-type rsa ...`) | Android's built-in IKEv2 client accepts only RSA signatures in IKE_AUTH and fails with an ECDSA certificate ("Unrecognized ASN.1 objects for Signature algorithm and Hash" in logcat; seen on Android 14 and 16 emulators). certbot issues ECDSA by default. The web UI may keep an ECDSA certificate (`--cert-name` gives the two lineages different names) |

Certificate renewals: strongSwan needs `swanctl --load-creds` after the files change (add it to
the certbot deploy hook, section 8).

## 8. TLS and reverse proxies

### 8.1 ikepass terminates TLS (default)

```toml
[tls]
mode = "rustls"
cert_file = "/etc/ikepass/tls/fullchain.pem"
key_file = "/etc/ikepass/tls/privkey.pem"
```

ikepass reads the files at start and on SIGHUP (`systemctl reload ikepass`). TLS 1.2 and 1.3
only. A certbot deploy hook:

```sh
#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/ikepass
set -e
install -m 0640 -o root -g ikepass "$RENEWED_LINEAGE/fullchain.pem" /etc/ikepass/tls/fullchain.pem
install -m 0640 -o root -g ikepass "$RENEWED_LINEAGE/privkey.pem"   /etc/ikepass/tls/privkey.pem
systemctl reload ikepass
swanctl --load-creds
```

Use the HTTP-01 challenge through a short-lived listener on port 80 (`certbot certonly
--standalone`) or DNS-01. ikepass does not serve ACME challenges.

### 8.2 Behind a reverse proxy

```toml
[server]
public_listen = "127.0.0.1:8080"

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]
```

The proxy must pass `X-Forwarded-For` (ikepass walks it from the right while hops are in
`trusted_proxies`) and must not cache. nginx:

```nginx
server {
    listen 443 ssl;
    server_name vpn.example.com;
    ssl_certificate     /etc/letsencrypt/live/vpn.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vpn.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

ikepass sets HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` and
`Cache-Control: no-store` itself; the proxy should not override them.

### 8.3 Internal listener over TLS

When FreeRADIUS is not on the same host, give the internal listener a certificate from a
private CA and, preferably, require client certificates:

```toml
[server]
internal_listen = "192.0.2.10:8443"     # a management network, never the Internet

[internal_tls]
cert_file = "/etc/ikepass/tls/internal.pem"
key_file = "/etc/ikepass/tls/internal.key"
client_ca_file = "/etc/ikepass/tls/radius-client-ca.pem"
```

## 9. First start and first administrator

```sh
sudo systemctl enable --now ikepass
systemctl status ikepass
curl -s https://vpn.example.com/readyz        # {"status":"ready",...}
```

`serve` applies database migrations itself (`[storage] auto_migrate = true`). There is no
built-in admin account: anyone whose IdP groups include one of `[oidc] admin_groups` is an
administrator after signing in, and sees an **Administration** link on the devices page. Check it by signing in at
`https://vpn.example.com/` with such an account.

Admin API tokens (for SIEMs and scripts) are created on the host:

```sh
sudo -u ikepass ikepass admin token create --name siem --scope audit:read --expires-days 365
# prints the token once on stdout
curl -H "Authorization: Bearer ikp_..." https://vpn.example.com/api/v1/audit?since=0
```

`admin token` and `audit` subcommands only open the database; they need the config file but no secrets.

A test device can be issued on the host without a browser, for checking a gateway or a client
before users arrive (and for break-glass work). It runs the same checks as the web flow and needs
the data keys, so run it as `ikepass`:

```sh
sudo sh -c 'set -a; . /etc/ikepass/env; exec setpriv --reuid=ikepass --regid=ikepass --init-groups \
    ikepass admin device issue \
    --user vpn-test --groups vpn-staff --os android --approve-hours 1'
# {"login_name":"vpn-test+k7mq@vpn.example.com","secret":"k7mq-...","server_address":...}
sudo -u ikepass ikepass admin device list --user vpn-test
sudo -u ikepass ikepass admin approval revoke <device-id>   # ends the approval, disconnects
sudo -u ikepass ikepass admin device revoke <device-id>     # revokes the device, disconnects
```

- The JSON on stdout is the only copy of the secret; the message on stderr names the device
- A user that does not exist yet is created without an IdP account and cannot sign in to the
  web pages. An existing user (one who signed in) is reused and gets the given groups until
  their next sign-in
- `--approve-hours` is 1 to `[policy] approval_hours`; with `require_admin_approval = true`
  the device starts `pending_admin` and the option is refused
- Revocations queue Disconnect-Requests for the running server, which sends them within 30 s
- The audit log names the operator (`SUDO_USER`) with actor type `cli`

Then follow docs/user-guide.md with a test account to issue a device and connect.

## 10. Backups

Back up three things separately:

| What | How | Note |
|---|---|---|
| Database | `sqlite3 /var/lib/ikepass/ikepass.db ".backup '/var/backups/ikepass/ikepass-$(date +%F).db'"` while running (online backup API; consistent with WAL) | Contains encrypted device secrets, the audit log, sessions |
| Data keys | `/etc/ikepass/keys.toml` (or the `keys_env` value) | Store apart from the database backups (offline / a secrets manager). Without the keys, devices in the backup cannot connect |
| Configuration and secrets | `/etc/ikepass/config.toml`, `/etc/ikepass/env`, FreeRADIUS and strongSwan files | |

Do not copy the `.db` file with `cp` while ikepass runs (the `-wal` file holds recent writes).
To restore: stop ikepass, put the backup at `/var/lib/ikepass/ikepass.db` (owner `ikepass`,
mode 0600), remove stale `ikepass.db-wal` / `-shm`, start ikepass, run `ikepass audit verify`.

## 11. Upgrades

1. Read CHANGELOG.md for the release
2. Back up the database (section 10)
3. Replace the binary / package / image and restart. Migrations run on start; with
   `auto_migrate = false` run `sudo -u ikepass ikepass migrate` first (a server with pending
   migrations refuses to start and says so)
4. `curl https://vpn.example.com/readyz`, `ikepass audit verify`

Migrations only move forward. To roll back, restore the database backup taken before the upgrade
together with the old binary.

## 12. Troubleshooting

### 12.1 Where to look

| Question | Look at |
|---|---|
| Why was a VPN login rejected? | Admin → Audit, action `radius.reject`, field `reason`; or `ikepass audit export --since <seq> \| grep radius.reject` |
| Did FreeRADIUS reach ikepass? | `journalctl -u freeradius` (rlm_rest errors), `ikepass_http_requests_total{listener="internal"}` |
| Did the device reach strongSwan? | `journalctl -u strongswan` (or `swanctl --log`) |
| Is ikepass ready? | `GET /readyz`: `database`, `crypto`, `oidc` checks |

### 12.2 Reject reasons (`radius.reject` audit rows)

| Reason | Meaning | Fix |
|---|---|---|
| `no_approval` | The device has no valid approval | The user approves the device at `/devices` |
| `pending_admin` | `require_admin_approval` and not allowed yet | An admin allows it at Admin → Devices |
| `revoked` | The device was revoked (user, admin, rotation) | Issue a new device |
| `expired` | The credential passed `credential_days` | Issue a new device (rotate) |
| `unknown` | No such login name (typo, deleted, or another domain) | Check the identity on the device (`alice+k7mq@vpn.example.com`) |
| `approval_too_short` | Less than 60 s of the approval left | Approve again |
| `no_class` | The user's groups match no `[[class_map]]` and `default_class` is empty | Fix group membership or the map |
| `nas_denied` | NAS-Identifier / NAS-IP-Address not in `[[nas]]` | Align strongSwan `nas_identifier` with `[[nas]]` |
| `missing_user_name` | The request had no User-Name | Gateway configuration |
| `reauth_loop` | More than 10 accepts in 60 s for one login name | A client reauthenticating in a loop: check `over_time` (section 7) |
| `authentication_failed` | MSCHAPv2 failed: wrong password, or a profile from an older device | Reinstall the latest profile; on Android re-paste the password |

### 12.3 Common problems

| Symptom | Cause |
|---|---|
| `ikepass config check` exit 78 | Read the listed errors. Typical: key file mode not 0400, a `*_env` variable missing, `public_url` not https |
| `/readyz` reports `"oidc":"fail"` | ikepass cannot fetch the issuer's discovery document: DNS, egress firewall, or a private CA (`[oidc] ca_file`) |
| Sign-in fails after the IdP page | The `login` audit row with result `fail` has the reason (`state_mismatch`, `id_token:...`, `login_name_unavailable`) and the log has `ID token rejected`. Typical: redirect URI mismatch, clock skew, the IdP not sending `auth_time` with `max_age`, or a username claim with no usable characters |
| "Account not allowed" (`E_ACCOUNT_NOT_ALLOWED`) | `allowed_email_domains` / `required_claims` refused the account. The `login.denied` audit row has the cause: `missing` (no `email` claim: add the `email` scope), `unverified` (see the IdP table in section 5) or `not_allowed` (another domain, or a subdomain without a `.` entry) |
| "You are not allowed to issue" (`E_NO_VPN_CLASS`) | No Class for the user (`no_class` above) |
| Revoked devices stay connected | DAE failing: `ikepass_dae_total{result="timeout"}`, check `dae_address`, the secret and strongSwan's `dae { listen }` |
| Every connection reauthenticates immediately | `over_time` missing or above 60 s in swanctl.conf |
| Windows: error 13801 / 13806 | The IKE certificate is not trusted, or its name differs from `server_address` |
| Android: connection fails with "server not verified" | The server address typed on the device differs from the certificate name |
