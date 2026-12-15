# Operating Chrono IKEPass

Day-to-day operation after docs/install.md: monitoring, logs, the audit trail, retention,
secret and key rotation, and incident handling.

## 1. Health and monitoring

| Endpoint | Listener | Meaning |
|---|---|---|
| `GET /healthz` | public and metrics | The process answers |
| `GET /readyz` | public | `{"status":"ready","checks":{"database","crypto","oidc"}}`. 503 when the database is not writable, the keys cannot be used or the OIDC discovery failed (`"oidc":"not_configured"` without `[oidc]` does not make it unready). While not ready, the internal API answers 503 and FreeRADIUS rejects logins |
| `GET /metrics` | metrics (`127.0.0.1:9464`) | Prometheus text format. No authentication: keep it on loopback or a management network |
| `ikepass healthcheck` | CLI | Exit 0 when `/healthz` on the metrics listener answers 200 (the container HEALTHCHECK) |

Scrape locally:

```yaml
scrape_configs:
  - job_name: ikepass
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

`contrib/prometheus/ikepass-alerts.yml` has example alert rules (checked with `promtool check
rules`). The important ones:

| Alert | Why it matters |
|---|---|
| `IkepassDown`, `IkepassNotReady` | Fail-closed: no new VPN connections |
| `IkepassDaeFailures` | Revoked or expired devices stay connected until Session-Timeout |
| `IkepassSchedulerFailing` / `Stalled` | Expiry, post-expiry disconnects and retention stop |
| `IkepassRejectSpike` | Password guessing, a misconfigured client, or a wave of expired approvals |
| `IkepassNotificationsDropped` | Users do not learn about new devices on their account |
| `IkepassAuditExportFailing` | Audit rows are not reaching the SIEM (they stay in the database) |

Every metric is listed in docs/design.md §8.1. Labels never contain user names or IP addresses.
Known label values are registered at 0 on start, so `increase()` works from the first scrape.

## 2. Logs

- ikepass logs to stderr (journald under systemd). `[log] format = "json"` for machine parsing,
  `[log] level` or `RUST_LOG` for verbosity (`RUST_LOG=ikepass=debug`)
- Never logged by ikepass: device secrets, NT hashes, pickup tokens, cookies, authorization codes,
  ID tokens, RADIUS / DAE shared secrets, admin API tokens. Logged: user ids, login names, IP
  addresses, User-Agent (as in the audit log)
- `freeradius -X` / `-CX` prints the rlm_rest configuration with the internal token expanded.
  Do not keep that output; rotate the token if it was shared (section 5.2)
- Refused requests (403) are logged at info as `request refused` with the error code, method,
  route template and the check that failed, e.g.
  `code="E_CSRF" method=POST route="/devices" reason="origin_mismatch origin=\"null\" sec_fetch_site=\"cross-site\""`.
  The Origin and Sec-Fetch-Site values are quoted; tokens and cookies never are. A sign-in that
  came back to an older tab and was started again logs `sign-in restarted reason="state_mismatch"`
- strongSwan logs identities (`alice+k7mq@vpn.example.com`) and client addresses. Apply the same
  retention as the ikepass audit log

## 3. The audit trail

Every security-relevant action is a row in `audit_log` (docs/design.md §8.3), chained with
SHA-256 (`hash = SHA-256(prev_hash || row)`).

### 3.1 Export

Copy the rows out of the host so that a root compromise cannot rewrite history unnoticed:

```toml
[audit]
export = "syslog"           # JSON Lines to /dev/log, facility authpriv; or "stdout" (journald)
```

Forward the syslog stream (rsyslog / journald → your SIEM). The export remembers the last
exported sequence number and resumes after restarts (at least once). Alternatives: the admin API
(`GET /api/v1/audit?since=<seq>` with an `audit:read` token) or `ikepass audit export --since <seq>`.

### 3.2 Verify

`ikepass audit verify` checks the hash chain from the oldest kept row and that every device and
approval newer than that row has the audit row that created it (an approval inserted directly into
the database is reported). Exit 0 = intact, 1 = a problem (the first bad sequence number is
printed), 2 = could not run. Run it daily:

```ini
# /etc/systemd/system/ikepass-audit-verify.service
[Unit]
Description=ikepass audit verify

[Service]
Type=oneshot
User=ikepass
ExecStart=/usr/bin/ikepass audit verify --config /etc/ikepass/config.toml
```

```ini
# /etc/systemd/system/ikepass-audit-verify.timer
[Unit]
Description=Daily ikepass audit verify

[Timer]
OnCalendar=*-*-* 04:30:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

`systemctl enable --now ikepass-audit-verify.timer`, and alert on the unit failing
(`systemctl --failed`, node_exporter's systemd collector, or `OnFailure=` to a notifier).
Retention deletes the oldest rows; verification starts from the oldest row left, so pruning does
not break it.

## 4. Retention

The scheduler deletes old rows every pass (`[retention]`, days):

| Data | Key | Default | Deleted when |
|---|---|---|---|
| Audit log | `audit_days` | 400 | Older than the limit |
| RADIUS sessions | `sessions_days` | 90 | Closed and older than the limit |
| Devices | `devices_days` | 400 | Revoked / expired and older than the limit (their secrets were already destroyed at revocation / expiry) |
| Approvals | `approvals_days` | 400 | Ended and older than the limit |
| Notifications (outbox) | - | 30 | Sent or given up |
| Pickup payloads | - | 10 min | Destroyed at first download or expiry |
| Browser sessions | `[session]` | 8 h / 1 h idle (admins 1 h) | Expired |

Set the limits to your policy (labour law, privacy notice). Exported audit rows in your SIEM follow
the SIEM's retention.

## 5. Rotating secrets and keys

### 5.1 Data keys (`[crypto]`)

The keyring can hold several keys; new values are always sealed with `primary`, older keys only
decrypt. To retire a key:

```sh
# 1. Add a new key next to the old one
printf 'k2027a = "base64:%s"\n' "$(head -c32 /dev/urandom | base64)" | sudo tee -a /etc/ikepass/keys.toml
# 2. Make it primary: [crypto] primary = "k2027a", then
sudo systemctl restart ikepass
# 3. Re-seal every stored device secret under the new key (one transaction, audit row keys.reseal)
sudo -u ikepass ikepass keys rotate
# 4. Wait until nothing uses the old key: pickup payloads expire in 10 minutes,
#    idempotency records in 24 hours
sudo -u ikepass ikepass keys status
#   TABLE              KEY_ID           ROWS
#   devices            k2027a             42
# 5. Remove the old key from keys.toml and restart
```

`keys rotate` needs only the config file and the keys, not the other secrets. If a value cannot be
opened (its key is missing) nothing is changed and the command exits 2. Back up the new
`keys.toml` before step 5.

### 5.2 RADIUS token (`IKEPASS_RADIUS_TOKEN`)

ikepass accepts one token. Change it in `/etc/ikepass/env` and in FreeRADIUS's environment, then
restart both together (`systemctl restart ikepass freeradius`). Logins in the few seconds between
the restarts fail and the clients retry.

### 5.3 DAE secret and RADIUS shared secret

- DAE (`[[nas]] dae_secret_env`): change the variable and strongSwan's `eap-radius { dae { secret } }`,
  then `systemctl restart ikepass` and `swanctl --reload-settings` / restart strongSwan
- FreeRADIUS ↔ strongSwan (`clients.conf` and `eap-radius.conf servers { secret }`): restart both

### 5.4 OIDC client secret

Create a second secret at the IdP, put it in `IKEPASS_OIDC_CLIENT_SECRET`, restart ikepass, then
delete the old secret at the IdP. Entra ID and Google secrets expire: track the date.

### 5.5 TLS certificates

`systemctl reload ikepass` (SIGHUP) re-reads the certificate and key; `swanctl --load-creds` for
strongSwan. See the certbot hook in docs/install.md §8.1. A failed reload keeps the old
certificate and writes a `system.reload` audit row with the error.

### 5.6 Admin API tokens

`ikepass admin token list` shows names, scopes, last use and expiry (never values).
`ikepass admin token revoke <name>` takes effect immediately. Prefer tokens with `--expires-days`.

### 5.7 GeoIP databases

Update the MMDB files in place (e.g. `geoipupdate`) and `systemctl reload ikepass`. A file that
fails to load keeps the previous database.

## 6. Incidents

| Situation | Action |
|---|---|
| A user reports a device they did not issue | Admin → Devices → revoke it (DAE disconnects it). Then the IdP: reset the user's credentials and sessions. The `device.issue` audit row has the issuing IP, country and ASN |
| A device is lost or stolen | The user: Devices → "Revoke all" from another browser; or an admin revokes. Approvals are per device, so other devices are unaffected unless revoked |
| A user leaves | Disable at the IdP **and** revoke their devices in ikepass: ikepass does not ask the IdP again until the next sign-in, and an approval stays valid until it ends (up to `approval_hours`) |
| An admin is removed from the admin group | Their admin session ends within `[session] admin_absolute_secs` (1 hour). For immediate effect, end all admin sessions (everyone signs in again; sessions live in the database, so a restart does not end them): `sudo -u ikepass sqlite3 /var/lib/ikepass/ikepass.db "DELETE FROM web_sessions WHERE is_admin = 1"` |
| `audit verify` fails | Treat the host as compromised. Compare with the exported copy in the SIEM; the first bad sequence number shows where |
| ikepass is down | New VPN logins fail (fail-closed). Restart; check `/readyz`. For a planned emergency access path that does not depend on ikepass see docs/threat-model.md §6 |
| DAE failing | Revocations still block reconnects; existing tunnels end at Session-Timeout. Fix `dae_address` / secret / strongSwan's DAE listener |

## 7. Limits of v0.1

- One ikepass instance per database. The scheduler, the notification sender and the rate limits
  are not coordinated across instances; do not run two against the same SQLite file
- SQLite only; one host. Back up with the online backup API (docs/install.md §10)
- No in-process ACME; use certbot or a reverse proxy
- No SCIM: IdP deprovisioning reaches ikepass at the next sign-in only (see Incidents)

## 8. Release verification

Releases ship `SHA256SUMS` and a CycloneDX SBOM (`ikepass.cdx.json`). When the maintainers enable
signing (`SIGN_RELEASE`), `SHA256SUMS.cosign.bundle` is a Sigstore keyless signature from the
release workflow:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.cosign.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/OWNER/ikepass/\.github/workflows/release\.yml@'
sha256sum --check --ignore-missing SHA256SUMS
```

Container images carry BuildKit provenance and an SBOM attestation (`docker buildx imagetools
inspect ghcr.io/OWNER/ikepass:0.1.0 --format '{{json .Provenance}}'`).
