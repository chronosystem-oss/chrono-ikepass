# Real-device test plan (v0.1)

The automated tests cover ikepass, FreeRADIUS and strongSwan (including a strongSwan client
proposing each OS's algorithms). What only real devices can show is listed in docs/design.md
§10.3 and the "要実機試験" (needs a real-device test) notes in the design and threat model. This
checklist is for the product owner: one test deployment, then the same test items on each
device, with the expected result and the evidence to keep.

- [1. Test deployment](#1-test-deployment)
- [2. Devices and accounts](#2-devices-and-accounts)
- [3. Evidence to capture](#3-evidence-to-capture)
- [4. Test items](#4-test-items)
- [5. Results](#5-results)

## 1. Test deployment

One VM with a public IPv4 address runs ikepass, FreeRADIUS and strongSwan. Placeholders:
`vpn.example.com` (public DNS A record → the VM), `idp.example.com` (an existing OIDC IdP, or a
test realm), `203.0.113.10` (the VM's public address), pool `10.64.10.0/24`.

| Step | Commands / settings |
|---|---|
| VM | Debian 13 or Ubuntu 24.04, 1 vCPU, 1 GB. Inbound: TCP 80 (certificate only), TCP 443, UDP 500, UDP 4500 |
| Packages | `apt install strongswan-swanctl charon-systemd libcharon-extra-plugins libstrongswan-extra-plugins freeradius freeradius-rest certbot sqlite3 nftables` and `apt install ./ikepass_0.1.0-1_amd64.deb` |
| Certificate | `certbot certonly --standalone --key-type rsa -d vpn.example.com` (one certificate for the web UI and IKE; RSA because Android's built-in client rejects ECDSA, install.md §7) |
| ikepass | docs/install.md §4 with `[tls] mode = "rustls"` pointing at the certbot files (copied by the deploy hook, install.md §8.1). Test values: `[policy] approval_hours = 1`, `credential_days = 30`, `rotation_grace_days = 1`, `[scheduler] expiry_grace_secs = 60`, `[log] level = "info,ikepass=debug"` |
| IdP | A client per docs/install.md §5 with redirect `https://vpn.example.com/oidc/callback`. Test users `tester1`, `tester2` in group `vpn-staff`; an admin `tester-admin` in `vpn-admins`. `[[class_map]] idp_group = "vpn-staff"`, `class = "vg:staff"` |
| FreeRADIUS | docs/install.md §6, internal listener plain HTTP on loopback (no `[internal_tls]`) |
| strongSwan | docs/install.md §7 with only the `rw-staff` connection, `pools = pool-staff` (`addrs = 10.64.10.0/24`, `dns` = a public resolver for the test) |
| Routing | `sysctl -w net.ipv4.ip_forward=1`; nftables: `table ip nat { chain post { type nat hook postrouting priority 100; ip saddr 10.64.10.0/24 oif "eth0" masquerade } }` |
| Logs | `journalctl -fu ikepass -u freeradius -u strongswan` in a terminal during each test. strongSwan log level: `charon { filelog { /var/log/charon.log { time_format = %F %T; default = 1; ike = 2; cfg = 2; net = 1 } } }` |

Check before starting: `curl https://vpn.example.com/readyz` is ready, a desktop browser can sign
in and add an "Other" device, and `swanctl --list-conns` shows `rw-staff`.

After testing: revoke the test devices, delete the VM, remove the DNS record, delete the IdP client
and test users.

## 2. Devices and accounts

| Code | OS and version | Hardware | Notes |
|---|---|---|---|
| I18 | iOS 18.x | iPhone | |
| I26 | iOS 26.x | iPhone | |
| P26 | iPadOS 26.x | iPad | |
| M15 | macOS 15.x | Mac | |
| M26 | macOS 26.x | Mac | |
| W10 | Windows 10 22H2 | PC | Windows PowerShell 5.1, standard (non-admin) user |
| W24 | Windows 11 24H2 | PC | same |
| W25 | Windows 11 25H2 | PC | same |
| A13 | Android 13 | Pixel or Samsung | |
| A14 | Android 14 | Samsung (One UI) | |
| A15 | Android 15 | Pixel | |
| A16 | Android 16 | Pixel | |

Windows is tested twice: with the default script (`[vpn] windows_embed_secret = true`) and with
`windows_embed_secret = false` (restart ikepass, issue a new device). Use a different test user per
device so that the audit rows are easy to tell apart.

## 3. Evidence to capture

For every test item keep:

| Source | How | What to look for |
|---|---|---|
| ikepass audit | Admin → Audit (filter by login name), or `sudo -u ikepass ikepass audit export --since <seq>` | The actions listed per item: `device.issue`, `device.download`, `approval.create`, `radius.accept`, `radius.reject` (`reason`), `session.start` / `session.stop` (`terminate_cause`), `dae.send` (`result`), `device.revoke` (`reason`), `flag.raise` |
| strongSwan | `/var/log/charon.log` | `received EAP identity '...'`, `RADIUS authentication of '...' successful`, `received group membership 'vg:staff' from RADIUS`, `selected proposal: IKE:...` and `ESP:...`, `IKE_SA rw-staff[n] established`, `maximum IKE_SA lifetime <s>s`, `received Disconnect-Request, sending Disconnect-ACK`, `deleting IKE_SA`, MOBIKE address updates (`UPDATE_SA_ADDRESSES`) |
| FreeRADIUS | `journalctl -u freeradius` (not `-X`; it prints the internal token) | `Login OK` / `Login incorrect` lines |
| Device | Screenshot of the VPN status and of every error message. Windows: Event Viewer → Windows Logs → Application, source `RasClient` (event 20227 carries the error code). Android: `adb logcat \| grep -iE 'ike\|vpn'` if a cable is available. macOS: `log show --last 10m --predicate 'subsystem == "com.apple.networkextension"'` |
| Timing | Wall-clock time of each step | Compare with `expires_at` of the approval (Admin → Devices → device) |

Record the device's public IP (Wi-Fi and cellular) and whether iCloud Private Relay was on.

## 4. Test items

Run the items in order on each device. "Session-Timeout" = the approval's remaining seconds at
connect time; strongSwan sends the client AUTH_LIFETIME = Session-Timeout − 30 s (`over_time`).

### T1 Install

| Step | Expected | Evidence |
|---|---|---|
| Sign in on the device, Add a device for this OS, follow the page | Apple: the profile installs ("Not Signed" is expected). Windows: the script runs as a standard user without UAC and prints that the password was saved (with embed) or the paste instructions (no-embed). Android: every field name on the page matches Settings in order | `device.issue`, `device.download`. Screenshot of the install result. Android: the field list as it appears in Settings (manufacturer differences) |
| Reload the pickup page | "Already used" | - |
| Windows no-embed: connect the first time, paste the password, tick "Remember my sign-in info"; disconnect, connect again | The second connection does not ask for the password | Screenshot of the credential dialog |

### T2 Connect

| Step | Expected | Evidence |
|---|---|---|
| Connect without approving (if the issuance did not approve) | Fails with an authentication error | `radius.reject` reason `no_approval` |
| Approve at `/devices`, connect | Connected; the device has an address from `10.64.10.0/24`; a website loads through the VPN | `approval.create`, `radius.accept`, `session.start` (framed IP). strongSwan: `selected proposal` lines (record them: they answer "which proposal does this OS use"), `received group membership 'vg:staff'` |
| The login name contains `+` (`tester1+abcd@vpn.example.com`) | Accepted unchanged | strongSwan `received EAP identity` shows the `+` and `@` exactly. Windows especially |
| Proposal match | The IKE and ESP proposals are among those in design §7.1 for this OS; no fallback to 3DES / SHA1 / MODP-1024 | `selected proposal: IKE:...`, `ESP:...` |

### T3 AUTH_LIFETIME reauthentication

| Step | Expected | Evidence |
|---|---|---|
| Approve (1 hour), connect, stay connected. About 10 minutes before the end, Approve again | Shortly before the first Session-Timeout the device reauthenticates by itself and stays connected; the new IKE_SA gets the new approval's end | Two `radius.accept` rows; `maximum IKE_SA lifetime` twice with different values. Record whether the tunnel dropped (ping a host on the far side every second) and for how long |
| Do not approve again; wait for the end | The device reauthenticates, is rejected, and the tunnel ends at Session-Timeout. No reconnect loop | `radius.reject` reason `no_approval` (or `approval_too_short`); `session.stop`. No more than one or two rejects per minute (a loop would show `reauth_loop`) |
| Record how long before Session-Timeout the device starts reauthenticating | - | Times from charon.log. This is the per-OS answer for threat-model R10 / R13 |

### T4 DAE disconnect

| Step | Expected | Evidence |
|---|---|---|
| Connected; on another browser "Cancel approval and disconnect" | The device disconnects within seconds; reconnect fails | `approval.revoke`, `dae.send` result `ack`, `session.stop` (`User-Request`, as strongSwan 6.0.1 reports it), strongSwan `received Disconnect-Request, sending Disconnect-ACK` |
| What the device does after the DAE | No endless reconnect attempts (Apple On Demand is off by default) | Screenshot; count of `radius.reject` in the next 5 minutes |
| Approve again, connect, then Revoke the device | Disconnects; reconnect fails with `revoked` | `device.revoke`, `dae.send` `ack` |

### T5 Wi-Fi ↔ cellular (MOBIKE)

| Step | Expected | Evidence |
|---|---|---|
| Phones and tablets (with cellular), laptops via a phone hotspot: connected on Wi-Fi, turn Wi-Fi off | The VPN stays up (MOBIKE address update) or reconnects within seconds without asking for anything | strongSwan MOBIKE update lines; the source address of the IKE_SA changes. Note whether `session.start` repeats (a full reconnect) or not |
| Turn Wi-Fi back on | Same | Same |
| `flag.raise` only if `[geo]` is enabled and the country / ASN differs from the approval | - | Note: a Wi-Fi → cellular change normally changes the ASN |

### T6 Sleep and resume

| Step | Expected | Evidence |
|---|---|---|
| Mac / Windows laptop: connected, close the lid for 10 minutes, open | The VPN reconnects or stays up (DPD 60 s on the gateway). If the approval ended during sleep, the reconnect is rejected cleanly | strongSwan DPD / delete lines, `session.stop` with `Idle-Timeout` / `Lost-Carrier` or none |
| Phone: screen off for 30 minutes while connected | Same | Same |

### T7 Rotation replaces the old profile

| Step | Expected | Evidence |
|---|---|---|
| Devices → device → Renew credentials, install the new profile / script / Android values on the same device | Apple: installing replaces the old profile (one VPN entry left, same name). Windows: the script replaces the connection of the same name. Android: the old entry has to be edited or deleted (expected) | Screenshot of the VPN list. design §7.2 asks whether a manual install replaces the profile with the same PayloadIdentifier |
| Connect with the new credential | Accepted; the old device is revoked at that moment | `radius.accept` for the new login name, `device.revoke` reason `rotated` for the old one |
| Try the old credential (Android: a second entry with the old values) | Rejected | `radius.reject` reason `revoked` |

### T8 iCloud Private Relay (Apple)

| Step | Expected | Evidence |
|---|---|---|
| Private Relay on; sign in and approve from Safari on the device | Works; the approval's IP is a relay address | `approval.create` IP; `device.issue` country / ASN if `[geo]` is on |
| Connect the VPN | Works; the IKE source address is the real public address (Private Relay does not carry IKE) | `session.start` Calling-Station-Id. With `[geo]`, a `flag.raise` for the ASN difference is expected (not blocked) |

### T9 Android specifics

| Step | Expected | Evidence |
|---|---|---|
| "IPSec CA certificate" left at "(don't verify server)" | Connects (the public CA is verified with the system store) | - |
| Server address typed as the IP `203.0.113.10` instead of the name | Fails (server identity mismatch). This shows the server is verified | Screenshot of the error |
| Copy buttons | Each copies the exact value; the password copies without being shown | - |

### T10 Windows specifics

| Step | Expected | Evidence |
|---|---|---|
| Run the script in Windows PowerShell 5.1 (not PowerShell 7) | Japanese / English messages and the connection name display correctly (UTF-8 BOM) | Screenshot |
| `Get-VpnConnection -Name 'Example VPN'` | `TunnelType Ikev2`, `AuthenticationMethod {Eap}`, `SplitTunneling False` (or True with `windows_split_routes`) | Output text |
| `Get-VpnConnectionIPsecConfiguration` (if available) or the connection works with GCM | design §7.1 asks whether Windows accepts the GCM ESP proposal | `selected proposal: ESP:` line |
| With embed: event 4104 (script block logging) only if the organisation enabled it | Documented in threat-model R14 | Note whether it is enabled on the test PC |

## 5. Results

Fill one row per device and item: `OK`, `NG` (with a note), or `-` (not applicable). Attach the
evidence files named `<device>-<item>-<n>.png|txt`.

| Item | I18 | I26 | P26 | M15 | M26 | W10 | W24 | W25 | W10 no-embed | W24 no-embed | A13 | A14 | A15 | A16 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1 Install | | | | | | | | | | | | | | |
| T2 Connect | | | | | | | | | | | | | | |
| T2 `+` in the ID | | | | | | | | | | | | | | |
| T2 Proposal (write the IKE / ESP selected) | | | | | | | | | | | | | | |
| T3 Reauth with re-approval | | | | | | | | | | | | | | |
| T3 Reauth without (clean end) | | | | | | | | | | | | | | |
| T3 Reauth lead time (s) | | | | | | | | | | | | | | |
| T4 DAE (approval end) | | | | | | | | | | | | | | |
| T4 DAE (revoke) | | | | | | | | | | | | | | |
| T5 MOBIKE | | | | | | - | - | - | - | - | | | | |
| T6 Sleep / resume | | | | | | | | | | | | | | |
| T7 Rotation replaces | | | | | | | | | | | | | | |
| T8 Private Relay | | | | | | - | - | - | - | - | - | - | - | - |
| T9 Android | - | - | - | - | - | - | - | - | - | - | | | | |
| T10 Windows | - | - | - | - | - | | | | | | - | - | - | - |

Open questions these results close (update docs/design.md and docs/threat-model.md afterwards):

| Question | Where | Items |
|---|---|---|
| How does each OS respond to AUTH_LIFETIME? | design §2.7, threat-model R10 | T3 |
| Is the reauth-loop limit (10 accepts / 60 s) right? | threat-model R13 | T3 |
| Does Windows accept GCM for ESP / IKE? | design §7.1, §7.3 | T2, T10 |
| Apple: integrity value with GCM; manual install replaces by PayloadIdentifier | design §7.2 | T2, T7 |
| Windows keeps `+` and `@` in the EAP identity; rasdial saves the credential | design §7.3 | T1, T2 |
| Android field names per manufacturer; server verification with the default CA setting | design §7.4, threat-model P5 | T1, T9 |
| Session-Timeout with re-approval (CoA not implemented) | design §2.5 | T3 |

## 6. Android emulator results (2026-11-18)

Run with `tests/device-android/run.sh` against a test gateway (strongSwan 6.0.6, FreeRADIUS,
ikepass from `main`), devices issued with `ikepass admin device issue`. These are the Google
APIs arm64 emulator images, not hardware: OEM skins (Samsung One UI and others), cellular /
Wi-Fi changes (T5), sleep (T6) and the copy buttons of the pickup page (T9) are not covered.
The emulator reached the gateway's public address (Private DNS set to a public resolver).

| Check | A13 (API 33) | A14 (API 34) | A16 (API 36) |
|---|---|---|---|
| Connect (EAP-MSCHAPv2, class `vg:staff`) | OK | OK | OK |
| Address from the class pool | OK | OK | OK |
| Internal host (ping through the tunnel) | OK | OK | OK (route via the `ipsec` interface checked) |
| Internal HTTP through the tunnel | - | - | OK (nginx answered; checked by hand) |
| Audit `radius.accept` (class) + `session.start` | OK | OK | OK |
| Approval revoke → DAE ack → Android down | OK (26 s) | OK (27 s) | OK (8–27 s) |
| Reconnect refused, `radius.reject no_approval` (merged with `repeated`) | OK | OK | OK |
| Wrong password, `radius.reject authentication_failed` | OK | OK | OK |
| Device revoke → DAE ack → down, then `radius.reject revoked` | OK (31 s) | OK (31 s) | OK (30 s) |
| ECDSA server certificate | not tested | NG | NG |

- ECDSA: Android's IKE library accepts only RSA signatures in IKE_AUTH ("Unrecognized ASN.1
  objects for Signature algorithm and Hash" in logcat, before EAP, so ikepass sees nothing).
  Use an RSA certificate for IKE (install.md §7)
- Down times are dominated by the DAE worker: a revocation from `ikepass admin` is sent on the
  server's next pass (at most 30 s); from the web UI it is sent at once
- After the DAE the profile shows "Unsuccessful" and Android retries on its own; ikepass writes
  one `radius.reject` and merges the rest
- UI path: Settings → Network & internet → VPN → "+" (Add VPN profile). Every version lists only
  the three IKEv2 types with IKEv2/IPSec MSCHAPv2 preselected. Field order (13, 14, 16): Name,
  Type, Server address, IPSec identifier, IPSec CA certificate "(don't verify server)", IPSec
  server certificate "(received from server)", Show advanced options, Username, Password,
  Always-on VPN. 13 and 14 show labels above the fields; 16 shows them inside the fields as
  `Name*`, `Server address*`, `IPSec identifier*`, `Username (optional)`, `Password (optional)`
  with a show-password button (both are needed for EAP)
- Tapping a saved profile opens "Connect to <name>" with the username, the masked password,
  "Save account information" and Always-on VPN
