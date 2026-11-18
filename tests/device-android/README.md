# Android device tests over adb

Drives Android's built-in IKEv2 client (Settings → Network & internet → VPN) the way a user
does, so the connect and refusal paths of docs/real-device-tests.md (T2, T4, wrong password)
run without anyone touching the phone. It works on the emulator and on a phone with USB
debugging. It is not part of `cargo test`.

| File | What it does |
|---|---|
| `android_vpn.py` | Adds, connects, disconnects and forgets one VPN profile through Settings (`uiautomator dump` + `input`). Android has no supported command to add a VPN profile |
| `run.sh` | Issues test devices on the server with `ikepass admin device issue`, then: connect, address, internal host, audit rows; approval revoke → DAE → refused; wrong password → refused; device revoke → DAE → refused. Prints one result row per check |

## Requirements

- adb (Android SDK platform-tools) and Python 3 on the machine running the tests
- The server's IKE certificate is RSA (Android rejects ECDSA, docs/install.md §7)
- A way to run `ikepass` on the server as the service user, e.g.
  `ssh vpn-host sudo -u ikepass ikepass --config /etc/ikepass/config.toml`
- The emulator must reach the gateway's public address. If the host itself is inside the
  company network (or on another VPN), point the emulator at a public resolver so the server
  name resolves to the public address:
  `adb shell settings put global private_dns_mode hostname` and
  `adb shell settings put global private_dns_specifier one.one.one.one`
  (`emulator -dns-server` was not honoured by emulator 37)

## Emulator

```sh
sdkmanager "system-images;android-36;google_apis;arm64-v8a"
avdmanager create avd -n vpn36 -k "system-images;android-36;google_apis;arm64-v8a" -d pixel_6
emulator -avd vpn36 -no-window -no-audio -no-snapshot -no-boot-anim -port 5580 &
adb -s emulator-5580 wait-for-device
for k in window_animation_scale transition_animation_scale animator_duration_scale; do
  adb -s emulator-5580 shell settings put global $k 0
done
```

Pick a `-port` no other emulator uses: two emulators can end up listed under the same serial.

## Run

```sh
IKEPASS_ADMIN='ssh vpn-host sudo -u ikepass ikepass --config /etc/ikepass/config.toml' \
IKEPASS_GROUPS=vpn-staff IKEPASS_CLASS=vg:staff \
IKEPASS_INTERNAL_HOST=10.64.0.1 IKEPASS_POOL=10.64.10.0/24 \
ANDROID_SERIAL=emulator-5580 IKEPASS_RESULT_FILE=/tmp/android-36.md \
tests/device-android/run.sh
```

| Variable | Meaning |
|---|---|
| `IKEPASS_ADMIN` | Command prefix that runs `ikepass` on the server |
| `IKEPASS_GROUPS` | Groups passed to `--groups` (they pick the class through `class_map`) |
| `IKEPASS_CLASS` | Class expected on `radius.accept` [default `vg:staff`] |
| `IKEPASS_INTERNAL_HOST` | An address reachable only through the VPN (ping and HTTP on port 80) |
| `IKEPASS_HTTP_HOST` | Host header for that HTTP request [default: the server address] |
| `IKEPASS_POOL` | Expected address pool as a CIDR (optional) |
| `IKEPASS_USER` | Test user [default `ikepass-e2e-android`]; created without an IdP account |
| `IKEPASS_RESULT_FILE` | Also write the results as a Markdown table |

Secrets go to a 0700 temporary directory removed on exit and are typed with `adb shell input
text`; nothing prints them. Every device the run issues is revoked before it ends. A screenshot
taken while the add dialog is open shows the password masked, but avoid saving one.

`android_vpn.py` can also be used on its own (`add`, `connect`, `state`, `wait-down`,
`disconnect`, `fields`, `delete`) with `IKEPASS_DEVICE_JSON` pointing at the JSON printed by
`ikepass admin device issue`.

## Limits

- The emulator is not hardware: OEM skins (Samsung One UI and others) can rename or reorder the
  fields, and cellular / Wi-Fi changes (T5) are not exercised
- The automation reads English labels and resource ids of AOSP Settings
  (`com.android.settings:id/name`, `type`, `server`, `ipsec_identifier`, `username`,
  `password`); a vendor Settings app may need other ids
