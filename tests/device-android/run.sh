#!/bin/bash
#
# chrono-ikepass
# run.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# One Android device (or emulator) through the connect / refuse cycle of docs/real-device-tests.md
# T2, T4 and the wrong-password check, with the devices issued by `ikepass admin device issue`.
#
#   IKEPASS_ADMIN='ssh vpn-host sudo -u ikepass ikepass --config /etc/ikepass/config.toml' \
#   IKEPASS_GROUPS=vpn-staff IKEPASS_INTERNAL_HOST=10.64.0.1 IKEPASS_POOL=10.64.10.0/24 \
#   ANDROID_SERIAL=emulator-5580 \
#   tests/device-android/run.sh
#
# IKEPASS_USER (default ikepass-e2e-android) is created when missing. Secrets stay in a 0700
# temporary directory removed on exit; nothing here prints them.
set -uo pipefail
cd "$(dirname "$0")"
: "${IKEPASS_ADMIN:?command that runs ikepass on the server}"
: "${IKEPASS_GROUPS:?IdP group(s) mapped to the class under test}"
: "${IKEPASS_INTERNAL_HOST:?an address reachable only through the VPN}"
: "${ANDROID_SERIAL:?adb serial}"
export ANDROID_SERIAL
USER_NAME=${IKEPASS_USER:-ikepass-e2e-android}
POOL=${IKEPASS_POOL:-}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
VPN="python3 android_vpn.py"
REL=$(adb shell getprop ro.build.version.release | tr -d '\r')
declare -a ROWS

row() { ROWS+=("| $1 | $2 | $3 |"); printf '%-28s %-4s %s\n' "$1" "$2" "$3"; }
admin() { $IKEPASS_ADMIN "$@"; }
issue() { # $1 label -> $W/$1.json
    (umask 077; admin admin device issue --user "$USER_NAME" --groups "$IKEPASS_GROUPS" --os android \
        --label "$1" --approve-hours 1 >"$W/$1.json" 2>"$W/$1.err") || { cat "$W/$1.err" >&2; exit 1; }
}
field() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$@"; }
last_seq() { admin audit export --since 0 | tail -1 | python3 -c "import json,sys;print(json.loads(sys.stdin.read())['seq'])"; }
audit_has() { # $1 since, $2 action, $3 key=value... (all must match one row)
    local since=$1 action=$2; shift 2
    admin audit export --since "$since" | python3 -c '
import json, sys
want = dict(a.split("=", 1) for a in sys.argv[2:])
for line in sys.stdin:
    r = json.loads(line)
    d = r.get("details", {})
    if r["action"] == sys.argv[1] and all(str(d.get(k)) == v for k, v in want.items()):
        sys.exit(0)
sys.exit(1)' "$action" "$@"
}
ok() { if "$@" >/dev/null 2>&1; then echo OK; else echo NG; fi; }

echo "Android $REL ($ANDROID_SERIAL)"
$VPN delete >/dev/null

# Connect
issue good
LOGIN=$(field "$W/good.json" login_name)
DEV=$(field "$W/good.json" device_id)
S0=$(last_seq)
IKEPASS_DEVICE_JSON=$W/good.json $VPN add >/dev/null
STATE=$($VPN connect)
ADDR=$(awk '{print $3}' <<<"$STATE")
row "connect" "$([[ $STATE == connected* ]] && echo OK || echo NG)" "$STATE"
# Without a tunnel the rest proves nothing (an internal host may answer through the host's own VPN).
if [[ $STATE != connected* ]]; then
    admin admin device revoke "$DEV" >/dev/null
    exit 1
fi
if [[ -z $POOL ]] || python3 -c 'import ipaddress,sys;sys.exit(ipaddress.ip_interface(sys.argv[1]).ip not in ipaddress.ip_network(sys.argv[2]))' "$ADDR" "$POOL"; then r=OK; else r=NG; fi
row "address in pool" "$r" "$ADDR"
row "internal host ($IKEPASS_INTERNAL_HOST)" "$(ok adb shell ping -c 3 -W 3 "$IKEPASS_INTERNAL_HOST")" "ping x3"
HOST_HDR=${IKEPASS_HTTP_HOST:-$(field "$W/good.json" server_address)}
http=$(adb shell "printf 'GET / HTTP/1.0\r\nHost: $HOST_HDR\r\n\r\n' | toybox nc -w 5 $IKEPASS_INTERNAL_HOST 80" 2>/dev/null | head -1 | tr -d '\r')
row "internal http" "$([[ $http == HTTP/* ]] && echo OK || echo NG)" "${http:-no answer}"
row "audit accept + start" "$( (audit_has "$S0" radius.accept "login_name=$LOGIN" "class=${IKEPASS_CLASS:-vg:staff}" && audit_has "$S0" session.start "framed_ip=${ADDR%/*}") && echo OK || echo NG)" "radius.accept (class), session.start (address)"

# Approval revoke -> DAE, refused afterwards
S1=$(last_seq)
t0=$(date +%s)
admin admin approval revoke "$DEV" >/dev/null
$VPN wait-down 60 >/dev/null && r=OK || r=NG
row "approval revoke -> down" "$r" "$(($(date +%s) - t0)) s"
row "audit dae ack" "$(ok audit_has "$S1" dae.send reason=approval_revoked result=ack)" "dae.send ack"
$VPN connect >/dev/null && r=NG || r=OK
sleep 5
# The first reject of a window is written at once; later ones are merged (radius.reject repeated).
audit_has "$S1" radius.reject "login_name=$LOGIN" reason=no_approval || r=NG
row "reconnect refused" "$r" "radius.reject no_approval"
$VPN delete >/dev/null

# Wrong password
issue wrong
python3 - "$W/wrong.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
s = d["secret"]
d["secret"] = s[:-1] + ("a" if s[-1] != "a" else "b")
json.dump(d, open(sys.argv[1], "w"))
EOF
S2=$(last_seq)
IKEPASS_DEVICE_JSON=$W/wrong.json $VPN add >/dev/null
$VPN connect >/dev/null && r=NG || r=OK
sleep 3
audit_has "$S2" radius.reject reason=authentication_failed || r=NG
row "wrong password refused" "$r" "radius.reject authentication_failed"
$VPN delete >/dev/null
admin admin device revoke "$(field "$W/wrong.json" device_id)" >/dev/null

# Device revoke -> DAE, refused afterwards
issue revoke
DEV=$(field "$W/revoke.json" device_id)
IKEPASS_DEVICE_JSON=$W/revoke.json $VPN add >/dev/null
$VPN connect >/dev/null || row "connect (revoke test)" NG ""
S3=$(last_seq)
t0=$(date +%s)
admin admin device revoke "$DEV" >/dev/null
$VPN wait-down 60 >/dev/null && r=OK || r=NG
row "device revoke -> down" "$r" "$(($(date +%s) - t0)) s"
$VPN connect >/dev/null && r=NG || r=OK
sleep 3
audit_has "$S3" radius.reject reason=revoked || r=NG
row "revoked device refused" "$r" "radius.reject revoked"
$VPN delete >/dev/null

# Leave nothing usable behind
admin admin device revoke "$(field "$W/good.json" device_id)" >/dev/null

{
    echo "| Android $REL | Result | Note |"
    echo "|---|---|---|"
    printf '%s\n' "${ROWS[@]}"
} >"${IKEPASS_RESULT_FILE:-/dev/null}"
