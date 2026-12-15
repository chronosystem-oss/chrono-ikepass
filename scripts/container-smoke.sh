#!/usr/bin/env bash
#
# chrono-ikepass
# container-smoke.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Container smoke test: runs the image read-only, non-root, without capabilities, with a
# minimal config (no OIDC, TLS terminated by a proxy) and checks /healthz, /readyz, the
# security headers, the HEALTHCHECK and a clean stop on SIGTERM.
#
#   scripts/container-smoke.sh [image]     default image: ikepass:dev
set -euo pipefail

image="${1:-ikepass:dev}"
port="${IKEPASS_SMOKE_PORT:-18480}"
name="ikepass-smoke-$$"
work="$(mktemp -d)"
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

rand() { head -c "$1" /dev/urandom | base64 | tr -d '/+=\n'; }

cat >"$work/config.toml" <<'TOML'
[server]
public_listen = "0.0.0.0:443"
internal_listen = "127.0.0.1:8443"
metrics_listen = "127.0.0.1:9464"
public_url = "https://vpn.example.com"
default_locale = "en"

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]

[storage]
url = "sqlite:///var/lib/ikepass/ikepass.db"

[crypto]
primary = "k1"
keys_env = "IKEPASS_KEYS"

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"

[policy]
default_class = "vg:staff"

[notify]
notify_admin_on = []

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
TOML
chmod 0644 "$work/config.toml"
{
    echo "IKEPASS_KEYS=k1=base64:$(head -c32 /dev/urandom | base64)"
    echo "IKEPASS_RADIUS_TOKEN=$(rand 48)"
    echo "IKEPASS_DAE_SECRET_GW1=$(rand 24)"
} >"$work/env"

docker run -d --name "$name" \
    --read-only --tmpfs /tmp \
    --cap-drop ALL --security-opt no-new-privileges \
    -p "127.0.0.1:$port:443" \
    -v "$work/config.toml:/etc/ikepass/config.toml:ro" \
    -v "$name:/var/lib/ikepass" \
    --env-file "$work/env" \
    "$image" >/dev/null

status=starting
for _ in $(seq 1 45); do
    status="$(docker inspect -f '{{.State.Health.Status}}' "$name")"
    [[ "$status" == healthy || "$status" == unhealthy ]] && break
    [[ "$(docker inspect -f '{{.State.Running}}' "$name")" == true ]] || break
    sleep 1
done
if [[ "$status" != healthy ]]; then
    echo "FAIL: container is $status" >&2
    docker logs "$name" >&2
    exit 1
fi
echo "ok: HEALTHCHECK healthy"

headers="$(curl -fsS -D - -o /dev/null "http://127.0.0.1:$port/healthz")"
for h in content-security-policy strict-transport-security x-content-type-options referrer-policy x-frame-options; do
    grep -qi "^$h:" <<<"$headers" || { echo "FAIL: /healthz lacks $h" >&2; exit 1; }
done
echo "ok: /healthz with security headers"

ready="$(curl -fsS "http://127.0.0.1:$port/readyz")"
# OIDC is not configured here: readyz reports it but stays ready.
grep -q '"status":"ready"' <<<"$ready" || { echo "FAIL: /readyz $ready" >&2; exit 1; }
grep -q '"oidc":"not_configured"' <<<"$ready" || { echo "FAIL: /readyz $ready" >&2; exit 1; }
echo "ok: /readyz $ready"

[[ "$(docker inspect -f '{{.Config.User}}' "$image")" == 65532:65532 ]] || { echo "FAIL: image user" >&2; exit 1; }
docker stop -t 10 "$name" >/dev/null
code="$(docker inspect -f '{{.State.ExitCode}}' "$name")"
[[ "$code" == 0 ]] || { echo "FAIL: exit code $code after SIGTERM" >&2; docker logs "$name" >&2; exit 1; }
docker logs "$name" 2>&1 | grep -q 'ikepass stopped' || { echo "FAIL: no clean stop" >&2; exit 1; }
echo "ok: stopped cleanly on SIGTERM"
echo "PASS"
