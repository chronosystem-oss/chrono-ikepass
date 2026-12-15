#!/usr/bin/env bash
#
# chrono-ikepass
# e2e-browser.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Browser end-to-end test: real WebKit (Safari's engine) and Chromium through nginx (TLS,
# HTTP/2, the proxy headers of docs/install.md) to ikepass on the host, signing in at a
# minimal OpenID Provider that redirects like Keycloak. See tests/e2e-browser/README.md.
#
#   scripts/e2e-browser.sh                    webkit and chromium
#   scripts/e2e-browser.sh webkit             one engine
#   IKEPASS_E2E_KEEP=1 scripts/...            leave everything running for debugging
#   IKEPASS_E2E_SCREENS=0 scripts/...         skip the screenshots
#   IKEPASS_E2E_SCREENS_ONLY=1 scripts/...    only the screenshots
#   E2E_ONLY=admin,idor scripts/...           only these scenarios (no stamp)
#
# The scenarios (tests/e2e-browser/run.mjs) run under three configs, "a" (the defaults), "b"
# (admin approval, two devices per user, no password in the Windows script) and "c" (the step-up
# by acr_values only); report.mjs prints
# the scenario x engine table. After a full run with both engines and every scenario passing,
# target/e2e-browser.pass holds scripts/e2e-stamp.sh's hash of the UI files.
#
# Screenshots (light and dark; webkit at 390x844, chromium at 1400x900) land in
# target/e2e-screens/<theme>/: "default" (no theme) and the theme directory
# IKEPASS_E2E_THEME_DIR (examples/theme by default) named IKEPASS_E2E_THEME_NAME ("sample"),
# with IKEPASS_E2E_PRODUCT_NAME as [ui] product_name. IKEPASS_E2E_LOCALE picks the language,
# IKEPASS_E2E_TIME_ZONE the [ui] time_zone (UTC by default). The user pages are followed by the
# admin pages, with RADIUS accepts, refusals and sessions sent to the internal listener first.
#
# Needs Docker, Node 20+, sqlite3 and DNS for *.localtest.me (127.0.0.1). Results, the nginx access
# log and the ikepass log end up in target/e2e-browser/.
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"
work="$root/target/e2e-browser"
e2e="$root/tests/e2e-browser"
nginx_image="${IKEPASS_E2E_NGINX_IMAGE:-nginx:1.28.0-alpine}"
public_port="${IKEPASS_E2E_PUBLIC_PORT:-8443}"
idp_port="${IKEPASS_E2E_IDP_PORT:-9443}"
app_port="${IKEPASS_E2E_APP_PORT:-18580}"
name="ikepass-e2e-nginx-$$"
screens_root="${IKEPASS_E2E_SCREENS_DIR:-$root/target/e2e-screens}"
theme_dir="${IKEPASS_E2E_THEME_DIR:-$root/examples/theme}"
theme_name="${IKEPASS_E2E_THEME_NAME:-sample}"
product_name="${IKEPASS_E2E_PRODUCT_NAME:-Example VPN}"
time_zone="${IKEPASS_E2E_TIME_ZONE:-UTC}"
radius_token="e2e-radius-token-0123456789abcdef-0123456789"
browsers=("$@")
[[ ${#browsers[@]} -gt 0 ]] || browsers=(webkit chromium)

pids=()
app_pid=""
cleanup() {
    if [[ -z "${IKEPASS_E2E_KEEP:-}" ]]; then
        docker logs "$name" >"$work/nginx.log" 2>&1 || true
        docker rm -f "$name" >/dev/null 2>&1 || true
        for p in "${pids[@]}" $app_pid; do kill "$p" 2>/dev/null || true; done
    fi
}
trap cleanup EXIT

rm -rf "$work"
mkdir -p "$work/tls" "$work/data" "$work/out"

# A throwaway CA and one certificate for both host names.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=ikepass e2e CA" -keyout "$work/tls/ca.key" -out "$work/tls/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=vpn.localtest.me" -keyout "$work/tls/key.pem" -out "$work/tls/req.csr" 2>/dev/null
printf 'subjectAltName=DNS:vpn.localtest.me,DNS:idp.localtest.me\nextendedKeyUsage=serverAuth\n' >"$work/tls/ext"
openssl x509 -req -in "$work/tls/req.csr" -CA "$work/tls/ca.pem" -CAkey "$work/tls/ca.key" \
    -CAcreateserial -days 2 -extfile "$work/tls/ext" -out "$work/tls/cert.pem" 2>/dev/null
chmod 0644 "$work/tls/key.pem"

public_url="https://vpn.localtest.me:$public_port"
issuer="https://idp.localtest.me:$idp_port/realms/e2e"
client_secret="e2e-client-secret-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# make_config <file> <extra [policy] lines> <extra [vpn] lines>
make_config() {
cat >"$1" <<TOML
[server]
public_listen = "127.0.0.1:$app_port"
internal_listen = "127.0.0.1:$((app_port + 1))"
metrics_listen = "127.0.0.1:$((app_port + 2))"
public_url = "$public_url"
default_locale = "en"

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]

[storage]
url = "sqlite://$work/data/ikepass.db"

[crypto]
primary = "k1"
keys_env = "IKEPASS_KEYS"

[oidc]
issuer = "$issuer"
client_id = "ikepass"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile"]
admin_groups = ["vpn-admins"]
ca_file = "$work/tls/ca.pem"
allowed_email_domains = ["example.com"]

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"
$3

[policy]
issuance_max_age_secs = 0
$2

[[class_map]]
idp_group = "vpn-admins"
class = "vg:admin"

[[class_map]]
idp_group = "vpn-users"
class = "vg:staff"

[notify]
notify_user_on = []
notify_admin_on = []

[radius]
reject_audit_window_secs = 1

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
TOML
}
# a: the defaults. b: devices wait for an administrator, two per user, no password in the
# Windows script. c: the step-up asks the IdP only for acr_values (no prompt=login).
make_config "$work/config.toml" "" ""
make_config "$work/config-b.toml" $'require_admin_approval = true\nmax_devices_per_user = 2' \
    'windows_embed_secret = false'
make_config "$work/config-c.toml" $'reauth = "acr_values"\nacr_values = ["mfa-fresh"]' ""
stamp_file="$root/target/e2e-browser.pass"
# A run of the scenarios replaces the stamp (removed now, written again only if all pass).
[[ -n "${IKEPASS_E2E_SCREENS_ONLY:-}" ]] || rm -f "$stamp_file"
stamp_before=$("$root/scripts/e2e-stamp.sh")

cargo build --locked --quiet
if [[ ! -d "$e2e/node_modules/playwright" ]]; then
    (cd "$e2e" && npm ci --no-audit --no-fund)
fi
(cd "$e2e" && npx playwright install "${browsers[@]}" >/dev/null)

IDP_CLIENT_SECRET="$client_secret" node "$e2e/idp.mjs" "$idp_port" "$issuer" \
    "$work/tls/cert.pem" "$work/tls/key.pem" >"$work/idp.log" 2>&1 &
pids+=($!)

keys="k1=base64:$(head -c32 /dev/urandom | base64)"

# Starts (or restarts, which also resets the rate limits) ikepass with a config file.
start_ikepass() {
    if [[ -n "$app_pid" ]]; then
        kill "$app_pid" 2>/dev/null || true
        wait "$app_pid" 2>/dev/null || true
    fi
    IKEPASS_KEYS="$keys" \
    IKEPASS_RADIUS_TOKEN="$radius_token" \
    IKEPASS_DAE_SECRET_GW1="e2e-dae-secret-0123456789" \
    IKEPASS_OIDC_CLIENT_SECRET="$client_secret" \
    RUST_LOG="${RUST_LOG:-info}" \
        "$root/target/debug/ikepass" --config "$1" serve >>"$work/ikepass.log" 2>&1 &
    app_pid=$!
}

wait_ready() {
    for _ in $(seq 1 60); do
        if curl -fsS --cacert "$work/tls/ca.pem" "$public_url/readyz" 2>/dev/null | grep -q '"status":"ready"'; then
            return 0
        fi
        sleep 1
    done
    echo "FAIL: ikepass is not ready behind nginx" >&2
    tail -n 30 "$work/ikepass.log" "$work/idp.log" >&2
    docker logs "$name" 2>&1 | tail -n 20 >&2
    exit 1
}

start_ikepass "$work/config.toml"

# The IPv4 address of the host: Docker Desktop maps host.docker.internal (and host-gateway) to
# an IPv6 address as well, which nginx then tries in turn; ikepass listens on 127.0.0.1 only,
# so those connects failed or hung and a page load now and then ran into the 30 s timeout.
host_ip=$(docker run --rm --add-host host.docker.internal:host-gateway "$nginx_image" \
    awk '$2 == "host.docker.internal" && $1 ~ /^[0-9.]+$/ { print $1; exit }' /etc/hosts)
[[ -n "$host_ip" ]] || { echo "FAIL: no IPv4 address for the Docker host" >&2; exit 1; }
sed "s/@UPSTREAM@/$host_ip:$app_port/" "$e2e/nginx.conf" >"$work/nginx.conf"
docker run -d --name "$name" \
    --add-host host.docker.internal:host-gateway \
    -p "127.0.0.1:$public_port:8443" \
    -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$work/tls:/etc/nginx/tls:ro" \
    "$nginx_image" >/dev/null

wait_ready

status=0
run_scenarios() {
    (cd "$e2e" && E2E_BASE_URL="$public_url" E2E_IDP_ORIGIN="https://idp.localtest.me:$idp_port" \
        E2E_INTERNAL_URL="http://127.0.0.1:$((app_port + 1))" E2E_RADIUS_TOKEN="$radius_token" \
        E2E_DB="$work/data/ikepass.db" E2E_CONFIG="$1" \
        node run.mjs "$work/out" "${browsers[@]}") || status=1
}
if [[ -z "${IKEPASS_E2E_SCREENS_ONLY:-}" ]]; then
    run_scenarios a
    start_ikepass "$work/config-b.toml"
    wait_ready
    run_scenarios b
    start_ikepass "$work/config-c.toml"
    wait_ready
    run_scenarios c
    start_ikepass "$work/config.toml"
    wait_ready
    (cd "$e2e" && node report.mjs "$work/out" "${browsers[@]}") || status=1
    echo "--- ikepass refusals and restarts"
    grep -E 'request refused|sign-in re' "$work/ikepass.log" || true
    # The forged-token scenario must leave a refusal line naming the route and the check, and
    # no form token may reach the log. (Only when those scenarios ran: E2E_ONLY picks some.)
    ran() { [[ -z "${E2E_ONLY:-}" || ",$E2E_ONLY," == *",$1,"* ]]; }
    if ran forged-token && ! grep -q 'request refused code="E_CSRF" method=POST route="/devices" reason="token_mismatch' "$work/ikepass.log"; then
        echo "FAIL: no refusal log line for the forged token" >&2
        status=1
    fi
    if grep -q 'forged-token' "$work/ikepass.log"; then
        echo "FAIL: a form token value reached the log" >&2
        status=1
    fi
    if ran stale-tab && ! grep -q 'sign-in restarted reason="state_mismatch"' "$work/ikepass.log"; then
        echo "FAIL: no restart log line" >&2
        status=1
    fi
fi

if [[ "${IKEPASS_E2E_SCREENS:-1}" != 0 ]]; then
    cp "$work/config.toml" "$work/config-default.toml"
    printf '\n[ui]\ntime_zone = "%s"\n' "$time_zone" >>"$work/config-default.toml"
    cp "$work/config.toml" "$work/config-themed.toml"
    printf '\n[ui]\ntheme_dir = "%s"\nproduct_name = "%s"\ntime_zone = "%s"\n' \
        "$theme_dir" "$product_name" "$time_zone" >>"$work/config-themed.toml"
    for theme in default "$theme_name"; do
        config="$work/config-default.toml"
        [[ "$theme" == default ]] || config="$work/config-themed.toml"
        rm -rf "${screens_root:?}/$theme"
        for b in "${browsers[@]}"; do
            # A fresh process per engine: every sign-in here counts against the per-IP limits.
            start_ikepass "$config"
            wait_ready
            (cd "$e2e" && E2E_BASE_URL="$public_url" E2E_IDP_ORIGIN="https://idp.localtest.me:$idp_port" \
                E2E_LOCALE="${IKEPASS_E2E_LOCALE:-en}" \
                E2E_INTERNAL_URL="http://127.0.0.1:$((app_port + 1))" E2E_RADIUS_TOKEN="$radius_token" \
                node screens.mjs "$screens_root/$theme" "$b" "shot-$theme-$b-$RANDOM") || status=1
        done
    done
    echo "screenshots: $screens_root"
fi
if [[ "$status" == 0 ]]; then
    echo "PASS e2e-browser (${browsers[*]})"
    # The stamp says this tree of the UI passed the whole run (both engines, all scenarios).
    if [[ -z "${IKEPASS_E2E_SCREENS_ONLY:-}" && -z "${E2E_ONLY:-}" && ${#browsers[@]} -eq 2 ]]; then
        if [[ "$("$root/scripts/e2e-stamp.sh")" == "$stamp_before" ]]; then
            echo "$stamp_before" >"$stamp_file"
            echo "stamp: $stamp_file ($stamp_before)"
        else
            echo "the UI files changed during the run: no stamp" >&2
        fi
    fi
fi
exit "$status"
