#!/usr/bin/env bash
# Browser end-to-end test: real WebKit (Safari's engine) and Chromium through nginx (TLS,
# HTTP/2, the proxy headers of docs/install.md) to ikepass on the host, signing in at a
# minimal OpenID Provider that redirects like Keycloak. See tests/e2e-browser/README.md.
#
#   scripts/e2e-browser.sh                    webkit and chromium
#   scripts/e2e-browser.sh webkit             one engine
#   IKEPASS_E2E_KEEP=1 scripts/...            leave everything running for debugging
#   IKEPASS_E2E_SCREENS=0 scripts/...         skip the screenshots
#   IKEPASS_E2E_SCREENS_ONLY=1 scripts/...    only the screenshots
#
# Screenshots (light and dark; webkit at 390x844, chromium at 1280x800) land in
# target/e2e-screens/<theme>/: "default" (no theme) and the theme directory
# IKEPASS_E2E_THEME_DIR (examples/theme by default) named IKEPASS_E2E_THEME_NAME ("sample"),
# with IKEPASS_E2E_PRODUCT_NAME as [ui] product_name. IKEPASS_E2E_LOCALE picks the language,
# IKEPASS_E2E_TIME_ZONE the [ui] time_zone (UTC by default). The user pages are followed by the
# admin pages, with RADIUS accepts, refusals and sessions sent to the internal listener first.
#
# Needs Docker, Node 20+ and DNS for *.localtest.me (127.0.0.1). Results, the nginx access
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

cat >"$work/config.toml" <<TOML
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

[policy]
issuance_max_age_secs = 0

[[class_map]]
idp_group = "vpn-admins"
class = "vg:admin"

[notify]
notify_user_on = []
notify_admin_on = []

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
TOML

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

sed "s/@UPSTREAM@/host.docker.internal:$app_port/" "$e2e/nginx.conf" >"$work/nginx.conf"
docker run -d --name "$name" \
    --add-host host.docker.internal:host-gateway \
    -p "127.0.0.1:$public_port:8443" \
    -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$work/tls:/etc/nginx/tls:ro" \
    "$nginx_image" >/dev/null

wait_ready

status=0
if [[ -z "${IKEPASS_E2E_SCREENS_ONLY:-}" ]]; then
    (cd "$e2e" && E2E_BASE_URL="$public_url" E2E_IDP_ORIGIN="https://idp.localtest.me:$idp_port" \
        node run.mjs "$work/out" "${browsers[@]}") || status=$?
    echo "--- ikepass refusals and restarts"
    grep -E 'request refused|sign-in re' "$work/ikepass.log" || true
    # The forged-token scenario must leave a refusal line naming the route and the check, and
    # no form token may reach the log.
    if ! grep -q 'request refused code="E_CSRF" method=POST route="/devices" reason="token_mismatch' "$work/ikepass.log"; then
        echo "FAIL: no refusal log line for the forged token" >&2
        status=1
    fi
    if grep -q 'forged-token' "$work/ikepass.log"; then
        echo "FAIL: a form token value reached the log" >&2
        status=1
    fi
    grep -q 'sign-in restarted reason="state_mismatch"' "$work/ikepass.log" || { echo "FAIL: no restart log line" >&2; status=1; }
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
[[ "$status" == 0 ]] && echo "PASS e2e-browser (${browsers[*]})"
exit "$status"
