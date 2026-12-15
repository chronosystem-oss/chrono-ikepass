#!/usr/bin/env bash
#
# chrono-ikepass
# it-ike.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# IKE integration test (design §10.3): strongSwan client and gateway, FreeRADIUS 3.2 and
# ikepass on the host. Builds the images, runs the ignored test, tears the stack down.
#
#   scripts/it-ike.sh            run (about 2 minutes; two cases wait for 100 s approvals)
#   IKEPASS_IT_KEEP=1 scripts/...  leave the containers up for debugging
#
# Logs (swanctl per connection, charon of both sides, FreeRADIUS -X) end up in target/it-ike/.
set -euo pipefail

cd "$(dirname "$0")/.."
export IKEPASS_IT_WORK="${IKEPASS_IT_WORK:-$PWD/target/it-ike}"
export IKEPASS_IT_RADIUS_TOKEN="${IKEPASS_IT_RADIUS_TOKEN:-it-radius-token-0123456789abcdef-0123}"
compose=(docker compose -f tests/integration/ike/compose.yaml)

mkdir -p "$IKEPASS_IT_WORK"/gw/swanctl "$IKEPASS_IT_WORK"/client/swanctl
# compose needs the mounted files to exist even for `down`.
for f in ikepass-ca.pem gw/strongswan.conf gw/eap-radius.conf client/strongswan.conf; do
    touch "$IKEPASS_IT_WORK/$f"
done

cleanup() {
    if [[ -z "${IKEPASS_IT_KEEP:-}" ]]; then
        "${compose[@]}" down --remove-orphans --timeout 2 >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

"${compose[@]}" build
cargo test --test it_ike -- --ignored --nocapture
