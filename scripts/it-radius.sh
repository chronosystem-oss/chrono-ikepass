#!/usr/bin/env bash
#
# chrono-ikepass
# it-radius.sh
#
# Created by Kimiharu Miyakoshi on 2026/11/18.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# RADIUS integration test (design §10.3): FreeRADIUS 3.2 + eapol_test in Docker,
# ikepass on the host. Builds the images, runs the ignored test, tears the stack down.
#
#   scripts/it-radius.sh            run
#   IKEPASS_IT_KEEP=1 scripts/...   leave the containers up for debugging
#
# Logs (eapol_test per case, FreeRADIUS -X) end up in target/it-radius/.
set -euo pipefail

cd "$(dirname "$0")/.."
export IKEPASS_IT_WORK="${IKEPASS_IT_WORK:-$PWD/target/it-radius}"
export IKEPASS_IT_RADIUS_TOKEN="${IKEPASS_IT_RADIUS_TOKEN:-it-radius-token-0123456789abcdef-0123}"
compose=(docker compose -f tests/integration/radius/compose.yaml)

mkdir -p "$IKEPASS_IT_WORK"
# compose needs the mounted file to exist even for `down`.
touch "$IKEPASS_IT_WORK/ikepass-ca.pem"

cleanup() {
    if [[ -z "${IKEPASS_IT_KEEP:-}" ]]; then
        "${compose[@]}" down --remove-orphans --timeout 2 >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

"${compose[@]}" build
cargo test --test it_radius -- --ignored --nocapture
