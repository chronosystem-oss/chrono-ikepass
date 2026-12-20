#!/usr/bin/env bash
#
# chrono-ikepass
# check.sh
#
# Created by Kimiharu Miyakoshi on 2026/12/15.
# Copyright © 2003-2026 Chronosystem Co., Ltd.
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The local gate: what a change must pass before it is pushed. Actions are not used; this is
# the one place the checks are listed. The Docker integration scripts are separate
# (scripts/it-radius.sh, scripts/it-ike.sh): run them for anything touching RADIUS, DAE or profiles.
#
#   scripts/check.sh
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "publish check (secrets, private paths and words, AI attribution)"
scripts/check_publish.sh

step "cargo fmt --check"
cargo fmt --all --check

step "cargo clippy (warnings are errors)"
cargo clippy --locked --all-targets -- -D warnings

step "cargo test"
cargo test --locked

step "cargo deny check"
cargo deny check

step "cargo audit"
cargo audit

printf '\nall checks passed\n'
