#!/usr/bin/env bash
# The local gate: what a change must pass before it is pushed. Actions are not used; this is
# the one place the checks are listed. The Docker integration scripts are separate
# (scripts/it-radius.sh, scripts/it-ike.sh): run them for anything touching RADIUS, DAE or profiles.
#
#   scripts/check.sh
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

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
