#!/usr/bin/env bash
# Prints the git tree hash of the files the browser e2e covers (templates static locales src
# tests/e2e-browser), staged or not, ignored files left out. scripts/e2e-browser.sh writes it to
# target/e2e-browser.pass after a full passing run; a check compares the two.
set -euo pipefail
cd "$(dirname "$0")/.."
index=$(mktemp)
trap 'rm -f "$index"' EXIT
rm -f "$index"
export GIT_INDEX_FILE="$index"
git read-tree --empty
git add -A -- templates static locales src tests/e2e-browser
git write-tree
