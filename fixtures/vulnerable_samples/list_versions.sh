#!/usr/bin/env bash
# Synthetic vulnerable sample triggering CRA002 (no pagination handling).
set -euo pipefail

curl -sf "https://crates.io/api/v1/crates/example-crate/versions"
