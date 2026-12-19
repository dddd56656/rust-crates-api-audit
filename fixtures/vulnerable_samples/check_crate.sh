#!/usr/bin/env bash
# Synthetic vulnerable sample triggering CRA003 (bare detail URL without migration marker).
set -euo pipefail

curl -sf "https://crates.io/api/v1/crates/example-crate"
