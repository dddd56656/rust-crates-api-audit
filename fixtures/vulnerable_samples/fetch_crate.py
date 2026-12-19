"""Synthetic vulnerable sample triggering CRA001."""

import json
import urllib.request


def fetch_crate_versions():
    url = "https://crates.io/api/v1/crates/example-crate"
    with urllib.request.urlopen(url) as resp:
        data = json.load(resp)
    return data["versions"], data["keywords"]
