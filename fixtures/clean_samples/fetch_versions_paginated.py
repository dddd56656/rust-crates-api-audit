"""Synthetic compliant sample: paginated versions loop and safe optional fields."""

import json
import urllib.request


def fetch_all_versions(base_url="https://crates.io/api/v1/crates/example-crate/versions"):
    # Note: meta.next_page and ?per_page=10&page=N are illustrative placeholders
    # pending official crates.io documentation confirmation for 2027-02-01.
    versions = []
    next_page = "?per_page=10&page=1"
    while next_page:
        with urllib.request.urlopen(f"{base_url}{next_page}") as resp:
            payload = json.load(resp)
        versions.extend(payload.get("versions", []))
        next_page = payload.get("meta", {}).get("next_page")
    return versions


def extract_optional_metadata(crate_payload):
    # Safe optional-field reads when metadata fields may be omitted by default.
    keywords = crate_payload.get("keywords") or []
    categories = crate_payload.get("categories") or []
    return keywords, categories
