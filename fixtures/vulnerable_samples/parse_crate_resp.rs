// Synthetic vulnerable sample triggering CRA004 (direct unguarded field access
// adjacent to crates.io response parsing without URL literal).
use serde_json::Value;

pub fn extract_categories(crate_resp: &Value) -> Vec<String> {
    // Expects crates.io response payload to carry categories directly.
    crate_resp["categories"]
        .as_array()
        .expect("missing categories")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

pub struct CrateSummary {
    pub versions: Vec<String>,
}

pub fn count_versions(crate_data: &CrateSummary) -> usize {
    crate_data.versions.len()
}
