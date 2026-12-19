// Synthetic compliant sample: migration marker and serde default optional metadata.
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct CrateMetadata {
    pub name: String,
    #[serde(default)]
    pub keywords: Option<Vec<String>>,
    #[serde(default)]
    pub categories: Option<Vec<String>>,
}

pub fn crate_detail_url(name: &str) -> String {
    // migrated-for-2027-02-01: optional metadata handled safely; versions fetched separately.
    format!("https://crates.io/api/v1/crates/{name}")
}

pub fn safe_keywords(meta: &CrateMetadata) -> &[String] {
    meta.keywords.as_deref().unwrap_or(&[])
}
