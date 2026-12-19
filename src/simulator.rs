//! Offline payload simulation comparing naive and paginated API consumers.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

/// Default page size announced for the 2027-02-01 change.
pub const DEFAULT_PAGE_SIZE: usize = 10;

const EXPECTED_OPTIONAL_FIELDS: &[&str] = &["versions", "keywords", "categories"];

const BUILTIN_CRATE_POST2027: &str = include_str!("../fixtures/sim_crate_post2027.json");
const BUILTIN_VERSIONS_PAGES: &str = include_str!("../fixtures/sim_versions_pages.json");

const DEFAULT_SCHEMA_NOTE: &str = concat!(
    "Simulated fixture based on the 2026-12-18 Rust Lang Blog announcement: ",
    "detail responses omit versions/keywords/categories by default and version lists ",
    "are paginated at 10 items per page starting 2027-02-01. ",
    "Cursor key meta.next_page and query string format ?per_page=10&page=N are illustrative ",
    "placeholders pending official documentation confirmation."
);

/// Summary of the pre-2027-02-01 baseline behavior for comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pre2027Baseline {
    pub versions_in_detail_payload: usize,
    pub keywords_present: bool,
    pub categories_present: bool,
    pub single_page_complete: bool,
}

/// Outcome recorded for one simulated consumer strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsumerOutcome {
    pub strategy: String,
    pub missing_fields: Vec<String>,
    pub optional_fields_absent: Vec<String>,
    pub pages_fetched: usize,
    pub versions_received: usize,
    pub versions_expected: usize,
    pub truncated: bool,
    pub failed: bool,
    pub notes: Vec<String>,
}

/// Complete offline simulation comparison report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimulationReport {
    pub schema_version: String,
    pub synthetic: bool,
    pub schema_note: String,
    pub crate_name: String,
    pub per_page: usize,
    pub page_count: usize,
    pub page_sizes: Vec<usize>,
    pub expected_total_versions: usize,
    pub pre_2027_baseline: Pre2027Baseline,
    pub naive: ConsumerOutcome,
    pub paginated: ConsumerOutcome,
}

#[derive(Debug)]
struct ValidatedCratePayload {
    synthetic: bool,
    crate_name: String,
    present_optional: BTreeSet<String>,
}

#[derive(Debug)]
struct ValidatedPage {
    item_count: usize,
    next_cursor: Option<String>,
}

#[derive(Debug)]
struct ValidatedPages {
    synthetic: bool,
    per_page: usize,
    pages: Vec<ValidatedPage>,
    total_items: usize,
}

/// Runs the built-in synthetic simulation (25 versions across 10/10/5 pages).
pub fn simulate_builtin() -> Result<SimulationReport, String> {
    simulate_from_json_str(BUILTIN_CRATE_POST2027, BUILTIN_VERSIONS_PAGES)
}

/// Loads optional user-supplied JSON files and runs the simulation.
pub fn simulate_from_files(
    detail_json_path: Option<&Path>,
    pages_json_path: Option<&Path>,
) -> Result<SimulationReport, String> {
    let detail_raw = match detail_json_path {
        Some(path) => fs::read_to_string(path)
            .map_err(|err| format!("failed to read detail JSON {}: {err}", path.display()))?,
        None => BUILTIN_CRATE_POST2027.to_owned(),
    };
    let pages_raw = match pages_json_path {
        Some(path) => fs::read_to_string(path)
            .map_err(|err| format!("failed to read pages JSON {}: {err}", path.display()))?,
        None => BUILTIN_VERSIONS_PAGES.to_owned(),
    };
    simulate_from_json_str(&detail_raw, &pages_raw)
}

/// Parses and validates raw JSON payloads, then compares naive vs paginated consumers.
pub fn simulate_from_json_str(
    detail_json: &str,
    pages_json: &str,
) -> Result<SimulationReport, String> {
    let detail_val: Value = serde_json::from_str(detail_json)
        .map_err(|err| format!("invalid detail payload JSON: {err}"))?;
    let pages_val: Value = serde_json::from_str(pages_json)
        .map_err(|err| format!("invalid versions pages JSON: {err}"))?;

    let detail = validate_detail_payload(&detail_val)?;
    let paged = validate_pages_payload(&pages_val)?;

    let missing_optional: Vec<String> = EXPECTED_OPTIONAL_FIELDS
        .iter()
        .filter(|field| !detail.present_optional.contains(**field))
        .map(|field| (*field).to_owned())
        .collect();

    let first_page_items = paged.pages[0].item_count;
    let naive_truncated = first_page_items < paged.total_items;
    let naive_failed = !missing_optional.is_empty() || naive_truncated;
    let mut naive_notes = Vec::new();
    if !missing_optional.is_empty() {
        naive_notes.push(format!(
            "Detail payload omitted expected field(s): {}.",
            missing_optional.join(", ")
        ));
    }
    if naive_truncated {
        naive_notes.push(format!(
            "Read only page 1 ({first_page_items}/{} items); trailing pages were dropped.",
            paged.total_items
        ));
    }
    if naive_notes.is_empty() {
        naive_notes.push("All fields and items fit in the initial response.".to_owned());
    }

    let (paginated_pages, paginated_items) = follow_pages(&paged.pages)?;
    let paginated_truncated = paginated_items < paged.total_items;
    let mut paginated_notes = vec![format!(
        "Followed pagination cursors across {paginated_pages} page(s) and collected {paginated_items}/{} items.",
        paged.total_items
    )];
    if !missing_optional.is_empty() {
        paginated_notes.push(format!(
            "Handled absent optional detail field(s) safely: {}.",
            missing_optional.join(", ")
        ));
    }
    if paginated_truncated {
        paginated_notes.push(
            "Warning: pagination cursor ended before visiting every page in the fixture."
                .to_owned(),
        );
    }

    let page_sizes: Vec<usize> = paged.pages.iter().map(|p| p.item_count).collect();
    let pre_2027_baseline = Pre2027Baseline {
        versions_in_detail_payload: paged.total_items,
        keywords_present: true,
        categories_present: true,
        single_page_complete: true,
    };

    Ok(SimulationReport {
        schema_version: "1.0".to_owned(),
        synthetic: detail.synthetic || paged.synthetic,
        schema_note: DEFAULT_SCHEMA_NOTE.to_owned(),
        crate_name: detail.crate_name,
        per_page: paged.per_page,
        page_count: paged.pages.len(),
        page_sizes,
        expected_total_versions: paged.total_items,
        pre_2027_baseline,
        naive: ConsumerOutcome {
            strategy: "naive".to_owned(),
            missing_fields: missing_optional.clone(),
            optional_fields_absent: missing_optional.clone(),
            pages_fetched: 1,
            versions_received: first_page_items,
            versions_expected: paged.total_items,
            truncated: naive_truncated,
            failed: naive_failed,
            notes: naive_notes,
        },
        paginated: ConsumerOutcome {
            strategy: "paginated".to_owned(),
            missing_fields: Vec::new(),
            optional_fields_absent: missing_optional,
            pages_fetched: paginated_pages,
            versions_received: paginated_items,
            versions_expected: paged.total_items,
            truncated: paginated_truncated,
            failed: paginated_truncated,
            notes: paginated_notes,
        },
    })
}

fn validate_detail_payload(value: &Value) -> Result<ValidatedCratePayload, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "detail payload root must be a JSON object".to_owned())?;

    let synthetic = obj
        .get("synthetic")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let crate_obj = obj
        .get("crate")
        .and_then(Value::as_object)
        .ok_or_else(|| "detail payload must contain an object field named 'crate'".to_owned())?;

    let crate_name = crate_obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "detail payload 'crate.name' must be a non-empty string".to_owned())?
        .to_owned();

    let mut present_optional = BTreeSet::new();
    for field in EXPECTED_OPTIONAL_FIELDS {
        if let Some(field_val) = obj.get(*field) {
            if !field_val.is_array() {
                return Err(format!(
                    "detail payload field '{field}' must be a JSON array when present"
                ));
            }
            present_optional.insert((*field).to_owned());
        }
    }

    Ok(ValidatedCratePayload {
        synthetic,
        crate_name,
        present_optional,
    })
}

fn validate_pages_payload(value: &Value) -> Result<ValidatedPages, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "versions pages root must be a JSON object".to_owned())?;

    let synthetic = obj
        .get("synthetic")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let per_page = match obj.get("per_page") {
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "versions pages 'per_page' must be a positive integer".to_owned())?;
            if n == 0 {
                return Err("versions pages 'per_page' must be greater than 0".to_owned());
            }
            usize::try_from(n).map_err(|_| "versions pages 'per_page' is too large".to_owned())?
        }
        None => DEFAULT_PAGE_SIZE,
    };

    let raw_pages = obj
        .get("pages")
        .and_then(Value::as_array)
        .ok_or_else(|| "versions pages must contain an array field named 'pages'".to_owned())?;

    if raw_pages.is_empty() {
        return Err("versions pages 'pages' array must not be empty".to_owned());
    }

    let mut pages = Vec::with_capacity(raw_pages.len());
    let mut total_items = 0usize;

    for (idx, page_val) in raw_pages.iter().enumerate() {
        let page_obj = page_val
            .as_object()
            .ok_or_else(|| format!("page[{idx}] must be a JSON object"))?;

        let items = page_obj
            .get("versions")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("page[{idx}] must contain a 'versions' array"))?;

        for (item_idx, item) in items.iter().enumerate() {
            let num_ok = item
                .as_object()
                .and_then(|m| m.get("num"))
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !num_ok {
                return Err(format!(
                    "page[{idx}].versions[{item_idx}] must be an object with a non-empty string 'num'"
                ));
            }
        }

        let next_cursor = match page_obj.get("meta") {
            None => None,
            Some(meta_val) => {
                let meta_obj = meta_val
                    .as_object()
                    .ok_or_else(|| format!("page[{idx}].meta must be a JSON object"))?;
                match meta_obj.get("next_page") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                    Some(Value::String(_)) => None,
                    Some(_) => {
                        return Err(format!(
                            "page[{idx}].meta.next_page must be a string or null"
                        ));
                    }
                }
            }
        };

        total_items += items.len();
        pages.push(ValidatedPage {
            item_count: items.len(),
            next_cursor,
        });
    }

    Ok(ValidatedPages {
        synthetic,
        per_page,
        pages,
        total_items,
    })
}

fn follow_pages(pages: &[ValidatedPage]) -> Result<(usize, usize), String> {
    let mut seen_cursors = BTreeSet::new();
    let mut idx = 0usize;
    let mut pages_fetched = 0usize;
    let mut items_collected = 0usize;

    loop {
        let page = &pages[idx];
        pages_fetched += 1;
        items_collected += page.item_count;

        match &page.next_cursor {
            None => break,
            Some(cursor) => {
                if !seen_cursors.insert(cursor.clone()) {
                    return Err(format!(
                        "pagination cursor cycle detected on cursor '{cursor}'"
                    ));
                }
                if idx + 1 >= pages.len() {
                    return Err(format!(
                        "page[{idx}] advertised next cursor '{cursor}' but no subsequent page exists"
                    ));
                }
                idx += 1;
            }
        }
    }

    Ok((pages_fetched, items_collected))
}
