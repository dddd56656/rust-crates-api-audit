//! Structured text and JSON report formatting plus exit-code helpers.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::scanner::Finding;
use crate::simulator::SimulationReport;

/// Complete scan report serialized to text or JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub root: String,
    pub window: usize,
    pub files_scanned: usize,
    pub files_skipped_binary: usize,
    pub files_skipped_large: usize,
    pub files_skipped_ignored: usize,
    pub total_findings: usize,
    pub counts_by_rule: BTreeMap<String, usize>,
    pub counts_by_severity: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
}

/// Returns exit code `0` when no findings are reported, or `2` otherwise.
pub fn scan_exit_code(report: &ScanReport) -> i32 {
    if report.total_findings == 0 {
        0
    } else {
        2
    }
}

/// Serializes a scan report as pretty-printed JSON.
pub fn format_scan_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Formats a scan report as concise human-readable text.
pub fn format_scan_text(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "crates-api-audit scan: root={} window={} files_scanned={} skipped(binary={}, large={}, ignored={}) total_findings={}\n",
        report.root,
        report.window,
        report.files_scanned,
        report.files_skipped_binary,
        report.files_skipped_large,
        report.files_skipped_ignored,
        report.total_findings,
    ));

    if !report.counts_by_rule.is_empty() {
        let summary = report
            .counts_by_rule
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!("rules: {summary}\n"));
    }

    if report.findings.is_empty() {
        out.push_str("No risky patterns detected.\n");
        return out;
    }

    for f in &report.findings {
        out.push_str(&format!(
            "[{}] {} ({}:{}): {}\n  snippet: {}\n  suggestion: {}\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.message,
            f.snippet,
            f.suggestion,
        ));
    }

    out
}

/// Serializes a simulation report as pretty-printed JSON.
pub fn format_simulation_json(report: &SimulationReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Formats a simulation report as concise human-readable text.
pub fn format_simulation_text(report: &SimulationReport) -> String {
    let mut out = String::new();
    let sizes = report
        .page_sizes
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join("/");
    out.push_str(&format!(
        "crates-api-audit simulate: crate={} synthetic={} pages={} ({}) total_versions={} per_page={}\n",
        report.crate_name,
        report.synthetic,
        report.page_count,
        sizes,
        report.expected_total_versions,
        report.per_page,
    ));
    out.push_str(&format!("note: {}\n", report.schema_note));
    out.push_str(&format!(
        "pre-2027-02-01 baseline: detail_versions={} keywords={} categories={}\n",
        report.pre_2027_baseline.versions_in_detail_payload,
        report.pre_2027_baseline.keywords_present,
        report.pre_2027_baseline.categories_present,
    ));
    out.push_str(&format!(
        "naive consumer: failed={} truncated={} versions={}/{} pages_fetched={} missing_fields=[{}]\n",
        report.naive.failed,
        report.naive.truncated,
        report.naive.versions_received,
        report.naive.versions_expected,
        report.naive.pages_fetched,
        report.naive.missing_fields.join(", "),
    ));
    out.push_str(&format!(
        "paginated consumer: failed={} truncated={} versions={}/{} pages_fetched={} optional_absent_handled=[{}]\n",
        report.paginated.failed,
        report.paginated.truncated,
        report.paginated.versions_received,
        report.paginated.versions_expected,
        report.paginated.pages_fetched,
        report.paginated.optional_fields_absent.join(", "),
    ));
    out
}
