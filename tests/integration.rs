use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crates_api_audit::report::{format_scan_json, format_simulation_json, scan_exit_code};
use crates_api_audit::scanner::{scan_path, scan_source_text, ScanConfig, Severity};
use crates_api_audit::simulator::{simulate_builtin, simulate_from_json_str};
use serde_json::Value;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_crates-api-audit")
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "crates_api_audit_{label}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn remove_temp_dir(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn vulnerable_fixtures_trigger_all_four_rules() {
    let root = manifest_dir().join("fixtures/vulnerable_samples");
    let report = scan_path(&root, &ScanConfig::default()).expect("scan vulnerable fixtures");

    assert_eq!(scan_exit_code(&report), 2);
    assert_eq!(report.files_scanned, 4);

    let rules: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in ["CRA001", "CRA002", "CRA003", "CRA004"] {
        assert!(
            rules.contains(expected),
            "expected rule {expected} in {rules:?}"
        );
    }

    let cra001 = report
        .findings
        .iter()
        .find(|f| f.rule_id == "CRA001")
        .expect("CRA001 finding");
    assert_eq!(cra001.severity, Severity::High);
    assert!(cra001.file.ends_with("fetch_crate.py"));

    let cra002 = report
        .findings
        .iter()
        .find(|f| f.rule_id == "CRA002")
        .expect("CRA002 finding");
    assert_eq!(cra002.severity, Severity::High);
    assert!(cra002.file.ends_with("list_versions.sh"));

    let cra003 = report
        .findings
        .iter()
        .find(|f| f.rule_id == "CRA003")
        .expect("CRA003 finding");
    assert_eq!(cra003.severity, Severity::Medium);
    assert!(cra003.file.ends_with("check_crate.sh"));

    let cra004_hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "CRA004")
        .collect();
    assert_eq!(cra004_hits.len(), 2);
    assert!(cra004_hits
        .iter()
        .all(|f| f.severity == Severity::Medium && f.file.ends_with("parse_crate_resp.rs")));

    // Findings must be deterministically sorted by (file, line, column, rule_id).
    let mut sorted = report.findings.clone();
    sorted.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    assert_eq!(report.findings, sorted);
}

#[test]
fn clean_fixtures_and_self_scan_report_zero_findings() {
    let clean = manifest_dir().join("fixtures/clean_samples");
    let clean_report = scan_path(&clean, &ScanConfig::default()).expect("scan clean fixtures");
    assert_eq!(clean_report.files_scanned, 2);
    assert_eq!(clean_report.total_findings, 0, "{:?}", clean_report.findings);
    assert_eq!(scan_exit_code(&clean_report), 0);

    let src_dir = manifest_dir().join("src");
    let self_report = scan_path(&src_dir, &ScanConfig::default()).expect("self scan src");
    assert_eq!(self_report.files_scanned, 5);
    assert_eq!(self_report.total_findings, 0, "{:?}", self_report.findings);
    assert_eq!(scan_exit_code(&self_report), 0);
}

#[test]
fn window_boundary_transitions_between_cra001_and_cra003() {
    let mut lines_inside = vec!["url = \"https://crates.io/api/v1/crates/example-crate\""];
    lines_inside.extend(std::iter::repeat("x = 1").take(11));
    lines_inside.push("items = payload[\"versions\"]");
    let inside = lines_inside.join("\n");
    let findings_inside = scan_source_text("boundary.py", &inside, 12);
    assert_eq!(findings_inside.len(), 1);
    assert_eq!(findings_inside[0].rule_id, "CRA001");

    let mut lines_outside = vec!["url = \"https://crates.io/api/v1/crates/example-crate\""];
    lines_outside.extend(std::iter::repeat("x = 1").take(12));
    lines_outside.push("items = payload[\"versions\"]");
    let outside = lines_outside.join("\n");
    let findings_outside = scan_source_text("boundary.py", &outside, 12);
    assert!(
        findings_outside.iter().any(|f| f.rule_id == "CRA003"),
        "expected CRA003 when field access is 13 lines away: {findings_outside:?}"
    );
    assert!(!findings_outside.iter().any(|f| f.rule_id == "CRA001"));

    // Window 0 matches only on the same line.
    let two_lines = "url = \"https://crates.io/api/v1/crates/example-crate\"\nitems = payload[\"versions\"]";
    let w0 = scan_source_text("w0.py", two_lines, 0);
    assert_eq!(w0.len(), 1);
    assert_eq!(w0[0].rule_id, "CRA003");
}

#[test]
fn pagination_word_boundary_and_sub_endpoints() {
    // "homepage" must not suppress CRA002 via substring "page".
    let homepage_only = concat!(
        "# homepage lookup\n",
        "curl https://crates.io/api/v1/crates/example-crate/versions\n"
    );
    let hits = scan_source_text("homepage.sh", homepage_only, 12);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "CRA002");

    // Explicit pagination keyword suppresses CRA002.
    for kw in ["next_page", "per_page", "page", "seek", "paginate"] {
        let code = format!(
            "# handle {kw}\ncurl https://crates.io/api/v1/crates/example-crate/versions\n"
        );
        let res = scan_source_text("ok.sh", &code, 12);
        assert!(res.is_empty(), "expected {kw} to suppress CRA002: {res:?}");
    }

    // Other sub-endpoints and listing endpoint must not trigger false positives.
    let unrelated = concat!(
        "https://crates.io/api/v1/crates?q=example\n",
        "https://crates.io/api/v1/crates/example-crate/owners\n",
        "https://crates.io/api/v1/crates/example-crate/1.0.0\n",
    );
    assert!(scan_source_text("other.txt", unrelated, 12).is_empty());
}

#[test]
fn cra004_detects_destructuring_and_respects_optional_guards() {
    let js_vuln = concat!(
        "// crates.io response parser\n",
        "const { versions } = cratePayload;\n",
    );
    let hits = scan_source_text("parse.js", js_vuln, 12);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "CRA004");

    let js_guarded = concat!(
        "// crates.io response parser\n",
        "const versions = cratePayload?.versions ?? [];\n",
    );
    assert!(scan_source_text("guarded.js", js_guarded, 12).is_empty());

    let py_guarded = concat!(
        "# crates.io response parser\n",
        "if \"keywords\" in crate_payload:\n",
        "    kw = crate_payload[\"keywords\"]\n",
    );
    assert!(scan_source_text("guarded.py", py_guarded, 12).is_empty());
}

#[test]
fn skips_ignored_dirs_excludes_binary_and_large_files() {
    let dir = make_temp_dir("skip");
    let vulnerable = "curl https://crates.io/api/v1/crates/example-crate/versions\n";

    fs::create_dir_all(dir.join("target")).unwrap();
    fs::write(dir.join("target/ignored.sh"), vulnerable).unwrap();

    fs::create_dir_all(dir.join("node_modules")).unwrap();
    fs::write(dir.join("node_modules/ignored.js"), vulnerable).unwrap();

    fs::create_dir_all(dir.join("custom_skip")).unwrap();
    fs::write(dir.join("custom_skip/ignored.py"), vulnerable).unwrap();

    fs::write(dir.join("binary.rs"), b"abc\0api/v1/crates/example-crate").unwrap();
    fs::write(dir.join("invalid_utf8.py"), [0xffu8, 0xfe, 0x61]).unwrap();
    fs::write(dir.join("large.sh"), "a".repeat(200)).unwrap();
    fs::write(dir.join("keep.sh"), vulnerable).unwrap();
    fs::write(dir.join("notes.md"), vulnerable).unwrap(); // extension not scanned

    let config = ScanConfig {
        window: 12,
        extra_excludes: vec!["custom_skip".to_owned()],
        max_file_bytes: 128,
    };
    let report = scan_path(&dir, &config).expect("scan temp dir");
    remove_temp_dir(&dir);

    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.files_skipped_binary, 2);
    assert_eq!(report.files_skipped_large, 1);
    assert_eq!(report.total_findings, 1);
    assert_eq!(report.findings[0].file, "keep.sh");
    assert_eq!(report.findings[0].rule_id, "CRA002");

    // Ensure JSON serialization succeeds with expected keys.
    let json = format_scan_json(&report).expect("serialize scan report");
    let parsed: Value = serde_json::from_str(&json).expect("parse scan json");
    assert_eq!(parsed["total_findings"], 1);
    assert_eq!(parsed["counts_by_rule"]["CRA002"], 1);
}

#[test]
fn builtin_simulation_compares_naive_10_vs_paginated_25() {
    let report = simulate_builtin().expect("builtin simulation");
    assert!(report.synthetic);
    assert_eq!(report.per_page, 10);
    assert_eq!(report.page_count, 3);
    assert_eq!(report.page_sizes, vec![10, 10, 5]);
    assert_eq!(report.expected_total_versions, 25);

    assert!(report.naive.failed);
    assert!(report.naive.truncated);
    assert_eq!(report.naive.pages_fetched, 1);
    assert_eq!(report.naive.versions_received, 10);
    assert_eq!(report.naive.versions_expected, 25);
    assert_eq!(
        report.naive.missing_fields,
        vec!["versions", "keywords", "categories"]
    );

    assert!(!report.paginated.failed);
    assert!(!report.paginated.truncated);
    assert_eq!(report.paginated.pages_fetched, 3);
    assert_eq!(report.paginated.versions_received, 25);
    assert_eq!(report.paginated.versions_expected, 25);
    assert!(report.paginated.missing_fields.is_empty());
    assert_eq!(
        report.paginated.optional_fields_absent,
        vec!["versions", "keywords", "categories"]
    );

    let json = format_simulation_json(&report).expect("serialize sim report");
    let parsed: Value = serde_json::from_str(&json).expect("parse sim json");
    assert_eq!(parsed["naive"]["versions_received"], 10);
    assert_eq!(parsed["paginated"]["versions_received"], 25);
}

#[test]
fn simulation_validates_custom_inputs_and_detects_cycles() {
    let pre_2027_detail = r#"{
        "crate": { "name": "demo" },
        "versions": [{"num": "1.0.0"}],
        "keywords": ["cli"],
        "categories": ["development-tools"]
    }"#;
    let single_page = r#"{
        "per_page": 10,
        "pages": [
            { "versions": [{"num": "1.0.0"}], "meta": { "next_page": null } }
        ]
    }"#;
    let ok = simulate_from_json_str(pre_2027_detail, single_page).expect("pre-2027 ok");
    assert!(!ok.synthetic);
    assert!(!ok.naive.failed);
    assert!(!ok.naive.truncated);
    assert!(ok.naive.missing_fields.is_empty());
    assert_eq!(ok.paginated.versions_received, 1);

    // Malformed JSON
    assert!(simulate_from_json_str("{bad", single_page).is_err());

    // Wrong field type for optional field
    let bad_keywords = r#"{"crate":{"name":"demo"},"keywords":"cli"}"#;
    assert!(simulate_from_json_str(bad_keywords, single_page).is_err());

    // Missing crate.name
    let no_name = r#"{"crate":{}}"#;
    assert!(simulate_from_json_str(no_name, single_page).is_err());

    // Cursor cycle
    let cycle_pages = r#"{
        "pages": [
            { "versions": [{"num": "1.0.0"}], "meta": { "next_page": "?page=2" } },
            { "versions": [{"num": "0.9.0"}], "meta": { "next_page": "?page=2" } }
        ]
    }"#;
    let cycle_err = simulate_from_json_str(pre_2027_detail, cycle_pages).unwrap_err();
    assert!(cycle_err.contains("cycle"), "unexpected error: {cycle_err}");

    // Dangling cursor at last page
    let dangling_pages = r#"{
        "pages": [
            { "versions": [{"num": "1.0.0"}], "meta": { "next_page": "?page=2" } }
        ]
    }"#;
    assert!(simulate_from_json_str(pre_2027_detail, dangling_pages).is_err());
}

#[test]
fn cli_end_to_end_exit_codes_and_json_output() {
    let help = Command::new(bin_path()).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("crates-api-audit"));

    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).contains("0.1.0"));

    // Self-scan src -> exit 0
    let self_scan = Command::new(bin_path())
        .args(["scan", "src", "--format", "json"])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert_eq!(self_scan.status.code(), Some(0));
    let self_json: Value = serde_json::from_slice(&self_scan.stdout).unwrap();
    assert_eq!(self_json["total_findings"], 0);

    // Clean fixtures -> exit 0
    let clean_scan = Command::new(bin_path())
        .args(["scan", "fixtures/clean_samples", "--format", "json"])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert_eq!(clean_scan.status.code(), Some(0));
    let clean_json: Value = serde_json::from_slice(&clean_scan.stdout).unwrap();
    assert_eq!(clean_json["total_findings"], 0);

    // Vulnerable fixtures -> exit 2
    let vuln_scan = Command::new(bin_path())
        .args(["scan", "fixtures/vulnerable_samples", "--format", "json"])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert_eq!(vuln_scan.status.code(), Some(2));
    let vuln_json: Value = serde_json::from_slice(&vuln_scan.stdout).unwrap();
    assert_eq!(vuln_json["total_findings"], 5);
    assert_eq!(vuln_json["counts_by_rule"]["CRA001"], 1);
    assert_eq!(vuln_json["counts_by_rule"]["CRA002"], 1);
    assert_eq!(vuln_json["counts_by_rule"]["CRA003"], 1);
    assert_eq!(vuln_json["counts_by_rule"]["CRA004"], 2);

    // Built-in simulate -> exit 0
    let sim = Command::new(bin_path())
        .args(["simulate", "--format", "json"])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert_eq!(sim.status.code(), Some(0));
    let sim_json: Value = serde_json::from_slice(&sim.stdout).unwrap();
    assert_eq!(sim_json["naive"]["versions_received"], 10);
    assert_eq!(sim_json["paginated"]["versions_received"], 25);

    // Error paths -> exit 1
    for bad_args in [
        vec!["unknown"],
        vec!["scan"],
        vec!["scan", "src", "--format", "xml"],
        vec!["scan", "src", "--window", "abc"],
        vec!["scan", "does_not_exist_xyz"],
        vec!["simulate", "--crate-json", "does_not_exist_xyz.json"],
    ] {
        let out = Command::new(bin_path())
            .args(bad_args)
            .current_dir(manifest_dir())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "expected exit 1");
    }
}
