//! Static regex and line-window scanner for risky registry API consumers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path};

use regex::Regex;
use serde::Serialize;
use walkdir::WalkDir;

use crate::report::ScanReport;

/// Default half-window size in lines around an endpoint reference.
pub const DEFAULT_WINDOW_LINES: usize = 12;

/// Maximum file size scanned (1 MiB).
pub const MAX_FILE_BYTES: u64 = 1_048_576;

/// Directory names skipped by default during recursive traversal.
pub const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
];

/// File extensions inspected during directory scans.
pub const SCANNED_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "mjs", "cjs", "ts", "sh", "bash", "ps1", "yml", "yaml", "toml", "json",
];

const MAX_SNIPPET_CHARS: usize = 200;

/// Severity level assigned to a scanner finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
}

impl Severity {
    /// Returns the lowercase canonical label.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
        }
    }
}

/// Deterministic finding record produced by the scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
    pub suggestion: String,
}

/// Configuration controlling directory scanning and rule windowing.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub window: usize,
    pub extra_excludes: Vec<String>,
    pub max_file_bytes: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_WINDOW_LINES,
            extra_excludes: Vec::new(),
            max_file_bytes: MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointKind {
    Detail,
    Versions,
}

struct EndpointHit {
    line_idx: usize,
    col: usize,
    kind: EndpointKind,
}

struct Matchers {
    endpoint: Regex,
    any_omitted_field: Regex,
    direct_field: Regex,
    destructure_field: Regex,
    pagination: Regex,
    opt_in_or_migration: Regex,
    migration_only: Regex,
    crates_context: Regex,
    optional_guard: Regex,
    prev_line_guard: Regex,
}

impl Matchers {
    fn compile() -> Self {
        // Keep patterns structured so this module never triggers its own rules.
        let endpoint = Regex::new(concat!(
            r"api/v1/crates/",
            r"(?:[A-Za-z0-9_-]+|\{[A-Za-z0-9_.:-]*\}|\$\{[A-Za-z0-9_:-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%s)",
            r"(?:/([A-Za-z0-9_.-]+))?",
        ))
        .expect("valid endpoint regex");

        let omitted_names = "(?:versions|keywords|categories)";
        let any_omitted_field = Regex::new(&format!(
            r#"(?:\[\s*["']{omitted_names}["']\s*\]|\.get\(\s*["']{omitted_names}["']|(?:->|\.){omitted_names}\b|(?:const|let|var)\s*\{{[^}}\n]*\b{omitted_names}\b)"#
        ))
        .expect("valid omitted field regex");

        let direct_field = Regex::new(&format!(
            r#"(?:\[\s*["']({omitted_names})["']\s*\]|(?:->|\.)({omitted_names})\b)"#
        ))
        .expect("valid direct field regex");

        let destructure_field = Regex::new(&format!(
            r#"(?:const|let|var)\s*\{{[^}}\n]*\b({omitted_names})\b"#
        ))
        .expect("valid destructure field regex");

        let pagination = Regex::new(r"(?i)\b(?:next_page|per_page|page|seek|paginate)\b")
            .expect("valid pagination regex");

        let migration_only = Regex::new(
            r"(?i)(?:\bcrates-api-audit:\s*(?:ignore|allow|reviewed)\b|\bmigrated(?:-for)?-2027-02-01\b)",
        )
        .expect("valid migration marker regex");

        let opt_in_or_migration = Regex::new(
            r"(?i)(?:\binclude\s*=|\binclude_[a-z_]*\b|\bcrates-api-audit:\s*(?:ignore|allow|reviewed)\b|\bmigrated(?:-for)?-2027-02-01\b)",
        )
        .expect("valid opt-in regex");

        let crates_context = Regex::new(
            r"(?i)(?:crates\.io|crates[-_]io|crate[-_]resp|crates[-_]resp|crate[-_]payload|crate[-_]json|crate[-_]data|crate[-_]info|api/v1/crates)",
        )
        .expect("valid context regex");

        let optional_guard = Regex::new(
            r"(?i)(?:\bOption<|#\[serde\(default|\.get\(|\?\.|\?\?|if\s+let\s+Some|\.unwrap_or|\.as_deref|\.is_some\(|\bor\s+\[\]|\bor\s+None\b|\bdefault\s*=|\bObject\.hasOwn\b|\bhasOwnProperty\b|\bhas_key\b|\bcrates-api-audit:\s*(?:ignore|allow|reviewed)\b|\bin\s+(?:crate|payload|data|resp|body)[A-Za-z0-9_]*\b)",
        )
        .expect("valid optional guard regex");

        let prev_line_guard = Regex::new(
            r#"(?i)(?:#\[serde\(default|if\s+["'](?:versions|keywords|categories)["']\s+in\b|if\s+let\s+Some\b)"#,
        )
        .expect("valid previous line guard regex");

        Self {
            endpoint,
            any_omitted_field,
            direct_field,
            destructure_field,
            pagination,
            opt_in_or_migration,
            migration_only,
            crates_context,
            optional_guard,
            prev_line_guard,
        }
    }
}

/// Scans a single file or recursively scans a directory using `config`.
pub fn scan_path(root: &Path, config: &ScanConfig) -> io::Result<ScanReport> {
    if !root.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("path does not exist: {}", root.display()),
        ));
    }

    let matchers = Matchers::compile();
    let ignored_names: BTreeSet<String> = DEFAULT_IGNORED_DIRS
        .iter()
        .map(|s| (*s).to_owned())
        .chain(config.extra_excludes.iter().cloned())
        .collect();

    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped_binary = 0usize;
    let mut files_skipped_large = 0usize;
    let mut files_skipped_ignored = 0usize;

    let display_root = normalize_display_path(root);

    if root.is_file() {
        if has_ignored_component(root, &ignored_names) {
            files_skipped_ignored += 1;
        } else {
            let rel = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| display_root.clone());
            scan_file_entry(
                root,
                &rel,
                config,
                &matchers,
                &mut findings,
                &mut files_scanned,
                &mut files_skipped_binary,
                &mut files_skipped_large,
            )?;
        }
    } else {
        let walker = WalkDir::new(root).follow_links(false).into_iter();
        for entry_res in walker.filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if entry.file_type().is_dir() && ignored_names.contains(name.as_ref()) {
                return false;
            }
            true
        }) {
            let entry = entry_res.map_err(|err| {
                let msg = err.to_string();
                err.into_io_error()
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, msg))
            })?;

            if entry.file_type().is_dir() {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }

            let file_name = entry.file_name().to_string_lossy();
            if ignored_names.contains(file_name.as_ref()) {
                files_skipped_ignored += 1;
                continue;
            }

            let path = entry.path();
            if !has_allowed_extension(path) {
                continue;
            }

            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");

            scan_file_entry(
                path,
                &rel,
                config,
                &matchers,
                &mut findings,
                &mut files_scanned,
                &mut files_skipped_binary,
                &mut files_skipped_large,
            )?;
        }
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut counts_by_rule = BTreeMap::new();
    let mut counts_by_severity = BTreeMap::new();
    for finding in &findings {
        *counts_by_rule.entry(finding.rule_id.clone()).or_insert(0) += 1;
        *counts_by_severity
            .entry(finding.severity.as_str().to_owned())
            .or_insert(0) += 1;
    }

    Ok(ScanReport {
        schema_version: "1.0".to_owned(),
        root: display_root,
        window: config.window,
        files_scanned,
        files_skipped_binary,
        files_skipped_large,
        files_skipped_ignored,
        total_findings: findings.len(),
        counts_by_rule,
        counts_by_severity,
        findings,
    })
}

/// Scans an in-memory UTF-8 text buffer under a logical filename.
pub fn scan_source_text(file_label: &str, content: &str, window: usize) -> Vec<Finding> {
    let matchers = Matchers::compile();
    let mut findings = Vec::new();
    scan_text_internal(file_label, content, window, &matchers, &mut findings);
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    findings
}

#[allow(clippy::too_many_arguments)]
fn scan_file_entry(
    path: &Path,
    rel_path: &str,
    config: &ScanConfig,
    matchers: &Matchers,
    findings: &mut Vec<Finding>,
    files_scanned: &mut usize,
    files_skipped_binary: &mut usize,
    files_skipped_large: &mut usize,
) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.len() > config.max_file_bytes {
        *files_skipped_large += 1;
        return Ok(());
    }

    let bytes = fs::read(path)?;
    if bytes.contains(&0) {
        *files_skipped_binary += 1;
        return Ok(());
    }

    let text = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => {
            *files_skipped_binary += 1;
            return Ok(());
        }
    };

    *files_scanned += 1;
    scan_text_internal(rel_path, text, config.window, matchers, findings);
    Ok(())
}

fn scan_text_internal(
    file_label: &str,
    content: &str,
    window: usize,
    matchers: &Matchers,
    findings: &mut Vec<Finding>,
) {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return;
    }

    let mut endpoint_hits = Vec::new();
    let mut version_endpoint_lines = BTreeSet::new();

    for (line_idx, line) in lines.iter().enumerate() {
        for cap in matchers.endpoint.captures_iter(line) {
            let full = cap.get(0).expect("full match");
            let kind = match cap.get(1).map(|m| m.as_str()) {
                None => EndpointKind::Detail,
                Some("versions") => {
                    version_endpoint_lines.insert(line_idx);
                    EndpointKind::Versions
                }
                Some(_) => continue,
            };
            endpoint_hits.push(EndpointHit {
                line_idx,
                col: byte_to_column(line, full.start()),
                kind,
            });
        }
    }

    let mut covered_by_cra001 = BTreeSet::new();

    for hit in &endpoint_hits {
        let start = hit.line_idx.saturating_sub(window);
        let end = hit.line_idx.saturating_add(window).min(lines.len() - 1);

        match hit.kind {
            EndpointKind::Detail => {
                let has_migration = (start..=end)
                    .any(|idx| matchers.migration_only.is_match(lines[idx]));
                let mut matched_fields = BTreeSet::new();
                let mut evidence_lines = Vec::new();

                if !has_migration {
                    for idx in start..=end {
                        for m in matchers.any_omitted_field.find_iter(lines[idx]) {
                            evidence_lines.push(idx);
                            let frag = m.as_str();
                            for field in ["versions", "keywords", "categories"] {
                                if frag.contains(field) {
                                    matched_fields.insert(field);
                                }
                            }
                        }
                    }
                }

                if !matched_fields.is_empty() {
                    covered_by_cra001.insert(hit.line_idx);
                    for idx in evidence_lines {
                        covered_by_cra001.insert(idx);
                    }
                    let fields_list = matched_fields.into_iter().collect::<Vec<_>>().join(", ");
                    findings.push(Finding {
                        file: file_label.to_owned(),
                        line: hit.line_idx + 1,
                        column: hit.col,
                        rule_id: "CRA001".to_owned(),
                        severity: Severity::High,
                        message: format!(
                            "Crate detail endpoint paired within {window} lines with field access ({fields_list}); those fields stop being returned by default on 2027-02-01."
                        ),
                        snippet: truncate_snippet(lines[hit.line_idx]),
                        suggestion: "Fetch version history from the paginated versions endpoint (10 per page) and treat keywords/categories as optional or verify the official opt-in mechanism before 2027-02-01.".to_owned(),
                    });
                    continue;
                }

                let has_opt_in_or_migration = (start..=end)
                    .any(|idx| matchers.opt_in_or_migration.is_match(lines[idx]));
                let has_nearby_versions_endpoint = version_endpoint_lines
                    .range(start..=end)
                    .next()
                    .is_some();

                if !has_opt_in_or_migration && !has_nearby_versions_endpoint {
                    findings.push(Finding {
                        file: file_label.to_owned(),
                        line: hit.line_idx + 1,
                        column: hit.col,
                        rule_id: "CRA003".to_owned(),
                        severity: Severity::Medium,
                        message: "Bare crate detail endpoint reference lacks an explicit opt-in, companion versions call, or migration marker in the surrounding window.".to_owned(),
                        snippet: truncate_snippet(lines[hit.line_idx]),
                        suggestion: "Confirm whether downstream code reads versions, keywords, or categories; migrate to explicit optional-field handling and paginated version fetches, then add a 2027-02-01 migration marker if reviewed.".to_owned(),
                    });
                }
            }
            EndpointKind::Versions => {
                let has_pagination =
                    (start..=end).any(|idx| matchers.pagination.is_match(lines[idx]));
                let has_migration =
                    (start..=end).any(|idx| matchers.migration_only.is_match(lines[idx]));

                if !has_pagination && !has_migration {
                    findings.push(Finding {
                        file: file_label.to_owned(),
                        line: hit.line_idx + 1,
                        column: hit.col,
                        rule_id: "CRA002".to_owned(),
                        severity: Severity::High,
                        message: "Crate versions endpoint reference lacks pagination awareness within the surrounding window; starting 2027-02-01 it always returns 10 versions per page.".to_owned(),
                        snippet: truncate_snippet(lines[hit.line_idx]),
                        suggestion: "Implement a pagination loop following the official cursor/page parameters until all pages are exhausted (confirm exact key names in the official crates.io documentation).".to_owned(),
                    });
                }
            }
        }
    }

    let ctx_window = window.min(6);
    for (line_idx, line) in lines.iter().enumerate() {
        if covered_by_cra001.contains(&line_idx) {
            continue;
        }
        if matchers.optional_guard.is_match(line) {
            continue;
        }
        if line_idx > 0 && matchers.prev_line_guard.is_match(lines[line_idx - 1]) {
            continue;
        }

        let ctx_start = line_idx.saturating_sub(ctx_window);
        let ctx_end = line_idx.saturating_add(ctx_window).min(lines.len() - 1);
        let has_context = (ctx_start..=ctx_end)
            .any(|idx| matchers.crates_context.is_match(lines[idx]));
        if !has_context {
            continue;
        }

        if let Some((col, field_name)) = find_direct_field_hit(matchers, line) {
            findings.push(Finding {
                file: file_label.to_owned(),
                line: line_idx + 1,
                column: col,
                rule_id: "CRA004".to_owned(),
                severity: Severity::Medium,
                message: format!(
                    "Direct unguarded access to '{field_name}' near registry response parsing may fail or silently lose data after 2027-02-01."
                ),
                snippet: truncate_snippet(line),
                suggestion: "Use optional-field guards (for example .get(), Option<T>, or #[serde(default)]) and paginate version lists explicitly.".to_owned(),
            });
        }
    }
}

fn find_direct_field_hit<'a>(matchers: &Matchers, line: &'a str) -> Option<(usize, &'a str)> {
    if let Some(cap) = matchers.direct_field.captures(line) {
        let full = cap.get(0)?;
        let field = cap.get(1).or_else(|| cap.get(2))?.as_str();
        return Some((byte_to_column(line, full.start()), field));
    }
    if let Some(cap) = matchers.destructure_field.captures(line) {
        let full = cap.get(0)?;
        let field = cap.get(1)?.as_str();
        return Some((byte_to_column(line, full.start()), field));
    }
    None
}

fn has_allowed_extension(path: &Path) -> bool {
    let ext = match path.extension().and_then(|e| e.to_str()) {
        Some(e) => e.to_ascii_lowercase(),
        None => return false,
    };
    SCANNED_EXTENSIONS.contains(&ext.as_str())
}

fn has_ignored_component(path: &Path, ignored_names: &BTreeSet<String>) -> bool {
    path.components().any(|comp| match comp {
        Component::Normal(part) => ignored_names.contains(part.to_string_lossy().as_ref()),
        _ => false,
    })
}

fn normalize_display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn byte_to_column(line: &str, byte_idx: usize) -> usize {
    line[..byte_idx].chars().count() + 1
}

fn truncate_snippet(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.chars().count() <= MAX_SNIPPET_CHARS {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(MAX_SNIPPET_CHARS - 3).collect();
    format!("{prefix}...")
}
