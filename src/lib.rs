//! Offline scanner and pagination simulator for registry API breaking changes
//! scheduled for 2027-02-01.

pub mod report;
pub mod scanner;
pub mod simulator;

pub use report::{
    format_scan_json, format_scan_text, format_simulation_json, format_simulation_text,
    scan_exit_code, ScanReport,
};
pub use scanner::{
    scan_path, scan_source_text, Finding, ScanConfig, Severity, DEFAULT_IGNORED_DIRS,
    DEFAULT_WINDOW_LINES, MAX_FILE_BYTES, SCANNED_EXTENSIONS,
};
pub use simulator::{
    simulate_builtin, simulate_from_files, simulate_from_json_str, ConsumerOutcome,
    Pre2027Baseline, SimulationReport, DEFAULT_PAGE_SIZE,
};
