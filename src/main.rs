//! Command-line entrypoint for `crates-api-audit`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use crates_api_audit::report::{
    format_scan_json, format_scan_text, format_simulation_json, format_simulation_text,
    scan_exit_code,
};
use crates_api_audit::scanner::{scan_path, ScanConfig, DEFAULT_WINDOW_LINES};
use crates_api_audit::simulator::{simulate_builtin, simulate_from_files};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

enum Command {
    Help,
    Version,
    Scan {
        path: PathBuf,
        format: OutputFormat,
        window: usize,
        excludes: Vec<String>,
    },
    Simulate {
        format: OutputFormat,
        crate_json: Option<PathBuf>,
        versions_pages_json: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = run(&args);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn run(args: &[String]) -> i32 {
    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            eprintln!("Run 'crates-api-audit --help' for usage.");
            return 1;
        }
    };

    match cmd {
        Command::Help => {
            print_help();
            0
        }
        Command::Version => {
            println!("crates-api-audit {VERSION}");
            0
        }
        Command::Scan {
            path,
            format,
            window,
            excludes,
        } => {
            let config = ScanConfig {
                window,
                extra_excludes: excludes,
                ..ScanConfig::default()
            };
            let report = match scan_path(&path, &config) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: scan failed: {err}");
                    return 1;
                }
            };
            let output = match format {
                OutputFormat::Text => format_scan_text(&report),
                OutputFormat::Json => match format_scan_json(&report) {
                    Ok(s) => format!("{s}\n"),
                    Err(err) => {
                        eprintln!("error: failed to serialize JSON: {err}");
                        return 1;
                    }
                },
            };
            print!("{output}");
            scan_exit_code(&report)
        }
        Command::Simulate {
            format,
            crate_json,
            versions_pages_json,
        } => {
            let report = if crate_json.is_none() && versions_pages_json.is_none() {
                simulate_builtin()
            } else {
                simulate_from_files(crate_json.as_deref(), versions_pages_json.as_deref())
            };
            let report = match report {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: simulation failed: {err}");
                    return 1;
                }
            };
            let output = match format {
                OutputFormat::Text => format_simulation_text(&report),
                OutputFormat::Json => match format_simulation_json(&report) {
                    Ok(s) => format!("{s}\n"),
                    Err(err) => {
                        eprintln!("error: failed to serialize JSON: {err}");
                        return 1;
                    }
                },
            };
            print!("{output}");
            0
        }
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Err("missing subcommand".to_owned());
    }

    match args[0].as_str() {
        "-h" | "--help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "scan" => parse_scan_args(&args[1..]),
        "simulate" => parse_simulate_args(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn parse_scan_args(args: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut format = OutputFormat::Text;
    let mut window = DEFAULT_WINDOW_LINES;
    let mut excludes = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--format" => {
                let value = next_value(args, &mut i, "--format")?;
                format = parse_format(value)?;
            }
            "--window" => {
                let value = next_value(args, &mut i, "--window")?;
                window = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --window value '{value}'"))?;
            }
            "--exclude" => {
                let value = next_value(args, &mut i, "--exclude")?;
                if value.trim().is_empty() {
                    return Err("--exclude value must not be empty".to_owned());
                }
                excludes.push(value.to_owned());
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag '{flag}' for scan"));
            }
            positional => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument '{positional}' for scan"));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let path = path.ok_or_else(|| "scan requires a target <path>".to_owned())?;
    Ok(Command::Scan {
        path,
        format,
        window,
        excludes,
    })
}

fn parse_simulate_args(args: &[String]) -> Result<Command, String> {
    let mut format = OutputFormat::Text;
    let mut crate_json: Option<PathBuf> = None;
    let mut versions_pages_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--format" => {
                let value = next_value(args, &mut i, "--format")?;
                format = parse_format(value)?;
            }
            "--crate-json" => {
                let value = next_value(args, &mut i, "--crate-json")?;
                crate_json = Some(PathBuf::from(value));
            }
            "--versions-pages-json" => {
                let value = next_value(args, &mut i, "--versions-pages-json")?;
                versions_pages_json = Some(PathBuf::from(value));
            }
            other => {
                return Err(format!("unexpected argument '{other}' for simulate"));
            }
        }
        i += 1;
    }

    Ok(Command::Simulate {
        format,
        crate_json,
        versions_pages_json,
    })
}

fn next_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("flag '{flag}' requires a value"))
}

fn parse_format(raw: &str) -> Result<OutputFormat, String> {
    match raw {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => Err(format!("invalid --format '{other}' (expected text or json)")),
    }
}

fn print_help() {
    println!(
        "\
crates-api-audit {VERSION}
Offline audit CLI for the 2027-02-01 crates.io API breaking changes.

USAGE:
    crates-api-audit scan <path> [--format text|json] [--window <lines>] [--exclude <name>]
    crates-api-audit simulate [--format text|json] [--crate-json <path>] [--versions-pages-json <path>]
    crates-api-audit --help | -h
    crates-api-audit --version | -V

EXIT CODES:
    0   No findings (scan), simulation succeeded, or help/version
    1   Invalid arguments, IO error, or malformed JSON input
    2   One or more risky patterns detected (scan)"
    );
}
