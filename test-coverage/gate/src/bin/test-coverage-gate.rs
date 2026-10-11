use std::path::PathBuf;
use std::process::ExitCode;

use test_coverage_gate::{
    CrateVerdict, Verdict, load_config, parse_llvm_cov_report, verify_all, verify_crate,
};

const USAGE: &str = "\
test-coverage-gate -- run the Ur Project coverage gate against cargo-llvm-cov JSON.

Usage:
    test-coverage-gate verify     --config <toml> --crate <name> --report <json>
    test-coverage-gate verify-all --config <toml> --reports <dir>

Exit codes:
    0   all enforced metrics passed
    1   one or more metrics fell below floor
    2   usage error
    3   io / parse error

`verify` checks a single crate, which must have a `[crates.*]` entry;
`report` is one cargo-llvm-cov JSON export
(typically produced by `cargo llvm-cov -p <crate> --json --summary-only`).

`verify-all` looks for `<reports-dir>/<crate>.json` for each `[crates.*]`
entry in the config and verifies all of them.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("test-coverage-gate: {e}");
            ExitCode::from(3)
        }
    }
}

fn run(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let Some(cmd) = args.first() else {
        eprint!("{USAGE}");
        return Ok(2);
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "verify" => cmd_verify(rest),
        "verify-all" => cmd_verify_all(rest),
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(0)
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            eprint!("{USAGE}");
            Ok(2)
        }
    }
}

fn cmd_verify(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let mut config: Option<PathBuf> = None;
    let mut crate_name: Option<String> = None;
    let mut report: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => config = iter.next().map(PathBuf::from),
            "--crate" => crate_name = iter.next().cloned(),
            "--report" => report = iter.next().map(PathBuf::from),
            other => return arg_err(format!("verify: unexpected arg '{other}'")),
        }
    }
    let (Some(config), Some(crate_name), Some(report)) = (config, crate_name, report) else {
        return arg_err("verify: --config, --crate, --report all required".into());
    };
    let cfg = load_config(&config)?;
    if !cfg.crates.contains_key(&crate_name) {
        return arg_err(format!(
            "verify: crate '{crate_name}' has no [crates.{crate_name}] entry in {}",
            config.display()
        ));
    }
    let report_text = std::fs::read_to_string(&report)?;
    let report = parse_llvm_cov_report(&report_text)?;
    let verdict = verify_crate(&crate_name, &report, &cfg);
    print_crate(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn cmd_verify_all(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let mut config: Option<PathBuf> = None;
    let mut reports: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => config = iter.next().map(PathBuf::from),
            "--reports" => reports = iter.next().map(PathBuf::from),
            other => return arg_err(format!("verify-all: unexpected arg '{other}'")),
        }
    }
    let (Some(config), Some(reports)) = (config, reports) else {
        return arg_err("verify-all: --config and --reports both required".into());
    };
    let cfg = load_config(&config)?;
    let verdict = verify_all(&cfg, &reports)?;
    print_all(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn print_all(verdict: &Verdict) {
    for c in &verdict.crates {
        print_crate(c);
    }
    let n_pass = verdict.crates.iter().filter(|c| c.passed).count();
    let n_total = verdict.crates.len();
    println!(
        "--\nverdict: {} ({n_pass}/{n_total} crates pass)",
        if verdict.passed { "PASS" } else { "FAIL" }
    );
}

fn print_crate(v: &CrateVerdict) {
    let summary = v
        .measurements
        .iter()
        .map(|m| {
            match m.percent {
                Some(p) => format!(
                    "{}={p:.2} ({})",
                    m.metric.as_str(),
                    if m.passed { "PASS" } else { "FAIL" }
                ),
                None => format!("{}=n/a", m.metric.as_str()),
            }
        })
        .collect::<Vec<_>>()
        .join("  ");
    println!(
        "{}: floor={:.1}  {summary}  -> {}",
        v.crate_name,
        v.floor,
        if v.passed { "PASS" } else { "FAIL" }
    );
}

fn arg_err(msg: String) -> Result<u8, Box<dyn std::error::Error>> {
    eprintln!("{msg}");
    eprint!("{USAGE}");
    Ok(2)
}
