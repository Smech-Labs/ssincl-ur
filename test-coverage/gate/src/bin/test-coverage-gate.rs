use std::path::Path;
use std::process::ExitCode;

use test_coverage_gate::{
    CrateVerdict, Verdict, load_config, load_report, verify_all, verify_crate,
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
    let names = ["--config", "--crate", "--report"];
    let [config, crate_name, report] = match flags("verify", args, names) {
        Ok(v) => v,
        Err(msg) => return arg_err(msg),
    };
    let config = Path::new(config);
    let cfg = load_config(config)?;
    if !cfg.crates.contains_key(crate_name) {
        return arg_err(format!(
            "verify: crate '{crate_name}' has no [crates.{crate_name}] entry in {}",
            config.display()
        ));
    }
    let report = load_report(Path::new(report))?;
    let verdict = verify_crate(crate_name, &report, &cfg);
    print_crate(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn cmd_verify_all(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let [config, reports] = match flags("verify-all", args, ["--config", "--reports"]) {
        Ok(v) => v,
        Err(msg) => return arg_err(msg),
    };
    let cfg = load_config(Path::new(config))?;
    let verdict = verify_all(&cfg, Path::new(reports))?;
    print_all(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn flags<'a, const N: usize>(
    cmd: &str,
    args: &'a [String],
    names: [&str; N],
) -> Result<[&'a str; N], String> {
    let mut values: [Option<&'a str>; N] = [None; N];
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(slot) = names.iter().position(|n| n == arg) else {
            return Err(format!("{cmd}: unexpected arg '{arg}'"));
        };
        match iter.next() {
            Some(v) if !v.starts_with("--") => values[slot] = Some(v),
            _ => return Err(format!("{cmd}: flag {arg} needs a value")),
        }
    }
    let missing: Vec<&str> = names
        .iter()
        .zip(&values)
        .filter(|(_, v)| v.is_none())
        .map(|(n, _)| *n)
        .collect();
    if !missing.is_empty() {
        return Err(format!("{cmd}: missing required {}", missing.join(", ")));
    }
    Ok(values.map(|v| v.unwrap_or_default()))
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
