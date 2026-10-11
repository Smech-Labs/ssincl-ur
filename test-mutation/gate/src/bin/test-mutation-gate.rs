#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use test_mutation_gate::{
    CrateVerdict, Verdict, load_schedule, parse_outcomes, verify_all, verify_crate,
};

const USAGE: &str = "\
test-mutation-gate -- run the Ur Project mutation-testing gate against cargo-mutants outcomes.

Usage:
    test-mutation-gate verify     --schedule <toml> --crate <id> --outcomes <json>
    test-mutation-gate verify-all --schedule <toml> --outcomes-dir <dir>

Exit codes:
    0   every crate cleared its kill_rate_target
    1   one or more crates fell below their kill_rate_target
    2   usage error
    3   io / parse error

`verify` checks one crate against one cargo-mutants outcomes.json
(typically produced by `cargo mutants --config test-mutation/config.toml
--package <id>`, which writes to `mutants.out/outcomes.json`).

`verify-all` looks for `<outcomes-dir>/<crate-id>.json` for every
`[[crate]]` entry in the schedule and verifies them together.

Kill rate denominator excludes Unviable; Timeout counts as missed:
    kill_rate = caught / (caught + missed + timeout) * 100
A run with zero scored mutants does not pass; the operator must look.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("test-mutation-gate: {e}");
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
    let flags = match take_flags("verify", args, &["--schedule", "--crate", "--outcomes"]) {
        Ok(f) => f,
        Err(msg) => return arg_err(msg),
    };
    let [schedule, crate_id, outcomes] = &flags[..] else {
        unreachable!()
    };
    let schedule = load_schedule(Path::new(schedule))?;
    let outcomes = parse_outcomes(Path::new(outcomes))?;
    let verdict = verify_crate(crate_id, &outcomes, &schedule)?;
    print_crate(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn cmd_verify_all(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let flags = match take_flags("verify-all", args, &["--schedule", "--outcomes-dir"]) {
        Ok(f) => f,
        Err(msg) => return arg_err(msg),
    };
    let [schedule, outcomes_dir] = &flags[..] else {
        unreachable!()
    };
    let schedule = load_schedule(Path::new(schedule))?;
    let verdict = verify_all(&schedule, Path::new(outcomes_dir))?;
    print_all(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

/// Every flag in `names` is required and takes one value; returned in `names` order.
fn take_flags(cmd: &str, args: &[String], names: &[&str]) -> Result<Vec<String>, String> {
    let mut values: Vec<Option<String>> = vec![None; names.len()];
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(i) = names.iter().position(|n| n == arg) else {
            return Err(format!("{cmd}: unexpected arg '{arg}'"));
        };
        let Some(value) = iter.next() else {
            return Err(format!("{cmd}: {arg} needs a value"));
        };
        values[i] = Some(value.clone());
    }
    values
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| format!("{cmd}: {} all required", names.join(", ")))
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
    let counts = &v.counts;
    let rate = match v.kill_rate {
        Some(r) => format!("{r:.1}%"),
        None => "n/a".to_string(),
    };
    println!(
        "{}: target={}%  caught={} missed={} unviable={} timeout={}  kill={rate}  -> {}",
        v.id,
        v.target,
        counts.caught,
        counts.missed,
        counts.unviable,
        counts.timeout,
        if v.passed { "PASS" } else { "FAIL" }
    );
}

fn arg_err(msg: String) -> Result<u8, Box<dyn std::error::Error>> {
    eprintln!("{msg}");
    eprint!("{USAGE}");
    Ok(2)
}
