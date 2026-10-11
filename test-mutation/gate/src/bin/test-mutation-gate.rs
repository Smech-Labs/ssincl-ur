use std::path::PathBuf;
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
    let mut schedule: Option<PathBuf> = None;
    let mut crate_id: Option<String> = None;
    let mut outcomes: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--schedule" => schedule = iter.next().map(PathBuf::from),
            "--crate" => crate_id = iter.next().cloned(),
            "--outcomes" => outcomes = iter.next().map(PathBuf::from),
            other => return arg_err(format!("verify: unexpected arg '{other}'")),
        }
    }
    let (Some(schedule), Some(crate_id), Some(outcomes)) = (schedule, crate_id, outcomes) else {
        return arg_err("verify: --schedule, --crate, --outcomes all required".into());
    };
    let schedule = load_schedule(&schedule)?;
    let outcomes = parse_outcomes(&outcomes)?;
    let verdict = verify_crate(&crate_id, &outcomes, &schedule)?;
    print_crate(&verdict);
    Ok(if verdict.passed { 0 } else { 1 })
}

fn cmd_verify_all(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let mut schedule: Option<PathBuf> = None;
    let mut outcomes_dir: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--schedule" => schedule = iter.next().map(PathBuf::from),
            "--outcomes-dir" => outcomes_dir = iter.next().map(PathBuf::from),
            other => return arg_err(format!("verify-all: unexpected arg '{other}'")),
        }
    }
    let (Some(schedule), Some(outcomes_dir)) = (schedule, outcomes_dir) else {
        return arg_err("verify-all: --schedule and --outcomes-dir both required".into());
    };
    let schedule = load_schedule(&schedule)?;
    let verdict = verify_all(&schedule, &outcomes_dir)?;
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
