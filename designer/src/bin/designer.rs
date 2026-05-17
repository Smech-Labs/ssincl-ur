//! `designer` -- the autonomous agent binary.
//!
//! Scaffold scope: `designer init <path>` lays out `data/designer/`
//! and creates the journal; `designer status <path>` reports schema
//! version + row counts; `designer run <path>` is a stub that prints
//! "loop not implemented" and exits non-zero. The design loop lands
//! in the implementing phase.

use std::process::ExitCode;

use std::path::Path;

use designer::{
    Config, DataDirs, Journal, NewSeedSuggestion, Runner, SCHEMA_VERSION, Step, SuggestionConfidence,
    SuggestionSource, closure, init_data_dir,
};
use designer::rows::{NewClosure, NewTarget};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("init") => init(args),
        Some("status") => status(args),
        Some("load-closure") => load_closure(args),
        Some("add-seed") => add_seed(args),
        Some("suggest") => suggest(args),
        Some("run") => run(args),
        Some("version") | Some("--version") => {
            println!("designer {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("designer: unknown subcommand {other:?}\n\n{}", USAGE);
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "\
designer -- autonomous recipe-crafting agent for urlinux

usage:
    designer init         <data-dir>                  lay out <data-dir>/, create journal + config.toml
    designer status       <data-dir>                  report schema version + row counts
    designer load-closure <data-dir> <closure.toml>   load a closure spec into the journal
    designer add-seed     <data-dir> <closure> <name> [--upstream URL] [--recipe-path PATH]
                                                      add a target row directly; creates the
                                                      closure if absent (scratchpad mode)
    designer suggest      <data-dir> <name> [--detail TEXT] [--source operator|...]
                                                      record a seed suggestion for review;
                                                      `designer-mcp suggestion_accept` later
                                                      turns it into a target
    designer run          <data-dir> [--once]         run the design loop until idle (or one step)
    designer version

See docs/components/designer.md for the full architecture.
";

fn init<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match args.next() {
        Some(d) => d,
        None => {
            eprintln!("designer init: missing <data-dir> argument");
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer init: layout: {e}");
        return ExitCode::FAILURE;
    }
    match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => {
            let v = j.schema_version().unwrap_or(None).unwrap_or(0);
            if !dirs.config_path.exists() {
                let cfg = Config::default_for_init();
                if let Err(e) = std::fs::write(&dirs.config_path, cfg.to_toml()) {
                    eprintln!("designer init: write config: {e}");
                    return ExitCode::FAILURE;
                }
            }
            println!(
                "designer init: ok\n  data dir:     {}\n  journal:      {} (schema v{v})\n  config:       {}",
                dirs.root.display(),
                dirs.journal_path.display(),
                dirs.config_path.display(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer init: journal: {e}");
            ExitCode::FAILURE
        }
    }
}

fn status<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match args.next() {
        Some(d) => d,
        None => {
            eprintln!("designer status: missing <data-dir> argument");
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer status: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let v = j.schema_version().unwrap_or(None).unwrap_or(0);
    println!("schema_version = {v} (binary supports v{SCHEMA_VERSION})");
    for t in [
        "closures",
        "targets",
        "attempts",
        "proposals",
        "blocks",
        "knowledge_rules",
        "rule_applications",
        "seed_suggestions",
    ] {
        match j.count(t) {
            Ok(n) => println!("  {t:<20} = {n}"),
            Err(e) => println!("  {t:<20} = ? ({e})"),
        }
    }
    ExitCode::SUCCESS
}

fn load_closure<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match args.next() {
        Some(d) => d,
        None => {
            eprintln!("designer load-closure: missing <data-dir> argument");
            return ExitCode::from(2);
        }
    };
    let spec_arg = match args.next() {
        Some(p) => p,
        None => {
            eprintln!("designer load-closure: missing <closure.toml> argument");
            return ExitCode::from(2);
        }
    };
    let spec_path = Path::new(&spec_arg);
    let spec = match closure::ClosureSpec::parse(spec_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("designer load-closure: parse: {e}");
            return ExitCode::FAILURE;
        }
    };
    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer load-closure: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    match closure::load_to_journal(&j, &spec, spec_path) {
        Ok(id) => {
            println!(
                "designer load-closure: ok\n  closure:      {} (id {id})\n  seeds:        {}\n  data dir:     {}",
                spec.closure.name,
                spec.seeds.len(),
                dirs.root.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer load-closure: {e}");
            ExitCode::FAILURE
        }
    }
}

fn add_seed<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    if args.len() < 3 {
        eprintln!("designer add-seed: needs <data-dir> <closure> <name>");
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let closure_name = &args[1];
    let seed_name = &args[2];
    let mut upstream: Option<String> = None;
    let mut recipe_path: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--upstream" => {
                i += 1;
                upstream = args.get(i).cloned();
                if upstream.is_none() {
                    eprintln!("designer add-seed: --upstream needs a value");
                    return ExitCode::from(2);
                }
            }
            "--recipe-path" => {
                i += 1;
                recipe_path = args.get(i).cloned();
                if recipe_path.is_none() {
                    eprintln!("designer add-seed: --recipe-path needs a value");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("designer add-seed: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let upstream = upstream.unwrap_or_else(|| format!("(operator-added; no upstream URL yet)"));
    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer add-seed: layout: {e}");
        return ExitCode::FAILURE;
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer add-seed: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Find or create the closure. Operator-driven seeding doesn't
    // require a closure.toml on disk; spec_path is left empty for
    // ad-hoc closures.
    let closure_id = match journal.closure_by_name(closure_name) {
        Ok(Some(c)) => c.id,
        Ok(None) => match journal.insert_closure(&NewClosure {
            name: closure_name.clone(),
            spec_path: String::new(),
        }) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("designer add-seed: create closure: {e}");
                return ExitCode::FAILURE;
            }
        },
        Err(e) => {
            eprintln!("designer add-seed: lookup closure: {e}");
            return ExitCode::FAILURE;
        }
    };
    let new_target = NewTarget {
        closure_id,
        name: seed_name.clone(),
        upstream,
        topo_rank: 0,
        recipe_path,
    };
    match journal.insert_target(&new_target) {
        Ok(id) => {
            println!(
                "designer add-seed: ok\n  closure:      {closure_name}\n  target:       {seed_name} (id {id})"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer add-seed: insert target: {e}");
            ExitCode::FAILURE
        }
    }
}

fn suggest<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    if args.len() < 2 {
        eprintln!("designer suggest: needs <data-dir> <name>");
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let name = &args[1];
    let mut detail: Option<String> = None;
    let mut source_str: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--detail" => {
                i += 1;
                detail = args.get(i).cloned();
            }
            "--source" => {
                i += 1;
                source_str = args.get(i).cloned();
            }
            other => {
                eprintln!("designer suggest: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let source_kind = match source_str.as_deref().unwrap_or("operator").parse::<SuggestionSource>() {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("designer suggest: --source: {msg}");
            return ExitCode::from(2);
        }
    };
    let confidence = match source_kind {
        SuggestionSource::Operator
        | SuggestionSource::AttemptDep
        | SuggestionSource::ClosureExpand
        | SuggestionSource::InterceptPkgconfig => SuggestionConfidence::High,
        SuggestionSource::AttemptOptional | SuggestionSource::UpstreamLink => {
            SuggestionConfidence::Low
        }
    };
    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer suggest: layout: {e}");
        return ExitCode::FAILURE;
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer suggest: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let new = NewSeedSuggestion {
        name: name.clone(),
        detail: detail.unwrap_or_else(|| "(no detail)".into()),
        source_kind,
        source_attempt_id: None,
        confidence,
    };
    match journal.insert_suggestion(&new) {
        Ok(id) => {
            println!(
                "designer suggest: ok\n  suggestion:   {name} (id {id})\n  source:       {}\n  confidence:   {}",
                source_kind.as_str(),
                confidence.as_str(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer suggest: insert: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match args.next() {
        Some(d) => d,
        None => {
            eprintln!("designer run: missing <data-dir> argument");
            return ExitCode::from(2);
        }
    };
    let mut once = false;
    for a in args {
        match a.as_str() {
            "--once" => once = true,
            other => {
                eprintln!("designer run: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }
    let runner = match Runner::open(&data_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer run: open: {e}");
            return ExitCode::FAILURE;
        }
    };
    if once {
        match runner.run_once() {
            Ok(step) => {
                println!("{}", describe_step(&step));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer run --once: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        match runner.run_until_idle() {
            Ok(summary) => {
                println!(
                    "designer run: idle after {} iteration(s) -- proposed={} failed={} need-recipe-path={}",
                    summary.iterations,
                    summary.proposed,
                    summary.failed,
                    summary.need_recipe_path,
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer run: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

fn describe_step(step: &Step) -> String {
    match step {
        Step::Idle => "designer run: idle (no pending targets)".into(),
        Step::Proposed { target_id, proposal_id } => format!(
            "designer run: proposed (target {target_id} -> proposal {proposal_id})"
        ),
        Step::Failed { target_id, block_id } => format!(
            "designer run: failed (target {target_id} -> block {block_id})"
        ),
        Step::NeedRecipePath { target_id, block_id } => format!(
            "designer run: need-recipe-path (target {target_id} -> block {block_id})"
        ),
    }
}
