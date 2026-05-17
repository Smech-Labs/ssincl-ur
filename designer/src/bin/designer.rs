//! `designer` -- the autonomous agent binary.
//!
//! Scaffold scope: `designer init <path>` lays out `data/designer/`
//! and creates the journal; `designer status <path>` reports schema
//! version + row counts; `designer run <path>` is a stub that prints
//! "loop not implemented" and exits non-zero. The design loop lands
//! in the implementing phase.

use std::process::ExitCode;

use std::path::Path;

use designer::{Config, DataDirs, Journal, SCHEMA_VERSION, closure, init_data_dir};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("init") => init(args),
        Some("status") => status(args),
        Some("load-closure") => load_closure(args),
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
    designer run          <data-dir>                  run the design loop (NOT IMPLEMENTED in scaffold)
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

fn run<I: Iterator<Item = String>>(_args: I) -> ExitCode {
    eprintln!(
        "designer run: NOT IMPLEMENTED in the scaffold phase.\n\
         See docs/components/designer.md for the design loop spec.\n\
         Crate phase: scaffolded; next phase = implementing."
    );
    ExitCode::from(2)
}
