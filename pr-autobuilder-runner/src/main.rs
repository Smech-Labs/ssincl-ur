use std::path::PathBuf;
use std::process::ExitCode;

use pr_autobuilder_runner::{Daemon, DemoWorkerArgs, Error, load_config, run_demo_worker};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("pr-autobuilder-runner")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "check-config" => check_config(&args),
        "serve" => serve_stub(),
        "worker" => worker(&args),
        "" => {
            eprintln!(
                "{exe}: no subcommand. usage: {exe} <serve|worker|check-config|version>"
            );
            return ExitCode::from(2);
        }
        other => {
            eprintln!(
                "{exe}: unknown subcommand '{other}'. usage: {exe} <serve|worker|check-config|version>"
            );
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{exe}: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_version() -> Result<(), Error> {
    println!("pr-autobuilder-runner {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn check_config(args: &[String]) -> Result<(), Error> {
    let path = args
        .get(2)
        .map(PathBuf::from)
        .ok_or_else(|| Error::ConfigInvalid {
            message: "check-config requires a config path".into(),
        })?;
    let cfg = load_config(&path)?;
    let _daemon = Daemon::from_config(cfg, Some(path.clone()))?;
    println!("ok: {}", path.display());
    Ok(())
}

fn serve_stub() -> Result<(), Error> {
    serve(&std::env::args().collect::<Vec<_>>())
}

fn serve(args: &[String]) -> Result<(), Error> {
    let path = args
        .iter()
        .skip(2)
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 3))
        .map(PathBuf::from)
        .or_else(|| {
            args.iter()
                .skip(2)
                .find_map(|a| a.strip_prefix("--config=").map(PathBuf::from))
        })
        .ok_or_else(|| Error::ConfigInvalid {
            message: "serve requires --config <path>".into(),
        })?;
    let cfg = load_config(&path)?;
    let daemon = Daemon::from_config(cfg, Some(path.clone()))?;
    daemon.run()
}

/// `worker --job <id> --config <path>` subcommand body.
///
/// v0: dispatches to [`run_demo_worker`] which runs the demo
/// pipeline (synthesise deterministic payload + minimal pkg-meta
/// TOML, publish through the real FilesystemPublisher). The full
/// build pipeline lands in follow-up chunks.
fn worker(args: &[String]) -> Result<(), Error> {
    let job_id = parse_flag(args, "--job").ok_or_else(|| Error::ConfigInvalid {
        message: "worker requires --job <id>".into(),
    })?;
    let config_path = parse_flag(args, "--config")
        .map(PathBuf::from)
        .ok_or_else(|| Error::ConfigInvalid {
            message: "worker requires --config <path>".into(),
        })?;

    println!("pr-autobuilder-runner worker: job_id={job_id} config={}", config_path.display());
    run_demo_worker(DemoWorkerArgs {
        job_id,
        config_path,
    })
}

/// Parse a `--flag <value>` or `--flag=<value>` argument from a
/// subcommand's argv (skips the program name + subcommand).
fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}
