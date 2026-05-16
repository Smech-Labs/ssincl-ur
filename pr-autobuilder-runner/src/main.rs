use std::path::PathBuf;
use std::process::ExitCode;

use pr_autobuilder_runner::{Daemon, Error, load_config};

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
        "worker" => worker_stub(),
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
    let _daemon = Daemon::from_config(cfg)?;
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
    let daemon = Daemon::from_config(cfg)?;
    daemon.run()
}

fn worker_stub() -> Result<(), Error> {
    eprintln!(
        "pr-autobuilder-runner: 'worker' is not implemented in the scaffold. \
         See docs/components/pr-autobuilder-runner.md for the implementation plan."
    );
    Err(Error::NotImplemented)
}
