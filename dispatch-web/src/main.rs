//! `dispatch-web` binary -- subcommand dispatcher.
//!
//! Subcommands:
//!
//! - `serve [--config PATH] [--listen ADDR] [--socket PATH]`
//! - `check-config PATH`
//! - `version`
//!
//! Spec: `docs/components/dispatch-web.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dispatch_web::{Config, Error, Server, load_config};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch-web")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "serve" => serve(&args[2..]),
        "check-config" => check_config(&args[2..]),
        "" => Err(UsageError::Missing(usage(&exe))),
        other => Err(UsageError::Unknown(format!(
            "unknown subcommand '{other}'. {}",
            usage(&exe)
        ))),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(UsageError::Missing(msg)) | Err(UsageError::Unknown(msg)) => {
            eprintln!("{exe}: {msg}");
            ExitCode::from(2)
        }
        Err(UsageError::Other(e)) => {
            eprintln!("{exe}: {e}");
            ExitCode::from(1)
        }
    }
}

enum UsageError {
    Missing(String),
    Unknown(String),
    Other(String),
}

impl From<Error> for UsageError {
    fn from(e: Error) -> Self {
        UsageError::Other(e.to_string())
    }
}

fn usage(exe: &str) -> String {
    format!(
        "usage: {exe} <subcommand>\n\
         subcommands: serve, check-config, version"
    )
}

fn print_version() -> Result<(), UsageError> {
    println!("dispatch-web {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn check_config(args: &[String]) -> Result<(), UsageError> {
    let path = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| UsageError::Missing("usage: check-config PATH".into()))?;
    let _ = load_config(&path)?;
    println!("ok");
    Ok(())
}

fn serve(args: &[String]) -> Result<(), UsageError> {
    let mut config_path: Option<PathBuf> = None;
    let mut listen_override: Option<String> = None;
    let mut socket_override: Option<PathBuf> = None;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                config_path = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--config requires a value".into())
                })?));
            }
            "--listen" => {
                listen_override = Some(
                    it.next()
                        .ok_or_else(|| UsageError::Missing("--listen requires a value".into()))?
                        .clone(),
                );
            }
            "--socket" => {
                socket_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--socket requires a value".into())
                })?));
            }
            other => {
                return Err(UsageError::Unknown(format!(
                    "unknown serve flag '{other}'"
                )));
            }
        }
    }

    let mut config = match config_path.as_deref() {
        Some(p) => load_config(p)?,
        None => match load_config(Path::new("/etc/dispatch/web.toml")) {
            Ok(c) => c,
            Err(Error::ConfigRead { .. }) => Config::default(),
            Err(e) => return Err(e.into()),
        },
    };

    if let Some(addr) = listen_override {
        config.listen = addr
            .parse()
            .map_err(|e| UsageError::Other(format!("invalid --listen '{addr}': {e}")))?;
    }
    if let Some(sock) = socket_override {
        config.socket_path = sock;
    }

    let server = Server::from_config(config)?;
    server.run()?;
    Ok(())
}
