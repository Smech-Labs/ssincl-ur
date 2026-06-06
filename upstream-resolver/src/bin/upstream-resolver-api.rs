//! `upstream-resolver-api` -- HTTP/UDS surface over the resolver tools.
//!
//! Serves the RBAC-gated `/upstream/v1/*` endpoints on a Unix socket
//! for non-LLM callers. Verification + authorization come from the
//! shared dispatch-token crate, same as designer-api.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use dispatch_token::verify::PasetoVerifier;
use upstream_resolver::config::Config;
use upstream_resolver::http::{ApiState, serve_unix};
use upstream_resolver::keyfile::resolve_verify_key;
use upstream_resolver::layout::DataDirs;
use upstream_resolver::probe::UreqFetcher;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("upstream-resolver-api {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("upstream-resolver-api: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn serve<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let mut data_dir: Option<String> = None;
    let mut socket_override: Option<String> = None;
    let mut verify_key_hex: Option<String> = None;
    let mut verify_key_file: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket_override = args.next(),
            "--auth-verify-key-hex" => verify_key_hex = args.next(),
            "--auth-verify-key-file" => verify_key_file = args.next(),
            other if other.starts_with("--") => {
                eprintln!("upstream-resolver-api serve: unknown flag {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
            other => data_dir = Some(other.to_string()),
        }
    }
    let data_dir = match data_dir {
        Some(d) => d,
        None => match deploy_env::resolve_data_dir(None, "") {
            Ok(r) => {
                eprintln!(
                    "upstream-resolver-api serve: data dir {} (from {})",
                    r.path.display(),
                    r.source
                );
                r.path.display().to_string()
            }
            Err(e) => {
                eprintln!("upstream-resolver-api serve: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let dirs = DataDirs::at(&data_dir);

    // No key means no authenticated calls are possible -- refuse.
    let verify_key_hex = match resolve_verify_key(
        dirs.root.as_path(),
        verify_key_hex,
        verify_key_file.as_deref(),
    ) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("upstream-resolver-api serve: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let verifier = match PasetoVerifier::from_hex_key(&verify_key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("upstream-resolver-api serve: verification key: {e}");
            return ExitCode::FAILURE;
        }
    };

    let cfg = match Config::read_or_default(&dirs.root.join("upstream-resolver.toml")) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("upstream-resolver-api serve: config: {e}");
            return ExitCode::FAILURE;
        }
    };

    let socket = socket_override
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs.default_socket());
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let state = Arc::new(ApiState {
        fetcher: Box::new(UreqFetcher::new(&cfg)),
        cache_dir: dirs.keys_cache.clone(),
        bootstrap_list: dirs.bootstrap_list.clone(),
        cfg,
        verifier,
    });

    eprintln!(
        "upstream-resolver-api serve: listening on {}",
        socket.display()
    );
    if let Err(e) = serve_unix(&socket, state) {
        eprintln!("upstream-resolver-api serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
upstream-resolver-api -- HTTP/UDS surface over the resolver tools

usage:
    upstream-resolver-api serve [<data-dir>] [--socket PATH]
                                  [--auth-verify-key-hex HEX | --auth-verify-key-file PATH]
        Serve /upstream/v1/* on a Unix socket (default
        <data-dir>/state/upstream-resolver-api.sock). An omitted
        <data-dir> resolves from $URLINUX_DATA_ROOT or
        ~/.config/urlinux/deploy.env (the file the systemd units read).
    upstream-resolver-api version

Endpoints (POST unless noted; actor verified, not stamped):
    viewer   suggest, probe, sig-inspect, key-lookup (persist=false)
    curator  key-lookup (persist=true -- writes the key cache + bootstrap list)
    public   GET healthz

See docs/design/rbac.md for the role model.
";
