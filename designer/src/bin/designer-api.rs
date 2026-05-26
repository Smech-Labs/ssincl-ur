//! `designer-api` -- HTTP approval surface over the design journal.
//!
//! Serves the RBAC-gated `/designer/v1/*` decision endpoints on a
//! Unix socket, fronted by dispatch-web for the web approval SPA.
//! Verification + authorization come from the shared dispatch-token
//! crate; the actor on every decision is the verified token `sub`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use designer::http::{ApiState, serve_unix};
use designer::{Config, DataDirs, Journal};
use dispatch_token::verify::PasetoVerifier;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("designer-api {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("designer-api: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn serve<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let mut data_dir: Option<String> = None;
    let mut socket_override: Option<String> = None;
    let mut verify_key_hex: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket_override = args.next(),
            "--auth-verify-key-hex" => verify_key_hex = args.next(),
            other if other.starts_with("--") => {
                eprintln!("designer-api serve: unknown flag {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
            other => data_dir = Some(other.to_string()),
        }
    }
    let data_dir = match data_dir {
        Some(d) => d,
        None => {
            eprintln!("designer-api serve: missing <data-dir> argument");
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);

    // The verification key (public counterpart of the auth seed
    // dispatch-web mints tokens from). Explicit flag wins; otherwise
    // read the conventional keys, prod before dev, matching
    // dispatch-web's seed resolution order. No key means no
    // authenticated writes are possible, so refuse to start.
    let verify_key_hex = match verify_key_hex {
        Some(k) => k,
        None => {
            let keys = Path::new(&data_dir).join("keys");
            let candidates = [
                keys.join("auth.pub.hex"),
                keys.join("auth-dev.pub.hex"),
                keys.join("auth-verify.pub.hex"),
            ];
            match candidates.iter().find_map(|p| {
                std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
            }) {
                Some(k) => k,
                None => {
                    eprintln!(
                        "designer-api serve: no verification key: pass \
                         --auth-verify-key-hex or place one at {}/auth.pub.hex \
                         (or auth-dev.pub.hex)",
                        keys.display()
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let verifier = match PasetoVerifier::from_hex_key(&verify_key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("designer-api serve: verification key: {e}");
            return ExitCode::FAILURE;
        }
    };

    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer-api serve: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    let config = Config::read(&dirs.config_path).ok();
    let registry = config
        .as_ref()
        .and_then(|c| c.effective_canonical_registry_name());
    let canonical_recipes_root = config
        .as_ref()
        .and_then(|c| c.canonical_recipes_root.clone())
        .map(PathBuf::from);

    let socket = socket_override
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs.root.join("state/designer-api.sock"));
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let state = Arc::new(ApiState {
        journal: Mutex::new(journal),
        verifier,
        registry: registry.clone(),
        pid_path: Some(dirs.pid_path.clone()),
        canonical_recipes_root,
        data_dirs: Some(dirs.clone()),
    });

    eprintln!(
        "designer-api serve: listening on {} (registry {})",
        socket.display(),
        registry.as_deref().unwrap_or("<none/scratch-only>")
    );
    if let Err(e) = serve_unix(&socket, state) {
        eprintln!("designer-api serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
designer-api -- HTTP approval surface over the design journal

usage:
    designer-api serve <data-dir> [--socket PATH] [--auth-verify-key-hex HEX]
        Serve /designer/v1/* on a Unix socket (default
        <data-dir>/state/designer-api.sock). The verification key is
        read from --auth-verify-key-hex or, failing that,
        <data-dir>/keys/auth-verify.pub.hex.
    designer-api version

Endpoints (all POST, RBAC-gated; actor = token sub):
    curator  proposals/{id}/decide, blocks/{id}/resolve,
             suggestions/{id}/accept, suggestions/{id}/reject,
             rules (propose), curation-rules (add),
             curation-rules/{id}/retire
    admin    rules/{id}/promote, rules/{id}/graduate,
             rules/{id}/retire
    public   GET healthz

See docs/design/rbac.md for the role/scope model.
";
