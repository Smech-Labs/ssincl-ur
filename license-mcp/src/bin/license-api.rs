//! `license-api` -- HTTP review surface over the license corpus.
//!
//! Serves the RBAC-gated `/license/v1/*` endpoints on a Unix socket,
//! fronted by dispatch-web for the corpus-review SPA. Twin of
//! `designer-api`: verification + authorization come from the shared
//! dispatch-token crate, and the actor on every decision is the
//! verified token `sub`. The MCP server (`license-mcp serve`) is the
//! agent-facing surface over the same journal; this is the human one.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use dispatch_token::verify::PasetoVerifier;
use license_mcp::Journal;
use license_mcp::http::{ApiState, serve_unix};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("license-api {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("license-api: unknown subcommand {other:?}\n\n{USAGE}");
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
                eprintln!("license-api serve: unknown flag {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
            other => data_dir = Some(other.to_string()),
        }
    }
    // The argument is the data ROOT; /license is appended (the
    // already-suffixed /data/license form is a hard error).
    let data_dir = match deploy_env::resolve_component(
        data_dir.filter(|d| !d.is_empty()).map(PathBuf::from),
        "license",
    ) {
        Ok(r) => {
            eprintln!(
                "license-api serve: data dir {} (from {})",
                r.path.display(),
                r.source
            );
            r.path.display().to_string()
        }
        Err(e) => {
            eprintln!("license-api serve: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    // Verification key: explicit hex, else an explicit key file, else
    // the conventional keys under <data-dir>/keys (prod before dev).
    // The license journal lives in data/license but the auth keys
    // usually live in the dispatcher tree (data/keys), so deployments
    // pass --auth-verify-key-file. No key => no authenticated writes,
    // so refuse to start.
    let verify_key_hex = match verify_key_hex {
        Some(k) => k,
        None => {
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Some(f) = verify_key_file.as_ref() {
                candidates.push(PathBuf::from(f));
            }
            let keys = Path::new(&data_dir).join("keys");
            candidates.push(keys.join("auth.pub.hex"));
            candidates.push(keys.join("auth-dev.pub.hex"));
            candidates.push(keys.join("auth-verify.pub.hex"));
            match candidates
                .iter()
                .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()))
            {
                Some(k) => k,
                None => {
                    eprintln!(
                        "license-api serve: no verification key: pass \
                         --auth-verify-key-hex / --auth-verify-key-file, or place one at \
                         {}/auth.pub.hex (or auth-dev.pub.hex)",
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
            eprintln!("license-api serve: verification key: {e}");
            return ExitCode::FAILURE;
        }
    };

    let journal_path = Path::new(&data_dir).join("journal.sqlite");
    let journal = match Journal::open_or_init(&journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("license-api serve: open journal {}: {e}", journal_path.display());
            return ExitCode::FAILURE;
        }
    };

    // Socket: explicit override, else the canonical
    // <root>/state/license-api.sock from the resolved data root
    // (URLINUX_DATA_ROOT / deploy.env), so it lands where dispatch-web
    // connects regardless of whether <data-dir> was passed as an explicit
    // component path. Only with no data root at all does it fall back beside
    // the data dir.
    let socket = socket_override
        .map(PathBuf::from)
        .or_else(|| deploy_env::data_root().ok().flatten().map(|r| r.layout().socket("license-api")))
        .unwrap_or_else(|| Path::new(&data_dir).join("license-api.sock"));
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // Tier-2 store: the bundled corpus, extended with every official
    // SPDX reference text the operator seeded via `make license-corpus`
    // (<data-dir>/reference/<id>.txt). With the full list loaded, a
    // verbatim license body (bzip2-1.0.6, GFDL-1.3, FSFAP, ...) matches
    // at scan time instead of landing in the review queue.
    let mut store = license_mcp::builtin_store();
    let reference_dir = Path::new(&data_dir).join("reference");
    let loaded = store.extend_from_reference_dir(&reference_dir);
    if loaded > 0 {
        eprintln!("license-api serve: loaded {loaded} SPDX reference texts from {}", reference_dir.display());
    }
    let state = Arc::new(
        ApiState::new(journal, verifier, store).with_reference_dir(&reference_dir),
    );

    eprintln!("license-api serve: listening on {}", socket.display());
    if let Err(e) = serve_unix(&socket, state) {
        eprintln!("license-api serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
license-api -- HTTP review surface over the license corpus

usage:
    license-api serve [<data-root>] [--socket PATH]
                                    [--auth-verify-key-hex HEX | --auth-verify-key-file PATH]
        Serve /license/v1/* on a Unix socket (default
        <root>/state/license-api.sock from the resolved data root;
        <root>/license/license-api.sock only when no data root is set). The
        <data-root> is the data ROOT; the journal is read from
        <root>/license/journal.sqlite. Omit it to resolve from
        $URLINUX_DATA_ROOT or ~/.config/urlinux/deploy.env (passing the
        /license subdir itself is a hard error). The verification key is resolved as:
        --auth-verify-key-hex, else --auth-verify-key-file, else
        <data-dir>/keys/auth.pub.hex, else auth-dev.pub.hex. The auth
        keys usually live in the dispatcher tree -- pass
        --auth-verify-key-file when they differ.
    license-api version

Endpoints (RBAC-gated; actor = token sub):
    viewer   GET corpus_stats, GET patterns, GET patterns/{id}
    curator  POST patterns/{id}/promote, POST patterns/{id}/retire
    public   GET healthz

See docs/design/rbac.md for the role/scope model.
";
