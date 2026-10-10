//! `license-api` -- HTTP review surface over the license corpus.
//!
//! Serves the RBAC-gated `/license/v1/*` endpoints on a Unix socket,
//! fronted by dispatch-web for the corpus-review SPA. Twin of
//! `designer-api`: verification + authorization come from the shared
//! dispatch-token crate, and the actor on every decision is the
//! verified token `sub`. The MCP server (`license-mcp serve`) is the
//! agent-facing surface over the same journal; this is the human one.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use dispatch_token::verify::PasetoVerifier;
use license_mcp::Journal;
use license_mcp::http::{ApiState, serve_unix};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("seed-reference") {
        args.next();
        return seed_reference(args);
    }
    uds_http::cli::api_main("license-api", version_stamp::VERSION, USAGE, args, serve)
}

fn seed_reference<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let mut if_empty = false;
    let mut root = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--if-empty" => if_empty = true,
            "--root" if root.is_none() => match args.next() {
                Some(v) => root = Some(std::path::PathBuf::from(v)),
                None => return usage_error("--root needs a path"),
            },
            other => return usage_error(&format!("unexpected argument {other:?}")),
        }
    }
    let dir = deploy_env::Layout::from_root_arg(root).component("license").join("reference");
    if if_empty && license_mcp::reference::is_seeded(&dir) {
        println!("license-api seed-reference: {} already seeded -- left untouched", dir.display());
        return ExitCode::SUCCESS;
    }
    eprintln!("license-api seed-reference: fetching {}", license_mcp::reference::SPDX_TARBALL_URL);
    match license_mcp::reference::seed(
        &dir,
        license_mcp::reference::SPDX_TARBALL_URL,
        license_mcp::reference::SPDX_TARBALL_SHA256,
    ) {
        Ok(n) => {
            println!(
                "license-api seed-reference: {} SPDX + {} custom text(s) in {}; restart \
                 license-api to load them",
                n.spdx,
                n.custom,
                dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("license-api seed-reference: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("license-api seed-reference: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

/// An unseeded node (no reference dir yet) serves on the bundled corpus; any other error refuses.
fn reference_texts(
    loaded: Result<usize, autobuilder_license::Error>,
) -> Result<Option<usize>, autobuilder_license::Error> {
    match loaded {
        Ok(n) => Ok(Some(n)),
        Err(autobuilder_license::Error::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let flags = match uds_http::cli::parse_serve_flags("license-api", USAGE, args) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let layout = flags.layout();
    let data_dir = layout.component("license");
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!("license-api serve: create {}: {e}", data_dir.display());
        return ExitCode::FAILURE;
    }

    // Trust material is a file under the deployment's keys dir; there is
    // no flag to point elsewhere. No key => no authenticated writes; refuse.
    let verify_key_hex = match dispatch_token::keyfile::resolve_verify_key(&layout.keys()) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("license-api serve: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let verifier = match PasetoVerifier::from_hex_key(&verify_key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("license-api serve: verification key: {e}");
            return ExitCode::FAILURE;
        }
    };

    let journal_path = data_dir.join("journal.sqlite");
    let journal = match Journal::open_or_init(&journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("license-api serve: open journal {}: {e}", journal_path.display());
            return ExitCode::FAILURE;
        }
    };

    let socket = layout.client_socket("license-api");
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // Tier-2 store: the bundled corpus, extended with every official
    // SPDX reference text seeded by `license-api seed-reference`
    // (<data-dir>/reference/<id>.txt). With the full list loaded, a
    // verbatim license body (bzip2-1.0.6, GFDL-1.3, FSFAP, ...) matches
    // at scan time instead of landing in the review queue.
    let mut store = license_mcp::builtin_store();
    let reference_dir = data_dir.join("reference");
    let loaded = match reference_texts(store.extend_from_reference_dir(&reference_dir)) {
        Ok(Some(n)) => n,
        Ok(None) => {
            eprintln!(
                "license-api serve: WARNING: no SPDX reference texts at {}; run \
                 `license-api seed-reference` -- scans fall back to the {} bundled templates",
                reference_dir.display(),
                store.len()
            );
            0
        }
        Err(e) => {
            eprintln!("license-api serve: reference texts: {e}");
            return ExitCode::FAILURE;
        }
    };
    if loaded > 0 {
        eprintln!("license-api serve: loaded {loaded} SPDX reference texts from {}", reference_dir.display());
    }
    // Ranking store: the same texts plus the SPDX exception bodies the
    // scan store drops, held match-data-only (no normalized/processed
    // text copies -- a fraction of the resident cost of the tier-2
    // store). It only ever feeds the review UI's reference shortlist,
    // never a verdict, so the exception exclusion that protects the
    // scan ladder does not apply.
    let mut ranking = license_mcp::ranking_store();
    let ranked = match reference_texts(ranking.extend_from_reference_dir_for_ranking(&reference_dir)) {
        Ok(n) => n.unwrap_or(0),
        Err(e) => {
            eprintln!("license-api serve: ranking reference texts: {e}");
            return ExitCode::FAILURE;
        }
    };
    if ranked > 0 {
        eprintln!("license-api serve: {ranked} reference texts rankable by the review picker");
    }
    let state = Arc::new(
        ApiState::new(journal, verifier, store)
            .with_ranking_store(ranking)
            .with_reference_dir(&reference_dir),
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
    license-api serve
        Serve /license/v1/* on /run/license-api/license-api.sock.
        The journal is /var/lib/dispatcher/license/journal.sqlite and the
        PASETO verification key is /var/lib/dispatcher/keys/auth.pub.hex.
        Paths are fixed by the deployment layout; see
        docs/design/deployment-layout.md.
    license-api seed-reference [--if-empty]
        Fetch the latest SPDX license-list-data texts, plus the bundled
        LicenseRef-* texts, into /var/lib/dispatcher/license/reference/.
        Re-run to refresh; --if-empty skips a directory already seeded.
        Restart license-api afterwards to load them.
    license-api version

Endpoints under /license/v1 (RBAC-gated; actor = token sub):
    public    GET healthz
    viewer    GET corpus_stats, patterns, patterns/{id}, scans/{id},
              reference, reference/{id}, unknowns/groups[?limit=],
              excluded, blacklist, translations;
              POST reference/rank
    submitter POST unknowns/{id}/opinion
    curator   POST patterns/{id}/promote, patterns/{id}/retire,
              unknowns/{id}/resolve, unknowns/{id}/exclude,
              excluded/{id}/retire, blacklist, blacklist/retire,
              translations, translations/retire
    operator  POST scan/begin, scan/chunk, scan/finish, scan/abort

See docs/components/license-mcp.md and docs/design/rbac.md.
";
