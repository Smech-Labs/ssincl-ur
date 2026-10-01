//! `designer-api` -- HTTP approval surface over the design journal.
//!
//! Serves the RBAC-gated `/designer/v1/*` decision endpoints on a
//! Unix socket, fronted by dispatch-web for the web approval SPA.
//! Verification + authorization come from the shared dispatch-token
//! crate; the actor on every decision is the verified token `sub`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use designer::http::{ApiState, serve_unix};
use designer::{Config, DataDirs, Journal};
use dispatch_token::verify::PasetoVerifier;

fn main() -> ExitCode {
    uds_http::cli::api_main(
        "designer-api",
        version_stamp::VERSION,
        USAGE,
        std::env::args().skip(1),
        serve,
    )
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let flags = match uds_http::cli::parse_serve_flags("designer-api", USAGE, args) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let layout = flags.layout();
    let data_dir = designer::cli::data_dir(&layout);
    let dirs = DataDirs::at(&data_dir);

    // The verification key (public counterpart of the auth seed dispatch-web
    // mints tokens from) is a file in the deployment's keys dir -- shared with
    // every other api binary, not private to the designer subtree. No key
    // means no authenticated writes are possible, so refuse to start.
    let verify_key_hex = match dispatch_token::keyfile::resolve_verify_key(&layout.keys()) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("designer-api serve: {msg}");
            return ExitCode::FAILURE;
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

    // A config that exists but does not load must not start with registry scope gating off.
    let config = match Config::read(&dirs.config_path) {
        Ok(c) => Some(c),
        Err(designer::error::Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "designer-api serve: no {}; starting without config",
                dirs.config_path.display()
            );
            None
        }
        Err(e) => {
            eprintln!("designer-api serve: config {}: {e}", dirs.config_path.display());
            return ExitCode::FAILURE;
        }
    };
    // The dispatcher topology is the authority on which registries exist;
    // the config alone is the fallback when it cannot be reached at startup.
    let registry_set = config
        .as_ref()
        .map(|c| {
            let topology = designer::dispatcher::resolve_token(&c.dispatcher_token)
                .ok()
                .and_then(|t| {
                    designer::dispatcher::DispatcherClient::new(&c.dispatcher_socket, &t).layout().ok()
                });
            c.registry_set_with(topology.as_ref())
        })
        .unwrap_or_default();
    // Default registry: drives the token-scope check and the
    // review-diff baseline. Per-closure approve routing uses the full
    // `registry_set` below. In a single-registry instance these are
    // exactly the old `effective_canonical_registry_name` /
    // `canonical_recipes_root`.
    let registry = registry_set.default_name().map(|s| s.to_string());
    let canonical_recipes_root = registry_set.root_for(None).map(|p| p.to_path_buf());
    let stage_repo = config.as_ref().map(|c| c.scratch_stage_repo.clone());
    // Baseline-build root for the review diff. When the optional
    // `scratch_stage_repo_root` knob is unset (its default), fall back
    // to the conventional `<data-root>/repo/<scratch_stage_repo>` --
    // dirs.root is `<data>/designer`, so its parent is the data root.
    // Without this the diff's baseline is silently empty and every
    // update reads as all-new (all `+`), even though the promoted build
    // sits right there in repo/stage-dev.
    let scratch_stage_repo_root = config
        .as_ref()
        .and_then(|c| c.scratch_stage_repo_root.clone())
        .map(PathBuf::from)
        .or_else(|| {
            let name = stage_repo.as_deref().unwrap_or("stage-dev");
            dirs.root.parent().map(|d| d.join("repos").join(name))
        });
    let scratch_root = Some(layout.scratch_repos()).filter(|p| p.is_dir());
    // Per-registry stage repo roots for the review-diff baseline: each
    // registry's declared stage repo lives beside the default one
    // (repo/Base, repo/Common, ...). Without this a common proposal's
    // baseline is read from the default (base) stage repo.
    let sibling_dir = scratch_stage_repo_root.as_deref().and_then(|p| p.parent()).map(PathBuf::from);
    let stage_repo_roots =
        designer::http::RegistryView::new(registry_set.clone(), sibling_dir.as_deref()).stage_repo_roots;

    // Malware journal for the fourth ingest criterion's promotion gate.
    // Explicit config wins; otherwise fall back to the deploy-env
    // <data-root>/malware when that directory exists. Resolving here --
    // at a binary's startup, where config is already loaded -- is the
    // whole point: doing it inside the gate made library code read the
    // real data root, and designer's own tests then wrote to it.
    let malware_journal_dir = designer::malware_scan::resolve_journal_dir_at_edge(
        config.as_ref().and_then(|c| c.malware_journal_dir.as_deref()),
    );
    match &malware_journal_dir {
        Some(d) => eprintln!("designer-api: malware gate active against {}", d.display()),
        None => eprintln!("designer-api: malware gate inactive (no journal directory)"),
    }

    // Socket: explicit override, else the canonical
    let socket = layout.client_socket("designer-api");
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // Live topology fetcher for the soname-abi gate's floor-chain resolution
    // on a floors-only node. Called afresh on each decide, so a floor-chain
    // edit on the dispatcher is picked up without restarting designer-api. The
    // bearer token is resolved once (it does not rotate mid-run); the client is
    // rebuilt and the snapshot re-fetched per call. A one-shot probe at startup
    // logs whether the topology is reachable; the fetcher is installed either
    // way (it retries per decide and falls back to the consume graph until it
    // succeeds). No fetcher only when the token can't be resolved at all.
    let topology_fetch: Option<designer::http::TopologyFetch> = config.as_ref().and_then(|c| {
        // Probe only -- the closure below re-resolves per fetch rather than
        // capturing this string. A token file is re-minted out of band (key
        // rotation, an expiry), and a daemon holding the startup copy 401s
        // until someone restarts it, which is exactly how a correct recipe
        // came to be refused for missing libc. Re-reading costs one small
        // file read against a UDS round-trip that already dominates.
        let token = match designer::dispatcher::resolve_token(&c.dispatcher_token) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "designer-api: dispatcher token unavailable ({e}); soname-abi gate \
                     falls back to the consume-graph overlay stack"
                );
                return None;
            }
        };
        let socket = c.dispatcher_socket.clone();
        let source = c.dispatcher_token.clone();
        match designer::dispatcher::DispatcherClient::new(&socket, &token).layout() {
            Ok(view) => eprintln!(
                "designer-api: topology reachable: {} repo(s) for the soname-abi floor chain",
                view.repos.len()
            ),
            Err(e) => eprintln!(
                "designer-api: topology probe failed ({e}); the gate retries per decide and \
                 falls back to the consume graph until it succeeds"
            ),
        }
        Some(Arc::new(move || {
            let token = match designer::dispatcher::resolve_token(&source) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!(
                        "designer-api: dispatcher token unavailable ({e}); soname-abi gate \
                         falls back to the consume-graph overlay stack for this decision"
                    );
                    return None;
                }
            };
            match designer::dispatcher::DispatcherClient::new(&socket, &token).layout() {
                Ok(view) => Some(view),
                Err(e) => {
                    eprintln!(
                        "designer-api: topology fetch failed ({e}); soname-abi gate falls back \
                         to the consume-graph overlay stack for this decision"
                    );
                    None
                }
            }
        }) as designer::http::TopologyFetch)
    });

    // Same per-call token re-read as the topology fetcher; a repo of `None`
    // resolves the floor designer's own scratch builds see.
    let floor_fetch: Option<designer::mcp::FloorFetch> = config.as_ref().map(|c| {
        let socket = c.dispatcher_socket.clone();
        let source = c.dispatcher_token.clone();
        let default_repo = c.scratch_stage_repo.clone();
        Arc::new(move |repo: Option<&str>| {
            let token = designer::dispatcher::resolve_token(&source).map_err(|e| e.to_string())?;
            designer::dispatcher::DispatcherClient::new(&socket, &token)
                .build_floor(Some(repo.unwrap_or(&default_repo)))
                .map_err(|e| e.to_string())
        }) as designer::mcp::FloorFetch
    });

    let registry_refresh: Option<designer::http::RegistryRefresh> =
        match (config.clone(), topology_fetch.clone()) {
            (Some(cfg), Some(fetch)) => Some(Arc::new(move || {
                let view = fetch()?;
                Some(designer::http::RegistryView::new(
                    cfg.registry_set_with(Some(&view)),
                    sibling_dir.as_deref(),
                ))
            })),
            _ => None,
        };

    let state = Arc::new(ApiState {
        gate_cache: Mutex::default(),
        malware_journal_dir,
        journal: Mutex::new(journal),
        verifier,
        registry: registry.clone(),
        pid_path: Some(dirs.pid_path.clone()),
        canonical_recipes_root,
        registry_set,
        scratch_stage_repo_root,
        stage_repo_roots,
        scratch_root,
        stage_repo,
        data_dirs: Some(dirs.clone()),
        topology_fetch,
        floor_fetch,
        registry_refresh,
        registry_cache: Mutex::default(),
        committer: {
            let git = config.as_ref().map(|c| c.git.clone()).unwrap_or_default();
            let (name, email) = git.committer();
            registry_git::Identity::new(name, email)
        },
    });

    // Under activation systemd owns the path and `socket` is only the
    // fallback bind target, so naming it here would be a lie.
    let via = if std::env::var_os("LISTEN_FDS").is_some() {
        "a systemd-passed socket".to_string()
    } else {
        socket.display().to_string()
    };
    eprintln!(
        "designer-api serve: listening on {via} (registry {})",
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
    designer-api serve
        Serve /designer/v1/* on a Unix socket. There are no options:
        every path is a compiled-in constant, per
        docs/design/deployment-layout.md. A positional data root or any
        flag is rejected.

        Under designer-api.socket systemd binds the socket and hands
        over the descriptor, which is how it carries
        SocketGroup=designer-client. Without the socket unit the service
        binds /run/dispatcher/designer-api.sock for itself, reachable by
        the dispatch user alone.

        The token verification key is <data-dir>/keys/auth.pub.hex,
        falling back to auth-dev.pub.hex.
    designer-api version

Endpoints (RBAC-gated; actor = token sub):
    viewer   GET closures, closures/{name}, proposals, proposals/{id},
             blocks, blocks/{id}, targets/{id}, attempts/{id},
             attempts/{id}/log, source-diff,
             closure-test-diff, proposal-gates, license-scans,
             attempts/{id}/diff, proposals/{id}/diff,
             closures/{name}/reclaimable,
             candidates/{closure}/{name}/files
             POST journal/query (read-only SQL), recipes/lint,
             recipes/format, recipes/complete
    curator  POST proposals/{id}/decide, blocks/{id}/resolve,
             test-verdicts/{id}/decide,
             closures/{name}/{create,pause,resume,abandon,reap,
             stage-mode,flush,revert-staged},
             targets/{id}/{retry,revert-accept,abandon,attach-upstream},
             candidates/{closure}/{name}/save, candidates/submit,
             recipes/redo, rust-plan,
             recipes/seed-from-url, license-scans/{id}/resolve
    public   GET healthz

See docs/design/rbac.md for the role/scope model.
";
