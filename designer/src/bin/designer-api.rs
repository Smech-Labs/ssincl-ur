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
    uds_http::cli::api_main(
        "designer-api",
        version_stamp::VERSION,
        USAGE,
        std::env::args().skip(1),
        serve,
    )
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let uds_http::cli::ServeFlags {
        data_dir,
        socket: socket_override,
        verify_key_hex,
        verify_key_file,
    } = match uds_http::cli::parse_serve_flags("designer-api", USAGE, args) {
        Ok(f) => f,
        Err(code) => return code,
    };
    // The positional is the data ROOT; /designer is appended.
    let data_dir = match designer::cli::resolve_data_dir(data_dir) {
        Ok((dir, source)) => {
            eprintln!("designer-api serve: data dir {dir} (from {source})");
            dir
        }
        Err(e) => {
            eprintln!("designer-api serve: {e}");
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);

    // The verification key (public counterpart of the auth seed
    // dispatch-web mints tokens from). Precedence: explicit hex, then
    // an explicit key file, then the conventional keys under
    // <data-dir>/keys (prod before dev). Note the keys often live in
    // the dispatcher tree (data/keys), not the designer subtree, so
    // deployments pass --auth-verify-key-file. No key means no
    // authenticated writes are possible, so refuse to start.
    let verify_key_hex = match dispatch_token::keyfile::resolve_verify_key(
        Path::new(&data_dir),
        verify_key_hex,
        verify_key_file.as_deref(),
    ) {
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

    let config = Config::read(&dirs.config_path).ok();
    let registry_set = config.as_ref().map(|c| c.registry_set()).unwrap_or_default();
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
            dirs.root.parent().map(|d| d.join("repo").join(name))
        });
    // The dispatcher publishes per-job scratch builds to the `scratch`
    // sibling of the stage repo (repo/scratch next to repo/stage-dev).
    let scratch_root = scratch_stage_repo_root
        .as_deref()
        .and_then(|p| p.parent())
        .map(|p| p.join("scratch"));
    // Per-registry stage repo roots for the review-diff baseline: each
    // registry's declared stage repo lives beside the default one
    // (repo/Base, repo/Common, ...). Without this a common proposal's
    // baseline is read from the default (base) stage repo. Empty for a
    // single-registry instance -- the diff falls back to
    // `scratch_stage_repo_root`.
    let stage_repo_roots: Vec<(String, PathBuf)> = scratch_stage_repo_root
        .as_deref()
        .and_then(|p| p.parent())
        .map(|repo_dir| {
            registry_set
                .roots()
                .filter_map(|(name, _)| {
                    registry_set
                        .stage_repo_for(Some(name))
                        .map(|sr| (name.to_string(), repo_dir.join(sr)))
                })
                .collect()
        })
        .unwrap_or_default();

    // Malware journal for the fourth ingest criterion's promotion gate.
    // Explicit config wins; otherwise fall back to the deploy-env
    // <data-root>/malware when that directory exists. Resolving here --
    // at a binary's startup, where config is already loaded -- is the
    // whole point: doing it inside the gate made library code read the
    // real data root, and designer's own tests then wrote to it.
    let malware_journal_dir = config
        .as_ref()
        .and_then(|c| c.malware_journal_dir.clone())
        .and_then(|d| designer::malware_scan::resolve_journal_dir(Some(&d)))
        .or_else(designer::malware_scan::resolve_from_deploy_env);
    match &malware_journal_dir {
        Some(d) => eprintln!("designer-api: malware gate active against {}", d.display()),
        None => eprintln!("designer-api: malware gate inactive (no journal directory)"),
    }

    // Socket: explicit override, else the canonical
    // <root>/state/designer-api.sock from the resolved data root
    // (URLINUX_DATA_ROOT / deploy.env), so it lands where dispatch-web
    // connects regardless of whether <data-dir> was passed as the explicit
    // designer subtree. Only with no data root at all does it fall back under
    // the designer dir.
    let socket = socket_override
        .map(PathBuf::from)
        .or_else(|| deploy_env::data_root().ok().flatten().map(|r| r.layout().socket("designer-api")))
        .unwrap_or_else(|| dirs.root.join("state/designer-api.sock"));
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

    let state = Arc::new(ApiState {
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
    designer-api serve [<data-root>] [--socket PATH]
                                  [--auth-verify-key-hex HEX | --auth-verify-key-file PATH]
        Serve /designer/v1/* on a Unix socket (default
        <root>/state/designer-api.sock from the resolved data root;
        <data-dir>/state/designer-api.sock only when no data root is set).
        The verification key is
        resolved as: --auth-verify-key-hex, else --auth-verify-key-file,
        else <data-dir>/keys/auth.pub.hex, else auth-dev.pub.hex. Note
        the journal + config come from <data-dir>, but the socket and
        keys often belong to the dispatcher tree -- pass --socket and
        --auth-verify-key-file when they differ (see
        systemd/designer-api.service).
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
