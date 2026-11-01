//! `designer-api` -- HTTP approval surface over the design journal.
//!
//! Serves the RBAC-gated `/designer/v1/*` decision endpoints on a
//! Unix socket, fronted by dispatch-web for the web approval SPA.
//! Verification + authorization come from the shared dispatch-token
//! crate; the actor on every decision is the verified token `sub`.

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
    // The topology is the only registry authority; unreachable leaves this empty and approve refuses.
    let registry_view = designer::http::RegistryView::new(
        config
            .as_ref()
            .map(|c| {
                let topology = designer::dispatcher::resolve_token(&c.dispatcher_token)
                    .ok()
                    .and_then(|t| {
                        designer::dispatcher::DispatcherClient::new(&c.dispatcher_socket, &t)
                            .layout()
                            .ok()
                    });
                c.registry_set_with(topology.as_ref())
            })
            .unwrap_or_default(),
    );
    let scratch_root = Some(layout.scratch_repos()).filter(|p| p.is_dir());

    // Resolved at the edge: resolving inside the gate let library tests write the real data root.
    let malware_journal_dir = designer::malware_scan::resolve_journal_dir_at_edge(
        config.as_ref().and_then(|c| c.malware_journal_dir.as_deref()),
        &layout,
    );
    match &malware_journal_dir {
        Some(d) => eprintln!("designer-api: malware gate active against {}", d.display()),
        None => eprintln!("designer-api: malware gate inactive (no journal directory)"),
    }
    let cve_journal = designer::cve_gate::resolve_journal_at_edge();
    match &cve_journal {
        Some(p) => eprintln!("designer-api: CVE gate active against {}", p.display()),
        None => eprintln!("designer-api: CVE gate inactive (no journal)"),
    }

    let socket = layout.client_socket("designer-api");
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // Fetched per decide so a floor-chain edit needs no restart; the startup probe only logs.
    let topology_fetch: Option<designer::http::TopologyFetch> = config.as_ref().and_then(|c| {
        // Probe only: the fetcher re-reads the token, which is re-minted out of band.
        let token = match designer::dispatcher::resolve_token(&c.dispatcher_token) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "designer-api: dispatcher token unavailable ({e}); soname-abi gate \
                     sees only the target registry, no floor chain"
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
                 sees only the target registry until it succeeds"
            ),
        }
        Some(Arc::new(move || {
            let token = match designer::dispatcher::resolve_token(&source) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!(
                        "designer-api: dispatcher token unavailable ({e}); soname-abi gate \
                         sees only the target registry for this decision"
                    );
                    return None;
                }
            };
            match designer::dispatcher::DispatcherClient::new(&socket, &token).layout() {
                Ok(view) => Some(view),
                Err(e) => {
                    eprintln!(
                        "designer-api: topology fetch failed ({e}); soname-abi gate sees only \
                         the target registry for this decision"
                    );
                    None
                }
            }
        }) as designer::http::TopologyFetch)
    });

    // `None` is the floor an unscoped scratch build sees: the default registry's publish repo.
    let floor_fetch: Option<designer::mcp::FloorFetch> = config.as_ref().map(|c| {
        let cfg = c.clone();
        Arc::new(move |repo: Option<&str>| {
            let token =
                designer::dispatcher::resolve_token(&cfg.dispatcher_token).map_err(|e| e.to_string())?;
            let client = designer::dispatcher::DispatcherClient::new(&cfg.dispatcher_socket, &token);
            let default_repo = match repo {
                Some(_) => None,
                None => client
                    .layout()
                    .ok()
                    .and_then(|v| cfg.registry_set_with(Some(&v)).stage_repo_for(None).map(str::to_string)),
            };
            client
                .build_floor(repo.or(default_repo.as_deref()))
                .map_err(|e| e.to_string())
        }) as designer::mcp::FloorFetch
    });

    let registry_refresh: Option<designer::http::RegistryRefresh> =
        match (config.clone(), topology_fetch.clone()) {
            (Some(cfg), Some(fetch)) => Some(Arc::new(move || {
                let view = fetch()?;
                Some(designer::http::RegistryView::new(cfg.registry_set_with(Some(&view))))
            })),
            _ => None,
        };

    let compositions: Option<Arc<dyn designer::closure_images::ComposeService>> =
        config.as_ref().map(|c| {
            Arc::new(designer::closure_images::LiveDispatcher {
                socket: c.dispatcher_socket.clone(),
                token: c.dispatcher_token.clone(),
            }) as Arc<dyn designer::closure_images::ComposeService>
        });

    let state = Arc::new(ApiState {
        gate_cache: Mutex::default(),
        malware_journal_dir,
        cve_journal,
        journal: Mutex::new(journal),
        verifier,
        pid_path: Some(dirs.pid_path.clone()),
        scratch_root,
        data_dirs: Some(dirs.clone()),
        topology_fetch,
        floor_fetch,
        registry_view: registry_view.clone(),
        registry_refresh,
        registry_cache: Mutex::default(),
        compositions,
        closure_images_url: config.as_ref().and_then(|c| c.closure_images_url.clone()),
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
        "designer-api serve: listening on {via} (registries [{}], default {})",
        registry_view.registry_set.roots().map(|(n, _)| n).collect::<Vec<_>>().join(", "),
        registry_view.registry.as_deref().unwrap_or("<none>")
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
        binds /run/designer-api/designer-api.sock for itself, with a mode
        set by its own umask.

        The token verification key is <data-dir>/keys/auth.pub.hex,
        falling back to auth-dev.pub.hex.
    designer-api version

Endpoints (RBAC-gated; actor = token sub, never a body field):
    viewer     GET closures, closures/{name}, closures/{name}/reclaimable,
               closures/{name}/rustlib-drift, closures/{name}/images,
               closures/{name}/images/{composition}/{build},
               compositions, compositions/{name},
               runs/{run_id}/compose-log, proposals, proposals/{id},
               proposals/{id}/diff, proposal-gates, blocks, blocks/{id},
               targets/{id}, attempts/{id}, attempts/{id}/log,
               attempts/{id}/payload, attempts/{id}/repro,
               attempts/{id}/diff, source-diff, closure-test-diff,
               build-floor, license-scans,
               candidates/{closure}/{name}/files
               POST journal/query (read-only SQL), recipes/lint,
               recipes/format, recipes/complete
    submitter  viewer + POST closures/{name}/create, rust-plan, and
               inside closures its sub created:
               closures/{name}/{pause,resume,reap,compose,images/gc},
               closures/{name}/abandon (not force), recipes/redo,
               recipes/seed-from-url, candidates/submit,
               candidates/{closure}/{name}/save,
               targets/{id}/{retry,attach-upstream}, targets/retry,
               blocks/{id}/resolve (not abandon),
               proposals/{id}/decide (withdraw only)
    curator    submitter in any closure + POST proposals/{id}/decide,
               blocks/{id}/resolve, closures/{name}/abandon (force),
               closures/{name}/{stage-mode,flush,revert-staged},
               targets/{id}/{abandon,revert-accept}, targets/abandon,
               test-verdicts/{id}/decide, license-scans/{id}/resolve
    admin      curator
    public     GET healthz

See docs/design/rbac.md for the role/scope model.
";
