//! `designer-mcp` -- read-mostly MCP server over the design journal.
//!
//! Implements the JSON-RPC 2.0 over stdio MCP transport. The actual
//! tool surface lives in [`designer::mcp`]; this binary is just the
//! CLI shim that opens the journal and hands it to `serve_stdio`.

use std::path::PathBuf;
use std::process::ExitCode;

use designer::{Config, DataDirs, DispatcherClient, Journal, mcp};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("designer-mcp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("designer-mcp: unknown subcommand {other:?}\n\n{}", USAGE);
            ExitCode::from(2)
        }
    }
}

fn serve<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    // The argument is the data ROOT; /designer is appended.
    let data_dir = match designer::cli::resolve_data_dir(args.next()) {
        Ok((dir, source)) => {
            eprintln!("designer-mcp serve: data dir {dir} (from {source})");
            dir
        }
        Err(e) => {
            eprintln!("designer-mcp serve: {e}");
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer-mcp serve: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    // One stderr startup line so an interactive operator sees the
    // server is alive; stdout stays clean for JSON-RPC framing.
    eprintln!(
        "designer-mcp serve: ready (protocol {})",
        mcp::PROTOCOL_VERSION
    );
    // Best-effort: bring target rows back in sync with the
    // canonical registry.toml before serving any queries. Catches
    // targets stuck at `proposed` from operator hand-edits or the
    // (now-removed) TUI approve-fallback path. Failure logs and
    // continues; reconcile is idempotent at the next start.
    let cfg = Config::read(&dirs.config_path).ok();
    let registry_set = cfg.as_ref().map(|c| c.registry_set()).unwrap_or_default();
    // Default registry's root: the baseline the read-only redo / diff
    // tools resolve against. In a single-registry instance this is
    // `canonical_recipes_root`; in a multi-registry one it's the
    // default registry. Per-closure routing for approve uses the full
    // `registry_set` threaded into Context below.
    let canonical_root = registry_set.root_for(None).map(|p| p.to_path_buf());
    let stage_root = cfg
        .as_ref()
        .and_then(|c| c.scratch_stage_repo_root.clone())
        .map(PathBuf::from);
    // Dispatcher per-job scratch builds publish to the `scratch` sibling
    // of the stage repo (repo/scratch next to repo/stage-dev).
    let scratch_root = stage_root
        .as_deref()
        .and_then(|p| p.parent())
        .map(|p| p.join("scratch"));
    // Per-registry stage repo roots for the inspect diff's baseline: each
    // registry's declared stage repo lives beside the default one
    // (repo/Base, repo/Common, ...). Empty for a single-registry instance.
    let stage_repo_roots: Vec<(String, PathBuf)> = stage_root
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
    designer::reconcile_and_log(&journal, &registry_set, "designer-mcp serve");
    let mut ctx = mcp::Context::with_pidfile(&journal, dirs.pid_path.clone())
        .with_data_dirs(dirs.clone())
        .with_registry_set(registry_set)
        .with_stage_repo_roots(stage_repo_roots);
    // Thread the canonical root into Context so the
    // proposal_decide approve path can run the full promote
    // ceremony. Absent root -> approve via MCP refuses with a
    // clear error, matching the TUI.
    if let Some(root) = canonical_root {
        ctx = ctx.with_canonical_root(root);
    }
    if let Some(root) = stage_root {
        ctx = ctx.with_stage_root(root);
    }
    if let Some(root) = scratch_root {
        ctx = ctx.with_scratch_root(root);
    }
    // Optional dispatcher: present iff config.toml + token are
    // readable and the socket is bindable. Failure here is logged
    // to stderr and attempt_replay surfaces a clean tool error;
    // the rest of the MCP surface stays usable.
    match try_open_dispatcher(&dirs) {
        Ok(dctx) => {
            ctx = ctx.with_dispatcher(dctx);
        }
        Err(e) => {
            eprintln!(
                "designer-mcp serve: dispatcher unavailable ({e}); attempt_replay disabled"
            );
        }
    }
    if let Err(e) = mcp::serve_stdio(&ctx) {
        eprintln!("designer-mcp serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn try_open_dispatcher(dirs: &DataDirs) -> Result<mcp::DispatcherCtx, String> {
    let cfg = Config::read(&dirs.config_path).map_err(|e| format!("read config: {e}"))?;
    let socket = PathBuf::from(&cfg.dispatcher_socket);
    let client = DispatcherClient::from_token_source(socket, &cfg.dispatcher_token)
        .map_err(|e| format!("token: {e}"))?;
    Ok(mcp::DispatcherCtx {
        client,
        stage_repo: cfg.scratch_stage_repo,
    })
}

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

usage:
    designer-mcp serve [<data-root>]   start the JSON-RPC 2.0 MCP server on stdio
                                    (<data-root> is the data root; designer uses
                                    <root>/designer. Omit to resolve from
                                    $URLINUX_DATA_ROOT / deploy.env.)
    designer-mcp version

Tools advertised today:
    read    closure_list / closure_status / target_inspect /
            attempt_inspect / attempt_log_tail /
            proposal_list / proposal_inspect /
            block_list / block_inspect /
            suggestion_list / rule_list / rule_inspect
    decide  proposal_decide / block_resolve /
            suggestion_accept / suggestion_reject
    control closure_pause / closure_resume / closure_abandon /
            target_abandon / target_retry / redo /
            rule_promote / rule_retire /
            attempt_replay  (requires a configured dispatcher)
    audit   journal_query

See docs/components/designer.md for the full planned surface.
";
