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
    let data_dir = match args.next() {
        Some(d) => d,
        None => {
            eprintln!("designer-mcp serve: missing <data-dir> argument");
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
    let mut ctx = mcp::Context::with_pidfile(&journal, dirs.pid_path.clone())
        .with_data_dirs(dirs.clone());
    // One config read; reused for dispatcher + upstream_trust.
    // Missing / unparseable config is non-fatal -- dispatcher
    // and verify='gpg' both surface as clean tool errors when
    // the relevant section is absent, but the rest of the MCP
    // surface stays usable.
    let cfg_result = Config::read(&dirs.config_path);
    match cfg_result.as_ref() {
        Ok(cfg) => {
            if let Some(trust) = cfg.upstream_trust.clone() {
                ctx = ctx.with_upstream_trust(trust);
            }
        }
        Err(e) => {
            eprintln!(
                "designer-mcp serve: config unreadable ({e}); verify='gpg' disabled"
            );
        }
    }
    // Optional dispatcher: present iff token is readable + socket
    // is bindable.
    match try_open_dispatcher(&cfg_result) {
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

fn try_open_dispatcher(
    cfg_result: &Result<Config, designer::Error>,
) -> Result<mcp::DispatcherCtx, String> {
    let cfg = cfg_result
        .as_ref()
        .map_err(|e| format!("read config: {e}"))?;
    let socket = PathBuf::from(&cfg.dispatcher_socket);
    let client = DispatcherClient::from_token_source(socket, &cfg.dispatcher_token)
        .map_err(|e| format!("token: {e}"))?;
    Ok(mcp::DispatcherCtx {
        client,
        stage_repo: cfg.scratch_stage_repo.clone(),
    })
}

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

usage:
    designer-mcp serve <data-dir>   start the JSON-RPC 2.0 MCP server on stdio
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
            target_abandon / target_retry /
            rule_promote / rule_retire /
            attempt_replay  (requires a configured dispatcher)
    audit   journal_query

See docs/components/designer.md for the full planned surface.
";
