//! `upstream-resolver-mcp` -- JSON-RPC 2.0 MCP server over stdio.
//!
//! The tool surface lives in [`upstream_resolver::core::Engine`]; this
//! binary is the CLI shim that wires a ureq fetcher + the on-disk key
//! cache into an Engine and hands it to `serve_stdio`.

use std::process::ExitCode;

use upstream_resolver::config::Config;
use upstream_resolver::core::Engine;
use upstream_resolver::layout::DataDirs;
use upstream_resolver::mcp;
use upstream_resolver::probe::UreqFetcher;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("upstream-resolver-mcp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("upstream-resolver-mcp: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn serve<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match args.next() {
        Some(d) => d,
        None => match deploy_env::resolve_data_dir(None, "") {
            Ok(r) => {
                eprintln!(
                    "upstream-resolver-mcp serve: data dir {} (from {})",
                    r.path.display(),
                    r.source
                );
                r.path.display().to_string()
            }
            Err(e) => {
                eprintln!("upstream-resolver-mcp serve: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let dirs = DataDirs::at(&data_dir);
    let cfg = match Config::read_or_default(&dirs.root.join("upstream-resolver.toml")) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("upstream-resolver-mcp serve: config: {e}");
            return ExitCode::FAILURE;
        }
    };
    let fetcher = UreqFetcher::new(&cfg);
    let engine = Engine::new(
        &fetcher,
        dirs.keys_cache.clone(),
        dirs.bootstrap_list.clone(),
        cfg,
    );

    eprintln!(
        "upstream-resolver-mcp serve: ready (protocol {})",
        mcp::PROTOCOL_VERSION
    );
    if let Err(e) = mcp::serve_stdio(&engine) {
        eprintln!("upstream-resolver-mcp serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
upstream-resolver-mcp -- MCP tool-provider for resolving missing upstream URLs

usage:
    upstream-resolver-mcp serve [<data-dir>]  start the JSON-RPC 2.0 MCP server on stdio
    upstream-resolver-mcp version

An omitted <data-dir> resolves from $URLINUX_DATA_ROOT or
~/.config/urlinux/deploy.env (the file the systemd units read).

<data-dir> is the workspace `data/` directory: the key cache lives at
<data-dir>/upstream-keys-cache/ and the bootstrap list at
<data-dir>/upstream-keys-bootstrap.list. Optional tunables in
<data-dir>/upstream-resolver.toml.

Tools advertised:
    suggest_urls  mirror-convention candidate URLs
    probe_url     existence + checksum/sig discovery
    sig_inspect   detached-signature issuer key id
    key_lookup    fingerprint -> armored key (cache / keyservers)

The queue (block_list) + the write (seed_attach_upstream) stay on
designer-mcp; this server only provides the mechanical helpers.
";
