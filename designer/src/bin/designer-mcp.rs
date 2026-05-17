//! `designer-mcp` -- read-mostly MCP server over the design journal.
//!
//! Implements the JSON-RPC 2.0 over stdio MCP transport. The actual
//! tool surface lives in [`designer::mcp`]; this binary is just the
//! CLI shim that opens the journal and hands it to `serve_stdio`.

use std::process::ExitCode;

use designer::{DataDirs, Journal, mcp};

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
    let ctx = mcp::Context::with_pidfile(&journal, dirs.pid_path.clone())
        .with_data_dirs(dirs.clone());
    if let Err(e) = mcp::serve_stdio(&ctx) {
        eprintln!("designer-mcp serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

usage:
    designer-mcp serve <data-dir>   start the JSON-RPC 2.0 MCP server on stdio
    designer-mcp version

Tools advertised today (read-only):
    closure_list             list every closure + per-state target counts
    target_inspect           inspect one target + its attempt ladder
    block_inspect            inspect one block + parent target snapshot

See docs/components/designer.md for the full planned surface.
";
