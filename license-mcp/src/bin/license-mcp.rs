//! license-mcp binary -- MCP server entry point.
//!
//! Today's surface:
//!
//!   license-mcp serve                 start the MCP server reading
//!                                line-delimited JSON-RPC from stdin,
//!                                writing to stdout. The journal lives
//!                                at /var/lib/dispatcher/license/journal.sqlite.
//!   license-mcp version            print version + exit
//!   license-mcp help               print usage + exit
//!
//! See docs/components/license-mcp.md for the architecture and
//! license_mcp::mcp module docs for the wire protocol details.

use std::process::ExitCode;

use license_mcp::{Journal, builtin_store, mcp};

const USAGE: &str = "\
license-mcp -- MCP server for per-file license detection

usage:
    license-mcp serve    start the MCP server reading JSON-RPC from stdin,
                         writing to stdout. The journal lives at
                         /var/lib/dispatcher/license/journal.sqlite (created
                         if absent). Paths are fixed by the deployment layout.
    license-mcp version  print version + exit
    license-mcp help     print this message

See docs/components/license-mcp.md for the design.
";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("version") => {
            println!("license-mcp {}", license_mcp::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("serve") => serve(args),
        Some(other) => {
            eprintln!("license-mcp: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let flags = match uds_http::cli::parse_serve_flags("license-mcp", USAGE, args) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let data_dir = flags.layout().component("license");

    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!(
            "license-mcp serve: create {}: {e}",
            data_dir.display()
        );
        return ExitCode::FAILURE;
    }

    let journal_path = data_dir.join("journal.sqlite");
    let journal = match Journal::open_or_init(&journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "license-mcp serve: open journal {}: {e}",
                journal_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    // Same tier-2 store license-api serves: bundled corpus plus the
    // on-disk SPDX reference texts from `make license-corpus`. Without
    // this the MCP surface understates tier-2 vs the HTTP scans.
    let mut store = builtin_store();
    let loaded = store.extend_from_reference_dir(&data_dir.join("reference"));
    if loaded > 0 {
        eprintln!("license-mcp serve: loaded {loaded} SPDX reference texts");
    }
    let ctx = mcp::Context::new(&journal).with_builtin_store(store);
    match mcp::serve_stdio(&ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("license-mcp serve: {e}");
            ExitCode::FAILURE
        }
    }
}
