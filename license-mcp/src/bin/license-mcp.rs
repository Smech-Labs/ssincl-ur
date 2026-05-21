//! license-mcp binary -- MCP server entry point.
//!
//! Scaffold. The real server (JSON-RPC over stdio, tool surface
//! defined in `docs/components/license-mcp.md`) lands in the
//! next implementation slice. Today the binary parses argv and
//! reports its version so a packaging/install test can confirm
//! the executable was built.

use std::process::ExitCode;

const USAGE: &str = "\
license-mcp -- MCP server for per-file license detection

usage:
    license-mcp serve   <data-dir>   start the MCP server reading
                                     JSON-RPC from stdin, writing
                                     to stdout. The corpus journal
                                     lives at <data-dir>/journal.sqlite.
                                     (not implemented yet)
    license-mcp version              print version + exit
    license-mcp help                 print this message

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
        Some("serve") => {
            eprintln!(
                "license-mcp serve: not implemented in scaffold. \
                 See docs/components/license-mcp.md for the MVP \
                 acceptance gates."
            );
            ExitCode::from(2)
        }
        Some(other) => {
            eprintln!("license-mcp: unknown subcommand {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
