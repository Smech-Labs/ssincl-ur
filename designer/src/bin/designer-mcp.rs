//! `designer-mcp` -- read-mostly MCP server over the design journal.
//!
//! Scaffold scope: `designer-mcp version` works, `designer-mcp serve`
//! prints "not implemented" and exits non-zero. The actual MCP tool
//! surface lands in the implementing phase.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("serve") => {
            eprintln!(
                "designer-mcp serve: NOT IMPLEMENTED in the scaffold phase.\n\
                 See docs/components/designer.md for the MCP tool surface.\n\
                 Crate phase: scaffolded; next phase = implementing."
            );
            ExitCode::from(2)
        }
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

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

usage:
    designer-mcp serve <data-dir>   start the MCP server (NOT IMPLEMENTED in scaffold)
    designer-mcp version

The MCP surface (read/decide/control/audit) is documented in
docs/components/designer.md.
";
