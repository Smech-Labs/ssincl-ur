//! `license-mcp` -- MCP server for per-file license detection.
//!
//! Talks to license-api over its unix socket and never opens the
//! journal, so the UID running an MCP session needs no access to
//! `/var/lib/dispatcher` and every decision it makes is attributed to
//! the verified token sub. Shared plumbing is in [`mcp_api_client`];
//! the tool -> endpoint table is in [`license_mcp::mcp_client`].

#![forbid(unsafe_code)]

use std::process::ExitCode;

/// Where license-api.socket binds. A compiled-in constant, per the
/// fixed-path contract in docs/design/deployment-layout.md.
const DEFAULT_SOCKET: &str = "/run/license-api/license-api.sock";
const TOKEN_NAME: &str = "license-token";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => mcp_api_client::cli::serve(
            args,
            &license_mcp::mcp_client::surface(),
            DEFAULT_SOCKET,
            TOKEN_NAME,
            USAGE,
        ),
        Some("version") | Some("--version") => {
            println!("license-mcp {}", version_stamp::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("license-mcp: unknown subcommand {other:?}\n\n{}", USAGE);
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "\
license-mcp -- MCP server for per-file license detection

Talks to license-api over its unix socket. It never opens the journal,
so this process needs no access to /var/lib/dispatcher; what it may do
is whatever its token's role allows, enforced server-side.

usage:
    license-mcp serve [--socket PATH] [--token-file PATH]
        --socket      license-api's unix socket
                      (default /run/license-api/license-api.sock)
        --token-file  file holding one PASETO token
                      (default $XDG_CONFIG_HOME/dispatch/license-token,
                      else ~/.config/dispatch/license-token)
    license-mcp version

An unreachable socket, a missing or empty token file, or a token the
server rejects is fatal at startup.

Roles (see docs/design/rbac.md):
    viewer    corpus_stats, pattern_list / pattern_inspect,
              unknown_group_list, blacklist_list, translation_list
    curator   viewer + pattern_promote / pattern_retire,
              resolve_unknown / exclude_unknown,
              blacklist_add / blacklist_retire,
              translation_add / translation_retire
    operator  scan  (a curator token does NOT satisfy operator; use
              operator or admin if this session needs to scan)

See docs/components/license-mcp.md for the design.
";
