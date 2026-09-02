//! `designer-mcp` -- read-mostly MCP server over the design journal.
//!
//! Implements the JSON-RPC 2.0 over stdio MCP transport. The tool
//! surface lives in [`designer::mcp`]; the routing that answers it out
//! of designer-api lives in [`designer::mcp_client`].
//!
//! This binary never opens the journal. It holds a socket and a token,
//! so the UID running an MCP session needs no access to
//! `/var/lib/dispatcher` at all, and every decision it makes is
//! attributed to the verified token sub rather than a field the caller
//! fills in. Authorization is the token's role, enforced server-side.

use std::path::PathBuf;
use std::process::ExitCode;

use designer::mcp_client::{self, ApiClient};

/// Where designer-api binds by default. A compiled-in constant, per
/// the fixed-path contract in docs/design/deployment-layout.md.
const DEFAULT_SOCKET: &str = "/var/lib/dispatcher/state/designer-api.sock";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("serve") => serve(args),
        Some("version") | Some("--version") => {
            println!("designer-mcp {}", version_stamp::VERSION);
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

struct Flags {
    socket: PathBuf,
    token_file: Option<PathBuf>,
}

fn parse_flags<I: Iterator<Item = String>>(mut args: I) -> Result<Flags, String> {
    let mut socket = PathBuf::from(DEFAULT_SOCKET);
    let mut token_file = None;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} requires a path argument"))
        };
        match arg.as_str() {
            "--socket" => socket = PathBuf::from(value("--socket")?),
            "--token-file" => token_file = Some(PathBuf::from(value("--token-file")?)),
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    Ok(Flags { socket, token_file })
}

fn default_token_file() -> Option<PathBuf> {
    let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    non_empty("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|c| c.join("urlinux").join("designer-token"))
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let flags = match parse_flags(args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("designer-mcp serve: {e}\n\n{}", USAGE);
            return ExitCode::from(2);
        }
    };
    let token_file = match flags.token_file.or_else(default_token_file) {
        Some(p) => p,
        None => {
            eprintln!(
                "designer-mcp serve: no --token-file and neither XDG_CONFIG_HOME \
                 nor HOME is set"
            );
            return ExitCode::FAILURE;
        }
    };
    let token = match std::fs::read_to_string(&token_file) {
        Ok(t) => t.trim().to_string(),
        Err(e) => {
            eprintln!(
                "designer-mcp serve: read token {}: {e}",
                token_file.display()
            );
            return ExitCode::FAILURE;
        }
    };
    if token.is_empty() {
        eprintln!(
            "designer-mcp serve: token file {} is empty",
            token_file.display()
        );
        return ExitCode::FAILURE;
    }
    // Fail closed. A session that cannot authenticate has nothing to
    // offer, and dying here makes a bad token obvious instead of
    // surfacing as every tool call failing later.
    let client = match ApiClient::connect(&flags.socket, token) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("designer-mcp serve: {e}");
            return ExitCode::FAILURE;
        }
    };
    // One stderr startup line so an interactive operator sees the
    // server is alive; stdout stays clean for JSON-RPC framing.
    eprintln!(
        "designer-mcp serve: ready (protocol {}, via {})",
        designer::mcp::PROTOCOL_VERSION,
        flags.socket.display()
    );
    if let Err(e) = mcp_client::serve_stdio(&client) {
        eprintln!("designer-mcp serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

Talks to designer-api over its unix socket. It never opens the journal,
so this process needs no access to /var/lib/dispatcher; what it may do
is whatever its token's role allows, enforced server-side.

usage:
    designer-mcp serve [--socket PATH] [--token-file PATH]
        --socket      designer-api's unix socket
                      (default /var/lib/dispatcher/state/designer-api.sock)
        --token-file  file holding one PASETO token
                      (default $XDG_CONFIG_HOME/urlinux/designer-token,
                      else ~/.config/urlinux/designer-token)
    designer-mcp version

An unreachable socket, a missing or empty token file, or a token the
server rejects is fatal at startup.

Roles (see docs/design/rbac.md):
    viewer   the *_list / *_inspect / journal_query reads
    curator  viewer + proposal_decide / block_resolve /
             suggestion_accept / suggestion_reject / rule_propose /
             curation_rule_* / closure_* / target_* / redo /
             candidate_submit / seed_attach_upstream / recipe_lint
    admin    curator + rule_promote / rule_graduate / rule_retire

Not available over designer-api: attempt_replay (needs a dispatcher
handle designer-api does not hold) and rust_plan (stages a recipe tree
on the caller's filesystem). Both are absent from tools/list.

See docs/components/designer.md for the full planned surface.
";
