//! `designer-mcp` -- read-mostly MCP server over the design journal.
//!
//! Talks to designer-api over its unix socket and never opens the
//! journal, so the UID running an MCP session needs no access to
//! `/var/lib/dispatcher` and every decision it makes is attributed to
//! the verified token sub. The shared plumbing is in
//! [`mcp_api_client`]; the tool -> endpoint table is
//! `designer::mcp::tools` (`designer::mcp_client::route` reads it).

use std::process::ExitCode;

/// Where designer-api.socket binds. A compiled-in constant, per the
/// fixed-path contract in docs/design/deployment-layout.md.
const DEFAULT_SOCKET: &str = "/run/designer-api/designer-api.sock";
const TOKEN_NAME: &str = "designer-token";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => mcp_api_client::cli::serve(
            args,
            &designer::mcp_client::surface(),
            DEFAULT_SOCKET,
            TOKEN_NAME,
            USAGE,
        ),
        Some("call") => mcp_api_client::cli::call(
            args,
            &designer::mcp_client::surface(),
            DEFAULT_SOCKET,
            TOKEN_NAME,
            USAGE,
        ),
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

const USAGE: &str = "\
designer-mcp -- read-mostly MCP server over the design journal

Talks to designer-api over its unix socket. It never opens the journal,
so this process needs no access to /var/lib/dispatcher; what it may do
is whatever its token's role allows, enforced server-side.

usage:
    designer-mcp serve [--socket PATH] [--token-file PATH]
        --socket      designer-api's unix socket
                      (default /run/designer-api/designer-api.sock)
        --token-file  file holding one PASETO token
                      (default $XDG_CONFIG_HOME/dispatch/designer-token,
                      else ~/.config/dispatch/designer-token)
    designer-mcp call [--socket PATH] [--token-file PATH] TOOL [KEY=STRING | KEY:=JSON]...
                      one tool call from a shell, printed as JSON. Path
                      arguments are read as the caller, so
                        designer-mcp call candidate_submit closure=c name=hello \\
                            recipe_path=~/recipes/hello
                      files a recipe from a home directory designer-api
                      cannot see.
    designer-mcp version

An unreachable socket, a missing or empty token file, or a token the
server rejects is fatal at startup.

Roles (see docs/design/rbac.md):
    viewer     the *_list / *_inspect / journal_query reads, recipe_lint
    submitter  viewer + closure_create / rust_plan, and
               inside closures its sub created: candidate_submit / redo /
               closure_pause / closure_resume / closure_reap /
               closure_abandon (not force) / target_retry /
               seed_attach_upstream / block_resolve (not abandon) /
               proposal_decide withdraw
    curator    submitter in any closure + proposal_decide /
               closure flush and stage mode / target_abandon /
               target_revert_accept
    admin      curator

Not available over designer-api: attempt_replay (needs a dispatcher
handle designer-api does not hold). Absent from tools/list.

rust_plan runs `cargo metadata` here, as the caller, under pkg-sandbox,
and sends designer-api the result: app_dir names a tree on this
machine, or app_url + app_sha256 with no app_dir has designer-mcp
fetch, verify and unpack the release tarball under
$XDG_CACHE_HOME/designer-mcp (app_subdir picks a workspace member,
app_lock replaces the workspace's Cargo.lock). designer-api never
runs cargo.

See docs/components/designer.md for the full planned surface.
";
