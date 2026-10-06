# mcp-api-client

**Layer:** Autobuilder (shared library)
**Status:** MVP; API not stable. See [`STATUS.toml`](../../mcp-api-client/STATUS.toml).

## Purpose

The client half of every `*-mcp` binary that answers out of a sibling
`*-api` over its unix socket instead of opening the component's journal.
An MCP session then holds one socket connection and a bearer token whose
role the server enforces ([`docs/design/rbac.md`](../design/rbac.md)),
never read-write access to the data root.

The crate owns the shared plumbing: the socket, the token, the
fail-closed startup probe, the JSON-RPC glue, path-segment encoding and
the `tools/list` filter. Each binary supplies only a `Surface`: its tool
list and its tool -> endpoint table.

## Position in architecture

- **Depends on:** `mcp-stdio` (framing, error codes, response builders),
  `uds-http` (the unix-socket HTTP client), `serde_json`.
- **Depended on by:** `designer` (`designer-mcp serve|call`, and the
  `designer` CLI's API path), `license-mcp` (`license-mcp serve`,
  `license-opinion`), `cve-mcp`, `malware-mcp`. The routing tables live
  in those crates, each with a test that walks every advertised tool
  through `route()` so a table cannot drift behind its surface.

## Public API surface

```rust
pub struct Surface {
    pub server_name: &'static str,
    pub server_version: &'static str,
    pub protocol_version: &'static str,
    pub tools_list: fn() -> Value,                 // full list
    pub unroutable: &'static [&'static str],       // hidden from tools/list
    pub route: fn(&str, &Value) -> Result<Call, RouteError>,
    pub custom: Option<Custom>,                    // tried before route
    pub probe: &'static str,                       // authenticated GET at startup
}
pub type Custom = fn(&ApiClient, &str, &Value) -> Option<Result<Value, String>>;

pub struct Call { pub method: &'static str, pub path: String, pub body: Option<Value> }
pub enum RouteError { Unknown, NoEndpoint, Arg(String) }

impl ApiClient {
    pub fn connect(socket: &Path, token: String, probe: &str) -> Result<ApiClient, String>;
    pub fn call(&self, c: &Call) -> Result<Value, String>;
}
pub fn serve_stdio(client: &ApiClient, s: &Surface) -> io::Result<()>;
pub fn run_tool(client, s, name, args) -> Option<Result<Value, String>>;  // None: unknown tool
pub fn tools_list(s: &Surface) -> Value;

// Route-building helpers:
pub fn req(args: &Value, key: &str) -> Result<String, RouteError>;  // required non-empty string
pub fn enc(s: &str) -> String;                                     // percent-encode one segment
pub fn query(args: &Value, keys: &[&str]) -> String;               // "?a=1&b=2" or ""
pub fn get(path: String) -> Result<Call, RouteError>;
pub fn post(path: String, args: &Value) -> Result<Call, RouteError>;

// cli module: the shared `<bin> serve` and `<bin> call` front ends.
pub fn cli::serve(args, surface, default_socket, token_name, usage) -> ExitCode;
pub fn cli::call(args, surface, default_socket, token_name, usage) -> ExitCode;
pub fn cli::default_token_file(name: &str) -> Option<PathBuf>;
pub fn cli::read_token(path: &Path) -> Result<String, String>;
```

`serve` takes `[--socket P] [--token-file P]` and no path naming a data
root. `call` takes the same flags, then `<tool> [key=string | key:=json]...`
(the httpie convention), runs one tool as the invoking user and prints
the result as JSON; a path argument such as `recipe_path` is therefore
read with the caller's permissions.

## Key invariants

- **Fail closed at startup.** `connect` issues the surface's `probe`
  with the token; anything but 200 is an error naming the socket (401:
  expired or minted from another key; 403: the server's reason). A bad
  token dies before the first tool call, not on every one.
- **Token file.** Default
  `$XDG_CONFIG_HOME/dispatch/<name>`, else `~/.config/dispatch/<name>`
  (an empty variable counts as unset); a token still under the old
  `ur/` or `urlinux/` dir is used with a warning. `read_token` refuses a
  file readable by group or others, and an empty one.
- **Routing.** `custom` (for tools a single `Call` cannot express, such
  as a chunked upload) is tried first, then `route`. `Unknown` is a
  JSON-RPC method-not-found; `NoEndpoint` and `Arg` are tool results
  with `isError: true`. Tools listed in `unroutable` are filtered out of
  `tools/list`.
- **No route injection.** `enc` escapes every byte outside
  `A-Z a-z 0-9 - _ . ~`, so an id carrying `/`, `?` or `%` cannot invent
  a path segment or query parameter. `query` renders strings, bools and
  numbers and drops empty strings, nulls and objects.
- **Responses.** A 2xx body must be JSON or the call is an error; a
  non-2xx reports the status and the body's `error` field (or the raw
  body). Requests time out after 30 s. Diagnostics go to stderr only;
  stdout carries JSON-RPC framing.

## Testing

Unit tests in `src/lib.rs` and `src/cli.rs`, a stub-socket harness in
`src/client_tests.rs` over `connect`, `call`, `handle_request` and
`serve`, and proptests that `enc` output is unreserved-only and round
trips. Per-component routing tests live with each consumer.
