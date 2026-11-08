# mcp-stdio

**Layer:** Foundational utility
**Sizing:** XS (~2 days)
**Status:** Implemented (extracted 2026-06-06; all three consumers migrated)

## Purpose

The JSON-RPC 2.0 line-delimited stdio transport shared by every MCP
server binary in the workspace. Owns the envelope and the loop;
knows nothing about tools, schemas, or journals. Before this crate,
designer, license-mcp, and upstream-resolver each carried a
verbatim copy of the same ~100-line transport (see
[`design/foundations.md`](../design/foundations.md)).

## Public API surface

```rust
/// Standard JSON-RPC 2.0 error codes.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;

/// The one MCP protocol revision every server reports in its
/// `initialize` result and `Client::initialize` requests.
pub const PROTOCOL_VERSION: &str = "2025-03-26";

/// One parsed request: method name + params + id (None for
/// notifications, which get no response).
pub struct Request { pub method: String, pub params: serde_json::Value, pub id: Option<serde_json::Value> }

/// Envelope builders. `success` wraps a result value; `error`
/// wraps code + message.
pub fn success_response(id: &serde_json::Value, result: serde_json::Value) -> String;
pub fn error_response(id: Option<&serde_json::Value>, code: i64, message: &str) -> String;

/// Read lines from `input`, parse each as a Request, hand it to
/// `handle`, write the returned response line (if any) to `output`.
/// Malformed JSON -> PARSE_ERROR; a batch, a non-object or an id with
/// no method -> INVALID_REQUEST; a line over 16 MiB is discarded to its
/// newline. The loop ends at EOF.
pub fn serve<R: BufRead, W: Write>(
    input: R,
    output: W,
    handle: impl FnMut(Request) -> Option<String>,
) -> std::io::Result<()>;

/// Convenience: serve(stdin.lock(), stdout.lock(), handle).
pub fn serve_stdio(handle: impl FnMut(Request) -> Option<String>) -> std::io::Result<()>;

/// Client side. `request` skips server notifications while it waits for
/// the matching id; `initialize` does the MCP handshake; `tool_call`
/// unwraps a `tools/call` result's text content (isError -> Tool).
pub struct Client<R, W>;
impl<R: BufRead, W: Write> Client<R, W> {
    pub fn new(reader: R, writer: W) -> Self;
    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, ClientError>;
    pub fn notify(&mut self, method: &str, params: Value) -> Result<(), ClientError>;
    pub fn initialize(&mut self, name: &str, version: &str) -> Result<Value, ClientError>;
    pub fn tool_call(&mut self, tool: &str, arguments: Value) -> Result<Value, ClientError>;
}
pub enum ClientError { Io, Eof, Parse, Rpc { code, message }, Tool { message }, Protocol }

/// A spawned server over its stdio. Drop closes stdin and
/// reaps the child, killing it if it has not exited 10s after EOF.
/// `spawn_with_deadline` also kills a server still running `deadline`
/// after spawn, so a wedged one fails the pending request (EOF) instead
/// of blocking it; `timed_out()` says which happened.
pub struct SpawnedClient;
impl SpawnedClient {
    pub fn spawn(cmd: &mut Command) -> std::io::Result<Self>;
    pub fn spawn_with_deadline(cmd: &mut Command, deadline: Duration) -> std::io::Result<Self>;
    pub fn client(&mut self) -> &mut Client<..>;
    pub fn timed_out(&self) -> bool;
}
```

## Consumers

Servers: designer (designer-mcp), license-mcp, upstream-resolver.
Each keeps its own method dispatch and tool semantics; only the
transport + envelope move here. Clients: upstream-watcher
and bump-watcher, both through `SpawnedClient` with a deadline.

## Constraints

- External deps: serde, serde_json. Nothing else, ever.
- No async. MCP stdio is line-at-a-time by construction.
- ASCII-only output; error messages are plain strings.

## Testing

Unit tests over an in-memory reader/writer pair: well-formed
request/response round-trip, notification (no id -> no response),
parse error -> -32700 with null id, handler returning None,
EOF termination, the line cap, batch and non-object refusal. Client:
request/notification interleaving, every `ClientError` variant,
`SpawnedClient` EOF shutdown, kill at the exit grace and at a deadline.
A fuzz harness for the line parser is tracked separately.
