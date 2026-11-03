# uds-http

**Layer:** Foundational utility
**Sizing:** S (~1w)
**Status:** Implemented (extracted 2026-06-06). All consumers below are migrated; socket activation since 2026-09-01; 2026-09-26 review worked 2026-09-27; serves its own requests since 0.0.117, when tiny_http left the workspace.

## Purpose

Synchronous HTTP/1.1 over Unix domain sockets, both directions, for
the operator-plane services (dispatcher API, designer-api,
license-api, cve-api, malware-api, upstream-resolver). Before this
crate, the client framing (status line, headers, Content-Length and
chunked decode) existed in designer and dispatch-cli, and the
4-worker serve harness existed in designer-api,
license-api, and upstream-resolver (see
[`design/foundations.md`](../design/foundations.md)).

## Public API surface

```rust
/// Client: one request over a fresh UDS connection. No keep-alive,
/// no compression.
pub struct Client { /* socket path, timeout, max_body */ }
impl Client {
    pub fn new(socket: &Path) -> Client;
    /// Read and write timeout (default 30 s). In `request` a timeout
    /// is an error; in `sse` it ends the stream (idle cutoff).
    pub fn timeout(self, d: Duration) -> Client;
    /// Body cap: responses larger than this fail closed with
    /// Error::BodyTooLarge before allocation (default 64 MiB). In
    /// `sse` it also caps one line and one event.
    pub fn max_body(self, bytes: usize) -> Client;
    pub fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>)
        -> Result<Response, Error>;
    /// Streaming GET for SSE: yields each event's joined `data:`
    /// payload. A non-2xx status is Error::Status.
    pub fn sse(&self, path: &str, headers: &[(&str, &str)], on_event: impl FnMut(&str) -> ControlFlow<()>)
        -> Result<(), Error>;
}
/// Header names are lowercased; `header()` returns the first match.
pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
pub const DEFAULT_MAX_BODY: usize;      // 64 MiB
pub const DEFAULT_TIMEOUT: Duration;    // 30 s

/// Server: N-worker accept loop, one request per connection, with
/// per-request panic isolation (a handler panic returns 500 and the
/// worker survives). Request heads are parsed with `httparse`; this
/// crate frames bodies itself and owns the `httparse` dependency.
pub fn serve_unix(
    socket: &Path,
    workers: usize,
    handle: impl Fn(&mut Request<'_>) -> HttpResponse + Send + Sync + 'static,
) -> Result<ServerHandle, Error>;
pub struct HttpResponse { pub status: u16, pub content_type: String, pub body: Vec<u8> }

/// What a handler receives. Header names keep their wire case;
/// `header()` matches case-insensitively and returns the first.
pub struct Request<'a>;
impl<'a> Request<'a> {
    /// One head, then the body it frames. `Ok(None)` is a clean close
    /// before any byte. For a harness that wants this parser instead
    /// of its own; `serve_unix` takes the same path.
    pub fn read_from(reader: &'a mut dyn BufRead)
        -> Result<Option<Request<'a>>, Error>;
}
impl Request<'_> {
    pub fn method(&self) -> &str;
    pub fn url(&self) -> &str;
    pub fn header(&self, name: &str) -> Option<&str>;
    pub fn headers(&self) -> &[(String, String)];
    /// The body, framed by Content-Length or chunked decode.
    pub fn as_reader(&mut self) -> &mut dyn Read;
}
pub const MAX_HEAD: usize;              // 16 KiB
pub const MAX_BODY: u64;                // 64 MiB

/// `join` blocks until the workers exit; `shutdown` unblocks them
/// and joins.
pub struct ServerHandle;

/// Request-side helpers the `*-api` handlers share (see Request
/// helpers). Each api keeps its own response type and maps a Refusal
/// onto it.
pub struct Refusal { pub status: u16, pub message: String }
pub const MISSING_AUTHORIZATION: &str;  // "missing Authorization header"
pub const MAX_REQUEST_BODY: u64;        // 1 MiB
pub fn guard<C, E: Display>(
    auth_header: Option<&str>,
    verify: impl FnOnce(&str) -> Result<C, E>,
    permit: impl FnOnce(&C) -> Result<(), String>,
) -> Result<C, Refusal>;
pub fn authorization(request: &Request<'_>) -> Option<String>;
pub fn read_body(reader: impl Read, cap: u64) -> Result<String, Refusal>;
pub fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str>;
pub fn query_param_decoded(query: &str, key: &str) -> Option<String>;
pub fn pct_decode(raw: &str) -> Option<String>;
pub fn pct_decode_bytes(raw: &str) -> Vec<u8>;

/// The listening socket systemd passed, if any (see Activation).
pub fn listener_from_env() -> Result<Option<UnixListener>, Error>;

/// `*-api` binary harness.
pub mod cli {
    /// serve / version / help / unknown subcommand dispatch. Help,
    /// version and no argument exit 0; an unknown subcommand exits 2.
    pub fn api_main<I, F>(bin: &str, version: &str, usage: &str, args: I, serve: F) -> ExitCode;
    /// The `serve` preamble. Accepts only a hidden, test-only
    /// `--root <dir>`; any other flag or a positional exits 2.
    pub fn parse_serve_flags<I>(bin: &str, usage: &str, args: I) -> Result<ServeFlags, ExitCode>;
    pub struct ServeFlags { pub root: Option<String> }
    impl ServeFlags {
        /// deploy-env's system layout, or the tree under --root.
        pub fn layout(&self) -> deploy_env::Layout;
    }
}

/// Only with the `fuzz` feature, which no shipped build enables:
/// the Client response path over a byte slice, for the test-fuzz
/// harnesses.
pub mod fuzz {
    pub fn response(input: &[u8], max_body: usize) -> Result<Response, Error>;
    pub fn sse_events(input: &[u8], max_body: usize) -> Result<Vec<String>, Error>;
    /// Method, url and headers a served connection would see, or None
    /// while the head is still incomplete.
    pub type RequestHead = (String, String, Vec<(String, String)>);
    pub fn request_head(input: &[u8]) -> Result<Option<RequestHead>, Error>;
    pub fn request_body(input: &[u8], max_body: usize) -> Result<Vec<u8>, Error>;
}

```

The loopback TCP harness other crates test against is the separate
`uds-http-testserver` crate, not a feature here. It drives
`Request::read_from`, so the tree still has one request parser, and
being its own crate it cannot be unioned into what a shipped build
links (see Constraints).

`Error` variants: Connect, Activation, Bind, Io, Protocol,
BodyTooLarge, Status.

## Client behavior

- **Request head.** Method, path and header fields are checked before
  connecting. A space or control byte in the method or path, an empty
  header name or one with ':' or whitespace, or CR, LF or NUL in a
  header value is Error::Protocol. Callers percent-encode path
  segments; the client does not.
- **Response head.** A status line or header block torn by EOF is
  Error::Protocol in both request and SSE mode; it is never read as
  an empty 200. A Content-Length that does not parse, or two that
  disagree, is Error::Protocol; identical repeats are accepted.
- **Framing caps.** Fixed, not tunable: status line 8 KiB, header
  line 16 KiB, 128 header lines (the blank line counts), chunk-size
  line 1 KiB, trailer line 8 KiB, 64 trailer lines. A breach is
  Error::Protocol. Each chunk must end in CRLF.
- **Truncated body.** An error in `request`. In `sse`, a timeout or
  torn stream ends the stream cleanly. A torn trailer drain keeps the
  completed body; a trailer cap breach does not.
- **SSE.** A line that is not valid UTF-8 decodes lossily (U+FFFD);
  only a truly empty line ends an event.

## Request helpers

Shared by license-api, cve-api, malware-api and upstream-resolver-api;
each keeps its own routing and its own `{status, body}` response.

- **guard.** An absent or blank (whitespace-only) Authorization value
  is 401 `missing Authorization header` and `verify` is never called.
  A `verify` error is 401 with its Display text; a `permit` refusal is
  403 with its reason. `verify` sees the raw value, `Bearer ` prefix
  included. The token verifier and role check are the caller's
  closures, so this crate does not depend on dispatch-token.
- **authorization.** The first `Authorization` header, name matched
  case-insensitively.
- **read_body.** Reads at most `cap + 1` bytes: past `cap` is 413
  `request body exceeds <cap> bytes`, a read error is 400 `could not
  read request body: <e>`, invalid UTF-8 is 400 `request body is not
  valid UTF-8: <e>`. cve-api and upstream-resolver-api read at
  MAX_REQUEST_BODY; license-api and malware-api read uncapped.
- **Query decoding.** `query_param` takes the first exact key in a
  query string (no `?`). `query_param_decoded` treats empty as absent
  and percent-decodes; `+` stays a plus. A malformed or truncated
  escape stays literal; `pct_decode` is `None` only for invalid UTF-8.

## Activation

When a `.socket` unit is active, `serve_unix` adopts the socket
systemd passed and does not bind `socket`, which is then only the
path reported in errors. This is what lets a socket carry the
`SocketMode=` and `SocketGroup=` that systemd applies at bind time.

- `LISTEN_PID` must name this process, and `LISTEN_FDS` must be 0 or
  1; anything else is Error::Activation.
- The fd is adopted once per process (a second `serve_unix` or
  `listener_from_env` is Error::Activation) and re-homed
  close-on-exec, so spawned children do not inherit it.
- systemd owns the socket file. The server never unlinks or replaces
  it, including on `shutdown` and `join`.

## Consumers

- Client: designer (dispatcher transport, license scans),
  dispatch-cli, dispatch-tui, mcp-api-client.
- Server and `cli`: designer-api, license-api, cve-api, malware-api,
  upstream-resolver-api.
- Request helpers: license-api, cve-api, malware-api,
  upstream-resolver-api. designer-api still carries its own gate.
- `listener_from_env` only: dispatcher (its client socket).
- Not a consumer: dispatch-web (async hyper stack stays). Its proxy
  to the `*-api` services caps and times out the request body, since
  they buffer it before checking the token.
- `Request::read_from`: `uds-http-testserver`, whose harness pkg-cli,
  pkg-fetch-blob, repo-server, upstream-watcher, upstream-resolver and
  dispatcher test against.

## Constraints

- Sync only. The async proxy in dispatch-web is the sanctioned
  divergence; this crate never grows a tokio variant.
- Response-body allocation is bounded (max_body), closing the
  unbounded `vec![0; content_length]` finding from the scan.
- `unsafe` is denied crate-wide, with one allow: adopting the
  activation fd (`FromRawFd` has no safe form).
- External deps: httparse (server head parsing only), deploy-env
  (cli). The client side is std-only.
- Server framing is capped and deadlined: 16 KiB of request head, 64
  header lines, a 1 KiB chunk-size line, a 64 MiB body backstop, 30 s
  read and write deadlines, and a fixed worker pool rather than a
  thread per connection. This closed the 2026-09-27 finding that a
  local socket-group member could exhaust a daemon's memory or threads
  before any token check. A per-server body cap as a `serve_unix`
  argument is still open.
- Ambiguous framing is refused with 400 before the handler runs: a
  `Transfer-Encoding` that is not exactly `chunked`,
  `Transfer-Encoding` beside `Content-Length`, a `Content-Length` that
  is not all ASCII digits, and conflicting `Content-Length` headers.
- The only feature is `fuzz`. A test harness must not be a feature of
  this crate: a feature requested from a consumer's
  `[dev-dependencies]` is unioned into the recipe rust_plan files, so
  it would reach the rustlib a shipped build links even though cargo's
  resolver 2 keeps it out of the real build. That is why the loopback
  harness is the separate `uds-http-testserver` crate -- rust_plan
  files no recipe for a dev-dependency crate at all.

## Testing

Loopback tests over a real UDS in a tempdir: CL body, chunked body,
chunk extensions and trailers, oversized body fails closed, torn and
malformed heads, the exact N/N+1 boundary of every framing cap, SSE
event framing including multi-line data fields, request-head
validation, server panic isolation (handler panics -> 500 + next
request served). `tests/concurrency.rs` covers the shape that starved
under tiny_http -- 50 rounds of 6 simultaneous connections against 2
workers -- plus a connection that sends nothing and three
smuggling-shaped requests the handler must never see.
The request parser is unit-tested in `src/request.rs`: an oversized
head refused rather than buffered, a header value that cannot smuggle a
newline, every framing refusal above, chunk extensions and early ends,
an absurd Content-Length that reserves no more than the backstop, and
two proptests asserting the head parser never panics on arbitrary
bytes. The request helpers are unit-tested in-crate,
including the read_body cap boundary, every `%XX` byte in both cases,
and an encodeURIComponent round-trip proptest. Socket activation is tested against the real
`systemd-socket-activate`. Fuzzing: test-fuzz harnesses
`uds-http-response-parse` and `uds-http-sse-parse`;
`fuzz::request_head` and `fuzz::request_body` are exposed for a
request-side harness that is not written yet.

The harness has its own tests in `uds-http-testserver`: keep-alive
reuse across three requests on one connection, a held request that does
not stall another connection, a HEAD that withholds its body, a timeout
that yields no request, and a connection that sends nothing.

Note for whoever next reads `rust-uds-http`: `rust_plan` does not prune
`[rust] features`. 0.0.117-1 was filed with `features = ["testserver"]`
while that feature existed, and a re-plan after the feature was deleted
from the crate still filed it -- the field survives from the canonical
recipe. Clearing it takes one hand-filed candidate; the split above only
stops anything re-adding it.
