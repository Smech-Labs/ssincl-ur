# uds-http

**Layer:** Foundational utility
**Sizing:** S (~1w)
**Status:** Planned (extraction; canonical sources: designer/src/transport.rs client, designer serve_unix harness, dispatch-cli sse.rs)

## Purpose

Synchronous HTTP/1.1 over Unix domain sockets, both directions, for
the operator-plane services (dispatcher API, designer-api,
license-api, upstream-resolver). Before this crate, the client
framing (status line, headers, Content-Length and chunked decode)
existed in designer and dispatch-cli, and the 4-worker tiny_http
serve harness existed in designer-api, license-api, and
upstream-resolver (see
[`design/foundations.md`](../design/foundations.md)).

## Public API surface

```rust
/// Client: one request over a fresh UDS connection.
pub struct Client { /* socket path, timeouts */ }
impl Client {
    pub fn new(socket: &Path) -> Client;
    pub fn timeout(self, d: Duration) -> Client;
    /// Body cap: responses larger than this fail closed
    /// (default 64 MiB). Defends Content-Length/chunk-size
    /// allocation from a malicious server.
    pub fn max_body(self, bytes: usize) -> Client;
    pub fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>)
        -> Result<Response, Error>;
    /// Streaming GET for SSE: yields each `data:` field payload.
    pub fn sse(&self, path: &str, headers: &[(&str, &str)], on_event: impl FnMut(&str) -> ControlFlow<()>)
        -> Result<(), Error>;
}
pub struct Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }

/// Server: N-worker accept loop over tiny_http with per-request
/// panic isolation (a handler panic returns 500 and the worker
/// survives). This crate owns the workspace tiny_http pin.
pub fn serve_unix(
    socket: &Path,
    workers: usize,
    handle: impl Fn(&mut tiny_http::Request) -> HttpResponse + Send + Sync + 'static,
) -> Result<ServerHandle, Error>;
```

## Consumers

- Client: designer (dispatcher transport), dispatch-cli,
  dispatch-web NOT included (async hyper stack stays).
- Server: designer-api, license-api, upstream-resolver HTTP/UDS.

## Constraints

- Sync only. The async proxy in dispatch-web is the sanctioned
  divergence; this crate never grows a tokio variant.
- Response-body allocation is bounded (max_body), closing the
  unbounded `vec![0; content_length]` finding from the scan.
- External deps: tiny_http (server side only). Client side is
  std-only.

## Testing

Loopback tests over a real socketpair/UDS in a tempdir: CL body,
chunked body, chunk extensions, oversized body fails closed,
SSE event framing including multi-line data fields, server panic
isolation (handler panics -> 500 + next request served).
