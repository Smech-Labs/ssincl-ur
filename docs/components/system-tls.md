# system-tls

**Layer:** Foundational utility
**Sizing:** XS
**Status:** MVP

## Purpose

The one TLS backend every ureq client in the workspace uses, rooted in the
system trust store that ca-trust generates (`docs/design/ca-trust.md`) and
in nothing else. `pkg` (through `pkg-fetch-blob`), `pkg-fetch`,
`autobuilder-core`, the dispatcher's alerts and heartbeat, cve-watcher,
upstream-watcher, upstream-resolver's probe and license-mcp's reference
fetch all build their agents through it.

The workspace builds ureq 2 with `default-features = false` and without
its `tls` feature. That keeps webpki-roots, a compiled-in copy of
Mozilla's root list, out of the dependency graph; this crate supplies the
rustls connector ureq would otherwise have built around that copy.

## Public API surface

```rust
pub fn apply(builder: ureq::AgentBuilder) -> ureq::AgentBuilder;
```

`apply` installs the shared connector. It composes with
`net_proxy::Route::apply`; the order does not matter.

## Trust store

- **Path:** `SSL_CERT_FILE` when set and non-empty, else
  `/etc/ssl/cert.pem` -- the bundle OpenSSL reads, the compat symlink into
  `/var/lib/ca-trust/live`. The environment override is trusted like the
  rest of the caller's environment, as it is for OpenSSL.
- **Parse:** every `CERTIFICATE` block in the file becomes an anchor; a
  block rustls cannot use as an anchor is skipped. Other PEM sections are
  ignored.
- **Reload:** each connection stats the path (following symlinks). When
  device, inode, size or mtime differ from the loaded copy, the bundle is
  read again. ca-trust replaces the store by `rename(2)` of the `live`
  link, so a regenerated store is a new inode and a long-running daemon
  trusts it from its next connection. Connections already open keep the
  trust they were made with.

## Key invariants

- **No fallback roots.** There is no compiled-in anchor set to fall back
  to. A missing, unreadable or anchor-less bundle fails the connection
  with an error naming the path, and is retried on the next connection
  rather than remembered.
- **Fail closed without the connector.** An agent built without `apply`
  gets ureq's no-TLS backend: an https request fails with "no TLS backend
  is configured". A test pins that, so turning ureq's `tls` feature back
  on is caught.
- **rustls defaults.** The *ring* provider, TLS 1.2 and 1.3, server-auth
  verification by rustls-webpki, no client certificate -- the
  configuration ureq's own backend used, minus its root source.
- **Tracing through `log`.** `debug!` under target `system_tls` when a
  bundle is loaded: the path and the anchor count. No logger is installed
  here.

## Non-goals

- `SSL_CERT_DIR` and the hashed `/etc/ssl/certs` directory. ca-trust
  writes the same anchors to both; the bundle is the one source.
- Client certificates, pinning, ALPN, a second crypto provider.
- Hosts without `/etc/ssl/cert.pem` (Debian keeps its bundle at
  `/etc/ssl/certs/ca-certificates.crt`): set `SSL_CERT_FILE` there.
