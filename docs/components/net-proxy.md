# net-proxy

**Layer:** Foundational utility
**Sizing:** XS
**Status:** MVP

## Purpose

One answer to "does this request go through a proxy, and which one?" for
every ureq client that should honour a proxy: `pkg-fetch-blob` (repository
traffic, for `pkg` and the dispatcher), `pkg-fetch` (upstream sources, for
designer and upstream-resolver), `autobuilder-core` (the build pipeline's
source download) and the dispatcher's alerts and heartbeat. They agree on
the rules because they share the code.

The workspace builds ureq 2 without `proxy-from-env`, and ureq's own
environment reading ignores `no_proxy` and parses proxy URLs loosely, so
this crate does the reading itself and hands ureq a finished `Proxy`.

## Public API surface

```rust
pub struct ProxyConfig { pub proxy: Option<String>, pub no_proxy: Vec<String>, pub origin: String }
pub fn configure_proxy(config: ProxyConfig) -> Result<(), Error>;

pub struct Route;                   // Clone, Default (= direct); Debug never shows credentials
impl Route {
    pub fn for_url(url: &str) -> Result<Route, Error>;
    pub fn apply(&self, builder: ureq::AgentBuilder) -> ureq::AgentBuilder;
    pub fn via(&self) -> String;    // " (via proxy http://host:port)" or ""
}

pub enum Error { InvalidUrl, InvalidProxy, ProxyAuthNeedsHttps }
```

`origin` labels the configured fallback in messages: `pkg-cli` passes
`[network]`, so an error reads `[network] proxy`. Empty reads `configured
proxy`.

## Resolution

Each setting is decided on its own, the environment first:

- **Proxy:** `https_proxy`/`HTTPS_PROXY` for an https URL or
  `http_proxy`/`HTTP_PROXY` for an http one, then `all_proxy`/`ALL_PROXY`,
  then the configured `proxy`.
- **Bypass:** `no_proxy`/`NO_PROXY` when set, replacing the configured
  list rather than adding to it; else the configured `no_proxy`.

An empty variable counts as unset. `no_proxy` entries are `*`, a domain
(matching it and its subdomains on a label boundary, leading dot optional),
an IP address or a CIDR range. A host name is never resolved to match an
address entry.

## Key invariants

- **Never a silent direct connection.** A proxy ureq would misread -- a
  scheme other than `http://`, a path, a bad port, a bracketed IPv6 host
  -- is `InvalidProxy`, as is a malformed CIDR range. A bad value fails
  even when `no_proxy` would have bypassed it.
- **Credentials only for https.** ureq 2 sends proxy credentials only in
  the CONNECT for an https request, and keeps a hand-added
  `Proxy-Authorization` across a redirect into the tunnel. An http URL
  routed through a proxy with credentials is `ProxyAuthNeedsHttps`.
- **No secrets in output.** `Debug`, `via()`, every error and every log
  line show `http://host:port`, never the user or password.
- **Tracing through `log`.** `debug!` under target `net_proxy`: the
  route each URL resolved to and where a proxy came from. No logger is
  installed here.
- **Resolution is per call.** `Route::for_url` reads the environment and
  the configured fallback when it is called; `configure_proxy` must run
  before the clients that should see it are built.

## Non-goals

- SOCKS and https:// proxies (ureq 2 is built without them).
- Proxy auto-configuration (PAC, WPAD) and the system proxy settings of
  any desktop.
