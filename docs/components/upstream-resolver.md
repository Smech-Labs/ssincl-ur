# upstream-resolver

> **Crate name:** `upstream-resolver`. **Binaries:**
> `upstream-resolver-mcp` (a JSON-RPC 2.0 MCP server over stdio) and
> `upstream-resolver-api` (an RBAC-gated HTTP/UDS twin). Both are thin
> adapters over one shared `core::Engine`, the same dual-surface-over-
> one-core split `designer` and `license-mcp` use.

**Layer:** Recipe-authoring infrastructure (Tier 5, alongside
`designer` and `license-mcp`).
**Sizing:** S-M (~2-3 weeks; the convention table + key handling grow
slowly after that).
**Status:** Implementing (crate landed; MCP + HTTP surfaces working and
validated live; this document is the as-built spec).

## Purpose

A stateless tool-provider for resolving a package's **missing upstream
URL**. When `designer`'s runner has a seed target it knows the name of
but not where to fetch the source, it opens an `upstream_url_missing`
block. Draining that block means finding the canonical upstream tarball
URL, confirming it exists, locating its integrity material (checksum or
detached signature + key), and attaching it via designer's
`seed_attach_upstream`.

The *judgement* in that loop -- which ecosystem a project belongs to,
what the current stable version is, whether a mirror is canonical -- is
inference, and stays with an LLM (a Claude session over MCP, the same
`MCP-driven inference is intentional` model as `designer` and
`license-mcp`). The *mechanical* half -- expanding mirror-convention URL
templates, HEAD-probing for existence, discovering sibling
`.sha256`/`SHA256SUMS`/`.sig` files, reading a detached signature's
issuer, fetching + minimizing a public key from a keyserver, and caching
it -- used to be improvised inside the `upstream-resolver` Claude
subagent's prompt with `WebFetch` + `bash` + `gpg`. This component
promotes that half into four typed, tested tools.

The crate is the inverse of [`upstream-watcher`](upstream-watcher.md):
the watcher, given a known upstream URL, finds *new versions*; the
resolver, given a package name with *no* URL, finds one.

## Position in architecture

```
                    upstream_url_missing block (designer journal)
                                   |
                        block_list |  (designer-mcp; the QUEUE)
                                   v
   LLM session  ----suggest_urls-->  upstream-resolver-mcp ----ureq---->  ftp.gnu.org / GitHub / ...
   (Claude over  <--candidates-----        (this crate)    <--200/404---
    MCP) or any  ----probe_url---->                        ----ureq---->  <url>.sha256 / SHA256SUMS / .sig
    MCP client   <--sha256/sig-----                        <------------
                 ----sig_inspect-->        (rpgp)
                 <--issuer keyid---
                 ----key_lookup--->                        ----ureq---->  keys.openpgp.org / keyserver.ubuntu.com
                 <--armored key----     cache + minimize   <------------
                                   |  read/write
                                   v
              data/upstream-keys-cache/<FPR>.asc  +  data/upstream-keys-bootstrap.list
                                   |
   LLM session  --seed_attach_upstream(url, sha256|pubkey, license_hint)--> designer-mcp (the WRITE)
                                   v
                  designer fetches+verifies via pkg-fetch, writes the stub recipe,
                  resolves the block (designer's job, NOT this crate's)
```

Boundaries -- what this crate is and is not:

- **`designer`** owns the journal end to end. The
  `upstream_url_missing` queue (`block_list`) and the resolving write
  (`seed_attach_upstream`, which actually fetches + verifies via
  `pkg-fetch`, writes the stub recipe, and resolves the block) both stay
  on `designer-mcp`. `upstream-resolver` **never touches designer's
  journal** and does not depend on the `designer` crate. It is purely
  additive: an LLM session orchestrates by calling both MCP servers.
- **`pkg-fetch`** is the build/attach-time fetch+verify library
  `designer` uses inside `seed_attach_upstream`. `upstream-resolver`
  does NOT call it: `probe_url` only HEADs + reads small sidecars (it
  never downloads the tarball body), so it talks to `ureq` directly. The
  two share the same `ureq` + `pgp` (rpgp) dependency choices; the
  trivial `SHA256SUMS` parse and the key handling are reimplemented
  locally rather than reaching into pkg-fetch's private helpers.
- **`upstream-watcher`** (not yet started) shares this exact domain --
  mirror-convention URLs, sibling checksum/sig discovery, key handling.
  When it lands, the convention/probe/key machinery should be factored
  into a shared module both consume rather than duplicated (the
  workspace "almost-the-same cross-crate logic" anti-pattern).
- **`dispatch-token` + `autobuilder-api`** provide the PASETO verify +
  `Role` types for the HTTP surface, identical to `designer-api` /
  `license-api`.

## Authoritative references

- Recipe shape: [`../design/recipes.md`](../design/recipes.md) --
  `upstream-key.asc` is the per-recipe trust artifact `key_lookup`
  feeds; `license_hint` is a required `seed_attach_upstream` arg.
- Designer integration: [`designer.md`](designer.md) -- where the
  `upstream_url_missing` block originates and where
  `seed_attach_upstream` lives.
- Sibling component: [`upstream-watcher.md`](upstream-watcher.md).
- Trust model: [`../design/rbac.md`](../design/rbac.md) -- the role
  model the HTTP surface gates against.
- The resolver agent prompt: `.claude/agents/upstream-resolver.md`
  (per-clone working notes; the loop these tools serve).

## Core invariants

These are policy, not deductions:

- **Stateless w.r.t. the design journal.** The only files this crate
  reads or writes are the per-clone GPG key cache
  (`data/upstream-keys-cache/<FPR>.asc`) and the append-only
  `data/upstream-keys-bootstrap.list`. Everything else is a pure
  function of its arguments + the network.
- **The LLM picks the ecosystem and version; the resolver only
  templates.** `suggest_urls` is deterministic string expansion over a
  fixed convention table. It never guesses which ecosystem a package
  belongs to -- that is the caller's inference. (Do not "improve" this
  into a heuristic ecosystem classifier; that is the deliberate
  inference/mechanism split.)
- **`probe_url` never downloads the tarball body.** It HEADs the target
  (with a 1-byte ranged-GET fallback for mirrors that reject HEAD) and
  GETs only the small sidecars. No multi-megabyte fetch happens on the
  resolver side; the real fetch + verify is `pkg-fetch`'s job at attach
  time.
- **Per-recipe trust, no central keyring.** A fetched pubkey is returned
  to the caller to pass as `seed_attach_upstream`'s `pubkey`, where it
  lands inside the candidate recipe dir as `upstream-key.asc` and
  travels with the recipe through promotion review. The
  `data/upstream-keys-cache/` is a network *shortcut*, not a trust
  store: the caller still cross-checks the fingerprint against an
  independent source before trusting it.
- **Keys are packet-minimized.** `key_lookup` returns gpg
  `export-minimal`-style keys: third-party certifications are dropped,
  keeping only self-signatures on each user id / attribute / subkey plus
  the key's own revocation + direct self-sigs. So even
  keyserver.ubuntu.com's SKS-style dumps come back as a clean primary +
  self-sigs. (Reported `minimized=false` only in the rare fallback where
  the minimized form fails to re-serialize.)
- **Verification is never silently downgraded.** The convention table's
  `verify` hint reflects how each mirror ships integrity material; the
  caller passes the strongest available path to `seed_attach_upstream`
  and only ever uses `verify="none"` with explicit operator
  pre-approval.
- **Internal hosts are in scope, permanently.** `probe_url` and
  `sig_inspect` fetch whatever http(s) URL they are given, including
  LAN, private-range and loopback addresses. Recipes legitimately name
  internal sources (the project's own tools at `ur-build.lan/dist`
  today; a company's internal mirrors and release servers after public
  release), and refusing private addresses would break exactly those.
  The guard is the token and the reply shape -- status and sizes, never
  a body -- not an address filter. Every request is bounded instead: a
  connect timeout, an overall deadline of `http_timeout_secs`, and
  ureq's five-hop redirect limit, so a slow server cannot hold a worker.

## URL conventions (`suggest_urls`)

Deterministic templates, keyed by an ecosystem the caller names. Each
candidate carries a `verify` hint (`gpg`|`sha256`|`auto`|`none`) and,
where the mirror ships one, a `sig_url`. Omitting `ecosystem` returns a
menu across every ecosystem that can be templated from `(name, version)`
alone. Assumptions a template bakes in (a project-path segment that may
differ from `name`) are recorded in a `note` so the caller can
sanity-check.

| Ecosystem | Template | verify |
|---|---|---|
| `gnu` | `ftp.gnu.org/gnu/<name>/<name>-<version>.tar.{xz,gz}` | gpg (`.sig`) |
| `kernel.org` | `cdn.kernel.org/pub/linux/kernel/v<major>.x/linux-<version>.tar.xz` | gpg (`.tar.sign`, signs the decompressed tar) |
| `gnome` | `download.gnome.org/sources/<name>/<major>.<minor>/<name>-<version>.tar.xz` | sha256 |
| `kde` | `download.kde.org/stable/<name>/<version>/<name>-<version>.tar.xz` | gpg (`.sig`) |
| `freedesktop` | `freedesktop.org/software/<name>/releases/<name>-<version>.tar.xz` | auto |
| `apache` | `dlcdn.apache.org/<name>/<version>/<name>-<version>.tar.gz` | gpg (`.asc`) |
| `pypi` | `files.pythonhosted.org/packages/source/<L>/<name>/<name>-<version>.tar.gz` | auto |
| `github-release` | `github.com/<repo>/releases/download/<version>/...` (preferred) + `archive/refs/tags/<tag>.tar.gz` (fallback, not byte-reproducible) | auto / none |

`github-release` requires a `repo` (`owner/name`) arg; the others derive
everything from `(name, version)`.

## Trust + verification

Three paths, strongest-available first; the caller picks based on what
`probe_url` found:

1. **`verify="auto"` / `"sha256"`** -- a `.sha256` sidecar or parent
   `SHA256SUMS`. `probe_url` extracts and returns the hash for the
   target file; the caller passes it as `seed_attach_upstream`'s
   `sha256`.
2. **`verify="gpg"`** -- a detached `.sig`/`.asc` and no checksum
   (GNU is canonical). The caller:
   a. `sig_inspect`s the signature to read the issuer key id /
      fingerprint (the deterministic replacement for
      `gpg --list-packets`);
   b. `key_lookup`s that fingerprint -- cache, then keys.openpgp.org,
      then keyserver.ubuntu.com -- with `persist=true` to cache it +
      append the bootstrap list;
   c. cross-checks the fingerprint against an independent source (the
      project's release announcement / `KEYS` file), then passes the
      returned armored block as `seed_attach_upstream`'s `pubkey`.
3. **Skip** -- no checksum source and no findable maintainer key,
   abandoned project, name collision, non-canonical mirror. The block is
   left for a human; never fall back to `verify="none"` without
   pre-approval.

## MCP tool surface (`upstream-resolver-mcp`)

All four tools are read-mostly; only `key_lookup` with `persist=true`
writes (to the local key cache + bootstrap list). None touch designer's
journal.

| Tool | Args | Returns |
|---|---|---|
| `suggest_urls` | `name, version, ecosystem?, repo?` | `{candidates: [{url, ecosystem, verify, sig_url?, note?}]}` |
| `probe_url` | `url` | `{url, exists, status, content_length?, siblings: {sha256_url?, sha256sums_url?, sig_url?}, sha256?}` |
| `sig_inspect` | exactly one of `sig_url` / `sig_armored` | `{issuer_keyid?, issuer_fingerprint?}` |
| `key_lookup` | `fingerprint, package?, maintainer?, persist?` | `{found, source, fingerprint, minimized, persisted, armored?}` where `source` is `cache`/`keys.openpgp.org`/`keyserver.ubuntu.com`/`none` |

The queue (`block_list`) and the write (`seed_attach_upstream`) are
**not** on this server -- they stay on `designer-mcp`. An LLM session
calls both.

## HTTP API surface (`upstream-resolver-api`)

The crate ships a second binary, the human/automation-facing twin over
the same `core::Engine` -- the dual-surface-over-one-core split
`designer` and `license-mcp` use. `upstream-resolver-api serve
<data-dir>` exposes `/upstream/v1/*` over a Unix socket
(`<data-dir>/state/upstream-resolver-api.sock`), sync `uds-http`, no
async runtime, mirroring `designer-api`. Authorization uses the shared
`dispatch-token` crate (PASETO verify + role) behind `uds-http`'s
`guard`, and request bodies go through `uds-http`'s `read_body`
(1 MiB cap, 413 past it). The resolver is **not
registry-scoped** -- only the role is checked; the verified token is
required but its `sub` is not stamped anywhere (the resolver holds no
journal state).

| Method + path | Role | Purpose |
|---|---|---|
| `GET /upstream/v1/healthz` | public | liveness |
| `POST /upstream/v1/suggest` | viewer | `suggest_urls` |
| `POST /upstream/v1/probe` | viewer | `probe_url` |
| `POST /upstream/v1/sig-inspect` | viewer | `sig_inspect` |
| `POST /upstream/v1/key-lookup` | viewer, **or curator if `persist=true`** | `key_lookup` (persist writes the key cache + bootstrap list) |

Runs as the `upstream-resolver-api.service` systemd user unit (wired
into the Makefile `UNITS`), with the socket beside the other api.socks
at `data/state/` and the verify key in the dispatcher tree at
`data/keys/`.

## Persistence

No journal. The only durable state is the per-clone GPG key cache:

- `data/upstream-keys-cache/<FPR>.asc` -- a minimized armored public
  key per uppercase fingerprint. Written via tmp + atomic rename.
  Primed per-clone by `make gpg-cache-bootstrap` from the bootstrap
  list (a network shortcut, not a trust store).
- `data/upstream-keys-bootstrap.list` -- append-only, per-developer (not
  tracked) `<FPR>  # <package>: <maintainer>` lines. `key_lookup
  persist=true` appends one if the fingerprint isn't already listed;
  never rewrites or reorders.

Both live at the workspace `data/` root (the resolver's `<data-dir>`
argument), NOT under `data/designer/`.

## Resolution flow (the agent loop these tools serve)

```
1. block_list state=open kind=upstream_url_missing      (designer-mcp)
2. per block:
   a. name + any hint version  <- block_inspect / target_inspect (designer-mcp)
   b. identify ecosystem + version (LLM inference; WebSearch if unsure)
   c. suggest_urls(name, version, ecosystem)            (this crate)
   d. probe_url(candidate) until one returns 200         (this crate)
        -> sha256 from a sidecar, or a .sig for the gpg path
   e. gpg path: sig_inspect(.sig) -> key_lookup(fpr, persist=true)  (this crate)
        + cross-check the fingerprint against an independent source
   f. seed_attach_upstream(target_id, url, license_hint,            (designer-mcp)
        sha256 | verify=gpg+pubkey, version, description)
3. stop when the queue is empty; skip + report anything not confidently resolvable
```

## Out of scope

- **Opening or resolving blocks.** This crate is a tool-provider, not a
  planner. The queue and the write are designer's.
- **Fetching + verifying the tarball.** `probe_url` confirms existence
  and finds integrity material; the actual download + verify + recipe
  write is `pkg-fetch` via `designer`'s `seed_attach_upstream`.
- **Deciding ecosystem / version.** That is the LLM's inference; the
  resolver only templates from a caller-supplied ecosystem.
- **A central operator keyring.** Per-recipe trust only; the cache is a
  shortcut.
- **Polling upstreams for new releases.** That is
  [`upstream-watcher`](upstream-watcher.md)'s job.

## Acceptance for MVP

- [x] `suggest_urls` expands every ecosystem template deterministically;
      `verify` hints + assumption notes are correct.
- [x] `probe_url` reports existence + discovers `.sha256` / `SHA256SUMS`
      (extracting the file's hash) + `.sig`/`.asc`, never downloading the
      body; HEAD-reject mirrors fall back to a ranged GET.
- [x] `sig_inspect` reads a detached signature's issuer via rpgp.
- [x] `key_lookup` resolves cache -> keys.openpgp.org ->
      keyserver.ubuntu.com, packet-minimizes (export-minimal), and on
      `persist=true` writes the cache file + appends the bootstrap list.
- [x] MCP + HTTP surfaces share `core::Engine`; HTTP RBAC gates reads at
      viewer and `key_lookup persist=true` at curator.
- [x] `upstream-resolver-api.service` + Makefile `UNITS` wiring; MCP
      server registered in `.mcp.json` (per-clone).
- [x] Coverage >=90%.
- [x] Validated live: real ftp.gnu.org probe + a real `.sig` + a real
      keys.openpgp.org fetch (returned minimized).
- [ ] Component doc spec (this file).

## Notes on dependencies

- `ureq` 2 (`tls`) -- HTTP client for probes + keyserver fetches. Same
  crate + feature set `pkg-fetch` / `autobuilder-core` /
  `upstream-watcher` use; no new supply-chain surface.
- `pgp` 0.14 (rpgp, pure Rust) -- detached-signature issuer extraction +
  public-key parse / minimize / re-armor. Same dep `pkg-fetch` carries.
- `uds-http` -- the sync HTTP/UDS server harness, the request gate
  and the body reader, mirroring `designer-api`.
- `dispatch-token` + `autobuilder-api` -- PASETO verify + `Role` for the
  HTTP gate.
- `serde` / `serde_json` / `toml` / `thiserror` / `hex` from the
  workspace dep table.
- No `rusqlite`, no `ulid` -- there is no journal.

## Open questions deferred to implementation

- **Sharing with `upstream-watcher`.** The convention table, sibling
  discovery, and key handling are common to both. Factor a shared module
  when the watcher lands; not worth abstracting before there is a second
  consumer.
- **Packet-level minimization completeness.** Current minimization drops
  third-party certs and keeps self-sigs; it does not yet prune expired
  self-sigs or attribute packets. Sufficient for the
  travels-with-the-recipe use; revisit only if cache bloat shows up.
- **`probe_url` host policy.** Probing is currently unrestricted (the
  caller supplies arbitrary upstream URLs by design); keyserver fetches
  are pinned to the two known hosts. A caller-owned allowed-hosts policy
  (mirroring `pkg-fetch::host_allowed`) can be added if SSRF surface
  becomes a concern.
