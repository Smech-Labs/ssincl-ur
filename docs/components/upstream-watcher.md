# upstream-watcher

**Layer:** Ops infrastructure
**Sizing:** M (~5 weeks)
**Status:** Implementing

## Purpose

Polls upstream release feeds (release-monitoring.org, GitHub/GitLab releases, FTP indices, RSS, crates.io, MetaCPAN) and, on an observed new version, produces a bumped `recipe.toml` candidate (the `[recipe]` version + release and the primary `[[source]]` url + sha256, all in one contiguous diff at the top of the file) and submits it to the designer through the designer-mcp tool surface. The designer's existing machinery takes it from there: candidate build in a closure, license scan gate, curator review in dispatch-web, human-gated promotion into the canonical recipe tree. Fully automated up to the handoff; humans review where they already review everything else.

The watcher never writes the canonical recipe tree. Its bump output is candidate content for the designer; promotion is the designer's job and stays human-gated.

## Position in architecture

- **Depends on:** designer (the designer-mcp tool surface is the handoff contract); foundation crates for transport. No library coupling to autobuilder-core: the build of a bumped candidate is triggered by the designer/dispatcher, not by the watcher.
- **Depended on by:** the maintainer workflow -- upstream releases -> watcher submits a bump candidate -> designer builds and gates it -> maintainer reviews and approves in dispatch-web.

## Coverage model

**Watch everything by default. Coverage is opt-out, not opt-in.**

- The watched set lives in a watcher-owned **SQLite DB** (one row per registry recipe), not a hand-maintained config file. There is no config generator, no generated watch-config TOML, and **no "drift"** -- a recipe absent from the watch set is a bug, not a state.
- **Auto-population by backfill reconcile.** On startup and on a timer, the watcher scans the canonical recipe registry and upserts a row for every recipe it does not yet track. A newly promoted package is watched within one backfill interval, with no coupling to the promotion path. Backend is inferred at insert time (a github.com source url -> GitHub releases; a crates.io / static.crates.io source url -> crates.io; an `/authors/id/` source url -> MetaCPAN; else Anitya by recipe name); a source-less recipe (a synthetic package, e.g. `filesystem`) is recorded **`unwatchable`**, never silently dropped.

**Why an ecosystem registry beats Anitya where one exists.** Anitya reports a version and nothing else -- its `artifact_url` is the project homepage -- so every Anitya-backed bump depends on *deriving* the new archive url by substituting the version into the recipe's pinned one. That holds for a project publishing to a stable path, and fails for a registry that files archives by uploader: a CPAN distribution lives under the author's id (`/authors/id/T/TI/TIMB/DBI-1.643.tar.gz`), and a maintainer handover moves it (DBI 1.644 is under `/H/HM/HMBRAND/`) with nothing in the version to predict the new path from. MetaCPAN answers with the real `download_url`, which rides `NewVersion::artifact_url` and lets the existing 404 fallback repoint the recipe. Under Anitya the same handover is a hard stop -- the derived url 404s and the only fallback on offer is a landing page, which the fetch correctly refuses to hash.
- **Interior Rust crates are rust-managed, not watched.** Any recipe named `rust-*` is an interior crate library (a `rust_plan` output); its version is root-derived, never a crates.io "latest" (see [`../design/rust-packaging.md`](../design/rust-packaging.md)). Such a row is recorded **`rust-managed`** at insert time and is never polled. A defense-in-depth guard also short-circuits the bump pipeline for any `rust-*` name, so the one-shot `bump` CLI and the cve-watcher forced-version path cannot reputation-bump an interior crate either.
- **Rust roots drive `rust_plan`.** A rust *root* -- a recipe that builds with the `rustcrate` probe (`[probes] preferred = "rustcrate"`) but is **not** named `rust-*` (ca-trust, pkg-cli, ...) -- is watched for new *application* releases as normal, and flagged `rust_root` in its row. On a new release, instead of a version-bump `candidate_submit`, the watcher stages and unpacks the release, and hands the source tree to the designer `rust_plan` tool, which regenerates the whole crate closure from the root's `Cargo.lock` into a closure of the plan's own, `rustplan-<root>-<version>-<registry>` (left active, not paused). Never the registry's `*-bumps` closure: [`rust-packaging.md`](../design/rust-packaging.md) requires that plans not hold each other or unplanned targets in the same closure, since a plan flushes only once every member is decided -- one wedged crate in a shared closure stalls every ordinary version bump beside it. If the release tarball ships no `Cargo.lock`, the release is skipped and flagged (the watcher never synthesizes a lock -- that would resolve newest-semver, the very drift this avoids).
- **Opt-out, surfaced.** `unwatchable` rows and operator-disabled rows are the only items that need a human. dispatch-web surfaces them at the top of the Upstreams view; a curator either assigns a backend (or index + pattern) to make a row watchable, or disables it with a reason. Disabled rows neither poll nor nag. `rust-managed` rows are covered, not drift, and are shown as their own class.
- **Curation is the only durable human input.** `make export` carries only the non-derivable decisions -- manual backend assignments, track constraints, and disable + reason. Auto-inserted rows are rebuilt by backfill on each machine and are never exported.

## Public API surface (CLI / service config)

```rust
pub struct WatchConfig {
    pub source_kind: SourceKind,
    pub upstream_url: Url,
    pub recipe_dir: PathBuf,      // canonical recipe location; read-only input
    pub poll_interval: Duration,
}

pub enum SourceKind {
    GithubReleases { repo: String },
    GitlabReleases { project: String },
    ReleaseMonitoringOrg { distro: String, package: String },
    FtpIndex { url: Url, version_regex: Regex },
    Rss { url: Url, version_xpath: String },
    CratesIo { crate_name: String },
    MetaCpan { distribution: String },
}

pub fn watch(config: WatchConfig) -> Result<(), Error>;     // long-running service
pub fn poll_once(config: &WatchConfig) -> Result<Option<NewVersion>, Error>;
```

The designer handoff is a trait (mockable in tests, mirroring the
fetcher pattern); the concrete client speaks MCP to designer-mcp.

## Key invariants

- Watch-by-default: every registry recipe is watched unless explicitly disabled or inferred unwatchable. No opt-in step, no drift.
- Stateless polling: no in-memory cache that affects correctness. All watcher state -- the watch registry, per-upstream last-seen, and per-poll status -- lives in a single watcher-owned SQLite DB outside the canonical recipe tree; the watcher reads it fresh per poll.
- Idempotent: polling twice for the same version doesn't submit two candidates. Two layers: the watcher's last-seen state, and the designer's own same-NVR dedup.
- Read-only on the recipe tree: the watcher reads `recipe.toml` to plan a bump; the bumped text goes to the designer as candidate content. Nothing under the canonical tree is ever written by the watcher.
- Rate-limited: respects upstream API rate limits (especially GitHub).
- Failures are observable (logged + reported); polling continues despite transient failures. A designer-mcp handoff that has not answered within 10 minutes is killed and fails like any other handoff error, so a wedged designer cannot park the pass.
- The on-demand `bump` (cve-watcher's `--to-version` path) uses the recipe's curated row for backend, pack/unpack and api_base, inferring one from the source url only when none exists. Track precedence: `--track`, then the row's curated track, then a pin on the current major (`--allow-major` drops only the pin).
- A row's track never lets an off-track newer series hide an on-track update. An `FtpIndex` row filters its listing before ranking. A single-latest backend (GitHub, Anitya, crates.io, MetaCPAN) polls its newest as usual; only when the track rejects that does it read the backend's history (GitHub tags, Anitya's version list, ...) and propose the newest release the track keeps. It reports `OffTrack` only when the history has none.
- A track can follow another recipe: `pkgversion("qtbase")` returns that recipe's **published** version (its canonical `recipe.toml` in whichever registry the watch DB places it) as a table shaped like `v`. `return v.major == pkgversion("llvm").major` keeps spirv-llvm-translator on the LLVM major we ship; `local q = pkgversion("qtbase") return v.major == q.major and v.minor == q.minor` holds every Qt module on qtbase's series until a new qtbase is promoted. A dependent never bumps ahead of what it builds against, so it never strands in a bump closure waiting on a version that is not published. The name must be a string literal (checked when the track is set), so the watcher knows statically which recipes a track reads. A name the watch DB does not carry, a recipe that left every registry, or an unreadable `recipe.toml` is a track error on the row, never a silent `false`. The published versions are resolved when entries are rebuilt each reconcile tick; a change to one re-polls every row whose track reads it at once, rather than at the row's next interval. Transforms and line projections have no `pkgversion`.

## Test requirements

- **Unit:** version comparison logic per source kind; tag-template normalization; new-version detection; bump planning against corpus-derived tag shapes.
- **Integration:** one recorded real response set per live backend (GitHub releases, release-monitoring.org, FTP index, crates.io, MetaCPAN) under `tests/data/recorded/`, replayed offline through the real poll and history paths on every `cargo test`; the `#[ignore]` live polls stay as the upstream drift check and re-record the fixtures; a recorded designer handoff (mock) driven end-to-end from a poll.
- **Edge cases:** version-string oddities (release candidates, date-stamped, hash-suffixed, name-prefixed, underscore-separated); rate-limiting backoff.

## Acceptance criteria for MVP

- [ ] All source-kind types work end-to-end.
- [ ] Designer handoff via designer-mcp works; repeat polls dedup.
- [ ] Idempotent on repeated polls.
- [ ] Rate-limiting respected.
- [ ] Coverage >=85%.

## References

- release-monitoring.org: https://release-monitoring.org/
- Designer flow: [`../design/recipes.md`](../design/recipes.md), [`designer.md`](designer.md)
