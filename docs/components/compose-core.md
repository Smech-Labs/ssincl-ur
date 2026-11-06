# compose-core

**Layer:** Composition
**Status:** Implementing (~70%); `api_stable = true`. See [`STATUS.toml`](../../compose-core/STATUS.toml).

## Purpose

Defines the `Composer` trait and the shared composition pipeline. All five backends (`compose-fhs`, `compose-slice`, `compose-oci`, `compose-disk`, `compose-squashfs`) implement against this surface. It also owns the materializer steps the offline backends share -- closure extraction, prebake triggers, package-database recording, and mkfs-style process classification -- so those backends cannot drift on them.

## Position in architecture

- **Depends on:** pkg-format, pkg-resolve, pkg-sign, pkg-install (the `PayloadStore` trait), pkg-payload (payload reader), pkg-state (package database), triggers-core, triggers-runner; thiserror.
- **Depended on by:** compose-fhs, compose-slice, compose-oci, compose-disk, compose-squashfs, pkg-cli (calls `compose()` from its `compose`, `build` and `sbom` commands).

## Public API surface

```rust
pub trait Composer {
    fn write_files(&mut self, closure: &Closure) -> Result<(), Error>;
    fn apply_drops(&mut self, closure: &Closure) -> Result<(), Error>;  // sysusers/tmpfiles/preset/factory
    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error>;
    fn finalize(self) -> Result<CompositionOutput, Error>;
}

pub enum TriggerMode { Online, Prebake }
pub struct TriggerResults { pub results: Vec<TriggerResult> }
pub struct CompositionOutput { pub artifact: PathBuf, pub triggers: TriggerResults }

pub fn compose<C: Composer>(
    composer: C,
    closure: Closure,
    mode: TriggerMode,
    repo: &RepoIndex,
    trusted_keys: &[pkg_sign::PublicKey],
) -> Result<CompositionOutput, Error>;

// Shared backend steps
pub fn extract_closure(closure: &Closure, repo: &RepoIndex,
                       store: &dyn PayloadStore, staging_dir: &Path) -> Result<(), Error>;
pub fn run_prebake_triggers(staging_dir: &Path, changed: &[PathBuf]) -> TriggerResults;
pub const PREBAKE_SOURCE_DATE_EPOCH: u64 = 1_767_225_600;  // 2026-01-01T00:00:00Z
pub fn run_prebake_triggers_at(staging_dir: &Path, changed: &[PathBuf],
                               source_date_epoch: u64) -> TriggerResults;  // panics below 86400
pub fn staged_paths(staging_dir: &Path) -> Result<Vec<PathBuf>, Error>;  // files + symlinks, `/`-rooted, sorted
pub fn prebake_staged(staging_dir: &Path) -> Result<TriggerResults, Error>; // staged_paths + run_prebake_triggers
pub use triggers_runner::STAGED_EPOCH_SECS;          // every image backend's tree epoch
pub fn path_within(path: &Path, dir: &Path) -> bool; // on resolved paths
pub const STATE_DIR: &str = "var/lib/pkg";
pub fn record_installed(staging: &Path, closure: &Closure, repo: &RepoIndex) -> Result<(), Error>;
pub fn record_roots(staging: &Path, roots: &Roots) -> Result<(), Error>;
pub fn exit_code(status: &ExitStatus) -> i32;       // -1 on signal death
pub fn spawn_missing(e: &io::Error) -> bool;        // NotFound

pub enum Error {
    ManifestMissing(Selected), SignatureUntrusted(Selected),
    SignatureInvalid { selected, source: pkg_sign::Error },
    Backend(Box<dyn Error + Send + Sync>),
    PayloadStore { sha256, source: io::Error }, PayloadExtract(pkg_payload::Error),
    State { path, detail },
    Staged { path, source: io::Error },   // staged_paths: unreadable dir or a special file
}

// Re-exports: pkg_resolve::{Closure, RepoIndex, Selected}, pkg_state::Roots,
// triggers_runner::TriggerResult. pkg_sign::PublicKey is not re-exported.
```

`staged_paths` is the one changed-path walk every offline backend hands
to prebake: each staged file and symlink, as the logical `/`-rooted path
trigger rules match on, sorted. Directories are structural and not
listed; a symlink to a directory is listed and not descended. Anything
else -- a fifo, socket or device node -- is `Error::Staged`: the payload
format has no such entries, so one in the tree came from somewhere it
should not have. `prebake_staged` is that walk and `run_prebake_triggers`
in one call.

`STAGED_EPOCH_SECS` is the mtime triggers-runner pins a staged tree's
trigger read paths to before prebake. A backend that re-dates its tree
(erofs `-T`, mksquashfs `-all-time`) must use this value: fc-cache
records directory mtimes in its caches, and an image dated otherwise
ships every font cache stale.

`path_within` says whether `path` lies at or below `dir` once both are
resolved: the deepest existing ancestor canonicalized, the rest applied
lexically, so symlinked parents and `..` do not hide an output inside
its own staging tree.

The `compose()` function runs the shared pipeline:

```
verify each .pkg-meta signature
materializer.write_files()        // per-file payload hashes verified here
materializer.apply_drops()
materializer.run_triggers(mode)
materializer.finalize()
```

If `finalize` returns empty trigger results, `compose()` fills them with what `run_triggers` returned.

Verification split:

- **Manifest signature** (step 1) is verified by `compose-core` itself
  against the caller-supplied `trusted_keys` trust anchor, before any
  composer method runs. Three failure modes:
  `Error::ManifestMissing` (closure references a `Selected` not in
  `repo`), `Error::SignatureUntrusted` (manifest's signing key is not
  in `trusted_keys`), and `Error::SignatureInvalid` (key or signature
  hex malformed, or signature does not verify against the manifest's
  canonical bytes). Removals and the old side of upgrades are not
  verified -- composition only needs trusted bytes for the input side.
- **Per-file payload hashes** (step 2) are verified by
  `pkg-payload::PayloadReader::extract_to` during `write_files`. The
  payload-extracting backends (slice, OCI, disk, squashfs) get this through
  `extract_closure`, which resolves each `Selected` to the same manifest
  step 1 trusted and surfaces a hash mismatch as `Error::PayloadExtract`.
  compose-fhs materializes through `pkg_install::Engine` instead. An
  `extract_to(Ok)` is the per-file verification signal.
- **Fetch** -- pulling `.pkg-meta` and `.pkg-data` bytes off the
  network or local cache -- is the caller's responsibility. The
  `RepoIndex` is passed in already populated; the backend supplies the
  `PayloadStore`.

`mode` is chosen by the caller (FHS install passes `Online`; the
offline backends pass `Prebake`). `trusted_keys` is populated
from the caller's trust source (TUF targets, BDFL keystore,
sigstore, ...); `compose-core` does not fetch keys, does not assume
a key store, and does not embed defaults.

`record_installed` / `record_roots` write the composed tree's package
database at `var/lib/pkg` using the same `pkg-state` transaction shape a
live `pkg install` uses, so the guest's own `pkg` sees its packages.
compose-oci, compose-disk and compose-squashfs call them; compose-fhs does not, because
`pkg_install::Engine` records as part of its own transaction.

## Key invariants

- Verification before any state mutation: a signature failure aborts `compose()` before any composer method runs, so no partial composition leaks.
- A backend error at any step aborts the rest of the pipeline.
- The installed set is always the `install` list plus the new side of each `upgrade`; `extract_closure` and `record_installed` use the same set, so the recorded database and the extracted files cannot disagree.
- Online vs prebaked trigger timing is the backend's responsibility, but `compose-core` tells it which; `mode` is passed to `run_triggers` verbatim.
- `apply_drops` handles sysusers.d, tmpfiles.d, systemd-preset, factory in a backend-defined way.
- Prebake triggers see `SOURCE_DATE_EPOCH`, chosen here so every offline backend agrees: `run_prebake_triggers` passes `PREBAKE_SOURCE_DATE_EPOCH`, a fixed past date, and `run_prebake_triggers_at` lets a backend pass its own. Without it `systemd-sysusers` dates every `/etc/shadow` last-change field with the compose day. It is a real date, not the `1` a backend pins mtimes to: below one day sysusers writes last-change 0, which shadow reads as "password must be changed at next login". A constant rather than a value derived from the closure, because package epochs are hashed from the N-V-R (`docs/design/build.md`) and carry no date worth inheriting.
- Deterministic output per backend for the same closure is a trait contract on implementors; `compose()` adds no timestamps, PRNG or environment reads, but compose-core does not test it.

## Test requirements

- **Unit:** the trait surface; pipeline orchestration.
- **Integration:** each backend produces correct output for a small fixture closure.
- **Determinism:** same closure -> same output bytes (per backend).

## Acceptance criteria for MVP

- [x] All five composition backends implement the trait (compose-fhs, compose-slice, compose-oci, compose-disk, compose-squashfs); correctness is asserted in each backend's own tests, not here.
- [x] Pipeline catches verification failures before mutation (`tests/pipeline.rs`: missing, untrusted, tampered and malformed-signature cases).
- [x] Coverage >=90%. Re-measured 2026-09-24 after `tests/state.rs` and `tests/extract.rs` landed: 99.10% region / 99.57% line.
