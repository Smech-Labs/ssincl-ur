# bump-watcher

**Layer:** Autobuilder
**Status:** MVP; `api_stable = false`. See [`STATUS.toml`](../../bump-watcher/STATUS.toml).

## Purpose

The level-triggered ABI-drift reconciler. Every pass it re-derives the
promoted winner set of each watched repo, finds winners that require an
ABI capability no winner provides any more (a dependency's soname was
bumped), and seeds a release-bumped rebuild of each stranded consumer
through designer-mcp. It is the safety net under designer's
edge-triggered cascade: whatever way a bump landed, the next pass sees
the drift. Design: [`docs/design/abi-rebuild.md`](../design/abi-rebuild.md)
("`bump-watcher` is the level-triggered safety net").

## Position in architecture

- **Depends on:** `autobuilder-rebuild` (`AbiCap`, provides/requires
  classification), `pkg-format` (manifests), `pkg-resolve` (N-V-R
  order), `repo-layout`, `deploy-env` (paths), `mcp-stdio`
  (`SpawnedClient` to designer-mcp), `version-stamp`, `rusqlite`, `toml`,
  `serde_json`. No unsafe code.
- **Depended on by:** nothing in the workspace. It runs as
  `bump-watcher.service` (`bump-watcher watch`, user `dispatch`, enabled
  by preset) and files into designer, whose closures carry the rebuilds
  to promotion.

## CLI

```
bump-watcher scan --repo <repo> [--repo <repo>...] --pins <pins.toml>
                  [--floor <buildroot>] [--json]
bump-watcher watch [--once] [--dry-run]
bump-watcher version
```

- **`scan`** is report-only. Winners are the `[pins]` table of a
  `pins.toml` resolved across the `--repo` chain in priority order. It
  prints one `STALE` or `MISSING` line per unsatisfied requirement (or the
  `Drift` list as JSON). Exit 0 for no stale drift, 1 when any is stale,
  2 for usage errors, an unreadable or unparsable pins file, no pins, or
  no winners resolved. Malformed pin entries are reported and ignored.
- **`watch`** runs the reconcile loop. `--once` runs one pass and exits 1
  if discovery or reconcile failed or any seed could not be filed or
  recorded. `--dry-run` reports what it would seed and contacts no
  designer.

## Configuration

`bump-watcher.toml` under the layout's sysconf directory
(`/etc/dispatcher/`); every key is optional and a missing file uses the
defaults:

```toml
interval_secs   = 900                # pass interval
floor           = "Buildroot-1.5"    # repo name under the layout's repos/
designer_mcp    = "/abs/designer-mcp"  # default: sibling of this executable
dispatch_config = "/abs/topology.toml" # default: <statedir>/topology.toml

[[layer]]                            # optional; overrides discovery entirely
registry = "base"
repo     = "Base"
closure  = "base-bumps"              # default "<registry>-bumps"
```

With no `[[layer]]`, layers are discovered from the dispatcher's
topology on **every pass**, so a registry or watch flag changed at
runtime takes effect without a restart, and an empty set idles rather
than exits. Each `default_mode = "release"` registry becomes a layer:
its canonical root is the registry's `local_path`, its repo the primary
`[[stage_repos]]` entry that `realizes` it, its closure the registry's
`closure` (default `<name>-bumps`). A registry with no primary realizing
repo, or whose repo has `watch_bump = false`, is skipped with a note
logged when the skip set changes. Seed state lives in
`<statedir>/state/bump-watcher/state.db`.

## Library surface

```rust
pub struct RecipeAbi { pub recipe, pub version, pub release, pub provides, pub requires }
pub struct RepoAbi { pub recipes: BTreeMap<String, RecipeAbi> }
impl RepoAbi {
    pub fn load_pinned_chain(chain: &[&Path], pins: &Pins) -> (Self, Vec<String>);
    pub fn load_disk_max(stage_root: &Path) -> Self;       // floor only
    pub fn provided_caps(&self) -> BTreeSet<AbiCap>;
}
pub type Pins = BTreeMap<String, (String, u32)>;
pub fn parse_pins(text: &str) -> Result<(Pins, Vec<String>), String>;
pub fn registry_pins(registry_root: &Path) -> Pins;
pub enum DriftKind { Stale, Missing }
pub struct Drift { pub recipe, pub nvr, pub cap, pub kind,
                   pub bumped_provider, pub provider_nvr, pub provided_cap }
pub fn compute_drift(repo: &RepoAbi, floor: &RepoAbi) -> Vec<Drift>;   // sorted

// watch: Layer, Reconciler::reconcile_once, Summary, Seeder, DryRunSeeder, watch()
// seed:  Designer (spawned designer-mcp per call), RedoReceipt
// config: resolve, Resolved, LayerSource, Discovery, designer_mcp_beside
// db:    Db (SQLite seed ledger), SeedRecord
```

## Key invariants

- **Winners are pointers, not disk maxima.** `watch` takes each layer's
  pins from its canonical registry (`registry.toml` plus each
  `recipe.toml`'s version and release); the first layer owning a recipe
  wins it and owns its seeding. A pinned N-V-R is read from the first
  chain repo carrying it; a missing release falls back to the newest
  published release of the pinned version, with a note. A different
  version on disk (reverted-away, never promoted) is never a winner: it
  would invent a phantom bump. `load_disk_max` is used only for the
  floor.
- **Drift classification.** A required capability no winner provides is
  `Stale` when some winner provides the same base at another token (a
  soname major move, or a rustlib rebuilt to a new hash); this is checked
  before the floor, so a frozen floor listing the pre-bump provider cannot
  hide it. Otherwise a floor provide satisfies it, and otherwise it is
  `Missing` (informational, never seeded).
- **Only `soname:` and `perlapi:` drift is seeded.** `rustlib:` drift is
  counted as report-only and summarized as one note per stranding
  provider: its repair is a lock re-plan, not per-edge seeds.
- **Seed once per signature.** A seed is a designer-mcp `redo` with
  `origin = "abi"` and the capability vector as `cause`
  (`libhogweed.so.6 -> libhogweed.so.8 from nettle`), into the owning
  layer's closure, created on first use (`closure_create`; an existing
  closure that is not active yields a note). Each (consumer, provider,
  provider N-V-R, closure) is recorded and skipped on later passes; a
  consumer is redone at most once per pass. Folding the closure into the
  key means a consumer that moved registries re-seeds into its new one.
- **Stuck seeds are reported, never re-seeded.** A skipped consumer whose
  seed is over six hours old and whose target designer reports `blocked`
  or `abandoned` gets a `STUCK:` note. A dry run cannot ask, so it names
  such a seed as of unknown state.
- **Every designer call has a deadline.** One designer-mcp process is
  spawned per call and killed after 600 s; the call fails and the next
  pass retries.
- **Failures are notes, not aborts.** A failed redo or seed record
  counts in `Summary.failed` with a note; a reconcile error is logged and
  the loop continues.

## Testing

Unit tests per module; `tests/scan.rs` (drift over fixture repos),
`tests/seed.rs` (a fake designer-mcp), `tests/cli.rs` (exit codes) and
`tests/version_flag.rs`.
