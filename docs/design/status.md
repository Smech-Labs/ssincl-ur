# Status protocol

Each component reports its current status via a `STATUS.toml` file at the component directory root. Status is committed to git; updates are intentional changes that show up in the history.

This is the cross-component coordination surface: when component A depends on B, A's developer (or AI agent) checks B's `STATUS.toml` to know if it's safe to consume B's API.

## Schema

```toml
phase = "design"           # design | scaffolded | implementing | mvp | stable | deprecated
api_stable = false         # public API safe for downstream consumption?
spec = "docs/components/pkg-format.md"
progress_pct = 0           # rough estimate, 0-100
last_updated = "2026-05-09"
notes = "Component spec drafted; crate not yet scaffolded."

[blockers]
internal = []              # other component names blocking this work
external = []              # external blockers (deps, infra, decisions)
```

## `phase` enum

| Phase | Meaning |
|---|---|
| `design` | Component spec exists; no code yet. |
| `scaffolded` | Crate created; `cargo build` succeeds (might be a stub). |
| `implementing` | Active development; API may shift. |
| `mvp` | Acceptance criteria from `docs/components/<name>.md` are met. |
| `stable` | API stable; downstream consumption safe. |
| `deprecated` | Slated for removal; do not depend on it. |

## `api_stable`

Set to `true` only when the public API is safe for downstream components to depend on without expecting breaking changes. Independent of `phase`: a component can be in `implementing` phase with a stable API, or `mvp` with an API still in flux. Components that depend on this one should check `api_stable` before relying on its types.

## Update protocol

- Update on every phase transition.
- Update `last_updated` on every meaningful change (phase, api_stable, blockers, progress, notes).
- Update `notes` with a brief log of what changed (latest first).
- Update `blockers.internal` when an upstream component is blocking your progress; cite by component name.
- Update `progress_pct` roughly. The exact number isn't load-bearing, but trends matter.

## Write protocol: atomic rename (mandatory)

**All writers** -- humans, AI agents, CI scripts, internal tools -- must update `STATUS.toml` via atomic rename. Never write directly to the live file.

Procedure:

1. Read the current `STATUS.toml` if it exists.
2. Modify the in-memory representation.
3. Serialize to a sibling temp file `STATUS.toml.tmp`.
4. `fsync` the temp file so its bytes are durable.
5. `rename(2)` the temp file over `STATUS.toml`. POSIX guarantees this is atomic on the same filesystem.
6. On any error before the rename, delete the temp file. Never leave a stale `.tmp` lying around.

What this guarantees:

- **No partial writes.** Readers never see a half-written file. Either the old or the new content is visible at any instant.
- **Crash safety.** A SIGKILL during steps 3 or 4 leaves the live file untouched. Worst case: a stale `.tmp` that the next writer cleans up.

What this does NOT guarantee:

- **Lost updates** between concurrent writers. Two writers reading the same old state and racing to write still produce a last-writer-wins outcome at the rename step. The atomic-rename protocol ensures consistency, not coordination. Coordination is handled by the single-writer convention (one logical writer per component at a time) and ultimately by git when commits are pushed and merged.

### Shell

```sh
# emit TOML to STATUS.toml.tmp, then atomic-rename
{
    echo 'phase = "implementing"'
    echo 'last_updated = "2026-05-09"'
    # ... rest of fields ...
} > STATUS.toml.tmp
mv STATUS.toml.tmp STATUS.toml
```

`mv` on the same filesystem uses `rename(2)` and is atomic.

### Rust

Use `tempfile::NamedTempFile::persist` or an equivalent atomic-write helper:

```rust
use std::io::Write;
let dir = path.parent().unwrap_or(std::path::Path::new("."));
let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
tmp.write_all(content.as_bytes())?;
tmp.as_file().sync_all()?;
tmp.persist(path).map_err(|e| e.error)?;
```

A future `pkg-status` library should expose a single `write_status_atomic(path, status)` API and be the only sanctioned way for tools and agents to mutate `STATUS.toml`.

### Hard rule

Direct in-place writes to `STATUS.toml` -- including text-editor "save" without a tmp intermediate, `cat > STATUS.toml`, `echo > STATUS.toml`, programmatic `std::fs::write(path, ...)` calls, or any equivalent -- are not permitted. They violate the protocol and will eventually corrupt the file under unlucky timing.

## Cross-component monitoring

When working on a component that depends on others (see [`../dependency-graph.md`](../dependency-graph.md)), check the upstream's `STATUS.toml` before:

- Assuming an API is stable enough to consume (`api_stable = true`).
- Estimating ETA for your own work. If upstream is still in `design`, you cannot start `implementing`.
- Reporting blockers (cite the upstream's name in your `[blockers].internal`).

## Aggregation

Quick overview from the workspace root:

```
for f in $(find . -name STATUS.toml -not -path './.git/*'); do echo === $f ===; cat $f; echo; done
```

A dedicated aggregator tool (writing a Markdown dashboard to `docs/STATUS.md`) can be added under `tools/` when there's enough motion to warrant one. Until then, the raw `STATUS.toml` files are the source of truth.

## Why TOML

Status is structured data: an enum, a boolean, a percentage, a date, lists. Markdown invites freeform drift; TOML constrains the shape so every component reports comparably. The `notes` field stays freeform.

## Why committed (not gitignored like CLAUDE.md)

`STATUS.toml` reports objective project state visible to all contributors and consumers. Updates are intentional; the git log is a useful changelog. `CLAUDE.md` is per-developer working notes; `STATUS.toml` is shared project state.
