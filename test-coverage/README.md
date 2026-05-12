# test-coverage

Per-crate coverage thresholds and the CI gate configuration that enforces
them. `cargo-llvm-cov` is the measurement tool; the floors live in
[`config.toml`](config.toml); the CI driver schedule lives in
[`ci/schedule.toml`](ci/schedule.toml).

Component spec: [`../docs/components/test-coverage.md`](../docs/components/test-coverage.md).
Working notes: [`CLAUDE.md`](CLAUDE.md) (per-developer; not committed).
Status: [`STATUS.toml`](STATUS.toml).

## Layout

```
test-coverage/
+-- config.toml          per-crate threshold floors (the gate truth)
+-- ci/
|   +-- schedule.toml    when the CI driver runs the gate + what it emits
|   +-- badge.svg        coverage badge (deferred; emitted by CI when wired)
+-- README.md
+-- STATUS.toml
```

`config.toml` is the source of truth for floors. The CI driver reads it,
invokes `cargo llvm-cov` per crate, parses the JSON summary, and fails if
any of `region`, `line`, or `function` falls below that crate's `floor`.

## Tool choice -- `cargo-llvm-cov`

The component spec leaves the tool TBD between `tarpaulin` and
`cargo-llvm-cov`. Picked `cargo-llvm-cov` because:

- `test-repro` already runs it to verify the >=90% gate on itself; its
  STATUS notes record region/line/function as three separate numbers
  from the same tool. Standardising avoids two coverage tools with
  divergent numbers.
- llvm source-based coverage is more accurate than tarpaulin's
  ptrace-based line counting on optimised builds.
- llvm-cov is in upstream `cargo` extension territory and works on
  stable rust without nightly.

Switching tools later is a config edit (`defaults.tool` in
`config.toml`) plus a driver swap; the per-crate floors do not change.

## Running the gate locally

For a single crate:

```
cargo llvm-cov -p <crate> --json --summary-only
```

For the whole workspace:

```
cargo llvm-cov --workspace --json --summary-only
```

Read off region / line / function for the crate(s) of interest and
compare against the floor in `config.toml`. The CI driver does this
automatically once wired; until then, the gate is run by hand on
demand, the same way `test-repro`'s coverage check is.

## Tiers and floors

`config.toml` groups crates into tiers, each with a default floor:

| Tier         | Floor | Members |
|--------------|-------|---------|
| `crypto`     | 95 %  | `pkg-sign`, `pkg-tuf` |
| `parsing`    | 95 %  | `pkg-format`, `pkg-payload`, `autobuilder-license` (and `pkg-tar` when it joins) |
| `state`      | 90 %  | `pkg-build`, `pkg-install`, `pkg-resolve`, `pkg-gc`, `pkg-state`, `pkg-sandbox`, `compose-core`, `autobuilder-classify`, `autobuilder-patch` |
| `test_infra` | 90 %  | `test-repro`, `test-vm` |
| `cli_glue`   | 85 %  | `pkg-lua`, `triggers-core`, `triggers-runner` |
| `frontend`   | TBD   | `manifest-diff-ui`, `submission-ui` (non-Rust; separate gate) |

`tier` is informational; `floor` is the enforced number. Per-crate
overrides win when present.

Crates that exist as directories but are not yet in
`Cargo.toml::workspace.members` live under `[pending.*]`. The gate
skips them until they join; pre-declaring tiers means adding a member
to the workspace does not also require editing `config.toml`.

## What's not here yet

- The driver that turns `config.toml` + `cargo llvm-cov` output into a
  pass / fail verdict. CI substrate does not exist at the workspace
  level yet; see workspace [`CLAUDE.md`](../CLAUDE.md).
- Trend tracking storage. `config.toml` sets `trend_metric = "line"`
  but where the time-series lives (git branch? artifact? external
  service?) is a downstream call once CI lands.
- `ci/badge.svg`. Emitted by the driver on green; trivial to add once
  the driver exists.

These are tracked in [`STATUS.toml`](STATUS.toml).

## Pairing with `test-mutation`

Coverage is a signal, not a quality measure: lines can be covered by
tests that would still pass if the logic under them were deleted.
`test-mutation` (cargo-mutants) catches that class; the two gates are
complementary, not redundant. See
[`../docs/design/testing.md`](../docs/design/testing.md).
