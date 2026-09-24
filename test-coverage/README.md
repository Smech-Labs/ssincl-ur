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
+-- gate/                test-coverage-gate crate: lib + binary
+-- README.md
+-- STATUS.toml
```

`config.toml` is the source of truth for floors. The `test-coverage-gate`
binary reads it together with a `cargo llvm-cov` JSON export per crate
and fails if any of `region`, `line`, or `function` falls below that
crate's `floor`. The gate does not run `cargo llvm-cov` itself.

## Tool choice -- `cargo-llvm-cov`

Picked `cargo-llvm-cov` over `tarpaulin` because:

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
cargo llvm-cov -p <crate> --json --summary-only > <crate>.json
cargo run -p test-coverage-gate -- verify \
    --config test-coverage/config.toml --crate <crate> --report <crate>.json
```

For every `[crates.*]` entry, write one `<crate>.json` per crate into a
directory and run:

```
cargo run -p test-coverage-gate -- verify-all \
    --config test-coverage/config.toml --reports <dir>
```

`verify-all` fails closed on a missing `<crate>.json`. Exit codes: 0
pass, 1 floor breach, 2 usage, 3 io / parse. No CI substrate runs this
yet; it is run by hand.

## Tiers and floors

`config.toml` groups crates into tiers, each with a default floor:

| Tier         | Floor | Members |
|--------------|-------|---------|
| `crypto`     | 95 %  | `pkg-sign`, `pkg-tuf` |
| `parsing`    | 95 %  | `pkg-format`, `pkg-payload`, `autobuilder-license`, `pkg-tar` |
| `state`      | 90 %  | `pkg-build`, `pkg-install`, `pkg-resolve`, `pkg-gc`, `pkg-state`, `pkg-sandbox`, `compose-core`, `autobuilder-classify`, `autobuilder-patch` |
| `test_infra` | 90 %  | `test-repro` |
| `cli_glue`   | 85 %  | `pkg-lua`, `triggers-core`, `triggers-runner` |
| `frontend`   | TBD   | `manifest-diff-ui`, `submission-ui` (non-Rust; separate gate) |

`tier` is informational; `floor` is the enforced number. Per-crate
overrides win when present.

Only `[crates.*]` entries are measured by `verify-all`; workspace
members without one are not checked (most members today). `[pending.*]`
holds pre-tiered crates the gate skips; most of them are already
workspace members, and moving one to `[crates.*]` makes `verify-all`
require its report. A single-crate `verify` of a crate with no
`[crates.*]` entry scores it against `defaults.fail_under`.

## What's not here yet

- A CI driver that runs `cargo llvm-cov` per crate and feeds the gate.
  CI substrate does not exist at the workspace level yet.
- `[crates.*]` entries for every workspace member.
- Trend tracking storage. `config.toml` sets `trend_metric = "line"`
  but where the time-series lives (git branch? artifact? external
  service?) is a downstream call once CI lands.
- `ci/badge.svg`. Declared in `ci/schedule.toml`; emitted by the CI
  driver once it exists.

These are tracked in [`STATUS.toml`](STATUS.toml).

## Pairing with `test-mutation`

Coverage is a signal, not a quality measure: lines can be covered by
tests that would still pass if the logic under them were deleted.
`test-mutation` (cargo-mutants) catches that class; the two gates are
complementary, not redundant. See
[`../docs/design/testing.md`](../docs/design/testing.md).
