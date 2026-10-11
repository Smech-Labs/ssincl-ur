# test-mutation

Workspace-wide `cargo-mutants` configuration plus a per-crate CI schedule.

Component spec: [`../docs/components/test-mutation.md`](../docs/components/test-mutation.md).
Testing strategy: [`../docs/design/testing.md`](../docs/design/testing.md).

## What it is

`cargo-mutants` runs the workspace test suites against systematically
mutated versions of the source -- swapping `==` for `!=`, replacing
function bodies with `Ok(())`, deleting branches. A test suite that
catches a mutant ("CaughtMutant") proves the suite distinguishes the
real behavior from the broken one. A surviving mutant ("MissedMutant")
proves the suite is blind to that change -- the line was covered but
not meaningfully tested.

Pairs with `test-coverage`: coverage tells you which lines run; mutation
testing tells you which of those covered lines are tested with intent.

## Layout

```
test-mutation/
+-- config.toml          (workspace-wide cargo-mutants config)
+-- ci/
|   +-- schedule.toml    (per-crate frequency, time cap, kill-rate target)
+-- README.md
+-- STATUS.toml
```

## Run locally

Single crate (matches what CI does per `ci/schedule.toml` entry):

```
cargo mutants --config test-mutation/config.toml \
              --package pkg-sign
```

Whole workspace (slow; use sparingly):

```
cargo mutants --config test-mutation/config.toml
```

### TMPDIR caveat

cargo-mutants makes a per-job scratch copy of the workspace, which
includes `target/`. On this workspace that is ~6 GB; default `/tmp`
on Linux is often a tmpfs with a small per-user quota and runs out
during a multi-job run. Redirect:

```
export TMPDIR=$HOME/cargo-mutants-tmp        # or any path on a roomy fs
mkdir -p "$TMPDIR"
cargo mutants --config test-mutation/config.toml --package pkg-sign
```

Symptom when forgotten: every mutant comes back `Unviable` with
"Disk quota exceeded (os error 122)" in `mutants.out/debug.log` and
`mutants.out/caught.txt` is empty.

### Output

Output lands in `mutants.out/` at the workspace root. Key files:

- `caught.txt`   -- mutants the test suite killed.
- `missed.txt`   -- mutants the test suite let through (these are the bugs).
- `unviable.txt` -- mutants that did not compile (tooling artefact, ignore).
- `timeout.txt`  -- mutants whose tests ran past `timeout_multiplier` (scored as missed).
- `outcomes.json`-- machine-readable per-mutant verdict (CI parses this).

`mutants.out/` is `.gitignore`d at the workspace root.

## Gate runner

`ci/schedule.toml` is the contract; `gate/` is the runner that
enforces it.

```
# one crate against one outcomes file
cargo run --bin test-mutation-gate -- verify \
    --schedule test-mutation/ci/schedule.toml \
    --crate    pkg-sign \
    --outcomes mutants.out/outcomes.json

# every crate in the schedule against per-crate outcomes
cargo run --bin test-mutation-gate -- verify-all \
    --schedule     test-mutation/ci/schedule.toml \
    --outcomes-dir path/to/per-crate-outcomes/
```

The gate parses each outcomes.json, groups by package, and computes:

```
kill_rate = caught / (caught + missed + timeout) * 100
```

`Unviable` is excluded from the denominator: a mutant that does not
compile says nothing about the test suite. `Timeout` counts as missed:
cargo-mutants reports a hung test run as a timeout, and a suite that
hangs on a mutant has not caught it. A run with zero scored mutants
does NOT pass -- the operator must investigate.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | every crate cleared its kill_rate_target |
| 1 | one or more crates fell below their kill_rate_target |
| 2 | usage error |
| 3 | io / parse error |

## CI driver shape

No CI driver exists in the tree yet; this is the intended shape. Until
one does, `frequency` and `max_run_seconds` in the schedule are not
enforced. The driver would iterate the schedule entries, invoke
`cargo mutants` once per crate, collect each `mutants.out/outcomes.json`
into a shared directory under its `<crate-id>.json` filename, then call
`test-mutation-gate verify-all` to produce a single PASS/FAIL verdict.

## Add a new crate

Wait until the crate is in `mvp` phase per its `STATUS.toml` and its
tests pass. Then:

1. Add a `[[crate]]` block to `ci/schedule.toml`.
2. Run locally once to confirm:
   ```
   cargo mutants --config test-mutation/config.toml --package <crate>
   ```
3. Record the observed kill rate in this crate's `STATUS.toml` notes.
   If it is already at or above `kill_rate_target`, leave the target
   as-is. If it is below, decide:
   - The test suite needs work: keep the target, file a follow-up.
   - The surviving mutants are dead code: delete the code.
   - The mutants are intentionally indistinguishable (e.g., the
     ordering of two commutative operations): add an `examine_re` or
     `exclude_re` to a crate-local `.cargo/mutants.toml`, with a
     comment explaining why.
4. Update `STATUS.toml` here via the atomic-rename protocol in
   [`../docs/design/status.md`](../docs/design/status.md).

## Triage workflow for a missed mutant

1. CI reports `missed.txt` non-empty (or kill rate below target).
2. Pull the mutant from `mutants.out/missed.txt` -- it cites file,
   line, and the mutation applied.
3. The diff for that exact mutant is at
   `mutants.out/diff/<sanitized-name>.diff`.
4. Decide which of the three triage outcomes above applies, then
   apply the fix and re-run.
