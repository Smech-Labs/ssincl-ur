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
- `timeout.txt`  -- mutants whose tests ran past `timeout_multiplier`.
- `outcomes.json`-- machine-readable per-mutant verdict (CI parses this).

`mutants.out/` is `.gitignore`d at the workspace root.

## CI schedule

`ci/schedule.toml` is the contract. The CI runner iterates the
`[[crate]]` entries, invokes `cargo mutants --config ... --package <id>`
for each, parses `outcomes.json`, and groups outcomes:

```
kill_rate = caught / (caught + missed) * 100
```

`Unviable` and `Timeout` are excluded from the denominator: they are
properties of the mutation engine, not of the test suite.

If `kill_rate < kill_rate_target` for any crate, CI fails the run.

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
