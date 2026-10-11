# test-mutation

**Layer:** Test infrastructure
**Status:** Implementing (~95%); `api_stable = false`. See [`STATUS.toml`](../../test-mutation/STATUS.toml).

## Purpose

`cargo-mutants` integration. Catches the "covered but logic-deletable" failure mode -- code that has test coverage by line, but no test would notice if the logic were subtly wrong. Pairs with `test-coverage` to make coverage meaningful.

The component is two parts: shared cargo-mutants configuration plus a per-crate schedule (plain files, no crate), and `test-mutation-gate`, a small workspace crate that turns a cargo-mutants `outcomes.json` into a pass/fail verdict against the schedule's kill-rate targets.

## Position in architecture

- **Depends on:** cargo-mutants (external tool, verified against 27.0.0 and 27.1.0). The gate crate depends only on `serde`, `serde_json`, `toml`, `thiserror` (`tempfile` for tests); no workspace crates.
- **Depended on by:** nothing yet. No workspace crate depends on `test-mutation-gate`, and there is no CI driver in the tree that invokes it; runs are manual. The CI driver is the recorded external blocker.

## Layout

```
test-mutation/
+-- config.toml          # workspace-wide cargo-mutants config (--config)
+-- ci/
|   +-- schedule.toml    # [[crate]] entries: id, kill_rate_target, frequency, ...
+-- README.md            # local invocation, gate contract, triage workflow
+-- gate/                # test-mutation-gate crate (lib + bin)
```

`config.toml` sets `exclude_globs` (build.rs, target, mutants.out), `test_tool = "cargo"`, `timeout_multiplier = 5.0`, `minimum_test_timeout = 30`, and `copy_vcs = true` (a crate whose build reads git metadata, e.g. `version-stamp`, otherwise fails its own baseline in cargo-mutants' `.git`-less scratch copy).

`ci/schedule.toml` gates five crates, all at 80%: `pkg-sign` (crypto), `pkg-format`, `pkg-payload`, `pkg-tar` (parsing) nightly, and `pkg-tuf` weekly. `frequency`, `max_run_seconds`, `classification` and `description` are for the (unbuilt) CI driver; the gate reads only `id` and `kill_rate_target`.

## Public API surface

```rust
// test-mutation-gate (lib)
pub struct Schedule { pub crates: Vec<CrateTarget> }       // Schedule::find(&str)
pub struct CrateTarget { pub id: String, pub kill_rate_target: u32 }
pub fn load_schedule(path: &Path) -> Result<Schedule, Error>;

pub struct Counts { pub caught: u32, pub missed: u32, pub unviable: u32, pub timeout: u32 }
impl Counts { pub fn scored(&self) -> u32; pub fn kill_rate(&self) -> Option<f64>; }
pub struct Outcomes { pub by_package: BTreeMap<String, Counts> }   // Outcomes::get(&str)
pub fn parse_outcomes(path: &Path) -> Result<Outcomes, Error>;

pub struct CrateVerdict { pub id: String, pub target: u32, pub counts: Counts,
                          pub kill_rate: Option<f64>, pub passed: bool }
pub struct Verdict { pub crates: Vec<CrateVerdict>, pub passed: bool }
pub fn verify_crate(id: &str, outcomes: &Outcomes, schedule: &Schedule) -> Result<CrateVerdict, Error>;
pub fn verify_all(schedule: &Schedule, outcomes_dir: &Path) -> Result<Verdict, Error>;

#[cfg(feature = "fuzz")] pub mod fuzz;   // parse_outcomes/parse_schedule over &[u8] for test-fuzz

pub enum Error { Io, ParseSchedule, ParseOutcomes, OutcomesSchema, UnknownCrate, NoMutants,
                 EmptySchedule, DuplicateCrate, InvalidTarget }
```

CLI (`test-mutation-gate`):

```
test-mutation-gate verify     --schedule <toml> --crate <id> --outcomes <json>
test-mutation-gate verify-all --schedule <toml> --outcomes-dir <dir>   # reads <dir>/<id>.json
```

Exit codes: 0 all pass, 1 a crate below target (or missing outcomes), 2 usage, 3 i/o or parse error.

## Key invariants

- Kill rate is `caught / (caught + missed + timeout) * 100`. `Unviable` is excluded from the denominator (a mutant that does not compile says nothing about the tests). `Timeout` counts as missed: cargo-mutants reports a hung test run as a timeout, and a suite that hangs on a mutant has not caught it, so 1 caught plus 500 timeouts is 0.2%, not 100%.
- A crate with zero scored mutants does not pass; "pass by zero" is never the default.
- In `verify-all`, an absent `<id>.json` (NotFound) is a FAIL verdict (exit 1, reported alongside the others: a crashed run for one crate). Any other stat or read error, a malformed file, and a file that holds no mutants for the crate's package (a wrong package name) are hard errors (exit 3).
- Schedule load rejects a `kill_rate_target` above 100, a schedule with no `[[crate]]` entries, a crate id declared twice, and an unknown top-level key (a misspelled `[[crates]]` would otherwise read as an empty schedule). Unknown keys inside a `[[crate]]` entry and unknown `outcomes.json` fields are ignored, so new cargo-mutants or schedule fields do not break the gate. Unknown values are not: a scenario other than `"Baseline"` or `{"Mutant": {...}}`, or a mutant summary other than `CaughtMutant`, `MissedMutant`, `Unviable`, `Timeout`, is an `OutcomesSchema` error (exit 3) naming the value, so a renamed tag reads as schema drift rather than a silent zero.
- An empty schedule never passes: `verify_all` over zero crates reports `passed = false`.
- Mutation testing is expensive; intended to run on a schedule (nightly/weekly), not every PR. Not enforced: nothing runs it on a schedule yet.
- Mutants that survive get reviewed; sometimes the answer is "add a test," sometimes "this code is dead." Findings in other crates are reported to their owners, not fixed from this lane.

## Acceptance criteria for MVP

- [x] cargo-mutants runs against the workspace (every scheduled crate, plus sweeps of most mvp-or-later crates; results in `STATUS.toml`).
- [ ] Per-crate kill rates tracked in CI. The gate computes and reports them; no CI driver invokes it.
- [x] >=80% kill-rate gate implemented for the crypto and parsing crates in the schedule (pass and fail paths tested in `gate/tests/`). Enforcement waits on the CI driver.
- [x] Gate crate tested: 46 tests (21 library, 25 CLI) plus two test-fuzz harnesses (`test-mutation-gate-parse-outcomes`, `-parse-schedule`). Last measured line coverage 82% (2026-09-30, before the 2026-10-10 test additions); `cargo llvm-cov` is broken on the current toolchain, so not re-measured.
