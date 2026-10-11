# test-coverage

**Layer:** Test infrastructure
**Status:** Implementing (~75%); `api_stable = false`. See [`STATUS.toml`](../../test-coverage/STATUS.toml).

## Purpose

Coverage measurement. The tool is `cargo-llvm-cov` (picked over tarpaulin: source-based llvm coverage, stable rust, one tool across the workspace). Per-crate floors live in a config file; a small gate crate scores `cargo llvm-cov` JSON exports against them. CI enforcement and trend tracking are declared but not wired.

## Position in architecture

- **Depends on:** `cargo-llvm-cov` (external tool; the caller runs it, the gate only reads its JSON). The gate crate depends on `serde`, `serde_json`, `toml`, `thiserror` -- no workspace crates.
- **Depended on by:** no workspace crate. Intended consumer is the CI quality gate, which does not exist yet; today the gate is run by hand.

## Configuration

```
test-coverage/
+-- config.toml          # per-crate floors (the gate truth)
+-- ci/
|   +-- schedule.toml    # declared CI runs (PR, push:main, weekly cron), trend + badge settings
+-- gate/                # test-coverage-gate crate: lib + binary
+-- README.md
+-- STATUS.toml
```

`ci/badge.svg` is declared in `ci/schedule.toml` but not produced; `[trend] storage` is still `TBD`.

`config.toml` sections: `[defaults]` (`tool`, `metrics = ["region", "line", "function"]`, `fail_under = 90.0`, `report_format`, `trend_metric = "line"`), `[tiers]` (tier name -> floor), `[crates.<name>]` (`tier`, `floor`) for crates the gate measures, and `[pending.<name>]` for pre-tiered crates the gate skips. Any other section or key is a parse error. `tool`, `report_format`, `[tiers]` and `tier` are informational: accepted, never enforced, and not exposed by the gate's API.

Per-crate threshold defaults (the tiers in `config.toml`):

- Crypto / parsing crates: >=95%
- State / install / build / composition: >=90%
- Test infrastructure: >=90%
- CLI / glue: >=85%
- Frontend (manifest-diff-ui, submission-ui): separate threshold (frontend tooling); tier floor is a `0.0` placeholder and both sit under `[pending.*]`

`[crates.*]` currently lists 19 crates; the workspace has 81 members. Members with no `[crates.*]` entry are not measured by `verify-all`, and a single-crate `verify` of one (a typo, or a `[pending.*]`-only crate) is a usage error (exit 2) rather than a score against `defaults.fail_under`.

## Public API surface

Crate `test-coverage-gate` (`test-coverage/gate/`):

```rust
pub fn load_config(path: &Path) -> Result<Config, Error>;
pub fn parse_config(text: &str, path: &Path) -> Result<Config, Error>;  // path labels errors only
pub fn parse_llvm_cov_report(text: &str) -> Result<CoverageReport, Error>;
pub fn load_report(path: &Path) -> Result<CoverageReport, Error>;   // Io error names the path
pub fn verify_crate(crate_name: &str, report: &CoverageReport, config: &Config) -> CrateVerdict;
pub fn verify_all(config: &Config, reports_dir: &Path) -> Result<Verdict, Error>;

pub struct Config { defaults: Defaults, crates: BTreeMap<String, CrateThreshold> }
pub struct Defaults { metrics: Vec<Metric>, fail_under: f64 }
pub struct CrateThreshold { floor: f64 }
pub struct CoverageReport { regions, lines, functions, branches: MetricSummary }
pub struct MetricSummary { count: u64, covered: u64 }      // percent() -> Option<f64>
pub enum Metric { Region, Line, Function, Branch }      // as_str(), parse()
pub struct CrateVerdict { crate_name, floor: f64, measurements: Vec<MetricResult>, passed: bool }
pub struct MetricResult { metric: Metric, percent: Option<f64>, floor: f64, passed: bool }
pub struct Verdict { crates: Vec<CrateVerdict>, passed: bool }
pub enum Error { Io, ConfigParse, ConfigInvalid, ReportParse, MissingReport }
```

Binary `test-coverage-gate` (hand-rolled argv, no clap):

```
test-coverage-gate verify     --config <toml> --crate <name> --report <json>
test-coverage-gate verify-all --config <toml> --reports <dir>    # reads <dir>/<crate>.json
```

Exit codes: 0 pass, 1 floor breach, 2 usage, 3 io / parse. Usage errors name the offending flag (`flag --config needs a value`, `missing required --report`); a flag whose next word starts with `--` has no value. IO errors name the path.

Not implemented: running `cargo llvm-cov` from the gate (JSON-in, verdict-out by design), trend storage, badge emission, CI driver.

## Key invariants

- Coverage is a *signal*, not a quality measure. Pair with `test-mutation` to make it meaningful.
- Every metric in `defaults.metrics` must be `>=` the crate's floor; any one below fails the crate. Metrics not listed (branch, by default) are parsed but never gate.
- A metric's percent is derived as `covered * 100 / count`; the report's own `percent` field is ignored. A metric with `count = 0` is N/A (printed `n/a`): it neither passes nor fails the crate by itself, so a crate with no functions is judged on its other enforced metrics only.
- A report must carry `count` and `covered` for `regions`, `lines` and `functions` (llvm-cov always emits them); a missing block or `covered > count` is a parse error (exit 3). Only `branches` may be absent (older llvm-cov), which reads as `count = 0`, N/A.
- `floor` is the enforced number; `tier` is informational only. The CLI refuses to score a crate with no `[crates.*]` entry; only the library's `verify_crate` falls back to `defaults.fail_under` for one.
- Config is validated at load: unknown sections and keys are rejected, every floor (`[pending.*]` included) and `fail_under` must be in 0..=100 (NaN rejected), `defaults.metrics` must be non-empty, metric names (`trend_metric` included) must be known, and at least one `[crates.*]` entry must exist so the gate cannot pass vacuously.
- `verify-all` fails closed: a `[crates.*]` entry with no `<crate>.json` in the reports directory is an error (`MissingReport`, exit 3), not a skip. `[pending.*]` entries are never checked.
- The on-disk `config.toml` is parsed by the gate's own tests, so a schema change without a parser change fails the build rather than CI.
- Per-crate enforcement in CI and trend tracking are not in force yet: no CI substrate runs the gate.

## Acceptance criteria for MVP

- [x] Per-crate coverage thresholds declared (`config.toml`, 19 `[crates.*]` entries plus `[pending.*]`).
- [x] Per-crate coverage measured and scored locally: `cargo llvm-cov -p <crate> --json --summary-only` piped into `test-coverage-gate verify`. The gate itself measured 94.2% region / 95.7% line / 95.6% function at the 2026-09-30 review, before the CLI arg-path tests landed (49 tests now: 32 unit, 15 CLI, 2 public-API).
- [ ] CI enforces per-crate thresholds. Gate logic exists; blocked on a workspace CI substrate to invoke it.
- [ ] Coverage trend visible. `trend_metric` and `ci/schedule.toml [trend]` are declared; storage is unpicked.
- [ ] `[crates.*]` covers every workspace member (19 of 81 today).
