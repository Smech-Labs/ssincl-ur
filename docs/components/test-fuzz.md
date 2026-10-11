# test-fuzz

**Layer:** Test infrastructure
**Status:** Implementing (~75%); `api_stable = false`. See [`STATUS.toml`](../../test-fuzz/STATUS.toml).

## Purpose

`bolero` infrastructure for parser components. CI-scheduled continuous fuzzing per parser entry point. Corpus management -- every parser bug adds a regression entry to the corpus.

## Position in architecture

`test-fuzz` is not a cargo package and is not in the workspace. Each harness under `harnesses/` is its own crate with an empty `[workspace]` table, so `bolero` never enters the workspace dependency graph.

- **Depends on:** `bolero = "0.13"` (per harness), path deps on the crate under test (`pkg-format`, `pkg-payload`, `pkg-sign`, `pkg-tuf`, `autobuilder-malware`), and `test-corpus` for seed inputs (symlinks). Coverage-guided runs need `cargo-bolero`, `cargo-afl` + AFL++, and a rustup-managed stable toolchain.
- **Depended on by:** nothing at build time. The fuzzed crates list it as their fuzz-coverage provider in their own `STATUS.toml`.

## Why bolero, not cargo-fuzz

`cargo-fuzz` requires nightly rust because its libfuzzer instrumentation hangs off `-Zsanitizer=*` codegen flags. The workspace targets stable. `bolero` is a stable-rust harness driver that abstracts over multiple coverage-guided backends (AFL, honggfuzz, libfuzzer, kani); harness source code is engine-agnostic and the engine is selected at run time.

Default engine for CI is **AFL++** via `cargo-afl` -- stable rust, OSS-Fuzz pedigree, no nightly toolchain required. bolero's coverage instrumentation still passes `-Cpasses=sancov-module -Zsanitizer=address`; `--rustc-bootstrap` makes stable rustc accept them, and the ASAN runtime comes from the rustup `rust-std` component (Fedora's `rust-std-static` does not ship it). The harness source itself stays stable-only.

## Layout

```
test-fuzz/
+-- harnesses/
|   +-- pkg-format-parse/
|   |   +-- Cargo.toml                   (own [workspace], [profile.fuzz], bolero + path dep)
|   |   +-- src/lib.rs                   (empty; cargo needs a lib root)
|   |   +-- tests/
|   |   |   +-- parse_manifest.rs        (#[test] fn with bolero::check!().for_each)
|   |   +-- seed_corpus/
|   |       +-- parse_manifest/          (symlinks into ../../../../../test-corpus/)
|   +-- pkg-sign-decode-pubkey/          (same shape)
|   +-- ...
+-- ci/
|   +-- schedule.toml                    (per-harness weekly budget, run cap, engine)
+-- README.md                            (run instructions, AFL quirks, triage workflow)
+-- STATUS.toml
```

## Harnesses (as built)

Eight harness crates, ten bolero targets:

| Harness crate | Target(s) | Entry point | Seeds | In `schedule.toml` |
|---|---|---|---|---|
| `pkg-format-parse` | `parse_manifest` | `pkg_format::parse(&[u8])` | 38 (test-corpus) | yes |
| `pkg-format-index-decode` | `decode_index`, `decode_index_framed` | `pkg_format::index::decode(&[u8])`, raw / with the sha256 tail appended | 6 + 6 (encoded indexes) | yes |
| `pkg-format-parse-head` | `parse_head` | `pkg_format::parse_head` and `index::facet`, differential against `parse` | 25 (canonical test-corpus + FIX-1 smuggles) | yes |
| `pkg-format-parse-provenance` | `parse_record`, `parse_stub` | `pkg_format::provenance::parse_record` / `parse_stub` (UTF-8 filtered) | none | no |
| `pkg-sign-decode-pubkey` | `decode_pubkey` | `pkg_sign::decode_pubkey(&str)` (UTF-8 filtered) | 13 (test-corpus) | yes |
| `pkg-sign-signature-from-hex` | `signature_from_hex` | `pkg_sign::Signature::from_hex(&str)` (UTF-8 filtered) | 13 (test-corpus) | yes |
| `pkg-tuf-parse-root` | `parse_root` | `pkg_tuf::Signed::<Root>::parse(&[u8])` | 5 (test-corpus) | yes |
| `pkg-payload-open` | `open_payload` | `pkg_payload::open(cursor, &manifest).verify_only()` against a fixed 03-symlink reference manifest | 9 (test-corpus) | yes |
| `malware-scan-source` | `scan_source_bytes`, `scan_source_path` | `autobuilder_malware::SourceScan` over file bytes / entry path + symlink target | 18 (in-harness files) | no |
| `test-coverage-gate-parse-config` | `parse_config` | `test_coverage_gate::parse_config(&str, &Path)` (UTF-8 filtered); accepted configs have crates and in-range floors | 3 (workspace config.toml symlink + 2 in-harness files) | yes |
| `test-coverage-gate-parse-report` | `parse_report` | `test_coverage_gate::parse_llvm_cov_report(&str)` (UTF-8 filtered); accepted metrics have covered <= count | 3 (in-harness files) | yes |
| `test-mutation-gate-parse-outcomes` | `parse_outcomes` | `test_mutation_gate::fuzz::parse_outcomes(&[u8])` (UTF-8 filtered); an accepted file counts no more mutants than it has outcomes, and every kill rate is 0..=100 | 8 (in-harness files, incl. a cargo-mutants 27.1.0 fixture) | yes |
| `test-mutation-gate-parse-schedule` | `parse_schedule` | `test_mutation_gate::fuzz::parse_schedule(&[u8])` (UTF-8 filtered); an accepted schedule gates at least one crate, each id once, at a target <= 100 | 8 (in-harness files) | yes |

Not implemented: a `pkg-tar` harness (`read_bundle` / `BundleReader`), and parse-only harnesses for `Signed<Timestamp|Snapshot|Targets>`.

## Key invariants

- One harness per parser entry point. Diversity catches more.
- Harnesses fuzz parsers only, no crypto on the hot path. `pkg-tuf` is fuzzed at `Signed::parse`, not `verify_root`; `pkg-payload` takes the manifest as a fixed trusted fixture and mutates only the payload blob.
- Every target returns `Option`/`Result`; the harness discards it. The failure being hunted is a panic, unbounded allocation, or hang, never a wrong value.
- Seed corpus is committed to the repo -- symlinks into `test-corpus/` for the pkg-* harnesses, plain files for `malware-scan-source`. Fuzzer state (`tests/__fuzz__/`) is not committed.
- Harness source is stable rust. No `#[no_main]`, no `#[cfg(fuzzing)]`. Just a `#[test]` fn and `bolero::check!()`.
- Every harness listed in `ci/schedule.toml` gets `engine = "afl"`, 24h/week cumulative, 1h per run. Three harnesses are not yet listed (see table).

## Test requirements

- **Self-tests:** `cargo test <target>` in a harness crate runs bolero's rng engine for its default 1s budget on stable rust with no extra tooling.
- **Regression:** every committed corpus entry must be reachable by `cargo bolero test <target> --corpus-dir seed_corpus/<target>` and must not panic the harness.

## Acceptance criteria for MVP

- [x] Harnesses for the parser entry points in pkg-format (`parse`, `index::decode`, `provenance`), pkg-sign, pkg-tuf (`Signed<Root>`), pkg-payload.
- [ ] Harness for pkg-tar. pkg-tar now exists (phase mvp); no harness written yet.
- [x] Harness sources are stable rust; nightly flags only via `--rustc-bootstrap` on coverage-guided runs.
- [x] Coverage-guided AFL++ runs verified end-to-end on a rustup host (README records the invocation and results).
- [ ] CI schedule running, AFL backend selected, budget honored. `schedule.toml` exists with `engine = "afl"` for five harnesses; no CI runner executes it, and `pkg-format-index-decode`, `pkg-format-parse-provenance`, `malware-scan-source` are unscheduled.
- [ ] 24h no-crash AFL++ run per harness on a CI runner.
- [x] Bug-triggering-inputs round-trip workflow documented in README.
