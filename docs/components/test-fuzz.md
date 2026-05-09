# test-fuzz

**Layer:** Test infrastructure
**Sizing:** M (~3 weeks)
**Status:** Not started

## Purpose

`bolero` infrastructure for parser components. CI-scheduled continuous fuzzing per parser entry point. Corpus management -- every parser bug adds a regression entry to the corpus.

## Position in architecture

- **Depends on:** `bolero` (Rust crate), `cargo-bolero` (CLI), `cargo-afl` + AFL++ (system dep, used as the coverage-guided engine on stable rust).
- **Depended on by:** pkg-format, pkg-payload, pkg-tar, pkg-tuf (fuzz harnesses).

## Why bolero, not cargo-fuzz

`cargo-fuzz` requires nightly rust because its libfuzzer instrumentation hangs off `-Zsanitizer=*` codegen flags. The workspace targets stable. `bolero` is a stable-rust harness driver that abstracts over multiple coverage-guided backends (AFL, honggfuzz, libfuzzer, kani); harness source code is engine-agnostic and the engine is selected at run time.

Default engine for CI is **AFL++** via `cargo-afl` -- stable rust, OSS-Fuzz pedigree, no nightly toolchain required.

## Layout

```
test-fuzz/
+-- harnesses/
|   +-- pkg-format-parse/
|   |   +-- Cargo.toml                   (own [workspace], depends on bolero)
|   |   +-- fuzz_targets/
|   |   |   +-- parse_manifest.rs        (fn main { bolero::check!()... })
|   |   +-- seed_corpus/
|   |       +-- parse_manifest/          (symlinks into ../../../test-corpus/)
|   +-- pkg-sign-decode-pubkey/          (same shape)
|   +-- ...
+-- ci/
|   +-- schedule.toml                    (per-harness budget + engine)
+-- README.md                            (run instructions, triage workflow)
+-- STATUS.toml
```

## Key invariants

- One harness per parser entry point. Diversity catches more.
- Corpus is committed to the repo. Reproducible fuzz inputs.
- CI runs N hours/week per harness; new bugs add regression entries.
- Harness source is stable rust. No `#[no_main]`, no `#[cfg(fuzzing)]`. Just `fn main` and `bolero::check!()`.

## Test requirements

- **Self-tests:** `cargo run --release` on a harness produces deterministic results given the same corpus + same code (bolero's default rng engine is seeded).
- **Regression:** every committed corpus entry must be reachable by `cargo bolero test <target>` and must not panic the harness.

## Acceptance criteria for MVP

- [ ] Harnesses for every parser entry point in pkg-format, pkg-payload, pkg-tar, pkg-tuf.
- [ ] CI schedule running, AFL backend selected, budget honored.
- [ ] Bug-triggering inputs added back to corpus on every find.
