# test-fuzz

cargo-fuzz harnesses for parser entry points across the urlinux workspace.

Component spec: [`../docs/components/test-fuzz.md`](../docs/components/test-fuzz.md).
Working notes: [`CLAUDE.md`](CLAUDE.md).

## Layout

```
test-fuzz/
+-- harnesses/
|   +-- pkg-format-parse/
|       +-- Cargo.toml             (cargo-fuzz crate; own workspace)
|       +-- fuzz_targets/
|       |   +-- parse_manifest.rs
|       +-- seed_corpus/
|           +-- parse_manifest/    (symlinks into ../../../test-corpus/)
+-- ci/
|   +-- schedule.toml              (per-harness fuzz budget)
+-- CLAUDE.md
+-- README.md
+-- STATUS.toml
```

Each harness is its own cargo crate with `cargo-fuzz = true` metadata and
an empty top-level `[workspace]` table; this keeps it out of the urlinux
workspace, which targets stable rust.

## Prerequisites

```
rustup toolchain install nightly
cargo install cargo-fuzz
```

cargo-fuzz needs a nightly toolchain because libfuzzer-sys requires
`-Zsanitizer` and a few unstable codegen flags.

## Run a harness locally

```
cd harnesses/pkg-format-parse
cargo +nightly fuzz run parse_manifest seed_corpus/parse_manifest -- -max_total_time=60
```

Drop the `-max_total_time` flag for an unbounded run. Working corpus
grows under `corpus/parse_manifest/` (gitignored). Crashing inputs
land in `artifacts/parse_manifest/` (also gitignored).

## Add a new harness

1. Create `harnesses/<crate>-<entry-point>/` mirroring `pkg-format-parse/`:
   - `Cargo.toml` with `[package.metadata] cargo-fuzz = true`, an empty
     `[workspace]` table, and a path dependency on the crate under test.
   - `fuzz_targets/<target>.rs` with a single `fuzz_target!` invocation
     calling exactly one parser entry point. Pure function, no I/O.
   - `seed_corpus/<target>/` populated with symlinks into
     `../../../../../test-corpus/<category>/`. Use stable, descriptive
     filenames so a triaged crash is easy to track back.
2. Add an entry to `ci/schedule.toml` -- 24h cumulative per harness per
   week is the floor; bump it for parsers with larger input space.
3. Update `STATUS.toml`'s `notes` field via the atomic-rename protocol
   in [`../docs/design/status.md`](../docs/design/status.md).

## Triage workflow

1. CI surfaces a crash. Pull the failing input out of
   `artifacts/<target>/`.
2. Minimize:
   ```
   cargo +nightly fuzz tmin <target> artifacts/<target>/<input>
   ```
3. Commit the minimized input into the appropriate
   `../test-corpus/<category>/malformed/` (or wherever fits) with an
   `index.toml` entry naming the failure mode. The bug-triggering
   input becomes a permanent regression vector and lives forever.
4. Fix the parser bug. The corpus entry must continue to parse-fail (or
   parse-succeed, if the original crash was a should-have-accepted input)
   on every subsequent run.

## CI gate

`ci/schedule.toml` is the contract. Each harness must hit its
`cumulative_per_week` budget without crashing. The pkg-format MVP gate
(see `../pkg-format/STATUS.toml`) requires a 24h no-crash run on
`pkg-format-parse-manifest`; that's the first budget this directory
enforces.
