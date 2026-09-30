# Testing strategy

Extensive testing, effective full coverage. "Full coverage" is read as **every meaningful behavior exercised, every error path tested**, not literal 100% line coverage (the latter rewards padding for trivial getters and generated code).

Aim for >=90% measured coverage, but the load-bearing thing is which test categories apply per component class.

**Code between fork and exec needs its counters dumped by hand.** A child that leaves by `execve` or `_exit` never reaches the profile runtime's write at exit, so llvm-cov sees none of its `pre_exec` work. Under `cfg(coverage)`, which `cargo llvm-cov` sets, such a child dumps its counters with `__llvm_profile_write_buffer` into a file the parent opened before the fork, at its last point before exec or exit where write(2) is still allowed (`pkg-sandbox`'s `coverage` module). Helper binaries a test execs inside a sandbox are fixtures, kept under `tests/` so the report leaves them out. Every behavior in post-fork code still needs a real-kernel test that observes its effect from outside.

**Scope.** This doc covers testing the *tooling* -- the Rust crates that build the distro. Testing the *packages the distro ships* (running an upstream's own `make check`, and functional testing of installed programs) is a separate concern owned by [`package-testing.md`](package-testing.md). The per-probe test parsers it adds are themselves format-class code and fall under the parser rules below.

## Categories per component class

| Component class | Required categories |
|---|---|
| Format / parsing (`pkg-format`, `pkg-payload`, `pkg-tar`, `pkg-tuf`) | Unit + round-trip + `bolero` (stable rust, AFL++ engine) + conformance vectors. Fuzz runs continuously; corpus grows on every parser bug. |
| State / install (`pkg-state`, `pkg-install`, `pkg-resolve`, `pkg-gc`) | Unit + proptest (random package graphs verify invariants) + VM integration (real kernel, real `/proc`, real fs) + crash-recovery (SIGKILL mid-transaction, verify state recoverable). |
| Sandbox (`pkg-sandbox`) | Real-kernel escape tests -- every disallowed syscall, FS path, network call empirically blocked. Cannot be mocked. |
| Build (`pkg-build`) | Reproducibility-as-CI-gate: every test build runs N times, byte-compared. Drift = block. |
| Autobuilder probes | Per-probe corpus of representative upstreams. Detection precision + false-positive tests. End-to-end: probe -> classify -> emit -> byte-compare against expected manifest. |
| Composition (`compose-*`) | Round-trip: compose -> mount/extract -> verify files present with correct hashes. `compose-disk`: boot to login, not just successful compose -- verified outside this repo by `ur-test` against the published image. `compose-oci`: validate against spec. |
| Crypto (`pkg-sign`, `pkg-tuf`) | Underlying-primitive test vectors + negative tests for every tampering case + key-rotation correctness + threshold-signing edge cases. |
| CLI (`pkg-cli`) | Snapshot tests per subcommand against fixture state (`insta` or `trycmd`). |

## Shared test infrastructure

First-class infrastructure components, not optional:

- **`test-fuzz`** -- `bolero` infrastructure (stable rust); CI-scheduled fuzzing per parser via AFL++ backend; corpus management.
- **`test-corpus`** -- conformance vectors shared across format/sign/tuf/payload; grows continuously.
- **`test-repro`** -- reproducibility CI gate; rebuild touched packages N times, byte-compare.
- **`test-mutation`** -- `cargo-mutants` integration; catches "covered but test would still pass if I delete the logic."
- **`test-coverage`** -- `tarpaulin` or `llvm-cov`; CI enforcement per crate; trend tracking.

## Anti-patterns to avoid

- Tests of trivial getters/setters or generated parser tables. Pad coverage without value.
- Tests that mirror the implementation. Rewriting the function as an assertion is false confidence.
- Coverage as the sole quality signal. Pair with `cargo-mutants` to catch "covered but logic-deletable."
- Snapshot tests without intent. Auto-accepting golden output silently regresses behavior.
- Fuzzing without harness diversity. One fuzz target rarely covers the whole input space; one per parser entry point.

## Categories that cannot be compromised regardless of timeline pressure

- Fuzz on every parser.
- Reproducibility-as-gate from week 1 of `pkg-build`.
- Real-kernel escape tests for sandbox.
- Boot-to-login for `compose-disk` images (run by `ur-test`, outside this repo).
- Reproducibility-as-gate for **build-asset recipes** too (bootstrap-assets, future pkg-build-assets, etc.). Same N-times-byte-identical CI check; see [`build-assets.md`](build-assets.md).

These prevent classes of bugs that are nearly unfixable retroactively.

## What gets cheaper later

Front-loading testing pays off in **contributor onboarding**: a new probe author or composer contributor reads the test corpus to understand expected behavior. Tests double as executable spec. This compounds during the BDFL -> maintainer-team transition; the test suite is what proves a contributor's PR doesn't subtly break invariants.
