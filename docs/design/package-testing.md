# Package testing

Two distinct things share the word "testing" in this workspace, and this
doc is about only one of them.

- **Tooling testing** -- testing the Rust crates that *build* the distro
  (fuzz the parsers, repro-gate `pkg-build`, escape-test the sandbox).
  Owned by [`testing.md`](testing.md); not this doc.
- **Package testing** -- testing the *packages we ship*: running an
  upstream's own test suite, and (later) driving installed programs. This
  doc is authoritative for that.

Package testing has two parts. Part 1 (the per-package check phase) is
built. Part 2 (functional testing of installed programs) is designed here
and built later.

## Part 1 -- the package check phase

The `make check` / `cargo test` / RPM `%check` analogue: run a package's
own in-tree test suite and record the result. The result is **advisory
data, not a gate** -- a failing or absent suite never blocks a build. The
value is the recorded history and the cross-closure diff that catches a
recipe change silently breaking a package's tests.

### Lifecycle: post-gate, once, non-fatal

The check phase is **not** one of the inner build phases. The inner
sequence stays `configure -> build -> install` (see [`build.md`](build.md));
`pkg-build`'s phase loop is fatal on any non-zero exit, which is correct
for those three and wrong for a test suite.

Instead, check runs as a **separate stage in the worker**, after the
reproducibility gate:

1. The worker builds the package twice and byte-compares (the repro gate;
   see [`autobuilder-pipeline.md`](autobuilder-pipeline.md)). The first
   build's work tree is retained on disk (it survives to job GC).
2. After the gate passes, the worker re-points the `build` symlink at the
   first build's tree and runs **one** check pass against it.
3. The check pass is non-fatal: a non-zero exit, a crashed suite, or a
   missing suite is captured as a result, never an error.

Three consequences fall out of this placement, all intended:

- **Run once, not twice.** Test suites are the slowest and least
  deterministic part of a build; folding them into the 2x repro compare
  would double their cost and risk gating on flaky-test non-determinism.
  Running post-gate keeps the byte-compare clean.
- **Standard `make check` semantics.** The suite runs in the build tree
  against compiled-but-not-installed artifacts -- where autotools, cargo,
  meson, and ctest all expect to run it. (Testing the *installed* tree is
  Part 2's job, not this.)
- **Hermetic, like every phase.** The check pass inherits the build
  sandbox: it runs as the build operator and cannot write the staging
  tree. A suite that needs the *external* network will fail -- recorded
  truthfully, not worked around.
- **Loopback, and only loopback.** Unlike the phases that feed the
  artifact, check gets `NetMode::Loopback`: a private netns with `lo` up.
  It runs after the reproducibility gate, so a suite can no longer
  perturb an output that is already built, compared and published -- the
  usual reason to withhold the network does not apply here. Suites that
  fork a shim daemon on 127.0.0.1 and connect back to it are common
  enough (rsync, perl) that denying lo cost real coverage: they did not
  degrade to a skip, they failed wholesale or hung until the phase timed
  out. The netns is unshared per sandbox, so lo reaches neither the host
  nor a concurrently-running build; `pkg-sandbox/tests/escape.rs` pins
  both directions of that isolation.

### Per-probe check command

Which command implements "check" depends on the build-system probe, the
same way `configure`/`build`/`install` do. The mechanism is owned by
[`probe-config.md`](probe-config.md): each `[probe.<name>]` block may
declare a `[probe.<name>.check]` command block. Unlike the three inner
phases, `check` is **not** listed in the probe's `phases` array -- it is
rendered on demand by the worker's post-gate stage, never by the normal
build plan. Representative commands:

| Probe | Check command |
|---|---|
| autotools | `make check` (in `$build_dir`) |
| make | `make check` |
| cmake | `ctest` (in `$build_dir`) |
| meson | `meson test -C $build_dir` |
| cargo | `cargo test --release --frozen` |

A probe with no `check` block has no test suite the autobuilder knows how
to run; its result is recorded as `no-suite`.

### Result model

One aggregate `CheckResult` per build:

| Field | Meaning |
|---|---|
| `passed` | tests that passed |
| `failed` | tests that failed |
| `skipped` | tests the suite itself skipped |
| `errored` | tests that errored (setup/crash, distinct from a clean fail) |
| `xfailed` | expected failures (automake XFAIL, etc.) |
| `status` | `ran` / `no-suite` / `parse-error` / `failed-to-run` / `timed-out` / `no-tests` |
| `extra` | free-form JSON for per-probe numbers (durations, per-suite breakdowns) we may want later |

`passed`/`failed`/`skipped` are the load-bearing minimum the maintainer
asked for; the rest are recorded when the format exposes them. `extra` is
the forward-compatibility valve: a new per-probe number lands there
without a schema migration.

`status` distinguishes the cases a bare count cannot: a suite that ran and
all passed (`ran`, `failed=0`) reads very differently from a package with
no suite (`no-suite`) or a parser that did not understand the output
(`parse-error`) -- and only the second is "nothing to see here."

`failed-to-run` and `timed-out` are also kept distinct from each other,
despite both producing zero counts: a suite that exited badly on its own
(no `check` target, a crash) within the wall-clock budget has a different
resolution than a suite still running when the cap fired and got killed
(see `CHECK_TIMEOUT` in the worker). Conflating them under one status
hid which fix applied.

`no-tests` is also distinct from `parse-error`, and for the opposite
reason: the check ran cleanly and unambiguously reported that zero tests
exist (meson's `No tests defined.`, ctest's `No tests were found!!!`, or
every recursive make `check` target answering `Nothing to be done` with
nothing else printed). There is no summary to read because there was
nothing to run, not because a parser has a gap -- this is a large fraction
of what used to show up as `parse-error` (most `libX*` clients, many XFCE
components, openssl's `make test`), and it is "nothing to see here" like
`no-suite`, not a real gap like `parse-error`.

### Parsing

Each build system reports counts in its own shape (automake's
`# PASS:/# FAIL:/# SKIP:/# XFAIL:/# ERROR:` summary box, cargo's
`test result: ok. N passed; M failed; K ignored`, meson's `Ok:/Fail:`
summary, ctest's `NN% tests passed, M tests failed out of Z`). A small
per-probe parser turns captured stdout/log bytes into a `CheckResult`,
dispatched by probe name.

The `make`/`autotools` probes -- and, by falling through the same
default, `perl` and any other probe with no parser of its own -- go down
a chain, because a `check` target's output format is not fixed by the
build system. In most-specific-first order:

- **automake box** -- `# PASS:/# FAIL:/# SKIP:/# XFAIL:/# ERROR:` (the
  parallel harness, even when driving TAP tests).
- **GNU Autotest** (`tests/testsuite`) -- `N tests behaved as expected.`
  / `ERROR: N tests were run,` + `X failed (Y expected failures).` /
  `M tests were skipped.` Used by autoconf, automake, m4, bison, libtool,
  gdbm, kbd.
- **DejaGnu** -- `# of expected passes N` / `# of unexpected failures N`
  / `# of expected failures N` / `# of unsupported tests N`. Used by
  gcc/gdb/binutils' and libffi's `runtest`-driven suites.
- **automake serial driver** -- bare `PASS:`/`FAIL:`/`SKIP:` lines with
  no box (the gnupg/nettle wrappers: libgcrypt, libksba, npth, nettle).
- **GoogleTest** -- `[  PASSED  ] N tests.` / `[  FAILED  ] N tests`.
- **prove / Test::Harness** -- `Files=N, Tests=M`, `Failed N/M subtests`
  (perl / EU::MM checks).
- **bare TAP** -- `ok`/`not ok` with `# SKIP`/`# TODO` directives.

`cmake` is ctest-summary then GoogleTest; `meson` is its own summary then
bare TAP.

### Runner detection

Which parser applies follows from which *runner* ran, and the build
probe's default (`make check` / `ctest` / ...) does not always run the
real suite -- a project may ship GoogleTest binaries the default never
invokes. After the build (when the binaries exist), the check resolves a
runner from the built tree: a `[check].runner` force-pick wins; otherwise
auto-detection (GoogleTest binaries -- executables whose `DT_NEEDED`
carries `libgtest*` -- run as `gtest`); otherwise the build probe's
default. The `gtest` runner swaps the command to run the detected
binaries (summed across binaries); other force-picks keep the build
system's check command and only change the parser. An explicit
`[check].command` is always respected. Detection sees only what the build
already produced -- a suite whose test binaries are built by `make check`
itself (not `make`) needs a `[check].command` that builds them first.

These are pure functions over bytes and are fuzzed and proptested like
every other parser in the workspace (the format-class rules in
[`testing.md`](testing.md) apply), with a conformance corpus of real
captured tool output. A parser that fails to understand its input yields
`status = parse-error` with zero counts -- never a wrong count.

### Recipe knob

A new optional `[check]` table in the recipe (schema in
[`recipes.md`](recipes.md)):

```toml
[check]
enabled  = true    # default true; false skips the post-gate check pass
required = false   # default false; reserved -- see "Failure semantics"
# command / args may override the probe's default check command
```

Most recipes carry no `[check]` table. `enabled = false` is the escape
hatch for a suite that is hopelessly flaky, hangs, or is wrong to run in a
hermetic sandbox.

### Storage

Test results are **local-only**. They are not part of any package, never
land in a repository, never cross a `pkg-meta` boundary. They live in two
local SQLite stores:

- **Produce -- dispatcher `orchestrator.db`.** Every build flows through
  the dispatcher, including bootstrap builds that never touch the
  designer. The `jobs` table gains nullable `check_*` columns; the worker
  writes them after the post-gate check pass. This is the complete,
  per-job record keyed by the N-V-R the job built.
- **Mirror -- designer `journal.sqlite`.** The designer owns closures and
  the diff machinery, so it mirrors results it cares about into a
  `build_metrics` table keyed by `(recipe_name, version, release, arch,
  closure_id)`. Identity is N-V-R only (consistent with the rebuild
  policy); the newest row per key wins. The designer reads `Job.check`
  back over the dispatcher API when it finalizes an attempt.

The dispatcher is the source of truth; the designer mirror exists to power
the closure diff without a cross-process join at read time.

### Closure diff

A `closure_test_diff` designer-mcp tool reads `build_metrics` for two
named closures and emits a per-package delta: regression (failures up or
passes down), improvement (the reverse), new, removed. It mirrors the
existing `proposal_diff` shape. This is the regression-catching tool: bump
a recipe in a fresh closure, rebuild, diff against the baseline closure,
see which packages' suites moved -- and whether a recipe change is the
cause.

### Review-line diff: candidate closure vs target repo

The closure-to-closure diff above is the bulk regression-catching tool. The
designer **target review surface** (the per-target page in dispatch-web)
needs a narrower view: for the one package up for promotion, did its suite
regress against what is **currently in the repo it would merge into**?

The comparison is FROM the source closure the proposal lives in, TO the
target registry it would promote into (`registry -> repo` is 1:1). The
candidate counts are the target closure's `build_metrics` row; the baseline
counts are the repo's current build of that package, read from the
dispatcher `jobs.check_*` source of truth keyed by the canonical N-V-R (the
same N-V-R the binary review-diff resolves from the canonical recipe). No
new baseline store is introduced: every repo build already records its check
counts on its job row.

The regression rule is the closure-diff rule (failures up or passes down).
This stays **advisory** -- equal-or-better, a new package, or no suite
disposition automatically; a regression is surfaced for a curator, who may
record a **waive** or **reject** verdict (with a mandatory rationale,
mirroring the CVE disposition). Verdicts live in a local-only
`test_verdicts` table (keyed by target, append-only, newest wins); like
every other test result they are never an artifact, never cross a `pkg-meta`
boundary, and never hard-block promotion.

### Failure semantics

Part 1 is **advisory**: check results are recorded and surfaced, never a
build gate, never a promotion gate. The `required` recipe knob is reserved
for a later opt-in where a specific package *does* want its suite to gate
-- but turning a flaky upstream suite into a hard gate during bring-up
would stall the autobuilder constantly, so the default is and stays off.
Promotion remains human-gated; a curator reading a closure diff that shows
a test regression is the intended workflow, not an automated reject.

### Non-goals (Part 1)

- Not a gate. See above.
- Not installed-program testing. That is Part 2.
- Not stored in artifacts or repositories. Local SQLite only.
- Not run inside the repro compare. Post-gate, once.

## Part 2 -- functional testing of installed programs

Design only; built later. Where Part 1 runs a package's own suite in its
build tree, Part 2 installs the built packages and drives them as a user
would: canned operations on canned data, verifying the output is correct,
for both CLI and GUI programs.

This stands on [`test-vm`](../components/test-vm.md) (the qemu harness,
already built: headless boot, serial capture, SSH exec, snapshot/restore)
and on the bootable-image work ([`compose-disk`](../components/compose-disk.md)).

### Harness

Compose a root with the package(s) installed (a `compose-disk` writable
root, or `pkg-install` into a rootfs), boot it headless under `test-vm`,
drive a scripted scenario over SSH or serial, and compare results to a
golden expectation. Snapshot/restore gives per-scenario isolation without
a full reboot.

### CLI programs

Golden comparison of stdout/stderr/exit, the same `trycmd`-style model
`pkg-cli` already uses for its own snapshots -- but executed against the
*installed* binary inside the VM, not the build-host binary.

### GUI programs and graphics capture

GUI verification needs a framebuffer, and graphical qemu is **forbidden**
here: an SDL/GTK qemu window once froze the host X11 session. The design
therefore never uses `-display sdl`, `-display gtk`, or `-vga`. Instead:

- Run the guest headless with a virtual GPU (virtio-gpu, software
  rasterization via swrast/virgl; real-GPU passthrough is a later option).
- Capture the framebuffer with QMP `screendump`, which writes a PPM from a
  headless guest without any host display surface.
- Compare captures to golden images with tolerance (anti-aliasing and
  font-rendering jitter make exact-pixel comparison too brittle).

This is the one piece of Part 2 with **zero prior art** in the workspace
and is the main new build it requires.

### Canned data and expectations

A functional corpus of input data and expected output, distinct from
[`test-corpus`](../components/test-corpus.md) (which is parser-conformance
vectors only). The scenario, its inputs, and its golden output travel
together.

### Status

Design only. No code lands for Part 2 in the round that builds Part 1.

## See also

- [`build.md`](build.md) -- the inner build phases and the repro gate the
  check stage runs after.
- [`probe-config.md`](probe-config.md) -- the per-probe `check` command
  mechanism.
- [`recipes.md`](recipes.md) -- the `[check]` recipe table.
- [`testing.md`](testing.md) -- testing the *tooling* (the other
  "testing").
- [`../components/test-vm.md`](../components/test-vm.md) -- the harness
  Part 2 stands on.
