# autobuilder-crate

**Layer:** Build
**Status:** MVP; consumed by `autobuilder-probe-rustcrate` and `autobuilder-core`. API not stable. See [`STATUS.toml`](../../autobuilder-crate/STATUS.toml).

## Purpose

Single-crate build planning for Rust crate packages (Model R). Given one
crate's `Cargo.toml` and the dependency crates already staged in the build
sysroot, it computes the crate's deterministic ABI token, the `rustc`
argument vectors (library, test harness, build script, binary), and the
`rustlib:` provide and requires the produced package advertises. Design:
[`docs/design/rust-packaging.md`](../design/rust-packaging.md) and
[`docs/design/rustlib-capability.md`](../design/rustlib-capability.md).

There is no cargo in the loop and no `Cargo.lock`: dependency versions are
whatever the sysroot stages, and the planner never resolves a graph. The
whole-graph engine (lockfile, graph, compile_plan) was deleted on
2026-10-01; one crate is planned at a time.

## Position in architecture

- **Depends on:** `pkg-format` (`Capability`, `ProvideAttrs`); `serde`,
  `toml`, `sha2`, `hex`, `thiserror`. No unsafe code.
- **Depended on by:**
  - `autobuilder-probe-rustcrate` -- `build_plan` and `check_command`:
    parse the manifest, resolve target deps and discover bins, scan the
    staged sysroot, then plan a library, proc-macro, cdylib (the probe
    retargets the lib args) or binary build.
  - `autobuilder-core` `rustlib_autodep` -- after the build, stamps
    `rustlib:` provides from artifact filenames (`parse_rlib_filename`) and
    requires from `plan_single_crate(...).requires`; for a bin package it
    attaches them to the subpackage shipping one of `bin_targets()`.

## Public API surface

```rust
// Manifest
pub fn parse_manifest(text: &str) -> Result<CargoManifest, Error>;
pub fn parse_manifest_in_workspace(text, ws: Option<&WorkspacePackage>)
    -> Result<CargoManifest, Error>;
pub fn parse_workspace_package(text: &str) -> Option<WorkspacePackage>;
pub fn find_workspace_package(start_dir: &Path) -> Option<WorkspacePackage>;
impl CargoManifest {
    pub fn resolve_target(&self, arch: &str) -> CargoManifest;   // fold [target.<spec>] deps
    pub fn discover_bins(&self, crate_dir: &Path) -> CargoManifest;
    pub fn bin_targets(&self) -> Vec<(String, Option<String>)>;  // (name, crate root)
    pub fn crate_root_rel(&self) -> &str;                        // [lib].path or src/lib.rs
}

// Planning
pub fn plan_single_crate(manifest, available, rustc_version, source_checksum,
                         requested, default_features, opts) -> Result<SingleCratePlan, Error>;
pub fn plan_single_crate_with_externs(..., extern_names) -> Result<SingleCratePlan, Error>;
pub fn plan_bin_crate(manifest, available, requested, default_features, opts)
    -> Result<BinCratePlan, Error>;
pub fn plan_bin_crate_with_externs(..., extern_names) -> Result<BinCratePlan, Error>;
pub fn resolve_features(table, optional_deps, requested, default_features) -> ResolvedFeatures;
pub fn compute_token(rustc_version, name, version, source_checksum,
                     features, dep_tokens) -> String;

// Target cfg
pub fn facts_for(arch: &str) -> TargetFacts;
pub fn spec_matches(spec: &str, facts: &TargetFacts) -> bool;

// Sysroot
pub fn target_triple(arch) -> String;                       // <arch>-unknown-linux-gnu
pub fn rustlib_lib_dir(usr_root, triple) -> PathBuf;        // host view
pub fn insandbox_rustlib_lib_dir(triple) -> String;         // /usr/lib/rustlib/<triple>/lib
pub fn parse_rlib_filename(fname) -> Option<DepArtifact>;   // lib<ident>-<token>.{rlib,rmeta,so}
pub fn scan_staged_deps(dir) -> BTreeMap<String, DepArtifact>;
```

`available` is the `scan_staged_deps` map, keyed by rustc ident.
`extern_names` is the recipe's `[rust] dep_externs` (package ident -> the
dependency's lib target name), which only changes the left side of
`--extern`.

## ABI token

`compute_token` is sha256 over length-prefixed, domain-separated fields,
truncated to 16 lowercase hex characters. It is passed to rustc as
`-C metadata` and `-C extra-filename`, so it names the artifact
`lib<ident>-<token>.rlib` and rides in `rustlib:<ident> (abi=<token>)`.
Inputs, in order:

- `rustc`: the staged toolchain's version-release (`BuildEnv.rustc_version`),
  so a rustc epoch flips every token.
- `optlevel`: `plan::OPT_LEVEL` (`2`).
- `name`, `version`: from the manifest (workspace inheritance resolved).
- `checksum`: the probe passes `intree_content_digest` of the source tree
  plus `+edition=<edition>`.
- `features`: the resolved `--cfg feature=` set, sorted.
- `deps`: the tokens of the linked `[dependencies]`, sorted. A token is a
  Merkle hash: a dependency's change ripples into every dependent.

Not inputs: `[build-dependencies]` (see F4 below), target cfg facts beyond
their effect on which deps link, bin targets, the extern import names and
the build script's output. `autobuilder-core` calls the planner with an
empty `rustc_version` and no checksum; it reads only `requires`, never the
token.

## Features and cfg

- Features are resolved per crate, without cargo's cross-crate
  unification: the `default` feature (when declared and
  `default_features`), plus the recipe's `[rust] features`, expanded over
  the crate's own `[features]` table. `dep:x` enables optional dep `x`
  without a cfg; a bare `x` naming an optional dep enables it and defines
  feature `x`; `x/sub` enables optional dep `x`; `x?/sub` is inert. A
  sub-feature is never passed to the dependency: each dependency package is
  built with its own recipe's selection.
- Optional deps link only when a resolved feature enables them, from
  `[dependencies]` and `[build-dependencies]` alike. A dep that must link
  and is not staged is `Error::NotStaged`.
- `[target.<spec>]` deps are folded in by `resolve_target(arch)` against
  `facts_for(arch)`: target_arch/os/family/env/vendor/pointer_width/endian
  and the `unix`/`windows` idents. Unknown keys and idents are false. The
  evaluator terminates on malformed input and caps nesting at 64.

## Bin targets

`bin_targets()` follows cargo: the declared `[[bin]]` targets in manifest
order, then the targets `discover_bins(crate_dir)` found (`src/main.rs`
named for the package, then `src/bin/<name>.rs` and
`src/bin/<name>/main.rs` by name) whose name and path no declared target
claims. Discovery is off with `autobins = false`, and in edition 2015 when
any `[[bin]]` is declared. With nothing declared or found, it yields one
bin named for the package with no path. A `{ workspace = true }` dependency
takes its `package =` rename from `[workspace.dependencies]`.

## Key invariants

- **Capability names are producer idents.** `rustlib:` provides and
  requires use the staged artifact's own ident (`cfg_if`, not `cfg-if`,
  not the consumer's rename), so they match and are derivable from a
  filename.
- **Staged artifacts are the only version source.** A tie between two
  artifacts of one ident (rustc's private std deps beside a crate package)
  goes to the one carrying object members; a stub that is an ident's sole
  artifact is still returned.
- **Plans are deterministic.** Feature, extern and requires order is
  sorted; the args are pinned byte-for-byte by a golden test.
- **A bin package's requires are build provenance.** A bin is statically
  linked; its `rustlib:` requires are skipped by the install resolver.

## Known gaps

On branch `autobuilder-crate-abi-v2`, to merge with the next rustc epoch
wave (each changes tokens or dependency selection for real packages):

- **F2:** an `x/sub` edge on optional dep `x` does not define the implicit
  feature `x` (cargo does unless some entry uses `dep:x`).
- **F3:** `facts_for` is single-valued and lacks `target_has_atomic`,
  `target_feature`, `panic`, `target_thread_local` and `debug_assertions`,
  so `cfg(not(target_has_atomic = "ptr"))` deps link spuriously on x86_64.
- **F4:** build-dependency tokens are not folded into the token, so a
  bumped build-dep that changes the build script's output keeps the
  consumer's token.

Open beyond those: no cross-crate feature unification, x86_64 only, and the
build script's `rustc-cfg` output never reaches dependency selection
(as in cargo).
