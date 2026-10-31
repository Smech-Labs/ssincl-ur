# autobuilder-core

**Layer:** Autobuilder
**Sizing:** M (~5 weeks)
**Status:** Implementing (~99%); fetch->emit pipeline ships

## Purpose

Orchestrates the autobuilder pipeline: fetch -> verify -> unpack -> patch (pre-probe) -> probe -> patch (build) -> build -> patch (post-build) -> classify -> emit signed manifests. Reads the per-upstream recipe directory (a single `recipe.toml` plus sidecars: `patches/`, optional `overrides.lua`, optional `upstream-key.asc`).

## Position in architecture

- **Depends on:** pkg-format, pkg-build, pkg-sign, pkg-lua, autobuilder-classify, autobuilder-license, autobuilder-patch, all autobuilder probes.
- **Depended on by:** dispatcher, signing-farm-controller.

## Public API surface (planned)

```rust
pub struct UpstreamTree {
    pub root: PathBuf,
    pub recipe: RecipeToml,        // the parsed recipe.toml
    pub sources: SourcesToml,      // projection of [[source]]
    pub overrides: OverridesToml,  // projection of [deps]/[env]/[probes]/...
    pub patches: PatchSeries,      // projection of [[patch]]
    pub lua: Option<LuaScript>,
}

pub fn run(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
    signing_key: Option<&PrivateKey>,
) -> Result<BuildResult, Error>;

pub struct RunConfig {
    pub work_root: PathBuf,    // where sources unpack + build happens
    pub cache_root: PathBuf,   // content-addressed archive cache
}

pub struct BuildResult {
    pub manifests: Vec<Manifest>,           // one per emitted subpackage
    pub payloads: Vec<(PathBuf, PathBuf)>,  // (canonical path, on-disk temp file) per .pkg-data;
                                            // payloads stream to disk during emit, not buffered in RAM
    pub warnings: Vec<Warning>,
    pub license_refs: Vec<UsedLicenseRef>,  // operator SPDX reference texts used, pinned into [[license_ref]]
    pub check: Option<CheckPlanned>,        // pre-rendered package check; run() does NOT execute it
}

// Run the package's own test suite once, AFTER the reproducibility gate,
// against the retained build tree. Non-fatal: a failing/hung/missing suite
// is recorded, never a build failure. The worker calls this with the
// BuildResult.check the (first) build produced. See
// docs/design/package-testing.md.
pub fn run_check(
    planned: &CheckPlanned,
    timeout: Option<Duration>,
) -> Result<CheckResult, Error>;   // CheckResult {passed, failed, skipped, errored, xfailed, status, extra}
```

`RunConfig` bundles the pipeline-level path policy that the
autobuilder needs but does not own. The library treats both roots
as explicit parameters rather than XDG-resolved defaults; the CLI
or the `dispatch` daemon chooses the policy and hands them in,
tests pass tempdirs. Additional pipeline-level config (sandbox
tuning, manifest-output dir) will be folded onto this struct as
those stages land -- the struct is non-exhaustive in spirit; growth
is purely additive.

The probe set is a caller-supplied parameter rather than a fixed
internal registry. autobuilder-core owns the `Probe` trait that the
Tier 4 `autobuilder-probe-*` crates implement; making autobuilder-
core depend on each probe crate to materialize a default set would
invert that dependency direction and create a cycle. The runner
(the `dispatch` daemon) composes the probe set:

```rust
let probes: Vec<Box<dyn Probe>> = vec![
    Box::new(autobuilder_probe_autotools::probe()),
    Box::new(autobuilder_probe_cmake::probe()),
    Box::new(autobuilder_probe_meson::probe()),
    Box::new(autobuilder_probe_cargo::probe()),
    // ...
];
autobuilder_core::run(&tree, &probes, signing_key)?;
```

Tests in this crate pass small stub probe sets directly, so the
end-to-end pipeline is exercised without depending on real probe
crates.

## Sources: remote and in-tree

The recipe's `[[source]]` array-of-tables (in recipe.toml) carries
one entry per source, each with a typed location:

```toml
# remote: fetched from the network, verified against the pinned hash
[[source]]
url = "https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz"
sha256 = "63aede5c6d33b6d9b13511cd0be2cac046f2e70fd0a07aa9573a04a82783af96"

# in-tree: authored inside the recipe, copied straight into the build
[[source]]
path = "source"          # recipe-relative dir; no url, no sha256
```

An entry declares **either** `url` + `sha256` (remote) **or** `path`
(in-tree); mixing them, or declaring neither, is a parse error. `name`
(a dedup/diagnostic label, default `"main"`) and `unpack_to` (default
`"."`) are both optional, so the in-tree form above is the whole entry --
a virtual package's primary source is the single line `path = "source"`.
In-tree sources are how "virtual" packages -- `filesystem`,
`os-release`, `sysusers`, and the like -- ship hand-authored content (a
Makefile, config files) with no upstream tarball. There is no
placeholder URL, no manually primed cache blob: the pipeline copies
`source/` into the work tree directly (permissions preserved, mtimes
normalized to the epoch).

`Source::sha256` is populated for both kinds and is the recipe's content
identity (the `registry.toml` pin cross-checks against it). For a remote
source it is the declared hash; for an in-tree source it is a
deterministic content digest of the source dir (`intree_content_digest`),
recomputed at load -- so editing the content re-identifies the recipe
with no manual pin upkeep.

At least one source is required. A recipe with zero sources is a hard
error today; a truly sourceless package (content generated entirely by a
build script) is a possible future extension of this same typed-location
model.

## Key invariants

- Remote sources fetched once, hash-verified before unpack; in-tree
  sources copied from the recipe, content-digested for identity. The
  download honours the proxy settings of [`net-proxy`](net-proxy.md).
- Unpack decompresses a tar archive into an unlinked spool file created
  inside the destination directory (on the work root's filesystem, never
  RAM or `/tmp`), then walks the spool twice: once to detect a common
  top-level directory to strip, once to extract. The spool has no name
  during extraction and is reclaimed when unpack returns. The decompressed
  size is capped at `min(max(256 MiB, 100 x compressed), 32 GiB)`; zip
  entries share the same total cap. Exceeding it is `UnpackTooLarge`.
  An uncompressed tar (ustar magic at offset 257 -- a RubyGems `.gem` is
  one) needs no spool: it is already on disk at its full size, so both
  walks read the archive in place and the cap does not apply.
- A `.gem` unpacks to its payload. A plain tar whose entries are all
  top-level regular files from `metadata.gz`, `data.tar.gz`,
  `checksums.yaml.gz` and `*.sig`, with the first two present, extracts
  `data.tar.gz` into the destination (capped like any compressed tar,
  never stripped) and keeps only `metadata.gz` beside it. A payload that
  ships its own top-level `metadata.gz`, or a destination that already
  holds one, fails as `UnpackDecompress`.
- Best-probe-wins: when several probes `applies()`, only the
  highest-precedence one runs and the rest are ignored (since 2026-06-02;
  there is no blanket overlap-is-error). Precedence is the `order` key in
  the probe policy (`contrib/factory/probes.toml`: cargo > meson > cmake >
  autotools > ... > make). A recipe overrides the default selection with a
  `[probes]` block in `recipe.toml`:

  ```toml
  [probes]
  preferred = "autotools"      # force this one when several apply (e.g. a vestigial CMakeLists)
  disabled = ["cmake"]         # never run these
  ```

  Names matching no probe in the applying set are silently ignored (defensive
  recipes can mention probes that don't apply to the current tree). Disabling
  every applying probe leaves the pipeline with nothing to build; downstream
  surfaces that as an empty result rather than a typed error. See
  [`autobuilder-probes.md`](autobuilder-probes.md).
- `ProbePolicy::active()` latches the built-in policy on its first read when
  nothing was set; a later `set_active` returns `false` and leaves the latched
  policy in place, and the dispatcher refuses to start in that case.
  `ProbePolicy::parse` rejects `"check"` in a probe's `phases`
  (`PolicyError::CheckInPhases`) and an unterminated `${` in any template
  (`PolicyError::UnterminatedVar`). An unresolvable recipe `[check].cwd` is
  never dropped: the rendered check exits 1 with the reason and is recorded
  as `failed_to_run`; the build does not fail.
- Classify pass divides staging output into subpackages by path-glob rules.
- License discovery via askalono produces aggregate + per-file SPDX.
- Output manifests are deterministic given the same inputs (reproducibility).
- Path confinement: every merged-tree path the pipeline opens for a scan
  (soname, shebang, perl, arch detection, manifest lint) or rewrites
  (staging-leak symlink repair, doc-page compression) is resolved component
  by component inside `merged_root` with chroot semantics -- absolute
  symlink targets are re-rooted at `merged_root`, `..` clamps at it, at most
  40 symlink hops -- so no scan or rewrite reaches a host file.
- **libdir comes from the assembled sysroot, not from probe defaults.**
  `BuildEnv.libdir` is populated by `detect_libdir(sysroot)` once
  per pipeline run (lib64 if `<sysroot>/usr/lib64` is a real dir,
  otherwise lib, defaulting to lib64 when no sysroot is set). Probes
  read this rather than hardcoding -- see
  [`autobuilder-probes.md`](autobuilder-probes.md) key invariants.
  Policy (which dir is real) lives in the `filesystem` recipe; the
  mechanism reads what the recipe declared.

## Test requirements

- **Unit:** per-stage logic.
- **Integration:** end-to-end against >=10 representative upstream projects (autotools, cmake, meson, cargo, multi-source, polyglot).
  The real-build corpus tests are `#[ignore]`; an `--ignored` run fails,
  not skips, when a required tool or corpus tarball is missing.
- **Reproducibility:** running the autobuilder twice on the same inputs produces byte-identical outputs.
- **Probe selection:** when several probes apply, the highest-precedence one wins; `[probes]` preferred/disabled overrides resolve.

## Acceptance criteria for MVP

- [x] Pipeline runs end-to-end against >=10 hand-curated upstream projects.
- [x] Output is reproducible.
- [x] Probe overlap resolves by precedence (best-probe-wins).
- [ ] Coverage >=90%.
