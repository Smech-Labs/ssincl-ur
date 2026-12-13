//! Unified `recipe.toml` parser.
//!
//! `recipes.md` (the authoritative spec) declares one file per recipe
//! with a strict section order: `[recipe]` -> `[[source]]` ->
//! `[[patch]]` -> stable tables (`[build_deps]`, `[rust]`, `[deps]`,
//! `[probes]`, `[probe_args]`, `[build]`, `[classify]`,
//! `[env]`). This module owns the parse + validation for the WHOLE
//! file; downstream consumers project the relevant slice through
//! tree.rs adapters (`SourcesToml`, `OverridesToml`, `PatchSeries`,
//! `PackageIdentity`).
//!
//! Rule R2 (no top-level bare keys) is enforced for free by
//! `deny_unknown_fields` on the top-level Raw struct: a stray bare
//! key after an array-of-tables would silently attach to the last
//! element in TOML, but every field here sits under a header so the
//! deserializer rejects the stray key instead.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_build::SeccompDenyAction;

use autobuilder_classify::{ClassifyOverrides, Pattern, Rule, Target};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::error::Error;
use crate::sources::{Source, SourceOrigin, SourcesToml, intree_content_digest};

/// The fully parsed `recipe.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeToml {
    pub recipe: RecipeHeader,
    pub sources: SourcesToml,
    pub patches: PatchSeriesRaw,
    pub build_deps: BuildDeps,
    pub rust: Rust,
    pub deps: ExtraDeps,
    pub probes: Probes,
    pub probe_args: BTreeMap<String, Vec<String>>,
    pub build: BuildSection,
    pub check: CheckSection,
    pub classify: ClassifyOverrides,
    pub env: BTreeMap<String, EnvValue>,
    /// `[package].exclude` -- glob list of staged paths to drop from
    /// the package before classify/emit (the `%exclude` analogue).
    pub exclude: Vec<String>,
    /// `[[permissions]]` -- explicit mode overrides applied to staged
    /// files at manifest emit, independent of what `make install`
    /// produced. The setuid/setgid analogue of Fedora's `%attr`: the
    /// mechanism every reference distro uses instead of trusting the
    /// install step to set privileged bits.
    pub permissions: Vec<Permission>,
}

/// One `[[permissions]]` entry: force `path`'s mode to `mode` at emit.
/// `mode` is the parsed octal value masked to the permission bits
/// (`0o7777`, so setuid/setgid/sticky are expressible).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    pub path: String,
    pub mode: u32,
}

/// A single `[env]` entry. A bare string REPLACES the value the probe
/// would otherwise set (the historical behaviour). An ops table edits
/// the inherited value instead: erase whole tokens, then prepend, then
/// append. Floors (ISA baseline / hardening) are appended after either
/// form and always win -- ops cannot touch them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvValue {
    Set(String),
    Ops(EnvOps),
}

/// Token-edit operations against the inherited value of one env key.
/// Applied in a fixed order regardless of TOML key order: `erase`
/// (drop matching whole, space-separated tokens), then `prepend`, then
/// `append`. Values are taken verbatim -- no `$var` expansion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvOps {
    pub erase: Option<String>,
    pub prepend: Option<String>,
    pub append: Option<String>,
}

impl EnvOps {
    pub fn is_empty(&self) -> bool {
        self.erase.is_none() && self.prepend.is_none() && self.append.is_none()
    }
}

/// `[recipe]` -- identity. Required.
///
/// `arch` is optional; omit it to let the pipeline resolve from the
/// build target. Set it only for a recipe that is genuinely
/// arch-locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeHeader {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub description: String,
    pub homepage: String,
    pub license_hint: String,
    pub summary: String,
    pub arch: Option<String>,
}

/// `[[patch]]` array element, after resolving `file` against the
/// recipe's `patches/` directory. Stored alongside `PatchSeriesRaw`
/// so the loader does the path arithmetic once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEntryRaw {
    pub file: PathBuf,
    pub stage: autobuilder_patch::PatchStage,
    pub strip: u32,
}

/// The `[[patch]]` array as the unified parser sees it. Apply order
/// equals array order (R4); within a stage the pipeline iterates in
/// this order and `autobuilder-patch::apply_stage` consumes the
/// projected `autobuilder_patch::PatchSeries`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchSeriesRaw {
    pub patches: Vec<PatchEntryRaw>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildDeps {
    pub needed: Vec<String>,
    pub host_only: Vec<String>,
}

/// `[rust].crate_type` -- force the rustcrate probe's output shape. `lib`/`bin`
/// pick the rustlib-vs-executable routing for a package that declares both (e.g.
/// zopfli: a CLI wrapping its own library); the auto-detection (`produces_binary`)
/// otherwise picks bin, right for an end-user tool but wrong for the rustlib-only
/// sibling recipe. `cdylib` builds a C-ABI shared object (`/usr/lib/lib<crate>.so`)
/// instead of an rlib -- for a crate whose `#[no_mangle]` exports are the actual
/// deployable library (librsvg-c -> librsvg-2.so), linking the rustlib deps and
/// the native `-sys` libraries. Absent (`None`) keeps auto-detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RustCrateType {
    Lib,
    Bin,
    Cdylib,
}

/// `[rust.cdylib]` -- versioned shared-object naming for a `crate_type = "cdylib"`
/// build. Absent leaves the bare `lib<crate>.so`; present emits
/// `lib<name>.so.<crate-version>` with `DT_SONAME = lib<name>.so.<soversion>` and
/// the `lib<name>.so.<soversion>` + `lib<name>.so` symlink chain -- the same
/// scheme cargo-c/meson produce (librsvg -> `librsvg-2.so.2` -> `librsvg-2.so`).
/// `name` is the library stem after the `lib` prefix (`rsvg-2` -> `librsvg-2.so`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CdylibNaming {
    pub name: String,
    pub soversion: String,
}

/// `[rust]`: Rust crate build controls. Only Rust recipes set this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rust {
    pub crate_overrides: Vec<CrateOverride>,
    /// `[rust.cdylib]` -- see [`CdylibNaming`]. `Some` implies a cdylib build
    /// with a versioned soname; `None` leaves the bare `lib<crate>.so`.
    pub cdylib: Option<CdylibNaming>,
    /// `[rust].features` -- crate features to enable on top of (or instead of,
    /// when `default_features = false`) the crate's default set.
    pub features: Vec<String>,
    /// `[rust].default_features` -- seed the crate's `default` feature. Cargo's
    /// default is `true`; a recipe sets `false` for a no-default-features build.
    pub default_features: bool,
    /// `[rust].crate_type` -- see [`RustCrateType`]. `None` unless the recipe
    /// sets it.
    pub crate_type: Option<RustCrateType>,
    /// `[rust].dep_externs` -- per-dependency `--extern` import-name overrides,
    /// keyed by the dependency's package ident (`crate_ident(package name)`)
    /// mapping to the import ident. Non-empty only when a dependency's crate
    /// (lib) target name differs from its package name (e.g. package
    /// `new_debug_unreachable`, lib `debug_unreachable`) -- rust_plan derives
    /// it from cargo's `resolve.nodes[].deps[].name`. The rustcrate probe uses
    /// it as the `--extern` left-hand side; empty leaves the package-ident
    /// default (so hand-written recipes are unaffected).
    pub dep_externs: std::collections::BTreeMap<String, String>,
}

impl Default for Rust {
    fn default() -> Self {
        Rust {
            crate_overrides: Vec::new(),
            cdylib: None,
            features: Vec::new(),
            default_features: true,
            crate_type: None,
            dep_externs: std::collections::BTreeMap::new(),
        }
    }
}

/// One `[rust].crate_overrides` entry: pin a crate to a specific version away
/// from the resolved lock, with an audit `reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateOverride {
    pub name: String,
    pub version: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraDeps {
    pub extra_requires: Vec<String>,
    pub extra_conflicts: Vec<String>,
    /// Per-subpackage runtime requires, keyed by subpackage name. A
    /// bare token (no `/`) targets a sibling subpackage of this recipe
    /// (version-pinned, like the implicit bin -> data edge); a token
    /// with a `/` is a literal external package capability.
    pub subpackage_requires: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probes {
    pub disabled: BTreeSet<String>,
    /// Force this probe to win best-probe-wins, if it applies. `None`
    /// leaves the global precedence (`ProbePolicy` order) in charge.
    pub preferred: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSection {
    pub serial: bool,
    pub timeout_secs: Option<u64>,
    /// Apply the hardening + ISA floor (default true). `[build]
    /// hardening = false` opts out -- the bootstrap toolchain escape
    /// hatch. See docs/design/toolchain-flags.md.
    pub hardening: bool,
    /// Apply the policy's link-time optimization tier (default false).
    /// See docs/design/toolchain-flags.md.
    pub lto: bool,
    /// Drive the build with a recipe-supplied makefile (`make -f
    /// <name>`) instead of whatever the source tree ships. A patch
    /// adds the file under this name; the make probe runs it for both
    /// the build and install phase. Setting this also opts the source
    /// tree into the make probe even when a more specific build-system
    /// marker (`configure`, `CMakeLists.txt`, ...) is present, so a
    /// custom makefile can sit beside an in-tree one without colliding.
    pub makefile: Option<String>,
    /// Build a subdirectory of the unpacked source rather than its root
    /// (`[build] subdir = "pkg-cli"`). Probe selection, the in-sandbox
    /// crate root, and license discovery all target `<work_root>/<subdir>`;
    /// the sandbox mount, staging, and DESTDIR stay at the source root.
    /// The escape hatch for a workspace/monorepo tarball whose root is a
    /// virtual manifest -- one shared source archive, one member per recipe.
    pub subdir: Option<String>,
    /// Per-recipe override of the seccomp deny action (`[build] seccomp =
    /// "fatal" | "softgap" | "errno"`). `None` means "defer to the fleet
    /// default from dispatch.toml". Set it to pin a recipe's behavior --
    /// `fatal` for a build whose configure probes must fail loudly, or
    /// `softgap`/`errno` for a noisy test suite that would otherwise flood
    /// the host with SIGSYS coredumps. See `SeccompDenyAction`.
    pub seccomp: Option<SeccompDenyAction>,
    /// Glob list of source-tree-relative paths excluded from license
    /// discovery (autobuilder-classify glob alphabet: `*`, `**`). For a
    /// crate that vendors a license-text corpus that is not its own
    /// license (e.g. spdx's `src/text/licenses/`), exclude it so discovery
    /// neither mis-aggregates it nor installs it under pkg-licenses.
    pub license_scan_exclude: Vec<String>,
    /// Recipe-supplied shell snippets appended as extra install phases
    /// after the winning probe's own build+install. Each runs `sh -c
    /// <snippet>` in the sandbox at the source root (`/build`), with net
    /// off and `DESTDIR` set to the probe's staging tree -- so a snippet
    /// can populate the package with files the probe does not itself
    /// produce. The orchestrator runs the strings verbatim and learns
    /// nothing about their content: the escape hatch for orchestrating a
    /// second tool (e.g. running `meson setup` config-only to emit C
    /// headers and a `.pc` alongside a rustcrate-built cdylib) without
    /// teaching a probe about it. See docs/design/recipes.md.
    pub post_install: Vec<String>,
    /// Install-path globs (the `[package] exclude` alphabet) of ELF files the
    /// strip pass leaves byte-for-byte as installed: objects a rewrite
    /// breaks, like rr's librrpage.so. A glob matching no ELF file fails the
    /// build. See docs/design/debuginfo.md.
    pub strip_exclude: Vec<String>,
}

impl Default for BuildSection {
    fn default() -> Self {
        Self {
            serial: false,
            timeout_secs: None,
            hardening: true,
            lto: false,
            makefile: None,
            subdir: None,
            seccomp: None,
            license_scan_exclude: Vec::new(),
            post_install: Vec::new(),
            strip_exclude: Vec::new(),
        }
    }
}

/// `[check]` -- per-package control of the post-gate test suite. See
/// docs/design/package-testing.md. Most recipes omit this table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSection {
    /// Run the probe's check command after the reproducibility gate
    /// (default true). `false` skips the suite -- the escape hatch for a
    /// hopelessly flaky, hanging, or sandbox-incompatible suite.
    pub enabled: bool,
    /// RESERVED. A future opt-in where the suite gates promotion. Off by
    /// default and during bring-up; recorded but not yet acted on.
    pub required: bool,
    /// Override the probe's default check command. When `Some`, replaces
    /// it wholesale (with `args`); when `None`, the probe default runs.
    pub command: Option<String>,
    pub args: Vec<String>,
    /// Working directory for an override `command`. `None` inherits the
    /// probe's own check cwd (typically `$build_dir`), so the override
    /// runs where the default check would; `$build_dir`/`$src` templates
    /// resolve as in a phase. Ignored when `command` is `None`.
    pub cwd: Option<String>,
    /// Force-pick the test runner instead of auto-detecting it from the
    /// built tree. Names the parser (and, for `gtest`, swaps the command to
    /// run the detected binaries). One of [`crate::check_detect::RUNNERS`].
    pub runner: Option<String>,
}

impl Default for CheckSection {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            command: None,
            args: Vec::new(),
            cwd: None,
            runner: None,
        }
    }
}

/// The whole `recipe.toml`. Doc comments on these fields and the
/// structs they reference are the source of the live editor glossary
/// (see `recipe_schema_json`), so keep each a single ASCII line.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawRecipeToml {
    /// `[recipe]`: package identity (name, version, release, ...).
    recipe: RawRecipe,
    /// `[[source]]`: fetch sources; remote (url+sha256) or in-tree (path).
    #[serde(default, rename = "source")]
    source: Vec<RawSource>,
    /// `[[patch]]`: the ordered patch series applied during the build.
    #[serde(default, rename = "patch")]
    patch: Vec<RawPatch>,
    /// `[build_deps]`: sibling packages needed to build/link this recipe.
    #[serde(default)]
    build_deps: RawBuildDeps,
    /// `[rust]`: Rust crate build controls (crate_type, features,
    /// default_features, crate_overrides, dep_externs, cdylib).
    #[serde(default)]
    rust: RawRust,
    /// `[deps]`: manual runtime dependency overrides.
    #[serde(default)]
    deps: RawExtraDeps,
    /// `[probes]`: build-system probe selection overrides.
    #[serde(default)]
    probes: RawProbes,
    /// `[probe_args]`: per-probe extra configure arguments.
    #[serde(default)]
    probe_args: BTreeMap<String, Vec<String>>,
    /// `[build]`: build knobs (serial, timeout_secs, hardening, lto, makefile, subdir,
    /// seccomp, license_scan_exclude, post_install, strip_exclude).
    #[serde(default)]
    build: RawBuild,
    /// `[check]`: post-build test-suite configuration.
    #[serde(default)]
    check: RawCheck,
    /// `[classify]`: subpackage routing prepend rules.
    #[serde(default)]
    classify: RawClassify,
    /// `[env]`: build environment overrides (scalar set, or erase/prepend/append ops).
    #[serde(default)]
    env: BTreeMap<String, RawEnvValue>,
    /// `[package]`: manifest-level controls (file excludes).
    #[serde(default)]
    package: RawPackage,
    /// `[[permissions]]`: explicit mode overrides on staged files.
    #[serde(default, rename = "permissions")]
    permissions: Vec<RawPermission>,
}

/// A `[[permissions]]` array element: force `path` to octal `mode`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawPermission {
    /// Absolute staged path whose mode to override (e.g. `/usr/bin/sudo`).
    path: String,
    /// Octal mode string, `0..=7777` (e.g. `"4111"`, `"4755"`). An
    /// optional `0o` prefix is accepted; leading zeros are fine.
    mode: String,
}

/// An `[env]` entry: either a scalar that REPLACES the inherited value,
/// or an ops table that edits it.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum RawEnvValue {
    Set(String),
    Ops(RawEnvOps),
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawEnvOps {
    /// Space-separated tokens to remove from the inherited value (exact match).
    #[serde(default)]
    erase: Option<String>,
    /// Text prepended to the inherited value.
    #[serde(default)]
    prepend: Option<String>,
    /// Text appended to the inherited value.
    #[serde(default)]
    append: Option<String>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    /// Glob list of staged paths dropped before classify/emit (the %exclude analogue).
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawRecipe {
    /// Package name; appears verbatim on the pkg-meta `[package]`.
    name: String,
    /// Upstream version string.
    version: String,
    /// Release number; bump on a recipe change without a version bump.
    release: u32,
    /// One line of end-user text (what it does for you), never provenance.
    #[serde(default)]
    description: String,
    /// Upstream project URL.
    #[serde(default)]
    homepage: String,
    /// SPDX license expression (required; loader rejects empty).
    #[serde(default)]
    license_hint: String,
    /// Optional extended description.
    #[serde(default)]
    summary: String,
    /// Optional architecture lock; omit for auto-detection.
    #[serde(default)]
    arch: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawSource {
    /// Source name; distinguishes multiple sources (default "main").
    #[serde(default)]
    name: Option<String>,
    /// Remote source URL (paired with sha256; no network at build time).
    #[serde(default)]
    url: Option<String>,
    /// Hex SHA-256 of the remote source.
    #[serde(default)]
    sha256: Option<String>,
    /// In-tree source path, relative to the recipe root.
    #[serde(default)]
    path: Option<String>,
    /// Relative path in the source root to unpack into (default ".").
    #[serde(default)]
    unpack_to: Option<String>,
    /// No pin: follow the newest upstream release, resolved when the build runs.
    /// Exclusive with `url`/`sha256`/`path`; see `rolling.rs`.
    #[serde(default)]
    rolling: Option<RawRolling>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawRolling {
    /// Index pages to read, in order; each result is available as {1}, {2}, ... to later steps and to `url`.
    steps: Vec<RawRollingStep>,
    /// Download URL template; {version} is the last step's result.
    url: String,
    /// A pin: one version per step, used instead of asking the index pages.
    #[serde(default)]
    pin: Option<Vec<String>>,
    /// With a pin: the sha256 the download must have.
    #[serde(default)]
    sha256: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawRollingStep {
    /// Index page (http/https), may use {1}.. from earlier steps.
    index: String,
    /// Text before the version in an entry, e.g. "kio-".
    #[serde(default)]
    prefix: String,
    /// Text after the version in an entry, e.g. ".tar.xz" or "/".
    #[serde(default)]
    suffix: String,
    /// The version must start with this, e.g. "{1}.".
    #[serde(default)]
    starts_with: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawPatch {
    /// Patch filename relative to `patches/`.
    file: String,
    /// When to apply: one of "pre-probe", "build" (default), "post-build".
    #[serde(default)]
    #[schemars(with = "String")]
    stage: autobuilder_patch::PatchStage,
    /// `patch -p<N>` strip count (default 1).
    #[serde(default = "default_strip")]
    strip: u32,
}

fn default_strip() -> u32 {
    1
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
struct RawBuildDeps {
    /// Siblings compiled/linked against: in the sysroot with dev, emitted as runtime Requires, a hard build-order edge. See docs/design/dependency-kinds.md.
    #[serde(default)]
    needed: Vec<String>,
    /// Build-time-only tools: in the sysroot (incl. dev via the merged pass) but never runtime Requires; the build-order edge relaxes on a dependency cycle (self-bootstrap). See docs/design/dependency-kinds.md.
    #[serde(default)]
    host_only: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawRust {
    /// Pin/exclude specific crate versions away from what the resolved
    /// Cargo.lock would otherwise pick (see docs/design/rust-packaging.md).
    #[serde(default)]
    crate_overrides: Vec<RawCrateOverride>,
    /// Crate features to enable (on top of the default set unless
    /// `default_features = false`).
    #[serde(default)]
    features: Vec<String>,
    /// Seed the crate's `default` feature. Cargo's default is true.
    #[serde(default = "default_true")]
    default_features: bool,
    /// Force lib-vs-bin routing for a package with both target kinds; see
    /// `RustCrateType`. serde validates the spelling ("lib" | "bin") at parse
    /// time; the JSON schema documents it as a string.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    crate_type: Option<RustCrateType>,
    /// `[rust.cdylib]` -- versioned shared-object naming (see [`CdylibNaming`]).
    #[serde(default)]
    cdylib: Option<CdylibNaming>,
    /// Per-dependency `--extern` import-name overrides: `<dep package ident> ->
    /// <import ident>`, for deps whose crate (lib) name differs from the
    /// package name (see [`Rust::dep_externs`]).
    #[serde(default)]
    dep_externs: std::collections::BTreeMap<String, String>,
}

impl Default for RawRust {
    fn default() -> Self {
        RawRust {
            crate_overrides: Vec::new(),
            features: Vec::new(),
            default_features: true,
            crate_type: None,
            cdylib: None,
            dep_externs: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawCrateOverride {
    name: String,
    version: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
struct RawExtraDeps {
    /// Extra runtime requires to add beyond auto-detection.
    #[serde(default)]
    extra_requires: Vec<String>,
    /// Conflicts to declare on the built package.
    #[serde(default)]
    extra_conflicts: Vec<String>,
    /// Per-subpackage extra requires, keyed by subpackage name.
    #[serde(default)]
    subpackage_requires: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
struct RawProbes {
    /// Probe names to skip even when they apply.
    #[serde(default)]
    disabled: Vec<String>,
    /// Force this probe to win when it applies; hard error if it is set but does not apply.
    #[serde(default)]
    preferred: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    /// Omit -jN (serial build) when true.
    #[serde(default)]
    serial: bool,
    /// Per-build timeout in seconds.
    #[serde(default)]
    timeout_secs: Option<u64>,
    /// Apply FORTIFY / stack-protection hardening (default true).
    #[serde(default = "default_true")]
    hardening: bool,
    /// Link-time optimization (default false): applies the probes.toml [env.lto] tier.
    #[serde(default)]
    lto: bool,
    /// Recipe-supplied makefile: forces the make probe to win and drives both phases with `make -f <name>`; replaces bootstrap-Makefile patches.
    #[serde(default)]
    makefile: Option<String>,
    /// Build a subdirectory of the unpacked source (e.g. a workspace member) rather than its root.
    #[serde(default)]
    subdir: Option<String>,
    /// Per-recipe seccomp deny action: "fatal" | "softgap" | "errno".
    /// serde validates the spelling against the enum at parse time; the
    /// JSON schema documents it as a string.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    seccomp: Option<SeccompDenyAction>,
    /// Glob list of source-tree-relative paths excluded from license discovery.
    #[serde(default)]
    license_scan_exclude: Vec<String>,
    /// Shell snippets appended as extra install phases after the winning probe.
    #[serde(default)]
    post_install: Vec<String>,
    /// Install-path globs of ELF files the strip pass leaves untouched; one matching no ELF fails the build.
    #[serde(default)]
    strip_exclude: Vec<String>,
}

impl Default for RawBuild {
    fn default() -> Self {
        Self {
            serial: false,
            timeout_secs: None,
            hardening: true,
            lto: false,
            makefile: None,
            subdir: None,
            seccomp: None,
            license_scan_exclude: Vec::new(),
            post_install: Vec::new(),
            strip_exclude: Vec::new(),
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    /// Run the post-build test suite (default true).
    #[serde(default = "default_true")]
    enabled: bool,
    /// Fail the build if the test suite fails.
    #[serde(default)]
    required: bool,
    /// Override the test command (default is the probe's check command).
    #[serde(default)]
    command: Option<String>,
    /// Extra arguments for the test command.
    #[serde(default)]
    args: Vec<String>,
    /// Working directory for the test command.
    #[serde(default)]
    cwd: Option<String>,
    /// Test runner to use instead of the probe default.
    #[serde(default)]
    runner: Option<String>,
}

impl Default for RawCheck {
    fn default() -> Self {
        Self {
            enabled: true,
            required: false,
            command: None,
            args: Vec::new(),
            cwd: None,
            runner: None,
        }
    }
}

#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
struct RawClassify {
    /// Routing rules prepended ahead of the default subpackage classifier.
    #[serde(default)]
    prepend: Vec<RawClassifyRule>,
    /// Globs whose files are an architecture object by magic but payload by
    /// intent (firmware images, prebuilt sample and test binaries). Added to
    /// the default set; see `docs/design/arch.md`.
    #[serde(default)]
    arch_neutral: Vec<String>,
    /// The converse: globs whose files carry none of the magic detection
    /// keys on but are built for one machine (a kernel inside an erofs
    /// image, a bare bzImage). Feeds arch detection only, never the `[elf]`
    /// routing rules. No default set; see `docs/design/arch.md`.
    #[serde(default)]
    arch_specific: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawClassifyRule {
    /// Path glob the rule matches against.
    pattern: String,
    /// Target subpackage the matched files route to.
    target: String,
    /// Treat matches as locale data.
    #[serde(default)]
    locale: bool,
}

/// JSON Schema (draft 2019-09, schemars) of `recipe.toml`, derived from
/// the same structs the parser uses, so the live editor glossary cannot
/// drift from what the loader actually accepts.
pub fn recipe_schema_json() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(RawRecipeToml))
        .expect("recipe schema serializes to json")
}

/// Parse a recipe end-to-end. A recipe is either the Debian-shaped
/// `<recipe_dir>/spk/` directory (see `SPK-DIR.md`) or the legacy
/// `<recipe_dir>/recipe.toml`; having both is an error. `recipe_root` is
/// used to resolve `[[source]] path = "..."` digests and to anchor patch
/// files (`spk/patches/` or `patches/`).
pub fn parse_recipe(recipe_root: &Path) -> Result<RecipeToml, Error> {
    let path = recipe_root.join("recipe.toml");
    if recipe_root.join("spk").is_dir() {
        if path.exists() {
            return Err(Error::RecipeBothFormats { root: recipe_root.to_path_buf() });
        }
        return parse_spk(recipe_root);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
        path: path.clone(),
        source,
    })?;
    parse_recipe_text(&text, recipe_root).map_err(|e| attach_path(e, &path))
}

fn attach_path(e: Error, path: &Path) -> Error {
    match e {
        Error::Parse { source, .. } => Error::Parse {
            path: path.to_path_buf(),
            source,
        },
        other => other,
    }
}

/// Parse `<recipe_root>/spk/`. The directory is read into the same recipe
/// document a `recipe.toml` holds, then validated by the same code below,
/// so both formats obey one set of rules.
pub fn parse_spk(recipe_root: &Path) -> Result<RecipeToml, Error> {
    let spk = recipe_root.join("spk");
    let doc = spk_dir::read(&spk).map_err(|source| Error::Spk { path: spk.clone(), source })?;
    parse_recipe_document(&doc.to_string(), recipe_root, &spk.join("patches"))
        .map_err(|e| attach_path(e, &spk))
}

/// Parse from in-memory text. `recipe_root` is still required for
/// in-tree source digest computation and patch path resolution.
pub fn parse_recipe_text(text: &str, recipe_root: &Path) -> Result<RecipeToml, Error> {
    parse_recipe_document(text, recipe_root, &recipe_root.join("patches"))
}

/// The one recipe validator, for both formats; `patches_dir` anchors
/// `[[patch]] file` entries.
fn parse_recipe_document(text: &str, recipe_root: &Path, patches_dir: &Path) -> Result<RecipeToml, Error> {
    let raw: RawRecipeToml = toml::from_str(text).map_err(|source| Error::Parse {
        path: PathBuf::from("recipe.toml"),
        source,
    })?;

    if raw.recipe.name.is_empty() {
        return Err(Error::RecipeNameEmpty);
    }
    if raw.recipe.version.is_empty() {
        return Err(Error::RecipeVersionEmpty);
    }
    // name and version become cache, work and install path components, and
    // the name a bare TOML key (closure pins.toml), where a '.' splits it.
    if !raw
        .recipe
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-'))
    {
        return Err(Error::RecipeNameInvalid {
            name: raw.recipe.name.clone(),
        });
    }
    if raw.recipe.version.chars().any(|c| c.is_whitespace() || c.is_control() || c == '/') {
        return Err(Error::RecipeVersionInvalid {
            version: raw.recipe.version.clone(),
        });
    }
    if raw.recipe.license_hint.trim().is_empty() {
        return Err(Error::RecipeLicenseHintMissing {
            name: raw.recipe.name.clone(),
        });
    }
    if let Some(arch) = raw.recipe.arch.as_deref() {
        if arch.is_empty() {
            return Err(Error::RecipeArchEmpty);
        }
    }

    let sources = build_sources(raw.source, recipe_root)?;
    let patches = build_patches(raw.patch, patches_dir)?;

    for n in raw.build_deps.needed.iter().chain(raw.build_deps.host_only.iter()) {
        if n.is_empty() {
            return Err(Error::BuildDepsNameEmpty);
        }
    }
    if raw.build.timeout_secs == Some(0) {
        return Err(Error::BuildTimeoutZero);
    }

    let mut probe_args: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (probe, args) in raw.probe_args {
        if probe.is_empty() {
            return Err(Error::ProbeArgsProbeEmpty);
        }
        for a in &args {
            if a.is_empty() {
                return Err(Error::ProbeArgsArgEmpty { probe: probe.clone() });
            }
        }
        probe_args.insert(probe, args);
    }

    let mut disabled: BTreeSet<String> = BTreeSet::new();
    for name in raw.probes.disabled {
        if name.is_empty() {
            return Err(Error::ProbesDisabledNameEmpty);
        }
        disabled.insert(name);
    }
    if let Some(p) = &raw.probes.preferred {
        if p.is_empty() {
            return Err(Error::ProbesPreferredEmpty);
        }
    }
    if let Some(m) = &raw.build.makefile {
        if m.is_empty() {
            return Err(Error::BuildMakefileEmpty);
        }
    }
    if raw.build.post_install.iter().any(|s| s.trim().is_empty()) {
        return Err(Error::BuildPostInstallEmpty);
    }
    if raw.build.strip_exclude.iter().any(|s| s.trim().is_empty()) {
        return Err(Error::BuildStripExcludeEmpty);
    }
    if let Some(cd) = &raw.rust.cdylib {
        // Naming without the crate type would otherwise be silently dropped by
        // the probe, yielding a bare rlib and no diagnostic.
        if raw.rust.crate_type != Some(RustCrateType::Cdylib) {
            return Err(Error::RustCdylibWithoutCrateType);
        }
        for (field, v) in [("name", &cd.name), ("soversion", &cd.soversion)] {
            if v.trim().is_empty() {
                return Err(Error::RustCdylibFieldEmpty { field });
            }
        }
    }
    if let Some(sd) = &raw.build.subdir {
        let p = std::path::Path::new(sd);
        let bad = sd.is_empty()
            || p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
        if bad {
            return Err(Error::BuildSubdirInvalid { path: sd.clone() });
        }
    }
    if let Some(c) = &raw.check.command {
        if c.is_empty() {
            return Err(Error::CheckCommandEmpty);
        }
    }
    if let Some(d) = &raw.check.cwd {
        if d.is_empty() {
            return Err(Error::CheckCwdEmpty);
        }
        if raw.check.command.is_none() {
            return Err(Error::CheckCwdWithoutCommand);
        }
    }
    if let Some(r) = &raw.check.runner {
        if !crate::check_detect::is_runner(r) {
            return Err(Error::CheckRunnerUnknown(r.clone()));
        }
    }
    if raw.check.required && !raw.check.enabled {
        return Err(Error::CheckRequiredButDisabled);
    }

    let mut prepend = Vec::with_capacity(raw.classify.prepend.len());
    for r in raw.classify.prepend {
        if r.pattern.is_empty() {
            return Err(Error::ClassifyPatternEmpty);
        }
        if r.target.is_empty() {
            return Err(Error::ClassifyTargetEmpty);
        }
        let target = if r.locale {
            Target::Locale(r.target)
        } else {
            Target::Fixed(r.target)
        };
        // Recipe overrides are kind-agnostic: `entry` restrictions are a
        // default-ruleset disambiguation tool (symlink-vs-regular lib*.so),
        // not part of the override surface.
        prepend.push(Rule {
            pattern: Pattern::compile(&r.pattern),
            target,
            entry: None,
        });
    }

    let mut arch_neutral = Vec::with_capacity(raw.classify.arch_neutral.len());
    for pattern in raw.classify.arch_neutral {
        if pattern.is_empty() {
            return Err(Error::ArchNeutralPatternEmpty);
        }
        arch_neutral.push(Pattern::compile(&pattern));
    }

    let mut arch_specific = Vec::with_capacity(raw.classify.arch_specific.len());
    for pattern in raw.classify.arch_specific {
        if pattern.is_empty() {
            return Err(Error::ArchSpecificPatternEmpty);
        }
        arch_specific.push(Pattern::compile(&pattern));
    }

    let mut env: BTreeMap<String, EnvValue> = BTreeMap::new();
    for (key, val) in raw.env {
        validate_env_key(&key)?;
        let value = match val {
            RawEnvValue::Set(s) => EnvValue::Set(s),
            RawEnvValue::Ops(o) => {
                let ops = EnvOps {
                    erase: o.erase,
                    prepend: o.prepend,
                    append: o.append,
                };
                if ops.is_empty() {
                    return Err(Error::EnvOpsEmpty { key });
                }
                EnvValue::Ops(ops)
            }
        };
        env.insert(key, value);
    }

    for g in &raw.package.exclude {
        if g.trim().is_empty() {
            return Err(Error::PackageExcludeEmpty);
        }
    }

    let mut permissions = Vec::with_capacity(raw.permissions.len());
    let mut perm_seen: BTreeSet<String> = BTreeSet::new();
    for p in raw.permissions {
        if p.path.is_empty() || !p.path.starts_with('/') {
            return Err(Error::PermissionPathInvalid { path: p.path });
        }
        let digits = p.mode.strip_prefix("0o").unwrap_or(p.mode.as_str());
        let Some(mode) = u32::from_str_radix(digits, 8).ok().filter(|m| *m <= 0o7777) else {
            return Err(Error::PermissionModeInvalid {
                path: p.path,
                mode: p.mode,
            });
        };
        if !perm_seen.insert(p.path.clone()) {
            return Err(Error::PermissionPathDuplicated { path: p.path });
        }
        permissions.push(Permission { path: p.path, mode });
    }

    Ok(RecipeToml {
        recipe: RecipeHeader {
            name: raw.recipe.name,
            version: raw.recipe.version,
            release: raw.recipe.release,
            description: raw.recipe.description,
            homepage: raw.recipe.homepage,
            license_hint: raw.recipe.license_hint,
            summary: raw.recipe.summary,
            arch: raw.recipe.arch,
        },
        sources,
        patches,
        build_deps: BuildDeps {
            needed: raw.build_deps.needed,
            host_only: raw.build_deps.host_only,
        },
        rust: Rust {
            crate_overrides: raw
                .rust
                .crate_overrides
                .into_iter()
                .map(|o| CrateOverride {
                    name: o.name,
                    version: o.version,
                    reason: o.reason,
                })
                .collect(),
            features: raw.rust.features,
            default_features: raw.rust.default_features,
            crate_type: raw.rust.crate_type,
            cdylib: raw.rust.cdylib,
            dep_externs: raw.rust.dep_externs,
        },
        deps: ExtraDeps {
            extra_requires: raw.deps.extra_requires,
            extra_conflicts: raw.deps.extra_conflicts,
            subpackage_requires: raw.deps.subpackage_requires,
        },
        probes: Probes {
            disabled,
            preferred: raw.probes.preferred,
        },
        probe_args,
        build: BuildSection {
            serial: raw.build.serial,
            timeout_secs: raw.build.timeout_secs,
            hardening: raw.build.hardening,
            lto: raw.build.lto,
            makefile: raw.build.makefile,
            subdir: raw.build.subdir,
            seccomp: raw.build.seccomp,
            license_scan_exclude: raw.build.license_scan_exclude,
            post_install: raw.build.post_install,
            strip_exclude: raw.build.strip_exclude,
        },
        check: CheckSection {
            enabled: raw.check.enabled,
            required: raw.check.required,
            command: raw.check.command,
            args: raw.check.args,
            cwd: raw.check.cwd,
            runner: raw.check.runner,
        },
        classify: ClassifyOverrides { prepend, arch_neutral, arch_specific },
        env,
        exclude: raw.package.exclude,
        permissions,
    })
}

fn build_sources(raws: Vec<RawSource>, recipe_root: &Path) -> Result<SourcesToml, Error> {
    if raws.is_empty() {
        return Err(Error::SourcesEmpty);
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut sources = Vec::with_capacity(raws.len());
    for s in raws {
        let name = s.name.unwrap_or_else(|| "main".to_string());
        if name.is_empty() {
            return Err(Error::SourcesNameEmpty);
        }
        if !seen.insert(name.clone()) {
            return Err(Error::SourcesDuplicateName { name });
        }
        let unpack_to = match &s.unpack_to {
            Some(p) => {
                if !is_safe_relative(p) {
                    return Err(Error::SourcesUnpackToInvalid {
                        name,
                        path: p.clone(),
                    });
                }
                PathBuf::from(p)
            }
            None => PathBuf::from("."),
        };
        if let Some(r) = s.rolling {
            if s.path.is_some() || s.url.is_some() || s.sha256.is_some() {
                return Err(Error::SourcesLocAmbiguous { name });
            }
            let spec = build_rolling(&name, r)?;
            sources.push(Source { name, sha256: String::new(), unpack_to, origin: SourceOrigin::Rolling { spec } });
            continue;
        }
        let (sha256, origin) = match (s.path, s.url, s.sha256) {
            (Some(p), None, None) => {
                if !is_safe_relative(&p) {
                    return Err(Error::SourcesPathInvalid { name, path: p });
                }
                let abs = recipe_root.join(&p);
                if !abs.is_dir() {
                    return Err(Error::IntreeSourceMissing { path: abs });
                }
                let digest = intree_content_digest(&abs)?;
                (digest, SourceOrigin::InTree { path: PathBuf::from(p) })
            }
            (None, Some(url), Some(sha)) => {
                if !is_http_url(&url) {
                    return Err(Error::SourcesUrlInvalid { name });
                }
                if !is_sha256_hex(&sha) {
                    return Err(Error::SourcesShaInvalid { name });
                }
                (sha, SourceOrigin::Remote { url })
            }
            (Some(_), _, _) => return Err(Error::SourcesLocAmbiguous { name }),
            (None, _, _) => return Err(Error::SourcesLocIncomplete { name }),
        };
        sources.push(Source {
            name,
            sha256,
            unpack_to,
            origin,
        });
    }
    Ok(SourcesToml { sources })
}

fn build_patches(raws: Vec<RawPatch>, patches_dir: &Path) -> Result<PatchSeriesRaw, Error> {
    let mut out = Vec::with_capacity(raws.len());
    for r in raws {
        if r.file.is_empty() {
            return Err(Error::PatchFileEmpty);
        }
        if !is_safe_relative(&r.file) {
            return Err(Error::PatchFileInvalid { file: r.file });
        }
        out.push(PatchEntryRaw {
            file: patches_dir.join(&r.file),
            stage: r.stage,
            strip: r.strip,
        });
    }
    Ok(PatchSeriesRaw { patches: out })
}

// Reproducibility-reserved env keys that recipes cannot override:
// pkg-build's runner-owned set, plus SOURCE_DATE_EPOCH which the
// pipeline injects (pkg-build requires it in plan.env, so it is not
// reserved there).
fn is_reserved_env_key(key: &str) -> bool {
    pkg_build::is_reserved_env_key(key)
        || key == "SOURCE_DATE_EPOCH"
        // Package identity, exported by [env.always] from the resolved
        // N-V-R. A recipe that could set these could make its own build
        // claim an identity it is not published under.
        || matches!(key, "DISTRO_PKG_NAME" | "DISTRO_PKG_VERSION" | "DISTRO_PKG_RELEASE")
        // The ISA floor for Go, exported by [env.always]. Reserved for
        // the same reason [env.baseline].cflags is appended last: a
        // recipe may add to the floor but not relax it. A package that
        // needs a higher level sets GOAMD64 inside its own build
        // invocation, where it is not the distro making the claim.
        || key == "GOAMD64"
}

fn validate_env_key(key: &str) -> Result<(), Error> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(Error::EnvKeyInvalid { key: key.to_string() });
    }
    if is_reserved_env_key(key) {
        return Err(Error::EnvKeyReserved { key: key.to_string() });
    }
    Ok(())
}

fn is_http_url(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://")) && s.len() > 8
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_safe_relative(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if p.starts_with('/') {
        return false;
    }
    for seg in p.split('/') {
        if seg == ".." || seg.is_empty() {
            return false;
        }
    }
    true
}

/// Convenience accessor: build an `autobuilder_patch::PatchSeries`
/// from the parser's view, so `apply_stage` (which consumes that type
/// today) keeps the same call shape after the merge.
pub fn patch_series_for_apply(raw: &PatchSeriesRaw) -> autobuilder_patch::PatchSeries {
    autobuilder_patch::PatchSeries {
        patches: raw
            .patches
            .iter()
            .map(|p| autobuilder_patch::PatchEntry {
                file: p.file.clone(),
                stage: p.stage,
                strip: p.strip,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SHA: &str =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn minimal_recipe_dir() -> (tempfile::TempDir, PathBuf) {
        let td = tempdir().unwrap();
        let path = td.path().to_path_buf();
        (td, path)
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn minimal_recipe_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = ""
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.org/hello-1.0.0.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.recipe.name, "hello");
        assert_eq!(r.recipe.version, "1.0.0");
        assert_eq!(r.recipe.release, 1);
        assert_eq!(r.recipe.license_hint, "GPL-3.0-or-later");
        assert!(r.recipe.arch.is_none());
        assert_eq!(r.sources.sources.len(), 1);
        assert!(r.patches.patches.is_empty());
        assert!(r.env.is_empty());
        assert_eq!(r.recipe.homepage, "");
        assert_eq!(r.recipe.summary, "");
    }

    #[test]
    fn homepage_and_summary_parse() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = "GNU hello"
homepage = "https://www.gnu.org/software/hello/"
license_hint = "GPL-3.0-or-later"
summary = """
The GNU Hello program produces a familiar, friendly greeting.
It allows non-programmers to use a classic tool.
"""

[[source]]
name = "main"
url = "https://example.org/hello-1.0.0.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.recipe.description, "GNU hello");
        assert_eq!(r.recipe.homepage, "https://www.gnu.org/software/hello/");
        assert!(
            r.recipe
                .summary
                .starts_with("The GNU Hello program produces")
        );
        assert!(r.recipe.summary.contains('\n'));
    }

    #[test]
    fn package_exclude_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = ""
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.org/hello-1.0.0.tar.gz"
sha256 = "{SHA}"

[package]
exclude = ["**/*.la", "/usr/share/foo/test.bin"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.exclude, vec!["**/*.la", "/usr/share/foo/test.bin"]);
    }

    #[test]
    fn package_exclude_defaults_empty() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = ""
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.org/hello-1.0.0.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(parse_recipe(&root).unwrap().exclude.is_empty());
    }

    #[test]
    fn package_exclude_empty_glob_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = ""
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.org/hello-1.0.0.tar.gz"
sha256 = "{SHA}"

[package]
exclude = ["  "]
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::PackageExcludeEmpty)));
    }

    fn rolling_recipe(source_body: &str) -> String {
        format!(
            "[recipe]\nname = \"kio\"\nversion = \"rolling\"\nrelease = 1\nlicense_hint = \"LGPL-2.1-or-later\"\n\n[[source]]\nname = \"main\"\n{source_body}"
        )
    }

    const ROLLING_OK: &str = r#"[source.rolling]
steps = [
  { index = "https://download.kde.org/stable/frameworks/", suffix = "/" },
  { index = "https://download.kde.org/stable/frameworks/{1}/", prefix = "kio-", suffix = ".tar.xz" },
]
url = "https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz"
"#;

    #[test]
    fn a_rolling_source_parses_with_no_pin() {
        let (_td, root) = minimal_recipe_dir();
        write(&root.join("recipe.toml"), &rolling_recipe(ROLLING_OK));
        let r = parse_recipe(&root).expect("rolling recipe parses");
        let s = &r.sources.sources[0];
        assert_eq!(s.sha256, "", "a rolling source has no pin until it is resolved");
        match &s.origin {
            SourceOrigin::Rolling { spec } => {
                assert_eq!(spec.steps.len(), 2);
                assert_eq!(spec.steps[1].prefix, "kio-");
                assert!(spec.url.ends_with("kio-{2}.tar.xz"));
            }
            other => panic!("expected Rolling, got {other:?}"),
        }
        assert_eq!(s.remote_url(), None);
    }

    #[test]
    fn a_rolling_source_cannot_also_carry_a_pin_or_a_url() {
        for extra in [
            format!("sha256 = \"{SHA}\"\n"),
            "url = \"https://x/x.tar.gz\"\n".to_string(),
        ] {
            let (_td, root) = minimal_recipe_dir();
            write(&root.join("recipe.toml"), &rolling_recipe(&format!("{extra}{ROLLING_OK}")));
            assert!(matches!(parse_recipe(&root), Err(Error::SourcesLocAmbiguous { .. })), "{extra}");
        }
    }

    #[test]
    fn a_rolling_source_can_be_pinned_and_verified() {
        let sha = "a".repeat(64);
        let body = format!("{ROLLING_OK}pin = [\"6.20\", \"6.20.0\"]\nsha256 = \"{sha}\"\n");
        let (_td, root) = minimal_recipe_dir();
        write(&root.join("recipe.toml"), &rolling_recipe(&body));
        let r = parse_recipe(&root).expect("pinned rolling recipe parses");
        match &r.sources.sources[0].origin {
            SourceOrigin::Rolling { spec } => {
                assert_eq!(spec.pin.as_deref(), Some(&["6.20".to_string(), "6.20.0".to_string()][..]));
                assert_eq!(spec.sha256.as_deref(), Some(sha.as_str()));
            }
            other => panic!("expected Rolling, got {other:?}"),
        }
    }

    #[test]
    fn a_bad_pin_is_rejected() {
        let cases = [
            ("wrong length", "pin = [\"6.20\"]\n"),
            ("not a version", "pin = [\"6.20\", \"latest\"]\n"),
            ("sha256 without a pin", "sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"),
            ("bad sha256", "pin = [\"6.20\", \"6.20.0\"]\nsha256 = \"xyz\"\n"),
        ];
        for (why, extra) in cases {
            let (_td, root) = minimal_recipe_dir();
            write(&root.join("recipe.toml"), &rolling_recipe(&format!("{ROLLING_OK}{extra}")));
            assert!(matches!(parse_recipe(&root), Err(Error::SourcesRollingInvalid { .. })), "{why}");
        }
    }

    #[test]
    fn a_bad_rolling_spec_is_rejected() {
        let cases = [
            ("no steps", "[source.rolling]\nsteps = []\nurl = \"https://x/{version}.tar.xz\"\n"),
            ("index not http", "[source.rolling]\nsteps = [{ index = \"ftp://x/\", suffix = \"/\" }]\nurl = \"https://x/{1}.tar.xz\"\n"),
            ("matches every link", "[source.rolling]\nsteps = [{ index = \"https://x/\" }]\nurl = \"https://x/{1}.tar.xz\"\n"),
            ("step uses its own result", "[source.rolling]\nsteps = [{ index = \"https://x/{1}/\", suffix = \"/\" }]\nurl = \"https://x/{1}.tar.xz\"\n"),
            ("url uses a missing step", "[source.rolling]\nsteps = [{ index = \"https://x/\", suffix = \"/\" }]\nurl = \"https://x/{2}.tar.xz\"\n"),
            ("url is not http", "[source.rolling]\nsteps = [{ index = \"https://x/\", suffix = \"/\" }]\nurl = \"file:///{1}.tar.xz\"\n"),
        ];
        for (why, body) in cases {
            let (_td, root) = minimal_recipe_dir();
            write(&root.join("recipe.toml"), &rolling_recipe(body));
            assert!(matches!(parse_recipe(&root), Err(Error::SourcesRollingInvalid { .. })), "{why}");
        }
    }

    #[test]
    fn missing_license_hint_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0"
release = 1

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::RecipeLicenseHintMissing { name }) => assert_eq!(name, "hello"),
            other => panic!("expected RecipeLicenseHintMissing, got {other:?}"),
        }
    }

    #[test]
    fn empty_license_hint_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1.0"
release = 1
license_hint = "   "

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::RecipeLicenseHintMissing { .. })
        ));
    }

    #[test]
    fn no_sources_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"
"#,
        );
        assert!(matches!(parse_recipe(&root), Err(Error::SourcesEmpty)));
    }

    #[test]
    fn r2_footgun_bare_key_after_source_rejected() {
        // The whole point of R2: a stray bare key WOULD silently
        // attach to the last `[[source]]` element in raw TOML. With
        // `deny_unknown_fields` on the top-level Raw struct, any
        // unknown top-level key is rejected before that misattach
        // can hide intent.
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

stray_key = "this should not be allowed at the top level"
"#
            ),
        );
        // TOML actually attaches `stray_key` to the [[source]] in
        // this layout -- so it surfaces as an unknown field on the
        // [[source]] table rather than a top-level key. Either path
        // is a hard parse error; the loader must NOT accept it.
        assert!(matches!(parse_recipe(&root), Err(Error::Parse { .. })));
    }

    #[test]
    fn r2_footgun_bare_key_at_top_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"orphan = "bare key at top"

[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::Parse { .. })));
    }

    #[test]
    fn unknown_top_level_table_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[mystery]
x = 1

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::Parse { .. })));
    }

    #[test]
    fn patch_array_uses_singular_patch_keyword() {
        // The serde rename from `[[patches]]` to `[[patch]]`: a file
        // using the old plural form must NOT parse, even if every
        // other field is right.
        let (_td, root) = minimal_recipe_dir();
        std::fs::create_dir_all(root.join("patches")).unwrap();
        write(&root.join("patches").join("0001-x.patch"), "");
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[patches]]
file = "0001-x.patch"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::Parse { .. })));
    }

    #[test]
    fn patch_array_resolves_file_under_patches_dir() {
        let (_td, root) = minimal_recipe_dir();
        std::fs::create_dir_all(root.join("patches")).unwrap();
        write(&root.join("patches").join("0001-x.patch"), "");
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[patch]]
file = "0001-x.patch"
stage = "pre-probe"
strip = 2
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.patches.patches.len(), 1);
        assert_eq!(
            r.patches.patches[0].file,
            root.join("patches").join("0001-x.patch")
        );
        assert_eq!(
            r.patches.patches[0].stage,
            autobuilder_patch::PatchStage::PreProbe
        );
        assert_eq!(r.patches.patches[0].strip, 2);
    }

    #[test]
    fn patch_strip_defaults_to_one_when_omitted() {
        let (_td, root) = minimal_recipe_dir();
        std::fs::create_dir_all(root.join("patches")).unwrap();
        write(&root.join("patches").join("0001-x.patch"), "");
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[patch]]
file = "0001-x.patch"
stage = "pre-probe"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.patches.patches[0].strip, 1);
    }

    #[test]
    fn build_hardening_defaults_to_true_and_can_opt_out() {
        let (_td, root) = minimal_recipe_dir();
        let body = |build: &str| {
            format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
{build}"#
            )
        };
        write(&root.join("recipe.toml"), &body(""));
        assert!(parse_recipe(&root).unwrap().build.hardening);
        // [build] present but hardening omitted: the field-level serde
        // default (default_true) fires, distinct from RawBuild::default.
        write(&root.join("recipe.toml"), &body("\n[build]\nserial = true\n"));
        assert!(parse_recipe(&root).unwrap().build.hardening);
        write(&root.join("recipe.toml"), &body("\n[build]\nhardening = false\n"));
        assert!(!parse_recipe(&root).unwrap().build.hardening);
    }

    #[test]
    fn build_lto_defaults_to_false_and_can_opt_in() {
        let (_td, root) = minimal_recipe_dir();
        let body = |build: &str| {
            format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
{build}"#
            )
        };
        write(&root.join("recipe.toml"), &body(""));
        assert!(!parse_recipe(&root).unwrap().build.lto);
        write(&root.join("recipe.toml"), &body("\n[build]\nserial = true\n"));
        assert!(!parse_recipe(&root).unwrap().build.lto);
        write(&root.join("recipe.toml"), &body("\n[build]\nlto = true\n"));
        assert!(parse_recipe(&root).unwrap().build.lto);
    }

    #[test]
    fn build_seccomp_parses_the_three_actions_and_defaults_to_none() {
        use pkg_build::SeccompDenyAction;
        let (_td, root) = minimal_recipe_dir();
        let body = |build: &str| {
            format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
{build}"#
            )
        };
        // Absent -> None (defer to the dispatch.toml fleet default).
        write(&root.join("recipe.toml"), &body(""));
        assert_eq!(parse_recipe(&root).unwrap().build.seccomp, None);
        for (word, action) in [
            ("fatal", SeccompDenyAction::Fatal),
            ("softgap", SeccompDenyAction::SoftGap),
            ("errno", SeccompDenyAction::Errno),
        ] {
            write(
                &root.join("recipe.toml"),
                &body(&format!("\n[build]\nseccomp = \"{word}\"\n")),
            );
            assert_eq!(parse_recipe(&root).unwrap().build.seccomp, Some(action));
        }
        // An unknown spelling is a serde-level parse error, not a silent
        // default.
        write(
            &root.join("recipe.toml"),
            &body("\n[build]\nseccomp = \"loud\"\n"),
        );
        assert!(parse_recipe(&root).is_err());
    }

    #[test]
    fn bare_scheme_url_is_rejected() {
        // "https://" is exactly 8 bytes: is_http_url requires len > 8 so
        // a scheme with no host is not a usable remote source.
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://"
sha256 = "{SHA}"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::SourcesUrlInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesUrlInvalid, got {other:?}"),
        }
    }

    #[test]
    fn empty_patch_array_parses_to_no_patches() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert!(r.patches.patches.is_empty());
    }

    #[test]
    fn env_is_a_plain_table_keyed_by_name() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[env]
CFLAGS = "-O2 -g"
EXTRA = "1"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.env.len(), 2);
        assert_eq!(r.env.get("CFLAGS"), Some(&EnvValue::Set("-O2 -g".into())));
        assert_eq!(r.env.get("EXTRA"), Some(&EnvValue::Set("1".into())));
    }

    fn recipe_with_env(env_block: &str) -> Result<RecipeToml, Error> {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[env]
{env_block}
"#
            ),
        );
        let r = parse_recipe(&root);
        // Keep the tempdir alive across the parse, which reads the file.
        drop(_td);
        r
    }

    #[test]
    fn env_ops_table_parses_erase_and_append() {
        let r = recipe_with_env(r#"CFLAGS = { erase = "-g", append = "-gg" }"#).unwrap();
        assert_eq!(
            r.env.get("CFLAGS"),
            Some(&EnvValue::Ops(EnvOps {
                erase: Some("-g".into()),
                prepend: None,
                append: Some("-gg".into()),
            }))
        );
    }

    #[test]
    fn env_ops_dotted_key_parses() {
        let r = recipe_with_env(r#"LDFLAGS.append = "-Wl,--as-needed""#).unwrap();
        assert_eq!(
            r.env.get("LDFLAGS"),
            Some(&EnvValue::Ops(EnvOps {
                erase: None,
                prepend: None,
                append: Some("-Wl,--as-needed".into()),
            }))
        );
    }

    #[test]
    fn env_empty_ops_table_is_rejected() {
        match recipe_with_env("CFLAGS = {}") {
            Err(Error::EnvOpsEmpty { key }) => assert_eq!(key, "CFLAGS"),
            other => panic!("expected EnvOpsEmpty, got {other:?}"),
        }
    }

    #[test]
    fn env_ops_unknown_field_is_rejected() {
        // deny_unknown_fields on RawEnvOps catches typo'd op names.
        assert!(recipe_with_env(r#"CFLAGS = { apend = "-x" }"#).is_err());
    }

    #[test]
    fn env_ops_reserved_key_is_rejected() {
        match recipe_with_env(r#"PATH = { append = "/x" }"#) {
            Err(Error::EnvKeyReserved { key }) => assert_eq!(key, "PATH"),
            other => panic!("expected EnvKeyReserved, got {other:?}"),
        }
    }

    #[test]
    fn env_empty_scalar_clears() {
        let r = recipe_with_env(r#"CXXFLAGS = """#).unwrap();
        assert_eq!(r.env.get("CXXFLAGS"), Some(&EnvValue::Set(String::new())));
    }

    #[test]
    fn env_array_of_tables_form_rejected() {
        // The migration from [[env]] (Vec<{key,value}>) to [env]
        // (map). The old form must be a parse error so legacy
        // recipes are caught loudly.
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[env]]
key = "CFLAGS"
value = "-O2"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::Parse { .. })));
    }

    #[test]
    fn reproducibility_reserved_env_keys_rejected() {
        for reserved in [
            "LC_ALL", "LANG", "TZ", "PATH", "HOME", "DESTDIR", "RANLIB",
            "SOURCE_DATE_EPOCH",
            // Package identity: a recipe that could set these could make
            // its own build claim an identity it is not published under.
            "DISTRO_PKG_NAME", "DISTRO_PKG_VERSION", "DISTRO_PKG_RELEASE",
            // The ISA floor for Go: not relaxable, same as the C floor.
            "GOAMD64",
        ] {
            let (_td, root) = minimal_recipe_dir();
            write(
                &root.join("recipe.toml"),
                &format!(
                    r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[env]
{reserved} = "anything"
"#
                ),
            );
            match parse_recipe(&root) {
                Err(Error::EnvKeyReserved { key }) => assert_eq!(key, reserved),
                other => panic!("expected EnvKeyReserved for {reserved}, got {other:?}"),
            }
        }
    }

    #[test]
    fn build_deps_parse_in_recipe_file() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "gcc"
version = "14"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build_deps]
needed = ["filesystem", "binutils"]
host_only = ["autoconf"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.build_deps.needed, vec!["filesystem", "binutils"]);
        assert_eq!(r.build_deps.host_only, vec!["autoconf"]);
    }

    #[test]
    fn retired_abi_table_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[abi]
reason = "retired table"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(e @ Error::Parse { .. }) => {
                assert!(e.to_string().contains("unknown field `abi`"), "{e}")
            }
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn rust_crate_overrides_parse_in_recipe_file() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "ca-trust"
version = "1"
release = 1
license_hint = "MIT OR Apache-2.0"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[rust]
crate_overrides = [
    {{ name = "openssl", version = "0.10.66", reason = "RUSTSEC-2026-xxxx" }},
    {{ name = "cfg-if", version = "1.0.0" }},
]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.rust.crate_overrides.len(), 2);
        assert_eq!(r.rust.crate_overrides[0].name, "openssl");
        assert_eq!(r.rust.crate_overrides[0].version, "0.10.66");
        assert_eq!(r.rust.crate_overrides[0].reason.as_deref(), Some("RUSTSEC-2026-xxxx"));
        assert_eq!(r.rust.crate_overrides[1].name, "cfg-if");
        assert_eq!(r.rust.crate_overrides[1].reason, None);
    }

    #[test]
    fn rust_table_defaults_empty_when_absent() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "hello"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert!(r.rust.crate_overrides.is_empty());
        // Cargo's default: features empty, default features ON.
        assert!(r.rust.features.is_empty());
        assert!(r.rust.default_features);
    }

    #[test]
    fn rust_features_and_default_features_parse() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "thing"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[rust]
features = ["serde", "std"]
default_features = false
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.rust.features, vec!["serde", "std"]);
        assert!(!r.rust.default_features);
    }

    #[test]
    fn rust_crate_type_and_dep_externs_parse() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "rust-string_cache"
version = "0.9.0"
release = 1
license_hint = "MIT OR Apache-2.0"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[rust]
default_features = false
crate_type = "lib"

[rust.dep_externs]
new_debug_unreachable = "debug_unreachable"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.rust.crate_type, Some(RustCrateType::Lib));
        assert_eq!(
            r.rust.dep_externs.get("new_debug_unreachable").map(String::as_str),
            Some("debug_unreachable")
        );
    }

    #[test]
    fn subpackage_requires_parse_in_recipe_file() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "libxcrypt"
version = "4.5.2"
release = 1
license_hint = "LGPL-2.1-or-later"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[deps]
extra_requires = ["zlib"]

[deps.subpackage_requires]
source = ["dev", "other/lib"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.deps.extra_requires, vec!["zlib"]);
        assert_eq!(
            r.deps.subpackage_requires.get("source"),
            Some(&vec!["dev".to_string(), "other/lib".to_string()])
        );
        assert!(!r.deps.subpackage_requires.contains_key("dev"));
    }

    #[test]
    fn probes_disabled_and_probe_args_parse() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probes]
disabled = ["autotools"]

[probe_args]
cmake = ["-DBUILD_TESTING=OFF"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert!(r.probes.disabled.contains("autotools"));
        assert_eq!(
            r.probe_args.get("cmake").map(Vec::as_slice),
            Some(["-DBUILD_TESTING=OFF".to_string()].as_slice()),
        );
        // Defaults when the keys are absent.
        assert_eq!(r.probes.preferred, None);
    }

    #[test]
    fn probes_preferred_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probes]
preferred = "autotools"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.probes.preferred.as_deref(), Some("autotools"));
    }

    #[test]
    fn probes_unknown_key_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probes]
run_all = true
"#
            ),
        );
        match parse_recipe(&root) {
            Err(e @ Error::Parse { .. }) => {
                assert!(e.to_string().contains("unknown field `run_all`"), "{e}")
            }
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn probes_preferred_empty_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probes]
preferred = ""
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::ProbesPreferredEmpty)));
    }

    #[test]
    fn arch_optional_when_present_must_be_nonempty() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"
arch = ""

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::RecipeArchEmpty)));
    }

    #[test]
    fn intree_source_digests_when_root_exists() {
        let (_td, root) = minimal_recipe_dir();
        std::fs::create_dir_all(root.join("source")).unwrap();
        std::fs::write(root.join("source").join("Makefile"), b"all:\n").unwrap();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
path = "source"
"#,
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.sources.sources.len(), 1);
        assert_eq!(r.sources.sources[0].name, "main");
        assert_eq!(r.sources.sources[0].sha256.len(), 64);
        match &r.sources.sources[0].origin {
            SourceOrigin::InTree { path } => assert_eq!(path, &PathBuf::from("source")),
            other => panic!("expected in-tree, got {other:?}"),
        }
    }

    #[test]
    fn read_error_when_recipe_toml_absent() {
        let (_td, root) = minimal_recipe_dir();
        match parse_recipe(&root) {
            Err(Error::Read { path, .. }) => {
                assert!(path.ends_with("recipe.toml"));
            }
            other => panic!("expected Read error for missing file, got {other:?}"),
        }
    }

    fn recipe_with_permissions(perm_block: &str) -> String {
        let sha = "a".repeat(64);
        format!(
            r#"[recipe]
name = "sudo"
version = "1"
release = 1
license_hint = "ISC"

[[source]]
name = "sudo"
url = "https://example.com/sudo.tar.gz"
sha256 = "{sha}"

{perm_block}
"#
        )
    }

    #[test]
    fn permissions_parse_octal_including_setuid_and_0o_prefix() {
        let text = recipe_with_permissions(
            "[[permissions]]\npath = \"/usr/bin/sudo\"\nmode = \"4111\"\n\n\
             [[permissions]]\npath = \"/usr/bin/mount\"\nmode = \"0o4755\"\n",
        );
        let r = parse_recipe_text(&text, std::path::Path::new("/tmp/x")).unwrap();
        assert_eq!(
            r.permissions,
            vec![
                Permission {
                    path: "/usr/bin/sudo".into(),
                    mode: 0o4111,
                },
                Permission {
                    path: "/usr/bin/mount".into(),
                    mode: 0o4755,
                },
            ]
        );
    }

    #[test]
    fn permission_mode_non_octal_rejected() {
        let text =
            recipe_with_permissions("[[permissions]]\npath = \"/usr/bin/sudo\"\nmode = \"8888\"\n");
        assert!(matches!(
            parse_recipe_text(&text, std::path::Path::new("/tmp/x")),
            Err(Error::PermissionModeInvalid { .. })
        ));
    }

    #[test]
    fn permission_mode_out_of_range_rejected() {
        let text =
            recipe_with_permissions("[[permissions]]\npath = \"/usr/bin/sudo\"\nmode = \"17777\"\n");
        assert!(matches!(
            parse_recipe_text(&text, std::path::Path::new("/tmp/x")),
            Err(Error::PermissionModeInvalid { .. })
        ));
    }

    #[test]
    fn permission_path_relative_rejected() {
        let text =
            recipe_with_permissions("[[permissions]]\npath = \"usr/bin/sudo\"\nmode = \"4111\"\n");
        assert!(matches!(
            parse_recipe_text(&text, std::path::Path::new("/tmp/x")),
            Err(Error::PermissionPathInvalid { .. })
        ));
    }

    #[test]
    fn permission_duplicate_path_rejected() {
        let text = recipe_with_permissions(
            "[[permissions]]\npath = \"/usr/bin/su\"\nmode = \"4755\"\n\n\
             [[permissions]]\npath = \"/usr/bin/su\"\nmode = \"0755\"\n",
        );
        assert!(matches!(
            parse_recipe_text(&text, std::path::Path::new("/tmp/x")),
            Err(Error::PermissionPathDuplicated { .. })
        ));
    }

    #[test]
    fn no_permissions_is_empty() {
        let text = recipe_with_permissions("");
        let r = parse_recipe_text(&text, std::path::Path::new("/tmp/x")).unwrap();
        assert!(r.permissions.is_empty());
    }

    #[test]
    fn empty_recipe_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = ""
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::RecipeNameEmpty)));
    }

    #[test]
    fn path_unsafe_recipe_names_and_versions_are_rejected() {
        let text = |name: &str, version: &str| {
            format!(
                "[recipe]\nname = {name:?}\nversion = {version:?}\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://x/x.tar.gz\"\nsha256 = \"{SHA}\"\n"
            )
        };
        let root = std::path::Path::new("/tmp/x");
        for name in ["../x", "a b", ".hidden", "x/y", "a\tb", "pkg-repo-buildroot-6.4"] {
            match parse_recipe_text(&text(name, "1.0"), root) {
                Err(Error::RecipeNameInvalid { .. }) => {}
                other => panic!("{name:?}: expected RecipeNameInvalid, got {other:?}"),
            }
        }
        for version in ["1/2", "1 2", "1\n2"] {
            match parse_recipe_text(&text("x", version), root) {
                Err(Error::RecipeVersionInvalid { .. }) => {}
                other => panic!("{version:?}: expected RecipeVersionInvalid, got {other:?}"),
            }
        }
        for (name, version) in [("libstdc++", "1.0~rc1"), ("rust-serde_json", "2:1.0+git.20260901"), ("x_y-z", "1")] {
            parse_recipe_text(&text(name, version), root).unwrap();
        }
    }

    #[test]
    fn empty_recipe_version_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = ""
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::RecipeVersionEmpty)));
    }

    #[test]
    fn build_deps_empty_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build_deps]
needed = ["gcc", ""]
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::BuildDepsNameEmpty)));
    }

    #[test]
    fn retired_stage_table_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[stage]
max = "stage0"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(e @ Error::Parse { .. }) => {
                assert!(e.to_string().contains("unknown field `stage`"), "{e}")
            }
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn build_timeout_zero_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
timeout_secs = 0
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::BuildTimeoutZero)));
    }

    #[test]
    fn build_makefile_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
makefile = "Makefile.custom"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.build.makefile.as_deref(), Some("Makefile.custom"));
    }

    #[test]
    fn build_makefile_empty_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
makefile = ""
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::BuildMakefileEmpty)));
    }

    #[test]
    fn build_strip_exclude_parses_and_defaults_empty() {
        let (_td, root) = minimal_recipe_dir();
        let base = format!(
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
        );
        write(&root.join("recipe.toml"), &base);
        assert!(parse_recipe(&root).unwrap().build.strip_exclude.is_empty());

        write(
            &root.join("recipe.toml"),
            &format!("{base}\n[build]\nstrip_exclude = [\"/usr/lib/rr/librrpage.so\", \"/usr/lib/rr/*.so\"]\n"),
        );
        assert_eq!(
            parse_recipe(&root).unwrap().build.strip_exclude,
            vec!["/usr/lib/rr/librrpage.so".to_string(), "/usr/lib/rr/*.so".to_string()]
        );

        write(&root.join("recipe.toml"), &format!("{base}\n[build]\nstrip_exclude = [\" \"]\n"));
        assert!(matches!(parse_recipe(&root), Err(Error::BuildStripExcludeEmpty)));
    }

    #[test]
    fn build_post_install_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
post_install = ["meson setup _b", "install -Dm644 a b"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(
            r.build.post_install,
            vec!["meson setup _b".to_string(), "install -Dm644 a b".to_string()]
        );
    }

    #[test]
    fn build_post_install_empty_snippet_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
post_install = ["ok", "   "]
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::BuildPostInstallEmpty)
        ));
    }

    fn recipe_with_rust_cdylib(rust_body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let (td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[rust]
{rust_body}
"#
            ),
        );
        (td, root)
    }

    #[test]
    fn rust_cdylib_naming_parses_with_crate_type() {
        let (_td, root) = recipe_with_rust_cdylib(
            "crate_type = \"cdylib\"\n\n[rust.cdylib]\nname = \"librsvg-2\"\nsoversion = \"2\"",
        );
        let r = parse_recipe(&root).unwrap();
        let cd = r.rust.cdylib.expect("cdylib naming parsed");
        assert_eq!(cd.name, "librsvg-2");
        assert_eq!(cd.soversion, "2");
    }

    #[test]
    fn rust_cdylib_without_crate_type_errors() {
        // Naming alone would be silently dropped by the probe -- reject it.
        let (_td, root) =
            recipe_with_rust_cdylib("[rust.cdylib]\nname = \"librsvg-2\"\nsoversion = \"2\"");
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::RustCdylibWithoutCrateType)
        ));
    }

    #[test]
    fn rust_cdylib_wrong_crate_type_errors() {
        let (_td, root) = recipe_with_rust_cdylib(
            "crate_type = \"lib\"\n\n[rust.cdylib]\nname = \"librsvg-2\"\nsoversion = \"2\"",
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::RustCdylibWithoutCrateType)
        ));
    }

    #[test]
    fn rust_cdylib_empty_fields_error() {
        // An empty name would yield a file literally called `.so.2`.
        for (body, field) in [
            ("name = \"\"\nsoversion = \"2\"", "name"),
            ("name = \"librsvg-2\"\nsoversion = \"  \"", "soversion"),
        ] {
            let (_td, root) = recipe_with_rust_cdylib(&format!(
                "crate_type = \"cdylib\"\n\n[rust.cdylib]\n{body}"
            ));
            match parse_recipe(&root) {
                Err(Error::RustCdylibFieldEmpty { field: f }) => assert_eq!(f, field),
                other => panic!("expected RustCdylibFieldEmpty {{ {field} }}, got {other:?}"),
            }
        }
    }

    fn recipe_with_build_subdir(subdir: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let (td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
subdir = "{subdir}"
"#
            ),
        );
        (td, root)
    }

    #[test]
    fn build_subdir_parses() {
        let (_td, root) = recipe_with_build_subdir("pkg-cli");
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.build.subdir.as_deref(), Some("pkg-cli"));
    }

    #[test]
    fn build_subdir_defaults_to_none() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert_eq!(parse_recipe(&root).unwrap().build.subdir, None);
    }

    #[test]
    fn build_license_scan_exclude_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[build]
license_scan_exclude = ["src/text/licenses/**", "vendor/**"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(
            r.build.license_scan_exclude,
            vec!["src/text/licenses/**".to_string(), "vendor/**".to_string()]
        );
    }

    #[test]
    fn build_license_scan_exclude_defaults_empty() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(
            parse_recipe(&root)
                .unwrap()
                .build
                .license_scan_exclude
                .is_empty()
        );
    }

    #[test]
    fn build_subdir_rejects_parent_absolute_and_empty() {
        for bad in ["../pkg-cli", "/etc", "a/../../b", ""] {
            let (_td, root) = recipe_with_build_subdir(bad);
            assert!(
                matches!(parse_recipe(&root), Err(Error::BuildSubdirInvalid { .. })),
                "expected BuildSubdirInvalid for subdir {bad:?}"
            );
        }
    }

    #[test]
    fn build_subdir_allows_nested_relative() {
        let (_td, root) = recipe_with_build_subdir("crates/pkg-cli");
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.build.subdir.as_deref(), Some("crates/pkg-cli"));
    }

    #[test]
    fn check_defaults_when_table_absent() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert!(r.check.enabled);
        assert!(!r.check.required);
        assert!(r.check.command.is_none());
    }

    #[test]
    fn check_table_parses_overrides() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
enabled = false
command = "make"
args = ["test", "-k"]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert!(!r.check.enabled);
        assert_eq!(r.check.command.as_deref(), Some("make"));
        assert_eq!(r.check.args, vec!["test".to_string(), "-k".to_string()]);
    }

    #[test]
    fn check_empty_command_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
command = ""
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::CheckCommandEmpty)));
    }

    #[test]
    fn check_required_but_disabled_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
enabled = false
required = true
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::CheckRequiredButDisabled)
        ));
    }

    #[test]
    fn check_cwd_parses_with_command() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
command = "/usr/bin/make"
args = ["-C", "test", "check"]
cwd = "$build_dir"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.check.command.as_deref(), Some("/usr/bin/make"));
        assert_eq!(r.check.cwd.as_deref(), Some("$build_dir"));
    }

    #[test]
    fn check_cwd_empty_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
command = "/usr/bin/make"
cwd = ""
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::CheckCwdEmpty)));
    }

    #[test]
    fn check_runner_force_pick_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
runner = "gtest"
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.check.runner.as_deref(), Some("gtest"));
    }

    #[test]
    fn check_runner_unknown_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
runner = "pytest"
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::CheckRunnerUnknown(_))
        ));
    }

    #[test]
    fn check_cwd_without_command_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[check]
cwd = "$build_dir"
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::CheckCwdWithoutCommand)
        ));
    }

    #[test]
    fn probe_args_empty_probe_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probe_args]
"" = ["--x"]
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ProbeArgsProbeEmpty)
        ));
    }

    #[test]
    fn probe_args_empty_arg_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probe_args]
cmake = ["-DFOO=1", ""]
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::ProbeArgsArgEmpty { probe }) => assert_eq!(probe, "cmake"),
            other => panic!("expected ProbeArgsArgEmpty, got {other:?}"),
        }
    }

    #[test]
    fn probes_disabled_empty_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[probes]
disabled = ["meson", ""]
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ProbesDisabledNameEmpty)
        ));
    }

    #[test]
    fn classify_empty_pattern_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[classify]
prepend = [{{ pattern = "", target = "main" }}]
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ClassifyPatternEmpty)
        ));
    }

    #[test]
    fn classify_arch_neutral_parses_and_rejects_an_empty_glob() {
        let (_td, root) = minimal_recipe_dir();
        let body = |neutral: &str| {
            format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[classify]
arch_neutral = [{neutral}]
"#
            )
        };

        write(&root.join("recipe.toml"), &body(r#""/usr/share/doc/x/examples/probe.exe""#));
        let r = parse_recipe(&root).unwrap();
        assert_eq!(
            r.classify.arch_neutral,
            vec![Pattern::compile("/usr/share/doc/x/examples/probe.exe")]
        );
        assert!(r.classify.prepend.is_empty());

        write(&root.join("recipe.toml"), &body(r#""""#));
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ArchNeutralPatternEmpty)
        ));
    }

    #[test]
    fn classify_arch_specific_parses_and_rejects_an_empty_glob() {
        let (_td, root) = minimal_recipe_dir();
        let body = |specific: &str| {
            format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[classify]
arch_specific = [{specific}]
"#
            )
        };

        write(&root.join("recipe.toml"), &body(r#""/usr/lib/kernels/*.erofs""#));
        let r = parse_recipe(&root).unwrap();
        assert_eq!(
            r.classify.arch_specific,
            vec![Pattern::compile("/usr/lib/kernels/*.erofs")]
        );
        // Declaring one says nothing about the other: they are separate
        // lists on one axis, not a partition of it.
        assert!(r.classify.arch_neutral.is_empty());
        assert!(r.classify.prepend.is_empty());

        write(&root.join("recipe.toml"), &body(r#""""#));
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ArchSpecificPatternEmpty)
        ));
    }

    #[test]
    fn classify_arch_specific_defaults_to_empty_when_absent() {
        // No default set, deliberately -- the paths that need this are
        // consumer contracts, and a classifier that knows one is wrong
        // the day the contract moves.
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(parse_recipe(&root).unwrap().classify.arch_specific.is_empty());
    }

    #[test]
    fn classify_empty_target_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[classify]
prepend = [{{ pattern = "/x/**", target = "" }}]
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::ClassifyTargetEmpty)
        ));
    }

    #[test]
    fn classify_locale_rule_parses() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[classify]
prepend = [{{ pattern = "/usr/share/translations/<L>/**", target = "lang", locale = true }}]
"#
            ),
        );
        let r = parse_recipe(&root).unwrap();
        assert_eq!(r.classify.prepend.len(), 1);
    }

    #[test]
    fn duplicate_source_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://a/a.tar.gz"
sha256 = "{SHA}"

[[source]]
name = "main"
url = "https://b/b.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::SourcesDuplicateName { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesDuplicateName, got {other:?}"),
        }
    }

    #[test]
    fn empty_source_name_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = ""
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::SourcesNameEmpty)
        ));
    }

    #[test]
    fn unpack_to_absolute_path_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
unpack_to = "/etc"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::SourcesUnpackToInvalid { path, .. }) => assert_eq!(path, "/etc"),
            other => panic!("expected SourcesUnpackToInvalid, got {other:?}"),
        }
    }

    #[test]
    fn intree_absolute_path_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
path = "/etc"
"#,
        );
        match parse_recipe(&root) {
            Err(Error::SourcesPathInvalid { path, .. }) => assert_eq!(path, "/etc"),
            other => panic!("expected SourcesPathInvalid, got {other:?}"),
        }
    }

    #[test]
    fn source_with_path_and_url_is_ambiguous() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
path = "source"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::SourcesLocAmbiguous { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesLocAmbiguous, got {other:?}"),
        }
    }

    #[test]
    fn source_with_no_location_is_incomplete() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
"#,
        );
        match parse_recipe(&root) {
            Err(Error::SourcesLocIncomplete { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesLocIncomplete, got {other:?}"),
        }
    }

    #[test]
    fn non_http_url_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "ftp://x/x.tar.gz"
sha256 = "{SHA}"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::SourcesUrlInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesUrlInvalid, got {other:?}"),
        }
    }

    #[test]
    fn invalid_sha256_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "abcd"
"#,
        );
        match parse_recipe(&root) {
            Err(Error::SourcesShaInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected SourcesShaInvalid, got {other:?}"),
        }
    }

    #[test]
    fn patch_file_empty_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[patch]]
file = ""
"#
            ),
        );
        assert!(matches!(parse_recipe(&root), Err(Error::PatchFileEmpty)));
    }

    #[test]
    fn patch_file_with_parent_traversal_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[[patch]]
file = "../escape.patch"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::PatchFileInvalid { file }) => assert_eq!(file, "../escape.patch"),
            other => panic!("expected PatchFileInvalid, got {other:?}"),
        }
    }

    #[test]
    fn env_key_invalid_chars_rejected() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://x/x.tar.gz"
sha256 = "{SHA}"

[env]
"A=B" = "x"
"#
            ),
        );
        match parse_recipe(&root) {
            Err(Error::EnvKeyInvalid { key }) => assert_eq!(key, "A=B"),
            other => panic!("expected EnvKeyInvalid, got {other:?}"),
        }
    }

    #[test]
    fn intree_source_missing_dir_errors() {
        let (_td, root) = minimal_recipe_dir();
        write(
            &root.join("recipe.toml"),
            r#"[recipe]
name = "x"
version = "1"
release = 1
license_hint = "MIT"

[[source]]
path = "source"
"#,
        );
        assert!(matches!(
            parse_recipe(&root),
            Err(Error::IntreeSourceMissing { .. })
        ));
    }

    #[test]
    fn schema_enumerates_every_section() {
        let v = recipe_schema_json();
        let sections: BTreeSet<&str> = v["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expected: BTreeSet<&str> = [
            "recipe",
            "source",
            "patch",
            "build_deps",
            "rust",
            "deps",
            "probes",
            "probe_args",
            "build",
            "check",
            "classify",
            "env",
            "package",
            "permissions",
        ]
        .into_iter()
        .collect();
        assert_eq!(sections, expected, "schema sections drifted from recipe.toml");
        assert_eq!(v["required"].as_array().unwrap(), &[json("recipe")]);
        assert_eq!(v["additionalProperties"], json(false));
    }

    #[test]
    fn schema_carries_key_docs_and_types() {
        let v = recipe_schema_json();
        let src = &v["definitions"]["RawSource"]["properties"];
        assert!(
            src["sha256"]["description"]
                .as_str()
                .unwrap()
                .contains("SHA-256")
        );
        let header = &v["definitions"]["RawRecipe"];
        let required: BTreeSet<&str> = header["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert!(required.contains("name") && required.contains("version"));
        // PatchStage is contained as a plain string so autobuilder-patch
        // needs no JsonSchema derive.
        assert_eq!(
            v["definitions"]["RawPatch"]["properties"]["stage"]["type"],
            json("string")
        );
    }

    fn json(s: impl serde::Serialize) -> serde_json::Value {
        serde_json::to_value(s).unwrap()
    }
}

/// Validate a `[source.rolling]` table: 1-4 steps, http(s) index pages, and a URL template that
/// only refers to steps that exist.
fn build_rolling(name: &str, r: RawRolling) -> Result<crate::rolling::RollingSpec, Error> {
    let bad = |reason: &str| Error::SourcesRollingInvalid { name: name.to_string(), reason: reason.to_string() };
    if r.steps.is_empty() || r.steps.len() > 4 {
        return Err(bad("needs 1 to 4 steps"));
    }
    let n = r.steps.len();
    let refs_ok = |t: &str, upto: usize| {
        let mut rest = t;
        while let Some(i) = rest.find('{') {
            let Some(j) = rest[i..].find('}') else { return false };
            let key = &rest[i + 1..i + j];
            let ok = key == "version" && upto == n || key.parse::<usize>().is_ok_and(|k| k >= 1 && k <= upto);
            if !ok {
                return false;
            }
            rest = &rest[i + j + 1..];
        }
        true
    };
    let mut steps = Vec::with_capacity(n);
    for (i, s) in r.steps.into_iter().enumerate() {
        if !s.index.starts_with("https://") && !s.index.starts_with("http://") {
            return Err(bad("an index page must be an http(s) URL"));
        }
        if !refs_ok(&s.index, i) || !refs_ok(&s.starts_with, i) {
            return Err(bad("a step may only use {1}.. from the steps before it"));
        }
        if s.prefix.is_empty() && s.suffix.is_empty() && s.starts_with.is_empty() {
            return Err(bad("a step needs a prefix, suffix or starts_with, or it matches every link"));
        }
        steps.push(crate::rolling::RollingStep {
            index: s.index,
            prefix: s.prefix,
            suffix: s.suffix,
            starts_with: s.starts_with,
        });
    }
    if !(r.url.starts_with("https://") || r.url.starts_with("http://")) || !refs_ok(&r.url, n) {
        return Err(bad("url must be an http(s) template using only {1}..{n} or {version}"));
    }
    if let Some(pin) = &r.pin {
        let version = |v: &str| !v.is_empty() && v.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if pin.len() != n || !pin.iter().all(|v| version(v)) {
            return Err(bad("pin needs exactly one version (dot-separated numbers) per step"));
        }
    }
    if let Some(sha) = &r.sha256 {
        if r.pin.is_none() {
            return Err(bad("sha256 is only allowed together with a pin"));
        }
        if !is_sha256_hex(sha) {
            return Err(bad("sha256 must be 64 lowercase hex characters"));
        }
    }
    Ok(crate::rolling::RollingSpec { steps, url: r.url, pin: r.pin, sha256: r.sha256 })
}
