//! Single-crate build planning.
//!
//! A *crate package build* is one crate compiled against its
//! dependencies' already-built `.rlib`s, which are staged in the build
//! sysroot by their own `rustlib` packages. This module turns "this crate's
//! `Cargo.toml` + the dep artifacts present in the sysroot" into the token,
//! the `rustc` invocation, and the `rustlib:` capabilities the produced
//! package advertises.
//!
//! A staged dependency's token rides in its artifact filename
//! (`lib<dep>-<token>.rlib`), so the caller (the rustcrate probe) discovers
//! the available set by globbing the rustlib dir -- no pkg-meta parse needed
//! to plan the compile.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkg_format::{Capability, ProvideAttrs};
use serde::Deserialize;

use crate::features::{ResolvedFeatures, resolve_features};

use crate::error::Error;
use crate::plan::{CrateType, PlanOptions};
use crate::sysroot::{StagedDeps, Unbound};
use crate::token::compute_token;

/// A dependency crate already built and staged in the sysroot. `ident` is the
/// crate's rustc identifier (underscored), recovered from its `.rlib`
/// filename `lib<ident>-<token>.rlib`; `token` is that metadata hash. The
/// ident is the canonical key: a crate's real name may carry hyphens
/// (`cfg-if`) that rustc normalizes to underscores (`cfg_if`), and only the
/// ident survives in the filename -- so `rustlib:` capability names are
/// ident-normalized throughout, keeping provide and require matchable and
/// filename-derivable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepArtifact {
    pub ident: String,
    pub token: String,
    /// True when the artifact is a proc-macro crate's host dylib
    /// (`lib<ident>-<token>.so`) rather than a library crate's `.rlib`. A
    /// consumer links a proc-macro via `--extern <name>=<...>.so`.
    pub proc_macro: bool,
}

/// The parsed subset of a crate's `Cargo.toml` the planner needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoManifest {
    pub name: String,
    pub version: String,
    pub edition: Option<String>,
    pub proc_macro: bool,
    pub deps: Vec<CargoDep>,
    /// `[build-dependencies]` -- crates the build SCRIPT links (e.g. autocfg),
    /// distinct from `deps` (the crate's own). Staged + `--extern`ed for the
    /// build-script compile only, not the crate.
    pub build_deps: Vec<CargoDep>,
    /// `[dev-dependencies]` -- crates only the TEST harness links (tempfile,
    /// proptest). `--extern`ed onto the `rustc --test` compile the check phase
    /// runs and nowhere else, so they never reach the shipped rlib or its ABI
    /// token. Unlike `deps`, one that is not staged is skipped rather than a
    /// hard error: a crate whose dev-deps are not packaged still builds, it
    /// just cannot run its tests.
    pub dev_deps: Vec<CargoDep>,
    /// `[package].build` -- an explicit build-script path. `None` means cargo's
    /// default (a `build.rs` at the crate root, if present). The probe combines
    /// this with a file-existence check.
    pub build_script: Option<String>,
    /// `[package].links` -- cargo sets `CARGO_MANIFEST_LINKS` to this value for
    /// the build script iff present (e.g. ring's build.rs asserts it equals a
    /// name+version string it derives itself). `None` means cargo does not set
    /// the var at all.
    pub links: Option<String>,
    /// `[lib].path` -- an explicit library source root, relative to the crate
    /// dir. `None` means cargo's default (`src/lib.rs`). Resolve with
    /// `crate_root_rel`.
    pub lib_path: Option<String>,
    /// Every `[[bin]]` target, in manifest order. Read it through
    /// [`CargoManifest::bin_targets`].
    pub bins: Vec<BinTarget>,
    /// `[package].autobins`. `None` is cargo's default: discover, except in
    /// edition 2015 when any `[[bin]]` is declared.
    pub autobins: Option<bool>,
    /// Bins found on the source tree by [`CargoManifest::discover_bins`]:
    /// `src/main.rs` and `src/bin/*`, each with its path set.
    pub inferred_bins: Vec<BinTarget>,
    /// `[features]` -- feature name -> the features/deps it enables. Drives the
    /// `--cfg feature="X"` set and which optional deps link (see `features`).
    pub features: BTreeMap<String, Vec<String>>,
    /// `[target.<spec>.dependencies]` / `.build-dependencies` -- deps gated on a
    /// target triple or `cfg(...)` predicate. Unresolved as parsed; fold the
    /// matching ones into `deps`/`build_deps` with `resolve_target`.
    pub target_deps: Vec<TargetDeps>,
}

/// One `[[bin]]` target: its executable name and explicit crate root, both as
/// the manifest wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinTarget {
    /// `[[bin]].name` -- the executable's target name, which may differ from
    /// the package name (pkg-cli's `[[bin]] name = "pkg"`). `None` means
    /// cargo's default (the package name).
    pub name: Option<String>,
    /// `[[bin]].path` -- the bin crate root relative to the crate dir. `None`
    /// means cargo's default detection (src/bin/<name>.rs, else src/main.rs).
    pub path: Option<String>,
}

/// One `[target.<spec>]` table: its condition and the deps it contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDeps {
    /// The target spec: a triple or a `cfg(...)` expression.
    pub spec: String,
    pub deps: Vec<CargoDep>,
    pub build_deps: Vec<CargoDep>,
    pub dev_deps: Vec<CargoDep>,
}

impl CargoManifest {
    /// The library source root relative to the crate dir: `[lib].path` when
    /// set, else cargo's default `src/lib.rs`.
    pub fn crate_root_rel(&self) -> &str {
        self.lib_path.as_deref().unwrap_or("src/lib.rs")
    }

    /// Every executable this package builds, as (name, crate root path): the
    /// declared `[[bin]]` targets, then the [`discover_bins`] ones whose name
    /// and path no declared target claims, as cargo unions them. Nothing at
    /// all yields one bin named for the package with no path.
    ///
    /// [`discover_bins`]: CargoManifest::discover_bins
    pub fn bin_targets(&self) -> Vec<(String, Option<String>)> {
        let mut out: Vec<(String, Option<String>)> = self
            .bins
            .iter()
            .map(|b| (b.name.clone().unwrap_or_else(|| self.name.clone()), b.path.clone()))
            .collect();
        let edition_2015 = matches!(self.edition.as_deref(), None | Some("2015"));
        let autodiscover = self.autobins.unwrap_or(self.bins.is_empty() || !edition_2015);
        if autodiscover {
            for b in &self.inferred_bins {
                let name = b.name.clone().unwrap_or_else(|| self.name.clone());
                let path = b.path.as_deref().map(normalize_rel);
                let claimed = out.iter().any(|(n, p)| {
                    *n == name || (path.is_some() && p.as_deref().map(normalize_rel) == path)
                });
                if !claimed {
                    out.push((name, b.path.clone()));
                }
            }
        }
        if out.is_empty() {
            out.push((self.name.clone(), None));
        }
        out
    }

    /// This manifest with `inferred_bins` read from the crate dir: a
    /// `src/main.rs` named for the package, then `src/bin/<name>.rs` and
    /// `src/bin/<name>/main.rs` in name order.
    pub fn discover_bins(&self, crate_dir: &Path) -> CargoManifest {
        let mut found: Vec<BinTarget> = Vec::new();
        if crate_dir.join("src/main.rs").is_file() {
            found.push(BinTarget { name: Some(self.name.clone()), path: Some("src/main.rs".into()) });
        }
        let mut sub: Vec<BinTarget> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(crate_dir.join("src/bin")) {
            for e in entries.flatten() {
                let Ok(file) = e.file_name().into_string() else { continue };
                let path = e.path();
                if let Some(stem) = file.strip_suffix(".rs").filter(|_| path.is_file()) {
                    sub.push(BinTarget { name: Some(stem.into()), path: Some(format!("src/bin/{file}")) });
                } else if path.join("main.rs").is_file() {
                    sub.push(BinTarget { name: Some(file.clone()), path: Some(format!("src/bin/{file}/main.rs")) });
                }
            }
        }
        sub.sort_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
        for b in sub {
            if !found.iter().any(|f| f.name == b.name) {
                found.push(b);
            }
        }
        CargoManifest { inferred_bins: found, ..self.clone() }
    }

    /// Fold the `[target.<spec>]` deps whose condition holds for `arch` into
    /// `deps`/`build_deps`, returning a target-resolved manifest (its
    /// `target_deps` emptied). This is what the planner links against: on
    /// x86_64-linux, errno's `cfg(unix)` libc joins its deps; a
    /// `cfg(windows)` dep is dropped.
    pub fn resolve_target(&self, arch: &str) -> CargoManifest {
        let facts = crate::target_cfg::facts_for(arch);
        let mut out = self.clone();
        for t in &self.target_deps {
            if crate::target_cfg::spec_matches(&t.spec, &facts) {
                out.deps.extend(t.deps.iter().cloned());
                out.build_deps.extend(t.build_deps.iter().cloned());
                out.dev_deps.extend(t.dev_deps.iter().cloned());
            }
        }
        out.target_deps.clear();
        out
    }
}

/// One `[dependencies]` entry. `key` is the `[dependencies]` table key -- the
/// name feature edges (`dep:key`, `key/sub`) refer to. `crate_name` is the real
/// crate name (the `package = ` rename if present, else the key); `optional`
/// gates it behind a feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoDep {
    pub key: String,
    pub crate_name: String,
    pub optional: bool,
}

/// The plan for building one crate package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleCratePlan {
    pub crate_name: String,
    pub crate_type: CrateType,
    /// This crate's metadata-hash ABI token.
    pub token: String,
    /// `lib<ident>-<token>` output stem (empty for a bin).
    pub lib_stem: String,
    /// The rustc argument vector, minus the trailing source path and
    /// `-o`/`--out-dir` the executor supplies.
    pub args: Vec<String>,
    /// The rustc argument vector to compile the crate's test harness
    /// (`rustc --test ...`), minus `-o <bin>` and the source path. The check
    /// phase runs `<bin>` after compiling it.
    pub test_args: Vec<String>,
    /// Dep-link args for compiling the build SCRIPT (`-L dependency=...` plus
    /// `--extern <build-dep>=...` per resolved `[build-dependencies]`). Empty
    /// when the script has no build-dependencies.
    pub build_script_args: Vec<String>,
    /// `rustlib:<name>` provide with the token in `abi`.
    pub provide: (Capability, ProvideAttrs),
    /// `rustlib:<dep>` requires, each at the dep's exact token.
    pub requires: Vec<(Capability, String)>,
}

fn normalize_rel(p: &str) -> &str {
    p.trim_start_matches("./")
}

/// rustc's crate identifier: hyphens become underscores.
pub(crate) fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// One resolved dependency edge: the staged producer artifact, plus the LOCAL
/// ident this specific consumer's `Cargo.toml` imports it under. These differ
/// whenever the consumer renames the dependency (`pki-types = { version =
/// "1", package = "rustls-pki-types" }` -- local ident `pki_types`, producer
/// ident `rustls_pki_types`, e.g. rustls-webpki's real Cargo.toml). `--extern`
/// needs the local ident on the left (what the consumer's source resolves via
/// `use pki_types::...`) and the producer's own ident+token on the right (the
/// actual staged filename). `rustlib:` provide/require capability names, by
/// contrast, always use the PRODUCER's own ident -- its published identity,
/// independent of who's importing it -- so callers reach into `.artifact` for
/// that.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkedDep {
    local_ident: String,
    artifact: DepArtifact,
}

/// The `--extern` value for a dependency: `<local_ident>=<lib_dir>/lib<ident>
/// -<token>.<ext>`, where a proc-macro links its `.so` (a host dylib) and a
/// library crate its `.rlib`.
fn dep_extern(d: &LinkedDep, lib_dir: &str) -> String {
    let ext = if d.artifact.proc_macro { "so" } else { "rlib" };
    format!("{}={}/lib{}-{}.{}", d.local_ident, lib_dir, d.artifact.ident, d.artifact.token, ext)
}

/// Resolve a `[dependencies]`/`[build-dependencies]` list to the staged
/// artifacts, by rustc ident. An optional dep is linked only when a resolved
/// feature enabled it (its key is in `enabled`); otherwise it is skipped --
/// linking one just because its crate is staged is wrong (e.g. cfg-if's
/// rustc-dep-of-std optionals sit in the std sysroot but no feature turns them
/// on). A dep that must link but is absent from `available` is a hard error.
/// Result is sorted by the producer's ident.
/// `extern_names` overrides the `--extern` LEFT-side (import) ident per
/// dependency, keyed by the dep's package ident (`crate_ident(crate_name)`).
/// It exists because a crate's import name is its crate (lib) target name,
/// which differs from the package name when the package sets a distinct `[lib]
/// name` -- e.g. package `new_debug_unreachable` whose lib is `debug_unreachable`,
/// so futf's source does `extern crate debug_unreachable`. cargo's manifest
/// alone can't tell us the dependency's lib name (it lives in the DEP's
/// manifest), so the planner (rust_plan, via `resolve.nodes[].deps[].name`)
/// records it into `[rust] dep_externs`; an empty map keeps the package-ident
/// default, so hand-written recipes are unaffected.
fn link_deps(
    of: &str,
    deps: &[CargoDep],
    available: &StagedDeps,
    enabled: &BTreeSet<String>,
    extern_names: &BTreeMap<String, String>,
) -> Result<Vec<LinkedDep>, Error> {
    let mut linked: Vec<LinkedDep> = Vec::new();
    for dep in deps {
        if dep.optional && !enabled.contains(&dep.key) {
            continue;
        }
        let pkg_ident = crate_ident(&dep.crate_name);
        match available.bind(&pkg_ident) {
            Ok(art) => {
                let local_ident =
                    extern_names.get(&pkg_ident).cloned().unwrap_or_else(|| crate_ident(&dep.key));
                linked.push(LinkedDep { local_ident, artifact: art.clone() })
            }
            Err(Unbound::Missing) => {
                return Err(Error::NotStaged {
                    of: of.to_string(),
                    dep: dep.crate_name.clone(),
                });
            }
            Err(Unbound::Mismatch { declared, staged }) => {
                return Err(Error::DeclaredNotStaged {
                    of: of.to_string(),
                    dep: dep.crate_name.clone(),
                    staged: staged
                        .iter()
                        .map(|a| a.token.clone())
                        .collect::<Vec<_>>()
                        .join(", "),
                    declared: format!(
                        "{} {} (rustlib:{pkg_ident} token {})",
                        declared.package, declared.version, declared.token
                    ),
                });
            }
        }
    }
    linked.sort_by(|a, b| a.artifact.ident.cmp(&b.artifact.ident));
    Ok(linked)
}

/// Dev-deps for the `rustc --test` compile. Three ways this differs from
/// [`link_deps`]: a dependency that is not staged is SKIPPED rather than a
/// hard error (a crate whose dev-deps are unpackaged must still build), one
/// the build already links is skipped (its `--extern` is on the command
/// already), and the result never feeds the ABI token -- these artifacts are
/// invisible to the shipped rlib.
fn link_dev_deps(
    deps: &[CargoDep],
    available: &StagedDeps,
    already: &[LinkedDep],
    enabled: &BTreeSet<String>,
    extern_names: &BTreeMap<String, String>,
) -> Vec<LinkedDep> {
    let taken: BTreeSet<&str> = already.iter().map(|d| d.local_ident.as_str()).collect();
    let mut out: Vec<LinkedDep> = Vec::new();
    for dep in deps {
        if dep.optional && !enabled.contains(&dep.key) {
            continue;
        }
        let pkg_ident = crate_ident(&dep.crate_name);
        let Ok(art) = available.bind(&pkg_ident) else { continue };
        let local_ident =
            extern_names.get(&pkg_ident).cloned().unwrap_or_else(|| crate_ident(&dep.key));
        if taken.contains(local_ident.as_str())
            || out.iter().any(|d: &LinkedDep| d.local_ident == local_ident)
        {
            continue;
        }
        out.push(LinkedDep { local_ident, artifact: art.clone() });
    }
    out.sort_by(|a, b| a.artifact.ident.cmp(&b.artifact.ident));
    out
}

// Old-style bare-token feature edges resolve an optional dep by key from
// either table (libsqlite3-sys's optional `pkg-config` build-dep).
fn manifest_features(manifest: &CargoManifest, requested: &[String], default_features: bool) -> ResolvedFeatures {
    let optional_deps: BTreeSet<String> = manifest
        .deps
        .iter()
        .chain(manifest.build_deps.iter())
        .filter(|d| d.optional)
        .map(|d| d.key.clone())
        .collect();
    resolve_features(&manifest.features, &optional_deps, requested, default_features)
}

fn push_features_and_externs(args: &mut Vec<String>, features: &[String], linked: &[LinkedDep], lib_dir: &str) {
    let mut feats = features.to_vec();
    feats.sort();
    for f in &feats {
        args.push("--cfg".into());
        args.push(format!("feature=\"{f}\""));
    }
    for d in linked {
        args.push("--extern".into());
        args.push(dep_extern(d, lib_dir));
    }
}

/// Dep-linkage for compiling `build.rs`; the probe adds the rest. Empty
/// without build-deps.
fn build_script_args(build_linked: &[LinkedDep], lib_dir: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !build_linked.is_empty() {
        out.push("-L".into());
        out.push(format!("dependency={lib_dir}"));
        for d in build_linked {
            out.push("--extern".into());
            out.push(dep_extern(d, lib_dir));
        }
    }
    out
}

fn rustlib_requires(linked: &[LinkedDep]) -> Vec<(Capability, String)> {
    linked
        .iter()
        .map(|d| (Capability::rustlib(&d.artifact.ident), d.artifact.token.clone()))
        .collect()
}

/// Plan a single crate package build.
///
/// `available` is every dependency crate staged in the sysroot. `requested` is
/// the recipe's explicit feature selection and `default_features` seeds the
/// crate's `default` feature; together they expand
/// (via `resolve_features`) over the manifest's `[features]` into the enabled
/// feature set. `source_checksum` is the pinned `.crate` sha256, folded into
/// the token.
///
/// A `Cargo.toml` dependency is linked when it is non-optional, or when a
/// resolved feature enabled it. A dependency that must link but is absent from
/// `available` is a hard error -- its `rustlib` package was not staged. So is
/// one whose ident is staged only at an artifact the recipe did not declare
/// (two coexisting semver lines; see [`StagedDeps`]).
pub fn plan_single_crate(
    manifest: &CargoManifest,
    available: &StagedDeps,
    rustc_version: &str,
    source_checksum: Option<&str>,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
) -> Result<SingleCratePlan, Error> {
    plan_single_crate_with_externs(
        manifest,
        available,
        rustc_version,
        source_checksum,
        requested,
        default_features,
        opts,
        &BTreeMap::new(),
    )
}

/// Like [`plan_single_crate`], but with per-dependency `--extern` import-name
/// overrides (`[rust] dep_externs`; see [`link_deps`]). The rustcrate probe
/// passes the recipe's map; other callers use the empty-map wrapper above.
#[allow(clippy::too_many_arguments)]
pub fn plan_single_crate_with_externs(
    manifest: &CargoManifest,
    available: &StagedDeps,
    rustc_version: &str,
    source_checksum: Option<&str>,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
    extern_names: &BTreeMap<String, String>,
) -> Result<SingleCratePlan, Error> {
    // Expand the feature selection to its closure: the `--cfg feature="X"` set
    // and which optional deps that turns on.
    let resolved = manifest_features(manifest, requested, default_features);
    let features = &resolved.features;

    // Resolve the crate's dependencies and (separately) the build script's
    // dependencies to staged artifacts by rustc ident. Feature-enabled
    // optional deps link, in both tables (see below).
    let linked =
        link_deps(&manifest.name, &manifest.deps, available, &resolved.enabled_deps, extern_names)?;
    // Optional build-deps are gated by the same [features] table as regular deps.
    let build_linked = link_deps(
        &manifest.name,
        &manifest.build_deps,
        available,
        &resolved.enabled_deps,
        extern_names,
    )?;

    // Build-deps shape what the build script emits; tagged so a dep moving
    // between tables changes the token.
    let dep_tokens: Vec<String> = linked
        .iter()
        .map(|d| d.artifact.token.clone())
        .chain(build_linked.iter().map(|d| format!("build:{}", d.artifact.token)))
        .collect();
    let token = compute_token(
        rustc_version,
        &manifest.name,
        &manifest.version,
        source_checksum,
        features,
        &dep_tokens,
    );

    let crate_type = if manifest.proc_macro {
        CrateType::ProcMacro
    } else {
        CrateType::Lib
    };

    let ident = crate_ident(&manifest.name);
    let mut args: Vec<String> = vec![
        "--crate-name".into(),
        ident,
        "--crate-type".into(),
        match crate_type {
            CrateType::ProcMacro => "proc-macro".into(),
            _ => "lib".into(),
        },
    ];
    args.extend(crate::plan::opt_level_args());
    // Cap upstream lints to `allow`: a crate's own #![deny(warnings)] (or
    // similar) must not break the distro build/check on a newer rustc than the
    // crate was written for. This is standard distro posture -- cargo caps
    // lints for dependencies the same way.
    args.push("--cap-lints".into());
    args.push("allow".into());
    // Emit BOTH the .rlib (full, for linking) and the .rmeta (metadata, for
    // pipelined downstream compilation): a crate package that others link via
    // --extern must ship the .rmeta alongside the .rlib, exactly as rustc's
    // own std does. Default --emit=link produces only the .rlib.
    args.push("--emit".into());
    args.push("metadata,link".into());
    if let Some(edition) = &manifest.edition {
        args.push("--edition".into());
        args.push(edition.clone());
    }
    args.push("-C".into());
    args.push(format!("metadata={token}"));
    args.push("-C".into());
    args.push(format!("extra-filename=-{token}"));
    args.push("--remap-path-prefix".into());
    args.push(opts.remap_prefix.clone());
    args.push("-L".into());
    args.push(format!("dependency={}", opts.lib_dir));
    // Cargo silently adds this for a proc-macro crate build; without it, only
    // an explicit `extern crate proc_macro;` (pre-2018-idiom) resolves the
    // sysroot crate -- the far more common `use proc_macro::TokenStream`
    // (relying on the 2018+ implicit extern prelude, which is cargo's doing,
    // not rustc's) fails with E0432 otherwise.
    if crate_type == CrateType::ProcMacro {
        args.push("--extern".into());
        args.push("proc_macro".into());
    }
    push_features_and_externs(&mut args, features, &linked, &opts.lib_dir);

    let self_ident = crate_ident(&manifest.name);
    let lib_stem = format!("lib{self_ident}-{token}");
    let provide = (
        Capability::rustlib(&self_ident),
        ProvideAttrs { abi: Some(token.clone()) },
    );
    let requires = rustlib_requires(&linked);

    // Args to compile the crate's own test harness (`rustc --test`), used by
    // the check phase. `--test` produces a runnable test executable, so it
    // takes NO --crate-type / --emit / -C metadata; it keeps the same
    // edition, dep links, and features as the build.
    let mut test_args: Vec<String> = vec!["--test".into(), "--crate-name".into(), self_ident.clone()];
    test_args.extend(crate::plan::opt_level_args());
    test_args.push("--cap-lints".into());
    test_args.push("allow".into());
    if let Some(edition) = &manifest.edition {
        test_args.push("--edition".into());
        test_args.push(edition.clone());
    }
    test_args.push("--remap-path-prefix".into());
    test_args.push(opts.remap_prefix.clone());
    test_args.push("-L".into());
    test_args.push(format!("dependency={}", opts.lib_dir));
    // Same as the build args: `--test` still compiles the crate's own source,
    // so an unconditional `use proc_macro::...` needs the same sysroot extern.
    if crate_type == CrateType::ProcMacro {
        test_args.push("--extern".into());
        test_args.push("proc_macro".into());
    }
    push_features_and_externs(&mut test_args, features, &linked, &opts.lib_dir);
    // Dev-deps reach the harness compile and nothing else. Without them
    // `rustc --test` stops at E0433 on the first `use tempfile::...` inside a
    // #[cfg(test)] module and the check phase reports `failed_to_run` with
    // zero tests -- 44 of ur-project's 94 crates at 0.0.69, among them every
    // zbus and zvariant consumer, so a D-Bus regression had nothing watching
    // it. They are appended after the build's own externs, so a dependency in
    // both tables keeps the artifact the rlib was compiled against.
    for d in &link_dev_deps(
        &manifest.dev_deps,
        available,
        &linked,
        &resolved.enabled_deps,
        extern_names,
    ) {
        test_args.push("--extern".into());
        test_args.push(dep_extern(d, &opts.lib_dir));
    }

    let build_script_args = build_script_args(&build_linked, &opts.lib_dir);

    Ok(SingleCratePlan {
        crate_name: manifest.name.clone(),
        crate_type,
        token,
        lib_stem,
        args,
        test_args,
        build_script_args,
        provide,
        requires,
    })
}

/// The plan for building a Rust *binary* crate package -- an Ur Project tool at the
/// top of a crate graph (docs/design/rust-packaging.md). Unlike a library, it
/// emits an executable (no `.rlib`, no `rustlib:` provide, no ABI token to
/// share), installed to `/usr/bin`; its `rustlib:` requires are recorded as
/// build-provenance only (WS1: the install resolver skips them -- the binary is
/// statically linked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinCratePlan {
    /// Every executable the package builds, in manifest order. One entry for
    /// the common single-bin case; several when the crate declares several
    /// `[[bin]]` targets. The rustc argument vector is shared -- only the
    /// output path and the crate root differ per bin.
    pub bins: Vec<PlannedBin>,
    /// The rustc argument vector, minus `-o <path>` and the source path the
    /// executor supplies.
    pub args: Vec<String>,
    /// Dep-link args for a `build.rs`, as in `SingleCratePlan`.
    pub build_script_args: Vec<String>,
    /// `rustlib:<dep>` build-provenance requires, each at the dep's exact token.
    pub requires: Vec<(Capability, String)>,
}

/// One executable in a [`BinCratePlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedBin {
    /// The output binary's basename -- the `[[bin]]` target name, else the
    /// package name (e.g. `ca-trust`).
    pub name: String,
    /// `[[bin]].path` when the manifest names one. `None` leaves the crate root
    /// to the caller's file-existence detection.
    pub path: Option<String>,
}

/// Plan a binary crate package build. Resolves features and links dependency
/// crates exactly like [`plan_single_crate`], but emits a `--crate-type bin`
/// invocation (no `--emit`/`-C metadata`) and no provide.
pub fn plan_bin_crate(
    manifest: &CargoManifest,
    available: &StagedDeps,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
) -> Result<BinCratePlan, Error> {
    plan_bin_crate_with_externs(manifest, available, requested, default_features, opts, &BTreeMap::new())
}

/// Like [`plan_bin_crate`], but with per-dependency `--extern` import-name
/// overrides (`[rust] dep_externs`; see [`link_deps`]).
pub fn plan_bin_crate_with_externs(
    manifest: &CargoManifest,
    available: &StagedDeps,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
    extern_names: &BTreeMap<String, String>,
) -> Result<BinCratePlan, Error> {
    let resolved = manifest_features(manifest, requested, default_features);
    let mut linked =
        link_deps(&manifest.name, &manifest.deps, available, &resolved.enabled_deps, extern_names)?;
    // A package whose Cargo.toml declares BOTH a `[lib]` and a `[[bin]]`
    // (e.g. zopfli: a CLI wrapping its own library) implicitly links the
    // bin against that same-named lib -- cargo does this silently. We drive
    // rustc directly with no cargo in the loop, and a Cargo.toml never lists
    // a package as its own dependency, so there is nothing in `manifest.deps`
    // to resolve this from. Instead: when this bin build is staged alongside
    // a same-named rustlib package (built separately, e.g. `rust-zopfli`
    // sitting in `available` next to the `zopfli` bin recipe's own deps),
    // link it in under its own name too.
    let self_ident = crate_ident(&manifest.name);
    if let Some(art) = available.get(&self_ident) {
        if !linked.iter().any(|d| d.artifact.ident == art.ident) {
            linked.push(LinkedDep { local_ident: self_ident, artifact: art.clone() });
        }
    }
    // Optional build-deps are gated by the same [features] table as regular deps.
    let build_linked = link_deps(
        &manifest.name,
        &manifest.build_deps,
        available,
        &resolved.enabled_deps,
        extern_names,
    )?;

    let mut args: Vec<String> = vec![
        "--crate-name".into(),
        crate_ident(&manifest.name),
        "--crate-type".into(),
        "bin".into(),
        "--cap-lints".into(),
        "allow".into(),
    ];
    args.extend(crate::plan::opt_level_args());
    if let Some(edition) = &manifest.edition {
        args.push("--edition".into());
        args.push(edition.clone());
    }
    args.push("--remap-path-prefix".into());
    args.push(opts.remap_prefix.clone());
    args.push("-L".into());
    args.push(format!("dependency={}", opts.lib_dir));
    push_features_and_externs(&mut args, &resolved.features, &linked, &opts.lib_dir);

    let build_script_args = build_script_args(&build_linked, &opts.lib_dir);

    let requires = rustlib_requires(&linked);

    let bins = manifest
        .bin_targets()
        .into_iter()
        .map(|(name, path)| PlannedBin { name, path })
        .collect();
    Ok(BinCratePlan { bins, args, build_script_args, requires })
}

/// The `[workspace.package]` fields a member crate can inherit via
/// `field.workspace = true`. Only the two the build needs -- version (folds
/// into CARGO_PKG_VERSION + the metadata token) and edition (the rustc
/// `--edition`) -- are carried; license/authors/etc. do not affect the build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspacePackage {
    pub version: Option<String>,
    pub edition: Option<String>,
    /// `[workspace.dependencies]` key -> its `package =` rename, for the
    /// renamed entries only.
    pub dep_packages: BTreeMap<String, String>,
}

/// Parse `[workspace.package]` and the `[workspace.dependencies]` renames from
/// a workspace-root `Cargo.toml`. `None` when it carries neither table.
pub fn parse_workspace_package(text: &str) -> Option<WorkspacePackage> {
    #[derive(Deserialize)]
    struct Raw {
        workspace: Option<Ws>,
    }
    #[derive(Deserialize)]
    struct Ws {
        package: Option<Pkg>,
        #[serde(default)]
        dependencies: Option<BTreeMap<String, toml::Value>>,
    }
    #[derive(Deserialize, Default)]
    struct Pkg {
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        edition: Option<String>,
    }
    let raw: Raw = toml::from_str(text).ok()?;
    let ws = raw.workspace?;
    if ws.package.is_none() && ws.dependencies.is_none() {
        return None;
    }
    let pkg = ws.package.unwrap_or_default();
    let dep_packages = ws
        .dependencies
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| Some((k, v.get("package")?.as_str()?.to_string())))
        .collect();
    Some(WorkspacePackage { version: pkg.version, edition: pkg.edition, dep_packages })
}

/// Walk up from `start_dir` looking for the `Cargo.toml` that carries
/// `[workspace.package]` or `[workspace.dependencies]` -- the workspace root a member crate inherits from,
/// exactly as cargo resolves it. `None` when no ancestor is a workspace root
/// (a standalone crates.io crate), in which case its manifest must be
/// self-contained.
pub fn find_workspace_package(start_dir: &Path) -> Option<WorkspacePackage> {
    for dir in start_dir.ancestors() {
        if let Ok(text) = std::fs::read_to_string(dir.join("Cargo.toml")) {
            if let Some(ws) = parse_workspace_package(&text) {
                return Some(ws);
            }
        }
    }
    None
}

/// Parse a crate manifest that has no workspace to inherit from -- its
/// `[package].version`/`edition` must be literal. Equivalent to
/// [`parse_manifest_in_workspace`] with no workspace context.
pub fn parse_manifest(text: &str) -> Result<CargoManifest, Error> {
    parse_manifest_in_workspace(text, None)
}

/// Parse a crate manifest, resolving `field.workspace = true` inheritance for
/// `version`/`edition` from `ws` (the enclosing workspace's
/// `[workspace.package]`). A workspace-inheriting field with no `ws` (or a `ws`
/// lacking that field) is a hard error for `version` (required) and drops to
/// `None` for `edition` (rustc then defaults to 2015 -- same as an absent
/// edition).
pub fn parse_manifest_in_workspace(
    text: &str,
    ws: Option<&WorkspacePackage>,
) -> Result<CargoManifest, Error> {
    /// A `[package]` field that is either a literal or `{ workspace = true }`.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Inherit {
        Value(String),
        FromWorkspace {
            #[allow(dead_code)]
            workspace: bool,
        },
    }
    #[derive(Deserialize)]
    struct Raw {
        package: RawPackage,
        #[serde(default)]
        dependencies: BTreeMap<String, RawDep>,
        #[serde(default, rename = "build-dependencies")]
        build_dependencies: BTreeMap<String, RawDep>,
        #[serde(default, rename = "dev-dependencies")]
        dev_dependencies: BTreeMap<String, RawDep>,
        #[serde(default)]
        lib: Option<RawLib>,
        #[serde(default)]
        bin: Vec<RawBin>,
        #[serde(default)]
        features: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        target: BTreeMap<String, RawTarget>,
    }
    #[derive(Deserialize, Default)]
    struct RawTarget {
        #[serde(default)]
        dependencies: BTreeMap<String, RawDep>,
        #[serde(default, rename = "build-dependencies")]
        build_dependencies: BTreeMap<String, RawDep>,
        #[serde(default, rename = "dev-dependencies")]
        dev_dependencies: BTreeMap<String, RawDep>,
    }
    #[derive(Deserialize)]
    struct RawPackage {
        name: String,
        version: Inherit,
        #[serde(default)]
        edition: Option<Inherit>,
        #[serde(default)]
        build: Option<BuildField>,
        #[serde(default)]
        links: Option<String>,
        #[serde(default)]
        autobins: Option<bool>,
    }
    // `[package].build` is either a path string or `false` (disable the default
    // build.rs). Anything else is treated as "no explicit script".
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BuildField {
        Path(String),
        Disabled(#[allow(dead_code)] bool),
    }
    #[derive(Deserialize)]
    struct RawLib {
        #[serde(default, rename = "proc-macro")]
        proc_macro: bool,
        #[serde(default)]
        path: Option<String>,
    }
    #[derive(Deserialize)]
    struct RawBin {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        path: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawDep {
        // The `dep = "1.2"` shorthand: a version string, never optional. The
        // value itself is irrelevant to planning (the staged artifact decides
        // the version), only the shape matters.
        Version(#[allow(dead_code)] String),
        Table {
            #[serde(default)]
            package: Option<String>,
            #[serde(default)]
            optional: bool,
            #[serde(default)]
            workspace: bool,
        },
    }

    let ws_renames = ws.map(|w| &w.dep_packages);
    let to_deps = |raw: BTreeMap<String, RawDep>| -> Vec<CargoDep> {
        raw.into_iter()
            .map(|(key, d)| match d {
                RawDep::Version(_) => {
                    CargoDep { crate_name: key.clone(), key, optional: false }
                }
                RawDep::Table { package, optional, workspace } => {
                    let inherited = workspace
                        .then(|| ws_renames.and_then(|r| r.get(&key)).cloned())
                        .flatten();
                    CargoDep {
                        crate_name: package.or(inherited).unwrap_or_else(|| key.clone()),
                        key,
                        optional,
                    }
                }
            })
            .collect()
    };

    let raw: Raw = toml::from_str(text).map_err(|e| Error::Manifest(e.to_string()))?;
    let deps = to_deps(raw.dependencies);
    let build_deps = to_deps(raw.build_dependencies);
    let dev_deps = to_deps(raw.dev_dependencies);
    let target_deps: Vec<TargetDeps> = raw
        .target
        .into_iter()
        .map(|(spec, t)| TargetDeps {
            spec,
            deps: to_deps(t.dependencies),
            build_deps: to_deps(t.build_dependencies),
            dev_deps: to_deps(t.dev_dependencies),
        })
        .collect();
    let build_script = match raw.package.build {
        Some(BuildField::Path(p)) => Some(p),
        // `build = false` disables the script; a bare bool is not a path.
        Some(BuildField::Disabled(_)) | None => None,
    };
    let version = match raw.package.version {
        Inherit::Value(v) => v,
        Inherit::FromWorkspace { .. } => ws.and_then(|w| w.version.clone()).ok_or_else(|| {
            Error::Manifest(
                "[package].version = { workspace = true } but no enclosing [workspace.package].version was found".to_string(),
            )
        })?,
    };
    let edition = match raw.package.edition {
        None => None,
        Some(Inherit::Value(e)) => Some(e),
        Some(Inherit::FromWorkspace { .. }) => ws.and_then(|w| w.edition.clone()),
    };
    Ok(CargoManifest {
        name: raw.package.name,
        version,
        edition,
        proc_macro: raw.lib.as_ref().map(|l| l.proc_macro).unwrap_or(false),
        deps,
        build_deps,
        dev_deps,
        build_script,
        links: raw.package.links,
        lib_path: raw.lib.and_then(|l| l.path),
        bins: raw
            .bin
            .into_iter()
            .map(|b| BinTarget { name: b.name, path: b.path })
            .collect(),
        autobins: raw.package.autobins,
        inferred_bins: Vec::new(),
        features: raw.features,
        target_deps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> PlanOptions {
        PlanOptions {
            lib_dir: "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib".into(),
            remap_prefix: "/build=.".into(),
        }
    }

    fn golden_manifest(extra: &str) -> CargoManifest {
        parse_manifest(&format!(
            "[package]\nname = \"my-crate\"\nversion = \"1.2.3\"\nedition = \"2021\"\nbuild = \"build.rs\"\n{extra}\n[features]\ndefault = [\"std\"]\nstd = [\"dep:serde\"]\nextra = []\n\n[dependencies]\nserde = {{ version = \"1\", optional = true }}\ncfg-if = \"1\"\n\n[build-dependencies]\nautocfg = \"1\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn dev_deps_reach_the_test_harness_and_nothing_else() {
        // ur-project 0.0.69: 44 of 94 crates reported check `failed_to_run`
        // with 0 tests. rust-autobuilder-classify is the shape --
        // `rustc --test` stopped at "E0433: cannot find module or crate
        // `proptest`" because the harness compile linked only the build's own
        // deps. proptest is not packaged, so it stands here for the dep that
        // is NOT staged and must be skipped rather than fail the build;
        // tempfile (60 ur crates dev-depend on it) is the staged one.
        let m = parse_manifest(
            "[package]\nname = \"klass\"\nversion = \"1\"\nedition = \"2021\"\n\n\
             [dependencies]\ncfg-if = \"1\"\n\n\
             [dev-dependencies]\ntempfile = \"3\"\nproptest = \"1\"\ncfg-if = \"1\"\n",
        )
        .unwrap();
        assert_eq!(m.dev_deps.iter().map(|d| d.key.as_str()).collect::<Vec<_>>(), ["cfg-if", "proptest", "tempfile"]);
        // Dev-deps are not build deps: the crate's own link set is untouched.
        assert_eq!(m.deps.iter().map(|d| d.key.as_str()).collect::<Vec<_>>(), ["cfg-if"]);

        let a = avail(&[("cfg_if", "bbbb"), ("tempfile", "eeee")]);
        let plan = plan_single_crate(&m, &a, "1.99.0", Some("ff"), &[], true, &opts()).unwrap();
        let externs = |args: &[String]| -> Vec<String> {
            args.windows(2).filter(|w| w[0] == "--extern").map(|w| w[1].clone()).collect()
        };
        let lib_dir = "/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib";
        // The harness gets tempfile on top of the build's cfg-if; proptest is
        // skipped because nothing staged it, and cfg-if is not repeated at a
        // second artifact just because the dev table names it too.
        assert_eq!(
            externs(&plan.test_args),
            vec![
                format!("cfg_if={lib_dir}/libcfg_if-bbbb.rlib"),
                format!("tempfile={lib_dir}/libtempfile-eeee.rlib"),
            ]
        );
        // The shipped rlib's command line, token and requires never see them.
        assert_eq!(externs(&plan.args), vec![format!("cfg_if={lib_dir}/libcfg_if-bbbb.rlib")]);
        assert!(plan.build_script_args.iter().all(|a| !a.contains("tempfile")));
        assert!(plan.requires.iter().all(|(c, _)| !format!("{c:?}").contains("tempfile")));
        let no_dev = plan_single_crate(
            &CargoManifest { dev_deps: Vec::new(), ..m.clone() },
            &a,
            "1.99.0",
            Some("ff"),
            &[],
            true,
            &opts(),
        )
        .unwrap();
        assert_eq!(plan.token, no_dev.token, "a dev-dep must not move the ABI token");
    }

    #[test]
    fn link_dev_deps_links_every_distinct_staged_dep_and_gates_optional_ones() {
        let dep = |key: &str, optional: bool| CargoDep {
            key: key.to_string(),
            crate_name: key.to_string(),
            optional,
        };
        let deps = [dep("tempfile", false), dep("proptest", false), dep("criterion", true)];
        let a = avail(&[("tempfile", "eeee"), ("proptest", "pppp"), ("criterion", "cccc")]);
        let idents = |enabled: &[&str]| -> Vec<String> {
            let enabled: BTreeSet<String> = enabled.iter().map(|s| s.to_string()).collect();
            link_dev_deps(&deps, &a, &[], &enabled, &BTreeMap::new())
                .into_iter()
                .map(|d| d.local_ident)
                .collect()
        };
        assert_eq!(idents(&[]), ["proptest", "tempfile"]);
        assert_eq!(idents(&["criterion"]), ["criterion", "proptest", "tempfile"]);
    }

    #[test]
    fn golden_args_per_crate_type() {
        let a = avail(&[("serde", "aaaa"), ("cfg_if", "bbbb"), ("autocfg", "cccc"), ("my_crate", "dddd")]);
        let req = vec!["extra".to_string()];
        let lib = plan_single_crate(&golden_manifest(""), &a, "1.90.0", Some("ff"), &req, true, &opts()).unwrap();
        let pm = plan_single_crate(&golden_manifest("\n[lib]\nproc-macro = true\n"), &a, "1.90.0", None, &[], false, &opts()).unwrap();
        let bin = plan_bin_crate(&golden_manifest(""), &a, &req, true, &opts()).unwrap();
        assert_eq!(format!("{:?}", lib.args), r#"["--crate-name", "my_crate", "--crate-type", "lib", "-C", "opt-level=2", "--cap-lints", "allow", "--emit", "metadata,link", "--edition", "2021", "-C", "metadata=67ca21293cb02072", "-C", "extra-filename=-67ca21293cb02072", "--remap-path-prefix", "/build=.", "-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--cfg", "feature=\"default\"", "--cfg", "feature=\"extra\"", "--cfg", "feature=\"std\"", "--extern", "cfg_if=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-bbbb.rlib", "--extern", "serde=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-aaaa.rlib"]"#);
        assert_eq!(format!("{:?}", lib.test_args), r#"["--test", "--crate-name", "my_crate", "-C", "opt-level=2", "--cap-lints", "allow", "--edition", "2021", "--remap-path-prefix", "/build=.", "-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--cfg", "feature=\"default\"", "--cfg", "feature=\"extra\"", "--cfg", "feature=\"std\"", "--extern", "cfg_if=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-bbbb.rlib", "--extern", "serde=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-aaaa.rlib"]"#);
        assert_eq!(format!("{:?}", lib.build_script_args), r#"["-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--extern", "autocfg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libautocfg-cccc.rlib"]"#);
        assert_eq!(format!("{:?}", lib.requires), r#"[(Capability { namespace: Namespace("rustlib"), name: "cfg_if" }, "bbbb"), (Capability { namespace: Namespace("rustlib"), name: "serde" }, "aaaa")]"#);
        assert_eq!(format!("{:?}", pm.args), r#"["--crate-name", "my_crate", "--crate-type", "proc-macro", "-C", "opt-level=2", "--cap-lints", "allow", "--emit", "metadata,link", "--edition", "2021", "-C", "metadata=ded112c18c3d4797", "-C", "extra-filename=-ded112c18c3d4797", "--remap-path-prefix", "/build=.", "-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--extern", "proc_macro", "--extern", "cfg_if=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-bbbb.rlib"]"#);
        assert_eq!(format!("{:?}", pm.test_args), r#"["--test", "--crate-name", "my_crate", "-C", "opt-level=2", "--cap-lints", "allow", "--edition", "2021", "--remap-path-prefix", "/build=.", "-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--extern", "proc_macro", "--extern", "cfg_if=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-bbbb.rlib"]"#);
        assert_eq!(format!("{:?}", pm.build_script_args), r#"["-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--extern", "autocfg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libautocfg-cccc.rlib"]"#);
        assert_eq!(format!("{:?}", bin.args), r#"["--crate-name", "my_crate", "--crate-type", "bin", "--cap-lints", "allow", "-C", "opt-level=2", "--edition", "2021", "--remap-path-prefix", "/build=.", "-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--cfg", "feature=\"default\"", "--cfg", "feature=\"extra\"", "--cfg", "feature=\"std\"", "--extern", "cfg_if=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcfg_if-bbbb.rlib", "--extern", "serde=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-aaaa.rlib", "--extern", "my_crate=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libmy_crate-dddd.rlib"]"#);
        assert_eq!(format!("{:?}", bin.build_script_args), r#"["-L", "dependency=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib", "--extern", "autocfg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libautocfg-cccc.rlib"]"#);
        assert_eq!(format!("{:?}", bin.requires), r#"[(Capability { namespace: Namespace("rustlib"), name: "cfg_if" }, "bbbb"), (Capability { namespace: Namespace("rustlib"), name: "serde" }, "aaaa"), (Capability { namespace: Namespace("rustlib"), name: "my_crate" }, "dddd")]"#);
        assert_eq!(format!("{:?}", bin.bins), r#"[PlannedBin { name: "my-crate", path: None }]"#);
    }

    /// Build a staged-dep view of library crates (`.rlib`), one artifact per
    /// ident.
    fn avail(pairs: &[(&str, &str)]) -> StagedDeps {
        pairs
            .iter()
            .map(|(ident, t)| {
                (
                    ident.to_string(),
                    DepArtifact {
                        ident: ident.to_string(),
                        token: t.to_string(),
                        proc_macro: false,
                    },
                )
            })
            .collect::<BTreeMap<String, DepArtifact>>()
            .into()
    }

    #[test]
    fn resolves_workspace_inherited_version_and_edition() {
        let ws = WorkspacePackage {
            version: Some("0.0.0".into()),
            edition: Some("2024".into()),
            ..Default::default()
        };
        let m = parse_manifest_in_workspace(
            "[package]\nname = \"repo-layout\"\nversion.workspace = true\nedition.workspace = true\n\n[dependencies]\n",
            Some(&ws),
        )
        .unwrap();
        assert_eq!(m.version, "0.0.0");
        assert_eq!(m.edition.as_deref(), Some("2024"));
    }

    #[test]
    fn workspace_inherited_version_without_context_is_an_error() {
        let r = parse_manifest_in_workspace(
            "[package]\nname = \"x\"\nversion.workspace = true\n",
            None,
        );
        let err = r.unwrap_err();
        assert!(matches!(err, Error::Manifest(_)));
        assert!(err.to_string().starts_with("Cargo.toml parse error: "), "{err}");
        let bad = parse_manifest("[package\n").unwrap_err();
        assert!(bad.to_string().starts_with("Cargo.toml parse error: "), "{bad}");
    }

    #[test]
    fn literal_version_ignores_workspace_context() {
        // A self-contained crates.io crate parses the same with or without a
        // workspace in scope.
        let ws = WorkspacePackage {
            version: Some("9.9.9".into()),
            edition: Some("2015".into()),
            ..Default::default()
        };
        let m = parse_manifest_in_workspace(
            "[package]\nname = \"x\"\nversion = \"1.2.3\"\nedition = \"2021\"\n",
            Some(&ws),
        )
        .unwrap();
        assert_eq!(m.version, "1.2.3");
        assert_eq!(m.edition.as_deref(), Some("2021"));
    }

    #[test]
    fn parse_workspace_package_reads_the_table_or_none() {
        let ws = parse_workspace_package(
            "[workspace]\nmembers = [\"a\"]\n\n[workspace.package]\nversion = \"1.2.3\"\nedition = \"2021\"\nlicense = \"GPL-3.0-or-later\"\n",
        )
        .unwrap();
        assert_eq!(ws.version.as_deref(), Some("1.2.3"));
        assert_eq!(ws.edition.as_deref(), Some("2021"));
        assert!(parse_workspace_package("[package]\nname = \"x\"\nversion = \"1\"\n").is_none());
    }

    #[test]
    fn parses_string_and_table_and_renamed_deps() {
        let m = parse_manifest(
            r#"
[package]
name = "serde"
version = "1.0.200"
edition = "2021"

[dependencies]
libc = "0.2"
serde_derive = { version = "1.0.200", optional = true }
rename_me = { version = "1", package = "actual-crate" }
"#,
        )
        .unwrap();
        assert_eq!(m.name, "serde");
        assert_eq!(m.edition.as_deref(), Some("2021"));
        assert!(!m.proc_macro);
        let by_name: BTreeMap<_, _> = m.deps.iter().map(|d| (d.crate_name.as_str(), d.optional)).collect();
        assert_eq!(by_name.get("libc"), Some(&false));
        assert_eq!(by_name.get("serde_derive"), Some(&true));
        // The rename resolves to the real crate name, not the key.
        assert_eq!(by_name.get("actual-crate"), Some(&false));
    }

    #[test]
    fn build_field_parses_path_and_false() {
        let with = parse_manifest(
            "[package]\nname = \"libc\"\nversion = \"0.2.186\"\nbuild = \"build.rs\"\n",
        )
        .unwrap();
        assert_eq!(with.build_script.as_deref(), Some("build.rs"));
        let disabled = parse_manifest(
            "[package]\nname = \"x\"\nversion = \"1\"\nbuild = false\n",
        )
        .unwrap();
        assert_eq!(disabled.build_script, None);
        let none = parse_manifest("[package]\nname = \"y\"\nversion = \"1\"\n").unwrap();
        assert_eq!(none.build_script, None);
    }

    #[test]
    fn links_field_is_read_else_none() {
        // ring declares [package].links so its build.rs can assert it against
        // a self-derived name+version string; cargo sets CARGO_MANIFEST_LINKS
        // to this value iff present -- absent entirely otherwise.
        let with = parse_manifest(
            "[package]\nname = \"ring\"\nversion = \"0.17.14\"\nlinks = \"ring_core_0_17_14_\"\n",
        )
        .unwrap();
        assert_eq!(with.links.as_deref(), Some("ring_core_0_17_14_"));
        let without = parse_manifest("[package]\nname = \"x\"\nversion = \"1\"\n").unwrap();
        assert_eq!(without.links, None);
    }

    #[test]
    fn lib_path_override_is_read_else_defaults() {
        let overridden = parse_manifest(
            "[package]\nname = \"x\"\nversion = \"1\"\n\n[lib]\npath = \"src/core.rs\"\n",
        )
        .unwrap();
        assert_eq!(overridden.lib_path.as_deref(), Some("src/core.rs"));
        assert_eq!(overridden.crate_root_rel(), "src/core.rs");

        let default = parse_manifest("[package]\nname = \"x\"\nversion = \"1\"\n").unwrap();
        assert_eq!(default.lib_path, None);
        assert_eq!(default.crate_root_rel(), "src/lib.rs");

        // A `[lib]` block without `path` still defaults.
        let lib_no_path =
            parse_manifest("[package]\nname = \"x\"\nversion = \"1\"\n\n[lib]\nproc-macro = true\n").unwrap();
        assert_eq!(lib_no_path.crate_root_rel(), "src/lib.rs");
    }

    #[test]
    fn proc_macro_flag_is_read() {
        let m = parse_manifest(
            r#"
[package]
name = "serde_derive"
version = "1.0.200"

[lib]
proc-macro = true
"#,
        )
        .unwrap();
        assert!(m.proc_macro);
    }

    #[test]
    fn links_deps_by_token_and_emits_capabilities() {
        let m = parse_manifest(
            r#"
[package]
name = "serde"
version = "1.0.200"
edition = "2021"

[dependencies]
serde_derive = "1.0.200"
"#,
        )
        .unwrap();
        let plan = plan_single_crate(
            &m,
            &avail(&[("serde_derive", "abcd1234abcd1234")]),
            "1.90.0",
            Some("cafe"),
            &[], true,
            &opts(),
        )
        .unwrap();

        assert_eq!(plan.crate_type, CrateType::Lib);
        // Provide carries this crate's token; a require carries the dep token.
        assert_eq!(plan.provide.0, Capability::rustlib("serde"));
        assert_eq!(plan.provide.1.abi.as_deref(), Some(plan.token.as_str()));
        assert_eq!(plan.requires, vec![(Capability::rustlib("serde_derive"), "abcd1234abcd1234".to_string())]);
        // rustc links the dep by its exact token-stamped rlib.
        let extern_arg = "serde_derive=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde_derive-abcd1234abcd1234.rlib";
        assert!(plan.args.iter().any(|a| a == extern_arg), "args: {:?}", plan.args);
        assert!(plan.args.iter().any(|a| a == "--edition"));
        // Emits both .rlib and .rmeta so downstream --extern can pipeline.
        let emit = plan.args.iter().position(|a| a == "--emit").unwrap();
        assert_eq!(plan.args[emit + 1], "metadata,link");
        assert_eq!(plan.lib_stem, format!("libserde-{}", plan.token));
        // The test harness args: --test, no --emit/-C metadata, same deps.
        assert!(plan.test_args.iter().any(|a| a == "--test"));
        assert!(!plan.test_args.iter().any(|a| a == "--emit"));
        assert!(!plan.test_args.iter().any(|a| a == "--crate-type"));
        assert!(plan.test_args.iter().any(|a| a.starts_with("serde_derive=")));
    }

    #[test]
    fn hyphenated_dep_matches_underscored_rlib_ident() {
        // Cargo.toml depends on "cfg-if"; the staged artifact is
        // libcfg_if-<token>.rlib. They must match via the ident, and the
        // emitted require capability is ident-normalized.
        let m = parse_manifest(
            r#"
[package]
name = "want-cfg"
version = "0.1.0"

[dependencies]
cfg-if = "1"
"#,
        )
        .unwrap();
        let plan = plan_single_crate(&m, &avail(&[("cfg_if", "deadbeefdeadbeef")]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert_eq!(plan.provide.0, Capability::rustlib("want_cfg"));
        assert_eq!(
            plan.requires,
            vec![(Capability::rustlib("cfg_if"), "deadbeefdeadbeef".to_string())]
        );
        assert!(plan.args.iter().any(|a| a.starts_with("cfg_if=") && a.ends_with("libcfg_if-deadbeefdeadbeef.rlib")));
    }

    #[test]
    fn renamed_dep_externs_under_the_consumers_local_key_not_the_producers_ident() {
        // rustls-webpki's real Cargo.toml: `[dependencies.pki-types]
        // package = "rustls-pki-types"`. Its source does `use pki_types::...`
        // (the LOCAL key, ident-normalized) -- rustc must see `--extern
        // pki_types=.../librustls_pki_types-<token>.rlib`, not
        // `rustls_pki_types=...` on the left, or the crate's own `use
        // pki_types::Foo` fails to resolve (E0433).
        let m = parse_manifest(
            r#"
[package]
name = "webpki"
version = "0.103.13"

[dependencies]
pki-types = { version = "1", package = "rustls-pki-types" }
"#,
        )
        .unwrap();
        let plan = plan_single_crate(
            &m,
            &avail(&[("rustls_pki_types", "feedface1234beef")]),
            "1.90.0",
            None,
            &[],
            true,
            &opts(),
        )
        .unwrap();
        // The producer's own identity is unaffected: requires/provide still
        // name the artifact's real ident+token.
        assert_eq!(
            plan.requires,
            vec![(Capability::rustlib("rustls_pki_types"), "feedface1234beef".to_string())]
        );
        // The --extern LHS is the CONSUMER's local alias; the RHS path is the
        // PRODUCER's staged filename.
        let extern_arg = "pki_types=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/librustls_pki_types-feedface1234beef.rlib";
        assert!(plan.args.iter().any(|a| a == extern_arg), "args: {:?}", plan.args);
        assert!(plan.test_args.iter().any(|a| a == extern_arg), "test_args: {:?}", plan.test_args);
    }

    #[test]
    fn dep_externs_override_import_name_for_a_distinct_lib_name() {
        // futf's real Cargo.toml: `[dependencies] new_debug_unreachable = ...`
        // (the PACKAGE name, no `package =` rename), but the package's `[lib]
        // name` is `debug_unreachable`, so futf's source does `extern crate
        // debug_unreachable`. Without the override rustc gets `--extern
        // new_debug_unreachable=...` and fails E0463. rust_plan records the
        // real import name (cargo `resolve` dep name) into `[rust] dep_externs`;
        // here we pass it explicitly.
        let m = parse_manifest(
            r#"
[package]
name = "futf"
version = "0.1.5"

[dependencies]
new_debug_unreachable = "1"
"#,
        )
        .unwrap();
        let externs: BTreeMap<String, String> =
            [("new_debug_unreachable".to_string(), "debug_unreachable".to_string())].into();
        let plan = plan_single_crate_with_externs(
            &m,
            &avail(&[("new_debug_unreachable", "1234abcd1234abcd")]),
            "1.90.0",
            None,
            &[],
            true,
            &opts(),
            &externs,
        )
        .unwrap();
        // The --extern LHS is the dep's lib name; the RHS path is the producer's
        // package-ident staged filename. The require capability is unchanged
        // (the producer's own ident).
        let extern_arg = "debug_unreachable=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libnew_debug_unreachable-1234abcd1234abcd.rlib";
        assert!(plan.args.iter().any(|a| a == extern_arg), "args: {:?}", plan.args);
        assert!(plan.test_args.iter().any(|a| a == extern_arg), "test_args: {:?}", plan.test_args);
        assert_eq!(
            plan.requires,
            vec![(Capability::rustlib("new_debug_unreachable"), "1234abcd1234abcd".to_string())]
        );
        // Without the override, the empty-map wrapper keeps the package ident.
        let plain = plan_single_crate(
            &m,
            &avail(&[("new_debug_unreachable", "1234abcd1234abcd")]),
            "1.90.0",
            None,
            &[],
            true,
            &opts(),
        )
        .unwrap();
        assert!(plain.args.iter().any(|a| a.starts_with("new_debug_unreachable=")));
    }

    #[test]
    fn proc_macro_dep_links_by_so_not_rlib() {
        let m = parse_manifest(
            "[package]\nname = \"user\"\nversion = \"0.1.0\"\n\n[dependencies]\npaste = \"1\"\n",
        )
        .unwrap();
        let mut available = BTreeMap::new();
        available.insert(
            "paste".to_string(),
            DepArtifact { ident: "paste".into(), token: "cafe1234".into(), proc_macro: true },
        );
        let staged: StagedDeps = available.into();
        let plan = plan_single_crate(&m, &staged, "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(
            plan.args.iter().any(|a| a
                == "paste=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libpaste-cafe1234.so"),
            "proc-macro dep links .so, not .rlib: {:?}",
            plan.args
        );
        assert_eq!(
            plan.requires,
            vec![(Capability::rustlib("paste"), "cafe1234".to_string())]
        );
    }

    #[test]
    fn default_feature_enables_optional_dep_and_emits_cfgs() {
        // serde-style: an optional `serde` dep behind a default feature. With
        // default features on, the optional dep links, its rustlib: require is
        // emitted, and the feature cfgs are passed. Off, it is skipped.
        let src = r#"
[package]
name = "thing"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", optional = true }

[features]
default = ["std"]
std = ["serde"]
"#;
        let m = parse_manifest(src).unwrap();
        let avail = avail(&[("serde", "5e5e5e5e5e5e5e5e")]);

        // default features on -> std -> serde linked + required.
        let on = plan_single_crate(&m, &avail, "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(
            on.args.iter().any(|a| a.starts_with("serde=") && a.ends_with("libserde-5e5e5e5e5e5e5e5e.rlib")),
            "default feature must link the optional serde: {:?}",
            on.args
        );
        assert!(on.requires.contains(&(Capability::rustlib("serde"), "5e5e5e5e5e5e5e5e".to_string())));
        // Both cfgs emitted.
        assert!(on.args.windows(2).any(|w| w[0] == "--cfg" && w[1] == "feature=\"std\""));
        assert!(on.args.windows(2).any(|w| w[0] == "--cfg" && w[1] == "feature=\"default\""));

        // default features off -> serde not linked, not required.
        let off = plan_single_crate(&m, &avail, "1.90.0", None, &[], false, &opts()).unwrap();
        assert!(!off.args.iter().any(|a| a.starts_with("serde=")), "no-default-features must skip serde");
        assert!(off.requires.is_empty());
        // Different feature set -> different token.
        assert_ne!(on.token, off.token, "the feature set must fold into the token");
    }

    #[test]
    fn portable_atomic_fallback_is_not_selected_on_x86_64() {
        let m = parse_manifest(
            "[package]\nname = \"x\"\nversion = \"1.0.0\"\n\n[target.'cfg(not(target_has_atomic = \"ptr\"))'.dependencies]\nportable-atomic = \"1\"\n\n[target.'cfg(panic = \"unwind\")'.dependencies]\nunwind-only = \"1\"\n",
        )
        .unwrap()
        .resolve_target("x86_64");
        let keys: Vec<&str> = m.deps.iter().map(|d| d.key.as_str()).collect();
        assert_eq!(keys, vec!["unwind-only"]);
    }

    #[test]
    fn target_deps_resolve_for_the_build_arch() {
        // errno-shaped: libc gated on cfg(unix), windows-sys on cfg(windows).
        let m = parse_manifest(
            r#"
[package]
name = "errno"
version = "0.3.14"

[target."cfg(unix)".dependencies]
libc = "0.2"

[target."cfg(windows)".dependencies]
windows-sys = "0.59"

[target.'cfg(all(target_arch = "aarch64", target_os = "linux"))'.dependencies]
only-aarch64 = "1"
"#,
        )
        .unwrap();
        assert_eq!(m.target_deps.len(), 3);
        // On x86_64-linux only the cfg(unix) table applies.
        let r = m.resolve_target("x86_64");
        let names: Vec<&str> = r.deps.iter().map(|d| d.crate_name.as_str()).collect();
        assert_eq!(names, vec!["libc"], "only cfg(unix) libc links on x86_64");
        assert!(r.target_deps.is_empty(), "resolve empties the target tables");

        // A resolved manifest links the target dep for real.
        let plan =
            plan_single_crate(&r, &avail(&[("libc", "1111aaaa1111aaaa")]), "1.90.0", None, &[], true, &opts())
                .unwrap();
        assert!(plan.requires.contains(&(Capability::rustlib("libc"), "1111aaaa1111aaaa".to_string())));
    }

    #[test]
    fn plan_bin_crate_emits_a_binary_with_extern_deps_no_provide() {
        // A tool crate depending on cfg-if: crate-type bin, links the dep, no
        // --emit/-C metadata, no rustlib provide, requires the dep.
        let m = parse_manifest(
            "[package]\nname = \"my-tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncfg-if = \"1\"\n",
        )
        .unwrap();
        let plan =
            plan_bin_crate(&m, &avail(&[("cfg_if", "deadbeefdeadbeef")]), &[], true, &opts()).unwrap();
        assert_eq!(plan.bins, vec![PlannedBin { name: "my-tool".into(), path: None }]);
        // crate-type bin, capped lints, links cfg-if by its rlib.
        assert!(plan.args.windows(2).any(|w| w[0] == "--crate-type" && w[1] == "bin"));
        assert!(plan.args.iter().any(|a| a.starts_with("cfg_if=") && a.ends_with("libcfg_if-deadbeefdeadbeef.rlib")));
        // No library-only flags.
        assert!(!plan.args.iter().any(|a| a == "--emit"));
        assert!(!plan.args.iter().any(|a| a.starts_with("metadata=")));
        // Build-provenance require on the dep, no provide (bins provide none).
        assert_eq!(plan.requires, vec![(Capability::rustlib("cfg_if"), "deadbeefdeadbeef".to_string())]);
    }

    #[test]
    fn bin_name_honors_the_bin_target_name_not_the_package_name() {
        // pkg-cli's shape: package name "pkg-cli" but `[[bin]] name = "pkg"`
        // path "src/main.rs" -- the executable must be `pkg`, not `pkg-cli`.
        let m = parse_manifest(
            "[package]\nname = \"pkg-cli\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"pkg\"\npath = \"src/main.rs\"\n\n[dependencies]\nclap = \"4\"\n",
        )
        .unwrap();
        assert_eq!(
            m.bin_targets(),
            vec![("pkg".to_string(), Some("src/main.rs".to_string()))]
        );
        let plan = plan_bin_crate(&m, &avail(&[("clap", "abcdabcdabcdabcd")]), &[], true, &opts()).unwrap();
        assert_eq!(
            plan.bins,
            vec![PlannedBin { name: "pkg".into(), path: Some("src/main.rs".into()) }]
        );
    }

    #[test]
    fn bin_name_defaults_to_package_name_without_a_bin_table() {
        let m = parse_manifest(
            "[package]\nname = \"my-tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        assert!(m.bins.is_empty());
        let plan = plan_bin_crate(&m, &avail(&[]), &[], true, &opts()).unwrap();
        assert_eq!(plan.bins, vec![PlannedBin { name: "my-tool".into(), path: None }]);
    }

    #[test]
    fn every_bin_target_is_planned_not_just_the_first() {
        // designer's shape: one package, three executables, each with its own
        // explicit path under src/bin/. Taking only the first left
        // designer-mcp and designer-api unbuildable at any recipe name.
        let m = parse_manifest(
            "[package]\nname = \"designer\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[lib]\n\n[[bin]]\nname = \"designer\"\npath = \"src/bin/designer.rs\"\n\n[[bin]]\nname = \"designer-mcp\"\npath = \"src/bin/designer-mcp.rs\"\n\n[[bin]]\nname = \"designer-api\"\npath = \"src/bin/designer-api.rs\"\n",
        )
        .unwrap();
        let plan = plan_bin_crate(&m, &avail(&[]), &[], true, &opts()).unwrap();
        assert_eq!(
            plan.bins,
            vec![
                PlannedBin {
                    name: "designer".into(),
                    path: Some("src/bin/designer.rs".into())
                },
                PlannedBin {
                    name: "designer-mcp".into(),
                    path: Some("src/bin/designer-mcp.rs".into())
                },
                PlannedBin {
                    name: "designer-api".into(),
                    path: Some("src/bin/designer-api.rs".into())
                },
            ]
        );
    }

    #[test]
    fn a_bin_target_without_a_name_falls_back_to_the_package_name() {
        let m = parse_manifest(
            "[package]\nname = \"my-tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\npath = \"src/other.rs\"\n",
        )
        .unwrap();
        assert_eq!(
            m.bin_targets(),
            vec![("my-tool".to_string(), Some("src/other.rs".to_string()))]
        );
    }

    fn tree(files: &[&str]) -> tempfile::TempDir {
        let td = tempfile::TempDir::new().unwrap();
        for f in files {
            let p = td.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "fn main() {}\n").unwrap();
        }
        td
    }

    fn names(m: &CargoManifest) -> Vec<(String, Option<String>)> {
        m.bin_targets()
    }

    fn bin(n: &str, p: &str) -> (String, Option<String>) {
        (n.to_string(), Some(p.to_string()))
    }

    #[test]
    fn src_main_and_a_declared_bin_both_build() {
        let td = tree(&["src/main.rs", "src/tool2.rs"]);
        let m = parse_manifest(
            "[package]\nname = \"tool\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"tool2\"\npath = \"src/tool2.rs\"\n",
        )
        .unwrap()
        .discover_bins(td.path());
        assert_eq!(names(&m), vec![bin("tool2", "src/tool2.rs"), bin("tool", "src/main.rs")]);
        let plan = plan_bin_crate(&m, &avail(&[]), &[], true, &opts()).unwrap();
        assert_eq!(plan.bins.len(), 2);
        assert_eq!(plan.bins[1], PlannedBin { name: "tool".into(), path: Some("src/main.rs".into()) });
    }

    #[test]
    fn src_bin_files_and_dirs_are_discovered_in_name_order() {
        let td = tree(&["src/main.rs", "src/bin/zed.rs", "src/bin/alpha/main.rs", "src/bin/notes.txt", "src/bin/empty/lib.rs"]);
        let m = parse_manifest("[package]\nname = \"pkg\"\nversion = \"1.0.0\"\nedition = \"2021\"\n")
            .unwrap()
            .discover_bins(td.path());
        assert_eq!(
            names(&m),
            vec![bin("pkg", "src/main.rs"), bin("alpha", "src/bin/alpha/main.rs"), bin("zed", "src/bin/zed.rs")]
        );
    }

    #[test]
    fn a_lone_src_bin_file_is_named_for_its_file() {
        let td = tree(&["src/bin/only.rs"]);
        let m = parse_manifest("[package]\nname = \"pkg\"\nversion = \"1.0.0\"\nedition = \"2021\"\n")
            .unwrap()
            .discover_bins(td.path());
        assert_eq!(names(&m), vec![bin("only", "src/bin/only.rs")]);
    }

    #[test]
    fn a_declared_bin_wins_over_a_discovered_one_by_name_or_path() {
        let td = tree(&["src/main.rs", "src/bin/designer.rs", "src/bin/extra.rs"]);
        let m = parse_manifest(
            "[package]\nname = \"designer\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"designer\"\n\n[[bin]]\nname = \"renamed\"\npath = \"./src/bin/extra.rs\"\n",
        )
        .unwrap()
        .discover_bins(td.path());
        assert_eq!(
            names(&m),
            vec![("designer".to_string(), None), bin("renamed", "./src/bin/extra.rs")]
        );
    }

    #[test]
    fn autobins_false_keeps_only_declared_bins() {
        let td = tree(&["src/main.rs", "src/bin/b.rs"]);
        let m = parse_manifest(
            "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2021\"\nautobins = false\n\n[[bin]]\nname = \"a\"\npath = \"src/a.rs\"\n",
        )
        .unwrap();
        assert_eq!(m.autobins, Some(false));
        assert_eq!(names(&m.discover_bins(td.path())), vec![bin("a", "src/a.rs")]);
        let none = parse_manifest("[package]\nname = \"p\"\nversion = \"1.0.0\"\nautobins = false\n")
            .unwrap()
            .discover_bins(td.path());
        assert_eq!(names(&none), vec![("p".to_string(), None)]);
        let on = parse_manifest(
            "[package]\nname = \"p\"\nversion = \"1.0.0\"\nautobins = true\n\n[[bin]]\nname = \"a\"\npath = \"src/a.rs\"\n",
        )
        .unwrap()
        .discover_bins(td.path());
        assert_eq!(names(&on), vec![bin("a", "src/a.rs"), bin("p", "src/main.rs"), bin("b", "src/bin/b.rs")]);
    }

    #[test]
    fn edition_2015_with_declared_bins_does_not_discover() {
        let td = tree(&["src/main.rs", "src/bin/b.rs"]);
        let declared = "[[bin]]\nname = \"a\"\npath = \"src/a.rs\"\n";
        for ed in ["", "edition = \"2015\"\n"] {
            let m = parse_manifest(&format!("[package]\nname = \"p\"\nversion = \"1.0.0\"\n{ed}\n{declared}"))
                .unwrap()
                .discover_bins(td.path());
            assert_eq!(names(&m), vec![bin("a", "src/a.rs")], "{ed}");
        }
        let undeclared = parse_manifest("[package]\nname = \"p\"\nversion = \"1.0.0\"\n")
            .unwrap()
            .discover_bins(td.path());
        assert_eq!(names(&undeclared), vec![bin("p", "src/main.rs"), bin("b", "src/bin/b.rs")]);
    }

    #[test]
    fn bin_discovery_leaves_the_lib_token_and_args_alone() {
        let td = tree(&["src/main.rs", "src/bin/x.rs"]);
        let a = avail(&[("serde", "aaaa"), ("cfg_if", "bbbb"), ("autocfg", "cccc")]);
        let plain = golden_manifest("");
        let found = plain.discover_bins(td.path());
        assert_eq!(found.inferred_bins.len(), 2);
        let p1 = plan_single_crate(&plain, &a, "1.90.0", Some("ff"), &[], true, &opts()).unwrap();
        let p2 = plan_single_crate(&found, &a, "1.90.0", Some("ff"), &[], true, &opts()).unwrap();
        assert_eq!(p1, p2);
    }

    #[test]
    fn workspace_dep_picks_up_the_workspace_package_rename() {
        let ws = parse_workspace_package(
            "[workspace]\nmembers = [\"a\"]\n\n[workspace.dependencies]\npki-types = { version = \"1\", package = \"rustls-pki-types\" }\nserde = \"1\"\nlog = { version = \"0.4\" }\n",
        )
        .unwrap();
        assert_eq!(ws.version, None);
        assert_eq!(
            ws.dep_packages,
            BTreeMap::from([("pki-types".to_string(), "rustls-pki-types".to_string())])
        );
        let text = "[package]\nname = \"a\"\nversion = \"1.0.0\"\n\n[dependencies]\npki-types = { workspace = true }\nserde = { workspace = true, optional = true }\n\n[build-dependencies]\npki-types = { workspace = true }\n";
        let m = parse_manifest_in_workspace(text, Some(&ws)).unwrap();
        assert_eq!(
            m.deps,
            vec![
                CargoDep { key: "pki-types".into(), crate_name: "rustls-pki-types".into(), optional: false },
                CargoDep { key: "serde".into(), crate_name: "serde".into(), optional: true },
            ]
        );
        assert_eq!(m.build_deps[0].crate_name, "rustls-pki-types");
        let plan = plan_single_crate(&m, &avail(&[("rustls_pki_types", "abab")]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(plan.args.iter().any(|a| a.ends_with("pki_types=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/librustls_pki_types-abab.rlib")));
        let local = parse_manifest_in_workspace(
            "[package]\nname = \"a\"\nversion = \"1.0.0\"\n\n[dependencies]\npki-types = { version = \"1\" }\n",
            Some(&ws),
        )
        .unwrap();
        assert_eq!(local.deps[0].crate_name, "pki-types");
    }

    #[test]
    fn find_workspace_package_walks_up_to_a_dependencies_only_root() {
        let td = tempfile::TempDir::new().unwrap();
        std::fs::write(
            td.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"m\"]\n\n[workspace.dependencies]\nfoo = { version = \"1\", package = \"bar\" }\n",
        )
        .unwrap();
        std::fs::create_dir_all(td.path().join("m")).unwrap();
        std::fs::write(td.path().join("m/Cargo.toml"), "[package]\nname = \"m\"\nversion = \"1.0.0\"\n").unwrap();
        let ws = find_workspace_package(&td.path().join("m")).unwrap();
        assert_eq!(ws.dep_packages.get("foo").map(String::as_str), Some("bar"));
        assert!(parse_workspace_package("[workspace]\nmembers = []\n").is_none());
    }

    #[test]
    fn bin_crate_implicitly_self_externs_a_same_named_staged_rustlib() {
        // zopfli's own Cargo.toml declares BOTH `[lib] name = "zopfli"` and
        // `[[bin]] name = "zopfli"` -- the CLI wraps its own library
        // (`zopfli::compress(...)` in src/main.rs). Nothing in [dependencies]
        // names "zopfli" (a package never lists itself), so this can only be
        // discovered by checking whether a same-named artifact is already
        // staged -- the shape produced by building the split rust-zopfli
        // (lib) recipe as a build-dep of the zopfli (bin) recipe.
        let m = parse_manifest(
            "[package]\nname = \"zopfli\"\nversion = \"0.8.3\"\nedition = \"2021\"\n\n[dependencies]\nlog = \"0.4\"\n",
        )
        .unwrap();
        let available = avail(&[("zopfli", "1111222233334444"), ("log", "5555666677778888")]);
        let plan = plan_bin_crate(&m, &available, &[], true, &opts()).unwrap();
        let extern_arg =
            "zopfli=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libzopfli-1111222233334444.rlib";
        assert!(plan.args.iter().any(|a| a == extern_arg), "args: {:?}", plan.args);
        assert!(
            plan.requires.contains(&(Capability::rustlib("zopfli"), "1111222233334444".to_string())),
            "requires: {:?}",
            plan.requires
        );
    }

    #[test]
    fn bin_crate_without_a_same_named_staged_artifact_does_not_self_extern() {
        // A plain tool crate (no same-named lib sibling staged) must not
        // spuriously --extern itself just because `available` is non-empty.
        let m = parse_manifest(
            "[package]\nname = \"my-tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let available = avail(&[("log", "5555666677778888")]);
        let plan = plan_bin_crate(&m, &available, &[], true, &opts()).unwrap();
        assert!(!plan.args.iter().any(|a| a.starts_with("my_tool=")), "args: {:?}", plan.args);
        assert!(plan.requires.is_empty());
    }

    #[test]
    fn build_dependencies_link_the_build_script_not_the_crate() {
        // num-traits' build.rs links autocfg (a [build-dependencies] entry).
        // That dep must appear in build_script_args (-L + --extern) and MUST
        // NOT contaminate the crate's own compile args, requires, or token.
        let m = parse_manifest(
            r#"
[package]
name = "num-traits"
version = "0.2.19"
build = "build.rs"

[build-dependencies]
autocfg = "1"
"#,
        )
        .unwrap();
        assert_eq!(m.build_deps.len(), 1);
        assert_eq!(m.build_deps[0].crate_name, "autocfg");
        let plan =
            plan_single_crate(&m, &avail(&[("autocfg", "0badcafe0badcafe")]), "1.90.0", None, &[], true, &opts())
                .unwrap();
        // The build script links autocfg...
        assert!(
            plan.build_script_args.iter().any(|a| a
                == "autocfg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libautocfg-0badcafe0badcafe.rlib"),
            "build_script_args: {:?}",
            plan.build_script_args
        );
        assert!(plan.build_script_args.iter().any(|a| a == "--extern"));
        // ...but the crate itself does not link or require it (build-dep only).
        assert!(!plan.args.iter().any(|a| a.starts_with("autocfg=")));
        assert!(plan.requires.is_empty());
    }

    #[test]
    fn no_build_dependencies_means_empty_build_script_args() {
        let m = parse_manifest("[package]\nname = \"x\"\nversion = \"1\"\nbuild = \"build.rs\"\n").unwrap();
        assert!(m.build_deps.is_empty());
        let plan = plan_single_crate(&m, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(plan.build_script_args.is_empty());
    }

    #[test]
    fn missing_nonoptional_build_dep_is_an_error() {
        let m = parse_manifest(
            "[package]\nname = \"x\"\nversion = \"1\"\nbuild = \"build.rs\"\n\n[build-dependencies]\nautocfg = \"1\"\n",
        )
        .unwrap();
        let err = plan_single_crate(&m, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap_err();
        assert!(matches!(err, Error::NotStaged { .. }), "got: {err:?}");
    }

    #[test]
    fn missing_nonoptional_dep_is_an_error() {
        let m = parse_manifest(
            r#"
[package]
name = "app"
version = "1.0.0"

[dependencies]
serde = "1"
"#,
        )
        .unwrap();
        let err = plan_single_crate(&m, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap_err();
        assert!(matches!(err, Error::NotStaged { .. }), "got: {err:?}");
        assert_eq!(err.to_string(), r#"dependency "serde" of crate "app" is not staged in the sysroot"#);
    }

    #[test]
    fn optional_dep_is_skipped_even_when_staged() {
        // The cfg-if bug: an optional dep that happens to be staged in the
        // sysroot (compiler_builtins in the std toolchain) must NOT link when
        // its feature is off. v0 skips every optional dep.
        let m = parse_manifest(
            r#"
[package]
name = "cfg-if"
version = "1.0.0"

[dependencies]
compiler_builtins = { version = "0.1", optional = true }
"#,
        )
        .unwrap();
        let plan = plan_single_crate(
            &m,
            &avail(&[("compiler_builtins", "b1336f9ea1de9ce3")]),
            "1.90.0",
            None,
            &[], true,
            &opts(),
        )
        .unwrap();
        assert!(plan.requires.is_empty(), "optional dep must not be a require");
        assert!(!plan.args.iter().any(|a| a == "--extern"), "no extern for an optional dep");
    }

    #[test]
    fn proc_macro_crate_type_is_emitted() {
        let m = parse_manifest(
            r#"
[package]
name = "serde_derive"
version = "1.0.200"

[lib]
proc-macro = true
"#,
        )
        .unwrap();
        let plan = plan_single_crate(&m, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert_eq!(plan.crate_type, CrateType::ProcMacro);
        let ct = plan.args.iter().position(|a| a == "--crate-type").unwrap();
        assert_eq!(plan.args[ct + 1], "proc-macro");
    }

    #[test]
    fn proc_macro_crate_gets_the_bare_sysroot_extern() {
        // Cargo silently adds `--extern proc_macro` for a proc-macro crate
        // build; we drive rustc directly, so the planner must add it itself
        // (both the real build and the --test check harness), or the very
        // common `use proc_macro::TokenStream` (relying on the 2018+ implicit
        // extern prelude, which is cargo's doing, not rustc's) fails E0432.
        let m = parse_manifest(
            r#"
[package]
name = "clap_derive"
version = "4.6.1"

[lib]
proc-macro = true
"#,
        )
        .unwrap();
        let plan = plan_single_crate(&m, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(
            plan.args.windows(2).any(|w| w == ["--extern", "proc_macro"]),
            "build args must extern proc_macro bare (sysroot-resolved): {:?}",
            plan.args
        );
        assert!(
            plan.test_args.windows(2).any(|w| w == ["--extern", "proc_macro"]),
            "test args must extern proc_macro bare too: {:?}",
            plan.test_args
        );
        // A non-proc-macro crate must not get the sysroot extern.
        let lib = parse_manifest("[package]\nname = \"x\"\nversion = \"1\"\n").unwrap();
        let lib_plan = plan_single_crate(&lib, &avail(&[]), "1.90.0", None, &[], true, &opts()).unwrap();
        assert!(!lib_plan.args.windows(2).any(|w| w == ["--extern", "proc_macro"]));
    }

    #[test]
    fn optional_build_dependency_links_when_its_feature_is_requested() {
        // libsqlite3-sys's REAL shape (crates.io 0.30.1): pkg-config/vcpkg are
        // [build-dependencies], referenced the OLD-STYLE bare-token way from
        // an umbrella feature (`buildtime_bindgen = ["bindgen", "pkg-config",
        // "vcpkg"]`, no `dep:` prefix) -- not their own same-named [features]
        // entry. The bare-token path resolves an optional dep by KEY
        // membership in `optional_deps`, which must include build_deps too
        // (not just deps), or this never links regardless of what
        // build_linked's enabled-set is fed.
        let m = parse_manifest(
            r#"
[package]
name = "libsqlite3-sys"
version = "0.30.1"
build = "build.rs"

[build-dependencies]
pkg-config = { version = "0.3", optional = true }

[features]
buildtime_bindgen = ["pkg-config"]
"#,
        )
        .unwrap();
        // available is keyed/ident'd by the underscored rustc ident, same as
        // link_deps' crate_ident("pkg-config") lookup and dep_extern's output.
        let plan = plan_single_crate(
            &m,
            &avail(&[("pkg_config", "cafefeedcafefeed")]),
            "1.90.0",
            None,
            &["buildtime_bindgen".to_string()],
            true,
            &opts(),
        )
        .unwrap();
        assert!(
            plan.build_script_args.iter().any(|a| a
                == "pkg_config=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libpkg_config-cafefeedcafefeed.rlib"),
            "requested umbrella feature must link its optional build-dep: {:?}",
            plan.build_script_args
        );
        // Unrequested: the optional build-dep must NOT link (mirrors the
        // existing optional-dep-off behavior for regular deps).
        let off = plan_single_crate(&m, &avail(&[("pkg_config", "cafefeedcafefeed")]), "1.90.0", None, &[], true, &opts())
            .unwrap();
        assert!(off.build_script_args.is_empty(), "unrequested optional build-dep must not link: {:?}", off.build_script_args);
    }

    #[test]
    fn optional_build_dependency_links_via_explicit_dep_colon_edge_too() {
        // The other real syntax cargo supports: `dep:name` explicit edges,
        // which some crates use directly on a same-named feature. Both
        // resolution paths (this one and the bare-token one above) must
        // reach a build-dep, not just a regular dep.
        let m = parse_manifest(
            r#"
[package]
name = "x"
version = "1.0.0"
build = "build.rs"

[build-dependencies]
vcpkg = { version = "0.2", optional = true }

[features]
vcpkg = ["dep:vcpkg"]
"#,
        )
        .unwrap();
        let plan = plan_single_crate(
            &m,
            &avail(&[("vcpkg", "0badf00d0badf00d")]),
            "1.90.0",
            None,
            &["vcpkg".to_string()],
            true,
            &opts(),
        )
        .unwrap();
        assert!(
            plan.build_script_args.iter().any(|a| a
                == "vcpkg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libvcpkg-0badf00d0badf00d.rlib"),
            "{:?}",
            plan.build_script_args
        );
    }

    #[test]
    fn token_is_compute_token_of_the_same_inputs() {
        let m = parse_manifest(
            r#"
[package]
name = "leaf"
version = "2.0.0"
"#,
        )
        .unwrap();
        let plan = plan_single_crate(&m, &avail(&[]), "1.90.0", Some("beef"), &[], true, &opts()).unwrap();
        let direct = crate::compute_token("1.90.0", "leaf", "2.0.0", Some("beef"), &[], &[]);
        assert_eq!(plan.token, direct);
    }

    #[test]
    fn build_dep_tokens_feed_the_token_tagged() {
        let with = |table: &str| {
            parse_manifest(&format!("[package]\nname = \"c\"\nversion = \"1.0.0\"\n\n[{table}]\ncc = \"1\"\n")).unwrap()
        };
        let plan = |m: &CargoManifest, tok: &str| {
            plan_single_crate(m, &avail(&[("cc", tok)]), "1.90.0", None, &[], true, &opts()).unwrap()
        };
        let build = with("build-dependencies");
        let a = plan(&build, "aaaa");
        assert_eq!(a.token, crate::compute_token("1.90.0", "c", "1.0.0", None, &[], &["build:aaaa".into()]));
        assert_ne!(a.token, plan(&build, "bbbb").token, "a rebuilt build-dep must change the token");
        assert_ne!(a.token, plan(&with("dependencies"), "aaaa").token, "moving a dep between tables must change the token");
        assert!(a.requires.is_empty(), "build-deps stay out of the rustlib requires");
    }
}
