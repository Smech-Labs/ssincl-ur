//! Single-crate build planning.
//!
//! [`crate::graph`] resolves a whole `Cargo.lock` at once -- the app-level
//! view used to derive the crate-package set and their tokens. A *crate
//! package build* is the other view: one crate compiled against its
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

use pkg_format::{Capability, ProvideAttrs};
use serde::Deserialize;

use crate::features::resolve_features;

use crate::error::Error;
use crate::plan::{CrateType, PlanOptions};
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
    /// `[package].build` -- an explicit build-script path. `None` means cargo's
    /// default (a `build.rs` at the crate root, if present). The probe combines
    /// this with a file-existence check.
    pub build_script: Option<String>,
    /// `[lib].path` -- an explicit library source root, relative to the crate
    /// dir. `None` means cargo's default (`src/lib.rs`). Resolve with
    /// `crate_root_rel`.
    pub lib_path: Option<String>,
    /// `[features]` -- feature name -> the features/deps it enables. Drives the
    /// `--cfg feature="X"` set and which optional deps link (see `features`).
    pub features: BTreeMap<String, Vec<String>>,
    /// `[target.<spec>.dependencies]` / `.build-dependencies` -- deps gated on a
    /// target triple or `cfg(...)` predicate. Unresolved as parsed; fold the
    /// matching ones into `deps`/`build_deps` with `resolve_target`.
    pub target_deps: Vec<TargetDeps>,
}

/// One `[target.<spec>]` table: its condition and the deps it contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDeps {
    /// The target spec: a triple or a `cfg(...)` expression.
    pub spec: String,
    pub deps: Vec<CargoDep>,
    pub build_deps: Vec<CargoDep>,
}

impl CargoManifest {
    /// The library source root relative to the crate dir: `[lib].path` when
    /// set, else cargo's default `src/lib.rs`.
    pub fn crate_root_rel(&self) -> &str {
        self.lib_path.as_deref().unwrap_or("src/lib.rs")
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

fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// The `--extern` value for a dependency: `<ident>=<lib_dir>/lib<ident>-<token>
/// .<ext>`, where a proc-macro links its `.so` (a host dylib) and a library
/// crate its `.rlib`.
fn dep_extern(d: &DepArtifact, lib_dir: &str) -> String {
    let ext = if d.proc_macro { "so" } else { "rlib" };
    format!("{}={}/lib{}-{}.{}", d.ident, lib_dir, d.ident, d.token, ext)
}

/// Resolve a `[dependencies]`/`[build-dependencies]` list to the staged
/// artifacts, by rustc ident. An optional dep is linked only when a resolved
/// feature enabled it (its key is in `enabled`); otherwise it is skipped --
/// linking one just because its crate is staged is wrong (e.g. cfg-if's
/// rustc-dep-of-std optionals sit in the std sysroot but no feature turns them
/// on). A dep that must link but is absent from `available` is a hard error.
/// Result is sorted by ident.
fn link_deps(
    of: &str,
    deps: &[CargoDep],
    available: &BTreeMap<String, DepArtifact>,
    enabled: &BTreeSet<String>,
) -> Result<Vec<DepArtifact>, Error> {
    let mut linked: Vec<DepArtifact> = Vec::new();
    for dep in deps {
        if dep.optional && !enabled.contains(&dep.key) {
            continue;
        }
        match available.get(&crate_ident(&dep.crate_name)) {
            Some(art) => linked.push(art.clone()),
            None => {
                return Err(Error::UnresolvedDependency {
                    of: of.to_string(),
                    dep: dep.crate_name.clone(),
                });
            }
        }
    }
    linked.sort_by(|a, b| a.ident.cmp(&b.ident));
    Ok(linked)
}

/// Plan a single crate package build.
///
/// `available` is every dependency crate staged in the sysroot (keyed by crate
/// name -> token). `requested` is the recipe's explicit feature selection and
/// `default_features` seeds the crate's `default` feature; together they expand
/// (via `resolve_features`) over the manifest's `[features]` into the enabled
/// feature set. `source_checksum` is the pinned `.crate` sha256, folded into
/// the token.
///
/// A `Cargo.toml` dependency is linked when it is non-optional, or when a
/// resolved feature enabled it. A dependency that must link but is absent from
/// `available` is a hard error -- its `rustlib` package was not staged.
pub fn plan_single_crate(
    manifest: &CargoManifest,
    available: &BTreeMap<String, DepArtifact>,
    rustc_version: &str,
    source_checksum: Option<&str>,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
) -> Result<SingleCratePlan, Error> {
    // Expand the feature selection to its closure: the `--cfg feature="X"` set
    // and which optional deps that turns on.
    let optional_deps: BTreeSet<String> =
        manifest.deps.iter().filter(|d| d.optional).map(|d| d.key.clone()).collect();
    let resolved = resolve_features(&manifest.features, &optional_deps, requested, default_features);
    let features = &resolved.features;

    // Resolve the crate's dependencies and (separately) the build script's
    // dependencies to staged artifacts by rustc ident. Feature-enabled optional
    // deps link; build-deps do not participate in the crate's feature set.
    let linked = link_deps(&manifest.name, &manifest.deps, available, &resolved.enabled_deps)?;
    let build_linked =
        link_deps(&manifest.name, &manifest.build_deps, available, &BTreeSet::new())?;

    let dep_tokens: Vec<String> = linked.iter().map(|d| d.token.clone()).collect();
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
    let mut feats = features.to_vec();
    feats.sort();
    for f in &feats {
        args.push("--cfg".into());
        args.push(format!("feature=\"{f}\""));
    }
    for d in &linked {
        args.push("--extern".into());
        args.push(dep_extern(d, &opts.lib_dir));
    }

    let self_ident = crate_ident(&manifest.name);
    let lib_stem = format!("lib{self_ident}-{token}");
    let provide = (
        Capability::rustlib(&self_ident),
        ProvideAttrs { abi: Some(token.clone()) },
    );
    let requires: Vec<(Capability, String)> = linked
        .iter()
        .map(|d| (Capability::rustlib(&d.ident), d.token.clone()))
        .collect();

    // Args to compile the crate's own test harness (`rustc --test`), used by
    // the check phase. `--test` produces a runnable test executable, so it
    // takes NO --crate-type / --emit / -C metadata; it keeps the same
    // edition, dep links, and features as the build.
    let mut test_args: Vec<String> = vec!["--test".into(), "--crate-name".into(), self_ident.clone()];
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
    for f in &feats {
        test_args.push("--cfg".into());
        test_args.push(format!("feature=\"{f}\""));
    }
    for d in &linked {
        test_args.push("--extern".into());
        test_args.push(dep_extern(d, &opts.lib_dir));
    }

    // Args to compile the crate's `build.rs` (when it has one). A build script
    // is a plain host binary; it links its own `[build-dependencies]` via
    // --extern (e.g. num-traits' build.rs links autocfg). It carries NO
    // -C metadata / --emit / --crate-type beyond the probe's `--crate-name
    // build_script_build`; the probe adds those. This is only the dep-linkage
    // (-L + --extern per build-dep), empty when the script has no build-deps.
    let mut build_script_args: Vec<String> = Vec::new();
    if !build_linked.is_empty() {
        build_script_args.push("-L".into());
        build_script_args.push(format!("dependency={}", opts.lib_dir));
        for d in &build_linked {
            build_script_args.push("--extern".into());
            build_script_args.push(dep_extern(d, &opts.lib_dir));
        }
    }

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

/// The plan for building a Rust *binary* crate package -- a urlinux tool at the
/// top of a crate graph (docs/design/rust-packaging.md). Unlike a library, it
/// emits an executable (no `.rlib`, no `rustlib:` provide, no ABI token to
/// share), installed to `/usr/bin`; its `rustlib:` requires are recorded as
/// build-provenance only (WS1: the install resolver skips them -- the binary is
/// statically linked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinCratePlan {
    /// The output binary's basename (the package name, e.g. `ca-trust`).
    pub bin_name: String,
    /// The rustc argument vector, minus `-o <path>` and the source path the
    /// executor supplies.
    pub args: Vec<String>,
    /// Dep-link args for a `build.rs`, as in `SingleCratePlan`.
    pub build_script_args: Vec<String>,
    /// `rustlib:<dep>` build-provenance requires, each at the dep's exact token.
    pub requires: Vec<(Capability, String)>,
}

/// Plan a binary crate package build. Resolves features and links dependency
/// crates exactly like [`plan_single_crate`], but emits a `--crate-type bin`
/// invocation (no `--emit`/`-C metadata`) and no provide.
pub fn plan_bin_crate(
    manifest: &CargoManifest,
    available: &BTreeMap<String, DepArtifact>,
    requested: &[String],
    default_features: bool,
    opts: &PlanOptions,
) -> Result<BinCratePlan, Error> {
    let optional_deps: BTreeSet<String> =
        manifest.deps.iter().filter(|d| d.optional).map(|d| d.key.clone()).collect();
    let resolved = resolve_features(&manifest.features, &optional_deps, requested, default_features);
    let linked = link_deps(&manifest.name, &manifest.deps, available, &resolved.enabled_deps)?;
    let build_linked =
        link_deps(&manifest.name, &manifest.build_deps, available, &BTreeSet::new())?;

    let mut args: Vec<String> = vec![
        "--crate-name".into(),
        crate_ident(&manifest.name),
        "--crate-type".into(),
        "bin".into(),
        "--cap-lints".into(),
        "allow".into(),
    ];
    if let Some(edition) = &manifest.edition {
        args.push("--edition".into());
        args.push(edition.clone());
    }
    args.push("--remap-path-prefix".into());
    args.push(opts.remap_prefix.clone());
    args.push("-L".into());
    args.push(format!("dependency={}", opts.lib_dir));
    let mut feats = resolved.features.clone();
    feats.sort();
    for f in &feats {
        args.push("--cfg".into());
        args.push(format!("feature=\"{f}\""));
    }
    for d in &linked {
        args.push("--extern".into());
        args.push(dep_extern(d, &opts.lib_dir));
    }

    let mut build_script_args: Vec<String> = Vec::new();
    if !build_linked.is_empty() {
        build_script_args.push("-L".into());
        build_script_args.push(format!("dependency={}", opts.lib_dir));
        for d in &build_linked {
            build_script_args.push("--extern".into());
            build_script_args.push(dep_extern(d, &opts.lib_dir));
        }
    }

    let requires: Vec<(Capability, String)> = linked
        .iter()
        .map(|d| (Capability::rustlib(&d.ident), d.token.clone()))
        .collect();

    Ok(BinCratePlan { bin_name: manifest.name.clone(), args, build_script_args, requires })
}

/// Parse the planner-relevant subset of a `Cargo.toml`.
pub fn parse_manifest(text: &str) -> Result<CargoManifest, Error> {
    #[derive(Deserialize)]
    struct Raw {
        package: RawPackage,
        #[serde(default)]
        dependencies: BTreeMap<String, RawDep>,
        #[serde(default, rename = "build-dependencies")]
        build_dependencies: BTreeMap<String, RawDep>,
        #[serde(default)]
        lib: Option<RawLib>,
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
    }
    #[derive(Deserialize)]
    struct RawPackage {
        name: String,
        version: String,
        #[serde(default)]
        edition: Option<String>,
        #[serde(default)]
        build: Option<BuildField>,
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
        },
    }

    fn to_deps(raw: BTreeMap<String, RawDep>) -> Vec<CargoDep> {
        raw.into_iter()
            .map(|(key, d)| match d {
                RawDep::Version(_) => {
                    CargoDep { crate_name: key.clone(), key, optional: false }
                }
                RawDep::Table { package, optional } => CargoDep {
                    crate_name: package.unwrap_or_else(|| key.clone()),
                    key,
                    optional,
                },
            })
            .collect()
    }

    let raw: Raw = toml::from_str(text).map_err(|e| Error::Parse(e.to_string()))?;
    let deps = to_deps(raw.dependencies);
    let build_deps = to_deps(raw.build_dependencies);
    let target_deps: Vec<TargetDeps> = raw
        .target
        .into_iter()
        .map(|(spec, t)| TargetDeps {
            spec,
            deps: to_deps(t.dependencies),
            build_deps: to_deps(t.build_dependencies),
        })
        .collect();
    let build_script = match raw.package.build {
        Some(BuildField::Path(p)) => Some(p),
        // `build = false` disables the script; a bare bool is not a path.
        Some(BuildField::Disabled(_)) | None => None,
    };
    Ok(CargoManifest {
        name: raw.package.name,
        version: raw.package.version,
        edition: raw.package.edition,
        proc_macro: raw.lib.as_ref().map(|l| l.proc_macro).unwrap_or(false),
        deps,
        build_deps,
        build_script,
        lib_path: raw.lib.and_then(|l| l.path),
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

    /// Build an availability map of library crates (`.rlib`), keyed by ident.
    fn avail(pairs: &[(&str, &str)]) -> BTreeMap<String, DepArtifact> {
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
            .collect()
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
        let plan = plan_single_crate(&m, &available, "1.90.0", None, &[], true, &opts()).unwrap();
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
        assert_eq!(plan.bin_name, "my-tool");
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
        assert!(matches!(err, Error::UnresolvedDependency { .. }), "got: {err:?}");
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
        assert!(matches!(err, Error::UnresolvedDependency { .. }), "got: {err:?}");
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
    fn token_matches_the_graph_planner_for_the_same_inputs() {
        // A single-crate plan and the whole-graph resolver must agree on a
        // crate's token given identical inputs (same rustc, name, version,
        // checksum, features, dep tokens) -- both call compute_token.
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
}
