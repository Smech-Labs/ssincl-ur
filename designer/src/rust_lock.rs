//! WS7 rust-lock closure planner: translate a Rust app's resolved dependency
//! graph into the ordered set of `rust-<crate>` library packages plus the app's
//! own binary, ready to generate recipes and dispatch.
//!
//! The resolver is `cargo metadata --filter-platform <triple>` run on the app
//! at plan time (outside the hermetic build). Cargo does the cross-crate
//! feature unification and target-platform filtering for us: each dependency
//! node's `features` is the set unified across every consumer, and its `deps`
//! are already `[target.'cfg']`-filtered -- so `rust-linux-raw-sys` is planned
//! with exactly the `general`/`errno`/`ioctl`/... features rustix asked for,
//! dissolving the manual feature-qualification that Model R would otherwise
//! need (see docs/design/rust-packaging.md). The `.crate` checksums come from
//! `Cargo.lock` (cargo metadata does not carry them).
//!
//! This module is the pure translation core: `plan_from_metadata` maps parsed
//! cargo output onto [`CratePkgPlan`]s. The cargo invocation and recipe
//! generation / dispatch are thin layers on top.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::closure::{SubmitOutcome, submit_candidate_into_closure};
use crate::config::RegistrySet;
use crate::error::Error;
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::rows::NewClosure;

/// One planned crate package derived from the resolved graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CratePkgPlan {
    /// Recipe/package name: `rust-<crate>` for a dependency library/proc-macro
    /// and for a rustlib-only root (which ships a `rustlib` subpackage and no
    /// `bin`, so it must carry the `rust-` prefix like any other crate library --
    /// see docs/design/rust-packaging.md). Only a *binary* root keeps its bare
    /// crate name.
    pub package_name: String,
    /// The real crate name (`Cargo.toml [package].name`) -- the identity that
    /// rides in the `rustlib:` capability, the `.rlib` filename, and `--extern`.
    pub crate_name: String,
    pub version: String,
    /// crates.io `.crate` sha256 (from `Cargo.lock`); empty for the root app,
    /// whose source is whatever the recipe author points at.
    pub sha256: String,
    /// The operator-provided root of the plan (the app being packaged). Its
    /// source is the operator's `(url, sha256)`, not a crates.io `.crate`, and
    /// it wins the rustcrate probe over any in-tree build system it ships. The
    /// naming heuristic (`rust-` prefix) can no longer identify it, since a
    /// rustlib-only root is also `rust-`-prefixed.
    pub is_root: bool,
    pub is_bin: bool,
    pub is_proc_macro: bool,
    /// True for a dependency crate whose Cargo.toml declares BOTH a `[lib]` and
    /// a `[[bin]]` (e.g. weezl, phf_generator): the rustcrate probe's
    /// `produces_binary` auto-detection would pick the bin, but we want the
    /// library half, so the recipe carries `[rust] crate_type = "lib"` to force
    /// it. See docs/design/rust-packaging.md.
    pub crate_type_lib: bool,
    /// The unified active feature set cargo resolved for this crate, emitted as
    /// `[rust] features` (with `default_features = false`, since the set is
    /// already the full closure).
    pub features: Vec<String>,
    /// `host_only` package names (`rust-<dep>`) -- the normal + build deps,
    /// dev-deps excluded.
    pub host_only: Vec<String>,
    /// `pkgconfig:<module>` build-deps derived from the crate's
    /// `[package.metadata.system-deps]` -- the native pkg-config modules a
    /// dynamic `-sys` crate's build.rs queries. Emitted into `[build_deps]
    /// needed`; the dispatcher's SysBuild pass stages the `.pc` chain from
    /// them. Empty for a crate with no system-deps metadata.
    pub pkgconfig: Vec<String>,
    /// Per-dependency `--extern` name overrides: `<dep package ident> -> <import
    /// ident>`, emitted only when a dependency's crate (lib) name differs from
    /// its package name (e.g. package `new_debug_unreachable` whose `[lib] name`
    /// is `debug_unreachable`, so a consumer's source does `extern crate
    /// debug_unreachable`). Sourced from cargo metadata's authoritative
    /// `resolve.nodes[].deps[].name` (the renamed/lib target name). Carried as
    /// `[rust] dep_externs` so the build engine passes `--extern
    /// debug_unreachable=lib<pkg-ident>-<token>.rlib`.
    pub dep_externs: BTreeMap<String, String>,
    /// One-line end-user description (cargo `description`), empty if absent.
    pub description: String,
    /// Project homepage (cargo `homepage`, else `repository`), empty if absent.
    pub homepage: String,
    /// SPDX license expression (cargo `license`), empty if absent.
    pub license: String,
}

/// The planned crate-package set for one app, in topo order (dependencies
/// before dependents; the root binary last).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustLockPlan {
    pub packages: Vec<CratePkgPlan>,
}

impl RustLockPlan {
    /// The operator-provided root of the plan, if any.
    pub fn root(&self) -> Option<&CratePkgPlan> {
        self.packages.iter().find(|p| p.is_root)
    }
}

// -- cargo metadata JSON (format-version 1), the subset we consume -----------

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<PkgMeta>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct PkgMeta {
    name: String,
    version: String,
    id: String,
    /// `registry+<url>` for a published crate, `git+<url>` for a git dep, and
    /// `null` for a path/workspace member (the root app).
    source: Option<String>,
    targets: Vec<Target>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    license: Option<String>,
    /// `[package.metadata]` as raw JSON. We consume only `system-deps`, to
    /// derive the `pkgconfig:<module>` build-deps a dynamic `-sys` crate needs.
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
    #[allow(dead_code)]
    name: String,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
    root: Option<String>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    features: Vec<String>,
    deps: Vec<NodeDep>,
}

#[derive(Deserialize)]
struct NodeDep {
    pkg: String,
    /// The import ident cargo resolved for this edge: the dependency's crate
    /// (lib) target name, or the `package =` rename. This is exactly the
    /// `--extern` name a consumer's source references; it differs from the
    /// package name for crates whose `[lib] name` is distinct (e.g. package
    /// `new_debug_unreachable`, lib `debug_unreachable`).
    name: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Deserialize)]
struct DepKind {
    /// `null` for a normal dependency, `"build"` for a build-dependency,
    /// `"dev"` for a dev-dependency.
    kind: Option<String>,
}

/// rustc's crate identifier: hyphens become underscores (mirrors
/// autobuilder-crate's `crate_ident`, kept local so designer takes no
/// build-engine dep).
fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Extract `pkgconfig:<module>` build-deps from a crate's cargo-metadata
/// `metadata` table (`[package.metadata.system-deps]`). The dispatcher's
/// SysBuild pass resolves these to the `.pc`-shipping `-devel` provider; the
/// dispatcher cannot derive them itself (the source is not unpacked when the
/// buildroot is assembled), so this is where the module names enter the recipe.
/// Returns sorted, deduped `pkgconfig:<module>`; empty when the crate ships no
/// system-deps metadata (every non-`-sys` crate).
fn pkgconfig_deps_from_metadata(metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut modules: BTreeSet<String> = BTreeSet::new();
    if let Some(sd) = metadata.as_ref().and_then(|m| m.get("system-deps")) {
        collect_system_deps_modules(sd, &mut modules);
    }
    modules.into_iter().map(|m| format!("pkgconfig:{m}")).collect()
}

/// pkg-config modules for crates that probe with the `pkg-config` crate
/// directly (`pkg_config::Config::probe(...)` in their build script) instead of
/// declaring `[package.metadata.system-deps]`. rust_plan reads metadata, not
/// build.rs, so it cannot derive these -- the module is listed here by crate
/// name. Empty for every crate not in the table (nearly all of them).
fn pkgconfig_override(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        "yeslogic-fontconfig-sys" => &["fontconfig"],
        _ => &[],
    }
}

/// The `pkgconfig:<module>` build-deps for a crate: its
/// `[package.metadata.system-deps]` modules plus any [`pkgconfig_override`] for
/// a direct `pkg-config` user. Sorted + deduped; empty for a crate that is
/// neither a system-deps `-sys` crate nor in the override table.
fn pkgconfig_deps_for(crate_name: &str, metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut deps: BTreeSet<String> =
        pkgconfig_deps_from_metadata(metadata).into_iter().collect();
    for m in pkgconfig_override(crate_name) {
        deps.insert(format!("pkgconfig:{m}"));
    }
    deps.into_iter().collect()
}

/// Walk a `system-deps` JSON table collecting pkg-config module names. An entry
/// is either a version string (`glib_2_0 = "2.64"` -> module = the key,
/// system-deps' own default) or a table: a table carrying an explicit `name`
/// gives that module; a table with a `version`/`feature`/`optional` scalar but
/// no `name` is a keyed entry (module = the key); any other table is a
/// `cfg(...)`/feature group whose values are recursed. Feature/cfg-gated
/// modules are collected too -- an unused `.pc` staged into the sysroot is
/// harmless, a missing one breaks build.rs's pkg-config query.
fn collect_system_deps_modules(node: &serde_json::Value, out: &mut BTreeSet<String>) {
    let Some(obj) = node.as_object() else { return };
    for (key, val) in obj {
        match val {
            serde_json::Value::String(_) => {
                out.insert(key.clone());
            }
            serde_json::Value::Object(fields) => {
                if let Some(name) = fields.get("name").and_then(|n| n.as_str()) {
                    out.insert(name.to_string());
                } else if fields.contains_key("version")
                    || fields.contains_key("feature")
                    || fields.contains_key("optional")
                {
                    out.insert(key.clone());
                } else {
                    collect_system_deps_modules(val, out);
                }
            }
            _ => {}
        }
    }
}

/// Reduce a cargo metadata string field to a single line of printable ASCII, as
/// pkg-meta requires (a crate `description` is often multi-line -- that `\n`
/// breaks the meta parser when a consumer reads the dependency's manifest during
/// sysroot assembly). Whitespace runs collapse to one space, non-printable and
/// non-ASCII bytes are dropped, and the result is trimmed.
fn sanitize_meta(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else if ch.is_ascii_graphic() {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim_end().to_string()
}

/// Normalize a cargo `license` string to a valid SPDX expression. cargo still
/// accepts the deprecated slash form (`MIT/Apache-2.0`) which is NOT valid SPDX
/// and is rejected by the pkg-meta parser when a consumer reads the manifest --
/// rewrite `/` (a disjunction separator in the old syntax) to ` OR `.
fn normalize_license(s: &str) -> String {
    let s = sanitize_meta(s);
    if s.contains('/') {
        s.split('/').map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" OR ")
    } else {
        s
    }
}

/// A dep edge is build-relevant when any of its kinds is normal or build; a
/// purely dev edge (`criterion`, `trybuild`) is not linked and is excluded.
fn is_build_relevant(dep: &NodeDep) -> bool {
    dep.dep_kinds.iter().any(|k| matches!(k.kind.as_deref(), None | Some("build")))
}

/// Map a resolved cargo graph onto the crate-package plan. `checksums` is keyed
/// `"<name> <version>"` (as `Cargo.lock` records them). Non-root dependencies
/// must be registry crates -- a `git+`/`path` dep is a hard error (the same v0
/// boundary the build engine draws).
pub fn plan_from_metadata(
    metadata_json: &str,
    checksums: &BTreeMap<String, String>,
) -> Result<RustLockPlan, Error> {
    let md: Metadata = serde_json::from_str(metadata_json)
        .map_err(|e| Error::RustLock(format!("parse cargo metadata: {e}")))?;

    let by_id: BTreeMap<&str, &PkgMeta> = md.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let node_by_id: BTreeMap<&str, &Node> =
        md.resolve.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let root = md
        .resolve
        .root
        .as_deref()
        .ok_or_else(|| Error::RustLock("no root package (a virtual workspace is not supported in v0)".into()))?;

    // The runtime + build closure: everything reachable from the root over
    // normal/build edges. Dev-deps drop out (they are never in the graph edge
    // we follow), so the whole criterion/trybuild/serde test subtree is gone.
    let mut closure: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(id) = stack.pop() {
        if !closure.insert(id.clone()) {
            continue;
        }
        if let Some(node) = node_by_id.get(id.as_str()) {
            for d in &node.deps {
                if is_build_relevant(d) {
                    stack.push(d.pkg.clone());
                }
            }
        }
    }

    let mut packages: Vec<CratePkgPlan> = Vec::new();
    for id in &closure {
        let pkg = by_id
            .get(id.as_str())
            .ok_or_else(|| Error::RustLock(format!("package {id:?} in resolve graph but not in packages")))?;
        let is_root = id == root;
        let registry = pkg.source.as_deref().map(|s| s.starts_with("registry+")).unwrap_or(false);
        if !is_root && !registry {
            return Err(Error::RustLock(format!(
                "dependency {} {} is not a registry crate (source {:?}); git+/path deps are not supported in v0",
                pkg.name, pkg.version, pkg.source
            )));
        }

        let is_proc_macro = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "proc-macro"));
        let has_lib = pkg.targets.iter().any(|t| {
            t.kind
                .iter()
                .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro" | "cdylib" | "staticlib"))
        });
        let has_bin = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        // A dependency crate is a rustlib library whenever it has a lib target,
        // even if it also ships a bin (weezl, phf_generator): building the bin
        // fails ("couldn't read src/main.rs") and yields no rustlib. Only a
        // pure-bin crate (or the root tool) is a bin. The root keeps its own
        // bin routing (a urlinux tool at the top of the graph).
        let is_bin = if is_root { has_bin } else { has_bin && !has_lib };
        // For a lib+bin dependency, force the probe's lib routing.
        let crate_type_lib = !is_root && has_lib && has_bin && !is_proc_macro;
        // Only a binary root keeps its bare crate name; a rustlib-only root
        // ships a `rustlib` subpackage and no `bin`, so it takes the `rust-`
        // prefix like any dependency library (docs/design/rust-packaging.md).
        let package_name = if is_root && is_bin {
            pkg.name.clone()
        } else {
            format!("rust-{}", pkg.name)
        };

        let node = node_by_id.get(id.as_str());
        let mut features = node.map(|n| n.features.clone()).unwrap_or_default();
        features.sort();

        let mut host_only: Vec<String> = Vec::new();
        let mut dep_externs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(node) = node {
            for d in &node.deps {
                if !is_build_relevant(d) {
                    continue;
                }
                if let Some(dep_pkg) = by_id.get(d.pkg.as_str()) {
                    host_only.push(format!("rust-{}", dep_pkg.name));
                    // cargo's `--extern` name for a dependency is its crate
                    // (lib) target name, which differs from the package name
                    // when the package sets a distinct `[lib] name` (or the
                    // consumer renames via `package =`). Record the override
                    // only when it actually differs; the build engine defaults
                    // to the package ident otherwise.
                    let pkg_ident = crate_ident(&dep_pkg.name);
                    let import_ident = crate_ident(&d.name);
                    if !import_ident.is_empty() && import_ident != pkg_ident {
                        dep_externs.insert(pkg_ident, import_ident);
                    }
                }
            }
        }
        host_only.sort();
        host_only.dedup();

        let sha256 = if is_root {
            String::new()
        } else {
            checksums
                .get(&format!("{} {}", pkg.name, pkg.version))
                .cloned()
                .ok_or_else(|| Error::RustLock(format!("no checksum for {} {} in Cargo.lock", pkg.name, pkg.version)))?
        };

        packages.push(CratePkgPlan {
            package_name,
            crate_name: pkg.name.clone(),
            version: pkg.version.clone(),
            sha256,
            is_root,
            is_bin,
            is_proc_macro,
            crate_type_lib,
            features,
            host_only,
            dep_externs,
            pkgconfig: pkgconfig_deps_for(&pkg.name, &pkg.metadata),
            description: sanitize_meta(pkg.description.as_deref().unwrap_or_default()),
            homepage: sanitize_meta(
                pkg.homepage.as_deref().or(pkg.repository.as_deref()).unwrap_or_default(),
            ),
            license: normalize_license(pkg.license.as_deref().unwrap_or_default()),
        });
    }

    // Topo order (dependencies first) using designer's own ranker over the
    // package-name graph; the root binary, depending on everything, ranks last.
    let names: BTreeSet<String> = packages.iter().map(|p| p.package_name.clone()).collect();
    let host_only_of: BTreeMap<String, Vec<String>> =
        packages.iter().map(|p| (p.package_name.clone(), p.host_only.clone())).collect();
    let topo = crate::closure::topo_plan(&names, &|n| host_only_of.get(n).cloned().unwrap_or_default());
    packages.sort_by_key(|p| {
        (*topo.ranks.get(&p.package_name).unwrap_or(&i64::MAX), p.package_name.clone())
    });

    Ok(RustLockPlan { packages })
}

/// Extract crate `.crate` sha256s from a `Cargo.lock`, keyed `"<name> <version>"`.
/// Entries without a checksum (the root/path members) are skipped.
pub fn parse_lock_checksums(lock_text: &str) -> Result<BTreeMap<String, String>, Error> {
    let doc: toml::Value =
        toml::from_str(lock_text).map_err(|e| Error::RustLock(format!("parse Cargo.lock: {e}")))?;
    let mut out = BTreeMap::new();
    if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
        for p in pkgs {
            let (Some(name), Some(version), Some(sum)) = (
                p.get("name").and_then(|v| v.as_str()),
                p.get("version").and_then(|v| v.as_str()),
                p.get("checksum").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            out.insert(format!("{name} {version}"), sum.to_string());
        }
    }
    Ok(out)
}

/// Render a crate-package `recipe.toml` (as a typed toml document -- no string
/// templating, matching `recipe_gen::write_stub`) for one plan entry. Emits the
/// source, `host_only` edges, and `[rust] default_features = false` + the
/// unified feature set; a binary and the operator-provided root additionally
/// get `[probes] preferred = "rustcrate"` (the Model R opt-in). `source_override`
/// supplies the root's operator-provided `(url, sha256)` and marks it as the
/// root; `None` synthesizes the crates.io `.crate` source from the crate
/// name/version + the lockfile sha.
pub fn render_recipe(plan: &CratePkgPlan, source_override: Option<(&str, &str)>, release: u32) -> toml::Value {
    let s = |v: &str| toml::Value::String(v.to_string());
    let arr = |xs: &[String]| toml::Value::Array(xs.iter().map(|x| s(x)).collect());

    let mut recipe = toml::value::Table::new();
    recipe.insert("name".into(), s(&plan.package_name));
    recipe.insert("version".into(), s(&plan.version));
    recipe.insert("release".into(), toml::Value::Integer(release as i64));
    if !plan.description.is_empty() {
        recipe.insert("description".into(), s(&plan.description));
    }
    if !plan.homepage.is_empty() {
        recipe.insert("homepage".into(), s(&plan.homepage));
    }
    if !plan.license.is_empty() {
        recipe.insert("license_hint".into(), s(&plan.license));
    }

    let (url, sha) = match source_override {
        Some((u, h)) => (u.to_string(), h.to_string()),
        None => (
            format!(
                "https://static.crates.io/crates/{c}/{c}-{v}.crate",
                c = plan.crate_name,
                v = plan.version
            ),
            plan.sha256.clone(),
        ),
    };
    let mut source = toml::value::Table::new();
    source.insert("name".into(), s("main"));
    source.insert("url".into(), s(&url));
    source.insert("sha256".into(), s(&sha));
    source.insert("unpack_to".into(), s("."));

    let mut build_deps = toml::value::Table::new();
    // pkgconfig:<module> capability deps for a dynamic -sys crate; the
    // dispatcher's SysBuild pass stages their .pc chain. Empty for every
    // non-sys crate, so `needed` stays `[]` in the common case.
    build_deps.insert("needed".into(), arr(&plan.pkgconfig));
    build_deps.insert("host_only".into(), arr(&plan.host_only));

    let mut rust = toml::value::Table::new();
    rust.insert("default_features".into(), toml::Value::Boolean(false));
    rust.insert("features".into(), arr(&plan.features));
    if plan.crate_type_lib {
        rust.insert("crate_type".into(), s("lib"));
    }
    if !plan.dep_externs.is_empty() {
        let mut externs = toml::value::Table::new();
        for (pkg_ident, import_ident) in &plan.dep_externs {
            externs.insert(pkg_ident.clone(), s(import_ident));
        }
        rust.insert("dep_externs".into(), toml::Value::Table(externs));
    }

    let mut doc = toml::value::Table::new();
    doc.insert("recipe".into(), toml::Value::Table(recipe));
    doc.insert("source".into(), toml::Value::Array(vec![toml::Value::Table(source)]));
    doc.insert("build_deps".into(), toml::Value::Table(build_deps));
    doc.insert("rust".into(), toml::Value::Table(rust));
    // Force the rustcrate probe for a binary and for the operator-provided
    // root. A `-sys`/lib dependency ships only crate source, so rustcrate is
    // the sole applicant and needs no hint; but the root is a full upstream
    // tree (librsvg ships meson.build, others carry CMakeLists/configure) whose
    // in-tree build system would otherwise outrank rustcrate on precedence and
    // build the wrong artifact. `source_override.is_some()` marks the root.
    if plan.is_bin || source_override.is_some() {
        let mut probes = toml::value::Table::new();
        probes.insert("preferred".into(), s("rustcrate"));
        doc.insert("probes".into(), toml::Value::Table(probes));
    }
    toml::Value::Table(doc)
}

/// Resolve a Rust app directory into a crate-package plan: run `cargo metadata
/// --filter-platform <triple>` in `app_dir` (at plan time, outside the hermetic
/// build) and read its `Cargo.lock` for the `.crate` checksums. Requires cargo
/// on `PATH`, a `Cargo.lock` in `app_dir`, and network/registry access the
/// first time (cargo caches thereafter). `--locked` forbids cargo from editing
/// the lock.
pub fn plan_app(app_dir: &Path, triple: &str) -> Result<RustLockPlan, Error> {
    let out = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--filter-platform", triple, "--locked"])
        .current_dir(app_dir)
        .output()
        .map_err(|e| Error::RustLock(format!("run cargo metadata: {e}")))?;
    if !out.status.success() {
        return Err(Error::RustLock(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let json = String::from_utf8(out.stdout)
        .map_err(|e| Error::RustLock(format!("cargo metadata output not utf-8: {e}")))?;
    let lock = std::fs::read_to_string(app_dir.join("Cargo.lock"))
        .map_err(|e| Error::RustLock(format!("read {}/Cargo.lock: {e}", app_dir.display())))?;
    let checksums = parse_lock_checksums(&lock)?;
    plan_from_metadata(&json, &checksums)
}

/// One recipe written out ready to submit, in topo order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCandidate {
    /// Package/recipe name (`rust-<crate>` or the app's bare name).
    pub name: String,
    /// External directory holding the rendered `recipe.toml`.
    pub dir: PathBuf,
    pub is_bin: bool,
}

/// Render every plan entry to `staging_dir/<name>/recipe.toml` (canonicalized
/// via `recipe_fmt::format_recipe`), in topo order. The root binary is written
/// only when `app_source` supplies its `(url, sha256)`; a dependency library
/// synthesizes its crates.io source. Returns the ordered candidate list.
pub fn write_plan_recipes(
    plan: &RustLockPlan,
    staging_dir: &Path,
    app_source: Option<(&str, &str)>,
    release: u32,
) -> Result<Vec<PlannedCandidate>, Error> {
    let mut out = Vec::new();
    for entry in &plan.packages {
        let source_override = if entry.is_root {
            match app_source {
                Some(src) => Some(src),
                // No source for the root app -> skip it (deps still planned).
                None => continue,
            }
        } else {
            None
        };
        let doc = render_recipe(entry, source_override, release);
        let raw = toml::to_string(&doc)
            .map_err(|e| Error::RustLock(format!("serialize {} recipe: {e}", entry.package_name)))?;
        let canonical = crate::recipe_fmt::format_recipe(&raw)?;

        let dir = staging_dir.join(&entry.package_name);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("recipe.toml"), canonical.as_bytes())?;
        out.push(PlannedCandidate {
            name: entry.package_name.clone(),
            dir,
            is_bin: entry.is_bin,
        });
    }
    Ok(out)
}

/// Plan a Rust app into a closure: ensure the closure exists (created PAUSED and
/// pinned to `registry` if absent -- the mass-import flow, so the runner sees no
/// target until every one is filed and it is resumed), then render every crate
/// recipe to `staging_dir` and file it into the closure in topo order. Returns
/// the per-package submit outcomes. The caller resumes the closure once this
/// returns. Dependency libraries are always filed; the root binary is filed
/// only when `app_source` is given.
#[allow(clippy::too_many_arguments)]
pub fn submit_plan(
    dirs: &DataDirs,
    journal: &Journal,
    registry_set: &RegistrySet,
    plan: &RustLockPlan,
    closure_name: &str,
    registry: &str,
    staging_dir: &Path,
    app_source: Option<(&str, &str)>,
    release: u32,
    upstream: &str,
    attribution: &crate::model::Attribution,
) -> Result<Vec<SubmitOutcome>, Error> {
    if journal.closure_by_name(closure_name)?.is_none() {
        journal.insert_closure_with_state(
            &NewClosure { name: closure_name.to_string(), spec_path: String::new() },
            crate::model::ClosureState::Paused,
            Some("rust-lock closure planner"),
            Some(registry),
        )?;
    }

    let candidates = write_plan_recipes(plan, staging_dir, app_source, release)?;
    // Every crate in the lock is here because the root app pulls it in.
    // The root binary itself keeps the caller's attribution -- it is the
    // thing that was actually bumped.
    let root = candidates.iter().find(|c| c.is_bin).map(|c| c.name.clone());
    let dep_attribution = match &root {
        Some(r) => crate::model::Attribution::new(crate::model::Origin::Converger, format!("of {r}")),
        None => crate::model::Attribution::of(crate::model::Origin::Converger),
    };
    let mut outcomes = Vec::new();
    for c in &candidates {
        let outcome = submit_candidate_into_closure(
            dirs,
            journal,
            closure_name,
            &c.name,
            &c.dir,
            upstream,
            if c.is_bin { attribution } else { &dep_attribution },
            Some(registry_set),
        )?;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A mini app `myapp` (bin) -> sha2 (lib) -> cfg-if (lib); sha2 also pulls
    // the proc-macro `derive_thing`; a dev-dep `criterion` must NOT appear.
    // Features on cfg-if are the unified set cargo resolved.
    const META: &str = r#"{
      "packages": [
        {"name":"myapp","version":"1.0.0","id":"myapp 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"myapp"}]},
        {"name":"sha2","version":"0.10.9","id":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "description":"SHA-2 hash functions","homepage":"https://github.com/RustCrypto/hashes","license":"MIT OR Apache-2.0",
         "targets":[{"kind":["lib"],"name":"sha2"}]},
        {"name":"cfg-if","version":"1.0.4","id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"cfg_if"}]},
        {"name":"derive_thing","version":"0.1.0","id":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["proc-macro"],"name":"derive_thing"}]},
        {"name":"criterion","version":"0.5.0","id":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"criterion"}]}
      ],
      "resolve": {
        "root": "myapp 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"myapp 1.0.0 (path+file:///x)","features":[],
           "deps":[
             {"name":"sha2","pkg":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]},
             {"name":"criterion","pkg":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":"dev"}]}
           ]},
          {"id":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","features":["std"],
           "deps":[
             {"name":"cfg_if","pkg":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]},
             {"name":"derive_thing","pkg":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}
           ]},
          {"id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","features":["alloc","default"],"deps":[]},
          {"id":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]},
          {"id":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn sums() -> BTreeMap<String, String> {
        [
            ("sha2 0.10.9", "aaaa"),
            ("cfg-if 1.0.4", "bbbb"),
            ("derive_thing 0.1.0", "cccc"),
            ("criterion 0.5.0", "dddd"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    // A root `tool` (bin) -> `wrap` (a crate with BOTH a lib and a bin target,
    // like weezl/phf_generator) -> package `new_debug_unreachable` whose crate
    // (lib) name is `debug_unreachable` (so a consumer's source references
    // `debug_unreachable`, cargo's `resolve` dep `name`).
    const META2: &str = r#"{
      "packages": [
        {"name":"tool","version":"1.0.0","id":"tool 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"tool"}]},
        {"name":"wrap","version":"0.2.0","id":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"wrap"},{"kind":["bin"],"name":"wrap"}]},
        {"name":"new_debug_unreachable","version":"1.0.6","id":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"debug_unreachable"}]}
      ],
      "resolve": {
        "root": "tool 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"tool 1.0.0 (path+file:///x)","features":[],
           "deps":[{"name":"wrap","pkg":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
          {"id":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],
           "deps":[{"name":"debug_unreachable","pkg":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
          {"id":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn sums2() -> BTreeMap<String, String> {
        [("wrap 0.2.0", "eeee"), ("new_debug_unreachable 1.0.6", "ffff")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn lib_plus_bin_dependency_builds_as_library_not_bin() {
        let plan = plan_from_metadata(META2, &sums2()).unwrap();
        let wrap = plan.packages.iter().find(|p| p.package_name == "rust-wrap").unwrap();
        // A dep with both lib+bin targets is a rustlib library, not a bin.
        assert!(!wrap.is_bin, "lib+bin dependency must not plan as a bin");
        assert!(wrap.crate_type_lib, "lib+bin dependency must force crate_type=lib");
        // The root tool (bin only) is still a bin.
        assert!(plan.root().unwrap().is_bin);

        // render_recipe emits the forcing knob.
        let doc = render_recipe(wrap, None, 1);
        assert_eq!(
            doc.get("rust").and_then(|r| r.get("crate_type")).and_then(|v| v.as_str()),
            Some("lib")
        );
    }

    #[test]
    fn dependency_extern_name_overrides_when_lib_name_differs() {
        let plan = plan_from_metadata(META2, &sums2()).unwrap();
        let wrap = plan.packages.iter().find(|p| p.package_name == "rust-wrap").unwrap();
        // wrap imports new_debug_unreachable by its lib name debug_unreachable.
        assert_eq!(wrap.dep_externs.get("new_debug_unreachable").map(String::as_str), Some("debug_unreachable"));
        // The dependency itself (whose lib name matches nothing consuming it in
        // a differing way) records no self-override.
        let dbg = plan.packages.iter().find(|p| p.package_name == "rust-new_debug_unreachable").unwrap();
        assert!(dbg.dep_externs.is_empty());
        assert!(dbg.crate_type_lib == false && !dbg.is_bin);

        // render_recipe emits [rust].dep_externs as a table.
        let doc = render_recipe(wrap, None, 1);
        let ext = doc.get("rust").and_then(|r| r.get("dep_externs")).and_then(|v| v.as_table());
        assert_eq!(
            ext.and_then(|t| t.get("new_debug_unreachable")).and_then(|v| v.as_str()),
            Some("debug_unreachable")
        );
    }

    #[test]
    fn plain_library_dependency_gets_no_crate_type_or_externs() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert!(!sha2.crate_type_lib);
        assert!(sha2.dep_externs.is_empty(), "cfg_if/derive_thing lib names match their package idents");
        let doc = render_recipe(sha2, None, 1);
        assert!(doc.get("rust").and_then(|r| r.get("crate_type")).is_none());
        assert!(doc.get("rust").and_then(|r| r.get("dep_externs")).is_none());
    }

    #[test]
    fn plans_the_runtime_closure_excluding_dev_deps() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let names: Vec<&str> = plan.packages.iter().map(|p| p.package_name.as_str()).collect();
        // criterion (dev-only) is absent; libs get rust-, the bin does not.
        assert!(!names.contains(&"rust-criterion"), "dev-dep must be excluded: {names:?}");
        assert!(names.contains(&"rust-sha2"));
        assert!(names.contains(&"rust-cfg-if"));
        assert!(names.contains(&"rust-derive_thing"));
        assert!(names.contains(&"myapp"));
    }

    #[test]
    fn topo_order_leaves_first_root_last() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let pos = |n: &str| plan.packages.iter().position(|p| p.package_name == n).unwrap();
        assert!(pos("rust-cfg-if") < pos("rust-sha2"), "dep before dependent");
        assert!(pos("rust-sha2") < pos("myapp"), "root binary last");
        assert_eq!(plan.root().unwrap().package_name, "myapp");
    }

    #[test]
    fn carries_features_hostonly_flags_and_checksum() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert_eq!(sha2.crate_name, "sha2");
        assert_eq!(sha2.sha256, "aaaa");
        assert_eq!(sha2.features, vec!["std"]);
        assert_eq!(sha2.host_only, vec!["rust-cfg-if", "rust-derive_thing"]);
        assert!(!sha2.is_bin && !sha2.is_proc_macro);

        // The unified feature set is carried verbatim from cargo's resolve.
        let cfgif = plan.packages.iter().find(|p| p.package_name == "rust-cfg-if").unwrap();
        assert_eq!(cfgif.features, vec!["alloc", "default"]);

        let pm = plan.packages.iter().find(|p| p.package_name == "rust-derive_thing").unwrap();
        assert!(pm.is_proc_macro);

        let root = plan.root().unwrap();
        assert!(root.is_bin);
        assert_eq!(root.host_only, vec!["rust-sha2"]);
        assert!(root.sha256.is_empty());
    }

    #[test]
    fn git_or_path_dependency_is_rejected() {
        let bad = META.replace(
            "\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\n         \"description\":\"SHA-2 hash functions\"",
            "\"source\":\"git+https://example/sha2\",\n         \"description\":\"SHA-2 hash functions\"",
        );
        let err = plan_from_metadata(&bad, &sums()).unwrap_err();
        assert!(matches!(&err, Error::RustLock(m) if m.contains("not a registry crate")), "got: {err:?}");
    }

    #[test]
    fn render_recipe_emits_crate_source_features_and_hostonly() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        let doc = render_recipe(sha2, None, 1);
        let get = |path: &[&str]| -> Option<&toml::Value> {
            let mut v = &doc;
            for k in path {
                v = v.get(k)?;
            }
            Some(v)
        };
        assert_eq!(get(&["recipe", "name"]).unwrap().as_str(), Some("rust-sha2"));
        assert_eq!(get(&["recipe", "license_hint"]).unwrap().as_str(), Some("MIT OR Apache-2.0"));
        assert_eq!(get(&["recipe", "description"]).unwrap().as_str(), Some("SHA-2 hash functions"));
        let url = get(&["source"]).unwrap().as_array().unwrap()[0].get("url").unwrap().as_str().unwrap();
        assert_eq!(url, "https://static.crates.io/crates/sha2/sha2-0.10.9.crate");
        assert_eq!(get(&["rust", "default_features"]).unwrap().as_bool(), Some(false));
        assert_eq!(get(&["rust", "features"]).unwrap().as_array().unwrap().len(), 1); // "std"
        let ho = get(&["build_deps", "host_only"]).unwrap().as_array().unwrap();
        assert_eq!(ho.len(), 2); // rust-cfg-if, rust-derive_thing
        // A library gets no [probes] preferred (rustcrate wins as sole applicant).
        assert!(get(&["probes"]).is_none());
    }

    #[test]
    fn render_recipe_bin_gets_probes_preferred() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let doc = render_recipe(plan.root().unwrap(), None, 1);
        assert_eq!(
            doc.get("probes").and_then(|p| p.get("preferred")).and_then(|v| v.as_str()),
            Some("rustcrate")
        );
    }

    #[test]
    fn render_recipe_root_lib_gets_probes_preferred() {
        // A root that is a library (is_bin = false) but ships a foreign build
        // system (librsvg's meson.build) still gets the rustcrate preference --
        // source_override marks it as the root.
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let lib = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert!(!lib.is_bin);
        let doc = render_recipe(lib, Some(("https://app/librsvg-2.62.1.crate", "deadbeef")), 1);
        assert_eq!(
            doc.get("probes").and_then(|p| p.get("preferred")).and_then(|v| v.as_str()),
            Some("rustcrate"),
        );
    }

    #[test]
    fn lib_root_is_named_with_rust_prefix() {
        // A root crate that is a rustlib (a [lib] target, no [[bin]]) -- librsvg's
        // shape -- must be named `rust-<crate>`, not the bare crate name, and
        // still be detected as the root.
        let meta = r#"{
          "packages": [
            {"name":"librsvg","version":"2.62.1","id":"librsvg 2.62.1 (path+file:///x)","source":null,
             "targets":[{"kind":["lib"],"name":"librsvg"}]},
            {"name":"cairo-rs","version":"0.22.0","id":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
             "targets":[{"kind":["lib"],"name":"cairo"}]}
          ],
          "resolve": {
            "root": "librsvg 2.62.1 (path+file:///x)",
            "nodes": [
              {"id":"librsvg 2.62.1 (path+file:///x)","features":[],
               "deps":[{"name":"cairo","pkg":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
              {"id":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
            ]
          }
        }"#;
        let sums: BTreeMap<String, String> =
            [("cairo-rs 0.22.0", "aaaa")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let plan = plan_from_metadata(meta, &sums).unwrap();
        let root = plan.root().expect("root detected via is_root, not the name heuristic");
        assert_eq!(root.package_name, "rust-librsvg");
        assert!(!root.is_bin, "a rustlib-only root is not a bin");
        assert!(root.is_root);
        // The cairo-rs -> cairo lib-name rename still records as a dep_extern.
        assert_eq!(root.dep_externs.get("cairo_rs").map(String::as_str), Some("cairo"));
    }

    #[test]
    fn write_plan_recipes_writes_topo_ordered_canonical_recipes() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // With an app source, the root is written last (topo).
        let cands = write_plan_recipes(&plan, tmp.path(), Some(("https://app/myapp-1.0.0.tar.gz", "deedbeef")), 1).unwrap();
        let names: Vec<&str> = cands.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(*names.last().unwrap(), "myapp", "root binary written last");
        assert!(names.contains(&"rust-sha2") && names.contains(&"rust-cfg-if"));

        // Each recipe.toml exists and parses; the dep uses crates.io, the root
        // uses the operator source.
        let sha2 = cands.iter().find(|c| c.name == "rust-sha2").unwrap();
        let sha2_toml = std::fs::read_to_string(sha2.dir.join("recipe.toml")).unwrap();
        assert!(sha2_toml.contains("static.crates.io/crates/sha2/sha2-0.10.9.crate"), "{sha2_toml}");
        assert!(sha2_toml.contains("default_features = false"));

        let root = cands.iter().find(|c| c.name == "myapp").unwrap();
        assert!(root.is_bin);
        let root_toml = std::fs::read_to_string(root.dir.join("recipe.toml")).unwrap();
        assert!(root_toml.contains("https://app/myapp-1.0.0.tar.gz"), "{root_toml}");
        assert!(root_toml.contains("preferred = \"rustcrate\""));

        // Without an app source, the root is skipped (deps still written).
        let tmp2 = tempfile::tempdir().unwrap();
        let deps_only = write_plan_recipes(&plan, tmp2.path(), None, 1).unwrap();
        assert!(!deps_only.iter().any(|c| c.name == "myapp"), "root skipped without a source");
        assert!(deps_only.iter().any(|c| c.name == "rust-sha2"));
    }

    #[test]
    fn normalize_license_rewrites_slash_to_or() {
        assert_eq!(normalize_license("MIT/Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(normalize_license("MIT/Apache-2.0/BSD-3-Clause"), "MIT OR Apache-2.0 OR BSD-3-Clause");
        // Already-valid SPDX is untouched.
        assert_eq!(normalize_license("MIT OR Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(normalize_license("Apache-2.0 WITH LLVM-exception OR MIT"), "Apache-2.0 WITH LLVM-exception OR MIT");
        assert_eq!(normalize_license("GPL-3.0-or-later"), "GPL-3.0-or-later");
    }

    #[test]
    fn sanitize_meta_collapses_to_single_line_ascii() {
        assert_eq!(sanitize_meta("A typed\nbitmask\n  flags type."), "A typed bitmask flags type.");
        assert_eq!(sanitize_meta("  trailing and   inner  "), "trailing and inner");
        // Non-ASCII is dropped (pkg-meta requires printable ASCII).
        assert_eq!(sanitize_meta("caf\u{e9} \u{2014} math"), "caf math");
        assert!(!sanitize_meta("multi\nline").contains('\n'));
    }

    #[test]
    fn parses_lock_checksums() {
        let lock = "version = 3\n\n[[package]]\nname = \"sha2\"\nversion = \"0.10.9\"\nchecksum = \"aaaa\"\n\n[[package]]\nname = \"myapp\"\nversion = \"1.0.0\"\n";
        let sums = parse_lock_checksums(lock).unwrap();
        assert_eq!(sums.get("sha2 0.10.9").map(String::as_str), Some("aaaa"));
        // The path member (no checksum) is skipped.
        assert!(!sums.contains_key("myapp 1.0.0"));
    }

    #[test]
    fn system_deps_string_entry_module_is_the_key() {
        let md = Some(serde_json::json!({
            "system-deps": { "glib_2_0": "2.64", "x11": "1.0" }
        }));
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:glib_2_0".to_string(), "pkgconfig:x11".to_string()]
        );
    }

    #[test]
    fn pkgconfig_override_supplies_direct_pkg_config_users() {
        // yeslogic-fontconfig-sys probes via the pkg-config crate, ships no
        // [metadata.system-deps], so metadata alone yields nothing.
        assert!(pkgconfig_deps_from_metadata(&None).is_empty());
        assert_eq!(
            pkgconfig_deps_for("yeslogic-fontconfig-sys", &None),
            vec!["pkgconfig:fontconfig".to_string()]
        );
        // A crate not in the override table and with no metadata gets nothing.
        assert!(pkgconfig_deps_for("serde", &None).is_empty());
    }

    #[test]
    fn pkgconfig_deps_for_merges_metadata_and_override() {
        // Metadata modules and an override module both land, sorted + deduped.
        let md = Some(serde_json::json!({ "system-deps": { "freetype2": "2.0" } }));
        assert_eq!(
            pkgconfig_deps_for("yeslogic-fontconfig-sys", &md),
            vec!["pkgconfig:fontconfig".to_string(), "pkgconfig:freetype2".to_string()]
        );
    }

    #[test]
    fn system_deps_table_uses_explicit_pkgconfig_name_else_key() {
        let md = Some(serde_json::json!({
            "system-deps": {
                "glib_2_0": { "name": "glib-2.0", "version": "2.64" },
                "gio": { "version": "2.64", "optional": true }
            }
        }));
        // explicit `name` wins for glib; the keyed entry (no name) uses its key.
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:gio".to_string(), "pkgconfig:glib-2.0".to_string()]
        );
    }

    #[test]
    fn system_deps_recurses_cfg_and_feature_groups() {
        let md = Some(serde_json::json!({
            "system-deps": {
                "glib_2_0": { "name": "glib-2.0", "version": "2.0" },
                "cfg(unix)": { "x11": "1.0" }
            }
        }));
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:glib-2.0".to_string(), "pkgconfig:x11".to_string()]
        );
    }

    #[test]
    fn no_system_deps_metadata_yields_no_pkgconfig() {
        assert!(pkgconfig_deps_from_metadata(&None).is_empty());
        let md = Some(serde_json::json!({ "docs": { "rs": { "features": ["x"] } } }));
        assert!(pkgconfig_deps_from_metadata(&md).is_empty());
    }

    #[test]
    fn plan_emits_pkgconfig_from_system_deps_into_needed() {
        let meta = r#"{
          "packages": [
            {"name":"app","version":"1.0.0","id":"app 1.0.0 (path+file:///x)","source":null,
             "targets":[{"kind":["bin"],"name":"app"}]},
            {"name":"glib-sys","version":"0.19.0","id":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
             "metadata":{"system-deps":{"glib_2_0":{"name":"glib-2.0","version":"2.56"}}},
             "targets":[{"kind":["lib"],"name":"glib_sys"}]}
          ],
          "resolve":{
            "root":"app 1.0.0 (path+file:///x)",
            "nodes":[
              {"id":"app 1.0.0 (path+file:///x)","features":[],
               "deps":[{"name":"glib_sys","pkg":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
              {"id":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
            ]
          }
        }"#;
        let checksums: BTreeMap<String, String> =
            [("glib-sys 0.19.0".to_string(), "ab".repeat(32))].into_iter().collect();
        let plan = plan_from_metadata(meta, &checksums).unwrap();
        let glib = plan
            .packages
            .iter()
            .find(|p| p.package_name == "rust-glib-sys")
            .expect("rust-glib-sys in plan");
        assert_eq!(glib.pkgconfig, vec!["pkgconfig:glib-2.0".to_string()]);

        let doc = render_recipe(glib, None, 1);
        let needed = doc
            .get("build_deps")
            .and_then(|b| b.get("needed"))
            .and_then(|n| n.as_array())
            .expect("[build_deps].needed array");
        assert_eq!(needed.len(), 1);
        assert_eq!(needed[0].as_str(), Some("pkgconfig:glib-2.0"));
    }
}
