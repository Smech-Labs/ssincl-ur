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

use serde::Deserialize;

use crate::error::Error;

/// One planned crate package derived from the resolved graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CratePkgPlan {
    /// Recipe/package name: `rust-<crate>` for a dependency library or
    /// proc-macro; the bare crate name for the root binary tool (a tool is not
    /// a rustlib-only package, so it is exempt from the `rust-` prefix).
    pub package_name: String,
    /// The real crate name (`Cargo.toml [package].name`) -- the identity that
    /// rides in the `rustlib:` capability, the `.rlib` filename, and `--extern`.
    pub crate_name: String,
    pub version: String,
    /// crates.io `.crate` sha256 (from `Cargo.lock`); empty for the root app,
    /// whose source is whatever the recipe author points at.
    pub sha256: String,
    pub is_bin: bool,
    pub is_proc_macro: bool,
    /// The unified active feature set cargo resolved for this crate, emitted as
    /// `[rust] features` (with `default_features = false`, since the set is
    /// already the full closure).
    pub features: Vec<String>,
    /// `host_only` package names (`rust-<dep>`) -- the normal + build deps,
    /// dev-deps excluded.
    pub host_only: Vec<String>,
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
    /// The root binary tool (the only entry without a `rust-` prefix), if any.
    pub fn root(&self) -> Option<&CratePkgPlan> {
        self.packages.iter().find(|p| !p.package_name.starts_with("rust-"))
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
    #[allow(dead_code)]
    name: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Deserialize)]
struct DepKind {
    /// `null` for a normal dependency, `"build"` for a build-dependency,
    /// `"dev"` for a dev-dependency.
    kind: Option<String>,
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
        let is_bin = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        let package_name =
            if is_root { pkg.name.clone() } else { format!("rust-{}", pkg.name) };

        let node = node_by_id.get(id.as_str());
        let mut features = node.map(|n| n.features.clone()).unwrap_or_default();
        features.sort();

        let mut host_only: Vec<String> = Vec::new();
        if let Some(node) = node {
            for d in &node.deps {
                if !is_build_relevant(d) {
                    continue;
                }
                if let Some(dep_pkg) = by_id.get(d.pkg.as_str()) {
                    host_only.push(format!("rust-{}", dep_pkg.name));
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
            is_bin,
            is_proc_macro,
            features,
            host_only,
            description: pkg.description.clone().unwrap_or_default(),
            homepage: pkg.homepage.clone().or_else(|| pkg.repository.clone()).unwrap_or_default(),
            license: pkg.license.clone().unwrap_or_default(),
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

/// Render a dependency crate-package `recipe.toml` (as a typed toml document --
/// no string templating, matching `recipe_gen::write_stub`) for one plan entry.
/// Emits the crates.io `.crate` source, `host_only` edges, and `[rust]
/// default_features = false` + the unified feature set. The root binary tool is
/// NOT rendered here -- its source is operator-provided; only its `host_only` +
/// `[probes] preferred` are planner-derived. Intended for the `rust-<crate>`
/// library packages.
pub fn render_recipe(plan: &CratePkgPlan) -> toml::Value {
    let s = |v: &str| toml::Value::String(v.to_string());
    let arr = |xs: &[String]| toml::Value::Array(xs.iter().map(|x| s(x)).collect());

    let mut recipe = toml::value::Table::new();
    recipe.insert("name".into(), s(&plan.package_name));
    recipe.insert("version".into(), s(&plan.version));
    recipe.insert("release".into(), toml::Value::Integer(1));
    if !plan.description.is_empty() {
        recipe.insert("description".into(), s(&plan.description));
    }
    if !plan.homepage.is_empty() {
        recipe.insert("homepage".into(), s(&plan.homepage));
    }
    if !plan.license.is_empty() {
        recipe.insert("license_hint".into(), s(&plan.license));
    }

    let mut source = toml::value::Table::new();
    source.insert("name".into(), s("main"));
    source.insert(
        "url".into(),
        s(&format!(
            "https://static.crates.io/crates/{c}/{c}-{v}.crate",
            c = plan.crate_name,
            v = plan.version
        )),
    );
    source.insert("sha256".into(), s(&plan.sha256));
    source.insert("unpack_to".into(), s("."));

    let mut build_deps = toml::value::Table::new();
    build_deps.insert("needed".into(), toml::Value::Array(Vec::new()));
    build_deps.insert("host_only".into(), arr(&plan.host_only));

    let mut rust = toml::value::Table::new();
    rust.insert("default_features".into(), toml::Value::Boolean(false));
    rust.insert("features".into(), arr(&plan.features));

    let mut doc = toml::value::Table::new();
    doc.insert("recipe".into(), toml::Value::Table(recipe));
    doc.insert("source".into(), toml::Value::Array(vec![toml::Value::Table(source)]));
    doc.insert("build_deps".into(), toml::Value::Table(build_deps));
    doc.insert("rust".into(), toml::Value::Table(rust));
    if plan.is_bin {
        let mut probes = toml::value::Table::new();
        probes.insert("preferred".into(), s("rustcrate"));
        doc.insert("probes".into(), toml::Value::Table(probes));
    }
    toml::Value::Table(doc)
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
        let doc = render_recipe(sha2);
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
        let doc = render_recipe(plan.root().unwrap());
        assert_eq!(
            doc.get("probes").and_then(|p| p.get("preferred")).and_then(|v| v.as_str()),
            Some("rustcrate")
        );
    }

    #[test]
    fn parses_lock_checksums() {
        let lock = "version = 3\n\n[[package]]\nname = \"sha2\"\nversion = \"0.10.9\"\nchecksum = \"aaaa\"\n\n[[package]]\nname = \"myapp\"\nversion = \"1.0.0\"\n";
        let sums = parse_lock_checksums(lock).unwrap();
        assert_eq!(sums.get("sha2 0.10.9").map(String::as_str), Some("aaaa"));
        // The path member (no checksum) is skipped.
        assert!(!sums.contains_key("myapp 1.0.0"));
    }
}
