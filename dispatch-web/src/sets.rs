//! Local package-sets read endpoint.
//!
//! `GET /local/sets` -- not proxied. dispatch-web reads the recipe registries
//! under `<data-dir>/recipes/<registry>/` directly, loads and validates each
//! registry that declares a `sets/` dir (`autobuilder_deps::load_sets`), and
//! projects a curator view: per-registry set definitions with the
//! member-not-built badge, plus the chain-wide UNION
//! (`pkg_set::MergedSets`) with each set's contributing registries and
//! flattened expansion. This is the live authoring view -- what a curator has
//! written -- not the published `sets.json`. See docs/design/package-sets.md.
//!
//! Cost is bounded to registries that actually define sets: a registry with
//! no `sets/` dir is never loaded.

use registry_layout::RegistryLayout;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

/// Read-side handle: the registries root (`<data-dir>/recipes`). `None` when
/// dispatch-web was launched without a data-dir.
#[derive(Clone, Default)]
pub struct LocalSets {
    pub recipes_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SetsView {
    /// Registries that declare a `sets/` dir (or failed to load), highest
    /// chain precedence first.
    pub registries: Vec<RegistrySets>,
    /// Chain-wide union of every set, keyed by name (sorted).
    pub union: Vec<UnionSet>,
    /// Set-referenced package name -> the registry whose recipe builds it,
    /// highest chain precedence first. Keyed by package name, so a
    /// `name/subpkg` member is looked up under `name` -- which subpkgs exist
    /// is a repo fact this registry-side view does not have. A referenced name
    /// absent here is built by no registry in the chain; a name present links
    /// to its recipe.
    pub built_in: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RegistrySets {
    pub registry: String,
    /// The registry (or its sets) could not be loaded/validated; other
    /// registries still project. `None` on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub sets: Vec<SetView>,
    /// Non-fatal load diagnostics (member-not-built, one line each).
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SetView {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub members: Vec<String>,
    /// Package members no recipe in THIS registry builds (nested `+refs`
    /// excluded), as written -- a `name/subpkg` coordinate is judged by the
    /// recipe that builds `name`. Drives the per-set warning badge.
    pub unbuilt_members: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UnionSet {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Registries contributing a definition, highest precedence first.
    pub contributors: Vec<String>,
    /// Union of members across contributors, order-stable, each carrying which
    /// registries listed it (a set member can be contributed by more than one
    /// registry in the chain).
    pub members: Vec<UnionMember>,
    /// Flattened package-name closure (nested `+refs` expanded). Empty when
    /// the set does not fully resolve in the loaded chain.
    pub expanded: Vec<String>,
    /// Why the set did not fully expand (a dangling nested `+ref`, or a
    /// cycle). Reported, not fatal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UnionMember {
    /// A package name, or a nested `+ref`.
    pub name: String,
    /// Registries whose definition of this set listed this member, highest
    /// precedence first.
    pub registries: Vec<String>,
}

/// Chain precedence rank, highest first (lowest number). The native chain is
/// Common on top of Base; other registries sort after, alphabetically. The
/// real chain order is a topology concern -- this is a stable best-effort for
/// the read view, and only affects union member ordering / description
/// precedence, never set membership (a union is the same set either way).
fn rank(name: &str) -> (u8, String) {
    let tier = match name {
        "common" => 0,
        "base" => 1,
        _ => 2,
    };
    (tier, name.to_string())
}

/// Every recipe name across the whole chain mapped to the registry that
/// builds it, by directory scan of each registry's `recipes/` dir. Cheap (no
/// file parse); the basename is the recipe name by convention. Used to decide
/// whether a set member is built *somewhere* in the chain and where its
/// recipe lives, not for validation. When two registries build the same name
/// the higher-precedence one wins, matching what the chain resolves.
fn chain_recipe_registries(recipes_root: &Path) -> BTreeMap<String, String> {
    let mut built: BTreeMap<String, String> = BTreeMap::new();
    let Ok(regs) = std::fs::read_dir(recipes_root) else {
        return built;
    };
    let mut dirs: Vec<PathBuf> = regs.flatten().map(|e| e.path()).collect();
    dirs.sort_by_key(|p| {
        rank(p.file_name().and_then(|s| s.to_str()).unwrap_or_default())
    });
    for dir in dirs {
        let Some(reg) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(dir.recipes_dir()) else {
            continue;
        };
        for e in entries.flatten() {
            if e.path().is_dir() {
                if let Some(n) = e.file_name().to_str() {
                    built.entry(n.to_string()).or_insert_with(|| reg.to_string());
                }
            }
        }
    }
    built
}

/// Project the sets view from the registries root. Only registries with a
/// `sets/` dir are loaded.
pub fn load_view(recipes_root: &Path) -> SetsView {
    let mut names: Vec<String> = Vec::new();
    if let Ok(read) = std::fs::read_dir(recipes_root) {
        for entry in read.flatten() {
            let p = entry.path();
            if p.join("registry.toml").is_file() && p.join("sets").is_dir() {
                if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
                    names.push(n.to_string());
                }
            }
        }
    }
    names.sort_by_key(|n| rank(n));

    // Chain-wide recipe names: a member is only "unbuilt" if NO registry in
    // the chain builds it. A set legitimately names packages built in another
    // registry (Common's console names bash, built in Base) -- flagging those
    // per-registry would cry wolf. Gathered by a cheap directory scan of every
    // registry's recipes/ dir (basename ~ recipe name by convention), so we
    // do not full-load registries that declare no sets.
    let chain_names = chain_recipe_registries(recipes_root);

    let mut registries: Vec<RegistrySets> = Vec::new();
    // Per-registry parsed sets, in chain order, for the union pass.
    let mut chain: Vec<(String, pkg_set::SetsJson)> = Vec::new();

    for name in &names {
        let dir = recipes_root.join(name);
        let reg = match autobuilder_deps::load(&dir) {
            Ok(r) => r,
            Err(e) => {
                registries.push(RegistrySets {
                    registry: name.clone(),
                    error: Some(e.to_string()),
                    sets: Vec::new(),
                    warnings: Vec::new(),
                });
                continue;
            }
        };
        let loaded = match autobuilder_deps::load_sets(&reg) {
            Ok(l) => l,
            Err(e) => {
                registries.push(RegistrySets {
                    registry: name.clone(),
                    error: Some(e.to_string()),
                    sets: Vec::new(),
                    warnings: Vec::new(),
                });
                continue;
            }
        };

        let sets: Vec<SetView> = loaded
            .sets
            .iter()
            .map(|d| SetView {
                name: d.name.clone(),
                description: d.description.clone(),
                members: d.members.clone(),
                unbuilt_members: d
                    .members
                    .iter()
                    .filter(|m| {
                        pkg_set::set_ref_name(m).is_none()
                            && !chain_names.contains_key(pkg_set::split_package_member(m).0)
                    })
                    .cloned()
                    .collect(),
            })
            .collect();

        chain.push((name.clone(), pkg_set::SetsJson::from_defs(loaded.sets.clone())));
        registries.push(RegistrySets {
            registry: name.clone(),
            error: None,
            sets,
            warnings: loaded.warnings,
        });
    }

    let union = build_union(&chain);
    // Only names some set actually references: the view links those, and the
    // whole chain's recipe list would dwarf the sets payload it rides on.
    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    for u in &union {
        for m in &u.members {
            if pkg_set::set_ref_name(&m.name).is_none() {
                referenced.insert(pkg_set::split_package_member(&m.name).0);
            }
        }
        for e in &u.expanded {
            referenced.insert(pkg_set::split_package_member(e).0);
        }
    }
    let built_in: BTreeMap<String, String> = referenced
        .into_iter()
        .filter_map(|n| chain_names.get(n).map(|reg| (n.to_string(), reg.clone())))
        .collect();
    SetsView { registries, union, built_in }
}

fn build_union(chain: &[(String, pkg_set::SetsJson)]) -> Vec<UnionSet> {
    let jsons: Vec<pkg_set::SetsJson> = chain.iter().map(|(_, j)| j.clone()).collect();
    let merged = pkg_set::MergedSets::union_chain(&jsons);

    merged
        .names()
        .map(|name| {
            let entry = merged.get(name).expect("name came from merged.names()");
            let contributors: Vec<String> = chain
                .iter()
                .filter(|(_, j)| j.sets.contains_key(name))
                .map(|(reg, _)| reg.clone())
                .collect();
            // Per-member provenance: walk the chain in precedence order,
            // recording which registries listed each member. Order matches
            // MergedSets' union (highest precedence first, order-stable,
            // deduped), so the member list lines up with entry.members.
            let mut order: Vec<String> = Vec::new();
            let mut regs_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (reg, sj) in chain {
                if let Some(def) = sj.sets.get(name) {
                    for m in &def.members {
                        if !order.contains(m) {
                            order.push(m.clone());
                        }
                        let regs = regs_of.entry(m.clone()).or_default();
                        if !regs.contains(reg) {
                            regs.push(reg.clone());
                        }
                    }
                }
            }
            let members: Vec<UnionMember> = order
                .into_iter()
                .map(|name| {
                    let registries = regs_of.remove(&name).unwrap_or_default();
                    UnionMember { name, registries }
                })
                .collect();
            let (expanded, unresolved) = match merged.expand(name) {
                Ok(pkgs) => (pkgs, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            };
            UnionSet {
                name: name.to_string(),
                description: entry.description.clone(),
                contributors,
                members,
                expanded,
                unresolved,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn write(p: &Path, body: &str) {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn recipe(root: &Path, reg: &str, name: &str) {
        write(
            &root.join(reg).join("recipes").join(name).join("recipe.toml"),
            &format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\nurl = \"https://e.invalid/{name}.tgz\"\nsha256 = \"{SHA}\"\nunpack_to = \".\"\n"
            ),
        );
    }

    fn registry(root: &Path, reg: &str, recipes: &[&str]) {
        let entries: String = recipes
            .iter()
            .map(|r| format!("\n[[recipe]]\npath = \"recipes/{r}\"\n"))
            .collect();
        write(
            &root.join(reg).join("registry.toml"),
            &format!("[registry]\nname = \"{reg}\"\nrequire_pins = false\n{entries}"),
        );
        for r in recipes {
            recipe(root, reg, r);
        }
    }

    fn set_file(root: &Path, reg: &str, file: &str, body: &str) {
        write(&root.join(reg).join("sets").join(file), body);
    }

    #[test]
    fn projects_sets_union_and_unbuilt_badge() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        // base builds bash; common builds gcc. Both define +dev; common adds a
        // member (ghost) nothing builds, plus a nested +ref to base's set.
        registry(root, "base", &["bash"]);
        registry(root, "common", &["gcc"]);
        set_file(root, "base", "dev.toml", "[set]\nname = \"dev\"\nmembers = [\"bash\"]\n");
        set_file(
            root,
            "common",
            "dev.toml",
            "[set]\nname = \"dev\"\ndescription = \"tools\"\nmembers = [\"gcc\", \"ghost\", \"+extra\"]\n",
        );
        set_file(root, "common", "extra.toml", "[set]\nname = \"extra\"\nmembers = [\"gcc\"]\n");

        let view = load_view(root);

        // Registries: common first (higher precedence), then base.
        let names: Vec<&str> = view.registries.iter().map(|r| r.registry.as_str()).collect();
        assert_eq!(names, vec!["common", "base"]);

        let common = &view.registries[0];
        assert!(common.error.is_none());
        let dev = common.sets.iter().find(|s| s.name == "dev").unwrap();
        // ghost is unbuilt here; gcc is built; +extra is a nested ref (excluded).
        assert_eq!(dev.unbuilt_members, vec!["ghost"]);
        assert!(!common.warnings.is_empty());

        // Union: +dev contributed by both, description from common (higher),
        // members unioned (common's first), expansion flattens +extra -> gcc.
        let udev = view.union.iter().find(|u| u.name == "dev").unwrap();
        assert_eq!(udev.contributors, vec!["common", "base"]);
        assert_eq!(udev.description.as_deref(), Some("tools"));
        let member_names: Vec<&str> = udev.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(member_names, vec!["gcc", "ghost", "+extra", "bash"]);
        // gcc/ghost/+extra come from common's def; bash from base's.
        let gcc = udev.members.iter().find(|m| m.name == "gcc").unwrap();
        assert_eq!(gcc.registries, vec!["common"]);
        let bash = udev.members.iter().find(|m| m.name == "bash").unwrap();
        assert_eq!(bash.registries, vec!["base"]);
        assert_eq!(udev.expanded, vec!["gcc", "ghost", "bash"]);
        assert!(udev.unresolved.is_none());

        // built_in maps every referenced package to the registry that builds
        // it; ghost is built nowhere, so it is absent (no recipe to link to).
        assert_eq!(view.built_in.get("gcc").map(String::as_str), Some("common"));
        assert_eq!(view.built_in.get("bash").map(String::as_str), Some("base"));
        assert!(!view.built_in.contains_key("ghost"));
        // Nested +refs are set names, not packages: never mapped.
        assert!(!view.built_in.contains_key("+extra"));
    }

    #[test]
    fn common_outranks_base_outranks_the_rest_alphabetically() {
        let mut names = vec!["zeta", "base", "alpha", "common"];
        names.sort_by_key(|n| rank(n));
        assert_eq!(names, ["common", "base", "alpha", "zeta"]);
    }

    #[test]
    fn built_in_prefers_the_higher_precedence_registry() {
        // Both registries build bash. The chain resolves common's, so that is
        // the recipe the view links a set member to.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "base", &["bash"]);
        registry(root, "common", &["bash"]);
        set_file(root, "common", "console.toml", "[set]\nname = \"console\"\nmembers = [\"bash\"]\n");
        let view = load_view(root);
        assert_eq!(view.built_in.get("bash").map(String::as_str), Some("common"));
    }

    #[test]
    fn coordinate_member_is_judged_by_the_recipe_that_builds_the_package() {
        // vim/minimal narrows to a subpkg; the recipe that answers it is vim,
        // so it is built and links there. ghost/server has no recipe at all.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "common", &["vim"]);
        set_file(
            root,
            "common",
            "console.toml",
            "[set]\nname = \"console\"\nmembers = [\"vim/minimal\", \"ghost/server\"]\n",
        );
        let view = load_view(root);
        let console = view.registries[0].sets.iter().find(|s| s.name == "console").unwrap();
        assert_eq!(console.unbuilt_members, vec!["ghost/server"]);
        // Keyed by package name: the view links a coordinate to vim's recipe.
        assert_eq!(view.built_in.get("vim").map(String::as_str), Some("common"));
        assert!(!view.built_in.contains_key("vim/minimal"));
        assert!(!view.built_in.contains_key("ghost"));
    }

    #[test]
    fn built_in_covers_only_set_referenced_names() {
        // gcc is built but no set names it: the map is the sets view's link
        // table, not a chain-wide recipe listing.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "common", &["bash", "gcc"]);
        set_file(root, "common", "console.toml", "[set]\nname = \"console\"\nmembers = [\"bash\"]\n");
        let view = load_view(root);
        assert_eq!(view.built_in.get("bash").map(String::as_str), Some("common"));
        assert!(!view.built_in.contains_key("gcc"));
    }

    #[test]
    fn cross_registry_member_is_not_flagged_unbuilt() {
        // common's set names bash, which is built in base (base has no sets/
        // dir, so it is never loaded). bash must NOT be flagged unbuilt: the
        // built-here check is chain-wide, not per-registry.
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "base", &["bash"]); // built here, no sets/ dir
        registry(root, "common", &["gcc"]);
        set_file(
            root,
            "common",
            "console.toml",
            "[set]\nname = \"console\"\nmembers = [\"bash\", \"gcc\", \"ghost\"]\n",
        );
        let view = load_view(root);
        let common = view.registries.iter().find(|r| r.registry == "common").unwrap();
        let console = common.sets.iter().find(|s| s.name == "console").unwrap();
        // Only ghost (built nowhere) is flagged; bash (base) and gcc (common)
        // are built in the chain.
        assert_eq!(console.unbuilt_members, vec!["ghost"]);
    }

    #[test]
    fn registry_without_sets_dir_is_skipped() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "base", &["bash"]); // no sets/ dir
        let view = load_view(root);
        assert!(view.registries.is_empty());
        assert!(view.union.is_empty());
    }

    #[test]
    fn missing_recipes_root_is_empty_not_a_panic() {
        let tmp = tempfile::TempDir::new().unwrap();
        let view = load_view(&tmp.path().join("nonexistent"));
        assert!(view.registries.is_empty());
    }

    #[test]
    fn unresolved_nested_ref_is_reported_not_fatal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        registry(root, "common", &["gcc"]);
        set_file(
            root,
            "common",
            "dev.toml",
            "[set]\nname = \"dev\"\nmembers = [\"gcc\", \"+nowhere\"]\n",
        );
        let view = load_view(root);
        let udev = view.union.iter().find(|u| u.name == "dev").unwrap();
        assert!(udev.expanded.is_empty());
        assert!(udev.unresolved.is_some());
    }
}
