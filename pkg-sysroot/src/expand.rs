//! Expanding a bare package name into the `name/subpkg` specs a sysroot
//! installs, by what the name is there for.
//!
//! A name in a build is either a tool the build RUNS ([`Context::Host`]: the
//! floor, `host_only`, probe tools) or something it compiles and links
//! AGAINST ([`Context::Build`]: `[build_deps].needed`). The same name stages
//! different subpackages in each. The build chosen is the one assembly
//! resolves: the name's owning repo (first chain member carrying it at its
//! pin), one coherent (version, release) across its subpackages.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::Error;
use crate::layout::{self, NameIndex, Nvr};

/// What a bare name is in the sysroot for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// A tool the build executes: its binary, data and the runtime libraries
    /// the binary loads ([`HOST_SUBPKGS`]), never `dev`.
    Host,
    /// A dependency the build compiles or links against: every
    /// [build-relevant](is_build_relevant_subpkg) subpackage, `dev` included.
    Build,
}

/// What a bare name stages under [`Context::Host`].
pub const HOST_SUBPKGS: &[&str] = &["bin", "data", "lib"];

impl Context {
    /// Whether this context stages `subpkg` for a bare name.
    pub fn keeps(self, subpkg: &str) -> bool {
        match self {
            Context::Host => HOST_SUBPKGS.contains(&subpkg),
            Context::Build => is_build_relevant_subpkg(subpkg),
        }
    }
}

/// Whether a subpackage belongs in a build sysroot at all: debug, source,
/// kernel modules, docs and locales are never read by a compiler or linker.
pub fn is_build_relevant_subpkg(subpkg: &str) -> bool {
    !matches!(
        subpkg,
        "debug" | "debugsrc" | "source" | "mod" | "man" | "info" | "doc" | "lang"
    ) && !subpkg.starts_with("lang/")
}

/// Expand `names` into install specs under `ctx`. An explicit `name/subpkg`
/// passes through untouched; a bare name becomes every subpackage `ctx`
/// keeps from its owning repo. Under `soft` pins a name whose pin no repo
/// carries falls back to the newest build in the first repo carrying it.
/// A bare name no repo carries expands to nothing; a name or spec assembly
/// would refuse is refused here too.
pub fn expand(
    names: &[String],
    ctx: Context,
    repos: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    soft: bool,
) -> Result<Vec<String>, Error> {
    expand_reporting(names, ctx, repos, pins, soft).map(|e| e.specs)
}

/// What [`expand_reporting`] found: the specs, and the owning repos' leaves
/// it left out of the build it chose.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Expansion {
    pub specs: Vec<String>,
    pub skipped: Vec<Skipped>,
}

/// A subpackage leaf an expansion did not stage. Logging it, and how often,
/// is the caller's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skipped {
    /// A leaf absent from the chosen `build`, last built at `last`: a rebuild
    /// dropped it and the old release lingers on disk.
    Stale { name: String, subpkg: String, last: (String, u32), build: (String, u32) },
    /// Locale leaves absent from `build`, all last built at `last`. Grouped:
    /// they go by the hundred when a framework stops translating.
    StaleLangs { name: String, langs: Vec<String>, last: (String, u32), build: (String, u32) },
    /// A leaf directory whose on-disk name is not a valid encoded subpackage.
    Undecodable { dir: std::path::PathBuf, reason: String },
}

impl std::fmt::Display for Skipped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skipped::Stale { name, subpkg, last, build } => write!(
                f,
                "{name}: skipping stale subpkg {subpkg} (newest {}-{}, recipe build is {}-{})",
                last.0, last.1, build.0, build.1,
            ),
            Skipped::StaleLangs { name, langs, last, build } => {
                let which = if langs.len() <= 4 {
                    langs.join(", ")
                } else {
                    format!("{} locales", langs.len())
                };
                write!(
                    f,
                    "{name}: skipping stale lang subpkgs last built at {}-{} ({which}; recipe build is {}-{})",
                    last.0, last.1, build.0, build.1,
                )
            }
            Skipped::Undecodable { dir, reason } => {
                write!(f, "skipping subpkg dir {} -- not a valid encoded path: {reason}", dir.display())
            }
        }
    }
}

/// [`expand`], also returning what each bare name's owning repo holds that
/// the chosen build left out.
pub fn expand_reporting(
    names: &[String],
    ctx: Context,
    repos: &[&Path],
    pins: &BTreeMap<String, (String, u32)>,
    soft: bool,
) -> Result<Expansion, Error> {
    let mut out = Expansion::default();
    let mut seen: HashSet<String> = HashSet::new();
    for name in names {
        if name.contains('/') {
            layout::split_spec(name)?;
            if seen.insert(name.clone()) {
                out.specs.push(name.clone());
            }
            continue;
        }
        if !repo_layout::is_safe_path_component(name) {
            return Err(Error::InvalidSpec(name.clone()));
        }
        let Some(owner) = layout::owner(repos, name, pins.get(name), soft)? else {
            continue;
        };
        let subpkgs = at_build(name, &owner.index, &owner.build, &mut out.skipped);
        keep_specs(name, &subpkgs, ctx, &mut seen, &mut out.specs);
    }
    Ok(out)
}

fn keep_specs(name: &str, subpkgs: &[String], ctx: Context, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    for subpkg in subpkgs {
        if !ctx.keeps(subpkg) {
            continue;
        }
        let spec = format!("{name}/{subpkg}");
        if seen.insert(spec.clone()) {
            out.push(spec);
        }
    }
}

/// The newest (version, release) of `name` in `stage_repo`, or `None` when the
/// name is absent. The build [`subpackages_of`]'s unpinned arm and assembly
/// select. Backs the soft-pin fallback (docs/design/closure-resolution.md
/// "Hard vs soft pins").
pub fn max_available_nvr(stage_repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error> {
    Ok(NameIndex::load(stage_repo, name)?.select(None))
}

/// The sole (version, release) of `name` in `stage_repo`: `None` when the name
/// is absent and when more than one distinct build is present, never the
/// highest by comparison (docs/design/downgrades.md: current is a named
/// pointer, never a computed maximum).
pub fn sole_unpinned_nvr(stage_repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error> {
    let index = NameIndex::load(stage_repo, name)?;
    let mut distinct: Vec<Nvr> = index.builds().map(layout::Build::nvr).collect();
    distinct.sort();
    distinct.dedup();
    Ok(match distinct.len() {
        1 => distinct.pop(),
        _ => None,
    })
}

/// Every subpackage of `name` in `stage_repo` as the logical slash-joined
/// names the publisher writes (`bin`, `lang/fr`), at one coherent build:
/// the `pin`ned one, else the newest. Older builds' leaves linger on disk,
/// and a rebuild that dropped a subpackage leaves it behind at the old
/// release only, so a leaf not present at that build is skipped (see
/// [`expand_reporting`]) rather than mixed into the sysroot. An absent name,
/// or a pin no build matches, is empty -- the caller's chain falls through.
pub fn subpackages_of(stage_repo: &Path, name: &str, pin: Option<&(String, u32)>) -> Result<Vec<String>, Error> {
    let index = NameIndex::load(stage_repo, name)?;
    Ok(match index.select(pin) {
        Some(build) => at_build(name, &index, &build, &mut Vec::new()),
        None => Vec::new(),
    })
}

/// The leaves of `index` present at `build`, sorted; the rest go to `skipped`.
fn at_build(name: &str, index: &NameIndex, build: &Nvr, skipped: &mut Vec<Skipped>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut stale_langs: BTreeMap<Nvr, Vec<String>> = BTreeMap::new();
    for (dir, reason) in &index.undecodable {
        skipped.push(Skipped::Undecodable { dir: dir.clone(), reason: reason.clone() });
    }
    for leaf in &index.leaves {
        if leaf.builds.iter().any(|b| b.is(build)) {
            out.push(leaf.logical.clone());
        } else if let Some(last) = leaf.builds.iter().max_by(|a, b| layout::build_cmp(a, b)) {
            if leaf.logical.starts_with("lang/") {
                stale_langs.entry(last.nvr()).or_default().push(leaf.logical.clone());
            } else {
                skipped.push(Skipped::Stale {
                    name: name.to_string(),
                    subpkg: leaf.logical.clone(),
                    last: last.nvr(),
                    build: build.clone(),
                });
            }
        }
    }
    for (last, langs) in stale_langs {
        skipped.push(Skipped::StaleLangs { name: name.to_string(), langs, last, build: build.clone() });
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn expand_build(
        names: &[String],
        repos: &[&Path],
        pins: &BTreeMap<String, (String, u32)>,
        soft: bool,
    ) -> Result<Vec<String>, Error> {
        expand(names, Context::Build, repos, pins, soft)
    }

    /// A wave bumps every pin at its start, so a needed dep that has not
    /// rebuilt yet is pinned ahead of every built artifact. Under hard pins
    /// it enumerates empty and the caller drops it silently; python then
    /// found no bzlib.h, turned `_bz2` off and still exited 0. Soft pins must
    /// fall back so `dev` reaches the sysroot.
    fn bumped_dep_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("Buildroot-6.2");
        let floor = tmp.path().join("Buildroot-6.1");
        let seed = |root: &Path, subpkg: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, "bzip2", subpkg, "1.0.8", rel, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(stage.join("pkgs")).unwrap();
        for sub in ["bin", "dev", "lib"] {
            seed(&floor, sub, 14);
        }
        (tmp, stage, floor)
    }

    #[test]
    fn subpackages_of_descends_into_nested_namespace_dirs() {
        // m4 ships main/doc leaves plus a `lang/` namespace whose
        // real subpackages are lang/<code>. Enumeration must yield the
        // slash-joined leaves, never the bare `lang` namespace dir
        // (which has no pkg-meta and breaks the cross-recipe pass).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, arch) in [
            ("bin", "x86_64"),
            ("doc", "noarch"),
            ("lang/fr", "noarch"),
            ("lang/de", "noarch"),
        ] {
            let meta = repo_layout::pkgs_path(root, "m4", subpkg, "1.4.19", 1, arch).unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec![
                "bin".to_string(),
                "doc".to_string(),
                "lang/de".to_string(),
                "lang/fr".to_string(),
            ]
        );
    }

    #[test]
    fn subpackages_of_decodes_path_encoded_locale_modifier_components() {
        // attr's gettext locale-modifier subpackages (lang/en@boldquot,
        // lang/en@quot) land on disk as their repo_layout-encoded form
        // (lang/en\x40boldquot/). subpackages_of must return the
        // *logical* form, since callers feed it back into pkgs_path
        // (which will re-encode) and compare it to manifest subpkg
        // fields (which carry the logical name). Enumeration is faithful;
        // the build-sysroot policy filter lives in the install callers.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, arch) in [
            ("bin", "x86_64"),
            ("lang/en@boldquot", "noarch"),
            ("lang/en@quot", "noarch"),
            ("lang/en_US.UTF-8", "noarch"),
        ] {
            let meta = repo_layout::pkgs_path(root, "attr", subpkg, "2.5.2", 1, arch).unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "attr", None).unwrap(),
            vec![
                "bin".to_string(),
                "lang/en@boldquot".to_string(),
                "lang/en@quot".to_string(),
                "lang/en_US.UTF-8".to_string(),
            ],
            "logical subpkg names must round-trip through encode/decode"
        );
    }

    #[test]
    fn build_relevant_subpkg_drops_human_and_debug_payload() {
        // The build-sysroot policy: link-time classes survive, pure
        // runtime/human payload does not. Keyed on the logical subpkg
        // name (post-decode), so encoded locale modifiers are covered
        // by the `lang/` prefix arm.
        for keep in ["bin", "lib", "dev", "staticdev", "data"] {
            assert!(is_build_relevant_subpkg(keep), "{keep} must be kept");
        }
        for drop in [
            "debug",
            "debugsrc",
            "source",
            "mod",
            "man",
            "info",
            "doc",
            "lang",
            "lang/fr",
            "lang/en@boldquot",
        ] {
            assert!(!is_build_relevant_subpkg(drop), "{drop} must be dropped");
        }
    }

    #[test]
    fn subpackages_of_absent_name_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(subpackages_of(tmp.path(), "nope", None).unwrap().is_empty());
    }

    #[test]
    fn build_dep_install_specs_takes_each_dep_from_its_owning_repo() {
        // The closure store carries gtk4 (a member not yet in
        // stage-dev); stage-dev carries glib. gtk4/lib lives in both.
        // Each dep is enumerated from the first overlay carrying it, so
        // a dep present in only one overlay is still pulled and a dep in
        // both contributes each spec exactly once.
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        let dev = tmp.path().join("stage-dev");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.0", 1, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        seed(&store, "gtk4", "lib");
        seed(&store, "gtk4", "dev");
        seed(&dev, "gtk4", "lib"); // also in dev -> must dedup
        seed(&dev, "glib", "lib");

        let cross_deps = vec!["gtk4".to_string(), "glib".to_string()];
        let overlay: Vec<&Path> = vec![store.as_path(), dev.as_path()];
        let specs = expand_build(&cross_deps, &overlay, &BTreeMap::new(), false).unwrap();

        // gtk4/lib appears once (store wins ordering), gtk4/dev from
        // the store, glib/lib from dev. No duplicate gtk4/lib.
        assert_eq!(
            specs,
            vec![
                "gtk4/dev".to_string(),
                "gtk4/lib".to_string(),
                "glib/lib".to_string(),
            ]
        );
    }

    #[test]
    fn build_dep_install_specs_empty_when_no_repo_carries_dep() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("closure-store");
        std::fs::create_dir_all(store.join("pkgs")).unwrap();
        let cross_deps = vec!["absent".to_string()];
        let overlay: Vec<&Path> = vec![store.as_path()];
        assert!(expand_build(&cross_deps, &overlay, &BTreeMap::new(), false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn build_dep_install_specs_owner_shadows_lower_repo_extra_subpkg() {
        // Regression: Common and stage-dev both publish libusb 1.0.30-1,
        // but the dev recipe builds `--disable-static` so its build has no
        // `staticdev`. Unioning the two sets asked for libusb/staticdev,
        // which assembly -- owner chosen on the NAME, stage-dev -- cannot
        // satisfy, and every libusb consumer (colord) died in the
        // cross-recipe pass. Enumerate from the owner only.
        let tmp = tempfile::tempdir().unwrap();
        let dev = tmp.path().join("stage-dev");
        let common = tmp.path().join("Common");
        let seed = |root: &Path, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, "libusb", subpkg, "1.0.30", 1, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        seed(&dev, "dev");
        seed(&dev, "lib");
        seed(&common, "dev");
        seed(&common, "lib");
        seed(&common, "staticdev");

        let cross_deps = vec!["libusb".to_string()];
        let chain: Vec<&Path> = vec![dev.as_path(), common.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("libusb".to_string(), ("1.0.30".to_string(), 1));
        let specs = expand_build(&cross_deps, &chain, &pins, false).unwrap();

        assert_eq!(
            specs,
            vec!["libusb/dev".to_string(), "libusb/lib".to_string()],
            "a subpkg only the shadowed repo publishes must not be enumerated"
        );
    }

    #[test]
    fn a_bumped_but_unbuilt_dep_is_dropped_under_hard_pins() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs =
            expand_build(&["bzip2".to_string()], &chain, &pins, false).unwrap();

        assert!(
            specs.is_empty(),
            "hard pins keep the silent drop; hard_pin_unbacked is what makes it loud"
        );
    }

    #[test]
    fn a_bumped_but_unbuilt_dep_falls_back_to_the_floor_dev_under_soft_pins() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs = expand_build(&["bzip2".to_string()], &chain, &pins, true).unwrap();

        assert_eq!(
            specs,
            vec![
                "bzip2/bin".to_string(),
                "bzip2/dev".to_string(),
                "bzip2/lib".to_string(),
            ],
            "the headers must reach the sysroot, or the consumer silently loses a module"
        );
    }

    #[test]
    fn a_soft_fallback_never_shadows_a_dep_the_stage_did_rebuild() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let meta = repo_layout::pkgs_path(&stage, "bzip2", "dev", "1.0.8", 15, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs = expand_build(&["bzip2".to_string()], &chain, &pins, true).unwrap();

        assert_eq!(
            specs,
            vec!["bzip2/dev".to_string()],
            "a backed pin wins outright; the floor's older build must not leak in"
        );
    }

    #[test]
    fn a_soft_fallback_leaves_a_genuinely_unpinned_dep_alone() {
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];

        let hard =
            expand_build(&["bzip2".to_string()], &chain, &BTreeMap::new(), false)
                .unwrap();
        let soft =
            expand_build(&["bzip2".to_string()], &chain, &BTreeMap::new(), true)
                .unwrap();

        assert_eq!(hard, soft, "with no pin to miss, soft changes nothing");
        assert!(soft.contains(&"bzip2/dev".to_string()));
    }

    #[test]
    fn a_soft_host_only_fallback_still_refuses_dev() {
        // host_subpkg is run-only by design: the fallback must widen WHICH
        // build is chosen, never which subpackages the kind admits.
        let (_tmp, stage, floor) = bumped_dep_fixture();
        let chain: Vec<&Path> = vec![stage.as_path(), floor.as_path()];
        let mut pins = BTreeMap::new();
        pins.insert("bzip2".to_string(), ("1.0.8".to_string(), 15));

        let specs =
            expand(&["bzip2".to_string()], Context::Host, &chain, &pins, true)
                .unwrap();

        assert_eq!(
            specs,
            vec!["bzip2/bin".to_string(), "bzip2/lib".to_string()],
            "needed-host falls back to the same build but keeps excluding dev"
        );
    }

    #[test]
    fn build_dep_install_specs_falls_through_when_owner_has_not_rebuilt_dep() {
        // The flip side of the shadowing rule: a needed dep the current
        // stage has NOT rebuilt still contributes its dev from the
        // buildroot, so an optional-feature probe does not flip on
        // intra-stage build order.
        let tmp = tempfile::tempdir().unwrap();
        let dev = tmp.path().join("stage-dev");
        let buildroot = tmp.path().join("Common");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "5.8.1", 3, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(dev.join("pkgs")).unwrap();
        seed(&buildroot, "xz", "dev");
        seed(&buildroot, "xz", "lib");
        seed(&buildroot, "xz", "staticdev");

        let cross_deps = vec!["xz".to_string()];
        let chain: Vec<&Path> = vec![dev.as_path(), buildroot.as_path()];
        let specs = expand_build(&cross_deps, &chain, &BTreeMap::new(), false).unwrap();

        assert_eq!(
            specs,
            vec![
                "xz/dev".to_string(),
                "xz/lib".to_string(),
                "xz/staticdev".to_string(),
            ],
            "an unrebuilt dep resolves wholly from the buildroot"
        );
    }

    #[test]
    fn build_dep_install_specs_pulls_dev_from_buildroot_when_overlay_lacks_dep() {
        // The zstd/xz reproducibility fix: zstd `needed`s xz, but the current
        // stage has not rebuilt xz yet (empty overlay), so xz lives only in
        // the buildroot (the prior stage). Enumerating the build-dep set over
        // [overlay..., buildroot] must still pull xz/dev (lzma.h, the link
        // stub) -- without it zstd's optional liblzma probe flips on whoever
        // wins the intra-stage build race. `lib` and `dev` are build-relevant
        // and kept; `bin`/`doc` are not part of a compile-against set here.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage4");
        let buildroot = tmp.path().join("stage3");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "5.8.3", 9, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "xz", "lib");
        seed(&buildroot, "xz", "dev");
        seed(&buildroot, "xz", "bin");

        let cross_deps = vec!["xz".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let specs = expand_build(&cross_deps, &chain, &BTreeMap::new(), false).unwrap();

        assert!(specs.contains(&"xz/dev".to_string()), "got {specs:?}");
        assert!(specs.contains(&"xz/lib".to_string()), "got {specs:?}");
    }

    #[test]
    fn host_only_tool_resolves_from_buildroot_not_empty_overlay() {
        // The curated-floor host_only fix: a prior-stage tool (rust's
        // cargo) lives in the buildroot, not the same-registry overlay
        // (stage2 has not built rust yet). Resolving the host_only chain
        // [overlay, buildroot] with `host_subpkg` must pick rust's run
        // bits (bin/data/lib) from the buildroot and drop dev -- exactly
        // what the wholesale floor provided incidentally.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage2");
        let buildroot = tmp.path().join("stage1");
        let seed = |root: &Path, name: &str, subpkg: &str| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, "1.95.0", 9, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "rust", "bin");
        seed(&buildroot, "rust", "lib");
        seed(&buildroot, "rust", "dev");

        let names = vec!["rust".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];
        let specs = expand(&names, Context::Host, &chain, &BTreeMap::new(), false).unwrap();

        assert_eq!(specs, vec!["rust/bin".to_string(), "rust/lib".to_string()]);
    }

    #[test]
    fn host_only_self_pin_is_ignored_so_seed_resolves() {
        // rust host_only-depends on itself. The closure stamps
        // `rust = <target N-V-R>` in pins.toml (its own in-flight build),
        // which does not exist on disk yet -- honoring that pin makes the
        // host_only chain resolve to nothing (no cargo -> bootstrap fails).
        // The self-pin must be stripped so the prior-stage seed (1.95.0-11)
        // wins. Mirror the worker's filter here on the resolver primitive.
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("stage2");
        let buildroot = tmp.path().join("stage1");
        let seed = |root: &Path, name: &str, subpkg: &str, ver: &str, rel: u64| {
            let meta = repo_layout::pkgs_path(root, name, subpkg, ver, rel, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        };
        std::fs::create_dir_all(overlay.join("pkgs")).unwrap();
        seed(&buildroot, "rust", "bin", "1.95.0", 11);
        seed(&buildroot, "rust", "lib", "1.95.0", 11);

        let names = vec!["rust".to_string()];
        let chain: Vec<&Path> = vec![overlay.as_path(), buildroot.as_path()];

        // With the self-pin honored the seed is invisible: the pinned N-V-R
        // matches nothing on disk.
        let mut pins = BTreeMap::new();
        pins.insert("rust".to_string(), ("1.96.1".to_string(), 2));
        let pinned = expand(&names, Context::Host, &chain, &pins, false).unwrap();
        assert!(pinned.is_empty(), "self-pin should resolve to nothing: {pinned:?}");

        // Stripping the self-pin (what the worker does) falls through to the
        // seed's run bits.
        let stripped: BTreeMap<String, (String, u32)> =
            pins.iter().filter(|(k, _)| k.as_str() != "rust").map(|(k, v)| (k.clone(), v.clone())).collect();
        let resolved = expand(&names, Context::Host, &chain, &stripped, false).unwrap();
        assert_eq!(resolved, vec!["rust/bin".to_string(), "rust/lib".to_string()]);
    }

    #[test]
    fn subpackages_of_rolls_up_stale_lang_leaves_into_one_line() {
        // knotifications 6.29.0-1 shipped no translations where 6.28.0-2
        // shipped 102, so per-leaf warnings buried every other line in the
        // job log. The dropped locales are still skipped; only the
        // reporting collapses.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, ver, rel) in [
            ("lib", "6.28.0", 2),
            ("lib", "6.29.0", 1),
            ("lang/de", "6.28.0", 2),
            ("lang/fr", "6.28.0", 2),
            ("lang/nl", "6.28.0", 2),
        ] {
            let meta = repo_layout::pkgs_path(root, "knotifications", subpkg, ver, rel, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "knotifications", None).unwrap(),
            vec!["lib".to_string()],
            "lang leaves absent from the newest build stay skipped"
        );
        let e = expand_reporting(&["knotifications".to_string()], Context::Build, &[root], &BTreeMap::new(), false).unwrap();
        assert_eq!(
            e.skipped,
            [Skipped::StaleLangs {
                name: "knotifications".into(),
                langs: vec!["lang/de".into(), "lang/fr".into(), "lang/nl".into()],
                last: ("6.28.0".into(), 2),
                build: ("6.29.0".into(), 1),
            }]
        );
        assert_eq!(
            e.skipped[0].to_string(),
            "knotifications: skipping stale lang subpkgs last built at 6.28.0-2 (lang/de, lang/fr, lang/nl; recipe build is 6.29.0-1)"
        );
    }

    #[test]
    fn subpackages_of_drops_subpkg_left_behind_at_older_release() {
        // Regression: a rebuild at release 2 that drops the `extra`
        // subpackage leaves extra's dir behind at release 1 only.
        // Enumerating every leaf at its own latest then installs
        // release-1 extra alongside release-2 bin/doc -- files from
        // two different builds in one sysroot. Only the subpackages
        // present at the recipe's newest (v, r) may be listed; a dir
        // carrying both releases (bin) is of course kept.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (subpkg, rel) in [("bin", 1), ("bin", 2), ("doc", 2), ("extra", 1)] {
            let meta = repo_layout::pkgs_path(root, "m4", subpkg, "1.4.19", rel, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "doc".to_string()],
            "stale release-1-only subpkg must be skipped"
        );
        let e = expand_reporting(&["m4".to_string()], Context::Build, &[root], &BTreeMap::new(), false).unwrap();
        assert_eq!(e.specs, ["m4/bin"], "doc is not build-relevant");
        assert_eq!(
            e.skipped,
            [Skipped::Stale {
                name: "m4".into(),
                subpkg: "extra".into(),
                last: ("1.4.19".into(), 1),
                build: ("1.4.19".into(), 2),
            }]
        );
        assert_eq!(e.skipped[0].to_string(), "m4: skipping stale subpkg extra (newest 1.4.19-1, recipe build is 1.4.19-2)");
    }

    #[test]
    fn subpackages_of_coherent_across_version_bump() {
        // Same hazard across a version bump: doc was last built at
        // 1.4.19-3 and never republished at 1.4.20; mixing it into a
        // 1.4.20 install set would pair files from different
        // upstream versions.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let old = repo_layout::pkgs_path(root, "m4", "doc", "1.4.19", 3, "noarch").unwrap();
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"x").unwrap();
        let new = repo_layout::pkgs_path(root, "m4", "bin", "1.4.20", 1, "x86_64").unwrap();
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::write(&new, b"x").unwrap();
        assert_eq!(subpackages_of(root, "m4", None).unwrap(), vec!["bin".to_string()]);
    }

    #[test]
    fn subpackages_of_picks_newest_release_numerically_not_lexically() {
        // Regression: release 18 is the newest, but a string sort makes
        // "9" > "18". The `extra` subpkg exists only at release 18; if
        // selection picks lexical "9" it drops extra and produces a
        // subpackage set from a superseded build.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for rel in [5, 6, 7, 9, 10, 11, 14, 15, 16, 18] {
            let meta = repo_layout::pkgs_path(root, "m4", "bin", "1.4.19", rel, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "m4", "extra", "1.4.19", 18, "noarch").unwrap();
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "newest build is release 18; extra must survive"
        );
    }

    #[test]
    fn subpackages_of_ranks_prerelease_below_its_release() {
        // 1.0~rc1 is a pre-release of 1.0; selection must land on 1.0.
        // `extra` lives only at 1.0, so picking the rc would drop it.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for ver in ["1.0~rc1", "1.0"] {
            let meta = repo_layout::pkgs_path(root, "m4", "bin", ver, 1, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "m4", "extra", "1.0", 1, "noarch").unwrap();
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "m4", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "final 1.0 is newest; 1.0~rc1 is a pre-release"
        );
    }

    #[test]
    fn subpackages_of_picks_newest_version_component_numerically() {
        // 2.10 > 2.9 numerically; a lexical sort would invert it.
        // `extra` lives only at 2.10, so picking 2.9 would drop it.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for ver in ["2.9", "2.10"] {
            let meta = repo_layout::pkgs_path(root, "lib", "bin", ver, 1, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let extra = repo_layout::pkgs_path(root, "lib", "extra", "2.10", 1, "noarch").unwrap();
        std::fs::create_dir_all(extra.parent().unwrap()).unwrap();
        std::fs::write(&extra, b"x").unwrap();
        assert_eq!(
            subpackages_of(root, "lib", None).unwrap(),
            vec!["bin".to_string(), "extra".to_string()],
            "2.10 outranks 2.9 numerically"
        );
    }

    #[test]
    fn subpackages_of_pin_selects_named_nvr_over_higher() {
        // The openssl incident: 3.5.6 (named) and a superseded-but-higher
        // 4.0.1 coexist. Unpinned enumeration follows the newest (4.0.1);
        // pinned to 3.5.6-14 it enumerates the named build's subpkgs, so a
        // subpkg that exists only under 4.0.1 is NOT dragged in.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for (ver, rel) in [("3.5.6", 14), ("4.0.1", 1)] {
            for sub in ["lib", "dev"] {
                let meta = repo_layout::pkgs_path(root, "openssl", sub, ver, rel, "x86_64").unwrap();
                std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
                std::fs::write(&meta, b"x").unwrap();
            }
        }
        // A subpkg present only under the higher build.
        let only401 = repo_layout::pkgs_path(root, "openssl", "quic", "4.0.1", 1, "x86_64").unwrap();
        std::fs::create_dir_all(only401.parent().unwrap()).unwrap();
        std::fs::write(&only401, b"x").unwrap();

        assert_eq!(
            subpackages_of(root, "openssl", None).unwrap(),
            vec!["dev".to_string(), "lib".to_string(), "quic".to_string()],
            "unpinned follows newest 4.0.1 (includes quic)"
        );
        let pin = ("3.5.6".to_string(), 14u32);
        assert_eq!(
            subpackages_of(root, "openssl", Some(&pin)).unwrap(),
            vec!["dev".to_string(), "lib".to_string()],
            "pinned to 3.5.6 enumerates only the named build; quic (4.0.1-only) is excluded"
        );
    }

    #[test]
    fn subpackages_of_pin_miss_is_empty_for_chain_fallthrough() {
        // A pin matched by no on-disk build reads as "this repo lacks the
        // package at the named N-V-R" -> empty, so the caller's chain falls
        // through to the next repo instead of enumerating a wrong build.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let meta = repo_layout::pkgs_path(root, "openssl", "lib", "4.0.1", 1, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        let pin = ("3.5.6".to_string(), 14u32);
        assert!(subpackages_of(root, "openssl", Some(&pin)).unwrap().is_empty());
    }

    #[test]
    fn host_subpkg_admits_run_bits_and_rejects_dev_and_payload() {
        for keep in ["bin", "data", "lib"] {
            assert!(Context::Host.keeps(keep), "{keep} is needed-host");
        }
        for drop in [
            "main", "dev", "man", "info", "doc", "debug", "debugsrc", "source", "mod", "lang",
        ] {
            assert!(!Context::Host.keeps(drop), "{drop} is not needed-host");
        }
    }

    #[test]
    fn a_bare_name_expands_by_context_and_an_explicit_spec_passes_through() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for sub in ["bin", "lib", "data", "dev", "staticdev", "man", "lang/fr"] {
            let meta = repo_layout::pkgs_path(root, "zlib", sub, "1.3", 1, "x86_64").unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, b"x").unwrap();
        }
        let repos: Vec<&Path> = vec![root];
        let none = BTreeMap::new();
        let host = expand(&["zlib".to_string()], Context::Host, &repos, &none, false).unwrap();
        assert_eq!(host, ["zlib/bin", "zlib/data", "zlib/lib"]);
        let build = expand(&["zlib".to_string()], Context::Build, &repos, &none, false).unwrap();
        assert_eq!(build, ["zlib/bin", "zlib/data", "zlib/dev", "zlib/lib", "zlib/staticdev"]);
        let explicit = expand(&["zlib/man".to_string(), "zlib".to_string()], Context::Host, &repos, &none, false).unwrap();
        assert_eq!(explicit, ["zlib/man", "zlib/bin", "zlib/data", "zlib/lib"]);
        assert!(matches!(
            expand(&["..".to_string()], Context::Host, &repos, &none, false),
            Err(Error::InvalidSpec(_))
        ));
    }

    fn seed(root: &Path, name: &str, subpkg: &str, ver: &str, rel: u64) {
        let meta = repo_layout::pkgs_path(root, name, subpkg, ver, rel, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
    }

    /// A pkg-meta at `pkgs/<rel>/pkg-meta`, spelled exactly as given.
    fn seed_raw(root: &Path, rel: &str) {
        let d = root.join("pkgs").join(rel);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("pkg-meta"), b"x").unwrap();
    }

    fn nvr(v: &str, r: u32) -> Option<(String, u32)> {
        Some((v.to_string(), r))
    }

    #[test]
    fn a_stray_release_dir_is_no_build_to_expansion_either() {
        // Assembly skips a release dir that is not a u32; expansion used to
        // rank `abc` as release 0 of 2.0, choose it, and drop foo/dev.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed(root, "foo", "bin", "1.0", 1);
        seed(root, "foo", "dev", "1.0", 1);
        seed_raw(root, "foo/bin/2.0/abc/x86_64");
        let none = BTreeMap::new();
        assert_eq!(expand(&["foo".to_string()], Context::Build, &[root], &none, false).unwrap(), ["foo/bin", "foo/dev"]);
        assert_eq!(max_available_nvr(root, "foo").unwrap(), nvr("1.0", 1));
        assert_eq!(sole_unpinned_nvr(root, "foo").unwrap(), nvr("1.0", 1));
    }

    #[test]
    fn max_and_sole_nvr_over_absent_single_and_several_builds() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert_eq!(max_available_nvr(root, "foo").unwrap(), None);
        assert_eq!(sole_unpinned_nvr(root, "foo").unwrap(), None);

        seed(root, "foo", "bin", "1.0", 9);
        seed(root, "foo", "lib", "1.0", 9);
        assert_eq!(max_available_nvr(root, "foo").unwrap(), nvr("1.0", 9));
        assert_eq!(sole_unpinned_nvr(root, "foo").unwrap(), nvr("1.0", 9), "one build in two subpkgs is still one");

        seed(root, "foo", "bin", "1.0", 11);
        seed(root, "foo", "bin", "1.0~rc1", 20);
        assert_eq!(max_available_nvr(root, "foo").unwrap(), nvr("1.0", 11), "11 over 9, 1.0 over 1.0~rc1");
        assert_eq!(sole_unpinned_nvr(root, "foo").unwrap(), None, "current is a named pointer, never a computed max");
    }

    #[test]
    fn an_undecodable_leaf_is_skipped_and_owns_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let hi = tmp.path().join("hi");
        let lo = tmp.path().join("lo");
        seed(&hi, "foo", "bin", "1.0", 1);
        seed_raw(&hi, "foo/b\\x41d/1.0/1/x86_64");
        assert_eq!(subpackages_of(&hi, "foo", None).unwrap(), ["bin"]);
        let e = expand_reporting(&["foo".to_string()], Context::Host, &[&hi], &BTreeMap::new(), false).unwrap();
        assert_eq!(e.specs, ["foo/bin"]);
        assert!(
            matches!(&e.skipped[..], [Skipped::Undecodable { dir, .. }] if dir.ends_with("b\\x41d")),
            "{:?}",
            e.skipped
        );

        // A repo whose only leaf does not decode carries nothing, even at the pin.
        std::fs::remove_dir_all(hi.join("pkgs/foo/bin")).unwrap();
        seed(&lo, "foo", "bin", "1.0", 1);
        seed(&lo, "foo", "dev", "1.0", 1);
        let mut pins = BTreeMap::new();
        pins.insert("foo".to_string(), ("1.0".to_string(), 1));
        assert!(subpackages_of(&hi, "foo", pins.get("foo")).unwrap().is_empty());
        let specs = expand(&["foo".to_string()], Context::Build, &[&hi, &lo], &pins, false).unwrap();
        assert_eq!(specs, ["foo/bin", "foo/dev"]);
    }

    #[test]
    fn walkers_and_explicit_specs_refuse_unsafe_names() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed(root, "foo", "bin", "1.0", 1);
        assert!(matches!(subpackages_of(root, "..", None), Err(Error::InvalidSpec(_))));
        assert!(matches!(max_available_nvr(root, ".."), Err(Error::InvalidSpec(_))));
        assert!(matches!(sole_unpinned_nvr(root, "a/b"), Err(Error::InvalidSpec(_))));
        let none = BTreeMap::new();
        for spec in ["../x/bin", "foo/../x", "foo/", "/abs/bin", "foo/a//b"] {
            assert!(
                matches!(expand(&[spec.to_string()], Context::Host, &[root], &none, false), Err(Error::InvalidSpec(ref s)) if s == spec),
                "{spec}"
            );
        }
        assert_eq!(expand(&["foo/lang/fr".to_string()], Context::Host, &[root], &none, false).unwrap(), ["foo/lang/fr"]);
    }
}
