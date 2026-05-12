use std::fs;
use std::path::Path;

use autobuilder_core::{
    BuildEnv, BuildResult, Error, PathPattern, Probe, UpstreamTree, run,
};
use pkg_build::{BuildPlan, NetMode};
use tempfile::tempdir;

const VALID_SHA: &str =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_minimal_sources(root: &Path) {
    write(
        &root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/foo-1.0.tar.gz"
sha256 = "{VALID_SHA}"
"#
        ),
    );
}

#[test]
fn load_minimal_tree() {
    let tmp = tempdir().unwrap();
    write_minimal_sources(tmp.path());

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    assert_eq!(tree.root, tmp.path());
    assert_eq!(tree.sources.sources.len(), 1);
    assert_eq!(tree.sources.sources[0].name, "main");
    assert_eq!(tree.overrides.extra_requires.len(), 0);
    assert_eq!(tree.patches.patches.len(), 0);
    assert!(tree.lua.is_none());
}

#[test]
fn load_tree_with_overrides() {
    let tmp = tempdir().unwrap();
    write_minimal_sources(tmp.path());
    write(
        &tmp.path().join("overrides.toml"),
        r#"
[deps]
extra_requires = ["libfoo"]

[[env]]
key = "CFLAGS"
value = "-O2"

[[classify.prepend]]
pattern = "/opt/foo/**"
target = "main"
"#,
    );

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    assert_eq!(tree.overrides.extra_requires, vec!["libfoo".to_string()]);
    assert_eq!(tree.overrides.extra_env.len(), 1);
    assert_eq!(tree.overrides.classify.prepend.len(), 1);
}

#[test]
fn load_tree_with_patches() {
    let tmp = tempdir().unwrap();
    write_minimal_sources(tmp.path());
    // patches/series with one entry; the patch file itself need not
    // exist for parse_series, but the autobuilder-patch crate
    // resolves the absolute path relative to the series file.
    write(
        &tmp.path().join("patches").join("series"),
        r#"
[[patches]]
file = "0001-fix.patch"
stage = "pre-probe"
"#,
    );
    // touch the patch file so the resolved absolute path is real
    write(&tmp.path().join("patches").join("0001-fix.patch"), "");

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    assert_eq!(tree.patches.patches.len(), 1);
    assert_eq!(
        tree.patches.patches[0].stage,
        autobuilder_patch::PatchStage::PreProbe
    );
}

#[test]
fn load_tree_with_lua() {
    let tmp = tempdir().unwrap();
    write_minimal_sources(tmp.path());
    write(
        &tmp.path().join("overrides.lua"),
        "-- noop\nreturn nil\n",
    );

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    let lua = tree.lua.expect("lua script should be loaded");
    assert_eq!(lua.name, "overrides.lua");
    assert!(lua.source.contains("noop"));
}

#[test]
fn missing_sources_toml_rejected() {
    let tmp = tempdir().unwrap();
    match UpstreamTree::load(tmp.path()) {
        Err(Error::TreeMissingRequired { path, .. }) => {
            assert!(path.ends_with("sources.toml"));
        }
        other => panic!("expected TreeMissingRequired, got {other:?}"),
    }
}

#[test]
fn run_returns_not_implemented() {
    let tmp = tempdir().unwrap();
    write_minimal_sources(tmp.path());
    let tree = UpstreamTree::load(tmp.path()).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    match run(&tree, &probes, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented, got {other:?}"),
    }
}

#[test]
fn build_result_default_is_empty() {
    let r = BuildResult::default();
    assert!(r.manifests.is_empty());
    assert!(r.payloads.is_empty());
    assert!(r.warnings.is_empty());
}

/// A no-op probe implementation lives here in the test file so the
/// `Probe` trait surface is exercised even though no probe crate
/// exists yet. This pins the trait shape that autobuilder-probe-*
/// crates will implement.
struct NoopProbe;

impl Probe for NoopProbe {
    fn name(&self) -> &str {
        "noop"
    }

    fn applies(&self, _source_tree: &Path) -> bool {
        false
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        Vec::new()
    }

    fn build_plan(&self, source_tree: &Path, _env: &BuildEnv) -> BuildPlan {
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: Vec::new(),
            env: Vec::new(),
            net: NetMode::None,
        }
    }
}

#[test]
fn probe_trait_object_safe_and_usable() {
    let p: Box<dyn Probe> = Box::new(NoopProbe);
    assert_eq!(p.name(), "noop");
    let tmp = tempdir().unwrap();
    assert!(!p.applies(tmp.path()));
    assert!(p.owned_files(tmp.path()).is_empty());

    let env = BuildEnv {
        extra_env: Vec::new(),
        source_date_epoch: 1700000000,
        arch: "x86_64".into(),
        staging: tmp.path().join("staging"),
    };
    let plan = p.build_plan(tmp.path(), &env);
    assert_eq!(plan.source_tree, tmp.path());
    assert!(plan.phases.is_empty());
}
