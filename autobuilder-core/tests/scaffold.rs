use std::fs;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};

use autobuilder_core::{
    BuildEnv, BuildResult, Error, PathPattern, Probe, RunConfig, UpstreamTree, cache_path,
    run,
};
use pkg_build::{BuildPlan, Command, NetMode, Phase};
use sha2::{Digest, Sha256};
use std::io::Write as _;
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

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

fn build_simple_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut ar = tar::Builder::new(Vec::new());
    for (name, body) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append_data(&mut h, name, *body).unwrap();
    }
    let raw = ar.into_inner().unwrap();
    let mut enc =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn plant_cache(cache_root: &Path, archive: &[u8]) -> String {
    let sha = sha256_hex(archive);
    let p = cache_path(cache_root, &sha);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, archive).unwrap();
    sha
}

#[test]
fn run_returns_not_implemented_after_unpack_and_pre_probe_patch() {
    // Three roots: an upstream-tree dir (sources.toml + patches/),
    // a content-addressed cache pre-populated with our tarball
    // (no network needed), and a work_root for the pipeline to
    // unpack into.
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);

    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/should-not-be-called.tar.gz"
sha256 = "{sha}"
"#
        ),
    );

    // Tree carries no patches/series file -- the loader produces
    // PatchSeries { patches: [] } and the pipeline still calls
    // apply_stage(PreProbe) with an empty list (a no-op).
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
    };

    match run(&tree, &probes, &config, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented, got {other:?}"),
    }

    // Pre-probe stages ran: the unpacked file is in work_root.
    assert_eq!(fs::read(work_root.join("hello")).unwrap(), b"hi\n");
}

#[test]
fn run_surfaces_duplicate_probe_names_at_dispatch() {
    // Two probes report the same name(). The dispatcher rejects
    // this up front, and run() should propagate the error -- proving
    // detect_applying actually runs inside the pipeline rather than
    // being silently skipped after the patch stages.
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/x.tar.gz"
sha256 = "{sha}"
"#
        ),
    );

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> =
        vec![Box::new(NoopProbe), Box::new(NoopProbe)];
    let config = RunConfig { work_root, cache_root };

    match run(&tree, &probes, &config, None) {
        Err(Error::ProbeDuplicateName { name }) => assert_eq!(name, "noop"),
        Err(e) => panic!("expected ProbeDuplicateName, got {e:?}"),
        Ok(_) => panic!("expected ProbeDuplicateName, got Ok"),
    }
}

/// Probe that records every `build_plan()` invocation so the test
/// can assert the pipeline reached the plan-collection stage and
/// passed the right paths in.
struct RecordingProbe {
    name: &'static str,
    plans_seen: Arc<Mutex<Vec<(PathBuf, PathBuf, u64, String)>>>,
}

impl Probe for RecordingProbe {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn owned_files(&self, _src: &Path) -> Vec<PathPattern> {
        Vec::new()
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        self.plans_seen.lock().unwrap().push((
            source_tree.to_path_buf(),
            env.staging.clone(),
            env.source_date_epoch,
            env.arch.clone(),
        ));
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Configure(Command::new("/usr/bin/true"))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
        }
    }
}

#[test]
fn run_collects_build_plans_with_per_probe_staging() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/x.tar.gz"
sha256 = "{sha}"
"#
        ),
    );

    let plans_a = Arc::new(Mutex::new(Vec::new()));
    let plans_b = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(RecordingProbe {
            name: "autotools",
            plans_seen: plans_a.clone(),
        }),
        Box::new(RecordingProbe {
            name: "cmake",
            plans_seen: plans_b.clone(),
        }),
    ];
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
    };

    let tree = UpstreamTree::load(&tree_root).unwrap();
    match run(&tree, &probes, &config, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented, got {other:?}"),
    }

    let a = plans_a.lock().unwrap();
    let b = plans_b.lock().unwrap();
    assert_eq!(a.len(), 1, "autotools build_plan called exactly once");
    assert_eq!(b.len(), 1, "cmake build_plan called exactly once");
    // source_tree is work_root for both probes.
    assert_eq!(a[0].0, work_root);
    assert_eq!(b[0].0, work_root);
    // staging is per-probe under work_root/staging/<name>.
    assert_eq!(a[0].1, work_root.join("staging").join("autotools"));
    assert_eq!(b[0].1, work_root.join("staging").join("cmake"));
    // Placeholder source_date_epoch + arch flow through verbatim.
    assert_eq!(a[0].2, 0);
    assert_eq!(a[0].3, "x86_64");
}

/// Probe that claims a fixed set of `owned_files()` patterns,
/// chosen at construction. Used to exercise the cross-probe
/// overlap check inside run().
struct OwnsProbe {
    name: &'static str,
    owns: Vec<&'static str>,
}

impl Probe for OwnsProbe {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn owned_files(&self, _src: &Path) -> Vec<PathPattern> {
        self.owns.iter().map(|s| PathPattern::new(*s)).collect()
    }
    fn build_plan(&self, source_tree: &Path, _env: &BuildEnv) -> BuildPlan {
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Configure(Command::new("/usr/bin/true"))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
        }
    }
}

fn minimal_tree_dir(tmp_root: &Path) -> (PathBuf, String, PathBuf) {
    let tree_root = tmp_root.join("tree");
    let cache_root = tmp_root.join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/x.tar.gz"
sha256 = "{sha}"
"#
        ),
    );
    (tree_root, sha, cache_root)
}

#[test]
fn run_accepts_disjoint_probe_owned_files() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(OwnsProbe {
            name: "autotools",
            owns: vec!["/usr/bin/foo", "/usr/lib/libfoo.so"],
        }),
        Box::new(OwnsProbe {
            name: "cmake",
            owns: vec!["/usr/share/cmake/foo/", "/usr/include/foo.h"],
        }),
    ];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root };
    match run(&tree, &probes, &config, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented past overlap check, got {other:?}"),
    }
}

#[test]
fn run_rejects_overlapping_probe_owned_files() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(OwnsProbe {
            name: "autotools",
            owns: vec!["/usr/bin/foo"],
        }),
        Box::new(OwnsProbe {
            name: "cmake",
            owns: vec!["/usr/bin/foo"], // exact overlap
        }),
    ];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root };
    match run(&tree, &probes, &config, None) {
        Err(Error::ProbeOverlap {
            probe_a,
            probe_b,
            pattern,
        }) => {
            assert_eq!(probe_a, "autotools");
            assert_eq!(probe_b, "cmake");
            assert_eq!(pattern, "/usr/bin/foo");
        }
        Err(e) => panic!("expected ProbeOverlap, got {e:?}"),
        Ok(_) => panic!("expected ProbeOverlap, got Ok"),
    }
}

/// Probe whose Install phase actually populates the staging tree
/// with a single file at a known location. Used to exercise the
/// pipeline stages that consume `BuildOutput.files` (classify,
/// license, emit, ...).
struct InstallingProbe {
    name: &'static str,
    install_to: &'static str, // relative path inside staging, e.g. "usr/bin/marker"
}

impl Probe for InstallingProbe {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn owned_files(&self, _src: &Path) -> Vec<PathPattern> {
        Vec::new()
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let target = env.staging.join(self.install_to);
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Install(
                Command::new("/usr/bin/install")
                    .arg("-D")
                    .arg("-m")
                    .arg("0755")
                    .arg("/usr/bin/true")
                    .arg(target.to_str().unwrap()),
            )],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
        }
    }
}

#[test]
fn run_reaches_classify_after_install() {
    // Two probes install into disjoint subtrees so the overlap
    // check passes; classify routes the resulting files into
    // subpackages. We only assert NotImplemented (post-classify)
    // here; the file-routing logic itself is covered exhaustively
    // by autobuilder-classify's own tests.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(InstallingProbe {
            name: "p_bin",
            install_to: "usr/bin/marker_bin",
        }),
        Box::new(InstallingProbe {
            name: "p_inc",
            install_to: "usr/include/marker.h",
        }),
    ];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
    };

    match run(&tree, &probes, &config, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented past classify, got {other:?}"),
    }

    // The Install phase actually wrote both files into the
    // probe-private staging dirs. (The classify pass aggregates
    // them, but its routing decisions aren't surfaced through the
    // current public API; reaching NotImplemented is the proof
    // that the pipeline made it past the classify call.)
    assert!(work_root.join("staging").join("p_bin").join("usr/bin/marker_bin").exists());
    assert!(work_root.join("staging").join("p_inc").join("usr/include/marker.h").exists());
}

#[test]
fn run_merges_per_probe_staging_into_one_tree() {
    // Two InstallingProbes drop files into disjoint paths; the
    // pipeline's merge step should land both files under
    // work_root/staging/_merged/ at their original relative paths.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(InstallingProbe {
            name: "p_bin",
            install_to: "usr/bin/marker_bin",
        }),
        Box::new(InstallingProbe {
            name: "p_inc",
            install_to: "usr/include/marker.h",
        }),
    ];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
    };

    match run(&tree, &probes, &config, None) {
        Err(Error::NotImplemented) => {}
        other => panic!("expected NotImplemented past merge, got {other:?}"),
    }

    let merged = work_root.join("staging").join("_merged");
    assert!(merged.join("usr/bin/marker_bin").exists());
    assert!(merged.join("usr/include/marker.h").exists());
}

#[test]
fn run_propagates_fetch_error_on_unreachable_url_with_empty_cache() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    write(
        &tree_root.join("sources.toml"),
        r#"
[[source]]
name = "main"
url = "https://127.0.0.1:1/will-fail.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#,
    );

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    let config = RunConfig { work_root, cache_root };

    match run(&tree, &probes, &config, None) {
        Err(Error::FetchHttp { url, .. }) => {
            assert!(url.contains("127.0.0.1"));
        }
        other => panic!("expected FetchHttp, got {other:?}"),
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
            phases: vec![Phase::Configure(Command::new("/usr/bin/true"))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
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
    // NoopProbe returns a minimal runnable plan (Configure /usr/bin/true)
    // so the pipeline tests that go through pkg-build execution don't
    // fail on EmptyPhases.
    assert_eq!(plan.phases.len(), 1);
}
