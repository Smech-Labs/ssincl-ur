use std::fs;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};

use autobuilder_core::{
    BuildEnv, BuildResult, Error, PackageIdentity, PathPattern, Probe, RunConfig, UpstreamTree,
    cache_path, run,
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
fn run_end_to_end_with_no_probes_fails_empty_install() {
    // Three roots: an upstream-tree dir (sources.toml + patches/),
    // a content-addressed cache pre-populated with our tarball
    // (no network needed), and a work_root for the pipeline to
    // unpack into.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };

    // No probe matched the source tree -> nothing installed. That is
    // a failure, not an empty-but-successful build: otherwise the
    // license-discovery pass fabricates a license-only package (the
    // glibc / kernel-headers bug). The gate fires before license
    // injection, so run() never reaches manifest emit.
    match run(&tree, &probes, &config, None) {
        Err(Error::EmptyInstall { probes }) => assert!(probes.is_empty()),
        other => panic!("expected EmptyInstall, got {other:?}"),
    }
    // Pre-probe stage still ran: the unpacked file is in work_root.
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
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};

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
    plans_seen: Arc<Mutex<Vec<(PathBuf, PathBuf, u64, String, Vec<String>)>>>,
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
            env.probe_args.clone(),
        ));
        // Install a marker file so the pipeline's EmptyInstall check
        // sees this stub probe as having produced real content. The
        // file is incidental to what these tests assert; they care
        // about plan dispatch / probe_args routing, not the install
        // contents.
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(Command::new("/usr/bin/true")),
                Phase::Install(
                    Command::new("/usr/bin/touch")
                        .arg(format!("{}/installed-marker", env.staging.display())),
                ),
            ],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }
}

#[test]
fn run_collects_build_plans_with_per_probe_staging() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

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
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let a = plans_a.lock().unwrap();
    let b = plans_b.lock().unwrap();
    assert_eq!(a.len(), 1, "autotools build_plan called exactly once");
    assert_eq!(b.len(), 1, "cmake build_plan called exactly once");
    // The probe sees the in-sandbox view: source_tree is the
    // canonical /build and env.staging is /build/staging/<probe>.
    // The actual host work_root is recorded on the plan's
    // `work_dir` field (asserted on the plan; the recording
    // probe captures only the env it saw).
    let _ = &work_root; // silence unused if assertions move
    assert_eq!(a[0].0, PathBuf::from(autobuilder_core::BUILD_NS_ROOT));
    assert_eq!(b[0].0, PathBuf::from(autobuilder_core::BUILD_NS_ROOT));
    assert_eq!(a[0].1, PathBuf::from("/build/staging/autotools"));
    assert_eq!(b[0].1, PathBuf::from("/build/staging/cmake"));
    // Placeholder source_date_epoch + arch flow through verbatim.
    assert_eq!(a[0].2, 0);
    assert_eq!(a[0].3, "x86_64");
    // No probe_args override -> empty for both.
    assert!(a[0].4.is_empty());
    assert!(b[0].4.is_empty());
}

#[test]
fn run_routes_per_probe_args_from_overrides_to_buildenv() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    // Layer an overrides.toml with per-probe args -- overwrites the
    // helper's minimal overrides since both write to the same path.
    write(
        &tree_root.join("overrides.toml"),
        r#"
[package]
name = "hello"
version = "1.0.0"
release = 1
arch = "x86_64"

[probe_args]
autotools = ["--disable-shared", "--with-foo=bar"]
cmake = ["-DBUILD_TESTING=OFF"]
unused-probe = ["--should-not-reach-anyone"]
"#,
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
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let a = plans_a.lock().unwrap();
    let b = plans_b.lock().unwrap();
    assert_eq!(a[0].4, vec!["--disable-shared".to_string(), "--with-foo=bar".to_string()]);
    assert_eq!(b[0].4, vec!["-DBUILD_TESTING=OFF".to_string()]);
    // The `unused-probe` entry simply doesn't reach anyone; no probe
    // by that name is registered, so its args are silently dropped.
    // (Verified by the explicit per-probe asserts above -- a[0].4
    // and b[0].4 contain only their own args.)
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
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        // Install a marker file so the EmptyInstall gate sees real
        // content. OwnsProbe's purpose is exercising the overlap
        // check, not install contents.
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(Command::new("/usr/bin/true")),
                Phase::Install(
                    Command::new("/usr/bin/touch")
                        .arg(format!("{}/installed-marker", env.staging.display())),
                ),
            ],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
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
    // Explicit [package] -- this minimal-tree helper exercises the
    // override-wins precedence; the URL-parse / tree-basename
    // fallbacks have their own dedicated tests below.
    write(
        &tree_root.join("overrides.toml"),
        r#"
[package]
name = "hello"
version = "1.0.0"
release = 1
arch = "x86_64"
"#,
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
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let _result = run(&tree, &probes, &config, None).expect("disjoint probes should pass overlap");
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
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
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
            sysroot: None,
            work_dir: None,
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
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };

    let _result = run(&tree, &probes, &config, None).expect("run should succeed");

    // The Install phase actually wrote both files into the
    // probe-private staging dirs.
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
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };

    let _result = run(&tree, &probes, &config, None).expect("run should succeed");

    let merged = work_root.join("staging").join("_merged");
    assert!(merged.join("usr/bin/marker_bin").exists());
    assert!(merged.join("usr/include/marker.h").exists());
}

#[test]
fn run_end_to_end_emits_manifest_and_payload() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };

    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    // /usr/bin/* lands in the "main" subpackage by default rules.
    assert_eq!(result.manifests.len(), 1, "one subpackage manifest");
    assert_eq!(result.payloads.len(), 1, "one corresponding payload");

    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.subpkg, "main");
    assert_eq!(m.package.version, "1.0.0");
    assert_eq!(m.package.release, 1);
    assert_eq!(m.package.arch, "x86_64");
    // The marker file lives at /usr/bin/marker; classify should
    // route it to subpkg "main", and the manifest should list it.
    assert!(
        m.files.iter().any(|f| f.path() == "/usr/bin/marker"),
        "manifest files: {:?}",
        m.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    let (path, bytes) = &result.payloads[0];
    assert_eq!(
        path,
        &PathBuf::from("hello/main/1.0.0/1/x86_64/pkg-data")
    );
    assert!(!bytes.is_empty());
    // The payload's recorded sha256/size must match the actual bytes.
    let mut h = Sha256::new();
    h.update(bytes);
    let computed_sha = format!("{:064x}", h.finalize());
    assert_eq!(m.payload.sha256, computed_sha);
    assert_eq!(m.payload.size, bytes.len() as u64);
    assert_eq!(m.payload.algorithm, "tar.zst");

    // Unsigned warning must surface.
    assert!(result.warnings.iter().any(|w| w.kind == "unsigned"));

    // Placeholder signature shape passes pkg-format's hex check.
    assert_eq!(m.signature.algorithm, "ed25519");
    assert_eq!(m.signature.public_key.len(), 64);
    assert_eq!(m.signature.value.len(), 128);
}

#[test]
fn closure_owned_dirs_are_pruned_and_requires_derived() {
    // Two builds. The first plays "filesystem": it owns /usr and
    // /usr/bin (the staging walk records them as Directory entries).
    // The second build ("bzip2") installs a binary under /usr/bin and
    // is given filesystem's manifest as its build closure. Its emitted
    // manifest must then drop /usr and /usr/bin (filesystem owns them)
    // while keeping its own file, and must derive requires: filesystem.
    fn ident(name: &str) -> PackageIdentity {
        PackageIdentity {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            release: 1,
            arch: "x86_64".to_string(),
        }
    }

    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let tree = UpstreamTree::load(&tree_root).unwrap();

    // Build 1: "filesystem", owns the skeleton dirs.
    let fs_probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let fs_cfg = RunConfig {
        work_root: tmp.path().join("fs-work"),
        cache_root: cache_root.clone(),
        sysroot: None,
        identity_hint: Some(ident("filesystem")),
        closure_manifests: Vec::new(),
            strip: autobuilder_core::StripPolicy::Off,
    };
    let fs = run(&tree, &fs_probes, &fs_cfg, None).expect("filesystem build succeeds");
    // Sanity: filesystem's manifest does list the skeleton dirs (the
    // very thing every other package wrongly re-owns today).
    let fs_main = &fs.manifests[0];
    assert!(
        fs_main.files.iter().any(|f| f.path() == "/usr/bin"),
        "filesystem should own /usr/bin: {:?}",
        fs_main.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    // Build 2: "bzip2", with filesystem as its closure.
    let bz_probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let bz_cfg = RunConfig {
        work_root: tmp.path().join("bz-work"),
        cache_root,
        sysroot: None,
        identity_hint: Some(ident("bzip2")),
        closure_manifests: fs.manifests.clone(),
            strip: autobuilder_core::StripPolicy::Off,
    };
    let bz = run(&tree, &bz_probes, &bz_cfg, None).expect("bzip2 build succeeds");
    let m = &bz.manifests[0];
    let paths: Vec<&str> = m.files.iter().map(|f| f.path()).collect();

    // The directories filesystem owns are pruned from bzip2.
    assert!(!paths.contains(&"/usr"), "should not own /usr: {paths:?}");
    assert!(!paths.contains(&"/usr/bin"), "should not own /usr/bin: {paths:?}");
    // bzip2's own file stays.
    assert!(paths.contains(&"/usr/bin/marker"), "keeps its file: {paths:?}");
    // And it requires filesystem (derived from /usr/bin ownership).
    assert!(
        m.deps.requires.contains_key("filesystem"),
        "should require filesystem: {:?}",
        m.deps.requires
    );
}

#[test]
fn run_with_signing_key_emits_verifiable_signatures() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let (pubkey, privkey) = pkg_sign::generate();

    let result = run(&tree, &probes, &config, Some(&privkey)).expect("run should succeed");
    assert!(
        !result.warnings.iter().any(|w| w.kind == "unsigned"),
        "unsigned warning must not appear when signing_key is provided"
    );
    assert!(!result.manifests.is_empty(), "expected at least one manifest");

    for m in &result.manifests {
        assert_eq!(m.signature.algorithm, "ed25519");
        assert_eq!(m.signature.public_key, pkg_sign::encode_pubkey(&pubkey));
        let sig_bytes_vec = hex::decode(&m.signature.value).expect("hex");
        assert_eq!(sig_bytes_vec.len(), 64);
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes_vec);
        let sig = pkg_sign::Signature::from_bytes(sig_arr);
        pkg_sign::verify(&pubkey, m, &sig).expect("signature verifies against public key");
    }
}

#[test]
fn run_with_signing_key_signs_canonical_bytes_with_value_cleared() {
    // Tampering check: mutate one byte of the signed manifest and
    // verification must fail. This nails down that we sign over
    // canonical bytes (pkg-sign clears signature.value before
    // hashing), not over an arbitrary serialization.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let (pubkey, privkey) = pkg_sign::generate();

    let result = run(&tree, &probes, &config, Some(&privkey)).expect("run should succeed");
    let mut tampered = result.manifests[0].clone();
    tampered.package.version = "9.9.9".to_string();
    let sig_bytes_vec = hex::decode(&tampered.signature.value).unwrap();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes_vec);
    let sig = pkg_sign::Signature::from_bytes(sig_arr);
    assert!(
        pkg_sign::verify(&pubkey, &tampered, &sig).is_err(),
        "tampering with a signed manifest must invalidate the signature"
    );
}

#[test]
fn run_missing_package_metadata_errors() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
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
    // No overrides.toml -- no [package].name available.
    let tree = UpstreamTree::load(&tree_root).unwrap();
    // A probe that installs a file: clears the empty-install gate so
    // the pipeline reaches metadata resolution, which is what this
    // test exercises. With no probe at all the run would short out
    // at EmptyInstall before resolve_package_identity ever runs.
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};

    match run(&tree, &probes, &config, None) {
        Err(Error::MissingPackageMetadata { field }) => {
            assert_eq!(field, "name");
        }
        other => panic!("expected MissingPackageMetadata(name), got {other:?}"),
    }
}

#[test]
fn run_falls_back_to_url_parse_when_overrides_omit_package() {
    // No [package] in overrides; sources URL contains a parseable
    // <name>-<version>.tar.gz. resolve_package_identity must derive
    // name=hello + version=1.0.0 from the URL.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("unrelated/marker", b"")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/dl/hello-1.0.0.tar.gz"
sha256 = "{sha}"
"#
        ),
    );
    // No overrides.toml: every identity field must come from fallback.
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let result = run(&tree, &probes, &config, None).expect("URL fallback should succeed");
    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.version, "1.0.0");
    assert_eq!(m.package.release, 1);
    assert_eq!(m.package.arch, "x86_64");
}

#[test]
fn run_falls_back_to_tree_basename_when_url_and_overrides_are_unparseable() {
    // URL is `x.tar.gz` (no name-version shape); overrides omit
    // [package]; but the archive expands to `hello-1.0.0/marker`,
    // so the tree-basename fallback must produce the identity.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello-1.0.0/marker", b"")]);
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
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let result = run(&tree, &probes, &config, None).expect("tree-basename fallback should succeed");
    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.version, "1.0.0");
}

#[test]
fn run_explicit_override_wins_over_url_and_basename() {
    // URL parses to (urlname, 9.9.9); tree basename parses to
    // (treename, 8.8.8); but overrides.toml [package] sets
    // name=picked, version=1.2.3. The override must win for both
    // fields independently.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("treename-8.8.8/marker", b"")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("sources.toml"),
        &format!(
            r#"
[[source]]
name = "main"
url = "https://example.invalid/dl/urlname-9.9.9.tar.gz"
sha256 = "{sha}"
"#
        ),
    );
    write(
        &tree_root.join("overrides.toml"),
        r#"
[package]
name = "picked"
version = "1.2.3"
"#,
    );
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};
    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    let m = &result.manifests[0];
    assert_eq!(m.package.name, "picked");
    assert_eq!(m.package.version, "1.2.3");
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
    let config = RunConfig { work_root, cache_root, sysroot: None , identity_hint: None, closure_manifests: Vec::new(), strip: autobuilder_core::StripPolicy::Off,};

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
            sysroot: None,
            work_dir: None,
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
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib64".into(),
        serial: false,
    };
    let plan = p.build_plan(tmp.path(), &env);
    assert_eq!(plan.source_tree, tmp.path());
    // NoopProbe returns a minimal runnable plan (Configure /usr/bin/true)
    // so the pipeline tests that go through pkg-build execution don't
    // fail on EmptyPhases.
    assert_eq!(plan.phases.len(), 1);
}
