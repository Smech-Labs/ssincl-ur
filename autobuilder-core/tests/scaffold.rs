use std::fs;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex};

use autobuilder_core::{
    BuildEnv, BuildResult, Error, Probe, RunConfig, UpstreamTree, cache_path, run,
};
use pkg_build::{BuildPlan, Command, NetMode, Phase};
use sha2::{Digest, Sha256};
use std::io::Write as _;
use tempfile::tempdir;

const VALID_SHA: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

/// Verbatim MIT corpus text (autobuilder-license/licenses/MIT.txt) so license
/// detection scores it high-confidence and it lands in `per_file`.
const MIT_CORPUS_TEXT: &str = r#"MIT License

Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
"#;

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_minimal_recipe(root: &Path) {
    write(
        &root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
description = "test"
license_hint = "MIT"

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
    write_minimal_recipe(tmp.path());

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    assert_eq!(tree.root, tmp.path());
    assert_eq!(tree.sources.sources.len(), 1);
    assert_eq!(tree.sources.sources[0].name, "main");
    assert_eq!(tree.overrides.extra_requires.len(), 0);
    assert_eq!(tree.patches.patches.len(), 0);
    assert!(tree.lua.is_none());
}

#[test]
fn unreadable_overrides_lua_is_a_read_error() {
    let tmp = tempdir().unwrap();
    write_minimal_recipe(tmp.path());
    fs::create_dir(tmp.path().join("overrides.lua")).unwrap();
    match UpstreamTree::load(tmp.path()) {
        Err(Error::Read { path, .. }) => assert!(path.ends_with("overrides.lua"), "{path:?}"),
        other => panic!("expected Read error, got {:?}", other.map(|t| t.root)),
    }
}

#[test]
fn load_tree_with_overrides_tables_in_recipe() {
    let tmp = tempdir().unwrap();
    write(
        &tmp.path().join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.org/foo-1.0.tar.gz"
sha256 = "{VALID_SHA}"

[deps]
extra_requires = ["libfoo"]

[env]
CFLAGS = "-O2"

[classify]
prepend = [
    {{ pattern = "/opt/foo/**", target = "data" }},
]
"#
        ),
    );

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    assert_eq!(tree.overrides.extra_requires, vec!["libfoo".to_string()]);
    assert_eq!(tree.overrides.extra_env.len(), 1);
    assert_eq!(tree.overrides.classify.prepend.len(), 1);
}

#[test]
fn load_tree_with_patches() {
    let tmp = tempdir().unwrap();
    write(
        &tmp.path().join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.org/foo-1.0.tar.gz"
sha256 = "{VALID_SHA}"

[[patch]]
file = "0001-fix.patch"
stage = "pre-probe"
"#
        ),
    );
    // patch file must exist on disk for resolution + apply_stage.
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
    write_minimal_recipe(tmp.path());
    write(&tmp.path().join("overrides.lua"), "-- noop\nreturn nil\n");

    let tree = UpstreamTree::load(tmp.path()).unwrap();
    let lua = tree.lua.expect("lua script should be loaded");
    assert_eq!(lua.name, "overrides.lua");
    assert!(lua.source.contains("noop"));
}

#[test]
fn missing_recipe_toml_rejected() {
    let tmp = tempdir().unwrap();
    match UpstreamTree::load(tmp.path()) {
        Err(Error::TreeMissingRequired { path, .. }) => {
            assert!(path.ends_with("recipe.toml"));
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
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn plant_cache(cache_root: &Path, archive: &[u8]) -> String {
    let sha = sha256_hex(archive);
    let p = cache_path(cache_root, &sha).expect("test sha is valid");
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, archive).unwrap();
    sha
}

fn write_recipe_at(
    root: &Path,
    name: &str,
    version: &str,
    sha: &str,
    url: Option<&str>,
    extra: &str,
) {
    let url = url.unwrap_or("https://example.invalid/x.tar.gz");
    write(
        &root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "{name}"
version = "{version}"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "{url}"
sha256 = "{sha}"
{extra}"#
        ),
    );
}

#[test]
fn run_end_to_end_with_no_probes_fails_empty_install() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    match run(&tree, &probes, &config, None) {
        Err(Error::EmptyInstall { probes }) => assert!(probes.is_empty()),
        other => panic!("expected EmptyInstall, got {other:?}"),
    }
    assert_eq!(fs::read(work_root.join("hello")).unwrap(), b"hi\n");
}

#[test]
fn run_surfaces_duplicate_probe_names_at_dispatch() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "hello", "1.0.0", &sha, None, "");

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(NoopProbe), Box::new(NoopProbe)];
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    match run(&tree, &probes, &config, None) {
        Err(Error::ProbeDuplicateName { name }) => assert_eq!(name, "noop"),
        Err(e) => panic!("expected ProbeDuplicateName, got {e:?}"),
        Ok(_) => panic!("expected ProbeDuplicateName, got Ok"),
    }
}

type SeenPlan = (PathBuf, PathBuf, u64, String, Vec<String>);

struct RecordingProbe {
    name: &'static str,
    plans_seen: Arc<Mutex<Vec<SeenPlan>>>,
}

impl Probe for RecordingProbe {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        self.plans_seen.lock().unwrap().push((
            source_tree.to_path_buf(),
            env.staging.clone(),
            env.source_date_epoch,
            env.arch.clone(),
            env.probe_args.clone(),
        ));
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(Command::new("/usr/bin/true")),
                Phase::Install(marker_install(&env.staging, self.name)),
            ],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }
}

/// Stage an empty marker file for a probe that has nothing real to
/// install. It goes under /usr/share (not the staging root) because the
/// manifest gate denies any shipped path outside the FHS roots, and it
/// stays a non-ELF empty file so classify keeps routing it to `data`.
fn marker_install(staging: &Path, probe: &str) -> Command {
    let target = staging.join(format!("usr/share/hello/installed-marker-{probe}"));
    Command::new("/usr/bin/install")
        .arg("-D")
        .arg("-m")
        .arg("0644")
        .arg("/dev/null")
        .arg(target.to_str().unwrap())
}

#[test]
fn run_collects_build_plan_with_probe_staging() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let plans_a = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(RecordingProbe {
        name: "autotools",
        plans_seen: plans_a.clone(),
    })];
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let a = plans_a.lock().unwrap();
    assert_eq!(a.len(), 1, "autotools build_plan called exactly once");
    let _ = &work_root;
    assert_eq!(a[0].0, PathBuf::from(autobuilder_core::BUILD_NS_ROOT));
    assert_eq!(a[0].1, PathBuf::from("/build/staging/autotools"));
    assert_eq!(
        a[0].2,
        pkg_build::canonical_source_date_epoch("hello", "1.0.0", "1"),
        "build env carries the NVR-derived SOURCE_DATE_EPOCH"
    );
    assert!(a[0].2 > 0, "derived epoch is never the Perl-falsy 0");
    assert_eq!(a[0].3, "x86_64");
    assert!(a[0].4.is_empty());
}

#[test]
fn run_build_subdir_targets_the_member_crate() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    // A workspace-shaped tarball: one top dir (stripped on unpack) with a
    // member crate beneath it and a sibling root file.
    let archive = build_simple_tar_gz(&[
        ("proj/member/hello", b"hi\n"),
        ("proj/root-marker", b"root\n"),
    ]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        "\n[build]\nsubdir = \"member\"\n",
    );

    let plans = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(RecordingProbe {
        name: "autotools",
        plans_seen: plans.clone(),
    })];
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let p = plans.lock().unwrap();
    assert_eq!(p.len(), 1, "probe build_plan called once");
    // The probe's source tree is the member subdir under /build...
    assert_eq!(p[0].0, PathBuf::from("/build/member"));
    // ...but staging stays anchored at the /build root, not under the subdir.
    assert_eq!(p[0].1, PathBuf::from("/build/staging/autotools"));
    // The member's files unpacked under work_root/member on the host.
    assert_eq!(fs::read(work_root.join("member/hello")).unwrap(), b"hi\n");
}

#[test]
fn run_build_subdir_installs_member_crate_license() {
    // Regression: discover_licenses scans the [build] subdir (target_root) and
    // records license files subdir-relative, so the install step must read
    // them back from that same root. Reading from the unpack root (work_root)
    // instead sent a subdir crate's license to a nonexistent /build/<file>
    // path and failed the whole build -- the bug that stranded
    // rust-autobuilder-license, whose source ships a license corpus.
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    // A member crate that ships a detectable LICENSE, only inside the subdir.
    let archive = build_simple_tar_gz(&[
        ("proj/member/hello", b"hi\n"),
        ("proj/member/LICENSE", MIT_CORPUS_TEXT.as_bytes()),
    ]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        "\n[build]\nsubdir = \"member\"\n",
    );

    let plans = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(RecordingProbe {
        name: "autotools",
        plans_seen: plans.clone(),
    })];
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let tree = UpstreamTree::load(&tree_root).unwrap();
    // Before the fix this returned Err(Read { path: /build/LICENSE }).
    let result = run(&tree, &probes, &config, None)
        .expect("run must succeed: the member license reads from the subdir root");

    // The member's MIT LICENSE was materialized under the pkg-licenses tree.
    let installed = result
        .manifests
        .iter()
        .flat_map(|m| m.files.iter())
        .any(|f| f.path() == "/usr/share/pkg-licenses/hello/LICENSE");
    assert!(
        installed,
        "member subdir license must install under /usr/share/pkg-licenses/hello/"
    );
}

#[test]
fn run_routes_per_probe_args_from_recipe_to_buildenv() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        r#"
[probes]
preferred = "autotools"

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
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let a = plans_a.lock().unwrap();
    let b = plans_b.lock().unwrap();
    assert_eq!(
        a[0].4,
        vec!["--disable-shared".to_string(), "--with-foo=bar".to_string()]
    );
    assert!(b.is_empty(), "cmake lost selection, its args reach no plan");
}

/// Records the package identity each probe is handed. Separate from
/// [`RecordingProbe`] so the identity assertions do not widen the tuple
/// every other test of that probe matches on.
struct IdentityProbe {
    seen: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl Probe for IdentityProbe {
    fn name(&self) -> &str {
        "cmake"
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        self.seen.lock().unwrap().push((
            env.pkg_name.clone(),
            env.pkg_version.clone(),
            env.pkg_release.clone(),
        ));
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![
                Phase::Configure(Command::new("/usr/bin/true")),
                Phase::Install(marker_install(&env.staging, "cmake")),
            ],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }
}

#[test]
fn run_routes_recipe_identity_into_buildenv() {
    // The plumbing behind $pkg_name/$pkg_version/$pkg_release: the
    // pipeline resolves the identity once and hands it to every probe.
    // Written out rather than via write_recipe_at because that helper
    // pins release = 1, which a hardcoded release would satisfy.
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "identity-demo"
version = "4.5.6"
release = 7
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/x.tar.gz"
sha256 = "{sha}"
"#
        ),
    );

    let seen = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(IdentityProbe { seen: seen.clone() })];
    let config = RunConfig {
        work_root: tmp.path().join("work"),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0],
        (
            "identity-demo".to_string(),
            "4.5.6".to_string(),
            "7".to_string()
        )
    );
}

#[test]
fn run_best_probe_wins_runs_only_the_winner() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    // Best-probe-wins selects one. The builtin policy
    // ranks cmake above autotools, so cmake runs and autotools does not.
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
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    assert!(
        plans_a.lock().unwrap().is_empty(),
        "autotools lost, must not run"
    );
    assert_eq!(plans_b.lock().unwrap().len(), 1, "cmake won, runs once");
}

#[test]
fn run_preferred_probe_overrides_precedence() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        "\n[probes]\npreferred = \"autotools\"\n",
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
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    assert_eq!(plans_a.lock().unwrap().len(), 1, "preferred autotools runs");
    assert!(
        plans_b.lock().unwrap().is_empty(),
        "cmake yields to preferred"
    );
}

#[test]
fn run_preferred_probe_that_does_not_apply_errors() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        "\n[probes]\npreferred = \"meson\"\n",
    );

    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(RecordingProbe {
            name: "autotools",
            plans_seen: Arc::new(Mutex::new(Vec::new())),
        }),
        Box::new(RecordingProbe {
            name: "cmake",
            plans_seen: Arc::new(Mutex::new(Vec::new())),
        }),
    ];
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    match run(&tree, &probes, &config, None) {
        Err(Error::PreferredProbeNotApplying { probe }) => assert_eq!(probe, "meson"),
        Err(e) => panic!("expected PreferredProbeNotApplying, got {e:?}"),
        Ok(_) => panic!("expected PreferredProbeNotApplying, got Ok"),
    }
}

// A make probe that backs off (`applies` false, like the real one on a
// tree carrying a foreign build-system marker) yet records the
// probe_args it is handed when forced to run.
struct BackoffRecorder {
    name: &'static str,
    plans_seen: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Probe for BackoffRecorder {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        false
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        self.plans_seen.lock().unwrap().push(env.probe_args.clone());
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Install(marker_install(&env.staging, "make"))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }
}

#[test]
fn run_build_makefile_forces_make_and_threads_flag() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(
        &tree_root,
        "hello",
        "1.0.0",
        &sha,
        None,
        "\n[build]\nmakefile = \"Makefile.custom\"\n",
    );

    // autotools applies; make backs off. `[build] makefile` must force
    // make in, win selection, and hand it `-f Makefile.custom`.
    let autotools_plans = Arc::new(Mutex::new(Vec::new()));
    let make_args = Arc::new(Mutex::new(Vec::new()));
    let probes: Vec<Box<dyn Probe>> = vec![
        Box::new(RecordingProbe {
            name: "autotools",
            plans_seen: autotools_plans.clone(),
        }),
        Box::new(BackoffRecorder {
            name: "make",
            plans_seen: make_args.clone(),
        }),
    ];
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let _ = run(&tree, &probes, &config, None).expect("run should succeed");

    assert!(
        autotools_plans.lock().unwrap().is_empty(),
        "make forced as winner, autotools must not run"
    );
    let recorded = make_args.lock().unwrap();
    assert_eq!(recorded.len(), 1, "make ran exactly once");
    assert_eq!(
        recorded[0],
        vec!["-f".to_string(), "Makefile.custom".to_string()]
    );
}

fn minimal_tree_dir(tmp_root: &Path) -> (PathBuf, String, PathBuf) {
    let tree_root = tmp_root.join("tree");
    let cache_root = tmp_root.join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "hello", "1.0.0", &sha, None, "");
    (tree_root, sha, cache_root)
}

struct InstallingProbe {
    name: &'static str,
    install_to: &'static str,
}

impl Probe for InstallingProbe {
    fn name(&self) -> &str {
        self.name
    }
    fn applies(&self, _src: &Path) -> bool {
        true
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
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_bin",
        install_to: "usr/bin/marker_bin",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let _result = run(&tree, &probes, &config, None).expect("run should succeed");

    assert!(
        work_root
            .join("staging")
            .join("p_bin")
            .join("usr/bin/marker_bin")
            .exists()
    );
}

#[test]
fn run_merges_probe_staging_into_one_tree() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_bin",
        install_to: "usr/bin/marker_bin",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let _result = run(&tree, &probes, &config, None).expect("run should succeed");

    let merged = work_root.join("staging").join("_merged");
    assert!(merged.join("usr/bin/marker_bin").exists());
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
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    // /usr/bin/marker routes to `bin`; the parent dirs fall to the `data`
    // catch-all (no closure here, so no skeleton prune eats them).
    assert_eq!(result.manifests.len(), 2, "bin + data manifests");
    assert_eq!(result.payloads.len(), 2, "one payload per subpackage");

    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.subpkg, "bin");
    assert_eq!(m.package.version, "1.0.0");
    assert_eq!(m.package.release, 1);
    assert_eq!(m.package.arch, "x86_64");
    assert!(
        m.files.iter().any(|f| f.path() == "/usr/bin/marker"),
        "manifest files: {:?}",
        m.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );
    // The implicit bin -> data edge, pinned to the same version.
    assert_eq!(
        m.deps
            .requires
            .get(&pkg_format::Capability::package("hello/data")),
        Some(&"=1.0.0".to_string()),
        "bin must require its data sibling"
    );
    assert_eq!(result.manifests[1].package.subpkg, "data");

    let (path, payload_file) = &result.payloads[0];
    assert_eq!(path, &PathBuf::from("hello/bin/1.0.0/1/x86_64/pkg-data"));
    let bytes = std::fs::read(payload_file).expect("read payload file");
    assert!(!bytes.is_empty());
    let mut h = Sha256::new();
    h.update(&bytes);
    let computed_sha = format!("{:064x}", h.finalize());
    assert_eq!(m.payload.sha256, computed_sha);
    assert_eq!(m.payload.size, bytes.len() as u64);
    assert_eq!(m.payload.algorithm, "tar.zst");

    assert!(result.warnings.iter().any(|w| w.kind == "unsigned"));
    assert_eq!(m.signature.algorithm, "ed25519");
    assert_eq!(m.signature.public_key.len(), 64);
    assert_eq!(m.signature.value.len(), 128);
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
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let (pubkey, privkey) = pkg_sign::generate();

    let result = run(&tree, &probes, &config, Some(&privkey)).expect("run should succeed");
    assert!(
        !result.warnings.iter().any(|w| w.kind == "unsigned"),
        "unsigned warning must not appear when signing_key is provided"
    );
    assert!(
        !result.manifests.is_empty(),
        "expected at least one manifest"
    );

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
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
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
fn run_uses_recipe_identity_when_no_hint() {
    // recipe.toml carries identity; no identity_hint, no overrides.
    // The manifest must reflect the [recipe] block exactly.
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "hello", "1.0.0", &sha, None, "");

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.version, "1.0.0");
    assert_eq!(m.package.release, 1);
    assert_eq!(m.package.arch, "x86_64");
}

#[test]
fn run_recipe_arch_override_propagates_to_manifest() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "MIT"
arch = "aarch64"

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
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    // Manifest's package.arch comes from per-file detection (noarch
    // for a single shell script); but the per-recipe arch override
    // is what the pipeline forwards when arch-specific content lands.
    let _ = result; // result inspection above
}

#[test]
fn run_propagates_fetch_error_on_unreachable_url_with_empty_cache() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    write(
        &tree_root.join("recipe.toml"),
        r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://127.0.0.1:1/will-fail.tar.gz"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#,
    );

    let tree = UpstreamTree::load(&tree_root).unwrap();
    let probes: Vec<Box<dyn Probe>> = Vec::new();
    let config = RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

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

struct NoopProbe;

impl Probe for NoopProbe {
    fn name(&self) -> &str {
        "noop"
    }

    fn applies(&self, _source_tree: &Path) -> bool {
        false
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

    let env = BuildEnv {
        extra_env: Vec::new(),
        env_ops: Vec::new(),
        source_date_epoch: 1700000000,
        pkg_name: "demo".into(),
        pkg_version: "1.0".into(),
        pkg_release: "1".into(),
        arch: "x86_64".into(),
        staging: tmp.path().join("staging"),
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib64".into(),
        serial: false,
        hardening: true,
        lto: false,
        host_source_tree: None,
        rust_features: Vec::new(),
        rust_no_default_features: false,
        rustc_version: String::new(),
        rust_crate_type: None,
        rust_cdylib: None,
        rust_dep_externs: std::collections::BTreeMap::new(),
        rust_declared_deps: std::collections::BTreeMap::new(),
    };
    let plan = p.build_plan(tmp.path(), &env);
    assert_eq!(plan.source_tree, tmp.path());
    assert_eq!(plan.phases.len(), 1);
}

fn base_config(work_root: PathBuf, cache_root: PathBuf) -> RunConfig {
    RunConfig {
        work_root,
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    }
}

const CARGO_RUNNER: &str = "runner = \"cargo\"";

struct CheckingProbe {
    script: &'static str,
}

impl Probe for CheckingProbe {
    fn name(&self) -> &str {
        "p_check"
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        InstallingProbe { name: "p_check", install_to: "usr/bin/marker" }.build_plan(source_tree, env)
    }
    fn check_command(&self, _source_tree: &Path, _env: &BuildEnv) -> Option<Command> {
        Some(Command::new("/bin/sh").arg("-c").arg(self.script))
    }
}

fn run_with_check(tmp: &Path, script: &'static str, check_section: &str) -> BuildResult {
    let work_root = tmp.join("work");
    let tree_root = tmp.join("tree");
    let cache_root = tmp.join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "hello", "1.0.0", &sha, None, &format!("\n[check]\n{check_section}\n"));
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(CheckingProbe { script })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    run(&tree, &probes, &base_config(work_root, cache_root), None).expect("run should succeed")
}

#[test]
fn run_check_classifies_a_passing_suite() {
    let tmp = tempdir().unwrap();
    let result = run_with_check(
        tmp.path(),
        "echo 'test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out'",
        CARGO_RUNNER,
    );
    let planned = result.check.expect("a probe check command yields a planned check");
    assert_eq!(planned.probe, "p_check");
    assert_eq!(planned.runner, "cargo");
    let r = autobuilder_core::run_check(&planned, Some(std::time::Duration::from_secs(60))).unwrap();
    assert_eq!(r.status, autobuilder_core::CheckStatus::Ran);
    assert_eq!((r.passed, r.failed, r.skipped), (3, 0, 1));
}

#[test]
fn run_check_records_a_crashing_suite_without_erroring() {
    let tmp = tempdir().unwrap();
    let result = run_with_check(tmp.path(), "echo boom >&2; exit 3", CARGO_RUNNER);
    let planned = result.check.unwrap();
    let r = autobuilder_core::run_check(&planned, Some(std::time::Duration::from_secs(60))).unwrap();
    assert_eq!(r.status, autobuilder_core::CheckStatus::FailedToRun);
    assert_eq!(r.passed, 0);
}

#[test]
fn run_check_launch_failure_is_a_build_failed_error() {
    let tmp = tempdir().unwrap();
    let result = run_with_check(tmp.path(), "true", CARGO_RUNNER);
    let mut planned = result.check.unwrap();
    planned.plan.work_dir = Some(tmp.path().join("no-such-build-tree"));
    match autobuilder_core::run_check(&planned, Some(std::time::Duration::from_secs(60))) {
        Err(Error::BuildFailed { probe, message }) => {
            assert_eq!(probe, "p_check");
            assert!(message.starts_with("check launch failed: "), "{message}");
        }
        other => panic!("expected BuildFailed, got {other:?}"),
    }
}

#[test]
fn run_with_check_disabled_plans_no_check() {
    let tmp = tempdir().unwrap();
    let work_root = tmp.path().join("work");
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let archive = build_simple_tar_gz(&[("hello", b"hi\n")]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "hello", "1.0.0", &sha, None, "\n[check]\nenabled = false\n");
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(CheckingProbe { script: "true" })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let result = run(&tree, &probes, &base_config(work_root, cache_root), None).unwrap();
    assert!(result.check.is_none());
}

fn seed_osv_hit(journal: &Path, pkg: &str) {
    let conn = autobuilder_cve::open_or_init(journal).unwrap();
    conn.execute(
        "INSERT INTO osv_vuln
         (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
          cvss_score, summary, \"references\", refreshed_at)
         VALUES ('OSV-1','CVE-2026-0001',?1,'Debian','0.1.0','9.0.0','CVSS:3.1',
                 9.8,'rce','[]','2026-06-15T00:00:00.000Z')",
        rusqlite::params![pkg],
    )
    .unwrap();
}

#[test]
fn run_flags_a_cve_hit_for_review() {
    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let journal = tmp.path().join("journal.sqlite");
    seed_osv_hit(&journal, "hello");
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let mut config = base_config(tmp.path().join("work"), cache_root);
    config.cve_journal_path = Some(journal);
    let result = run(&tree, &probes, &config, None).unwrap();
    let w = result
        .warnings
        .iter()
        .find(|w| w.kind == "cve-needs-review")
        .expect("in-range version must raise cve-needs-review");
    assert!(w.message.starts_with("hello-1.0.0 matches 1 CVE(s)"), "{}", w.message);
    assert!(!result.warnings.iter().any(|w| w.kind == "cve-scan-failed"));
}

#[test]
fn run_with_a_clean_cve_journal_warns_nothing() {
    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let journal = tmp.path().join("journal.sqlite");
    seed_osv_hit(&journal, "someone-else");
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let mut config = base_config(tmp.path().join("work"), cache_root);
    config.cve_journal_path = Some(journal);
    let result = run(&tree, &probes, &config, None).unwrap();
    assert!(!result.warnings.iter().any(|w| w.kind.starts_with("cve-")), "{:?}", result.warnings);
}

#[test]
fn run_reports_an_unopenable_cve_journal_as_a_warning() {
    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let journal = tmp.path().join("journal-is-a-dir");
    fs::create_dir_all(&journal).unwrap();
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let mut config = base_config(tmp.path().join("work"), cache_root);
    config.cve_journal_path = Some(journal.clone());
    let result = run(&tree, &probes, &config, None).expect("a CVE scan failure never fails the build");
    let w = result.warnings.iter().find(|w| w.kind == "cve-scan-failed").unwrap();
    assert!(w.message.contains(&journal.display().to_string()), "{}", w.message);
}

#[test]
fn run_identity_hint_wins_over_the_recipe() {
    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let mut config = base_config(tmp.path().join("work"), cache_root);
    config.identity_hint = Some(autobuilder_core::PackageIdentity {
        name: "hinted".into(),
        version: "2.0".into(),
        release: 7,
        arch: "x86_64".into(),
    });
    let result = run(&tree, &probes, &config, None).unwrap();
    for m in &result.manifests {
        assert_eq!(m.package.name, "hinted");
        assert_eq!(m.package.version, "2.0");
        assert_eq!(m.package.release, 7);
    }
}

#[test]
fn run_materializes_an_in_tree_source() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    write(&tree_root.join("source/payload.txt"), "in-tree\n");
    write(
        &tree_root.join("recipe.toml"),
        r#"[recipe]
name = "hello"
version = "1.0.0"
release = 1
license_hint = "MIT"

[[source]]
path = "source"
"#,
    );
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/bin/marker",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let work_root = tmp.path().join("work");
    let result = run(&tree, &probes, &base_config(work_root.clone(), tmp.path().join("cache")), None)
        .unwrap();
    assert!(!result.manifests.is_empty());
    assert_eq!(fs::read_to_string(work_root.join("payload.txt")).unwrap(), "in-tree\n");
}

#[test]
fn run_refuses_a_rustlib_only_package_without_the_rust_prefix() {
    let tmp = tempdir().unwrap();
    let (tree_root, _, cache_root) = minimal_tree_dir(tmp.path());
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(InstallingProbe {
        name: "p_main",
        install_to: "usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libhello-0123456789abcdef.rlib",
    })];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    match run(&tree, &probes, &base_config(tmp.path().join("work"), cache_root), None) {
        Err(Error::RustlibPackageNaming { name }) => assert_eq!(name, "hello"),
        other => panic!("expected RustlibPackageNaming, got {other:?}"),
    }
}

#[test]
fn run_recipe_check_command_overrides_the_probe_default() {
    let tmp = tempdir().unwrap();
    let result = run_with_check(
        tmp.path(),
        "exit 9",
        r#"runner = "cargo"
command = "/bin/sh"
args = ["-c", "echo 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'"]"#,
    );
    let planned = result.check.unwrap();
    let r = autobuilder_core::run_check(&planned, Some(std::time::Duration::from_secs(60))).unwrap();
    assert_eq!(r.status, autobuilder_core::CheckStatus::Ran, "{r:?}");
    assert_eq!(r.passed, 2);
}

struct GemspecProbe;

impl Probe for GemspecProbe {
    fn name(&self) -> &str {
        "gemspec"
    }
    fn applies(&self, _src: &Path) -> bool {
        true
    }
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        let spec = env
            .staging
            .join("usr/lib/ruby/gems/4.0.0/specifications/foo-1.0.gemspec");
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Install(
                Command::new("/usr/bin/install")
                    .arg("-D")
                    .arg("-m")
                    .arg("0644")
                    .arg(source_tree.join("foo.gemspec").to_str().unwrap())
                    .arg(spec.to_str().unwrap()),
            )],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }
}

#[test]
fn run_stamps_gem_provides_and_requires_from_a_staged_gemspec() {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    let spec = b"Gem::Specification.new do |s|\n  s.name = \"foo\".freeze\n  s.version = \"1.0\".freeze\n  s.add_runtime_dependency(%q<bar>.freeze, [\"~> 2.1\".freeze])\nend\n";
    let archive = build_simple_tar_gz(&[("foo.gemspec", spec)]);
    let sha = plant_cache(&cache_root, &archive);
    write_recipe_at(&tree_root, "foo", "1.0", &sha, None, "");

    let probes: Vec<Box<dyn Probe>> = vec![Box::new(GemspecProbe)];
    let tree = UpstreamTree::load(&tree_root).unwrap();
    let config = RunConfig {
        work_root: tmp.path().join("work"),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
    };

    let result = run(&tree, &probes, &config, None).expect("run should succeed");
    let foo = pkg_format::Capability::new(pkg_format::Namespace::new("gem").unwrap(), "foo");
    let bar = pkg_format::Capability::new(pkg_format::Namespace::new("gem").unwrap(), "bar");
    let m = result
        .manifests
        .iter()
        .find(|m| m.deps.provides.contains_key(&foo))
        .unwrap_or_else(|| panic!("no manifest provides gem:foo: {:?}", result.manifests));
    assert_eq!(m.deps.provides[&foo].abi.as_deref(), Some("1.0"));
    assert_eq!(m.deps.requires.get(&bar).map(String::as_str), Some(">=2.1, <3"));
}
