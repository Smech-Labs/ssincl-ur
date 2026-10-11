//! Retraction against repos published by the real repo-server writer.

mod common;

use common::sha256_hex;
use dispatch_tui::client::Snapshot;
use dispatch_tui::error::Error;
use dispatch_tui::ops::retract::{self, Nvra, Scope};
use dispatch_tui::ops::topology::Topology;
use repo_server::{Nvr, PinSet, PublishItem, Repo};
use std::path::{Path, PathBuf};

struct Fx {
    dir: tempfile::TempDir,
    root: PathBuf,
    topo: Topology,
    snap: Snapshot,
}

const REPO: &str = "Sandcastle-Base";

fn item(dir: &Path, subpkg: &str, version: &str) -> PublishItem {
    let payload = format!("{subpkg}-{version}").into_bytes();
    let sha = sha256_hex(&payload);
    let file = common::regular(&format!("/usr/share/openssl/{subpkg}"), 0o644, "11".repeat(32), 0);
    let mut m = common::manifest("openssl", subpkg, version, 1, sha.clone(), vec![file]);
    m.payload.size = payload.len() as u64;
    m.license.spdx = "Apache-2.0".into();
    let payload_path = dir.join(format!("{subpkg}-{version}.pkg-data"));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: "openssl".into(),
        subpkg: subpkg.into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

fn seed() -> (String, pkg_tuf::Signer) {
    let (_, private) = pkg_sign::generate();
    let hex = hex::encode(private.to_bytes().as_slice());
    let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
    (hex, signer)
}

/// openssl 3.5.7-1 current, 4.0.1-1 superseded, both with bin and lib.
fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos").join(REPO);
    let (hex, signer) = seed();
    let seed_path = dir.path().join(format!("{REPO}.seed"));
    std::fs::write(&seed_path, format!("{hex}\n")).unwrap();

    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let items: Vec<PublishItem> = ["3.5.7", "4.0.1"]
        .iter()
        .flat_map(|v| [item(dir.path(), "bin", v), item(dir.path(), "lib", v)])
        .collect();
    repo.publish_layer(&items, None, Some(&signer)).unwrap();
    let pins = PinSet {
        current: [(
            "openssl".to_string(),
            Nvr {
                version: "3.5.7".into(),
                release: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    repo.publish_layer(&[], Some(&pins), Some(&signer)).unwrap();

    let topo: Topology = toml::from_str(&format!(
        "[[stage_repos]]\nname = \"{REPO}\"\nroot = \"{}\"\n",
        root.display()
    ))
    .unwrap();
    let snap = snapshot(&seed_path);
    Fx {
        dir,
        root,
        topo,
        snap,
    }
}

fn snapshot(seed_path: &Path) -> Snapshot {
    serde_json::from_str(&format!(
        r#"{{"repos":[{{"name":"{REPO}","trust":{{"trust_root_path":"/t.json",
            "has_signing_key":true,"signing_key_path":"{}"}}}}]}}"#,
        seed_path.display()
    ))
    .unwrap()
}

impl Fx {
    fn key(&self, subpkg: &str, version: &str) -> String {
        format!("pkgs/openssl/{subpkg}/{version}/1/x86_64/pkg-meta")
    }

    fn lose(&self, version: &str) {
        for s in ["bin", "lib"] {
            std::fs::remove_file(self.root.join(self.key(s, version))).unwrap();
        }
    }

    fn meta(&self, f: &str) -> Vec<u8> {
        std::fs::read(self.root.join("metadata").join(f)).unwrap()
    }

    fn plan(&self, version: &str, scope: Scope) -> Result<retract::Plan, Error> {
        retract::plan(&self.topo, &self.snap, REPO, &nvra(version), scope)
    }
}

fn nvra(version: &str) -> Nvra {
    Nvra {
        name: "openssl".into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
    }
}

fn refusal(r: Result<retract::Plan, Error>) -> String {
    match r {
        Err(Error::Refused { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_coordinate_is_read_from_both_ends_of_a_multi_segment_subpkg() {
    let n = Nvra::from_key("pkgs/glibc/lang/be\\x40latin/2.42/3/noarch/pkg-meta").unwrap();
    assert_eq!(n.name, "glibc");
    assert_eq!((n.version.as_str(), n.release), ("2.42", 3));
    assert_eq!(n.arch, "noarch");
    assert!(Nvra::from_key("pkgs/glibc/2.42/3/noarch/pkg-meta").is_none());
    assert!(Nvra::from_key("metadata/archive.json").is_none());
}

#[test]
fn lookup_shows_each_build_with_its_subpackages_state() {
    let f = fixture();
    f.lose("4.0.1");
    let builds = retract::lookup(&f.root, "openssl").unwrap();
    let got: Vec<(String, usize, usize, usize)> = builds
        .iter()
        .map(|b| {
            (
                b.nvra.version.clone(),
                b.subpkgs.len(),
                b.on_disk(),
                b.current(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("3.5.7".to_string(), 2, 2, 2),
            ("4.0.1".to_string(), 2, 0, 0)
        ]
    );
    let names: Vec<String> = builds[1].subpkgs.iter().map(|s| s.name()).collect();
    assert_eq!(names, vec!["bin", "lib"]);
}

#[test]
fn missing_builds_collapses_subpackages_to_one_build() {
    let keys = [
        (REPO, "pkgs/openssl/bin/4.0.1/1/x86_64/pkg-meta"),
        (REPO, "pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta"),
        (
            "Sandcastle-Common",
            "pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta",
        ),
    ];
    let got = retract::missing_builds(keys.into_iter());
    assert_eq!(
        got,
        vec![
            (REPO.to_string(), nvra("4.0.1")),
            ("Sandcastle-Common".to_string(), nvra("4.0.1")),
        ]
    );
}

/// The Sandcastle/Base shape: a superseded build in archive.json with every pkg-meta gone.
#[test]
fn a_build_gone_from_disk_is_retracted_and_the_chain_still_verifies() {
    let f = fixture();
    f.lose("4.0.1");
    let plan = f.plan("4.0.1", Scope::Missing).unwrap();
    assert!(
        plan.notes.iter().all(|n| !n.contains("current pin")),
        "{:?}",
        plan.notes
    );

    let out = retract::apply(&plan).unwrap();
    assert_eq!(
        out.removed_keys,
        vec![f.key("bin", "4.0.1"), f.key("lib", "4.0.1")]
    );
    assert!(out.removed_files.is_empty());

    let left: Vec<String> = retract::lookup(&f.root, "openssl")
        .unwrap()
        .into_iter()
        .map(|b| b.nvra.version)
        .collect();
    assert_eq!(left, vec!["3.5.7"]);
    assert!(f.root.join(f.key("bin", "3.5.7")).exists());

    let root = pkg_tuf::verify_root(&f.meta("1.root.json"), None).unwrap();
    pkg_tuf::verify_chain(
        &root,
        &f.meta("timestamp.json"),
        &f.meta("snapshot.json"),
        &f.meta("targets.json"),
    )
    .expect("the re-signed chain verifies");
}

#[test]
fn the_missing_scope_refuses_a_build_that_still_has_pkg_meta_on_disk() {
    let f = fixture();
    std::fs::remove_file(f.root.join(f.key("lib", "4.0.1"))).unwrap();
    let why = refusal(f.plan("4.0.1", Scope::Missing));
    assert!(why.contains("still has pkg-meta on disk for bin"), "{why}");
    assert!(
        why.contains("dispatch-tui retract Sandcastle-Base openssl 4.0.1-1 x86_64"),
        "{why}"
    );
}

#[test]
fn the_whole_scope_takes_the_files_still_on_disk_and_says_so_first() {
    let f = fixture();
    let plan = f.plan("4.0.1", Scope::Whole).unwrap();
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("deletes the pkg-meta still on disk")),
        "{:?}",
        plan.notes
    );
    let out = retract::apply(&plan).unwrap();
    assert_eq!(out.removed_files.len(), 2);
    assert!(!f.root.join(f.key("bin", "4.0.1")).exists());
}

#[test]
fn retracting_the_current_build_warns_about_the_current_set() {
    let f = fixture();
    let plan = f.plan("3.5.7", Scope::Whole).unwrap();
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("2 of them are the current pin")),
        "{:?}",
        plan.notes
    );
}

#[test]
fn a_seed_the_root_does_not_enroll_is_refused_before_anything_is_written() {
    let f = fixture();
    f.lose("4.0.1");
    let (other, _) = seed();
    let stray = f.dir.path().join("stray.seed");
    std::fs::write(&stray, other).unwrap();
    let snap = snapshot(&stray);
    let before = f.meta("targets.json");

    let why = refusal(retract::plan(
        &f.topo,
        &snap,
        REPO,
        &nvra("4.0.1"),
        Scope::Missing,
    ));
    assert!(why.contains("does not enroll"), "{why}");
    assert_eq!(f.meta("targets.json"), before);
}

#[test]
fn apply_refuses_when_a_pkg_meta_reappeared_after_the_plan() {
    let f = fixture();
    let keep = f.root.join(f.key("bin", "4.0.1"));
    let bytes = std::fs::read(&keep).unwrap();
    f.lose("4.0.1");
    let plan = f.plan("4.0.1", Scope::Missing).unwrap();
    std::fs::write(&keep, bytes).unwrap();
    let archive = f.meta("archive.json");

    match retract::apply(&plan) {
        Err(Error::Refused { reason }) => assert!(reason.contains("appeared on disk"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(f.meta("archive.json"), archive);
}

#[test]
fn an_unknown_build_and_an_unknown_repo_are_refused_with_what_exists() {
    let f = fixture();
    let why = refusal(f.plan("9.9.9", Scope::Whole));
    assert!(why.contains("names no openssl-9.9.9-1.x86_64"), "{why}");

    let why = refusal(retract::plan(
        &f.topo,
        &f.snap,
        "Nope",
        &nvra("4.0.1"),
        Scope::Whole,
    ));
    assert!(why.contains("Known repos: Sandcastle-Base"), "{why}");
}

#[test]
fn a_federated_mirror_is_refused() {
    let f = fixture();
    let topo: Topology = toml::from_str(&format!(
        "[[stage_repos]]\nname = \"{REPO}\"\nroot = \"{}\"\nurl = \"http://up/{REPO}\"\n",
        f.root.display()
    ))
    .unwrap();
    let why = refusal(retract::plan(
        &topo,
        &f.snap,
        REPO,
        &nvra("4.0.1"),
        Scope::Whole,
    ));
    assert!(why.contains("federated mirror"), "{why}");
}

/// No archive.json, and repo-server's retract matches only archive.json, so refuse up front.
#[test]
fn a_build_missing_from_archive_json_is_refused_with_the_migration() {
    let f = fixture();
    std::fs::remove_file(f.root.join("metadata/archive.json")).unwrap();
    let why = refusal(f.plan("3.5.7", Scope::Whole));
    assert!(
        why.contains("no archive.json entry for openssl-3.5.7-1.x86_64"),
        "{why}"
    );
    assert!(why.contains("predates the current/archive split"), "{why}");
}

#[test]
fn a_root_file_declaring_another_version_is_refused_before_anything_is_written() {
    let f = fixture();
    f.lose("4.0.1");
    let hex = std::fs::read_to_string(f.dir.path().join(format!("{REPO}.seed"))).unwrap();
    let signer =
        pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(hex.trim()).unwrap()).unwrap();
    let path = f.root.join("metadata/1.root.json");
    let mut root = pkg_tuf::Signed::<pkg_tuf::Root>::parse(&f.meta("1.root.json")).unwrap().signed;
    root.version = 5;
    std::fs::write(&path, signer.sign_role(root).unwrap().to_json_bytes().unwrap()).unwrap();
    let before = f.meta("targets.json");

    let why = refusal(f.plan("4.0.1", Scope::Missing));
    assert!(why.contains("declares version 5"), "{why}");
    assert_eq!(f.meta("targets.json"), before);
}

#[test]
fn a_missing_unreadable_or_malformed_seed_is_refused_with_its_path() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    f.lose("4.0.1");
    let plan = |seed: &Path| {
        refusal(retract::plan(&f.topo, &snapshot(seed), REPO, &nvra("4.0.1"), Scope::Missing))
    };

    let missing = f.dir.path().join("missing.seed");
    let why = plan(&missing);
    assert!(why.contains("does not exist"), "{why}");

    let bad = f.dir.path().join("bad.seed");
    std::fs::write(&bad, "not hex\n").unwrap();
    let why = plan(&bad);
    assert!(why.starts_with(&bad.display().to_string()), "{why}");

    if !rustix::process::geteuid().is_root() {
        let locked = f.dir.path().join("locked.seed");
        std::fs::write(&locked, "ab".repeat(32)).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let why = plan(&locked);
        assert!(why.contains("not readable by this process"), "{why}");
    }
}

#[test]
fn a_repo_with_no_gated_seed_path_is_refused() {
    let f = fixture();
    let snap: Snapshot = serde_json::from_str(&format!(
        r#"{{"repos":[{{"name":"{REPO}","trust":{{"trust_root_path":"/t.json","has_signing_key":true}}}}]}}"#
    ))
    .unwrap();
    let why = refusal(retract::plan(&f.topo, &snap, REPO, &nvra("4.0.1"), Scope::Whole));
    assert!(why.contains("no gated seed path for Sandcastle-Base"), "{why}");
}

#[test]
fn a_root_that_will_not_verify_or_is_absent_is_refused() {
    let f = fixture();
    f.lose("4.0.1");
    let path = f.root.join("metadata/1.root.json");
    let good = f.meta("1.root.json");
    std::fs::write(&path, b"{}").unwrap();
    let why = refusal(f.plan("4.0.1", Scope::Missing));
    assert!(why.contains("1.root.json does not verify"), "{why}");

    std::fs::remove_file(&path).unwrap();
    let why = refusal(f.plan("4.0.1", Scope::Missing));
    assert!(why.contains("has no root metadata to check the key against"), "{why}");
    std::fs::write(&path, good).unwrap();
    assert!(f.plan("4.0.1", Scope::Missing).is_ok());
}

#[test]
fn apply_refuses_a_build_retracted_since_the_plan() {
    let f = fixture();
    f.lose("4.0.1");
    let plan = f.plan("4.0.1", Scope::Missing).unwrap();
    retract::apply(&plan).unwrap();
    match retract::apply(&plan) {
        Err(Error::Refused { reason }) => assert!(reason.contains("no longer names"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_malformed_archive_json_is_a_wire_error_not_an_empty_repo() {
    let f = fixture();
    std::fs::write(f.root.join("metadata/archive.json"), b"{not json").unwrap();
    match retract::lookup(&f.root, "openssl") {
        Err(Error::Wire(m)) => assert!(m.contains("archive.json"), "{m}"),
        other => panic!("expected a wire error, got {other:?}"),
    }
}

#[test]
fn an_archive_that_cannot_be_read_refuses_the_lookup() {
    let f = fixture();
    let archive = f.root.join("metadata/archive.json");
    std::fs::remove_file(&archive).unwrap();
    std::fs::create_dir(&archive).unwrap();
    let e = retract::lookup(&f.root, "openssl").unwrap_err().to_string();
    assert!(e.contains("archive.json"), "{e}");
}
