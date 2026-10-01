//! The verifier, against synthetic repos built with the real signing and
//! TUF code so a fixture cannot drift from what the producer actually
//! writes.

mod common;

use common::sha256_hex;
use dispatch_tui::ops::verify::{self, Breadth, Options, Stage};
use pkg_tuf::RoleName;
use std::path::PathBuf;

struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
    signer: pkg_tuf::Signer,
}

/// A deployment with one native repo, laid out the way repo-server does.
fn deployment(name: &str) -> Repo {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos").join(name);
    std::fs::create_dir_all(root.join("metadata")).unwrap();

    let (_, private) = pkg_sign::generate();
    let signer = pkg_tuf::Signer::new(private).unwrap();

    let mut tuf_root = pkg_tuf::Root::new(1, "2099-01-01T00:00:00Z".to_string());
    for role in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut tuf_root, role, &signer).unwrap();
    }
    let signed = signer.sign_role(tuf_root).unwrap();
    std::fs::write(
        root.join("metadata/1.root.json"),
        signed.to_json_bytes().unwrap(),
    )
    .unwrap();

    Repo { dir, root, signer }
}

impl Repo {
    fn layout(&self) -> deploy_env::Layout {
        deploy_env::Layout::under(self.dir.path())
    }

    fn write_topology(&self, name: &str) {
        let p = self.layout().topology();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            format!(
                "[[stage_repos]]\nname = \"{name}\"\nroot = \"{}\"\n\
                 trust_root_path = \"/nonexistent\"\nkind = \"native\"\n",
                self.root.display()
            ),
        )
        .unwrap();
    }

    /// Roll metadata over whatever is currently in `pkgs/`.
    fn roll(&self, targets: Vec<(String, Vec<u8>)>) {
        let mut t = pkg_tuf::Targets::new(1, "2099-01-01T00:00:00Z".to_string());
        for (key, bytes) in &targets {
            let mut hashes = std::collections::BTreeMap::new();
            hashes.insert("sha256".to_string(), sha256_hex(bytes));
            t.targets.insert(
                key.clone(),
                pkg_tuf::TargetFile {
                    length: bytes.len() as u64,
                    hashes,
                    custom: None,
                },
            );
        }
        let signed_targets = self.signer.sign_role(t).unwrap();
        let tb = signed_targets.to_json_bytes().unwrap();
        std::fs::write(self.root.join("metadata/targets.json"), &tb).unwrap();

        let mut snap = pkg_tuf::Snapshot::new(1, "2099-01-01T00:00:00Z".to_string());
        snap.meta.insert(
            "targets.json".to_string(),
            meta_file(signed_targets.signed.version, &tb),
        );
        let signed_snap = self.signer.sign_role(snap).unwrap();
        let sb = signed_snap.to_json_bytes().unwrap();
        std::fs::write(self.root.join("metadata/snapshot.json"), &sb).unwrap();

        let mut ts = pkg_tuf::Timestamp::new(1, "2099-01-01T00:00:00Z".to_string());
        ts.meta.insert(
            "snapshot.json".to_string(),
            meta_file(signed_snap.signed.version, &sb),
        );
        let signed_ts = self.signer.sign_role(ts).unwrap();
        std::fs::write(
            self.root.join("metadata/timestamp.json"),
            signed_ts.to_json_bytes().unwrap(),
        )
        .unwrap();
    }

    fn verify(&self, opts: Options) -> verify::Report {
        verify::run(&self.layout(), &opts, &mut |_| {}).unwrap()
    }
}

fn meta_file(version: u64, bytes: &[u8]) -> pkg_tuf::MetaFile {
    let mut hashes = std::collections::BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256_hex(bytes));
    pkg_tuf::MetaFile {
        version,
        length: Some(bytes.len() as u64),
        hashes: Some(hashes),
    }
}

fn details(r: &verify::Report) -> Vec<String> {
    r.findings()
        .map(|f| format!("{:?}|{}|{}", f.stage, f.subject, f.detail))
        .collect()
}

#[test]
fn a_repo_that_has_never_published_is_skipped_not_failed() {
    let repo = deployment("Buildroot-9.1");
    std::fs::remove_dir_all(repo.root.join("metadata")).unwrap();
    repo.write_topology("Buildroot-9.1");
    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].skipped.as_deref(), Some("never published"));
}

#[test]
fn an_anchor_differing_only_in_whitespace_is_not_a_different_chain() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());

    // What `pkg repo add` installs: the same root, written out again. A
    // byte comparison would call this a different chain.
    let anchor = repo.layout().pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    let mut bytes = std::fs::read(repo.root.join("metadata/1.root.json")).unwrap();
    bytes.push(b'\n');
    std::fs::write(&anchor, bytes).unwrap();

    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
}

#[test]
fn an_anchor_from_a_different_key_is_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());

    // A root at the same version signed by somebody else entirely.
    let other = deployment("Other");
    let anchor = repo.layout().pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::copy(other.root.join("metadata/1.root.json"), &anchor).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("anchored to a different chain"), "{d:?}");
}

#[test]
fn a_target_the_metadata_pins_but_disk_does_not_have_is_a_finding() {
    let repo = deployment("Buildroot-1.5");
    repo.write_topology("Buildroot-1.5");
    // Pin a manifest, then never write it -- the retracted-release shape.
    repo.roll(vec![(
        "pkgs/zstd/lib/1.5.7/12/x86_64/pkg-meta".to_string(),
        b"whatever".to_vec(),
    )]);

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(
        d[0].contains("pinned by targets.json but not on disk"),
        "{d:?}"
    );
    assert_eq!(
        report.missing().collect::<Vec<_>>(),
        vec![("Buildroot-1.5", "pkgs/zstd/lib/1.5.7/12/x86_64/pkg-meta")]
    );
}

fn archive(keys: &[&str]) -> Vec<u8> {
    let targets: serde_json::Map<String, serde_json::Value> = keys
        .iter()
        .map(|k| {
            (
                k.to_string(),
                serde_json::json!({"length": 1, "hashes": {"sha256": "00"}}),
            )
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({"schema": 1, "targets": targets})).unwrap()
}

/// Sandcastle/Base listed openssl 4.0.1-1 in archive.json with every pkg-meta
/// gone from disk, and a full sweep reported the repo clean: a superseded
/// build is in no targets.json entry and in no directory walk.
#[test]
fn a_build_the_archive_lists_but_disk_does_not_have_is_missing() {
    let repo = deployment("Sandcastle-Base");
    repo.write_topology("Sandcastle-Base");
    let gone = "pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta";
    let bytes = archive(&[gone]);
    std::fs::write(repo.root.join("metadata/archive.json"), &bytes).unwrap();
    repo.roll(vec![("metadata/archive.json".to_string(), bytes)]);

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(
        d[0].contains("listed by archive.json but not on disk"),
        "{d:?}"
    );
    assert_eq!(
        report.missing().collect::<Vec<_>>(),
        vec![("Sandcastle-Base", gone)]
    );
}

#[test]
fn an_archive_that_fails_its_pin_names_nothing_missing() {
    let repo = deployment("Sandcastle-Base");
    repo.write_topology("Sandcastle-Base");
    let pinned = archive(&[]);
    repo.roll(vec![("metadata/archive.json".to_string(), pinned)]);
    std::fs::write(
        repo.root.join("metadata/archive.json"),
        archive(&["pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta"]),
    )
    .unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(
        d.iter().any(|x| x.contains("targets.json pins")),
        "the tampered archive itself should be the finding: {d:?}"
    );
    assert_eq!(report.missing().count(), 0, "{d:?}");
}

#[test]
fn a_clean_repo_with_no_targets_verifies() {
    let repo = deployment("Empty");
    repo.write_topology("Empty");
    repo.roll(Vec::new());
    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.counts.roots, 1);
}

#[test]
fn tampering_with_signed_metadata_breaks_the_chain() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());

    // Flip the version in targets.json without re-signing.
    let p = repo.root.join("metadata/targets.json");
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, text.replace("\"version\":1", "\"version\":2")).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(!d.is_empty(), "tampered targets.json verified clean");
    assert!(d.iter().any(|x| x.contains("Chain")), "{d:?}");
}

#[test]
fn a_root_that_does_not_verify_stops_the_repo_cold() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    let p = repo.root.join("metadata/1.root.json");
    let text = std::fs::read_to_string(&p).unwrap();
    // Corrupt the signature: everything downstream is meaningless now.
    std::fs::write(&p, text.replace("\"sig\":\"", "\"sig\":\"00")).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(d.iter().any(|x| x.contains("Anchor")), "{d:?}");
    assert_eq!(
        report.repos[0].skipped.as_deref(),
        Some("no verifiable root"),
        "a bad root must not be followed by manifest results"
    );
}

#[test]
fn a_root_file_declaring_another_version_stops_the_repo_cold() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    let p = repo.root.join("metadata/1.root.json");
    let mut root = pkg_tuf::Signed::<pkg_tuf::Root>::parse(&std::fs::read(&p).unwrap())
        .unwrap()
        .signed;
    root.version = 5;
    std::fs::write(&p, repo.signer.sign_role(root).unwrap().to_json_bytes().unwrap()).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(d.iter().any(|x| x.contains("declares version 5")), "{d:?}");
    assert_eq!(report.repos[0].skipped.as_deref(), Some("no verifiable root"));
}

#[test]
fn depth_and_breadth_bound_the_work() {
    let anchor_only = Options {
        depth: Stage::Anchor,
        breadth: Breadth::Current,
        contents: false,
    };
    let repo = deployment("Base");
    repo.write_topology("Base");
    // Pin a target that is absent -- stage 2 would flag it.
    repo.roll(vec![(
        "pkgs/x/lib/1/1/x86_64/pkg-meta".to_string(),
        b"x".to_vec(),
    )]);

    let shallow = repo.verify(anchor_only);
    assert!(shallow.clean(), "anchor depth must not reach manifests");
    assert_eq!(shallow.counts.manifests, 0);

    let deep = repo.verify(Options::quick());
    assert_eq!(details(&deep).len(), 1);
}

#[test]
fn every_finding_names_the_repo_it_came_from() {
    let repo = deployment("Buildroot-1.5");
    repo.write_topology("Buildroot-1.5");
    repo.roll(vec![(
        "pkgs/a/lib/1/1/x86_64/pkg-meta".to_string(),
        b"a".to_vec(),
    )]);
    let report = repo.verify(Options::quick());
    assert!(report.findings().all(|f| f.repo == "Buildroot-1.5"));
}

#[test]
fn findings_stream_as_they_are_found_not_only_at_the_end() {
    let repo = deployment("Buildroot-1.5");
    repo.write_topology("Buildroot-1.5");
    repo.roll(vec![(
        "pkgs/a/lib/1/1/x86_64/pkg-meta".to_string(),
        b"a".to_vec(),
    )]);
    let mut streamed = 0usize;
    let report = verify::run(&repo.layout(), &Options::quick(), &mut |ev| {
        if let verify::Event::Finding(_) = ev {
            streamed += 1;
        }
    })
    .unwrap();
    assert_eq!(streamed, report.findings().count());
    assert!(streamed > 0);
}

#[test]
fn a_missing_topology_is_an_error_not_an_empty_clean_report() {
    let dir = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(dir.path());
    let err = verify::run(&layout, &Options::quick(), &mut |_| {});
    assert!(err.is_err(), "a clean bill of health with no topology read");
}

#[test]
fn an_unreadable_intermediate_root_is_a_finding_not_the_end_of_the_chain() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    std::fs::create_dir(repo.root.join("metadata/2.root.json")).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(d.iter().any(|x| x.contains("2.root.json|root is unreadable")), "{d:?}");
    assert!(!report.clean());
}

#[test]
fn a_hole_in_the_root_chain_is_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    std::fs::copy(
        repo.root.join("metadata/1.root.json"),
        repo.root.join("metadata/3.root.json"),
    )
    .unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("2.root.json|missing while 3.root.json exists"), "{d:?}");
}

#[test]
fn an_unreadable_anchor_is_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    std::fs::create_dir_all(repo.layout().pkg_trust_root("Base")).unwrap();

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("trust anchor is unreadable"), "{d:?}");
}
