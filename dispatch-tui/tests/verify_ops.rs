//! The verifier, against repos built with the real signing and TUF code.

mod common;

use common::sha256_hex;
use dispatch_tui::ops::verify::{self, Breadth, Options, Stage};
use pkg_tuf::RoleName;
use std::path::PathBuf;

struct Repo {
    dir: tempfile::TempDir,
    root: PathBuf,
    signer: pkg_tuf::Signer,
    seed: [u8; 32],
}

/// A deployment with one native repo, laid out the way repo-server does.
fn deployment(name: &str) -> Repo {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repos").join(name);
    std::fs::create_dir_all(root.join("metadata")).unwrap();

    let (_, private) = pkg_sign::generate();
    let seed = *private.as_bytes();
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

    Repo {
        dir,
        root,
        signer,
        seed,
    }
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

    /// A signed `<name>` manifest with a real payload blob; returns its pin for `roll`.
    fn publish(&self, name: &str, content: &[u8], seed: [u8; 32]) -> (String, Vec<u8>) {
        let staging = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(staging.path().join("usr/bin")).unwrap();
        std::fs::write(staging.path().join("usr/bin").join(name), content).unwrap();
        let file = common::regular(
            &format!("/usr/bin/{name}"),
            0o755,
            sha256_hex(content),
            content.len() as u64,
        );
        let mut m = common::manifest(name, "bin", "1.0", 1, String::new(), vec![file]);
        let mut payload = Vec::new();
        pkg_payload::write_payload(staging.path(), &m, &mut payload).unwrap();
        m.payload.sha256 = sha256_hex(&payload);
        m.payload.size = payload.len() as u64;
        let blob = self.blob(&m.payload.sha256);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, &payload).unwrap();
        let bytes = self.sign_and_write(&mut m, seed);
        (format!("pkgs/{name}/bin/1.0/1/x86_64/pkg-meta"), bytes)
    }

    fn sign_and_write(&self, m: &mut pkg_format::Manifest, seed: [u8; 32]) -> Vec<u8> {
        let key = pkg_sign::PrivateKey::from_bytes(seed);
        m.signature.public_key = pkg_sign::encode_pubkey(&key.public_key());
        m.signature.value = pkg_sign::sign(&key, m).to_hex();
        let bytes = pkg_format::write(m);
        let path = self.root.join(format!(
            "pkgs/{}/{}/{}/{}/x86_64/pkg-meta",
            m.package.name, m.package.subpkg, m.package.version, m.package.release
        ));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        bytes
    }

    /// The 2026-10-03 cutover: an offline root and a new clerk, so v2 names
    /// the v1 key in no role at all. Returns the new clerk's seed.
    fn cutover(&mut self) -> [u8; 32] {
        let (_, private) = pkg_sign::generate();
        let new_seed = *private.as_bytes();
        let clerk = pkg_tuf::Signer::new(private).unwrap();
        let offline = pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
        let mut r2 = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".to_string());
        pkg_tuf::enroll(&mut r2, RoleName::Root, &offline).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut r2, role, &clerk).unwrap();
        }
        let env = self.signer.cosign(offline.sign_role(r2).unwrap()).unwrap();
        std::fs::write(
            self.root.join("metadata/2.root.json"),
            env.to_json_bytes().unwrap(),
        )
        .unwrap();
        self.signer = clerk;
        new_seed
    }

    /// Install the repo's own `<version>.root.json` as the client anchor.
    fn install_anchor(&self, version: u64) {
        let anchor = self.layout().pkg_trust_root(self.root.file_name().unwrap().to_str().unwrap());
        std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
        std::fs::copy(self.root.join(format!("metadata/{version}.root.json")), &anchor).unwrap();
    }

    fn blob(&self, sha: &str) -> PathBuf {
        self.root.join("data").join(&sha[0..2]).join(&sha[2..4]).join(sha)
    }

    fn manifest(&self, key: &str) -> pkg_format::Manifest {
        pkg_format::parse(&std::fs::read(self.root.join(key)).unwrap()).unwrap()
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

    // What `pkg repo add` installs: the same root, written out again.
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

/// A superseded build is in no targets.json entry and in no directory walk.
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

/// A pinned name comes from a tree the daemon's user writes, and every
/// finding about it is drawn on a root console.
#[test]
fn a_hostile_target_name_is_inert_in_findings_and_their_stream() {
    let repo = deployment("Buildroot-1.5");
    repo.write_topology("Buildroot-1.5");
    repo.roll(vec![(
        "pkgs/\x1b[2J\x1b]0;x\x07/lib/1/1/x86_64/pkg-meta".to_string(),
        b"a".to_vec(),
    )]);
    let mut streamed = Vec::new();
    let report = verify::run(&repo.layout(), &Options::quick(), &mut |ev| {
        if let verify::Event::Finding(f) = ev {
            streamed.push(f);
        }
    })
    .unwrap();
    let all: Vec<_> = report.findings().cloned().chain(streamed).collect();
    assert!(!all.is_empty());
    for f in &all {
        let text = format!("{}{}{}", f.repo, f.subject, f.detail);
        assert!(!text.chars().any(char::is_control), "{f:?}");
    }
    assert!(all.iter().any(|f| f.subject.contains("pkgs/?[2J?]0;x?/lib")), "{all:?}");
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

fn contents() -> Options {
    Options {
        contents: true,
        ..Options::pins()
    }
}

#[test]
fn a_signed_manifest_with_its_payload_verifies_clean() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pin = repo.publish("zstd", b"zstd binary", repo.seed);
    repo.roll(vec![pin]);

    let report = repo.verify(contents());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].counts.manifests, 1);
    assert_eq!(report.repos[0].counts.payloads, 1);
}

#[test]
fn a_manifest_signed_by_a_foreign_key_is_not_authorized() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let (_, foreign) = pkg_sign::generate();
    let pin = repo.publish("zstd", b"zstd binary", *foreign.as_bytes());
    repo.roll(vec![pin]);

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Manifests|pkgs/zstd/"), "{d:?}");
    assert!(d[0].contains("a key no root in the chain enrolled for targets"), "{d:?}");
}

#[test]
fn a_manifest_signed_by_a_retired_clerk_still_verifies() {
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let old = repo.publish("zstd", b"zstd binary", repo.seed);

    let new_seed = repo.cutover();
    let new = repo.publish("xz", b"xz binary", new_seed);
    repo.roll(vec![old, new]);

    let report = repo.verify(Options::full());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].counts.manifests, 2);
}

#[test]
fn an_evicted_build_needs_no_payload() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let (old, _) = repo.publish("zstd", b"zstd binary", repo.seed);
    let new = repo.publish("xz", b"xz binary", repo.seed);
    let archive = serde_json::to_vec(&serde_json::json!({"schema": 1, "targets": {
        &old: {"length": 1, "hashes": {"sha256": "00"}, "custom": {"evicted": "2026-10-31T00:00:00Z"}},
    }}))
    .unwrap();
    std::fs::write(repo.root.join("metadata/archive.json"), &archive).unwrap();
    std::fs::remove_file(repo.blob(&repo.manifest(&old).payload.sha256)).unwrap();
    repo.roll(vec![new, ("metadata/archive.json".to_string(), archive)]);

    let report = repo.verify(Options::full());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].counts.evicted, 1);
    assert_eq!(report.repos[0].counts.pinned_note(), "1 hash-pinned, 1 evicted");

    let manifests_only = Options { depth: verify::Stage::Manifests, ..Options::full() };
    assert_eq!(repo.verify(manifests_only).repos[0].counts.evicted, 1);
    assert_eq!(repo.verify(Options::quick()).repos[0].counts.pinned_note(), "1 hash-pinned");
}

/// A pin roll copies the evicted mark verbatim: a current build carrying it
/// still needs its payload.
#[test]
fn a_current_build_marked_evicted_still_needs_its_payload() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let old = repo.publish("zstd", b"zstd binary", repo.seed);
    let archive = serde_json::to_vec(&serde_json::json!({"schema": 1, "targets": {
        &old.0: {"length": 1, "hashes": {"sha256": "00"}, "custom": {"evicted": "2026-10-31T00:00:00Z"}},
    }}))
    .unwrap();
    std::fs::write(repo.root.join("metadata/archive.json"), &archive).unwrap();
    std::fs::remove_file(repo.blob(&repo.manifest(&old.0).payload.sha256)).unwrap();
    repo.roll(vec![old, ("metadata/archive.json".to_string(), archive)]);

    let d = details(&repo.verify(Options::full()));
    assert!(d.iter().any(|f| f.starts_with("Payloads|") && f.contains("is not on disk")), "{d:?}");
}

#[test]
fn an_unreadable_archive_is_one_finding_not_every_superseded_payload_missing() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let (old, _) = repo.publish("zstd", b"zstd binary", repo.seed);
    let new = repo.publish("xz", b"xz binary", repo.seed);
    let archive = b"{not json".to_vec();
    std::fs::write(repo.root.join("metadata/archive.json"), &archive).unwrap();
    std::fs::remove_file(repo.blob(&repo.manifest(&old).payload.sha256)).unwrap();
    repo.roll(vec![new.clone(), ("metadata/archive.json".to_string(), archive)]);

    let d = details(&repo.verify(Options::full()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Manifests|metadata/archive.json|will not read"), "{d:?}");

    std::fs::remove_file(repo.blob(&repo.manifest(&new.0).payload.sha256)).unwrap();
    let d = details(&repo.verify(Options::full()));
    assert!(d.iter().any(|f| f.starts_with("Payloads|") && f.contains("is not on disk")), "{d:?}");
}

/// An anchor advanced past a clerk: every client installing it refuses
/// that clerk's builds, so a current one is the "already broken" alarm.
#[test]
fn a_current_build_by_a_clerk_before_the_anchor_is_a_finding() {
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let old = repo.publish("zstd", b"zstd binary", repo.seed);
    let new_seed = repo.cutover();
    repo.install_anchor(2);
    let new = repo.publish("xz", b"xz binary", new_seed);
    repo.roll(vec![old, new]);

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Manifests|pkgs/zstd/"), "{d:?}");
    assert!(d[0].contains("only roots before the installed anchor v2 enroll"), "{d:?}");

    // At v1 the walk still reaches the old clerk.
    repo.install_anchor(1);
    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
}

/// The readiness rows: one per root newer than the anchor, naming the
/// current builds an advance there would orphan.
#[test]
fn each_root_past_the_anchor_says_which_current_builds_an_advance_orphans() {
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let old = repo.publish("zstd", b"zstd binary", repo.seed);
    let new_seed = repo.cutover();
    repo.install_anchor(1);
    let new = repo.publish("xz", b"xz binary", new_seed);
    repo.roll(vec![old, new.clone()]);

    let mut notes = Vec::new();
    let report = verify::run(&repo.layout(), &Options::quick(), &mut |ev| {
        if let verify::Event::Note(n) = ev {
            notes.push(n);
        }
    })
    .unwrap();
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(
        report.repos[0].advances,
        vec![verify::Advance {
            version: 2,
            stale: vec!["pkgs/zstd/bin/1.0/1/x86_64/pkg-meta".to_string()],
        }]
    );
    assert!(
        notes.iter().any(|n| n
            == "Base: advance anchor to v2: 1 current build(s) still signed by clerks before it: \
                zstd/bin/1.0/1/x86_64"),
        "{notes:?}"
    );

    // Rebuilt under the new clerk, the advance is safe.
    let zstd = repo.publish("zstd", b"zstd binary", new_seed);
    repo.roll(vec![zstd, new]);
    let report = repo.verify(Options::quick());
    assert_eq!(report.repos[0].advances, vec![verify::Advance { version: 2, stale: Vec::new() }]);

    // At the newest root there is nothing to advance to.
    repo.install_anchor(2);
    assert!(repo.verify(Options::quick()).repos[0].advances.is_empty());
}

/// The advance action: the exact file and hash for the recipe, refused
/// while it would orphan current builds unless that is accepted.
#[test]
fn an_anchor_advance_names_its_root_file_and_gates_on_orphans() {
    use dispatch_tui::ops::anchor;
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let old = repo.publish("zstd", b"zstd binary", repo.seed);
    let new_seed = repo.cutover();
    repo.install_anchor(1);
    let new = repo.publish("xz", b"xz binary", new_seed);
    repo.roll(vec![old, new.clone()]);
    let layout = repo.layout();

    let report = repo.verify(Options::quick());
    let p = anchor::plan(&layout, &report, "Base", 2).unwrap();
    assert_eq!((p.from, p.version), (1, 2));
    assert_eq!(p.source, repo.root.join("metadata/2.root.json"));
    assert_eq!(p.sha256, sha256_hex(&std::fs::read(&p.source).unwrap()));
    assert_eq!(p.file_name, "base.root.json");
    assert_eq!(p.orphans, vec!["pkgs/zstd/bin/1.0/1/x86_64/pkg-meta".to_string()]);
    let e = anchor::gate(&p, false).unwrap_err();
    assert!(e.contains("orphans 1 current build(s)") && e.contains("--orphan"), "{e}");
    anchor::gate(&p, true).unwrap();
    let text = anchor::describe(&p).join("\n");
    assert!(text.contains(&format!("  sha256     {}", p.sha256)), "{text}");
    assert!(text.contains("pkg-repo-sandcastle source/base.root.json"), "{text}");
    assert!(text.contains("  pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"), "{text}");

    for (repo_name, v, want) in [
        ("Base", 3, "can advance to v2..=v2, not v3"),
        ("Common", 2, "no repo named Common"),
    ] {
        let e = anchor::plan(&layout, &report, repo_name, v).unwrap_err();
        assert!(e.contains(want), "{e}");
    }

    // Rebuilt under the new clerk: nothing orphaned, the gate opens.
    let zstd = repo.publish("zstd", b"zstd binary", new_seed);
    repo.roll(vec![zstd, new]);
    let p = anchor::plan(&layout, &repo.verify(Options::quick()), "Base", 2).unwrap();
    assert!(p.orphans.is_empty());
    anchor::gate(&p, false).unwrap();

    // At the newest root there is nothing to advance to.
    repo.install_anchor(2);
    let e = anchor::plan(&layout, &repo.verify(Options::quick()), "Base", 2).unwrap_err();
    assert!(e.contains("nothing to advance"), "{e}");

    // A dirty sweep plans nothing.
    repo.install_anchor(1);
    std::fs::write(repo.root.join("pkgs/xz/bin/1.0/1/x86_64/pkg-meta"), b"tampered").unwrap();
    let e = anchor::plan(&layout, &repo.verify(Options::quick()), "Base", 2).unwrap_err();
    assert!(e.contains("only from a clean sweep"), "{e}");
}

/// A superseded build by such a clerk is what --trust-key is for: counted
/// and said, not a finding.
#[test]
fn a_superseded_build_by_a_clerk_before_the_anchor_is_counted() {
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    repo.publish("zstd", b"zstd binary", repo.seed);
    let new_seed = repo.cutover();
    repo.install_anchor(2);
    let new = repo.publish("xz", b"xz binary", new_seed);
    repo.roll(vec![new]);

    let mut notes = Vec::new();
    let report = verify::run(&repo.layout(), &Options::full(), &mut |ev| {
        if let verify::Event::Note(n) = ev {
            notes.push(n);
        }
    })
    .unwrap();
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.counts.before_anchor, 1);
    assert!(
        notes.iter().any(|n| n.contains("1 superseded manifest(s)") && n.contains("--trust-key")),
        "{notes:?}"
    );
}

#[test]
fn a_tampered_manifest_does_not_verify() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let (key, _) = repo.publish("zstd", b"zstd binary", repo.seed);
    let mut m = repo.manifest(&key);
    m.license.spdx = "GPL-3.0-only".into();
    let bytes = pkg_format::write(&m);
    std::fs::write(repo.root.join(&key), &bytes).unwrap();
    repo.roll(vec![(key, bytes)]);

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("signature does not verify"), "{d:?}");
}

#[test]
fn a_changed_or_missing_blob_is_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pin = repo.publish("zstd", b"zstd binary", repo.seed);
    let sha = repo.manifest(&pin.0).payload.sha256;
    repo.roll(vec![pin]);

    std::fs::write(repo.blob(&sha), b"not the payload").unwrap();
    let d = details(&repo.verify(Options::pins()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Payloads|"), "{d:?}");
    assert!(d[0].contains("content hashes to"), "{d:?}");

    std::fs::remove_file(repo.blob(&sha)).unwrap();
    let d = details(&repo.verify(Options::pins()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains(&format!("payload {sha} is not on disk")), "{d:?}");
}

#[test]
fn every_manifest_sharing_a_blob_is_held_to_it() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let first = repo.publish("zstd", b"zstd binary", repo.seed);
    let mut m = repo.manifest(&first.0);
    m.package.release = 2;
    m.payload.size += 1;
    let second = repo.sign_and_write(&mut m, repo.seed);
    let second = ("pkgs/zstd/bin/1.0/2/x86_64/pkg-meta".to_string(), second);
    repo.roll(vec![first, second]);

    let d = details(&repo.verify(Options::pins()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Payloads|pkgs/zstd/bin/1.0/2/"), "{d:?}");
    assert!(d[0].contains("manifest claims payload size"), "{d:?}");
}

#[test]
fn an_interior_that_differs_from_the_manifest_is_a_contents_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let first = repo.publish("zstd", b"zstd binary", repo.seed);
    let mut m = repo.manifest(&first.0);
    m.package.release = 2;
    m.files = vec![common::regular("/usr/bin/zstd", 0o755, sha256_hex(b"other"), 11)];
    let second = repo.sign_and_write(&mut m, repo.seed);
    let second = ("pkgs/zstd/bin/1.0/2/x86_64/pkg-meta".to_string(), second);
    repo.roll(vec![first, second]);

    assert!(repo.verify(Options::pins()).clean());
    let d = details(&repo.verify(contents()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].starts_with("Contents|pkgs/zstd/bin/1.0/2/"), "{d:?}");
}

#[test]
fn an_expired_or_unparseable_role_expiry_is_a_finding() {
    for (expires, want) in [
        ("2001-01-01T00:00:00Z", "expired at 2001-01-01T00:00:00Z"),
        ("someday", "unparseable expiry"),
    ] {
        let repo = deployment("Base");
        repo.write_topology("Base");
        repo.roll(Vec::new());
        let p = repo.root.join("metadata/timestamp.json");
        let mut ts = pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&std::fs::read(&p).unwrap())
            .unwrap()
            .signed;
        ts.expires = expires.to_string();
        std::fs::write(&p, repo.signer.sign_role(ts).unwrap().to_json_bytes().unwrap()).unwrap();

        let d = details(&repo.verify(Options::quick()));
        assert!(d.iter().any(|x| x.contains(want)), "{expires}: {d:?}");
    }
}

#[test]
fn a_nested_unpinned_manifest_is_read_under_all() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pin = repo.publish("zstd", b"zstd binary", repo.seed);
    repo.roll(Vec::new());
    assert!(repo.verify(Options::pins()).clean());

    let report = repo.verify(Options::full());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].counts.manifests, 1, "{}", pin.0);
    assert_eq!(report.repos[0].counts.pinned, 0);
}

#[test]
fn a_manifest_that_differs_from_its_pin_is_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let (key, _) = repo.publish("zstd", b"zstd binary", repo.seed);
    repo.roll(vec![(key, b"what was signed".to_vec())]);

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 2, "{d:?}");
    assert!(d.iter().any(|x| x.contains("targets.json pins 15")), "{d:?}");
    assert!(d.iter().any(|x| x.contains(", targets.json pins ") && x.contains("sha256")), "{d:?}");
}

#[test]
fn an_anchor_behind_the_repo_root_is_what_the_rotation_walk_is_for() {
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let anchor = repo.layout().pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::copy(repo.root.join("metadata/1.root.json"), &anchor).unwrap();

    let next = pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
    let mut r2 = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".to_string());
    for role in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut r2, role, &next).unwrap();
    }
    let env = repo.signer.cosign(next.sign_role(r2).unwrap()).unwrap();
    std::fs::write(
        repo.root.join("metadata/2.root.json"),
        env.to_json_bytes().unwrap(),
    )
    .unwrap();
    repo.signer = next;
    repo.roll(Vec::new());

    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.counts.roots, 2);
}

#[test]
fn the_report_totals_every_repo_count() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pin = repo.publish("zstd", b"zstd binary", repo.seed);
    let size = repo.manifest(&pin.0).payload.size;
    repo.roll(vec![pin]);

    let report = repo.verify(contents());
    assert!(report.clean(), "{:?}", details(&report));
    let want = verify::Counts {
        roots: 1,
        manifests: 1,
        pinned: 1,
        payloads: 1,
        payload_bytes: size,
        files: 1,
        before_anchor: 0,
        evicted: 0,
    };
    assert_eq!(report.repos[0].counts, want);
    assert_eq!(report.counts, want);
}

#[test]
fn manifest_progress_is_reported_every_256_and_at_the_end() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(
        (0..300)
            .map(|i| (format!("pkgs/p{i:03}/lib/1/1/x86_64/pkg-meta"), b"x".to_vec()))
            .collect(),
    );
    let mut stage = None;
    let mut seen = Vec::new();
    verify::run(&repo.layout(), &Options::quick(), &mut |ev| match ev {
        verify::Event::Stage(s) => stage = Some(s),
        verify::Event::Progress { done, total } if stage == Some(Stage::Manifests) => {
            seen.push((done, total))
        }
        _ => {}
    })
    .unwrap();
    assert_eq!(seen, [(0, 300), (256, 300), (300, 300)]);
}

#[test]
fn a_pinned_current_map_names_the_current_set() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let gone = "pkgs/zstd/lib/1.5.7/12/x86_64/pkg-meta";
    let bytes = archive(&[gone]);
    std::fs::write(repo.root.join(pkg_tuf::CURRENT_TARGET_KEY), &bytes).unwrap();
    repo.roll(vec![(pkg_tuf::CURRENT_TARGET_KEY.to_string(), bytes)]);

    let report = repo.verify(Options::quick());
    assert_eq!(
        report.missing().collect::<Vec<_>>(),
        vec![("Base", gone)],
        "{:?}",
        details(&report)
    );
}

#[test]
fn a_current_map_that_fails_its_pin_names_nothing() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pinned = archive(&["pkgs/zstd/lib/1.5.7/12/x86_64/pkg-meta"]);
    let swapped = archive(&["pkgs/zstd/lib/1.5.8/12/x86_64/pkg-meta"]);
    assert_eq!(pinned.len(), swapped.len());
    std::fs::write(repo.root.join(pkg_tuf::CURRENT_TARGET_KEY), &swapped).unwrap();
    repo.roll(vec![(pkg_tuf::CURRENT_TARGET_KEY.to_string(), pinned)]);

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(d.iter().any(|x| x.contains("targets.json pins")), "{d:?}");
    assert_eq!(report.missing().count(), 0, "{d:?}");
}

#[test]
fn an_archive_swapped_at_the_same_length_names_nothing_missing() {
    let repo = deployment("Sandcastle-Base");
    repo.write_topology("Sandcastle-Base");
    let pinned = archive(&["pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta"]);
    let swapped = archive(&["pkgs/openssl/lib/4.0.2/1/x86_64/pkg-meta"]);
    assert_eq!(pinned.len(), swapped.len());
    std::fs::write(repo.root.join("metadata/archive.json"), &swapped).unwrap();
    repo.roll(vec![("metadata/archive.json".to_string(), pinned)]);

    let report = repo.verify(Options::quick());
    assert_eq!(report.missing().count(), 0, "{:?}", details(&report));
}

#[test]
fn an_archive_entry_that_is_not_a_pkg_meta_is_not_checked() {
    let repo = deployment("Sandcastle-Base");
    repo.write_topology("Sandcastle-Base");
    let bytes = archive(&["pkgs/openssl/notes.txt", "metadata/openssl/pkg-meta"]);
    std::fs::write(repo.root.join("metadata/archive.json"), &bytes).unwrap();
    repo.roll(vec![("metadata/archive.json".to_string(), bytes)]);

    let report = repo.verify(Options::quick());
    assert!(report.clean(), "{:?}", details(&report));
}

#[test]
fn a_stray_file_under_pkgs_is_not_read_as_a_manifest() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    let pin = repo.publish("zstd", b"zstd binary", repo.seed);
    repo.roll(vec![pin]);
    std::fs::write(repo.root.join("pkgs/zstd/README"), b"not a manifest").unwrap();

    let report = repo.verify(Options::full());
    assert!(report.clean(), "{:?}", details(&report));
    assert_eq!(report.repos[0].counts.manifests, 1);
}

#[test]
fn a_hostile_repo_name_and_parse_error_are_inert_in_findings() {
    let repo = deployment("Base");
    let p = repo.layout().topology();
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(
        &p,
        format!(
            "[[stage_repos]]\nname = \"Ba\\u001b[2Jse\"\nroot = \"{}\"\nkind = \"native\"\n",
            repo.root.display()
        ),
    )
    .unwrap();
    let key = "pkgs/zstd/bin/1/1/x86_64/pkg-meta";
    let bytes = b"[package\n\x1b[2J = 1\n".to_vec();
    std::fs::create_dir_all(repo.root.join(key).parent().unwrap()).unwrap();
    std::fs::write(repo.root.join(key), &bytes).unwrap();
    repo.roll(vec![(key.to_string(), bytes)]);

    let report = repo.verify(Options::quick());
    let d = details(&report);
    assert!(d.iter().any(|x| x.contains("will not parse")), "{d:?}");
    for f in report.findings() {
        assert_eq!(f.repo, "Ba?[2Jse");
        assert!(!f.detail.chars().any(char::is_control), "{f:?}");
    }
}

#[test]
fn a_native_repo_without_a_client_anchor_is_said_but_not_a_finding() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    let mut notes = Vec::new();
    let report = verify::run(&repo.layout(), &Options::quick(), &mut |e| {
        if let verify::Event::Note(n) = e {
            notes.push(n);
        }
    })
    .unwrap();
    assert!(report.clean(), "{:?}", report.repos[0].findings);
    assert!(
        notes.iter().any(|n| n.starts_with("Base: no client anchor at ") && n.contains("base.root.json")),
        "{notes:?}"
    );
}

#[test]
fn a_mirror_without_its_pinned_anchor_is_a_finding() {
    let repo = deployment("Mirror");
    let p = repo.layout().topology();
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(
        &p,
        format!(
            "[[stage_repos]]\nname = \"Mirror\"\nroot = \"{}\"\nurl = \"https://peer/r\"\n\
             trust_root_path = \"/nonexistent\"\nkind = \"federated\"\n",
            repo.root.display()
        ),
    )
    .unwrap();
    let report = repo.verify(Options::quick());
    let d: Vec<&str> = report.repos[0].findings.iter().map(|f| f.detail.as_str()).collect();
    assert!(d.iter().any(|x| x.contains("no pinned trust anchor")), "{d:?}");
}

#[test]
fn a_metadata_directory_without_a_first_root_cannot_be_verified() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    std::fs::remove_file(repo.root.join("metadata/1.root.json")).unwrap();

    let report = repo.verify(Options::quick());
    assert_eq!(report.repos[0].skipped.as_deref(), Some("no verifiable root"));
    let d = details(&report);
    assert_eq!(d, ["Anchor|1.root.json|no root metadata; this repo cannot be verified at all"]);
}

#[test]
fn a_garbage_anchor_is_not_a_valid_self_signed_root() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    let anchor = repo.layout().pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::write(&anchor, b"{\"signed\": 1}").unwrap();

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].ends_with("|the installed trust anchor is not a valid self-signed root"), "{d:?}");
}

#[test]
fn an_anchor_ahead_of_the_repo_is_a_root_it_cannot_produce() {
    let repo = deployment("Base");
    repo.write_topology("Base");
    repo.roll(Vec::new());
    let stranger = pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
    let mut r5 = pkg_tuf::Root::new(5, "2099-01-01T00:00:00Z".to_string());
    pkg_tuf::enroll(&mut r5, RoleName::Root, &stranger).unwrap();
    let anchor = repo.layout().pkg_trust_root("Base");
    std::fs::create_dir_all(anchor.parent().unwrap()).unwrap();
    std::fs::write(&anchor, stranger.sign_role(r5).unwrap().to_json_bytes().unwrap()).unwrap();

    let d = details(&repo.verify(Options::quick()));
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].contains("the installed anchor is version 5 but the repo only serves up to 1"), "{d:?}");
}

/// The sweep vouched for the chain; a source root changed after it is read
/// again and refused, not handed to the recipe.
#[test]
fn an_anchor_source_changed_after_the_sweep_is_refused() {
    use dispatch_tui::ops::anchor;
    let mut repo = deployment("Base");
    repo.write_topology("Base");
    let seed = repo.cutover();
    repo.install_anchor(1);
    let pin = repo.publish("xz", b"xz binary", seed);
    repo.roll(vec![pin]);
    let layout = repo.layout();
    let report = repo.verify(Options::quick());
    anchor::plan(&layout, &report, "Base", 2).unwrap();

    let source = repo.root.join("metadata/2.root.json");
    std::fs::copy(repo.root.join("metadata/1.root.json"), &source).unwrap();
    let e = anchor::plan(&layout, &report, "Base", 2).unwrap_err();
    assert!(e.ends_with("2.root.json declares version 1"), "{e}");

    std::fs::write(&source, b"{}").unwrap();
    let e = anchor::plan(&layout, &report, "Base", 2).unwrap_err();
    assert!(e.contains("2.root.json does not verify: "), "{e}");
}
