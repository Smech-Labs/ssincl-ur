//! metadata/resolve-index: every current manifest minus the `[[files]]` bulk,
//! as one compressed hash-pinned target, rebuilt on every roll and reusing the
//! previous index for anything whose target did not move.

use pkg_format::{
    Capability, Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature, SymlinkEntry,
};
use common::{fresh_signer, sha256_hex};
use pkg_tuf::Signer;
use repo_server::{Nvr, PinSet, PublishItem, Repo, RESOLVE_INDEX_FILE, RESOLVE_INDEX_V2_FILE};
use std::collections::BTreeMap;

mod common;


/// A manifest with the two things resolution reads out of a file list: an
/// interpreter under a canonical PATH dir, and a soname realname that is not.
/// Plus bulk that must not survive into the index.
fn manifest(name: &str, version: &str, payload: &[u8]) -> Manifest {
    let mut provides = BTreeMap::new();
    provides.insert(Capability::soname("libfoo.so.1"), Default::default());
    let mut requires = BTreeMap::new();
    requires.insert(Capability::interp("/usr/bin/sh"), String::new());
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: sha256_hex(payload),
            size: payload.len() as u64,
        },
        deps: Deps { requires, provides, conflicts: BTreeMap::new() },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: Vec::new() },
        files: vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/sh".into(),
                mode: 0o755,
                sha256: "11".repeat(32),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib64/libfoo.so.1".into(),
                target: "libfoo.so.1.2.3".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libfoo.so.1.2.3".into(),
                mode: 0o755,
                sha256: "22".repeat(32),
                size: 2,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Regular(RegularFile {
                path: format!("/usr/share/doc/{name}/bulk"),
                mode: 0o644,
                sha256: "33".repeat(32),
                size: 3,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn item(dir: &std::path::Path, name: &str, version: &str, payload: &[u8]) -> PublishItem {
    let m = manifest(name, version, payload);
    let payload_path = dir.join(format!("{name}-{version}.payload"));
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: name.into(),
        subpkg: "bin".into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha256_hex(payload),
        payload_path,
        manifest_bytes: pkg_format::canonical_bytes(&m),
    }
}

fn pins(names: &[(&str, &str)]) -> PinSet {
    PinSet {
        current: names
            .iter()
            .map(|(n, v)| {
                (n.to_string(), Nvr { version: v.to_string(), release: 1 })
            })
            .collect(),
        ..Default::default()
    }
}

fn targets_doc(root: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(root.join("metadata/targets.json")).unwrap()).unwrap()
}

fn index_target_sha(root: &std::path::Path) -> Option<String> {
    targets_doc(root)["signed"]["targets"][RESOLVE_INDEX_FILE]["hashes"]["sha256"]
        .as_str()
        .map(str::to_string)
}

fn read_index(root: &std::path::Path) -> Vec<Manifest> {
    let bytes = std::fs::read(root.join(RESOLVE_INDEX_FILE)).expect("index on disk");
    pkg_format::index::decode(&bytes).expect("index decodes")
}

struct Fixture {
    tmp: tempfile::TempDir,
    signer: Signer,
}

impl Fixture {
    fn new() -> Self {
        Self { tmp: tempfile::tempdir().unwrap(), signer: fresh_signer() }
    }
    fn root(&self) -> &std::path::Path {
        self.tmp.path()
    }
    fn publish(&self, items: &[PublishItem], p: &PinSet) {
        Repo::open(self.root())
            .unwrap()
            .publish_layer(items, Some(p), Some(&self.signer))
            .expect("publish");
    }
}

#[test]
fn a_publish_writes_a_signed_index_of_the_current_set() {
    let f = Fixture::new();
    let items = vec![
        item(f.root(), "alpha", "1.0.0", b"alpha"),
        item(f.root(), "beta", "1.0.0", b"beta"),
    ];
    f.publish(&items, &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]));

    let index = read_index(f.root());
    let names: Vec<&str> = index.iter().map(|m| m.package.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "beta"], "canonically ordered current set");

    // Hash-pinned in the signed targets, and the pin matches the bytes.
    let bytes = std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    assert_eq!(index_target_sha(f.root()), Some(sha256_hex(&bytes)));

    // And the snapshot chain covers the freshly signed targets.
    let meta = f.root().join("metadata");
    let targets_bytes = std::fs::read(meta.join("targets.json")).unwrap();
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("snapshot.json")).unwrap()).unwrap();
    assert_eq!(
        snapshot["signed"]["meta"]["targets.json"]["hashes"]["sha256"].as_str(),
        Some(sha256_hex(&targets_bytes).as_str())
    );
}

/// The facet, end to end: bulk dropped, and both things resolution reads out
/// of a file list kept.
#[test]
fn entries_keep_what_resolution_reads_and_drop_the_bulk() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));

    let entry = read_index(f.root()).remove(0);
    let paths: Vec<&str> = entry.files.iter().map(FileEntry::path).collect();
    assert!(paths.contains(&"/usr/bin/sh"), "interp provider: {paths:?}");
    assert!(paths.contains(&"/usr/lib64/libfoo.so.1.2.3"), "soname realname: {paths:?}");
    assert!(!paths.iter().any(|p| p.contains("/doc/")), "bulk survived: {paths:?}");

    // The realname is what makes an interface floor mean anything.
    assert_eq!(
        pkg_format::provided_abi_token(&entry, "libfoo.so.1").as_deref(),
        Some("2.3")
    );
    // Everything outside [[files]] is verbatim.
    let full = manifest("alpha", "1.0.0", b"alpha");
    assert_eq!(entry.deps, full.deps);
    assert_eq!(entry.payload, full.payload);
    assert_eq!(entry.signature, full.signature);
}

/// Superseded builds live in archive.json, not the current set, so the index
/// must follow the pins rather than the tree.
#[test]
fn the_index_follows_the_pins_not_the_tree() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"a1")], &pins(&[("alpha", "1.0.0")]));
    f.publish(&[item(f.root(), "alpha", "2.0.0", b"a2")], &pins(&[("alpha", "2.0.0")]));

    let index = read_index(f.root());
    assert_eq!(index.len(), 1, "only the pinned build");
    assert_eq!(index[0].package.version, "2.0.0");

    // Pinning back is a downgrade, and the index has to follow it.
    Repo::open(f.root())
        .unwrap()
        .publish_layer(&[], Some(&pins(&[("alpha", "1.0.0")])), Some(&f.signer))
        .unwrap();
    let index = read_index(f.root());
    assert_eq!(index[0].package.version, "1.0.0");
}

/// Hash-pinned means a roll that changed nothing must not churn the artifact,
/// or every client re-fetches an index that is identical.
#[test]
fn an_unchanged_current_set_reproduces_the_same_bytes() {
    let f = Fixture::new();
    let p = pins(&[("alpha", "1.0.0")]);
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &p);
    let first = std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap();

    // A pins-only reconcile that restates the same pins: a roll, no change.
    Repo::open(f.root())
        .unwrap()
        .publish_layer(&[], Some(&p), Some(&f.signer))
        .unwrap();
    assert_eq!(std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap(), first);
}

/// The incremental path has to produce exactly what a cold build would. The
/// evidence is that deleting the pkg-meta of an unchanged package leaves the
/// index intact -- it was carried over, not re-read -- while the result still
/// matches a full rebuild for everything that did move.
#[test]
fn a_roll_carries_over_what_did_not_move() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));

    let alpha_meta = f.root().join(repo_layout::pkgs_target_key(
        "alpha", "bin", "1.0.0", 1, "x86_64",
    ).unwrap());
    assert!(alpha_meta.exists());
    std::fs::remove_file(&alpha_meta).unwrap();

    // Publishing beta rolls the chain; alpha is unchanged and must survive
    // even though its pkg-meta is now unreadable.
    f.publish(
        &[item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );
    let names: Vec<String> = read_index(f.root())
        .iter()
        .map(|m| m.package.name.clone())
        .collect();
    assert_eq!(names, vec!["alpha".to_string(), "beta".to_string()]);
}

/// The index is derived from targets that stay the source of truth, so one
/// unreadable manifest must cost that package's entry and nothing else.
#[test]
fn an_unreadable_manifest_costs_its_entry_not_the_index() {
    let f = Fixture::new();
    let items = vec![
        item(f.root(), "alpha", "1.0.0", b"alpha"),
        item(f.root(), "beta", "1.0.0", b"beta"),
    ];
    f.publish(&items, &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]));

    // Corrupt alpha's pkg-meta and force a cold rebuild by changing its hash
    // in a way the reuse check will notice.
    let alpha_meta = f.root().join(repo_layout::pkgs_target_key(
        "alpha", "bin", "1.0.0", 1, "x86_64",
    ).unwrap());
    std::fs::write(&alpha_meta, b"not toml at all").unwrap();
    std::fs::remove_file(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    std::fs::remove_file(f.root().join(RESOLVE_INDEX_V2_FILE)).unwrap();

    Repo::open(f.root())
        .unwrap()
        .publish_layer(&[], Some(&pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")])), Some(&f.signer))
        .unwrap();

    let names: Vec<String> = read_index(f.root())
        .iter()
        .map(|m| m.package.name.clone())
        .collect();
    assert_eq!(names, vec!["beta".to_string()], "the good entry still publishes");
}

/// The index is one target among several; a later roll that says nothing
/// about it must not drop it, the way sets.json is preserved.
#[test]
fn later_rolls_keep_the_index_pinned() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));
    let first = index_target_sha(f.root()).expect("pinned");

    f.publish(
        &[item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );
    let second = index_target_sha(f.root()).expect("still pinned");
    assert_ne!(first, second, "the set changed, so the artifact must have");
    let bytes = std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    assert_eq!(second, sha256_hex(&bytes));
}

/// The index is derived and clients resolve against it, so it has to be
/// re-derivable and checkable. A freshly published repo agrees with itself.
#[test]
fn validate_reports_agreement_on_a_freshly_published_repo() {
    let f = Fixture::new();
    f.publish(
        &[item(f.root(), "alpha", "1.0.0", b"alpha"), item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );

    let check = Repo::open(f.root())
        .unwrap()
        .validate()
        .unwrap()
        .resolve_index
        .expect("an index was published");
    assert_eq!(check.entries, 2);
    assert_eq!(check.current, 2);
    assert!(check.missing.is_empty(), "{:?}", check.missing);
    assert!(check.mismatched.is_empty(), "{:?}", check.mismatched);
    assert!(check.unexpected.is_empty(), "{:?}", check.unexpected);
}

/// A repo that publishes no index has nothing to disagree with, which is not
/// the same as disagreeing.
#[test]
fn validate_says_nothing_about_a_repo_with_no_index() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));
    std::fs::remove_file(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    assert!(Repo::open(f.root()).unwrap().validate().unwrap().resolve_index.is_none());
}

/// The check has to actually catch a wrong entry, or it is decoration. Swap
/// the published index for one describing a different build of the same
/// package: same key, different content.
#[test]
fn validate_catches_an_index_that_disagrees_with_the_manifests() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));

    let mut entries = read_index(f.root());
    entries[0].payload.sha256 = "99".repeat(32);
    std::fs::write(
        f.root().join(RESOLVE_INDEX_FILE),
        pkg_format::index::encode(&entries),
    )
    .unwrap();

    let check = Repo::open(f.root()).unwrap().validate().unwrap().resolve_index.unwrap();
    assert_eq!(check.entries, 1);
    assert_eq!(check.mismatched.len(), 1, "a doctored entry must be caught");
    assert!(check.mismatched[0].contains("alpha"));
}

/// An index that covers the wrong set is reported as missing/unexpected
/// rather than as a mismatch: it is not describing these packages wrongly, it
/// is describing different ones.
#[test]
fn validate_reports_coverage_gaps_and_strays() {
    let f = Fixture::new();
    f.publish(
        &[item(f.root(), "alpha", "1.0.0", b"alpha"), item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );

    let mut entries = read_index(f.root());
    entries.retain(|m| m.package.name == "alpha");
    let mut stray = entries[0].clone();
    stray.package.name = "not-published".into();
    entries.push(stray);
    pkg_format::index::canonical_order(&mut entries);
    std::fs::write(
        f.root().join(RESOLVE_INDEX_FILE),
        pkg_format::index::encode(&entries),
    )
    .unwrap();

    let check = Repo::open(f.root()).unwrap().validate().unwrap().resolve_index.unwrap();
    assert_eq!(check.missing.len(), 1, "beta is uncovered: {:?}", check.missing);
    assert!(check.missing[0].contains("beta"));
    assert_eq!(check.unexpected.len(), 1, "{:?}", check.unexpected);
    assert!(check.unexpected[0].contains("not-published"));
}

/// Bytes that will not decode are total disagreement, not a crash.
#[test]
fn validate_treats_an_undecodable_index_as_covering_nothing() {
    let f = Fixture::new();
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &pins(&[("alpha", "1.0.0")]));
    std::fs::write(f.root().join(RESOLVE_INDEX_FILE), b"garbage").unwrap();

    let check = Repo::open(f.root()).unwrap().validate().unwrap().resolve_index.unwrap();
    assert_eq!(check.entries, 0);
    assert_eq!(check.missing.len(), 1);
}

fn read_index_v2(root: &std::path::Path) -> pkg_format::index::Decoded {
    let bytes = std::fs::read(root.join(RESOLVE_INDEX_V2_FILE)).expect("v2 index on disk");
    pkg_format::index::decode_v2(&bytes).expect("v2 index decodes")
}

#[test]
fn a_publish_writes_the_v2_index_beside_v1_with_the_same_entries() {
    let f = Fixture::new();
    f.publish(
        &[item(f.root(), "alpha", "1.0.0", b"alpha"), item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );
    let v2 = read_index_v2(f.root());
    assert!(v2.stubs.is_empty());
    assert_eq!(v2.manifests, read_index(f.root()));

    let bytes = std::fs::read(f.root().join(RESOLVE_INDEX_V2_FILE)).unwrap();
    let pinned = targets_doc(f.root())["signed"]["targets"][RESOLVE_INDEX_V2_FILE]["hashes"]["sha256"]
        .as_str()
        .map(str::to_string);
    assert_eq!(pinned, Some(sha256_hex(&bytes)));
    let hashed = f.root().join("metadata").join(format!("{}.resolve-index.v2", sha256_hex(&bytes)));
    assert_eq!(std::fs::read(hashed).unwrap(), bytes, "served under its consistent-snapshot name");
}

#[test]
fn an_unchanged_current_set_reproduces_the_same_v2_bytes() {
    let f = Fixture::new();
    let p = pins(&[("alpha", "1.0.0")]);
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &p);
    let first = std::fs::read(f.root().join(RESOLVE_INDEX_V2_FILE)).unwrap();
    f.publish(&[], &p);
    assert_eq!(std::fs::read(f.root().join(RESOLVE_INDEX_V2_FILE)).unwrap(), first);
}

// Either container seeds the next roll, so losing one costs no re-parse and
// the rebuilt one is byte-identical.
#[test]
fn a_lost_v1_is_rebuilt_from_v2_entries() {
    let f = Fixture::new();
    let p = pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]);
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha"), item(f.root(), "beta", "1.0.0", b"beta")], &p);
    let v1 = std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    std::fs::remove_file(f.root().join(RESOLVE_INDEX_FILE)).unwrap();
    f.publish(&[], &p);
    assert_eq!(std::fs::read(f.root().join(RESOLVE_INDEX_FILE)).unwrap(), v1);
}

#[test]
fn validate_checks_the_v2_index_too() {
    let f = Fixture::new();
    f.publish(
        &[item(f.root(), "alpha", "1.0.0", b"alpha"), item(f.root(), "beta", "1.0.0", b"beta")],
        &pins(&[("alpha", "1.0.0"), ("beta", "1.0.0")]),
    );
    let check = Repo::open(f.root()).unwrap().validate().unwrap().resolve_index_v2.expect("v2 published");
    assert_eq!((check.entries, check.current), (2, 2));
    assert!(check.missing.is_empty() && check.mismatched.is_empty() && check.unexpected.is_empty());
    assert!(check.unreadable.is_empty());

    std::fs::write(f.root().join(RESOLVE_INDEX_V2_FILE), b"garbage").unwrap();
    let check = Repo::open(f.root()).unwrap().validate().unwrap().resolve_index_v2.unwrap();
    assert_eq!(check.missing.len(), 2, "undecodable covers nothing");

    std::fs::remove_file(f.root().join(RESOLVE_INDEX_V2_FILE)).unwrap();
    assert!(Repo::open(f.root()).unwrap().validate().unwrap().resolve_index_v2.is_none());
}

// Retiring v1 is a deliberate repo setting; the next roll publishes v2 alone
// and drops the v1 earlier rolls left, under every name.
#[test]
fn a_repo_with_v1_retired_publishes_v2_alone() {
    let f = Fixture::new();
    let p = pins(&[("alpha", "1.0.0")]);
    f.publish(&[item(f.root(), "alpha", "1.0.0", b"alpha")], &p);
    assert!(f.root().join(RESOLVE_INDEX_FILE).exists());

    Repo::open(f.root())
        .unwrap()
        .without_index_v1()
        .publish_layer(&[], Some(&p), Some(&f.signer))
        .unwrap();
    assert!(!f.root().join(RESOLVE_INDEX_FILE).exists());
    assert!(targets_doc(f.root())["signed"]["targets"].get(RESOLVE_INDEX_FILE).is_none());
    assert_eq!(read_index_v2(f.root()).manifests.len(), 1);
}
