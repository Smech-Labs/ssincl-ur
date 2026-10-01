//! The triple comparison, against synthetic round trees.
//!
//! Every fixture writes real `pkg-meta` bytes through `pkg_format::write` and
//! real provenance stubs and records through `pkg_format::provenance`, so a
//! fixture cannot drift from what the dispatcher's publisher actually lays
//! down. The classification rules are the substance here: "still filling" and
//! "came out different" are the same divergence to a flat comparator and
//! completely different answers to an operator.

use dispatch_tui::ops::compare::{self, Drift, Link, Selection, Verdict};
use dispatch_tui::ops::topology::Topology;
use pkg_format::provenance;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature, SymlinkEntry,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct Deployment {
    dir: tempfile::TempDir,
}

impl Deployment {
    fn new() -> Deployment {
        Deployment {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn root(&self, repo: &str) -> PathBuf {
        self.dir.path().join("repos").join(repo)
    }

    /// Deliberately NOT where `Layout::repos()` points, so these fixtures
    /// exercise topology-derived discovery. On-disk discovery has its own
    /// test, which lays rounds down under the real path.
    fn layout(&self) -> deploy_env::Layout {
        deploy_env::Layout::under(self.dir.path())
    }

    /// A round holding one target per `(name, payload)` pair. `floor` is what
    /// its provenance records claim it was built against; `None` writes no
    /// provenance at all, which is what a round whose records were never
    /// written -- or a repo tree from before schema 5 -- looks like.
    fn round(&self, repo: &str, floor: Option<&str>, targets: &[Target]) {
        for t in targets {
            let m = t.manifest();
            let dir = self.root(repo).join(format!(
                "pkgs/{}/{}/{}/{}/{}",
                m.package.name, m.package.subpkg, m.package.version, m.package.release,
                m.package.arch
            ));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
            if let Some(floor) = floor {
                write_provenance(&self.root(repo), &dir, floor, &m, "");
            }
        }
    }

    fn topology(&self, repos: &[(&str, Option<&str>)]) -> Topology {
        let mut toml = String::new();
        for (name, floor) in repos {
            toml.push_str(&format!(
                "[[stage_repos]]\nname = \"{name}\"\nroot = \"{}\"\nkind = \"native\"\n",
                self.root(name).display()
            ));
            if let Some(f) = floor {
                toml.push_str(&format!("buildroot_repo = \"{f}\"\n"));
            }
        }
        toml::from_str(&toml).unwrap()
    }
}

/// A target: its coordinate, its payload hash, and its files.
struct Target {
    name: &'static str,
    version: &'static str,
    release: u32,
    payload: String,
    files: Vec<FileEntry>,
}

impl Target {
    fn new(name: &'static str, payload: &str) -> Target {
        Target {
            name,
            version: "1.0",
            release: 1,
            payload: sha(payload),
            files: vec![regular(&format!("/usr/bin/{name}"), payload)],
        }
    }

    fn version(mut self, v: &'static str, r: u32) -> Target {
        self.version = v;
        self.release = r;
        self
    }

    fn files(mut self, files: Vec<FileEntry>) -> Target {
        self.files = files;
        self
    }

    fn manifest(&self) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: self.name.into(),
                subpkg: "bin".into(),
                version: self.version.into(),
                release: self.release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: self.payload.clone(),
                size: 1,
            },
            deps: Deps {
                requires: BTreeMap::new(),
                provides: BTreeMap::new(),
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files: self.files.clone(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }
}

fn regular(path: &str, content: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode: 0o755,
        sha256: sha(content),
        size: 1,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

fn symlink(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.into(),
        target: target.into(),
        uid: 0,
        gid: 0,
    })
}

fn sha(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

/// A stub beside the pkg-meta and the content-addressed record it points at,
/// laid out the way the dispatcher's publisher does.
fn write_provenance(repo_root: &Path, pkg_dir: &Path, floor: &str, m: &Manifest, sha_reg: &str) {
    let record = provenance::Record {
        buildroot: provenance::Header {
            kind: provenance::KIND.to_string(),
            schema: provenance::SCHEMA,
            build_id: "01TESTBUILDID".to_string(),
            registry: "buildroot".to_string(),
            registry_sha: sha_reg.to_string(),
            buildroot_repo: floor.to_string(),
            source_date_epoch: 0,
            published: 0,
            env_fingerprint: String::new(),
            winning_probe: "make".to_string(),
            builder: "ur".into(),
            builder_version: "v0-test".into(),
            probe_policy_sha256: String::new(),
        },
        recipe: provenance::RecipeSection {
            name: m.package.name.clone(),
            version: m.package.version.clone(),
            release: m.package.release,
            source_sha256: String::new(),
            recipe_bundle_sha256: None,
        },
        input: Vec::new(),
        output: Vec::new(),
        sources: Vec::new(),
        license_ref: Vec::new(),
        signature: None,
    };
    let bytes = record.signed_bytes();
    let digest = sha_bytes(&bytes);
    let blob = repo_root
        .join("provenance")
        .join(&digest[0..2])
        .join(&digest[2..4]);
    std::fs::create_dir_all(&blob).unwrap();
    std::fs::write(blob.join(&digest), &bytes).unwrap();
    std::fs::write(
        pkg_dir.join("provenance.toml"),
        provenance::stub_bytes("01TESTBUILDID", &format!("sha256:{digest}")),
    )
    .unwrap();
}

fn sha_bytes(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    format!("{:x}", h.finalize())
}

fn run(d: &Deployment, topo: &Topology, picks: &[&str]) -> compare::Triple {
    let picks: Vec<String> = picks.iter().map(|s| s.to_string()).collect();
    let sel = compare::select(&d.layout(), topo, &picks).expect("a selection");
    compare::run(&sel, &mut |_| {}).expect("a comparison")
}

/// Three rounds that agree exactly: the state a wave is blessed at.
fn converged(d: &Deployment) -> Topology {
    let targets = || vec![Target::new("zstd", "z"), Target::new("perl", "p")];
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &targets());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &targets());
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &targets());
    d.topology(&[
        ("Buildroot-9.1", Some("Buildroot-8.5")),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ])
}

#[test]
fn three_identical_rounds_are_a_triple_double() {
    let d = Deployment::new();
    let topo = converged(&d);
    let t = run(&d, &topo, &[]);

    assert!(t.holds(), "{}", t.summary());
    assert_eq!(t.ab.verdict(), Verdict::Holds);
    assert_eq!(t.bc.verdict(), Verdict::Holds);
    assert_eq!(t.ab.matched, 2);
    assert!(t.summary().contains("HOLDS"), "{}", t.summary());
}

/// The default selection is the wave's tip, not its foot: a wave converges at
/// its last three rounds and the earlier ones are the ones that did not.
#[test]
fn the_default_selection_is_the_tip_of_the_newest_full_wave() {
    let d = Deployment::new();
    let names: Vec<String> = (1..=4).map(|n| format!("Buildroot-9.{n}")).collect();
    let mut repos = vec![("Buildroot-8.5", None)];
    for name in &names {
        d.round(name, None, &[Target::new("zstd", "z")]);
        repos.push((name.as_str(), None));
    }
    d.round("Buildroot-8.5", None, &[Target::new("zstd", "z")]);
    let topo = d.topology(&repos);

    let sel = compare::select(&d.layout(), &topo, &[]).unwrap();
    assert_eq!(
        sel.names(),
        ["Buildroot-9.2", "Buildroot-9.3", "Buildroot-9.4"]
    );
    // Generation 8 survives as a lone blessed tip and must not be chosen: it
    // is newer than nothing and cannot hold a triple-double at all.
    assert_eq!(sel.generation, 9);
}

/// The distinction the whole classification exists for. A round mid-build is
/// missing most of its predecessor's targets; calling that "diverged" tells an
/// operator to add a round when the answer is to wait.
#[test]
fn a_round_still_building_is_filling_not_diverged() {
    let d = Deployment::new();
    let full = || vec![Target::new("zstd", "z"), Target::new("perl", "p")];
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &full());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &full());
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &[Target::new("zstd", "z")]);
    let topo = d.topology(&[
        ("Buildroot-9.1", Some("Buildroot-8.5")),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.ab.verdict(), Verdict::Holds);
    assert_eq!(t.bc.verdict(), Verdict::Filling);
    assert_eq!(t.bc.absent, 1);
    assert_eq!(t.bc.content, 0);
    assert!(!t.holds());
    // The summary has to say "wait", because "another round" is the wrong and
    // expensive answer here.
    assert!(t.summary().contains("wait"), "{}", t.summary());
    assert!(
        t.summary().contains("nothing built so far differs"),
        "{}",
        t.summary()
    );
}

/// ...and the converse: one genuine content divergence outranks a thousand
/// targets that have merely not been built yet.
#[test]
fn one_content_divergence_outranks_a_filling_round() {
    let d = Deployment::new();
    let full = || {
        vec![
            Target::new("zstd", "z"),
            Target::new("perl", "p"),
            Target::new("make", "m"),
        ]
    };
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &full());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &full());
    d.round(
        "Buildroot-9.3",
        Some("Buildroot-9.2"),
        &[Target::new("zstd", "DIFFERENT")],
    );
    let topo = d.topology(&[
        ("Buildroot-9.1", Some("Buildroot-8.5")),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.bc.content, 1);
    assert_eq!(t.bc.absent, 2);
    assert_eq!(t.bc.verdict(), Verdict::Diverged);
    assert!(t.summary().contains("another round"), "{}", t.summary());
}

/// A recipe bump landing mid-wave moves the target set, so the two rounds are
/// no longer the same comparison -- the runbook's "over the same target
/// count". Waiting does not fix it, so it must not read as filling.
#[test]
fn a_target_set_that_grew_is_not_a_filling_round() {
    let d = Deployment::new();
    let base = || vec![Target::new("zstd", "z")];
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &base());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &base());
    d.round(
        "Buildroot-9.3",
        Some("Buildroot-9.2"),
        &[
            Target::new("zstd", "z"),
            // Same package, bumped release: a new coordinate.
            Target::new("perl", "p").version("1.0", 2),
        ],
    );
    let topo = d.topology(&[
        ("Buildroot-9.1", Some("Buildroot-8.5")),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.bc.added, 1);
    assert_eq!(t.bc.absent, 0);
    assert_eq!(t.bc.verdict(), Verdict::Grew);
    assert!(t.summary().contains("moved"), "{}", t.summary());
}

/// The payload hash is the coarse signal; the file map is what says where the
/// build stopped being deterministic. Both are compared, and the localization
/// names the file.
#[test]
fn content_drift_localizes_to_the_file_that_moved() {
    let d = Deployment::new();
    let stable = Target::new("zstd", "z").files(vec![
        regular("/usr/bin/zstd", "same"),
        regular("/usr/lib/libzstd.so", "one"),
        symlink("/usr/bin/unzstd", "zstd"),
    ]);
    let drifted = Target::new("zstd", "z").files(vec![
        regular("/usr/bin/zstd", "same"),
        regular("/usr/lib/libzstd.so", "two"),
        symlink("/usr/bin/unzstd", "elsewhere"),
    ]);
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &[stable]);
    d.round(
        "Buildroot-9.2",
        Some("Buildroot-9.1"),
        &[Target::new("zstd", "z").files(vec![
            regular("/usr/bin/zstd", "same"),
            regular("/usr/lib/libzstd.so", "one"),
            symlink("/usr/bin/unzstd", "zstd"),
        ])],
    );
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &[drifted]);
    let topo = d.topology(&[
        ("Buildroot-9.1", Some("Buildroot-8.5")),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.bc.content, 1, "{}", t.summary());
    let drift = t
        .bc
        .drift
        .iter()
        .find(|d| matches!(d, Drift::Content { .. }))
        .expect("a content drift");
    let lines = compare::localize(drift).unwrap();

    // The payload is identical here on purpose: a build whose tar happened to
    // hash the same while a file inside it changed would be invisible if only
    // the payload were compared.
    assert!(
        !lines.iter().any(|l| l.starts_with("payload sha256")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("changed: /usr/lib/libzstd.so")),
        "{lines:?}"
    );
    // A symlink's target is content: a link repointed between rounds is drift.
    assert!(
        lines
            .iter()
            .any(|l| l.contains("changed: /usr/bin/unzstd") && l.contains("elsewhere")),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("/usr/bin/zstd (")),
        "an unchanged file was reported: {lines:?}"
    );
}

/// Where the chain comes from. Every settled round in this deployment has been
/// detached, so the topology's `buildroot_repo` is absent on rounds that were
/// unquestionably built in sequence; the rounds' own provenance still knows.
#[test]
fn a_detached_round_still_proves_its_own_lineage() {
    let d = Deployment::new();
    let targets = || vec![Target::new("zstd", "z")];
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &targets());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &targets());
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &targets());
    // Detached: no floor anywhere in the topology.
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.links[0], Link::Holds);
    assert_eq!(t.links[1], Link::Holds);
    assert!(!t.chain_unproven());
    assert!(t.holds(), "{}", t.summary());
}

/// A round built against something other than its predecessor is not the
/// round this comparison assumes. Two rounds sharing a floor agree trivially,
/// so a triple over them would report a fixed point that means nothing.
#[test]
fn a_round_built_against_the_wrong_floor_breaks_the_chain() {
    let d = Deployment::new();
    let targets = || vec![Target::new("zstd", "z")];
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &targets());
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &targets());
    // Built against 9.1 as well, not against 9.2.
    d.round("Buildroot-9.3", Some("Buildroot-9.1"), &targets());
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);

    let t = run(&d, &topo, &[]);
    assert!(matches!(t.links[1], Link::Broken(_)), "{:?}", t.links);
    assert!(
        !t.holds(),
        "a broken chain must not report a triple-double: {}",
        t.summary()
    );
    // Both boundaries are content-identical, so nothing but the chain check
    // stands between this and a wrong "HOLDS".
    assert_eq!(t.ab.verdict(), Verdict::Holds);
    assert_eq!(t.bc.verdict(), Verdict::Holds);
    assert!(t.summary().contains("not a wave chain"), "{}", t.summary());
}

/// No provenance and no topology floor is not the same statement as a wrong
/// floor. It has to be visible -- the result is unvouched-for -- without being
/// a refusal, or every pre-schema-5 tree reads as a broken wave.
#[test]
fn a_round_with_nothing_to_read_is_unproven_not_broken() {
    let d = Deployment::new();
    let targets = || vec![Target::new("zstd", "z")];
    d.round("Buildroot-9.1", None, &targets());
    d.round("Buildroot-9.2", None, &targets());
    d.round("Buildroot-9.3", None, &targets());
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.links, [Link::Unknown, Link::Unknown]);
    assert!(t.chain_unproven());
    assert!(t.broken_links().is_empty());
    // Unproven does not veto the verdict: the content did match.
    assert!(t.holds(), "{}", t.summary());
}

/// The topology answers only when the round itself cannot.
#[test]
fn the_topology_floor_is_the_fallback_not_the_authority() {
    let d = Deployment::new();
    let targets = || vec![Target::new("zstd", "z")];
    d.round("Buildroot-9.1", None, &targets());
    d.round("Buildroot-9.2", None, &targets());
    d.round("Buildroot-9.3", None, &targets());
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.2")),
    ]);

    let t = run(&d, &topo, &[]);
    assert_eq!(t.links, [Link::Assumed, Link::Assumed]);
    assert!(t.chain_unproven(), "an assumed chain is not a proven one");
}

/// A round built against two different floors is one round only by name --
/// half of it predates a floor repoint. The sample is spread across the
/// round's targets precisely so this is visible.
#[test]
fn a_round_built_against_two_floors_is_not_one_round() {
    let d = Deployment::new();
    let targets: Vec<Target> = (0..40).map(|i| Target::new(NAMES[i], "z")).collect();
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &targets);
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &targets);
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &targets);
    // Rewrite the tail of 9.3's provenance as if the floor moved mid-round.
    let root = d.root("Buildroot-9.3");
    for t in targets.iter().skip(20) {
        let m = t.manifest();
        let dir = root.join(format!(
            "pkgs/{}/bin/1.0/1/x86_64",
            m.package.name
        ));
        write_provenance(&root, &dir, "Buildroot-9.9", &m, "");
    }
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);

    let t = run(&d, &topo, &[]);
    match &t.links[1] {
        Link::Broken(why) => assert!(why.contains("more than one floor"), "{why}"),
        other => panic!("expected a broken link, got {other:?}"),
    }
    assert!(!t.holds());
}

/// A manifest the comparison could not read is a target it did not compare.
/// Reporting a clean triple over a set that quietly shrank is the failure this
/// guards.
#[test]
fn an_unparseable_manifest_prevents_a_clean_verdict() {
    let d = Deployment::new();
    let topo = converged(&d);
    std::fs::write(
        d.root("Buildroot-9.3")
            .join("pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"),
        b"this is not a manifest",
    )
    .unwrap();

    let t = run(&d, &topo, &[]);
    assert_eq!(t.unreadable.len(), 1, "{:?}", t.unreadable);
    assert!(t.unreadable[0].starts_with("Buildroot-9.3:"), "{:?}", t.unreadable);
    assert!(!t.holds(), "a short read must not report a triple-double");
}

#[test]
fn a_triple_is_exactly_three_rounds_of_one_generation() {
    let d = Deployment::new();
    let topo = converged(&d);

    let two: Vec<String> = ["9.1", "9.2"].iter().map(|s| s.to_string()).collect();
    let e = compare::select(&d.layout(), &topo, &two).unwrap_err().to_string();
    assert!(e.contains("exactly three"), "{e}");

    // Rounds of different generations read different registry shas, so they
    // are not legs of one wave.
    d.round("Buildroot-8.5", None, &[Target::new("zstd", "z")]);
    let topo2 = d.topology(&[
        ("Buildroot-8.5", None),
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
    ]);
    let mixed: Vec<String> = ["8.5", "9.1", "9.2"].iter().map(|s| s.to_string()).collect();
    let e = compare::select(&d.layout(), &topo2, &mixed).unwrap_err().to_string();
    assert!(e.contains("ONE generation"), "{e}");

    let missing: Vec<String> = ["9.1", "9.2", "9.9"].iter().map(|s| s.to_string()).collect();
    let e = compare::select(&d.layout(), &topo, &missing).unwrap_err().to_string();
    assert!(e.contains("Buildroot-9.9"), "{e}");
}

/// Bare and full spellings both resolve: an operator types `5.3`, a script
/// pastes what the topology calls it.
#[test]
fn a_round_is_named_either_way() {
    let d = Deployment::new();
    let topo = converged(&d);
    let bare: Vec<String> = ["9.1", "9.2", "9.3"].iter().map(|s| s.to_string()).collect();
    let full: Vec<String> = ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        compare::select(&d.layout(), &topo, &bare).unwrap().names(),
        compare::select(&d.layout(), &topo, &full).unwrap().names()
    );
}

/// A round whose repo tree is not on this machine has to say so. Silently
/// reading it as empty would report the wave as filling forever.
#[test]
fn a_round_with_no_repo_tree_is_an_error_not_an_empty_round() {
    let d = Deployment::new();
    let topo = converged(&d);
    std::fs::remove_dir_all(d.root("Buildroot-9.3")).unwrap();
    let sel: Selection = compare::select(&d.layout(), &topo, &[]).unwrap();
    let e = compare::run(&sel, &mut |_| {}).unwrap_err().to_string();
    assert!(e.contains("Buildroot-9.3"), "{e}");
    assert!(e.contains("no repo tree"), "{e}");
}

/// A freshly provisioned round has no `pkgs/` at all, which is the state the
/// filling verdict is about -- not an error.
#[test]
fn a_round_that_has_published_nothing_reads_as_empty() {
    let d = Deployment::new();
    let topo = converged(&d);
    std::fs::remove_dir_all(d.root("Buildroot-9.3").join("pkgs")).unwrap();

    let t = run(&d, &topo, &[]);
    assert_eq!(t.read[2], 0);
    assert_eq!(t.bc.verdict(), Verdict::Filling);
    assert!(t.unreadable.is_empty(), "{:?}", t.unreadable);
}

const NAMES: [&str; 40] = [
    "a00", "a01", "a02", "a03", "a04", "a05", "a06", "a07", "a08", "a09", "a10", "a11", "a12",
    "a13", "a14", "a15", "a16", "a17", "a18", "a19", "a20", "a21", "a22", "a23", "a24", "a25",
    "a26", "a27", "a28", "a29", "a30", "a31", "a32", "a33", "a34", "a35", "a36", "a37", "a38",
    "a39",
];

#[test]
fn three_empty_rounds_never_hold() {
    for floors in [
        [None, None, None],
        [None, Some("Buildroot-9.1"), Some("Buildroot-9.2")],
    ] {
        let d = Deployment::new();
        for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
            std::fs::create_dir_all(d.root(r).join("pkgs")).unwrap();
        }
        let topo = d.topology(&[
            ("Buildroot-9.1", floors[0]),
            ("Buildroot-9.2", floors[1]),
            ("Buildroot-9.3", floors[2]),
        ]);

        let t = run(&d, &topo, &[]);
        assert!(t.links.iter().all(Link::ok), "{:?}", t.links);
        assert_eq!(t.verdict(), Verdict::Holds);
        assert!(!t.holds(), "{}", t.summary());
        assert!(t.summary().contains("holds no targets"), "{}", t.summary());
    }
}

#[test]
fn a_round_named_twice_or_out_of_order_is_refused() {
    let d = Deployment::new();
    let topo = converged(&d);
    for picks in [["9.3", "9.3", "9.3"], ["9.3", "9.2", "9.1"], ["9.1", "9.1", "9.2"]] {
        let picks: Vec<String> = picks.iter().map(|s| s.to_string()).collect();
        let e = compare::select(&d.layout(), &topo, &picks).unwrap_err().to_string();
        assert!(e.contains("in wave order"), "{picks:?}: {e}");
    }
}

#[test]
fn a_malformed_record_sha_is_skipped_not_followed() {
    let d = Deployment::new();
    let topo = converged(&d);
    let dir = d.root("Buildroot-9.3").join("pkgs/zstd/bin/1.0/1/x86_64");
    for bad in ["sha256:a\u{e9}b", "sha256:../../../x", "sha256:abcd"] {
        std::fs::write(
            dir.join("provenance.toml"),
            provenance::stub_bytes("01TESTBUILDID", bad),
        )
        .unwrap();
        let t = run(&d, &topo, &[]);
        assert_eq!(t.lineage[2].sampled, 1, "{bad}: {:?}", t.lineage[2]);
    }
}
