//! The triple comparison, against round trees written with the real pkg-meta and provenance writers.

mod common;

use common::sha256_hex;
use dispatch_tui::ops::compare::{self, Drift, Link, Selection, Verdict};
use dispatch_tui::ops::topology::Topology;
use pkg_format::provenance;
use pkg_format::{FileEntry, Manifest, SymlinkEntry};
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

    /// Not where `Layout::repos()` points, so these exercise topology-derived discovery.
    fn layout(&self) -> deploy_env::Layout {
        deploy_env::Layout::under(self.dir.path())
    }

    /// `floor: None` writes no provenance, like a pre-schema-5 tree.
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
            payload: sha256_hex(payload.as_bytes()),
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
        common::manifest(
            self.name,
            "bin",
            self.version,
            self.release,
            self.payload.clone(),
            self.files.clone(),
        )
    }
}

fn regular(path: &str, content: &str) -> FileEntry {
    common::regular(path, 0o755, sha256_hex(content.as_bytes()), 1)
}

fn symlink(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.into(),
        target: target.into(),
        uid: 0,
        gid: 0,
    })
}

/// Laid out the way the dispatcher's publisher does.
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
    let digest = sha256_hex(&bytes);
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

/// A wave converges at its last three rounds, not its first.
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
    // Generation 8 is a lone blessed tip and cannot hold a triple-double.
    assert_eq!(sel.generation, 9);
}

/// Calling a round mid-build "diverged" tells an operator to add a round when the answer is to wait.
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
    assert!(t.summary().contains("wait"), "{}", t.summary());
    assert!(
        t.summary().contains("nothing built so far differs"),
        "{}",
        t.summary()
    );
}

/// One genuine content divergence outranks any number of unbuilt targets.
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

/// A target set that moved mid-wave is not fixed by waiting, so it is not filling.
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

/// The file map, not the payload hash, says where the build stopped being deterministic.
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

    // Same payload on purpose: a changed file inside an identical tar must still show.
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

/// Settled rounds are detached, so only their own provenance still names the floor.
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

/// Rounds sharing a floor agree trivially, so a triple over them proves nothing.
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
    // Only the chain check stands between this and a wrong HOLDS.
    assert_eq!(t.ab.verdict(), Verdict::Holds);
    assert_eq!(t.bc.verdict(), Verdict::Holds);
    assert!(t.summary().contains("not a wave chain"), "{}", t.summary());
}

/// Unvouched-for is visible but not a refusal, or every pre-schema-5 tree reads as broken.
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

/// Half the round predates a floor repoint; the spread sample is what catches it.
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

/// A clean triple over a set that quietly shrank is the failure guarded here.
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

/// The repo tree is the daemon user's; its file names are not the console's.
#[test]
fn an_unreadable_entry_names_a_hostile_file_inertly() {
    let d = Deployment::new();
    let topo = converged(&d);
    let evil = d.root("Buildroot-9.3").join("pkgs/\x1b[2J\x1b]0;x\x07/bin/1.0/1/x86_64");
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(evil.join("pkg-meta"), b"not a manifest").unwrap();

    let t = run(&d, &topo, &[]);
    assert_eq!(t.unreadable.len(), 1, "{:?}", t.unreadable);
    assert!(t.unreadable[0].contains("pkgs/?[2J?]0;x?/bin"), "{:?}", t.unreadable);
}

#[test]
fn a_triple_is_exactly_three_rounds_of_one_generation() {
    let d = Deployment::new();
    let topo = converged(&d);

    let two: Vec<String> = ["9.1", "9.2"].iter().map(|s| s.to_string()).collect();
    let e = compare::select(&d.layout(), &topo, &two).unwrap_err().to_string();
    assert!(e.contains("exactly three"), "{e}");

    // Rounds of different generations read different registry shas.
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

/// An operator types `5.3`; a script pastes the topology's name.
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

/// Reading a missing tree as empty would report the wave as filling forever.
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

fn write_meta_at(d: &Deployment, repo: &str, rel: &str, t: &Target) {
    let dir = d.root(repo).join(rel);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), pkg_format::write(&t.manifest())).unwrap();
}

/// A matching copy sorted after a drifted original must not paper over it.
#[test]
fn a_differing_duplicate_coordinate_diverges_whichever_copy_reads_last() {
    let d = Deployment::new();
    let topo = converged(&d);
    write_meta_at(&d, "Buildroot-9.2", "pkgs/zstd/bin/1.0/1/x86_64", &Target::new("zstd", "drifted"));
    write_meta_at(&d, "Buildroot-9.2", "pkgs/zzz/bin/1.0/1/x86_64", &Target::new("zstd", "z"));

    let t = run(&d, &topo, &[]);
    assert!(!t.holds(), "{}", t.summary());
    for b in [&t.ab, &t.bc] {
        assert_eq!(b.verdict(), Verdict::Diverged, "{}", b.summary());
        assert_eq!((b.duplicate, b.content, b.matched), (1, 0, 1));
        let dup = b.drift.iter().find(|d| d.label() == "duplicate").expect("a duplicate drift");
        assert!(matches!(dup, Drift::Duplicate { round, .. } if round == "Buildroot-9.2"));
        assert_eq!(dup.coord().to_string(), "zstd/bin 1.0-1 x86_64");
        let why = compare::localize(dup).unwrap();
        assert_eq!(why, vec!["Buildroot-9.2 holds two pkg-meta with different content at this coordinate"]);
    }
    assert!(t.summary().contains("1 of 2 targets came out different"), "{}", t.summary());
}

#[test]
fn an_identical_duplicate_coordinate_is_tolerated() {
    let d = Deployment::new();
    let topo = converged(&d);
    write_meta_at(&d, "Buildroot-9.2", "pkgs/zzz/bin/1.0/1/x86_64", &Target::new("zstd", "z"));

    let t = run(&d, &topo, &[]);
    assert!(t.holds(), "{}", t.summary());
    assert_eq!(t.bc.duplicate, 0);
}

#[test]
fn a_three_round_wave_selects_all_three() {
    let d = Deployment::new();
    let topo = converged(&d);
    let t = run(&d, &topo, &[]);
    assert_eq!(t.rounds, ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"]);
    assert_eq!(
        t.lineage[2].floors,
        [("Buildroot-9.2".to_string(), 2)].into_iter().collect()
    );
}

#[test]
fn a_topology_floor_naming_another_round_breaks_an_unrecorded_chain() {
    let d = Deployment::new();
    let targets = || vec![Target::new("zstd", "z")];
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        d.round(r, None, &targets());
    }
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", Some("Buildroot-9.1")),
        ("Buildroot-9.3", Some("Buildroot-9.1")),
    ]);
    let t = run(&d, &topo, &[]);
    assert_eq!(t.links[0], Link::Assumed);
    match &t.links[1] {
        Link::Broken(why) => {
            assert!(why.contains("floored on Buildroot-9.1, not on Buildroot-9.2"), "{why}")
        }
        other => panic!("expected a broken link, got {other:?}"),
    }
}

#[test]
fn an_extra_unparseable_manifest_is_named_as_the_reason() {
    let d = Deployment::new();
    let topo = converged(&d);
    let dir = d.root("Buildroot-9.3").join("pkgs/junk/bin/1.0/1/x86_64");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), b"not a manifest").unwrap();

    let t = run(&d, &topo, &[]);
    assert_eq!(t.verdict(), Verdict::Holds);
    assert!(!t.holds());
    assert!(t.summary().ends_with("read the unparseable manifests below"), "{}", t.summary());
}

#[test]
fn lineage_samples_up_to_25_records_spread_over_the_round() {
    let d = Deployment::new();
    let targets: Vec<Target> = (0..40).map(|i| Target::new(NAMES[i], "z")).collect();
    d.round("Buildroot-9.1", Some("Buildroot-8.5"), &targets);
    d.round("Buildroot-9.2", Some("Buildroot-9.1"), &targets);
    d.round("Buildroot-9.3", Some("Buildroot-9.2"), &targets);
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);
    let t = run(&d, &topo, &[]);
    assert_eq!(t.lineage[2].sampled, 25, "{:?}", t.lineage[2]);
}

#[test]
fn a_short_record_sha_is_not_followed_even_when_its_path_exists() {
    let d = Deployment::new();
    let topo = converged(&d);
    let root = d.root("Buildroot-9.3");
    let dir = root.join("pkgs/zstd/bin/1.0/1/x86_64");
    let stub = std::fs::read_to_string(dir.join("provenance.toml")).unwrap();
    let digest = stub.split("sha256:").nth(1).unwrap()[..64].to_string();
    let real = root.join("provenance").join(&digest[0..2]).join(&digest[2..4]).join(&digest);
    let planted = root.join("provenance/ab/cd/abcd");
    std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
    std::fs::copy(real, planted).unwrap();
    std::fs::write(
        dir.join("provenance.toml"),
        provenance::stub_bytes("01TESTBUILDID", "sha256:abcd"),
    )
    .unwrap();

    let t = run(&d, &topo, &[]);
    assert_eq!(t.lineage[2].sampled, 1, "{:?}", t.lineage[2]);
}

#[test]
fn round_progress_is_reported_every_256_and_at_the_end() {
    let d = Deployment::new();
    let targets: Vec<Target> = (0..300)
        .map(|i| Target::new(Box::leak(format!("p{i:03}").into_boxed_str()), "z"))
        .collect();
    d.round("Buildroot-9.1", None, &targets);
    for r in ["Buildroot-9.2", "Buildroot-9.3"] {
        std::fs::create_dir_all(d.root(r).join("pkgs")).unwrap();
    }
    let topo = d.topology(&[
        ("Buildroot-9.1", None),
        ("Buildroot-9.2", None),
        ("Buildroot-9.3", None),
    ]);
    let sel = compare::select(&d.layout(), &topo, &[]).unwrap();
    let mut seen = Vec::new();
    compare::run(&sel, &mut |ev| {
        if let compare::Event::Progress { done, total } = ev {
            seen.push((done, total));
        }
    })
    .unwrap();
    assert_eq!(seen, [(0, 300), (256, 300), (300, 300), (0, 0), (0, 0)]);
}

#[test]
fn an_unreadable_pkgs_directory_is_a_short_read_not_an_empty_round() {
    use std::os::unix::fs::PermissionsExt;
    let d = Deployment::new();
    let topo = converged(&d);
    let pkgs = d.root("Buildroot-9.3").join("pkgs");
    std::fs::set_permissions(&pkgs, std::fs::Permissions::from_mode(0o000)).unwrap();
    let as_root = std::fs::read_dir(&pkgs).is_ok();
    let t = run(&d, &topo, &[]);
    std::fs::set_permissions(&pkgs, std::fs::Permissions::from_mode(0o755)).unwrap();
    if as_root {
        return;
    }
    assert_eq!(t.unreadable.len(), 1, "{:?}", t.unreadable);
    assert!(t.unreadable[0].contains("pkgs"), "{:?}", t.unreadable);
}

#[test]
fn a_round_named_twice_at_the_tip_is_refused() {
    let d = Deployment::new();
    let topo = converged(&d);
    let picks: Vec<String> = ["9.1", "9.2", "9.2"].iter().map(|s| s.to_string()).collect();
    let e = compare::select(&d.layout(), &topo, &picks).unwrap_err().to_string();
    assert!(e.contains("in wave order"), "{e}");
}

#[test]
fn a_five_round_wave_selects_its_last_three() {
    let d = Deployment::new();
    let names = ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3", "Buildroot-9.4", "Buildroot-9.5"];
    for r in names {
        d.round(r, None, &[Target::new("zstd", "z")]);
    }
    let topo = d.topology(&names.map(|n| (n, None)));
    let sel = compare::select(&d.layout(), &topo, &[]).unwrap();
    assert_eq!(sel.names(), ["Buildroot-9.3", "Buildroot-9.4", "Buildroot-9.5"]);
}
