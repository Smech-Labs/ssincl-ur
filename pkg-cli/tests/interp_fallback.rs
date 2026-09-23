//! The resolve facet's escape hatch, wired end to end.
//!
//! A resolve-facet index keeps only `/usr/bin` and `/usr/sbin` file entries,
//! which is enough for every `interp:` requirement in any repo published so
//! far. A repo that ships an interpreter somewhere else would resolve
//! *differently* off a head index -- and the failure is a silent unmet
//! requirement, not an error. So the index build detects that shape and
//! rebuilds at `Facet::Full`.
//!
//! `interp_beyond_bindirs` has its own unit tests. What these hold is the
//! wiring: that both index builds consult it, that they really do rebuild,
//! and that the operator is told why the command just got slower.

mod support;

use std::path::{Path, PathBuf};

use pkg_cli::cmd::Ctx;
use pkg_cli::common::repo::Facet;
use pkg_format::{Capability, FileEntry, Manifest, RegularFile};

use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

const ODD_INTERP: &str = "/opt/thing/bin/lua";

fn shipping(name: &str, path: &str) -> Manifest {
    let mut m = fixture_manifest(name, "1.0.0");
    m.files.push(FileEntry::Regular(RegularFile {
        path: path.into(),
        mode: 0o755,
        sha256: "22".repeat(32),
        size: 1,
        uid: 0,
        gid: 0,
        build_id: None,
    }));
    m
}

fn needing(name: &str, interp: &str) -> Manifest {
    let mut m = fixture_manifest(name, "1.0.0");
    m.deps
        .requires
        .insert(Capability::interp(interp), String::new());
    m
}

/// A repo whose interpreter sits outside the bindirs a head index retains.
fn odd_repo(root: &Path) {
    write_manifest_canonical(root, &shipping("lua", ODD_INTERP));
    write_manifest_canonical(root, &needing("app", ODD_INTERP));
}

/// The same shape, entirely inside the bindirs.
fn ordinary_repo(root: &Path) {
    write_manifest_canonical(root, &shipping("python3", "/usr/bin/python3"));
    write_manifest_canonical(root, &needing("app", "/usr/bin/python3"));
}

fn ctx_for(repo: &Path, state: &Path) -> Ctx {
    Ctx {
        state_root: state.to_path_buf(),
        repo_dir: repo.to_path_buf(),
        payload_dir: repo.to_path_buf(),
        repo_url: Vec::new(),
        tuf_root: Vec::new(),
        repos_dir: PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    }
}

fn ships(idx: &pkg_resolve::RepoIndex, path: &str) -> bool {
    idx.manifests()
        .flat_map(|m| m.files.iter().map(FileEntry::path))
        .any(|p| p == path)
}

fn fixture(f: impl Fn(&Path)) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    f(&repo);
    (tmp, repo, state)
}

#[test]
fn a_single_repo_index_rebuilds_at_full_for_an_interp_outside_the_bindirs() {
    let (_t, repo, state) = fixture(odd_repo);
    let idx =
        pkg_cli::common::repo_index_for(&ctx_for(&repo, &state), Facet::Resolve).expect("index");
    assert!(
        ships(&idx, ODD_INTERP),
        "the resolve facet elided the only entry that answers interp:{ODD_INTERP}"
    );
}

#[test]
fn a_chain_rebuilds_at_full_too() {
    let (_t, repo, state) = fixture(odd_repo);
    let chain = pkg_cli::common::build_chain(&ctx_for(&repo, &state), false, Facet::Resolve)
        .expect("chain");
    assert!(ships(&chain.shadowed_index(), ODD_INTERP));
}

/// The control. Without it the assertions above would pass on a build that
/// never elides anything, and the fallback would be untested either way.
#[test]
fn an_ordinary_repo_keeps_the_elision() {
    let (_t, repo, state) = fixture(ordinary_repo);
    let ctx = ctx_for(&repo, &state);
    for idx in [
        pkg_cli::common::repo_index_for(&ctx, Facet::Resolve).expect("index"),
        pkg_cli::common::build_chain(&ctx, false, Facet::Resolve)
            .expect("chain")
            .shadowed_index(),
    ] {
        assert!(
            ships(&idx, "/usr/bin/python3"),
            "a bindir entry must survive"
        );
        assert!(
            !ships(&idx, "/usr/share/app/marker"),
            "the resolve facet kept a file entry resolution never reads"
        );
    }
}

/// The bare `--repo` arm, which is the one that had no fallback at all: it
/// called the loader directly, so an interpreter outside the bindirs had no
/// visible provider and `pkg install` refused a package it should install.
#[test]
fn the_bare_local_arm_checks_too() {
    let (_t, repo, state) = fixture(odd_repo);
    let cr = pkg_cli::common::current_repo(&ctx_for(&repo, &state), Facet::Resolve).expect("repo");
    assert!(ships(&cr.index, ODD_INTERP));
}

/// A silent rebuild is a command that got several times slower for no stated
/// reason. The note has to name the key that forced it. This also pins the
/// end-to-end regression: before the bare-local arm checked, this install
/// failed outright with "no installed or candidate package provides".
#[test]
fn the_fallback_says_why_at_dash_v() {
    let (_t, repo, state) = fixture(odd_repo);
    let out = std::process::Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "-v",
            "--repo",
            repo.to_str().unwrap(),
            "--state-root",
            state.to_str().unwrap(),
            "install",
            "--dry-run",
            "app",
        ])
        .output()
        .expect("spawn pkg");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(ODD_INTERP),
        "-v never named the interp that forced a full-facet rebuild: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("lua"),
        "the plan must pull in the package shipping the interpreter: {stdout}"
    );
}
