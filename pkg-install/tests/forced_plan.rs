//! `Engine::plan_with(PlanOptions { force })` -- the plan-time half of
//! `--force`. pkg-resolve owns which refusals relax (tests/forced.rs
//! there); what is under test here is that the engine routes the flag
//! to the resolver at all, and carries the overrides out on the Plan
//! where a caller can show them.

mod common;

use common::{MapStore, manifest};
use pkg_format::Capability;
use pkg_install::{Goal, PackageSpec, PlanOptions};
use pkg_resolve::{Closure, PackageId, RepoIndex};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

struct Env {
    _state_root: TempDir,
    _rootfs: TempDir,
    _proc_dir: TempDir,
}

fn env() -> (Env, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let state_root = tempfile::tempdir().unwrap();
    let rootfs = tempfile::tempdir().unwrap();
    let proc_dir = tempfile::tempdir().unwrap();
    let s = state_root.path().to_path_buf();
    let r = rootfs.path().to_path_buf();
    let p = proc_dir.path().to_path_buf();
    (
        Env { _state_root: state_root, _rootfs: rootfs, _proc_dir: proc_dir },
        s,
        r,
        p,
    )
}

/// A package whose shipped script shebangs an interpreter nothing in
/// the repo provides -- the xrandr/nickle shape.
fn needs_missing_interp(name: &str) -> pkg_format::Manifest {
    let mut m = manifest(name, "bin", "1.0.0", 1024);
    m.deps.requires.insert(Capability::interp("nickle"), String::new());
    m
}

fn install_goal(name: &str) -> Goal {
    Goal::Install(PackageSpec::any(PackageId::new(name, "bin")))
}

#[test]
fn strict_plan_refuses_what_forced_plan_resolves() {
    let (_e, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::from_manifests([needs_missing_interp("xrandr")]);
    let store = MapStore::new();
    let engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let strict = engine.plan(&[install_goal("xrandr")]);
    assert!(strict.is_err(), "strict plan must still refuse");

    let plan = engine
        .plan_with(&[install_goal("xrandr")], PlanOptions { force: true })
        .unwrap();
    assert_eq!(plan.closure.install.len(), 1);
    assert_eq!(plan.relaxed.len(), 1, "{:?}", plan.relaxed);
    assert!(plan.relaxed[0].to_string().contains("interp:nickle"), "{:?}", plan.relaxed[0]);
    // The rest of the plan is a real plan, not a stub: the package the
    // operator asked for is still going to be fetched.
    assert_eq!(plan.fetches.len(), 1);
    assert_eq!(plan.estimated_disk, 1024);
}

#[test]
fn force_is_a_no_op_when_nothing_needs_relaxing() {
    let (_e, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::from_manifests([manifest("plain", "bin", "1.0.0", 512)]);
    let store = MapStore::new();
    let engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let strict = engine.plan(&[install_goal("plain")]).unwrap();
    let forced = engine
        .plan_with(&[install_goal("plain")], PlanOptions { force: true })
        .unwrap();
    assert!(forced.relaxed.is_empty(), "{:?}", forced.relaxed);
    assert_eq!(strict, forced);
}

#[test]
fn plan_defaults_to_strict() {
    // plan() is plan_with(default) and PlanOptions::default() is
    // strict -- a default that silently forced would be the worst
    // possible failure mode for this flag.
    assert!(!PlanOptions::default().force);

    let (_e, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::from_manifests([needs_missing_interp("xrandr")]);
    let store = MapStore::new();
    let engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    assert!(engine.plan(&[install_goal("xrandr")]).is_err());
    assert!(
        engine
            .plan_with(&[install_goal("xrandr")], PlanOptions::default())
            .is_err()
    );
}

#[test]
fn a_forced_plan_still_applies() {
    // The relaxed list must not become an apply-time refusal by
    // another name. The operator already agreed to this closure at the
    // confirm prompt; re-refusing here would make --force unusable on
    // exactly the case it exists for.
    let (_e, state_root, rootfs, proc_dir) = env();
    let staging = tempfile::tempdir().unwrap();
    let mut m = needs_missing_interp("xrandr");
    let mut bytes: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut bytes).unwrap();
    m.payload.size = bytes.len() as u64;
    m.payload.sha256 = sha256_hex(&bytes);

    let repo = RepoIndex::from_manifests([m.clone()]);
    let store = MapStore::new();
    store.insert(m.payload.sha256.clone(), bytes);
    let mut engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();

    let plan = engine
        .plan_with(&[install_goal("xrandr")], PlanOptions { force: true })
        .unwrap();
    assert_eq!(plan.relaxed.len(), 1);
    let result = engine.apply(plan).unwrap();
    assert_eq!(result.installed.len(), 1);
}

#[test]
fn a_closure_side_plan_reports_no_relaxations() {
    // plan_from_closure did not resolve anything, so it has no
    // overrides to claim -- whoever produced the closure owns that.
    let (_e, state_root, rootfs, proc_dir) = env();
    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine =
        pkg_install::Engine::open_with(&state_root, &repo, &store, rootfs, proc_dir).unwrap();
    let plan = engine.plan_from_closure(Closure::default()).unwrap();
    assert!(plan.relaxed.is_empty());
}

