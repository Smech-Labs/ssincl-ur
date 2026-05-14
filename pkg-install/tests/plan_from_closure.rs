//! Tests for `Plan::from_closure` -- the closure-side constructor
//! used by composition backends to build a Plan without re-resolving.

mod common;

use common::manifest;
use pkg_install::Plan;
use pkg_resolve::{Closure, RepoIndex, Selected};

fn selected_from(m: &pkg_format::Manifest) -> Selected {
    Selected::from_manifest(m)
}

#[test]
fn empty_closure_yields_empty_plan() {
    let repo = RepoIndex::new();
    let plan = Plan::from_closure(&repo, Closure::default());
    assert!(plan.fetches.is_empty());
    assert!(plan.gc_checks.is_empty());
    assert_eq!(plan.estimated_disk, 0);
    assert!(plan.closure.install.is_empty());
    assert!(plan.closure.remove.is_empty());
    assert!(plan.closure.upgrade.is_empty());
}

#[test]
fn install_closure_derives_one_fetch_per_selected() {
    let m_a = manifest("a", "main", "1.0.0", 1024);
    let m_b = manifest("b", "main", "2.0.0", 4096);
    let repo = RepoIndex::from_manifests([m_a.clone(), m_b.clone()]);
    let closure = Closure {
        install: vec![selected_from(&m_a), selected_from(&m_b)],
        ..Closure::default()
    };

    let plan = Plan::from_closure(&repo, closure);

    assert_eq!(plan.fetches.len(), 2);
    assert_eq!(plan.estimated_disk, 1024 + 4096);
    assert!(plan.gc_checks.is_empty());
    let names: Vec<&str> = plan
        .fetches
        .iter()
        .map(|f| f.selected.id.name.as_str())
        .collect();
    assert!(names.contains(&"a"));
    assert!(names.contains(&"b"));
}

#[test]
fn upgrade_new_side_appears_in_fetches() {
    let m_old = manifest("u", "main", "1.0.0", 100);
    let m_new = manifest("u", "main", "2.0.0", 200);
    let repo = RepoIndex::from_manifests([m_old.clone(), m_new.clone()]);
    let closure = Closure {
        upgrade: vec![(selected_from(&m_old), selected_from(&m_new))],
        ..Closure::default()
    };

    let plan = Plan::from_closure(&repo, closure);

    assert_eq!(plan.fetches.len(), 1, "upgrade.new fetches, upgrade.old does not");
    assert_eq!(plan.fetches[0].selected.version, "2.0.0");
    assert_eq!(plan.estimated_disk, 200);
}

#[test]
fn removes_do_not_appear_in_fetches() {
    // Removals never need bytes. A pure-remove closure plans to zero
    // fetches and zero estimated disk regardless of what the repo
    // says about the removed package.
    let m = manifest("gone", "main", "1.0.0", 9999);
    let repo = RepoIndex::from_manifests([m.clone()]);
    let closure = Closure {
        remove: vec![selected_from(&m)],
        ..Closure::default()
    };

    let plan = Plan::from_closure(&repo, closure);

    assert!(plan.fetches.is_empty());
    assert_eq!(plan.estimated_disk, 0);
    assert_eq!(plan.closure.remove.len(), 1);
}

#[test]
fn gc_checks_always_empty_on_closure_constructor() {
    // Pin the documented contract: Plan::from_closure does not run
    // the gc scanner. A closure that removes a kernel module that's
    // also "loaded" in some other story still gets gc_checks = []
    // here -- the caller is responsible for any safety scanning they
    // want before applying.
    let m = manifest("nv", "main", "1.0.0", 0);
    let repo = RepoIndex::new();
    let closure = Closure {
        remove: vec![selected_from(&m)],
        ..Closure::default()
    };

    let plan = Plan::from_closure(&repo, closure);

    assert!(plan.gc_checks.is_empty());
}

#[test]
fn selected_missing_from_repo_is_silently_skipped_in_fetches() {
    // The repo lookup uses `repo.candidates(...).find(version ==)`;
    // a Selected naming a version not in the repo just yields no
    // FetchSpec. apply_with would surface this as ManifestMissing
    // later; from_closure doesn't pre-validate.
    let m_present = manifest("present", "main", "1.0.0", 50);
    let m_missing = manifest("ghost", "main", "1.0.0", 999);
    let repo = RepoIndex::from_manifests([m_present.clone()]);
    let closure = Closure {
        install: vec![selected_from(&m_present), selected_from(&m_missing)],
        ..Closure::default()
    };

    let plan = Plan::from_closure(&repo, closure);

    assert_eq!(plan.fetches.len(), 1);
    assert_eq!(plan.fetches[0].selected.id.name, "present");
    assert_eq!(plan.estimated_disk, 50);
}
