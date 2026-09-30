//! record_installed / record_roots against a real pkg-state store, read back
//! through the same reader the guest's `pkg` uses.

use compose_core::{Closure, Error, RepoIndex, Roots, STATE_DIR, record_installed, record_roots};
use pkg_resolve::Selected;

mod fixtures;
use fixtures::sample_manifest;

fn installed_names(staging: &std::path::Path) -> Vec<String> {
    let state = pkg_state::open_readonly(&staging.join(STATE_DIR)).unwrap();
    let mut got: Vec<String> = state
        .list()
        .map(|(_, m)| format!("{}-{}", m.package.name, m.package.version))
        .collect();
    got.sort();
    got
}

#[test]
fn installs_and_upgrade_new_sides_are_recorded() {
    let mut repo = RepoIndex::new();
    let a = sample_manifest("a", "1.0");
    let b_old = sample_manifest("b", "1.0");
    let b_new = sample_manifest("b", "2.0");
    let closure = Closure {
        install: vec![Selected::from_manifest(&a)],
        upgrade: vec![(Selected::from_manifest(&b_old), Selected::from_manifest(&b_new))],
        ..Closure::default()
    };
    repo.insert(a);
    repo.insert(b_old);
    repo.insert(b_new);

    let d = tempfile::tempdir().unwrap();
    record_installed(d.path(), &closure, &repo).unwrap();
    assert_eq!(installed_names(d.path()), vec!["a-1.0", "b-2.0"]);
}

#[test]
fn the_version_the_resolver_picked_is_recorded_not_another_candidate() {
    let mut repo = RepoIndex::new();
    let old = sample_manifest("a", "1.0");
    let new = sample_manifest("a", "2.0");
    let closure = Closure {
        install: vec![Selected::from_manifest(&old)],
        ..Closure::default()
    };
    repo.insert(new);
    repo.insert(old);

    let d = tempfile::tempdir().unwrap();
    record_installed(d.path(), &closure, &repo).unwrap();
    assert_eq!(installed_names(d.path()), vec!["a-1.0"]);
}

#[test]
fn the_selected_release_is_recorded_not_a_same_version_sibling() {
    let mut repo = RepoIndex::new();
    let first = sample_manifest("a", "1.0");
    let mut second = sample_manifest("a", "1.0");
    second.package.release = 2;
    second.payload.sha256 = "22".repeat(32);
    let closure = Closure {
        install: vec![Selected::from_manifest(&second)],
        ..Closure::default()
    };
    repo.insert(first);
    repo.insert(second);

    let d = tempfile::tempdir().unwrap();
    record_installed(d.path(), &closure, &repo).unwrap();
    let state = pkg_state::open_readonly(&d.path().join(STATE_DIR)).unwrap();
    let got: Vec<(u32, String)> = state
        .list()
        .map(|(_, m)| (m.package.release, m.payload.sha256.clone()))
        .collect();
    assert_eq!(got, vec![(2, "22".repeat(32))]);
}

#[test]
fn a_selected_missing_from_the_repo_is_manifest_missing() {
    let closure = Closure {
        install: vec![Selected::from_manifest(&sample_manifest("ghost", "1.0"))],
        ..Closure::default()
    };
    let d = tempfile::tempdir().unwrap();
    let err = record_installed(d.path(), &closure, &RepoIndex::new()).unwrap_err();
    assert!(matches!(err, Error::ManifestMissing(_)), "got: {err}");
}

#[test]
fn a_missing_manifest_commits_nothing() {
    let mut repo = RepoIndex::new();
    let a = sample_manifest("a", "1.0");
    let closure = Closure {
        install: vec![
            Selected::from_manifest(&a),
            Selected::from_manifest(&sample_manifest("ghost", "1.0")),
        ],
        ..Closure::default()
    };
    repo.insert(a);
    let d = tempfile::tempdir().unwrap();
    record_installed(d.path(), &closure, &repo).unwrap_err();
    assert!(installed_names(d.path()).is_empty());
}

#[test]
fn a_duplicate_selected_surfaces_as_a_state_error() {
    let mut repo = RepoIndex::new();
    let a = sample_manifest("a", "1.0");
    let sel = Selected::from_manifest(&a);
    repo.insert(a);
    let closure = Closure {
        install: vec![sel.clone(), sel],
        ..Closure::default()
    };
    let d = tempfile::tempdir().unwrap();
    let err = record_installed(d.path(), &closure, &repo).unwrap_err();
    assert!(matches!(err, Error::State { .. }), "got: {err}");
}

#[test]
fn an_uncreatable_state_dir_is_a_state_error_naming_the_path() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("var"), b"not a directory").unwrap();

    let err = record_installed(d.path(), &Closure::default(), &RepoIndex::new()).unwrap_err();
    match &err {
        Error::State { path, .. } => assert_eq!(path, &d.path().join(STATE_DIR)),
        other => panic!("got: {other}"),
    }
    match std::error::Error::source(&err).and_then(|s| s.downcast_ref::<std::io::Error>()) {
        Some(io) => assert_eq!(io.kind(), std::io::ErrorKind::NotADirectory),
        None => panic!("source is not the io error: {err:?}"),
    }

    let mut roots = Roots::default();
    roots.add_set("sys");
    let err = record_roots(d.path(), &roots).unwrap_err();
    assert!(matches!(err, Error::State { .. }), "got: {err}");
}

#[test]
fn an_unopenable_store_is_a_state_error() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join(STATE_DIR);
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("installed"), b"not a directory").unwrap();

    let err = record_installed(d.path(), &Closure::default(), &RepoIndex::new()).unwrap_err();
    assert!(matches!(err, Error::State { .. }), "got: {err}");
    let source = std::error::Error::source(&err).expect("the store error is kept as the source");
    assert!(source.is::<pkg_state::Error>(), "got: {source:?}");

    let mut roots = Roots::default();
    roots.add_package("pkg");
    let err = record_roots(d.path(), &roots).unwrap_err();
    assert!(matches!(err, Error::State { .. }), "got: {err}");
}

#[test]
fn a_corrupt_roots_file_is_a_state_error() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join(STATE_DIR);
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("roots.toml"), b"this is = = not toml").unwrap();

    let mut roots = Roots::default();
    roots.add_package("pkg");
    let err = record_roots(d.path(), &roots).unwrap_err();
    assert!(matches!(err, Error::State { .. }), "got: {err}");
}
