//! The orphan sweep behind `remove = installed - closure(roots)`.
//! `keep_names` is the set of package names the operator still wants
//! (explicit-package roots plus the flattened members of every set root);
//! `Resolver::orphans` returns every installed instance not reachable from
//! them. See docs/design/package-sets.md.

mod common;

use std::collections::BTreeSet;

use common::{manifest, simple};
use pkg_format::{Capability, Manifest, ProvideAttrs};
use pkg_resolve::{Goal, ResolutionError, ResolveMode, Resolver, Selected, StateView};

fn keep(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn orphan_nvrs(orphans: &[Selected]) -> Vec<String> {
    orphans.iter().map(|s| s.id.to_string()).collect()
}

#[test]
fn unreachable_package_is_an_orphan() {
    // app/bin -> lib/lib (a dependency); loner/bin is wanted by nobody.
    let state = StateView::from_manifests([
        manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
        simple("lib", "lib", "1.0"),
        simple("loner", "bin", "1.0"),
    ]);
    let resolver = Resolver::from_state(&state);

    let orphans = resolver.orphans(&keep(&["app"])).unwrap();
    // app/bin kept (root), lib/lib kept (its dep); only loner/bin falls out.
    assert_eq!(orphan_nvrs(&orphans), vec!["loner/bin"]);
}

#[test]
fn dependency_of_a_root_is_retained() {
    let state = StateView::from_manifests([
        manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
        simple("lib", "lib", "1.0"),
    ]);
    let resolver = Resolver::from_state(&state);
    assert!(resolver.orphans(&keep(&["app"])).unwrap().is_empty());
}

#[test]
fn dropping_the_last_root_orphans_its_private_dep() {
    // lib/lib was pulled in only by app. Once app is no longer a root and
    // nothing else needs lib, both are orphans.
    let state = StateView::from_manifests([
        manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
        simple("lib", "lib", "1.0"),
    ]);
    let resolver = Resolver::from_state(&state);
    let orphans = resolver.orphans(&keep(&[])).unwrap();
    assert_eq!(orphan_nvrs(&orphans), vec!["app/bin", "lib/lib"]);
}

#[test]
fn shared_dep_survives_while_any_root_needs_it() {
    // Both app and tool depend on lib. Dropping app alone keeps lib alive
    // for tool.
    let state = StateView::from_manifests([
        manifest("app", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
        manifest("tool", "bin", "1.0", &[("lib/lib", "*")], &[], &[], false),
        simple("lib", "lib", "1.0"),
    ]);
    let resolver = Resolver::from_state(&state);

    let orphans = resolver.orphans(&keep(&["tool"])).unwrap();
    assert_eq!(orphan_nvrs(&orphans), vec!["app/bin"]); // lib retained
}

#[test]
fn a_root_keeps_all_installed_subpkgs_of_that_name() {
    // Rooting the name "app" anchors every installed subpkg of app, not just
    // one -- app/bin AND app/data are kept even without an edge between them.
    let state = StateView::from_manifests([
        simple("app", "bin", "1.0"),
        simple("app", "data", "1.0"),
        simple("stray", "bin", "1.0"),
    ]);
    let resolver = Resolver::from_state(&state);
    let orphans = resolver.orphans(&keep(&["app"])).unwrap();
    assert_eq!(orphan_nvrs(&orphans), vec!["stray/bin"]);
}

#[test]
fn keep_name_with_no_installed_instance_anchors_nothing() {
    // A root naming a not-installed package contributes no anchor; it is the
    // install side of converge, not the orphan side. Here nothing is kept.
    let state = StateView::from_manifests([simple("app", "bin", "1.0")]);
    let resolver = Resolver::from_state(&state);
    let orphans = resolver.orphans(&keep(&["not-installed"])).unwrap();
    assert_eq!(orphan_nvrs(&orphans), vec!["app/bin"]);
}

#[test]
fn a_rooted_multi_installable_keeps_every_installed_version() {
    // Two kernels installed side by side (multi-installable). Rooting the
    // name keeps both instances, not just the newest -- the anchor is
    // per-instance, so an old kernel is not swept while "kernel" is wanted.
    let mut old = manifest("kernel", "bin", "6.1", &[], &[], &[], true);
    old.package.release = 1;
    let mut new = manifest("kernel", "bin", "6.5", &[], &[], &[], true);
    new.package.release = 1;
    let state = StateView::from_manifests([old, new, simple("stray", "bin", "1.0")]);
    let resolver = Resolver::from_state(&state);

    let orphans = resolver.orphans(&keep(&["kernel"])).unwrap();
    assert_eq!(orphan_nvrs(&orphans), vec!["stray/bin"]); // both kernels kept
}

#[test]
fn empty_state_has_no_orphans() {
    let state = StateView::new();
    let resolver = Resolver::from_state(&state);
    assert!(resolver.orphans(&keep(&["anything"])).unwrap().is_empty());
}

#[test]
fn resolver_without_state_has_no_orphans() {
    use pkg_resolve::RepoIndex;
    let repo = RepoIndex::new();
    let resolver = Resolver::from_repo(&repo);
    assert!(resolver.orphans(&keep(&["anything"])).unwrap().is_empty());
}

// Review 2026-09-28 F-3: what orphans() finds, a Remove of it accepts.

fn with_edge(mut tool: Manifest, mut provider: Manifest, cap: Capability) -> [Manifest; 2] {
    tool.deps.requires.insert(cap.clone(), String::new());
    provider.deps.provides.insert(cap, ProvideAttrs::default());
    [tool, provider]
}

fn remove_orphans(state: &StateView, mode: ResolveMode) -> Result<Vec<Selected>, Box<ResolutionError>> {
    let resolver = Resolver::from_state(state).with_mode(mode);
    let orphans = resolver.orphans(&keep(&["tool"]))?;
    let goals: Vec<Goal> = orphans.iter().map(|o| Goal::Remove(o.id.clone())).collect();
    Ok(resolver.resolve(&goals)?.remove)
}

#[test]
fn a_pkgconfig_edge_does_not_block_removing_the_orphan_it_points_at() {
    let state = StateView::from_manifests(with_edge(
        simple("tool", "bin", "1"),
        simple("foo", "dev", "1"),
        Capability::pkgconfig("foo"),
    ));
    let removed = remove_orphans(&state, ResolveMode::Install).unwrap();
    assert_eq!(orphan_nvrs(&removed), vec!["foo/dev"]);
}

#[test]
fn a_rust_tools_rustlib_edge_does_not_block_removing_its_crate() {
    let state = StateView::from_manifests(with_edge(
        simple("tool", "bin", "1"),
        simple("rust-foo", "lib", "1"),
        Capability::rustlib("foo"),
    ));
    let removed = remove_orphans(&state, ResolveMode::Build).unwrap();
    assert_eq!(orphan_nvrs(&removed), vec!["rust-foo/lib"]);
}

#[test]
fn a_runtime_soname_edge_still_blocks_the_remove() {
    let state = StateView::from_manifests(with_edge(
        simple("tool", "bin", "1"),
        simple("foo", "lib", "1"),
        Capability::soname("libfoo.so.1"),
    ));
    let err = Resolver::from_state(&state)
        .resolve(&[Goal::Remove(pkg_resolve::PackageId::new("foo", "lib"))])
        .unwrap_err();
    assert!(matches!(err, ResolutionError::DependentBlocksRemoval { .. }), "{err:?}");
}
