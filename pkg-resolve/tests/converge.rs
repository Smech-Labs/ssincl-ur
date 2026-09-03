// Convergence onto a pin is an identity check against the artifact the pin
// names -- never a version or release comparison. These cases are drawn from
// the live Base/Common repos, where `expect 5.45.4-8` is published by BOTH
// repos with different payloads in bin/lib/debug, and where `expect/bin`
// reproduced byte-identical payloads across releases 6, 7 and 8.

mod common;

use common::build_at;
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver, Selected, StateView};

const BASE_BUILD: &str = "e765865c4cf4b16f94b8c6bc260e422ffb3db11a3ccb8d2243df2170a9ed375d";
const COMMON_BUILD: &str = "7ddbad42603ee4ac67aada870b6f6d6f87eb7694b30397e68483ef596385697b";

fn id() -> PackageId {
    PackageId::new("expect", "bin")
}

// The Base -> Common move at an identical N-V-R. Both sides are labelled
// 5.45.4-8; only the payload tells them apart. This is the case no N-V-R
// comparison can ever catch.
#[test]
fn converges_across_repos_at_identical_nvr() {
    let installed = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);
    let pinned = build_at("expect", "bin", "5.45.4", 8, COMMON_BUILD);

    let state = StateView::from_manifests([installed.clone()]);
    let repo = RepoIndex::from_manifests([pinned.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&pinned))])
        .unwrap();

    assert_eq!(closure.upgrade.len(), 1, "expected one upgrade, got {closure:?}");
    let (from, to) = &closure.upgrade[0];
    assert_eq!(from.digest, BASE_BUILD);
    assert_eq!(to.digest, COMMON_BUILD);
    // Same label on both sides -- the transition is real regardless.
    assert_eq!(from.nvr(), "5.45.4-8");
    assert_eq!(to.nvr(), "5.45.4-8");
    assert!(closure.install.is_empty());
}

// The same fixture under the old constraint-shaped goal: an exact-version
// Install is satisfied by what is already installed, so nothing happens. This
// is what made `pkg upgrade` a silent no-op, and it is why Converge exists.
#[test]
fn exact_version_install_goal_cannot_express_the_move() {
    let installed = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);
    let pinned = build_at("expect", "bin", "5.45.4", 8, COMMON_BUILD);

    let state = StateView::from_manifests([installed]);
    let repo = RepoIndex::from_manifests([pinned]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::exact(id(), "5.45.4"))])
        .unwrap();

    assert!(closure.upgrade.is_empty());
    assert!(closure.install.is_empty());
}

// Identical bytes under a NEW label are metadata work, not a no-op. No payload
// moves, but the installed manifest has to carry the label the pin named --
// it is the record the next resolution reads, and a `=<version>` require is
// matched against it. The pair comes back with one digest on both sides, which
// is pkg-install's signal to rewrite the manifest and fetch nothing.
#[test]
fn identical_bytes_at_a_new_label_are_metadata_only_work() {
    let installed = build_at("expect", "bin", "5.45.4", 6, BASE_BUILD);
    let pinned = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);

    let state = StateView::from_manifests([installed]);
    let repo = RepoIndex::from_manifests([pinned.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&pinned))])
        .unwrap();

    assert_eq!(closure.upgrade.len(), 1, "expected one relabel, got {closure:?}");
    let (from, to) = &closure.upgrade[0];
    assert_eq!(from.digest, to.digest, "no payload work");
    assert_eq!(from.nvr(), "5.45.4-6");
    assert_eq!(to.nvr(), "5.45.4-8");
    assert!(closure.install.is_empty());
    assert!(closure.remove.is_empty());
}

// Same bytes AND same label is the real no-op: the installed record already
// says what the pin says, so there is nothing left to write.
#[test]
fn identical_bytes_at_the_same_label_are_a_noop() {
    let installed = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);
    let pinned = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);

    let state = StateView::from_manifests([installed]);
    let repo = RepoIndex::from_manifests([pinned.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&pinned))])
        .unwrap();

    assert!(closure.upgrade.is_empty(), "nothing to write: {closure:?}");
    assert!(closure.install.is_empty());
    assert!(closure.remove.is_empty());
}

// A multi-installable package keeps the bytes-only test. Several instances
// live side by side, so the same payload under another label is a sibling that
// is legitimately present -- not a stale label to correct. Relabeling one of
// several instances is not a well-defined operation.
#[test]
fn identical_bytes_stay_a_noop_for_a_multi_installable_package() {
    let mut installed = build_at("linux-kernel-stable", "boot", "7.1.10", 2, BASE_BUILD);
    installed.multi_installable.enabled = true;
    let mut pinned = build_at("linux-kernel-stable", "boot", "7.1.10", 3, BASE_BUILD);
    pinned.multi_installable.enabled = true;

    let state = StateView::from_manifests([installed]);
    let repo = RepoIndex::from_manifests([pinned.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&pinned))])
        .unwrap();

    assert!(closure.install.is_empty(), "must not install a second copy: {closure:?}");
    assert!(closure.upgrade.is_empty());
    assert!(closure.remove.is_empty());
}

// The live regression, from ur-build on 2026-09-02. `pkg upgrade` moved
// util-linux/bin 2.42.2-13 -> 2.42.3-1 and skipped util-linux/data, whose
// 1385-byte payload was byte-identical across the bump. That left bin
// requiring `util-linux/data = "=2.42.3"` next to data still labeled
// 2.42.2-13, which no later transaction could repair. Both sides must move.
#[test]
fn a_relabeled_sibling_travels_with_the_package_that_requires_it() {
    let mut bin_old = common::manifest(
        "util-linux",
        "bin",
        "2.42.2",
        &[("util-linux/data", "=2.42.2")],
        &[],
        &[],
        false,
    );
    bin_old.package.release = 13;
    bin_old.payload.sha256 = BASE_BUILD.into();
    let mut data_old = build_at("util-linux", "data", "2.42.2", 13, COMMON_BUILD);
    data_old.package.arch = "noarch".into();

    let mut bin_new = common::manifest(
        "util-linux",
        "bin",
        "2.42.3",
        &[("util-linux/data", "=2.42.3")],
        &[],
        &[],
        false,
    );
    bin_new.package.release = 1;
    bin_new.payload.sha256 = "aa".repeat(32);
    // The whole point: the data payload did not change across the bump.
    let mut data_new = build_at("util-linux", "data", "2.42.3", 1, COMMON_BUILD);
    data_new.package.arch = "noarch".into();

    let state = StateView::from_manifests([bin_old, data_old]);
    let repo = RepoIndex::from_manifests([bin_new.clone(), data_new.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[
            Goal::Converge(Selected::from_manifest(&bin_new)),
            Goal::Converge(Selected::from_manifest(&data_new)),
        ])
        .unwrap();

    assert_eq!(closure.upgrade.len(), 2, "both sides must move, got {closure:?}");
    let data = closure
        .upgrade
        .iter()
        .find(|(_, to)| to.id.subpkg == "data")
        .expect("data must be in the closure");
    assert_eq!(data.0.digest, data.1.digest, "no payload work for data");
    assert_eq!(data.0.nvr(), "2.42.2-13");
    assert_eq!(data.1.nvr(), "2.42.3-1", "the label bin requires by = must land");
}

// Converging a name that is not installed at all is a plain install.
#[test]
fn converge_installs_when_nothing_is_present() {
    let pinned = build_at("expect", "bin", "5.45.4", 8, COMMON_BUILD);
    let state = StateView::default();
    let repo = RepoIndex::from_manifests([pinned.clone()]);
    let resolver = Resolver::from_both(&repo, &state);

    let closure = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&pinned))])
        .unwrap();

    assert_eq!(closure.install.len(), 1);
    assert_eq!(closure.install[0].digest, COMMON_BUILD);
}

// A pin naming an artifact no repo in the chain carries resolves to nothing
// rather than silently falling back to some other build of the same N-V-R.
#[test]
fn converge_refuses_an_artifact_absent_from_the_repo() {
    let installed = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);
    let absent = build_at("expect", "bin", "5.45.4", 8, COMMON_BUILD);

    let state = StateView::from_manifests([installed.clone()]);
    let repo = RepoIndex::from_manifests([installed]);
    let resolver = Resolver::from_both(&repo, &state);

    let err = resolver
        .resolve(&[Goal::Converge(Selected::from_manifest(&absent))])
        .unwrap_err();
    assert!(format!("{err}").contains("expect"), "unexpected error: {err}");
}

// Two builds sharing one N-V-R must not collide in the index: the resolver
// keys candidates on content, so both stay addressable.
#[test]
fn both_builds_of_one_nvr_stay_addressable() {
    let base = build_at("expect", "bin", "5.45.4", 8, BASE_BUILD);
    let common = build_at("expect", "bin", "5.45.4", 8, COMMON_BUILD);
    let repo = RepoIndex::from_manifests([base, common]);

    assert_eq!(repo.candidates(&id()).len(), 2);
    assert_eq!(
        repo.by_digest(&id(), COMMON_BUILD).unwrap().payload.sha256,
        COMMON_BUILD
    );
    assert_eq!(
        repo.by_digest(&id(), BASE_BUILD).unwrap().payload.sha256,
        BASE_BUILD
    );
}
