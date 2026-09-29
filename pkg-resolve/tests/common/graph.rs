// Random package graphs whose requires point back into the graph, and the
// oracle a resolved closure is held to. Shared by the everyday proptests
// and their 10k-case twins.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::Manifest;
use pkg_resolve::{
    Closure, Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver, Selected,
    StateView, VersionConstraint,
};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

use super::manifest;

#[derive(Debug, Clone)]
pub struct GraphCase {
    pub repo: Vec<Manifest>,
    pub installed: Vec<Manifest>,
    pub goals: Vec<Goal>,
}

fn version_strategy() -> impl Strategy<Value = String> {
    (0u32..3, 0u32..3).prop_map(|(a, b)| format!("{a}.{b}"))
}

fn pkg_name(i: usize) -> String {
    format!("p{i}")
}

/// Up to 7 names, a few builds each. A require targets a graph name most of
/// the time and "ghost" (never built) otherwise, so the walk goes deep and
/// the missing-provider path stays covered. N-V-R is unique per id.
pub fn graph_case() -> impl Strategy<Value = GraphCase> {
    (1usize..8).prop_flat_map(|k| {
        let require = (prop_oneof![9 => (0..k).prop_map(Some), 1 => Just(None)], version_strategy());
        let node = (0..k, version_strategy(), proptest::collection::vec(require, 0..3));
        let goal = (0u8..3, 0..k, any::<prop::sample::Index>());
        (
            proptest::collection::vec(prop::bool::weighted(0.15), k),
            proptest::collection::vec(node, 1..14),
            proptest::collection::vec(any::<bool>(), 14),
            proptest::collection::vec(goal, 1..4),
        )
            .prop_map(|(multi, nodes, installed_mask, goals)| build(&multi, nodes, &installed_mask, goals))
    })
}

type Node = (usize, String, Vec<(Option<usize>, String)>);

fn build(
    multi: &[bool],
    nodes: Vec<Node>,
    installed_mask: &[bool],
    goals: Vec<(u8, usize, prop::sample::Index)>,
) -> GraphCase {
    let mut seen = BTreeSet::new();
    let mut repo = Vec::new();
    for (name, version, requires) in nodes {
        if !seen.insert((name, version.clone())) {
            continue;
        }
        let keys: Vec<(String, String)> = requires
            .into_iter()
            .map(|(t, v)| (format!("{}/bin", t.map_or("ghost".to_string(), pkg_name)), format!(">={v}")))
            .collect();
        let pairs: Vec<(&str, &str)> = keys.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        repo.push(manifest(&pkg_name(name), "bin", &version, &pairs, &[], &[], multi[name]));
    }
    // One build per single-installable name: StateView keeps the last one
    // inserted, which would make the state depend on insertion order.
    let mut placed = BTreeSet::new();
    let installed: Vec<Manifest> = repo
        .iter()
        .zip(installed_mask.iter().cycle())
        .filter(|(m, keep)| **keep && (m.multi_installable.enabled || placed.insert(m.package.name.clone())))
        .map(|(m, _)| m.clone())
        .collect();
    // One goal per id: what Remove plus Install of one id means is open.
    let mut named = BTreeSet::new();
    let goals = goals
        .into_iter()
        .map(|(kind, name, pick)| {
            let id = PackageId::new(pkg_name(name), "bin");
            match kind {
                0 => Goal::Install(PackageSpec::any(id)),
                1 => Goal::Converge(Selected::from_manifest(&repo[pick.index(repo.len())])),
                _ => Goal::Remove(id),
            }
        })
        .filter(|g| {
            named.insert(match g {
                Goal::Install(spec) => spec.id.clone(),
                Goal::Converge(sel) => sel.id.clone(),
                Goal::Remove(id) | Goal::Hold(id) => id.clone(),
                Goal::RemoveOne(sel) => sel.id.clone(),
            })
        })
        .collect();
    GraphCase { repo, installed, goals }
}

fn requires_met(set: &[&Manifest], m: &Manifest) -> BTreeSet<String> {
    m.deps
        .requires
        .iter()
        .filter(|(key, c)| {
            let (name, sub) = key.name.split_once('/').unwrap();
            let c = VersionConstraint::parse(c).unwrap();
            set.iter().any(|o| o.package.name == name && o.package.subpkg == sub && c.matches(&o.package.version))
        })
        .map(|(key, _)| key.to_string())
        .collect()
}

/// The installed set once `closure` is applied to `installed`.
pub fn apply<'a>(installed: &'a [Manifest], repo: &'a RepoIndex, closure: &Closure) -> Vec<&'a Manifest> {
    let gone: BTreeSet<&Selected> =
        closure.remove.iter().chain(closure.upgrade.iter().map(|(from, _)| from)).collect();
    let mut out: Vec<&Manifest> =
        installed.iter().filter(|m| !gone.contains(&Selected::from_manifest(m))).collect();
    for sel in closure.install.iter().chain(closure.upgrade.iter().map(|(_, to)| to)) {
        out.push(repo.exact(sel).expect("closure names a repo artifact"));
    }
    out
}

/// A resolved closure leaves at most one build per single-installable id,
/// places every Install goal, and breaks no require that held before; every
/// manifest it brings in has all its requires met.
pub fn assert_closure_sound(
    installed: &[Manifest],
    repo: &RepoIndex,
    goals: &[Goal],
    closure: &Closure,
) -> Result<(), TestCaseError> {
    let before: Vec<&Manifest> = installed.iter().collect();
    let after = apply(installed, repo, closure);

    let mut per_id: BTreeMap<PackageId, usize> = BTreeMap::new();
    for m in after.iter().filter(|m| !m.multi_installable.enabled) {
        *per_id.entry(PackageId::from_manifest(m)).or_default() += 1;
    }
    prop_assert!(per_id.values().all(|n| *n == 1), "two builds of one id: {closure:?}");

    for g in goals {
        if let Goal::Install(spec) = g {
            prop_assert!(
                after.iter().any(|m| PackageId::from_manifest(m) == spec.id),
                "goal {} not placed: {closure:?}",
                spec.id
            );
        }
    }

    let brought: BTreeSet<Selected> =
        closure.install.iter().chain(closure.upgrade.iter().map(|(_, to)| to)).cloned().collect();
    for m in &after {
        let now = requires_met(&after, m);
        if brought.contains(&Selected::from_manifest(m)) {
            prop_assert_eq!(now.len(), m.deps.requires.len(), "{} brought in unsatisfied", m.package.name);
        } else {
            let then = requires_met(&before, m);
            prop_assert!(then.is_subset(&now), "{} lost {:?}: {closure:?}", m.package.name, then.difference(&now));
        }
    }
    Ok(())
}

/// Installing one graph name into an empty system is either sound or fails
/// with an explanation.
pub fn check_fresh_install(case: &GraphCase) -> Result<(), TestCaseError> {
    let repo = RepoIndex::from_manifests(case.repo.iter().cloned());
    let target = PackageId::from_manifest(&case.repo[0]);
    let goals = [Goal::Install(PackageSpec::any(target))];
    let resolver = Resolver::from_repo(&repo);
    match resolver.resolve(&goals) {
        Ok(closure) => assert_closure_sound(&[], &repo, &goals, &closure),
        Err(e) => {
            prop_assert!(resolver.explain_failure(&e).starts_with("resolution failed"));
            Ok(())
        }
    }
}

/// Mixed Install/Converge/Remove goals against an installed system: a
/// closure that comes back is sound, whatever the goals asked.
pub fn check_mixed_goals(case: &GraphCase) -> Result<(), TestCaseError> {
    let repo = RepoIndex::from_manifests(case.repo.iter().cloned());
    let state = StateView::from_manifests(case.installed.iter().cloned());
    let installed: Vec<Manifest> = state.manifests().cloned().collect();
    if let Ok(closure) = Resolver::from_both(&repo, &state).resolve(&case.goals) {
        assert_closure_sound(&installed, &repo, &case.goals, &closure)?;
    }
    Ok(())
}

/// Removing one installed id either succeeds without breaking a held
/// require or blames that id.
pub fn check_remove(case: &GraphCase) -> Result<(), TestCaseError> {
    let state = StateView::from_manifests(case.installed.iter().cloned());
    let installed: Vec<Manifest> = state.manifests().cloned().collect();
    let Some(first) = installed.first() else { return Ok(()) };
    let target = PackageId::from_manifest(first);
    let repo = RepoIndex::new();
    let goals = [Goal::Remove(target.clone())];
    match Resolver::from_state(&state).resolve(&goals) {
        Ok(closure) => {
            prop_assert!(closure.install.is_empty() && closure.upgrade.is_empty());
            prop_assert!(closure.remove.iter().any(|s| s.id == target));
            assert_closure_sound(&installed, &repo, &goals, &closure)
        }
        Err(ResolutionError::DependentBlocksRemoval { being_removed, dependent, .. }) => {
            prop_assert_eq!(&being_removed, &target);
            prop_assert!(dependent != target);
            Ok(())
        }
        Err(other) => Err(TestCaseError::fail(format!("unexpected error: {other:?}"))),
    }
}

/// The same repo and state inserted in another order resolve the same way.
pub fn check_insertion_order(case: &GraphCase, shuffled_repo: &[Manifest], shuffled_installed: &[Manifest]) -> Result<(), TestCaseError> {
    let repo_a = RepoIndex::from_manifests(case.repo.iter().cloned());
    let repo_b = RepoIndex::from_manifests(shuffled_repo.iter().cloned());
    let state_a = StateView::from_manifests(case.installed.iter().cloned());
    let state_b = StateView::from_manifests(shuffled_installed.iter().cloned());
    let a = Resolver::from_both(&repo_a, &state_a).resolve(&case.goals);
    let b = Resolver::from_both(&repo_b, &state_b).resolve(&case.goals);
    prop_assert_eq!(a, b);
    Ok(())
}

/// A case plus shuffled copies of its repo and installed lists.
pub fn shuffled_case() -> impl Strategy<Value = (GraphCase, Vec<Manifest>, Vec<Manifest>)> {
    graph_case().prop_flat_map(|case| {
        let repo = Just(case.repo.clone()).prop_shuffle();
        let installed = Just(case.installed.clone()).prop_shuffle();
        (Just(case), repo, installed)
    })
}
