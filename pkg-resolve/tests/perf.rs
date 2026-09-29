// Perf gates from the MVP spec (docs/components/pkg-resolve.md):
//   "Performance: resolve a 10,000-package goal in under 5 seconds."
//   "Performance acceptable on a Fedora-scale package graph (~70k packages)."
// Marked #[ignore] so they do not run on every `cargo test`; invoke with
// `cargo test --release -- --ignored`. Debug builds print timing but do
// not assert -- they are dominated by unoptimized BTreeMap and version
// comparison and would always blow the release-mode budget.

mod common;

use std::time::Instant;

use common::{manifest, simple};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver, Selected, StateView};

const PACKAGES: usize = 10_000;
const FEDORA_SCALE: usize = 70_000;
const RESOLVE_BUDGET_MS: u128 = 5_000;

#[test]
#[ignore]
fn linear_chain_of_10k_resolves_under_budget() {
    // Build pkg0 -> pkg1 -> pkg2 -> ... -> pkg9999, where each pkg_i
    // requires pkg_{i+1}. Installing pkg0 pulls the entire chain
    // through walk_dependencies, exercising the worst-case closure walk
    // shape (no caching reuse across paths).
    let mut repo = RepoIndex::new();
    let names: Vec<String> = (0..PACKAGES).map(|i| format!("pkg{i:05}")).collect();
    for i in 0..PACKAGES {
        let next_key = if i + 1 < PACKAGES {
            format!("{}/bin", names[i + 1])
        } else {
            String::new()
        };
        let requires: Vec<(&str, &str)> = if next_key.is_empty() {
            Vec::new()
        } else {
            vec![(next_key.as_str(), "*")]
        };
        repo.insert(manifest(&names[i], "bin", "1.0.0", &requires, &[], &[], false));
    }

    let resolver = Resolver::from_repo(&repo);
    let start = Instant::now();
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new(&names[0], "bin")))])
        .expect("resolves");
    let elapsed = start.elapsed();

    assert_eq!(closure.install.len(), PACKAGES);
    eprintln!("resolve(10k linear-chain Install): {elapsed:?}");
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= RESOLVE_BUDGET_MS,
            "10k linear-chain resolve took {:?} (release budget {RESOLVE_BUDGET_MS}ms)",
            elapsed
        );
    }
}

#[test]
#[ignore]
fn ten_thousand_independent_installs_resolve_under_budget() {
    // 10k Install goals, each for an independent leaf package. Exercises
    // apply_goals + pick_candidate at scale; closure walk is trivial
    // because no Requires edges exist.
    let mut repo = RepoIndex::new();
    let names: Vec<String> = (0..PACKAGES).map(|i| format!("pkg{i:05}")).collect();
    for n in &names {
        repo.insert(simple(n, "bin", "1.0.0"));
    }

    let goals: Vec<Goal> = names
        .iter()
        .map(|n| Goal::Install(PackageSpec::any(PackageId::new(n, "bin"))))
        .collect();

    let resolver = Resolver::from_repo(&repo);
    let start = Instant::now();
    let closure = resolver.resolve(&goals).expect("resolves");
    let elapsed = start.elapsed();

    assert_eq!(closure.install.len(), PACKAGES);
    eprintln!("resolve(10k independent Install goals): {elapsed:?}");
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= RESOLVE_BUDGET_MS,
            "10k independent-goal resolve took {:?} (release budget {RESOLVE_BUDGET_MS}ms)",
            elapsed
        );
    }
}

#[test]
#[ignore]
fn linear_chain_of_70k_resolves_under_budget() {
    // Fedora-scale acceptance gate. Same shape as the 10k chain --
    // each pkg_i requires pkg_{i+1}, installing pkg0 pulls the entire
    // chain. The walk is the natural worst-case for the BFS resolver
    // because every requires edge produces a queue entry that has to
    // be satisfied.
    let mut repo = RepoIndex::new();
    let names: Vec<String> = (0..FEDORA_SCALE).map(|i| format!("pkg{i:05}")).collect();
    for i in 0..FEDORA_SCALE {
        let next_key = if i + 1 < FEDORA_SCALE {
            format!("{}/bin", names[i + 1])
        } else {
            String::new()
        };
        let requires: Vec<(&str, &str)> = if next_key.is_empty() {
            Vec::new()
        } else {
            vec![(next_key.as_str(), "*")]
        };
        repo.insert(manifest(&names[i], "bin", "1.0.0", &requires, &[], &[], false));
    }

    let resolver = Resolver::from_repo(&repo);
    let start = Instant::now();
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new(&names[0], "bin")))])
        .expect("resolves");
    let elapsed = start.elapsed();

    assert_eq!(closure.install.len(), FEDORA_SCALE);
    eprintln!("resolve(70k linear-chain Install): {elapsed:?}");
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= RESOLVE_BUDGET_MS,
            "70k linear-chain resolve took {:?} (release budget {RESOLVE_BUDGET_MS}ms)",
            elapsed
        );
    }
}

#[test]
#[ignore]
fn seventy_thousand_independent_installs_resolve_under_budget() {
    // 70k independent leaf-package Install goals. Exercises apply_goals
    // + pick_candidate at Fedora scale with a trivial dep walk so any
    // O(n^2) behaviour in the goal-application loop or candidate
    // selection shows up here rather than in the linear-chain shape.
    let mut repo = RepoIndex::new();
    let names: Vec<String> = (0..FEDORA_SCALE).map(|i| format!("pkg{i:05}")).collect();
    for n in &names {
        repo.insert(simple(n, "bin", "1.0.0"));
    }

    let goals: Vec<Goal> = names
        .iter()
        .map(|n| Goal::Install(PackageSpec::any(PackageId::new(n, "bin"))))
        .collect();

    let resolver = Resolver::from_repo(&repo);
    let start = Instant::now();
    let closure = resolver.resolve(&goals).expect("resolves");
    let elapsed = start.elapsed();

    assert_eq!(closure.install.len(), FEDORA_SCALE);
    eprintln!("resolve(70k independent Install goals): {elapsed:?}");
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= RESOLVE_BUDGET_MS,
            "70k independent-goal resolve took {:?} (release budget {RESOLVE_BUDGET_MS}ms)",
            elapsed
        );
    }
}

#[test]
#[ignore]
fn converging_every_package_of_a_10k_chain_state_resolves_under_budget() {
    // A whole-system `pkg upgrade`: every installed instance is replaced,
    // so the dependent check weighs every require against every departing
    // build. A per-require rescan of the set would be quadratic here.
    let names: Vec<String> = (0..PACKAGES).map(|i| format!("pkg{i:05}")).collect();
    let chain = |version: &str| -> Vec<pkg_format::Manifest> {
        (0..PACKAGES)
            .map(|i| {
                let next = names.get(i + 1).map(|n| format!("{n}/bin"));
                let requires: Vec<(&str, &str)> =
                    next.as_deref().map(|k| vec![(k, ">=1.0.0")]).unwrap_or_default();
                manifest(&names[i], "bin", version, &requires, &[], &[], false)
            })
            .collect()
    };
    let state = StateView::from_manifests(chain("1.0.0"));
    let mut repo = RepoIndex::new();
    let upgraded = chain("2.0.0");
    let goals: Vec<Goal> = upgraded.iter().map(|m| Goal::Converge(Selected::from_manifest(m))).collect();
    for m in upgraded {
        repo.insert(m);
    }

    let resolver = Resolver::from_both(&repo, &state);
    let start = Instant::now();
    let closure = resolver.resolve(&goals).expect("resolves");
    let elapsed = start.elapsed();

    assert_eq!(closure.upgrade.len(), PACKAGES);
    eprintln!("resolve(10k chain state, converge all): {elapsed:?}");
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= RESOLVE_BUDGET_MS,
            "10k converge-all resolve took {:?} (release budget {RESOLVE_BUDGET_MS}ms)",
            elapsed
        );
    }
}
