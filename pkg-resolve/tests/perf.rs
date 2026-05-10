// Perf gate from the MVP spec (docs/components/pkg-resolve.md):
//   "Performance: resolve a 10,000-package goal in under 5 seconds."
// Marked #[ignore] so it does not run on every `cargo test`; invoke with
// `cargo test --release -- --ignored`. Debug builds print timing but do
// not assert -- they are dominated by unoptimized BTreeMap and version
// comparison and would always blow the release-mode budget.

mod common;

use std::time::Instant;

use common::{manifest, simple};
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};

const PACKAGES: usize = 10_000;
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
            format!("{}/main", names[i + 1])
        } else {
            String::new()
        };
        let requires: Vec<(&str, &str)> = if next_key.is_empty() {
            Vec::new()
        } else {
            vec![(next_key.as_str(), "*")]
        };
        repo.insert(manifest(&names[i], "main", "1.0.0", &requires, &[], &[], false));
    }

    let resolver = Resolver::from_repo(&repo);
    let start = Instant::now();
    let closure = resolver
        .resolve(&[Goal::Install(PackageSpec::any(PackageId::new(&names[0], "main")))])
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
        repo.insert(simple(n, "main", "1.0.0"));
    }

    let goals: Vec<Goal> = names
        .iter()
        .map(|n| Goal::Install(PackageSpec::any(PackageId::new(n, "main"))))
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
