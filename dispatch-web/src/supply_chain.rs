//! Local rust supply-chain read endpoint.
//!
//! `GET /local/supply-chain` -- not proxied. Three gates over the
//! `rustlib:` graph, each one a check that is run by hand today. Two are
//! here: **coherence** and **wave heads**. Recipe drift is still to come.
//!
//! **Coherence.**
//! A `rustlib:` require is an exact hash match. There is no compatible
//! fallback the way a lingering `.so.N` gives one, so a require naming a
//! hash nothing provides is a package that can no longer be rebuilt, and
//! at promotion it is a refused flush. The dangling count is therefore
//! the flush predictor, and zero is the only good answer.
//!
//! **The graph comes from `metadata/resolve-index`, never from the
//! manifest tree.** The index is one zstd artifact carrying every current
//! manifest minus the `[[files]]` bulk (2.7 MiB over Common's ~19k
//! manifests), and `pkg_format::index::decode` is its only reader.
//! Walking `pkgs/**/pkg-meta` would be thousands of opens per request for
//! the same answer. It is also the correctness argument: the index is the
//! projection `pkg-resolve` itself consumes, so coherence here cannot
//! disagree with what resolution does at install time. A repo with no
//! index reports unavailable rather than falling back to a walk.
//!
//! Only the current set is in the index, which is exactly the question
//! being asked: superseded builds are not consumers any more.
//!
//! **Wave heads.**
//! A lock closure lands all-or-none, so the question that matters is
//! which member the set is still waiting for. The closure's own
//! per-state target counts do not answer it: one closure can hold
//! several plans plus unplanned hand-filed targets, and a single
//! `blocked` count says nothing about which plan is held. The plan
//! arithmetic here mirrors designer's `incomplete_plans` exactly --
//! notably that an `Abandoned` member leaves the denominator, because a
//! member the operator withdrew is a decision rather than an omission
//! and must not hold the plan forever.

use std::collections::BTreeMap;
use std::path::Path;

use pkg_format::{Manifest, Namespace};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// One stage repo's metadata dir + the logical name to tag rows with.
/// Mirrors `packages::RepoSpec` -- same input, different projection.
pub struct RepoSpec<'a> {
    pub name: &'a str,
    pub metadata_dir: &'a Path,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SupplyChainView {
    pub repos: Vec<RepoCoherenceView>,
    /// Per live closure, per plan. Absent (empty) when no journal is
    /// wired; `waves_reason` says why.
    pub waves: Vec<WaveView>,
    pub waves_reason: Option<String>,
}

/// One lock closure's plans. A closure can hold several plans plus
/// unplanned targets, which is exactly why the closure's own per-state
/// target counts do not answer "what is this set waiting for".
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct WaveView {
    pub closure: String,
    pub state: String,
    /// Targets in the closure carrying no `plan_id` -- hand-filed
    /// members riding along with the planned set. They are not part of
    /// any plan's all-or-none gate, so they are counted, not listed.
    pub unplanned: u64,
    pub plans: Vec<PlanView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PlanView {
    pub plan_id: String,
    /// Members excluding abandoned ones -- the denominator the flush
    /// actually holds against.
    pub members: u64,
    /// Accepted or promoted.
    pub decided: u64,
    /// Withdrawn by an operator. Excluded from `members` because a
    /// dropped member is a decision, not an omission, and does not hold
    /// the plan.
    pub abandoned: u64,
    pub complete: bool,
    /// Every member still holding the plan, by name. This is the answer
    /// to "why has this not flushed"; the full list is kept rather than
    /// the first few, because the tail is where a forgotten target hides.
    pub waiting_on: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoCoherenceView {
    pub repo: String,
    /// False when the repo ships no readable `resolve-index`. The rest of
    /// the row is then zeroed and `reason` says why; a caller must not
    /// read "0 dangling" here as "coherent".
    pub available: bool,
    pub reason: Option<String>,
    pub totals: CoherenceTotals,
    /// Every require naming a hash no current manifest provides.
    pub dangling: Vec<DanglingView>,
    /// Consumer count per provided crate: how many current manifests
    /// would be stranded by re-cutting it. The blast radius of a bump,
    /// which is the number that decides whether a version-up is safe to
    /// let ride or has to be pinned back.
    pub crates: Vec<CrateView>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct CoherenceTotals {
    pub manifests: u64,
    /// Distinct `rustlib:` crate names provided.
    pub crates_provided: u64,
    /// Manifests carrying at least one `rustlib:` require.
    pub consumers: u64,
    /// Individual require edges, not packages.
    pub edges: u64,
    pub dangling: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DanglingView {
    /// `<name>/<subpkg>` -- the unit that carries deps.
    pub package: String,
    pub version: String,
    pub release: u32,
    pub crate_name: String,
    /// The hash the consumer was compiled against.
    pub wants: String,
    /// What the repo does provide for that crate, if anything. Empty
    /// means the crate is gone entirely rather than rehashed, which is a
    /// different repair: file the crate, not a rebuild of the consumer.
    pub provided: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CrateView {
    pub crate_name: String,
    /// One entry per distinct provided hash. More than one means two
    /// coexisting builds of the same crate name are current, which is
    /// how a `--extern` can bind the wrong one.
    pub providers: Vec<ProviderView>,
    pub consumers: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProviderView {
    pub package: String,
    pub version: String,
    pub release: u32,
    pub abi: String,
}

/// Load + project every repo, plus the wave heads when a journal is
/// wired. A repo that cannot be read is reported as unavailable rather
/// than failing the request: one broken index must not hide the others,
/// and an unreadable journal must not hide the repos.
pub fn load_view(repos: &[RepoSpec<'_>], journal: Option<&Path>) -> SupplyChainView {
    let (waves, waves_reason) = match journal {
        None => (Vec::new(), Some("no designer journal configured".to_string())),
        Some(p) => match load_waves(p) {
            Ok(w) => (w, None),
            Err(e) => (Vec::new(), Some(e)),
        },
    };
    SupplyChainView {
        repos: repos.iter().map(|s| load_repo(s)).collect(),
        waves,
        waves_reason,
    }
}

/// Wave heads out of the designer journal.
///
/// Only closures the runner still considers -- `active` or `paused` --
/// are heads. An abandoned or reaped closure has no head: its plans are
/// history, and listing them buries the one or two live waves under
/// however many have been run before (ten closures on this instance
/// today, of which two are live). Same reason the block queue has to be
/// joined to target state before it means anything.
fn load_waves(journal_path: &Path) -> Result<Vec<WaveView>, String> {
    if !journal_path.is_file() {
        return Err(format!("journal {} does not exist", journal_path.display()));
    }
    let conn = Connection::open_with_flags(
        journal_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|e| format!("open {} read-only: {e}", journal_path.display()))?;
    // plan_id arrived in migration 0022. An older journal has no plans
    // to report rather than a failed request.
    let has_plan_id: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('targets') WHERE name = 'plan_id'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("pragma targets: {e}"))?;
    if has_plan_id == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT c.name, c.state, t.plan_id, t.name, t.state
             FROM targets t JOIN closures c ON c.id = t.closure_id
             WHERE c.reaped_at IS NULL AND c.state IN ('active', 'paused')
             ORDER BY c.name ASC, t.plan_id ASC, t.name ASC",
        )
        .map_err(|e| format!("prepare waves: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| format!("query waves: {e}"))?;

    let mut closures: BTreeMap<String, (String, u64, BTreeMap<String, PlanAcc>)> = BTreeMap::new();
    for row in rows {
        let (closure, cstate, plan_id, tname, tstate) =
            row.map_err(|e| format!("row waves: {e}"))?;
        let entry = closures
            .entry(closure)
            .or_insert_with(|| (cstate, 0, BTreeMap::new()));
        let Some(plan_id) = plan_id else {
            entry.1 += 1;
            continue;
        };
        let acc = entry.2.entry(plan_id).or_default();
        // Mirrors designer's `incomplete_plans`: abandoned members leave
        // the denominator entirely, accepted and promoted are decided,
        // and anything else -- building, blocked, proposed, pending --
        // holds the plan.
        match tstate.as_str() {
            "abandoned" => acc.abandoned += 1,
            "accepted" | "promoted" => {
                acc.members += 1;
                acc.decided += 1;
            }
            _ => {
                acc.members += 1;
                acc.waiting_on.push(tname);
            }
        }
    }

    Ok(closures
        .into_iter()
        .map(|(closure, (state, unplanned, plans))| WaveView {
            closure,
            state,
            unplanned,
            plans: plans
                .into_iter()
                .map(|(plan_id, acc)| PlanView {
                    plan_id,
                    members: acc.members,
                    decided: acc.decided,
                    abandoned: acc.abandoned,
                    complete: acc.waiting_on.is_empty(),
                    waiting_on: acc.waiting_on,
                })
                .collect(),
        })
        .filter(|w| !w.plans.is_empty())
        .collect())
}

#[derive(Default)]
struct PlanAcc {
    members: u64,
    decided: u64,
    abandoned: u64,
    waiting_on: Vec<String>,
}

fn load_repo(spec: &RepoSpec<'_>) -> RepoCoherenceView {
    let path = spec.metadata_dir.join("resolve-index");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return unavailable(spec.name, format!("{}: {e}", path.display())),
    };
    let Some(manifests) = pkg_format::index::decode(&bytes) else {
        // decode() is total: a malformed byte makes the whole blob
        // nothing rather than a partial set, so there is no half-answer
        // to report here.
        return unavailable(
            spec.name,
            format!("{}: not a readable resolution index", path.display()),
        );
    };
    coherence(spec.name, &manifests)
}

fn unavailable(repo: &str, reason: String) -> RepoCoherenceView {
    RepoCoherenceView {
        repo: repo.to_string(),
        available: false,
        reason: Some(reason),
        totals: CoherenceTotals::default(),
        dangling: Vec::new(),
        crates: Vec::new(),
    }
}

/// The projection itself, split out so tests drive it from hand-built
/// manifests without an index artifact.
pub(crate) fn coherence(repo: &str, manifests: &[Manifest]) -> RepoCoherenceView {
    let rustlib = Namespace::rustlib();

    // crate -> abi -> providers. A crate with two current hashes is legal
    // (two coexisting semver lines) and is worth surfacing, so this keeps
    // every provider rather than the last writer.
    let mut provided: BTreeMap<&str, BTreeMap<&str, Vec<ProviderView>>> = BTreeMap::new();
    for m in manifests {
        for (cap, attrs) in &m.deps.provides {
            if cap.namespace != rustlib {
                continue;
            }
            let Some(abi) = attrs.abi.as_deref() else {
                // A rustlib provide with no abi cannot answer an exact
                // hash require. Skipping it keeps such a provider from
                // silently satisfying everything.
                continue;
            };
            provided
                .entry(cap.name.as_str())
                .or_default()
                .entry(abi)
                .or_default()
                .push(provider_of(m, abi));
        }
    }

    let mut consumers_per_crate: BTreeMap<&str, u64> = BTreeMap::new();
    let mut dangling = Vec::new();
    let mut consumers = 0u64;
    let mut edges = 0u64;
    for m in manifests {
        let mut is_consumer = false;
        for (cap, wants) in &m.deps.requires {
            if cap.namespace != rustlib {
                continue;
            }
            is_consumer = true;
            edges += 1;
            *consumers_per_crate.entry(cap.name.as_str()).or_default() += 1;
            let have = provided.get(cap.name.as_str());
            if have.is_some_and(|by_abi| by_abi.contains_key(wants.as_str())) {
                continue;
            }
            dangling.push(DanglingView {
                package: package_of(m),
                version: m.package.version.clone(),
                release: m.package.release,
                crate_name: cap.name.clone(),
                wants: wants.clone(),
                provided: have
                    .map(|by_abi| by_abi.keys().map(|a| a.to_string()).collect())
                    .unwrap_or_default(),
            });
        }
        if is_consumer {
            consumers += 1;
        }
    }

    let crates: Vec<CrateView> = provided
        .into_iter()
        .map(|(name, by_abi)| CrateView {
            crate_name: name.to_string(),
            providers: by_abi.into_values().flatten().collect(),
            consumers: consumers_per_crate.get(name).copied().unwrap_or(0),
        })
        .collect();

    RepoCoherenceView {
        repo: repo.to_string(),
        available: true,
        reason: None,
        totals: CoherenceTotals {
            manifests: manifests.len() as u64,
            crates_provided: crates.len() as u64,
            consumers,
            edges,
            dangling: dangling.len() as u64,
        },
        dangling,
        crates,
    }
}

fn package_of(m: &Manifest) -> String {
    format!("{}/{}", m.package.name, m.package.subpkg)
}

fn provider_of(m: &Manifest, abi: &str) -> ProviderView {
    ProviderView {
        package: package_of(m),
        version: m.package.version.clone(),
        release: m.package.release,
        abi: abi.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use pkg_format::{
        Capability, Deps, License, Manifest, Meta, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };

    /// Manifest has no Default (every field is load-bearing in the
    /// format), so the deps-only shape these tests care about is built
    /// out longhand once here.
    fn manifest(name: &str, sub: &str, rel: u32) -> Manifest {
        Manifest {
            package: PackageHeader {
                name: name.to_string(),
                subpkg: sub.to_string(),
                version: "1.0".to_string(),
                release: rel,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "sha256".to_string(),
                sha256: String::new(),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Default::default(),
            license: License {
                spdx: String::new(),
                files: Vec::new(),
            },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: String::new(),
                public_key: String::new(),
                value: String::new(),
            },
        }
    }

    fn provides(m: &mut Manifest, crate_name: &str, abi: Option<&str>) {
        m.deps.provides.insert(
            Capability::new(Namespace::rustlib(), crate_name),
            ProvideAttrs {
                abi: abi.map(|s| s.to_string()),
            },
        );
    }

    fn requires(m: &mut Manifest, crate_name: &str, abi: &str) {
        m.deps
            .requires
            .insert(Capability::new(Namespace::rustlib(), crate_name), abi.to_string());
    }

    #[test]
    fn a_require_matching_a_provided_hash_is_coherent() {
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", Some("aaaa"));
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert!(v.available);
        assert_eq!(v.totals.dangling, 0);
        assert_eq!(v.totals.consumers, 1);
        assert_eq!(v.totals.edges, 1);
        assert!(v.dangling.is_empty());
    }

    #[test]
    fn a_rehashed_provider_strands_its_consumer_and_names_what_is_there() {
        // The exact shape of a mid-wave revert: the provider moved to a
        // new hash, the consumer still links the old one.
        let mut lib = manifest("rust-libc", "rustlib", 9);
        provides(&mut lib, "libc", Some("bbbb"));
        let mut consumer = manifest("rust-errno", "rustlib", 8);
        requires(&mut consumer, "libc", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        let d = &v.dangling[0];
        assert_eq!(d.package, "rust-errno/rustlib");
        assert_eq!(d.crate_name, "libc");
        assert_eq!(d.wants, "aaaa");
        // The diagnostic that matters: not just "missing" but "the repo
        // has this instead".
        assert_eq!(d.provided, vec!["bbbb".to_string()]);
    }

    #[test]
    fn a_crate_absent_entirely_reports_no_alternatives() {
        // Distinct repair from a rehash: the crate has to be filed, not
        // the consumer rebuilt. `provided` empty is how they are told
        // apart.
        let mut consumer = manifest("rust-zerocopy", "rustlib", 11);
        requires(&mut consumer, "zerocopy-derive", "aaaa");

        let v = coherence("Common", &[consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn two_current_hashes_for_one_crate_both_survive() {
        // Coexisting semver lines: rust-syn and rust-syn-3_0 both
        // provide `syn`. Keeping both providers is what lets the view
        // show that a `--extern syn=` has two candidates.
        let mut two = manifest("rust-syn", "rustlib", 9);
        provides(&mut two, "syn", Some("aaaa"));
        let mut three = manifest("rust-syn-3_0", "rustlib", 1);
        provides(&mut three, "syn", Some("bbbb"));
        let mut consumer = manifest("rust-serde_derive", "rustlib", 9);
        requires(&mut consumer, "syn", "bbbb");

        let v = coherence("Common", &[two, three, consumer]);
        assert_eq!(v.totals.dangling, 0);
        let syn = v.crates.iter().find(|c| c.crate_name == "syn").unwrap();
        assert_eq!(syn.providers.len(), 2);
        assert_eq!(syn.consumers, 1);
    }

    #[test]
    fn consumer_counts_are_the_blast_radius_of_a_recut() {
        let mut lib = manifest("rust-bitflags", "rustlib", 9);
        provides(&mut lib, "bitflags", Some("aaaa"));
        let mut a = manifest("rust-rustix", "rustlib", 9);
        requires(&mut a, "bitflags", "aaaa");
        let mut b = manifest("rust-nix", "rustlib", 2);
        requires(&mut b, "bitflags", "aaaa");

        let v = coherence("Common", &[lib, a, b]);
        let bf = v.crates.iter().find(|c| c.crate_name == "bitflags").unwrap();
        assert_eq!(bf.consumers, 2, "both consumers count toward the radius");
    }

    #[test]
    fn a_provide_without_an_abi_satisfies_nothing() {
        // A bare provider must not silently answer an exact-hash
        // require -- that would be a relaxation of resolution, and the
        // consumer would look coherent while linking nothing.
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", None);
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn non_rustlib_deps_are_not_counted() {
        let mut m = manifest("openssl", "lib", 1);
        m.deps.requires.insert(
            Capability::new(Namespace::soname(), "libc.so.6"),
            String::new(),
        );
        m.deps.provides.insert(
            Capability::new(Namespace::soname(), "libssl.so.3"),
            ProvideAttrs::default(),
        );

        let v = coherence("Common", &[m]);
        assert_eq!(v.totals.consumers, 0);
        assert_eq!(v.totals.edges, 0);
        assert_eq!(v.totals.crates_provided, 0);
        assert_eq!(v.totals.dangling, 0);
    }

    /// Build a throwaway journal with just the two tables the wave
    /// query touches. Schema knowledge is duplicated here the same way
    /// designer.rs duplicates it, and for the same reason.
    fn journal_with(rows: &[(&str, &str, Option<&str>, &str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, reaped_at TEXT);
             CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, plan_id TEXT,
                                   name TEXT, state TEXT);",
        )
        .unwrap();
        let mut seen: Vec<&str> = Vec::new();
        for (i, (closure, cstate, plan, tname, tstate)) in rows.iter().enumerate() {
            if !seen.contains(closure) {
                seen.push(closure);
                conn.execute(
                    "INSERT INTO closures (id, name, state, reaped_at) VALUES (?1, ?2, ?3, NULL)",
                    rusqlite::params![*closure, *closure, *cstate],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO targets (id, closure_id, plan_id, name, state)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![format!("t{i}"), *closure, *plan, *tname, *tstate],
            )
            .unwrap();
        }
        (dir, path)
    }

    #[test]
    fn a_plan_is_incomplete_until_every_member_is_decided() {
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "accepted"),
            ("c", "active", Some("rustplan:aaa"), "rust-syn", "blocked"),
            ("c", "active", Some("rustplan:aaa"), "rust-quote", "building"),
        ]);
        let w = load_waves(&p).unwrap();
        assert_eq!(w.len(), 1);
        let plan = &w[0].plans[0];
        assert_eq!(plan.members, 3);
        assert_eq!(plan.decided, 1);
        assert!(!plan.complete);
        assert_eq!(plan.waiting_on, vec!["rust-quote", "rust-syn"]);
    }

    #[test]
    fn an_abandoned_member_leaves_the_denominator_and_does_not_hold_the_plan() {
        // Designer's rule: a withdrawal is a decision, not an omission.
        // Counting it as a member would make the plan permanently
        // incomplete and the flush permanently held.
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", Some("rustplan:aaa"), "rust-syn-3_0", "abandoned"),
        ]);
        let plan = &load_waves(&p).unwrap()[0].plans[0];
        assert_eq!(plan.members, 1, "abandoned leaves the denominator");
        assert_eq!(plan.decided, 1);
        assert_eq!(plan.abandoned, 1);
        assert!(plan.complete, "an abandoned member must not hold the plan");
    }

    #[test]
    fn unplanned_targets_are_counted_not_charged_to_a_plan() {
        // Hand-filed members ride along in the same closure. They are
        // outside the all-or-none gate, so charging them to a plan would
        // report a plan that never completes.
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", None, "librsvg", "blocked"),
            ("c", "active", None, "rust-loupe", "proposed"),
        ]);
        let w = &load_waves(&p).unwrap()[0];
        assert_eq!(w.unplanned, 2);
        assert_eq!(w.plans.len(), 1);
        assert!(w.plans[0].complete);
    }

    #[test]
    fn one_closure_can_hold_several_plans() {
        let (_d, p) = journal_with(&[
            ("c", "active", Some("rustplan:aaa"), "rust-serde", "promoted"),
            ("c", "active", Some("rustplan:bbb"), "rust-clap", "blocked"),
        ]);
        let plans = &load_waves(&p).unwrap()[0].plans;
        assert_eq!(plans.len(), 2);
        assert!(plans.iter().find(|p| p.plan_id == "rustplan:aaa").unwrap().complete);
        assert!(!plans.iter().find(|p| p.plan_id == "rustplan:bbb").unwrap().complete);
    }

    #[test]
    fn an_abandoned_closure_is_not_a_head() {
        // Ten closures on this instance, eight of them abandoned. A
        // head is live work; history buries it.
        let (_d, p) = journal_with(&[
            ("live", "active", Some("rustplan:aaa"), "rust-serde", "blocked"),
            ("paused", "paused", Some("rustplan:bbb"), "rust-clap", "blocked"),
            ("dead", "abandoned", Some("rustplan:ccc"), "rust-syn", "promoted"),
        ]);
        let names: Vec<String> = load_waves(&p).unwrap().into_iter().map(|w| w.closure).collect();
        assert_eq!(names, ["live", "paused"]);
    }

    #[test]
    fn a_closure_with_no_plans_is_not_a_wave() {
        let (_d, p) = journal_with(&[("c", "active", None, "openssl", "promoted")]);
        assert!(load_waves(&p).unwrap().is_empty());
    }

    #[test]
    fn a_journal_without_plan_id_reports_no_waves_rather_than_failing() {
        // plan_id arrived in migration 0022; an older journal must not
        // fail the whole request.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE closures (id TEXT PRIMARY KEY, name TEXT, state TEXT, reaped_at TEXT);
             CREATE TABLE targets (id TEXT PRIMARY KEY, closure_id TEXT, name TEXT, state TEXT);",
        )
        .unwrap();
        assert!(load_waves(&path).unwrap().is_empty());
    }

    #[test]
    fn a_missing_journal_does_not_hide_the_repos() {
        // Coherence is answerable without a journal; the request must
        // still carry it, with the reason on the side.
        let v = load_view(&[], Some(Path::new("/nonexistent/journal.sqlite")));
        assert!(v.waves.is_empty());
        assert!(v.waves_reason.unwrap().contains("does not exist"));
    }

    #[test]
    fn a_missing_index_is_unavailable_not_coherent() {
        // "0 dangling" on an unreadable repo would read as a clean bill
        // of health. It has to be distinguishable.
        let dir = std::env::temp_dir().join("dw-sc-missing-index");
        let v = load_repo(&RepoSpec {
            name: "Common",
            metadata_dir: &dir,
        });
        assert!(!v.available);
        assert_eq!(v.totals.dangling, 0);
        assert!(v.reason.unwrap().contains("resolve-index"));
    }
}
