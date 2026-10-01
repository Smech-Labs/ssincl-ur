//! The maintenance preflight: what it refuses, what it warns about, and how
//! far it can see before the daemon is asked anything.
//!
//! Preflight is the whole point of this module. The daemon will refuse a bad
//! change too, but by then the operator has already committed to it in a
//! dialog -- and the refusals here are ones `override` cannot lift, so an
//! operator who learns about them from a 409 will reach for override next
//! and fail again.

use dispatch_tui::client::{
    Converge, InFlight, LayoutApi, MaintApi, RepoCreate, RepoPatch, RoundOutcome, Snapshot,
};
use dispatch_tui::error::Error;
use dispatch_tui::ops::maint::{self, Action, RepoState};
use std::cell::RefCell;

fn repo(name: &str, realizes: Option<&str>, primary: bool, floor: Option<&str>) -> String {
    let f = |o: Option<&str>| match o {
        Some(v) => format!("\"{v}\""),
        None => "null".to_string(),
    };
    format!(
        r#"{{"name":"{name}","root":"/repos/{name}","kind":"native",
            "realizes":{},"primary":{primary},"scratch_floor":false,
            "buildroot_repo":{},
            "watch":{{"upstream":false,"cve":false,"bump":false,"malware":false}},
            "trust":{{"trust_root_path":"/t/{name}.json","has_signing_key":true,
                     "trust_root_present":true}}}}"#,
        f(realizes),
        f(floor)
    )
}

fn states(repos: &[String], jobs: &[InFlight]) -> Vec<RepoState> {
    let snap: Snapshot = serde_json::from_str(&format!(
        r#"{{"registries":[],"repos":[{}]}}"#,
        repos.join(",")
    ))
    .expect("fixture parses");
    maint::survey(&snap, jobs, &[])
}

fn job(repo: &str, run: &str) -> InFlight {
    InFlight {
        job_id: format!("job-{run}"),
        run_id: run.to_string(),
        repo: repo.to_string(),
        recipe: "zstd".to_string(),
        state: "running".to_string(),
    }
}

#[test]
fn an_unknown_repo_is_refused_with_the_names_that_do_exist() {
    let all = states(&[repo("Seed", None, false, None)], &[]);
    let e = maint::plan(&all, "Buildroot-9.9", Action::Delete).unwrap_err();
    let m = e.to_string();
    assert!(m.contains("not in the topology"), "{m}");
    assert!(m.contains("Seed"), "{m}");
}

#[test]
fn detaching_a_repo_that_is_already_out_of_the_graph_is_refused() {
    let all = states(&[repo("Seed", None, false, None)], &[]);
    let e = maint::plan(&all, "Seed", Action::Detach).unwrap_err();
    assert!(e.to_string().contains("Nothing to detach"), "{e}");
}

#[test]
fn detaching_the_sole_realizer_says_the_registry_becomes_a_draft() {
    let all = states(
        &[repo(
            "Buildroot-5.2",
            Some("buildroot"),
            true,
            Some("Buildroot-4.5"),
        )],
        &[],
    );
    let p = maint::plan(&all, "Buildroot-5.2", Action::Detach).unwrap();
    assert!(
        p.notes.iter().any(|n| n.contains("no realizer")),
        "{:?}",
        p.notes
    );
    // Clearing `realizes` alone would leave a realizing repo without a floor,
    // which validate() rejects. Both move together or neither does.
    let patch = p.patch.as_ref().unwrap();
    assert_eq!(patch.realizes, Some(None));
    assert_eq!(patch.buildroot_repo, Some(None));
    assert_eq!(patch.primary, Some(false));
}

#[test]
fn detaching_does_not_break_a_floor_edge_and_says_so() {
    let all = states(
        &[
            repo(
                "Buildroot-5.1",
                Some("buildroot"),
                true,
                Some("Buildroot-4.5"),
            ),
            repo("Buildroot-5.2", None, false, Some("Buildroot-5.1")),
        ],
        &[],
    );
    let p = maint::plan(&all, "Buildroot-5.1", Action::Detach).unwrap();
    assert!(
        p.notes.iter().any(|n| n.contains("stays the floor for")),
        "{:?}",
        p.notes
    );
}

/// The gate weighs what floors on the target, transitively -- not what the
/// target floors on. A build two hops downstream still blocks.
#[test]
fn the_blast_radius_follows_floor_edges_transitively() {
    let all = states(
        &[
            repo("A", Some("r"), true, None),
            repo("B", None, false, Some("A")),
            repo("C", None, false, Some("B")),
        ],
        &[job("C", "run-c")],
    );
    let p = maint::plan(&all, "A", Action::Detach).unwrap();
    assert!(p.needs_override(), "a build on C must block a change to A");
    assert_eq!(p.blockers.len(), 1);

    // ...and not the other way round: A is B's floor, not its dependent.
    let all = states(
        &[
            repo("A", None, false, None),
            repo("B", Some("r"), true, Some("A")),
        ],
        &[job("A", "run-a")],
    );
    let p = maint::plan(&all, "B", Action::Detach).unwrap();
    assert!(
        !p.needs_override(),
        "a build on the floor does not gate its consumer"
    );
}

#[test]
fn cancelling_with_nothing_in_flight_is_refused() {
    let all = states(&[repo("Seed", None, false, None)], &[]);
    let e = maint::plan(&all, "Seed", Action::Cancel).unwrap_err();
    assert!(e.to_string().contains("nothing is building"), "{e}");
}

#[test]
fn a_cancel_counts_runs_not_jobs() {
    let all = states(
        &[repo("A", None, false, None)],
        &[job("A", "run-1"), job("A", "run-1"), job("A", "run-2")],
    );
    let p = maint::plan(&all, "A", Action::Cancel).unwrap();
    assert!(
        p.notes[0].contains("2 run(s) covering 3 job(s)"),
        "{:?}",
        p.notes
    );
    // A cancel is not a layout mutation, so the gate never applies to it.
    assert!(!p.needs_override());
}

#[test]
fn quiescing_a_repo_that_is_already_quiet_is_refused() {
    let all = states(&[repo("Seed", None, false, None)], &[]);
    let e = maint::plan(&all, "Seed", Action::Quiesce).unwrap_err();
    assert!(e.to_string().contains("already off"), "{e}");
}

#[test]
fn every_action_has_a_verb() {
    for a in [
        Action::Detach,
        Action::Delete,
        Action::Cancel,
        Action::Quiesce,
        Action::Resume,
    ] {
        assert!(!a.verb().is_empty());
    }
}

/// A cancel that fails partway must report what it did cancel. Reporting a
/// flat failure sends the operator back to re-cancel runs that are gone.
#[test]
fn a_partial_cancel_reports_how_far_it_got() {
    struct Flaky {
        seen: RefCell<usize>,
    }
    impl LayoutApi for Flaky {
        fn snapshot(&self) -> Result<Snapshot, Error> {
            unreachable!("cancel does not read the layout")
        }
        fn reload_trust(&self) -> Result<Snapshot, Error> {
            unreachable!()
        }
    }
    impl MaintApi for Flaky {
        fn as_layout(&self) -> &dyn LayoutApi {
            self
        }
        fn in_flight(&self) -> Result<Vec<InFlight>, Error> {
            Ok(Vec::new())
        }
        fn converge_status(&self) -> Result<Vec<Converge>, Error> {
            Ok(Vec::new())
        }
        fn patch_repo(&self, _: &str, _: &RepoPatch, _: bool) -> Result<Snapshot, Error> {
            unreachable!()
        }
        fn delete_repo(&self, _: &str, _: bool) -> Result<Snapshot, Error> {
            unreachable!()
        }
        fn create_repo(&self, _: &RepoCreate) -> Result<Snapshot, Error> {
            unreachable!("cancel does not touch the layout")
        }
        fn round(&self, _: &str, _: &str, _: &str) -> Result<RoundOutcome, Error> {
            unreachable!("cancel does not evaluate a round")
        }
        fn cancel_run(&self, _: &str) -> Result<(), Error> {
            let mut n = self.seen.borrow_mut();
            *n += 1;
            if *n > 1 {
                return Err(Error::refused("scheduler is gone".to_string()));
            }
            Ok(())
        }
    }

    let all = states(
        &[repo("A", None, false, None)],
        &[job("A", "run-1"), job("A", "run-2")],
    );
    let p = maint::plan(&all, "A", Action::Cancel).unwrap();
    let api = Flaky {
        seen: RefCell::new(0),
    };
    let e = maint::apply(&p, &all[0], &api, false).unwrap_err();
    assert!(e.to_string().contains("cancelled 1 of 2"), "{e}");
}

#[test]
fn deleting_the_scratch_floor_warns_that_scratch_builds_fall_back() {
    let json = r#"{"name":"Buildroot-4.5","root":"/r","kind":"native",
        "primary":false,"scratch_floor":true,
        "watch":{"upstream":false,"cve":false,"bump":false,"malware":false},
        "trust":{"trust_root_path":"/t","has_signing_key":true,"trust_root_present":true}}"#;
    let all = states(&[json.to_string()], &[]);
    let p = maint::plan(&all, "Buildroot-4.5", Action::Delete).unwrap();
    assert!(
        p.notes.iter().any(|n| n.contains("scratch floor")),
        "{:?}",
        p.notes
    );
}

/// Deleting a repo removes it from the topology and nothing else. Saying so
/// up front is the difference between an operator who then cleans up the
/// tree and one who assumes it is gone.
#[test]
fn deleting_a_repo_says_the_data_and_key_stay_on_disk() {
    let all = states(&[repo("A", None, false, None)], &[]);
    let p = maint::plan(&all, "A", Action::Delete).unwrap();
    assert!(
        p.notes.iter().any(|n| n.contains("signing key on disk")),
        "{:?}",
        p.notes
    );
}

/// Health is decided from what the daemon already computes, never from
/// timings or heuristics. Each rule gets a case, because "stuck" appearing
/// on a repo that is merely waiting would send an operator to force a
/// change past a gate that was about to open on its own.
mod health {
    use dispatch_tui::client::Converge;
    use dispatch_tui::ops::maint::{Health, health};

    fn c() -> Converge {
        Converge::default()
    }

    #[test]
    fn a_repo_with_jobs_is_working_whatever_else_is_true() {
        let mut s = c();
        s.cycles = 3;
        let (h, note) = health(Some("buildroot"), 2, Some(&s));
        assert_eq!(h, Health::Working);
        assert!(note.contains("2 job(s)"), "{note}");
        // Even a repo that realizes nothing is working if something targets
        // it -- a scratch build names its stage repo directly.
        assert_eq!(health(None, 1, None).0, Health::Working);
    }

    #[test]
    fn a_repo_that_realizes_nothing_is_inert_not_idle() {
        let (h, note) = health(None, 0, None);
        assert_eq!(h, Health::Inert);
        assert!(note.contains("nothing converges into it"), "{note}");
    }

    /// Reporting a repo as converged before the expensive call has landed
    /// would be a lie that reads as good news.
    #[test]
    fn health_is_unknown_until_convergence_has_been_fetched() {
        assert_eq!(health(Some("buildroot"), 0, None).0, Health::Unknown);
    }

    #[test]
    fn a_dependency_cycle_is_stuck() {
        let mut s = c();
        s.cycles = 2;
        s.buildable = 5;
        let (h, note) = health(Some("r"), 0, Some(&s));
        // Buildable work does not redeem a cycle: the cycle never resolves.
        assert_eq!(h, Health::Stuck);
        assert!(note.contains("cycle"), "{note}");
    }

    #[test]
    fn nothing_buildable_with_work_outstanding_is_stuck() {
        let mut s = c();
        s.blocked = 4;
        assert_eq!(health(Some("r"), 0, Some(&s)).0, Health::Stuck);

        let mut s = c();
        s.suppressed = 1;
        let (h, note) = health(Some("r"), 0, Some(&s));
        assert_eq!(h, Health::Stuck);
        assert!(note.contains("backoff"), "{note}");
    }

    /// Blocked recipes alongside buildable ones are ordinary layering: the
    /// buildable ones get built and unblock them. Calling that stuck would
    /// cry wolf on every healthy convergence pass.
    #[test]
    fn blocked_recipes_with_something_buildable_are_only_waiting() {
        let mut s = c();
        s.buildable = 3;
        s.blocked = 40;
        let (h, note) = health(Some("r"), 0, Some(&s));
        assert_eq!(h, Health::Waiting);
        assert!(note.contains("3 buildable"), "{note}");
    }

    #[test]
    fn everything_built_and_nothing_outstanding_is_idle() {
        let mut s = c();
        s.built = 1442;
        let (h, note) = health(Some("r"), 0, Some(&s));
        assert_eq!(h, Health::Idle);
        assert!(note.contains("1442 built"), "{note}");
    }

    #[test]
    fn the_daemons_own_configuration_states_are_not_failures() {
        let mut s = c();
        s.unsigned_repo = true;
        let (h, note) = health(Some("r"), 0, Some(&s));
        assert_eq!(h, Health::Keyless);
        assert!(note.contains("cannot publish"), "{note}");

        let mut s = c();
        s.unrealized = true;
        assert_eq!(health(Some("r"), 0, Some(&s)).0, Health::Inert);
    }

    #[test]
    fn a_registry_that_will_not_load_is_an_error_carrying_the_message() {
        let mut s = c();
        s.error = Some("no such directory".to_string());
        let (h, note) = health(Some("r"), 0, Some(&s));
        assert_eq!(h, Health::Error);
        assert_eq!(note, "no such directory");
    }

    #[test]
    fn every_state_has_a_word() {
        for h in [
            Health::Working,
            Health::Stuck,
            Health::Waiting,
            Health::Idle,
            Health::Error,
            Health::Keyless,
            Health::Inert,
            Health::Unknown,
        ] {
            assert!(!h.word().is_empty());
        }
    }
}

fn watched(name: &str, flags: [bool; 4]) -> String {
    repo(name, None, false, None).replace(
        r#""watch":{"upstream":false,"cve":false,"bump":false,"malware":false}"#,
        &format!(
            r#""watch":{{"upstream":{},"cve":{},"bump":{},"malware":{}}}"#,
            flags[0], flags[1], flags[2], flags[3]
        ),
    )
}

#[test]
fn a_partially_watched_repo_can_be_resumed_and_quiesced() {
    let all = states(&[watched("A", [true, false, false, false])], &[]);
    for (action, on) in [(Action::Resume, true), (Action::Quiesce, false)] {
        let p = maint::plan(&all, "A", action).unwrap();
        let patch = p.patch.expect("a watch patch");
        assert_eq!(
            [patch.watch_upstream, patch.watch_cve, patch.watch_bump, patch.watch_malware],
            [Some(on); 4]
        );
    }
}

#[test]
fn resuming_a_fully_watched_repo_is_refused() {
    let all = states(&[watched("A", [true; 4])], &[]);
    let e = maint::plan(&all, "A", Action::Resume).unwrap_err();
    assert!(e.to_string().contains("already on"), "{e}");
    assert!(maint::plan(&all, "A", Action::Quiesce).is_ok());
    let quiet = states(&[watched("A", [false; 4])], &[]);
    assert!(maint::plan(&quiet, "A", Action::Resume).is_ok());
}
