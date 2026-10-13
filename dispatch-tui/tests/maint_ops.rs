//! The maintenance preflight: refusals here are ones `override` cannot lift.

mod common;

use common::Fake;
use dispatch_tui::client::{InFlight, Snapshot};
use dispatch_tui::ops::maint::{self, Action, RepoState};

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
    // validate() rejects a realizing repo without a floor, so both move together.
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

/// The gate weighs what floors on the target, transitively, not what the target floors on.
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

/// Reporting a flat failure sends the operator to re-cancel runs that are gone.
#[test]
fn a_partial_cancel_reports_how_far_it_got() {
    let all = states(
        &[repo("A", None, false, None)],
        &[job("A", "run-1"), job("A", "run-2")],
    );
    let p = maint::plan(&all, "A", Action::Cancel).unwrap();
    let api = Fake::new().fail_on("cancel", 1, 503);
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

/// Saying so up front is what makes an operator clean up the tree.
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

/// "Stuck" on a repo that is merely waiting would send an operator to force a change.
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
        // A scratch build names its stage repo directly.
        assert_eq!(health(None, 1, None).0, Health::Working);
    }

    #[test]
    fn a_repo_that_realizes_nothing_is_inert_not_idle() {
        let (h, note) = health(None, 0, None);
        assert_eq!(h, Health::Inert);
        assert!(note.contains("nothing converges into it"), "{note}");
    }

    /// Converged before the expensive call has landed would be a lie that reads as good news.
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

    /// Buildable recipes unblock the blocked ones; calling that stuck cries wolf.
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

#[test]
fn delete_and_detach_send_the_override_flag_they_were_given() {
    let all = states(
        &[repo("Seed", None, false, None), repo("A", None, false, Some("Seed"))],
        &[],
    );
    let a = all.iter().find(|s| s.name == "A").unwrap();
    for (action, force, want) in [
        (Action::Delete, false, "delete A"),
        (Action::Delete, true, "delete A force"),
        (Action::Detach, true, "patch A - force"),
    ] {
        let p = maint::plan(&all, "A", action).unwrap();
        let api = Fake::new();
        maint::apply(&p, a, &api, force).unwrap();
        assert_eq!(api.calls(), [want]);
    }
}

#[test]
fn a_409_is_explained_with_the_override_hint() {
    let all = states(&[repo("A", None, false, None)], &[]);
    let p = maint::plan(&all, "A", Action::Delete).unwrap();
    let api = Fake::new().fail_on("delete", 0, 409);
    let e = maint::apply(&p, &all[0], &api, false).unwrap_err().to_string();
    assert!(e.contains("the daemon refused: delete refused by the fake"), "{e}");
    assert!(e.contains("override forces past it"), "{e}");
    let e = maint::apply(&p, &all[0], &api, true).unwrap_err().to_string();
    assert!(e.contains("already sent with override=true"), "{e}");
    let api = Fake::new().fail_on("delete", 0, 500);
    let e = maint::apply(&p, &all[0], &api, false).unwrap_err().to_string();
    assert!(e.contains("HTTP 500"), "{e}");
}

#[test]
fn each_action_names_its_own_verb() {
    let verbs: Vec<&str> = [
        Action::Detach,
        Action::Delete,
        Action::Cancel,
        Action::Quiesce,
        Action::Resume,
    ]
    .iter()
    .map(|a| a.verb())
    .collect();
    assert_eq!(verbs, ["detach", "delete", "cancel", "quiesce", "resume"]);
}

#[test]
fn the_survey_files_each_job_under_its_own_repo() {
    let all = states(
        &[repo("A", None, false, None), repo("B", None, false, None)],
        &[job("A", "run-1"), job("B", "run-2"), job("B", "run-3")],
    );
    let runs = |n: &str| -> Vec<String> {
        all.iter()
            .find(|s| s.name == n)
            .unwrap()
            .in_flight
            .iter()
            .map(|j| j.run_id.clone())
            .collect()
    };
    assert_eq!(runs("A"), ["run-1"]);
    assert_eq!(runs("B"), ["run-2", "run-3"]);
}

#[test]
fn a_registry_left_without_a_realizer_is_judged_on_that_registry_alone() {
    let all = states(
        &[
            repo("A", Some("r"), false, Some("Seed")),
            repo("Other", Some("q"), true, Some("Seed")),
            repo("Seed", None, false, None),
        ],
        &[],
    );
    let p = maint::plan(&all, "A", Action::Detach).unwrap();
    assert!(p.notes.iter().any(|n| n.contains("no realizer")), "{:?}", p.notes);

    let all = states(
        &[
            repo("A", Some("r"), false, Some("Seed")),
            repo("B", Some("r"), true, Some("Seed")),
            repo("Seed", None, false, None),
        ],
        &[],
    );
    let p = maint::plan(&all, "A", Action::Detach).unwrap();
    assert!(!p.notes.iter().any(|n| n.contains("no realizer")), "{:?}", p.notes);
}

#[test]
fn an_outcome_is_forced_only_when_override_was_both_sent_and_needed() {
    let all = states(
        &[repo("Seed", None, false, None), repo("A", None, false, Some("Seed"))],
        &[job("A", "run-1")],
    );
    let a = all.iter().find(|s| s.name == "A").unwrap();
    let gated = maint::plan(&all, "A", Action::Delete).unwrap();
    assert!(gated.needs_override());
    assert!(!maint::apply(&gated, a, &Fake::new(), false).unwrap().forced);
    assert!(maint::apply(&gated, a, &Fake::new(), true).unwrap().forced);

    let quiet = states(
        &[repo("Seed", None, false, None), repo("A", None, false, Some("Seed"))],
        &[],
    );
    let a = quiet.iter().find(|s| s.name == "A").unwrap();
    let free = maint::plan(&quiet, "A", Action::Delete).unwrap();
    assert!(!maint::apply(&free, a, &Fake::new(), true).unwrap().forced);
}

#[test]
fn the_blast_radius_reaches_every_dependent_of_a_branching_floor() {
    let all = states(
        &[
            repo("A", Some("r"), true, None),
            repo("B", None, false, Some("A")),
            repo("C", None, false, Some("A")),
            repo("D", None, false, Some("C")),
            repo("E", None, false, Some("B")),
        ],
        &[job("D", "run-d"), job("E", "run-e")],
    );
    let p = maint::plan(&all, "A", Action::Detach).unwrap();
    let mut gated: Vec<&str> = p.blockers.iter().map(|j| j.repo.as_str()).collect();
    gated.sort();
    assert_eq!(gated, ["D", "E"]);
}

#[test]
fn the_survey_reads_each_repos_own_convergence() {
    use dispatch_tui::client::Converge;
    let snap: Snapshot = serde_json::from_str(&format!(
        r#"{{"registries":[],"repos":[{},{}]}}"#,
        repo("A", Some("r"), true, None),
        repo("B", Some("q"), true, None)
    ))
    .unwrap();
    let converge = [
        Converge {
            repo: "B".into(),
            error: Some("registry q will not load".into()),
            ..Default::default()
        },
        Converge {
            repo: "A".into(),
            ..Default::default()
        },
    ];
    let all = maint::survey(&snap, &[], &converge);
    let note = |n: &str| all.iter().find(|s| s.name == n).unwrap().health_note.clone();
    assert_eq!(note("B"), "registry q will not load");
    assert_ne!(note("A"), "registry q will not load");
}

#[test]
fn a_primary_flag_without_a_realized_registry_routes_nothing() {
    let all = states(
        &[
            repo("Sandcastle-Base", Some("base"), true, None),
            repo("Buildroot-6.4", None, true, None),
            repo("Seed", None, false, None),
        ],
        &[],
    );
    let routes: Vec<bool> = all.iter().map(RepoState::routes_primary).collect();
    assert_eq!(routes, [true, false, false]);
}
