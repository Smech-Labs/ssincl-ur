//! The bless ceremony's preflight and file surgery; the fake records call ORDER, which is the substance.

mod common;

use common::{sha256_hex, Fake};
use dispatch_tui::client::RoundOutcome;
use dispatch_tui::ops::bless::{self, Step};
use dispatch_tui::ops::topology::Topology;
use pkg_format::Manifest;

/// Rounds live under `Layout::repos()`, so on-disk discovery is what is tested.
struct Dep {
    dir: tempfile::TempDir,
}

impl Dep {
    fn new() -> Dep {
        let d = Dep {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(d.layout().config_file("x").parent().unwrap()).unwrap();
        std::fs::create_dir_all(d.layout().topology().parent().unwrap()).unwrap();
        d
    }

    fn layout(&self) -> deploy_env::Layout {
        deploy_env::Layout::under(self.dir.path())
    }

    fn round(&self, name: &str, payload: &str) {
        let root = self.layout().repos().join(name);
        let dir = root.join("pkgs/zstd/bin/1.0/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&manifest(payload))).unwrap();
    }

    fn config(&self, file: &str, body: &str) {
        std::fs::write(self.layout().config_file(file), body).unwrap();
    }

    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.layout().config_file(file)).unwrap()
    }

    /// Empty, so every round is discovered from disk, as in a settled wave.
    fn topology(&self, body: &str) -> Topology {
        std::fs::write(self.layout().topology(), body).unwrap();
        toml::from_str(body).unwrap()
    }

    fn attest(&self, repo: &str, stage1: &str, stage2: &str, fail: u32) {
        let dir = self.layout().repos().join(repo).join("attestations");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("01OLD.toml"),
            format!(
                "[attestation]\nkind = \"bootstrap-fixed-point\"\nrecipes_fail = {fail}\n\n\
                 [verifier]\nstage1_repo = \"{stage1}\"\nstage2_repo = \"{stage2}\"\n"
            ),
        )
        .unwrap();
    }
}

fn manifest(payload: &str) -> Manifest {
    let sha = sha256_hex(payload.as_bytes());
    let file = common::regular("/usr/bin/zstd", 0o755, sha.clone(), 1);
    common::manifest("zstd", "bin", "1.0", 1, sha, vec![file])
}

/// A converged gen-9 wave with nothing yet blessed.
fn converged(d: &Dep) -> Topology {
    for n in 1..=3 {
        d.round(&format!("Buildroot-9.{n}"), "z");
    }
    d.config(
        "blessed-bases.list",
        "# comment\nBuildroot-7.5\nBuildroot-8.5\n",
    );
    d.config(
        "dispatch.toml",
        "listen = \"x\"\nscratch_buildroot_repo = \"Buildroot-8.5\"\n",
    );
    d.config(
        "bump-watcher.toml",
        "floor          = \"Buildroot-8.5\"  # the ABI baseline\n",
    );
    d.topology(&format!(
        "[[stage_repos]]\nname = \"Sandcastle-Base\"\nroot = \"{}\"\nkind = \"native\"\n\
         realizes = \"base\"\nprimary = true\nbuildroot_repo = \"Buildroot-8.5\"\n\n\
         [[stage_repos]]\nname = \"Sandcastle-Common\"\nroot = \"{}\"\nkind = \"native\"\n\
         realizes = \"common\"\nprimary = true\nbuildroot_repo = \"Sandcastle-Base\"\n",
        d.layout().repos().join("Base").display(),
        d.layout().repos().join("Common").display(),
    ))
}

fn plan(d: &Dep, topo: &Topology) -> bless::Plan {
    bless::plan(&d.layout(), topo, 9, None).expect("a plan")
}

#[test]
fn a_converged_wave_plans_every_remaining_step_in_dependency_order() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);

    assert_eq!(p.tip, "Buildroot-9.3");
    assert_eq!(p.proved_over, 1);
    assert_eq!(p.outgoing.as_deref(), Some("Buildroot-8.5"));

    let kinds: Vec<&str> = p
        .steps
        .iter()
        .map(|s| match s {
            Step::Attest { .. } => "attest",
            Step::Bless { .. } => "bless",
            Step::Repoint { .. } => "repoint",
            Step::ScratchFloor { .. } => "scratch",
            Step::BumpFloor { .. } => "bump",
        })
        .collect();
    // Config writes come last: the daemon rewrites dispatch.toml on each layout mutation.
    assert_eq!(
        kinds,
        ["attest", "bless", "repoint", "scratch", "bump"],
        "{kinds:?}"
    );
    assert!(p.needs_restart());
}

/// Common inherits the swap through Base; repointing it would floor it on the buildroot.
#[test]
fn only_repos_on_the_outgoing_tip_are_repointed() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let repointed: Vec<&String> = p
        .steps
        .iter()
        .filter_map(|s| match s {
            Step::Repoint { repo, .. } => Some(repo),
            _ => None,
        })
        .collect();
    assert_eq!(repointed, ["Sandcastle-Base"], "{repointed:?}");
}

/// A wave that still moves has no tip to bless.
#[test]
fn an_unconverged_wave_is_refused_and_says_where_it_still_moves() {
    let d = Dep::new();
    d.round("Buildroot-9.1", "a");
    d.round("Buildroot-9.2", "b");
    d.round("Buildroot-9.3", "c");
    d.config("blessed-bases.list", "Buildroot-8.5\n");
    let topo = d.topology("");

    let e = bless::plan(&d.layout(), &topo, 9, None)
        .unwrap_err()
        .to_string();
    assert!(e.contains("has not converged"), "{e}");
    assert!(e.contains("came out different"), "{e}");
}

#[test]
fn a_wave_of_two_rounds_cannot_be_blessed() {
    let d = Dep::new();
    d.round("Buildroot-9.1", "z");
    d.round("Buildroot-9.2", "z");
    d.config("blessed-bases.list", "");
    let topo = d.topology("");
    let e = bless::plan(&d.layout(), &topo, 9, None)
        .unwrap_err()
        .to_string();
    assert!(e.contains("needs three"), "{e}");
}

/// Recording the tip changes what "outgoing tip" means; a resume must still repoint.
#[test]
fn recording_the_tip_does_not_erase_the_repoint_steps() {
    let d = Dep::new();
    let topo = converged(&d);
    // As if the run died right after the bless step.
    d.config(
        "blessed-bases.list",
        "# comment\nBuildroot-7.5\nBuildroot-8.5\nBuildroot-9.3\n",
    );

    let p = plan(&d, &topo);
    assert_eq!(
        p.outgoing.as_deref(),
        Some("Buildroot-8.5"),
        "the outgoing tip is the newest blessed base that is not this one"
    );
    assert!(
        p.steps
            .iter()
            .any(|s| matches!(s, Step::Repoint { repo, .. } if repo == "Sandcastle-Base")),
        "the repoint vanished on resume: {:?}",
        p.steps
    );
    assert!(!p.steps.iter().any(|s| matches!(s, Step::Bless { .. })));
}

/// `round` mints a fresh id per call, so a re-run must recognise the existing record.
#[test]
fn an_already_attested_boundary_is_not_attested_twice() {
    let d = Dep::new();
    let topo = converged(&d);
    d.attest("Buildroot-9.3", "Buildroot-9.2", "Buildroot-9.3", 0);
    let p = plan(&d, &topo);
    assert!(!p.steps.iter().any(|s| matches!(s, Step::Attest { .. })));
}

/// A FAILED record, or one for another boundary, is not a pass.
#[test]
fn a_failed_or_unrelated_attestation_does_not_count() {
    for (s1, s2, fail) in [
        ("Buildroot-9.2", "Buildroot-9.3", 7),
        ("Buildroot-9.1", "Buildroot-9.2", 0),
    ] {
        let d = Dep::new();
        let topo = converged(&d);
        d.attest("Buildroot-9.3", s1, s2, fail);
        let p = plan(&d, &topo);
        assert!(
            p.steps.iter().any(|s| matches!(s, Step::Attest { .. })),
            "{s1} -> {s2} fail={fail} was treated as a passing attestation"
        );
    }
}

#[test]
fn applying_restores_the_round_attests_and_removes_it_again() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let api = Fake::new();
    let done = bless::apply(&api, &p, &mut |_| {}).expect("applies");

    assert_eq!(done.len(), 5);
    let calls = api.calls.borrow().clone();
    assert_eq!(
        calls,
        [
            // A pure floor, so convergence never dispatches into it.
            "create Buildroot-9.2 realizes=None primary=false",
            "round buildroot Buildroot-9.2 Buildroot-9.3",
            "delete Buildroot-9.2",
            "patch Sandcastle-Base Buildroot-9.3",
        ],
        "{calls:?}"
    );

    assert!(d.read("blessed-bases.list").ends_with("Buildroot-9.3\n"));
    assert!(d.read("dispatch.toml").contains("scratch_buildroot_repo = \"Buildroot-9.3\""));
    // The operator's trailing comment and column alignment survive.
    assert_eq!(
        d.read("bump-watcher.toml"),
        "floor          = \"Buildroot-9.3\"  # the ABI baseline\n"
    );
    // Untouched keys stay put.
    assert!(d.read("dispatch.toml").contains("listen = \"x\""));
}

/// The restored round still comes back out after a failed round.
#[test]
fn a_round_that_does_not_pass_stops_before_anything_is_repointed() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let api = Fake::new().failing_round(RoundOutcome::Diverged {
        fail_count: 3,
        report: "x".into(),
    });

    let e = bless::apply(&api, &p, &mut |_| {}).unwrap_err().to_string();
    assert!(e.contains("fixed-point FAILED"), "{e}");
    assert!(e.contains("nothing further was applied"), "{e}");

    let calls = api.calls.borrow().clone();
    assert!(calls.contains(&"delete Buildroot-9.2".to_string()), "{calls:?}");
    assert!(
        !calls.iter().any(|c| c.starts_with("patch ")),
        "a floor moved after a failed round: {calls:?}"
    );
    // And nothing on disk moved either.
    assert!(!d.read("blessed-bases.list").contains("Buildroot-9.3"));
    assert!(d.read("dispatch.toml").contains("Buildroot-8.5"));
}

/// The daemon reads these as another user; a 0600 root-owned rewrite looks like a broken deployment.
#[test]
fn a_rewritten_config_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dep::new();
    let topo = converged(&d);
    let path = d.layout().config_file("bump-watcher.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    let p = plan(&d, &topo);
    bless::apply(&Fake::new(), &p, &mut |_| {}).expect("applies");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "mode changed to {mode:o}");
}

/// A create would 409 against the daemon's own duplicate check.
#[test]
fn a_round_still_in_the_topology_is_not_restored() {
    let d = Dep::new();
    for n in 1..=3 {
        d.round(&format!("Buildroot-9.{n}"), "z");
    }
    d.config("blessed-bases.list", "Buildroot-8.5\n");
    d.config("dispatch.toml", "scratch_buildroot_repo = \"Buildroot-9.3\"\n");
    d.config("bump-watcher.toml", "floor = \"Buildroot-9.3\"\n");
    let topo = d.topology(&format!(
        "[[stage_repos]]\nname = \"Buildroot-9.2\"\nroot = \"{}\"\nkind = \"native\"\n",
        d.layout().repos().join("Buildroot-9.2").display()
    ));

    let p = plan(&d, &topo);
    match p.steps.first() {
        Some(Step::Attest { restore, .. }) => assert!(restore.is_none(), "{restore:?}"),
        other => panic!("expected an attest step, got {other:?}"),
    }
    let api = Fake::new();
    bless::apply(&api, &p, &mut |_| {}).expect("applies");
    let calls = api.calls.borrow().clone();
    assert!(!calls.iter().any(|c| c.starts_with("create ")), "{calls:?}");
    assert!(!calls.iter().any(|c| c.starts_with("delete ")), "{calls:?}");
}


#[test]
fn a_wave_of_empty_rounds_is_not_a_tip_to_bless() {
    let d = Dep::new();
    for n in 1..=3 {
        std::fs::create_dir_all(d.layout().repos().join(format!("Buildroot-9.{n}/pkgs"))).unwrap();
    }
    d.config("blessed-bases.list", "Buildroot-8.5\n");
    let topo = d.topology("");
    let e = bless::plan(&d.layout(), &topo, 9, None)
        .unwrap_err()
        .to_string();
    assert!(e.contains("has not converged"), "{e}");
    assert!(e.contains("holds no targets"), "{e}");
}

#[test]
fn a_first_ever_bless_creates_the_blessed_bases_list() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dep::new();
    let topo = converged(&d);
    let list = d.layout().config_file("blessed-bases.list");
    std::fs::remove_file(&list).unwrap();

    let p = plan(&d, &topo);
    assert!(p.steps.iter().any(|s| matches!(s, Step::Bless { .. })), "{:?}", p.steps);
    bless::apply(&Fake::new(), &p, &mut |_| {}).expect("applies");
    assert_eq!(d.read("blessed-bases.list"), "Buildroot-9.3\n");
    let mode = std::fs::metadata(&list).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "mode {mode:o}");
}

#[test]
fn a_planted_temp_symlink_is_not_followed() {
    let d = Dep::new();
    let topo = converged(&d);
    let victim = d.dir.path().join("victim");
    std::fs::write(&victim, "precious\n").unwrap();
    let cfg = d.layout().config_file("x").parent().unwrap().to_path_buf();
    for tmp in ["dispatch.tmp-bless", "blessed-bases.tmp-bless", "bump-watcher.tmp-bless"] {
        std::os::unix::fs::symlink(&victim, cfg.join(tmp)).unwrap();
    }

    let p = plan(&d, &topo);
    bless::apply(&Fake::new(), &p, &mut |_| {}).expect("applies");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
    assert!(d.read("dispatch.toml").contains("scratch_buildroot_repo = \"Buildroot-9.3\""));
    assert!(d.read("blessed-bases.list").ends_with("Buildroot-9.3\n"));
    for tmp in ["dispatch.tmp-bless", "blessed-bases.tmp-bless", "bump-watcher.tmp-bless"] {
        assert!(std::fs::symlink_metadata(cfg.join(tmp)).is_err(), "{tmp} left behind");
    }
}

fn configs(d: &Dep) -> [String; 3] {
    [
        d.read("blessed-bases.list"),
        d.read("dispatch.toml"),
        d.read("bump-watcher.toml"),
    ]
}

#[test]
fn a_failed_restore_stops_before_the_round() {
    let d = Dep::new();
    let topo = converged(&d);
    let before = configs(&d);
    let api = Fake::new().fail_on("create", 0, 409);
    bless::apply(&api, &plan(&d, &topo), &mut |_| {}).unwrap_err();
    assert_eq!(api.calls(), ["create Buildroot-9.2 realizes=None primary=false"]);
    assert_eq!(configs(&d), before);
}

#[test]
fn a_round_that_errors_still_removes_the_restored_round() {
    let d = Dep::new();
    let topo = converged(&d);
    let before = configs(&d);
    let api = Fake::new().fail_on("round", 0, 500);
    let e = bless::apply(&api, &plan(&d, &topo), &mut |_| {}).unwrap_err();
    assert!(e.to_string().contains("HTTP 500"), "{e}");
    assert_eq!(
        api.calls(),
        [
            "create Buildroot-9.2 realizes=None primary=false",
            "round buildroot Buildroot-9.2 Buildroot-9.3",
            "delete Buildroot-9.2",
        ]
    );
    assert_eq!(configs(&d), before);
}

#[test]
fn a_failed_repoint_leaves_the_daemon_configs_for_a_resume() {
    let d = Dep::new();
    let topo = converged(&d);
    let api = Fake::new().fail_on("patch", 0, 409);
    bless::apply(&api, &plan(&d, &topo), &mut |_| {}).unwrap_err();
    assert!(api.calls().contains(&"delete Buildroot-9.2".to_string()));
    assert!(d.read("blessed-bases.list").ends_with("Buildroot-9.3\n"));
    assert!(d.read("dispatch.toml").contains("Buildroot-8.5"), "{}", d.read("dispatch.toml"));
    assert!(d.read("bump-watcher.toml").contains("Buildroot-8.5"));

    let resumed = plan(&d, &topo);
    assert!(
        resumed.steps.iter().any(|s| matches!(s, Step::Repoint { .. })),
        "{:?}",
        resumed.steps
    );
}

#[test]
fn each_step_is_announced_before_it_is_applied() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let mut said = Vec::new();
    bless::apply(&Fake::new(), &p, &mut |m| said.push(m.to_string())).expect("applies");
    let cfg = d.layout().config_file("x").parent().unwrap().to_path_buf();
    let expect = [
        "attest Buildroot-9.2 -> Buildroot-9.3 (restoring Buildroot-9.2 to the topology for the call, then removing it)".to_string(),
        format!("record Buildroot-9.3 in {}", cfg.join("blessed-bases.list").display()),
        "repoint Sandcastle-Base off Buildroot-8.5".to_string(),
        format!(
            "scratch_buildroot_repo Buildroot-8.5 -> the tip, in {}",
            cfg.join("dispatch.toml").display()
        ),
        format!(
            "bump-watcher floor Buildroot-8.5 -> the tip, in {}",
            cfg.join("bump-watcher.toml").display()
        ),
    ];
    let announced: Vec<&String> = said.iter().filter(|m| !m.starts_with("  ")).collect();
    assert_eq!(announced, expect.iter().collect::<Vec<_>>(), "{said:?}");
    assert_eq!(p.steps.iter().map(Step::describe).collect::<Vec<_>>(), expect);
}

#[test]
fn an_attest_for_a_round_still_in_the_topology_names_no_restore() {
    let step = Step::Attest {
        stage1: "Buildroot-9.2".into(),
        stage2: "Buildroot-9.3".into(),
        restore: None,
    };
    assert_eq!(step.describe(), "attest Buildroot-9.2 -> Buildroot-9.3");
}

#[test]
fn a_plan_without_a_scratch_floor_step_needs_no_restart() {
    let d = Dep::new();
    let topo = converged(&d);
    d.config("dispatch.toml", "scratch_buildroot_repo = \"Buildroot-9.3\"\n");
    let p = plan(&d, &topo);
    assert!(!p.steps.is_empty());
    assert!(!p.needs_restart(), "{:?}", p.steps);
}

#[test]
fn absent_daemon_configs_plan_no_config_steps() {
    let d = Dep::new();
    let topo = converged(&d);
    std::fs::remove_file(d.layout().config_file("dispatch.toml")).unwrap();
    std::fs::remove_file(d.layout().config_file("bump-watcher.toml")).unwrap();
    let p = plan(&d, &topo);
    assert!(
        !p.steps
            .iter()
            .any(|s| matches!(s, Step::ScratchFloor { .. } | Step::BumpFloor { .. })),
        "{:?}",
        p.steps
    );
}

#[test]
fn an_unreadable_config_refuses_the_plan() {
    for file in ["dispatch.toml", "bump-watcher.toml", "blessed-bases.list"] {
        let d = Dep::new();
        let topo = converged(&d);
        let path = d.layout().config_file(file);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let e = bless::plan(&d.layout(), &topo, 9, None).unwrap_err().to_string();
        assert!(e.contains(file), "{file}: {e}");
    }
}

#[test]
fn a_trailing_comment_in_the_blessed_list_is_not_the_outgoing_tip() {
    let d = Dep::new();
    let topo = converged(&d);
    d.config("blessed-bases.list", "Buildroot-8.5\n# keep 8.5 until the audit\n");
    let p = plan(&d, &topo);
    assert_eq!(p.outgoing.as_deref(), Some("Buildroot-8.5"));
}

#[test]
fn a_blessed_list_without_a_final_newline_gets_the_tip_on_its_own_line() {
    let d = Dep::new();
    let topo = converged(&d);
    d.config("blessed-bases.list", "Buildroot-8.5");
    bless::apply(&Fake::new(), &plan(&d, &topo), &mut |_| {}).expect("applies");
    assert_eq!(d.read("blessed-bases.list"), "Buildroot-8.5\nBuildroot-9.3\n");
}

#[test]
fn a_blessed_list_that_is_not_text_is_left_alone() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let path = d.layout().config_file("blessed-bases.list");
    std::fs::write(&path, b"Buildroot-8.5\n\xff\n").unwrap();
    bless::apply(&Fake::new(), &p, &mut |_| {}).unwrap_err();
    assert_eq!(std::fs::read(&path).unwrap(), b"Buildroot-8.5\n\xff\n");
}

#[test]
fn a_temp_path_that_cannot_be_cleared_stops_the_write() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = plan(&d, &topo);
    let tmp = d.layout().config_file("blessed-bases.tmp-bless");
    std::fs::create_dir_all(tmp.join("inner")).unwrap();
    let e = bless::apply(&Fake::new(), &p, &mut |_| {}).unwrap_err().to_string();
    assert!(e.contains("os error 21"), "{e}");
}

/// The lowest holding triple wins, and a stale round before it does not count.
#[test]
fn the_tip_is_the_first_triple_that_holds_past_a_moving_round() {
    for (payloads, tip) in [
        (["a", "z", "z", "z", "z"], "Buildroot-9.4"),
        (["z", "a", "z", "z", "z"], "Buildroot-9.5"),
    ] {
        let d = Dep::new();
        for (n, pl) in payloads.iter().enumerate() {
            d.round(&format!("Buildroot-9.{}", n + 1), pl);
        }
        d.config("blessed-bases.list", "Buildroot-8.5\n");
        let topo = d.topology("");
        let p = plan(&d, &topo);
        assert_eq!(p.tip, tip, "{payloads:?}");
    }
}

#[test]
fn a_forced_tip_is_honoured_or_refused() {
    let d = Dep::new();
    let topo = converged(&d);
    let p = bless::plan(&d.layout(), &topo, 9, Some(3)).expect("round 3 holds");
    assert_eq!(p.tip, "Buildroot-9.3");
    let e = bless::plan(&d.layout(), &topo, 9, Some(7)).unwrap_err().to_string();
    assert!(e.contains("has not converged"), "{e}");
}
