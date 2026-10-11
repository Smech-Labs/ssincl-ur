//! Surface tests: pin the public API shape so refactors are caught.

use std::io::Write;

use tempfile::NamedTempFile;
use test_mutation_gate::{
    Counts, CrateTarget, CrateVerdict, Outcomes, Schedule, Verdict, load_schedule, parse_outcomes,
    verify_all, verify_crate,
};

#[test]
fn schedule_round_trips_one_crate() {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(
        f,
        r#"
[[crate]]
id = "pkg-sign"
kill_rate_target = 80
classification = "crypto"
frequency = "nightly"
max_run_seconds = 1800
description = "ed25519 keypair, signing, verification."
"#
    )
    .unwrap();
    let s = load_schedule(f.path()).unwrap();
    assert_eq!(s.crates.len(), 1);
    let c = s.find("pkg-sign").unwrap();
    assert_eq!(c.id, "pkg-sign");
    assert_eq!(c.kill_rate_target, 80);
}

#[test]
fn schedule_rejects_target_over_100() {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(
        f,
        r#"
[[crate]]
id = "pkg-sign"
kill_rate_target = 101
"#
    )
    .unwrap();
    let err = load_schedule(f.path()).unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::InvalidTarget { .. }));
}

#[test]
fn outcomes_aggregates_caught_missed_unviable_timeout() {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(
        f,
        r#"{{
          "outcomes": [
            {{ "scenario": "Baseline", "summary": "Success" }},
            {{ "scenario": {{ "Mutant": {{ "package": "p" }} }}, "summary": "CaughtMutant" }},
            {{ "scenario": {{ "Mutant": {{ "package": "p" }} }}, "summary": "CaughtMutant" }},
            {{ "scenario": {{ "Mutant": {{ "package": "p" }} }}, "summary": "MissedMutant" }},
            {{ "scenario": {{ "Mutant": {{ "package": "p" }} }}, "summary": "Unviable"     }},
            {{ "scenario": {{ "Mutant": {{ "package": "p" }} }}, "summary": "Timeout"      }},
            {{ "scenario": {{ "Mutant": {{ "package": "q" }} }}, "summary": "CaughtMutant" }}
          ]
        }}"#
    )
    .unwrap();
    let o: Outcomes = parse_outcomes(f.path()).unwrap();
    let p = o.get("p").unwrap();
    assert_eq!(p.caught, 2);
    assert_eq!(p.missed, 1);
    assert_eq!(p.unviable, 1);
    assert_eq!(p.timeout, 1);
    assert_eq!(p.scored(), 4);
    assert!((p.kill_rate().unwrap() - 50.0).abs() < 1e-9);
    let q = o.get("q").unwrap();
    assert_eq!(q.caught, 1);
    assert_eq!(q.scored(), 1);
}

#[test]
fn kill_rate_none_when_no_scored_mutants_does_not_pass() {
    let counts = Counts {
        caught: 0,
        missed: 0,
        unviable: 5,
        timeout: 0,
    };
    assert!(counts.kill_rate().is_none());

    // Build the verdict end-to-end.
    let schedule = Schedule {
        crates: vec![CrateTarget {
            id: "p".into(),
            kill_rate_target: 80,
        }],
    };
    let mut outcomes = Outcomes::default();
    outcomes.by_package.insert("p".into(), counts);
    let v: CrateVerdict = verify_crate("p", &outcomes, &schedule).unwrap();
    assert!(v.kill_rate.is_none());
    assert!(!v.passed, "no scored mutants must not pass the gate");
}

fn two_crate_schedule() -> Schedule {
    Schedule {
        crates: vec![
            CrateTarget {
                id: "a".into(),
                kill_rate_target: 80,
            },
            CrateTarget {
                id: "b".into(),
                kill_rate_target: 80,
            },
        ],
    }
}

fn write_mutants(dir: &std::path::Path, pkg: &str, summaries: &[&str]) {
    let entries: Vec<String> = summaries
        .iter()
        .map(|s| format!(r#"{{"scenario":{{"Mutant":{{"package":"{pkg}"}}}},"summary":"{s}"}}"#))
        .collect();
    std::fs::write(
        dir.join(format!("{pkg}.json")),
        format!(r#"{{"outcomes":[{}]}}"#, entries.join(",")),
    )
    .unwrap();
}

#[test]
fn verify_all_on_an_empty_dir_fails_every_crate() {
    let dir = tempfile::TempDir::new().unwrap();
    let v: Verdict = verify_all(&two_crate_schedule(), dir.path()).unwrap();
    assert!(!v.passed);
    let ids: Vec<&str> = v.crates.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["a", "b"]);
    for c in &v.crates {
        assert!(!c.passed);
        assert_eq!(c.counts, Counts::default());
        assert_eq!(c.kill_rate, None);
        assert_eq!(c.target, 80);
    }
}

#[test]
fn verify_all_one_failing_crate_fails_the_whole_verdict() {
    let dir = tempfile::TempDir::new().unwrap();
    write_mutants(dir.path(), "a", &["CaughtMutant"; 4]);
    write_mutants(dir.path(), "b", &["CaughtMutant", "MissedMutant"]);
    let v = verify_all(&two_crate_schedule(), dir.path()).unwrap();
    let passed: Vec<bool> = v.crates.iter().map(|c: &CrateVerdict| c.passed).collect();
    assert_eq!(passed, [true, false]);
    assert!(!v.passed);
    assert_eq!(v.crates[1].kill_rate, Some(50.0));

    write_mutants(dir.path(), "b", &["CaughtMutant"; 5]);
    assert!(verify_all(&two_crate_schedule(), dir.path()).unwrap().passed);
}

fn passes(caught: u32, missed: u32, target: u32) -> bool {
    let schedule = Schedule {
        crates: vec![CrateTarget {
            id: "p".into(),
            kill_rate_target: target,
        }],
    };
    let mut outcomes = Outcomes::default();
    outcomes.by_package.insert(
        "p".into(),
        Counts {
            caught,
            missed,
            ..Counts::default()
        },
    );
    verify_crate("p", &outcomes, &schedule).unwrap().passed
}

#[test]
fn gate_boundary_rate_equal_to_target_passes() {
    assert!(passes(4, 1, 80));
    assert!(!passes(79, 21, 80));
    assert!(passes(0, 1, 0));
    assert!(!passes(99, 1, 100));
    assert!(passes(1, 0, 100));
}

#[test]
fn gate_exact_target_is_not_lost_to_float_rounding() {
    assert!(passes(29, 71, 29));
    assert!(passes(57, 43, 57));
    assert!(passes(58, 42, 58));
    assert!(!passes(28, 72, 29));
}

#[test]
fn verify_all_on_an_empty_schedule_does_not_pass() {
    let dir = tempfile::TempDir::new().unwrap();
    let v = verify_all(&Schedule { crates: vec![] }, dir.path()).unwrap();
    assert!(v.crates.is_empty());
    assert!(!v.passed, "an empty schedule gates nothing and must not pass");
}

#[test]
fn timeouts_count_as_missed() {
    let schedule = Schedule {
        crates: vec![CrateTarget {
            id: "p".into(),
            kill_rate_target: 80,
        }],
    };
    let mut outcomes = Outcomes::default();
    let hung = Counts {
        caught: 1,
        timeout: 500,
        ..Counts::default()
    };
    outcomes.by_package.insert("p".into(), hung);
    let v = verify_crate("p", &outcomes, &schedule).unwrap();
    assert_eq!(hung.scored(), 501);
    assert!(!v.passed, "a suite that hangs on every mutant must not pass");

    let only_timeouts = Counts {
        timeout: 3,
        ..Counts::default()
    };
    assert_eq!(only_timeouts.kill_rate(), Some(0.0));

    let edge = Counts {
        caught: 4,
        timeout: 1,
        ..Counts::default()
    };
    outcomes.by_package.insert("p".into(), edge);
    assert!(verify_crate("p", &outcomes, &schedule).unwrap().passed);
}

fn parse_text(text: &str) -> Result<Outcomes, test_mutation_gate::Error> {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(text.as_bytes()).unwrap();
    parse_outcomes(f.path())
}

#[test]
fn unknown_mutant_summary_tag_is_a_schema_error_naming_the_tag() {
    let err = parse_text(
        r#"{"outcomes":[{"scenario":{"Mutant":{"package":"p"}},"summary":"KilledMutant"}]}"#,
    )
    .unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::OutcomesSchema { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("KilledMutant"), "{msg}");
    assert!(msg.contains("schema"), "{msg}");
}

#[test]
fn object_form_mutant_summary_is_a_schema_error() {
    let err = parse_text(
        r#"{"outcomes":[{"scenario":{"Mutant":{"package":"p"}},"summary":{"Failure":1}}]}"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("Failure"), "{err}");
}

#[test]
fn baseline_summary_is_not_checked() {
    let o = parse_text(
        r#"{"outcomes":[{"scenario":"Baseline","summary":{"Failure":1}},
                        {"scenario":"Baseline","summary":"Failure"}]}"#,
    )
    .unwrap();
    assert!(o.by_package.is_empty());
}

#[test]
fn unknown_scenario_tag_is_a_schema_error() {
    let err = parse_text(r#"{"outcomes":[{"scenario":"Rebaseline","summary":"Success"}]}"#)
        .unwrap_err();
    assert!(err.to_string().contains("Rebaseline"), "{err}");
}

#[test]
fn mutant_scenario_without_package_is_a_parse_error() {
    let err = parse_text(
        r#"{"outcomes":[{"scenario":{"Mutant":{"name":"x"}},"summary":"CaughtMutant"}]}"#,
    )
    .unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::ParseOutcomes { .. }), "{err:?}");
}

#[test]
fn other_packages_are_counted_separately_and_do_not_leak() {
    let o = parse_text(
        r#"{"outcomes":[{"scenario":{"Mutant":{"package":"a"}},"summary":"MissedMutant"},
                        {"scenario":{"Mutant":{"package":"b"}},"summary":"CaughtMutant"}]}"#,
    )
    .unwrap();
    assert_eq!(o.get("a").unwrap().caught, 0);
    assert_eq!(o.get("a").unwrap().missed, 1);
    assert_eq!(o.get("b").unwrap().caught, 1);
    assert!(o.get("c").is_none());
}

#[test]
fn real_cargo_mutants_27_1_outcomes_parse() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/outcomes-27.1.0.json");
    let o = parse_outcomes(std::path::Path::new(path)).unwrap();
    assert_eq!(o.by_package.len(), 1);
    let c = o.get("pkg-lua").unwrap();
    assert_eq!(
        *c,
        Counts {
            caught: 2,
            missed: 2,
            unviable: 2,
            timeout: 1
        }
    );
    assert_eq!(c.scored(), 5);
}

#[test]
fn schedule_find_hits_a_middle_entry() {
    let mut f = NamedTempFile::new().unwrap();
    for (id, t) in [("a", 10), ("b", 20), ("c", 30)] {
        writeln!(f, "[[crate]]\nid = \"{id}\"\nkill_rate_target = {t}\n").unwrap();
    }
    let s = load_schedule(f.path()).unwrap();
    assert_eq!(s.find("b").unwrap().kill_rate_target, 20);
    assert!(s.find("d").is_none());
}

#[test]
fn load_schedule_reports_io_and_parse_errors() {
    let err = load_schedule(std::path::Path::new("/nonexistent/schedule.toml")).unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::Io { .. }), "{err:?}");
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(b"[[crate]]\nid = 7\n").unwrap();
    let err = load_schedule(f.path()).unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::ParseSchedule { .. }), "{err:?}");
}

#[test]
fn parse_outcomes_reports_io_error() {
    let err = parse_outcomes(std::path::Path::new("/nonexistent/outcomes.json")).unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::Io { .. }), "{err:?}");
}

#[test]
fn verify_crate_without_outcomes_for_the_crate_is_no_mutants() {
    let schedule = Schedule {
        crates: vec![CrateTarget {
            id: "p".into(),
            kill_rate_target: 80,
        }],
    };
    let err = verify_crate("p", &Outcomes::default(), &schedule).unwrap_err();
    assert!(matches!(err, test_mutation_gate::Error::NoMutants { .. }), "{err:?}");
}
