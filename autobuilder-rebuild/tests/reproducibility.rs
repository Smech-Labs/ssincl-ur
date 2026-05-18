//! Byte-reproducibility of `RebuildJob` serialization.
//!
//! The MVP gate: identical inputs produce serialized job records
//! that are byte-identical across runs. The dispatcher consumes
//! these records over its JSON job queue, so the wire format is
//! pinned here to surface accidental shape changes.

mod common;
use common::{StubIndex, mk_manifest};

use autobuilder_rebuild::{
    JobId, RebuildJob, RecipeName, propagate, rebuild_jobs,
};

fn fixture_jobs() -> Vec<RebuildJob> {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("C", "C", &["libB.so.1"]);
    idx.insert("B", "B", &["libB.so.1"]);
    propagate(
        &candidate,
        &RecipeName::from("libB"),
        Some(&previous),
        false,
        &idx,
        JobId::from("job-libB-2.0"),
        1,
        None,
    )
    .unwrap()
}

#[test]
fn json_serialization_is_byte_identical_across_runs() {
    let a = serde_json::to_string(&fixture_jobs()).unwrap();
    let b = serde_json::to_string(&fixture_jobs()).unwrap();
    assert_eq!(a, b);
    assert!(!a.is_empty());
}

#[test]
fn json_round_trips_through_deserialization() {
    let jobs = fixture_jobs();
    let s = serde_json::to_string(&jobs).unwrap();
    let back: Vec<RebuildJob> = serde_json::from_str(&s).unwrap();
    assert_eq!(jobs, back);
}

#[test]
fn jobid_accessor_returns_the_original_string() {
    // Pins JobId::as_str against value-replacement mutants.
    let id = JobId::from("job-libB-2.0");
    assert_eq!(id.as_str(), "job-libB-2.0");
    let jobs = fixture_jobs();
    for job in &jobs {
        assert_eq!(job.triggered_by.as_str(), "job-libB-2.0");
    }
}

/// Pin the wire format. Unintentional changes to field order,
/// newtype transparency, or field names will fail this test.
#[test]
fn json_matches_pinned_shape() {
    let jobs = vec![
        RebuildJob {
            recipe: RecipeName::from("A"),
            cause: "abi-rebuild-of: libB@2.0".to_string(),
            triggered_by: JobId::from("job-libB-2.0"),
            depth: 1,
        },
        RebuildJob {
            recipe: RecipeName::from("C"),
            cause: "abi-rebuild-of: libB@2.0".to_string(),
            triggered_by: JobId::from("job-libB-2.0"),
            depth: 1,
        },
    ];
    let s = serde_json::to_string(&jobs).unwrap();
    assert_eq!(
        s,
        r#"[{"recipe":"A","cause":"abi-rebuild-of: libB@2.0","triggered_by":"job-libB-2.0","depth":1},{"recipe":"C","cause":"abi-rebuild-of: libB@2.0","triggered_by":"job-libB-2.0","depth":1}]"#
    );
}

#[test]
fn rebuild_jobs_input_ordering_does_not_perturb_output() {
    // The same logical consumer set, inserted into the index in
    // two different orders, must serialize byte-identically.
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);

    let mut idx_a = StubIndex::new();
    idx_a.insert("Z", "Z", &["libB.so.1"]);
    idx_a.insert("M", "M", &["libB.so.1"]);
    idx_a.insert("A", "A", &["libB.so.1"]);

    let mut idx_b = StubIndex::new();
    idx_b.insert("A", "A", &["libB.so.1"]);
    idx_b.insert("M", "M", &["libB.so.1"]);
    idx_b.insert("Z", "Z", &["libB.so.1"]);

    let go = |idx: &StubIndex| {
        propagate(
            &candidate,
            &RecipeName::from("libB"),
            Some(&previous),
            false,
            idx,
            JobId::from("job-x"),
            1,
            None,
        )
        .unwrap()
    };

    let a = serde_json::to_string(&go(&idx_a)).unwrap();
    let b = serde_json::to_string(&go(&idx_b)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn empty_job_list_serializes_to_empty_json_array() {
    let jobs: Vec<RebuildJob> = Vec::new();
    let s = serde_json::to_string(&jobs).unwrap();
    assert_eq!(s, "[]");
    let back: Vec<RebuildJob> = serde_json::from_str(&s).unwrap();
    assert!(back.is_empty());
}

#[test]
fn rebuild_jobs_helper_outputs_sorted_records() {
    // Sanity: confirm that rebuild_jobs() alone (without
    // propagate()) also produces a deterministic JSON shape.
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let diff = autobuilder_rebuild::diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
        false,
    )
    .unwrap();
    let mut idx = StubIndex::new();
    idx.insert("Z", "Z", &["libB.so.1"]);
    idx.insert("A", "A", &["libB.so.1"]);
    let affected =
        autobuilder_rebuild::affected_consumers(&diff, &idx);
    let jobs = rebuild_jobs(
        &affected,
        JobId::from("job-x"),
        &RecipeName::from("libB"),
        "2.0",
        1,
    );
    let s = serde_json::to_string(&jobs).unwrap();
    let recipes: Vec<&str> =
        jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(recipes, vec!["A", "Z"]);
    assert!(s.contains(r#""recipe":"A""#));
    assert!(s.contains(r#""recipe":"Z""#));
}
