mod common;
use common::{StubIndex, mk_manifest};

use autobuilder_rebuild::{
    AbiCap, AbiSymbolsFilter, FilterCtx, JobId, NoopFilter, PackageName,
    RebuildJob, RecipeName, affected_consumers, diff_abi, propagate,
    rebuild_jobs,
};

fn libb_diff() -> autobuilder_rebuild::AbiDiff {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
    )
    .unwrap()
}

#[test]
fn rebuild_jobs_sorted_and_unique_per_recipe() {
    let diff = libb_diff();
    let mut idx = StubIndex::new();
    idx.insert("C", "recipeC", &["libB.so.1"]);
    idx.insert("A/bin", "recipeA", &["libB.so.1"]);
    idx.insert("A/dev", "recipeA", &["libB.so.1"]);
    idx.insert("B", "recipeB", &["libB.so.1"]);
    let affected = affected_consumers(&diff, &idx);
    let jobs = rebuild_jobs(
        &affected,
        JobId::from("job-libB-2.0"),
        &RecipeName::from("libB"),
        "2.0",
        1,
    );
    let names: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(names, vec!["recipeA", "recipeB", "recipeC"]);
    for job in &jobs {
        assert_eq!(job.cause, "abi-rebuild-of: libB@2.0");
        assert_eq!(job.triggered_by, JobId::from("job-libB-2.0"));
        assert_eq!(job.depth, 1);
    }
}

#[test]
fn rebuild_jobs_emits_nothing_when_affected_empty() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let diff = diff_abi(
        Some(&previous),
        &candidate,
        RecipeName::from("libB"),
    )
    .unwrap();
    let idx = StubIndex::new();
    let affected = affected_consumers(&diff, &idx);
    let jobs = rebuild_jobs(
        &affected,
        JobId::from("job-x"),
        &RecipeName::from("libB"),
        "1.0",
        1,
    );
    assert!(jobs.is_empty());
}

#[test]
fn noop_filter_is_identity() {
    let job = RebuildJob {
        recipe: RecipeName::from("A"),
        cause: "abi-rebuild-of: libB@2.0".to_string(),
        triggered_by: JobId::from("job-x"),
        depth: 1,
    };
    let diff = libb_diff();
    let recipe_name = RecipeName::from("A");
    let ctx = FilterCtx::new(&diff, &recipe_name);
    let kept = NoopFilter.filter(&job, &ctx).unwrap();
    assert_eq!(kept, job);
}

/// A test-only filter that drops every job. Confirms the
/// filter hook actually wires into propagate.
struct DropAll;
impl AbiSymbolsFilter for DropAll {
    fn filter(
        &self,
        _job: &RebuildJob,
        _ctx: &FilterCtx<'_>,
    ) -> Option<RebuildJob> {
        None
    }
}

#[test]
fn propagate_short_circuits_when_no_abi_break() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "1.1", &["libB.so.1"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    let jobs = propagate(
        &candidate,
        &RecipeName::from("libB"),
        Some(&previous),
        &idx,
        JobId::from("job-x"),
        1,
        None,
    )
    .unwrap();
    assert!(jobs.is_empty());
}

#[test]
fn propagate_end_to_end_emits_jobs_for_consumers() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("C", "C", &["libB.so.1"]);
    idx.insert("D", "D", &["libB.so.1"]);
    idx.insert("E", "E", &["libX.so.1"]); // unaffected
    let jobs = propagate(
        &candidate,
        &RecipeName::from("libB"),
        Some(&previous),
        &idx,
        JobId::from("job-libB-2.0"),
        1,
        None,
    )
    .unwrap();
    let names: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(names, vec!["A", "C", "D"]);
    for j in &jobs {
        assert_eq!(j.cause, "abi-rebuild-of: libB@2.0");
        assert_eq!(j.depth, 1);
    }
}

#[test]
fn propagate_filter_drops_all_jobs() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("C", "C", &["libB.so.1"]);
    let jobs = propagate(
        &candidate,
        &RecipeName::from("libB"),
        Some(&previous),
        &idx,
        JobId::from("job-libB-2.0"),
        1,
        Some(&DropAll),
    )
    .unwrap();
    assert!(jobs.is_empty());
}

#[test]
fn propagate_deterministic_repeat() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("C", "C", &["libB.so.1"]);
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("B", "B", &["libB.so.1"]);
    let go = || {
        propagate(
            &candidate,
            &RecipeName::from("libB"),
            Some(&previous),
            &idx,
            JobId::from("job-libB-2.0"),
            1,
            None,
        )
        .unwrap()
    };
    assert_eq!(go(), go());
    assert_eq!(go(), go());
}

struct DropRecipe(&'static str);
impl AbiSymbolsFilter for DropRecipe {
    fn filter(
        &self,
        job: &RebuildJob,
        ctx: &FilterCtx<'_>,
    ) -> Option<RebuildJob> {
        assert_eq!(ctx.consumer_recipe, &job.recipe);
        assert_eq!(ctx.diff.caps_removed, vec![AbiCap::soname("libB.so.1")]);
        (job.recipe.as_str() != self.0).then(|| job.clone())
    }
}

#[test]
fn propagate_filter_drops_one_job_and_keeps_order() {
    let previous = mk_manifest("libB", "1.0", &["libB.so.1"], &[]);
    let candidate = mk_manifest("libB", "2.0", &["libB.so.2"], &[]);
    let mut idx = StubIndex::new();
    idx.insert("A", "A", &["libB.so.1"]);
    idx.insert("C", "C", &["libB.so.1"]);
    idx.insert("D", "D", &["libB.so.1"]);
    let jobs = propagate(
        &candidate,
        &RecipeName::from("libB"),
        Some(&previous),
        &idx,
        JobId::from("job-libB-2.0"),
        1,
        Some(&DropRecipe("C")),
    )
    .unwrap();
    let names: Vec<&str> = jobs.iter().map(|j| j.recipe.as_str()).collect();
    assert_eq!(names, vec!["A", "D"]);
}

#[test]
fn newtypes_convert_from_owned_and_borrowed_strings() {
    assert_eq!(PackageName::from(String::from("a/bin")).as_str(), "a/bin");
    assert_eq!(RecipeName::from("a"), RecipeName::from(String::from("a")));
    assert_eq!(JobId::from(String::from("j")).as_str(), "j");
}
