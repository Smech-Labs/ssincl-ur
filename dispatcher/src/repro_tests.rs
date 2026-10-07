//! Reproducibility test results: report validation, the record check against
//! the published repos, aggregation and retention.
//! docs/design/repro-testing.md.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use autobuilder_api::{
    REPRO_TEST_REPORT_SCHEMA, ReproTestBuildResult, ReproTestBuildSummary, ReproTestCounts,
    ReproTestPairVerdict, ReproTestReport, ReproTestRunSummary, ReproTestSummary,
    ReproTestVerdict,
};
use sha2::{Digest, Sha256};

use crate::image_tests::{
    MAX_MESSAGE_BYTES, MAX_MESSAGES_PER_CHECK, is_environment_name, is_sha256_hex, is_ulid,
    normalized, parse_time, validate_artifacts,
};
use crate::state::{ImageTestArtifactRow, ReproTestResultRecord, ReproTestRunRecord};

pub const MAX_RESULTS: usize = 1000;

/// Beside `test-results/`, apart from it so reaping one never counts
/// references in the other.
pub const RESULTS_DIR: &str = "repro-results";

/// `<state_dir>/../repro-results`, as `Config::repro_results_root` names it.
pub fn results_root_beside_state(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map_or_else(|| state_dir.join(RESULTS_DIR), |p| p.join(RESULTS_DIR))
}

pub fn verdict_token(v: ReproTestVerdict) -> &'static str {
    match v {
        ReproTestVerdict::Reproduced => "reproduced",
        ReproTestVerdict::Diverged => "diverged",
        ReproTestVerdict::Incomplete => "incomplete",
        ReproTestVerdict::Error => "error",
    }
}

pub fn parse_verdict(s: &str) -> Option<ReproTestVerdict> {
    Some(match s {
        "reproduced" => ReproTestVerdict::Reproduced,
        "diverged" => ReproTestVerdict::Diverged,
        "incomplete" => ReproTestVerdict::Incomplete,
        "error" => ReproTestVerdict::Error,
        _ => return None,
    })
}

/// Refuse a report that breaks docs/design/repro-testing.md, "The report".
/// Whether each record is published here is checked separately, against the
/// filesystem: [`find_record`].
pub fn validate_report(r: &ReproTestReport, path_run_id: &str) -> Result<(), String> {
    if r.schema != REPRO_TEST_REPORT_SCHEMA {
        return Err(format!(
            "schema {} is not supported; this daemon reads {REPRO_TEST_REPORT_SCHEMA}",
            r.schema
        ));
    }
    if r.run_id != path_run_id {
        return Err(format!(
            "run_id '{}' does not match the path's '{path_run_id}'",
            r.run_id
        ));
    }
    if !is_ulid(&r.run_id) {
        return Err(format!("run_id '{}' is not a ULID", r.run_id));
    }
    let started = parse_time("started_at", &r.started_at)?;
    let finished = parse_time("finished_at", &r.finished_at)?;
    if finished < started {
        return Err("finished_at is before started_at".into());
    }
    if r.tool.name.is_empty() || r.tool.version.is_empty() {
        return Err("tool.name and tool.version are required".into());
    }
    if !is_environment_name(&r.environment.name) {
        return Err(format!(
            "environment.name '{}' must match ^[a-z0-9][a-z0-9._-]{{0,62}}$",
            r.environment.name
        ));
    }
    let names = validate_artifacts(&r.artifacts)?;

    if r.results.is_empty() {
        return Err("results is empty: a run that rebuilt nothing has nothing to say".into());
    }
    if r.results.len() > MAX_RESULTS {
        return Err(format!(
            "{} results exceeds the limit of {MAX_RESULTS}",
            r.results.len()
        ));
    }
    let mut records = HashSet::new();
    for res in &r.results {
        if !is_sha256_hex(&res.record) {
            return Err(format!(
                "result '{}': record is not 64 lowercase hex",
                res.name
            ));
        }
        let who = format!("result {} ({})", res.name, &res.record[..12]);
        if !records.insert(res.record.as_str()) {
            return Err(format!("{who} appears twice"));
        }
        if res.name.is_empty() || res.version.is_empty() {
            return Err(format!("{who}: name and version are required"));
        }
        if res.messages.len() > MAX_MESSAGES_PER_CHECK {
            return Err(format!(
                "{who}: {} messages exceeds the limit of {MAX_MESSAGES_PER_CHECK}",
                res.messages.len()
            ));
        }
        if let Some(m) = res.messages.iter().find(|m| m.len() > MAX_MESSAGE_BYTES) {
            return Err(format!(
                "{who}: a message of {} bytes exceeds the limit of {MAX_MESSAGE_BYTES}",
                m.len()
            ));
        }
        if let Some(n) = res.artifacts.iter().find(|n| !names.contains(n.as_str())) {
            return Err(format!(
                "{who} cites artifact '{n}', which the report does not declare"
            ));
        }
        if res.verdict == ReproTestVerdict::Reproduced {
            let o = &res.outputs;
            if o.matched != o.total
                || o.total == 0
                || o.diverged + o.missing + o.extra + o.unverified > 0
            {
                return Err(format!(
                    "{who} is reproduced, but its outputs say {} of {} matched with \
                     {} diverged, {} missing, {} extra, {} unverified",
                    o.matched, o.total, o.diverged, o.missing, o.extra, o.unverified
                ));
            }
            if !res.artifacts.is_empty() {
                return Err(format!("{who} is reproduced and cites evidence; a pass uploads none"));
            }
        }
    }
    Ok(())
}

pub fn counts(r: &ReproTestReport) -> ReproTestCounts {
    let mut c = ReproTestCounts::default();
    for res in &r.results {
        bump(&mut c, res.verdict);
    }
    c
}

fn bump(c: &mut ReproTestCounts, v: ReproTestVerdict) {
    match v {
        ReproTestVerdict::Reproduced => c.reproduced += 1,
        ReproTestVerdict::Diverged => c.diverged += 1,
        ReproTestVerdict::Incomplete => c.incomplete += 1,
        ReproTestVerdict::Error => c.error += 1,
    }
}

/// Compared on replay, over the parsed report, as for image tests.
pub fn report_digest(r: &ReproTestReport) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(r).unwrap_or_default()))
}

/// The rows one validated report becomes. `host` is the token's `sub`.
pub fn records(
    r: &ReproTestReport,
    host: &str,
    received_at: &str,
) -> (ReproTestRunRecord, Vec<ReproTestResultRecord>, Vec<ImageTestArtifactRow>) {
    let run = ReproTestRunRecord {
        run_id: r.run_id.clone(),
        host: host.to_string(),
        environment: r.environment.name.clone(),
        environment_kind: r.environment.kind,
        started_at: normalized(&r.started_at),
        finished_at: normalized(&r.finished_at),
        received_at: received_at.to_string(),
        counts: counts(r),
        report_sha256: report_digest(r),
    };
    let results = r
        .results
        .iter()
        .enumerate()
        .map(|(ord, res)| ReproTestResultRecord {
            run_id: r.run_id.clone(),
            ord: ord as u32,
            result: res.clone(),
        })
        .collect();
    let artifacts = r
        .artifacts
        .iter()
        .map(|a| ImageTestArtifactRow {
            run_id: r.run_id.clone(),
            name: a.name.clone(),
            sha256: a.sha256.clone(),
            size: a.size,
            media_type: a.media_type.clone(),
        })
        .collect();
    (run, results, artifacts)
}

pub fn summary(rec: &ReproTestRunRecord, complete: bool) -> ReproTestRunSummary {
    ReproTestRunSummary {
        run_id: rec.run_id.clone(),
        host: rec.host.clone(),
        environment: rec.environment.clone(),
        environment_kind: rec.environment_kind,
        started_at: rec.started_at.clone(),
        finished_at: rec.finished_at.clone(),
        received_at: rec.received_at.clone(),
        counts: rec.counts,
        complete,
    }
}

/// Where a published record's blob would sit in one repo.
fn record_path(repo_root: &Path, record: &str) -> Option<PathBuf> {
    repo_layout::provenance_path(repo_root, record).ok()
}

/// The first repo root holding the record blob, if any does.
pub fn find_record(repo_roots: &[PathBuf], record: &str) -> Option<PathBuf> {
    repo_roots
        .iter()
        .filter_map(|root| record_path(root, record))
        .find(|p| p.is_file())
}

/// The result must name a record a repo here publishes, and that record's
/// recipe. The blob is content-addressed, so its path already binds it to
/// the sha; reading `[recipe]` binds the name shown beside it.
pub fn check_published(
    repo_roots: &[PathBuf],
    record: &str,
    name: &str,
    version: &str,
    release: u32,
) -> Result<(), String> {
    let who = format!("{name} {version}-{release} ({})", &record[..12.min(record.len())]);
    let Some(path) = find_record(repo_roots, record) else {
        return Err(format!("{who}: no repo on this host publishes provenance record {record}"));
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{who}: reading {}: {e}", path.display()))?;
    let parsed = pkg_format::provenance::parse_record(&text)
        .map_err(|e| format!("{who}: record {} does not parse: {e}", path.display()))?;
    let r = &parsed.recipe;
    if r.name != name || r.version != version || r.release != release {
        return Err(format!(
            "{who}: record {record} is the build of {} {}-{}",
            r.name, r.version, r.release
        ));
    }
    Ok(())
}

/// Records no repo root publishes any more, from `records`. With no root on
/// disk at all nothing is reported: a missing mount must not read as every
/// build having been retired.
pub fn unpublished(repo_roots: &[PathBuf], records: &[String]) -> Vec<String> {
    if !repo_roots.iter().any(|r| r.is_dir()) {
        return Vec::new();
    }
    records
        .iter()
        .filter(|r| find_record(repo_roots, r).is_none())
        .cloned()
        .collect()
}

/// Drop the results of every build no repo publishes any more, and the blobs
/// only they cited. Returns how many records were forgotten.
pub fn reap(
    store: &dyn crate::state::StateStore,
    repo_roots: &[PathBuf],
    blobs: &crate::image_tests::BlobStore,
) -> Result<usize, crate::Error> {
    let gone = unpublished(repo_roots, &store.repro_test_records()?);
    if gone.is_empty() {
        return Ok(0);
    }
    for sha in store.forget_repro_test_records(&gone)? {
        blobs.remove(&sha).map_err(|e| crate::Error::State {
            message: format!("remove repro-test blob {sha}: {e}"),
        })?;
    }
    Ok(gone.len())
}

/// One headline per build, newest result first. Each `(host, environment)`
/// pair is represented by its newest result; older ones are history.
pub fn build_summaries(results: &[ReproTestBuildResult]) -> Vec<ReproTestBuildSummary> {
    let mut by_record: BTreeMap<&str, Vec<&ReproTestBuildResult>> = BTreeMap::new();
    for r in results {
        by_record.entry(r.result.record.as_str()).or_default().push(r);
    }
    let mut out: Vec<ReproTestBuildSummary> = by_record
        .into_values()
        .map(|rs| {
            let newest = rs
                .iter()
                .max_by(|a, b| order_key(a).cmp(&order_key(b)))
                .copied()
                .unwrap_or(rs[0]);
            let mut pairs: BTreeMap<(String, String), &ReproTestBuildResult> = BTreeMap::new();
            for r in &rs {
                let key = (r.host.clone(), r.environment.clone());
                let newer = pairs
                    .get(&key)
                    .is_none_or(|cur| order_key(r) > order_key(cur));
                if newer {
                    pairs.insert(key, r);
                }
            }
            ReproTestBuildSummary {
                record: newest.result.record.clone(),
                name: newest.result.name.clone(),
                version: newest.result.version.clone(),
                release: newest.result.release,
                arch: newest.result.arch.clone(),
                pairs: pairs
                    .into_values()
                    .map(|r| ReproTestPairVerdict {
                        host: r.host.clone(),
                        environment: r.environment.clone(),
                        verdict: r.result.verdict,
                        run_id: r.run_id.clone(),
                        finished_at: r.finished_at.clone(),
                    })
                    .collect(),
                latest_result_at: newest.finished_at.clone(),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.latest_result_at
            .cmp(&a.latest_result_at)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn order_key(r: &ReproTestBuildResult) -> (&str, &str) {
    (r.finished_at.as_str(), r.run_id.as_str())
}

pub fn overall(builds: &[ReproTestBuildSummary], latest_report_at: String) -> ReproTestSummary {
    let mut counts = ReproTestCounts::default();
    let mut hosts = BTreeSet::new();
    for b in builds {
        let verdicts: BTreeSet<&str> = b.pairs.iter().map(|p| verdict_token(p.verdict)).collect();
        for v in verdicts {
            if let Some(v) = parse_verdict(v) {
                bump(&mut counts, v);
            }
        }
        hosts.extend(b.pairs.iter().map(|p| p.host.as_str()));
    }
    ReproTestSummary {
        builds: builds.len() as u32,
        counts,
        hosts: hosts.len() as u32,
        latest_report_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobuilder_api::{
        ImageTestArtifact, ImageTestEnvironment, ImageTestEnvironmentKind, ImageTestTool,
        ReproTestOutputs, ReproTestResult,
    };

    const RUN: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E6";

    fn sha(fill: char) -> String {
        fill.to_string().repeat(64)
    }

    fn result(record: char, verdict: ReproTestVerdict) -> ReproTestResult {
        let reproduced = verdict == ReproTestVerdict::Reproduced;
        ReproTestResult {
            record: sha(record),
            name: format!("pkg{record}"),
            version: "1.0".into(),
            release: 2,
            arch: "x86_64".into(),
            buildroot_repo: "Buildroot-6.4".into(),
            verdict,
            duration_ms: 10,
            outputs: ReproTestOutputs {
                total: 3,
                matched: if reproduced { 3 } else { 2 },
                diverged: if reproduced { 0 } else { 1 },
                ..Default::default()
            },
            messages: Vec::new(),
            artifacts: if reproduced { Vec::new() } else { vec!["b.log".into()] },
        }
    }

    fn report() -> ReproTestReport {
        ReproTestReport {
            schema: REPRO_TEST_REPORT_SCHEMA,
            run_id: RUN.into(),
            started_at: "2026-10-06T10:00:00Z".into(),
            finished_at: "2026-10-06T10:41:12+00:00".into(),
            tool: ImageTestTool {
                name: "ur-test".into(),
                version: "0.1.0".into(),
                details: Default::default(),
            },
            environment: ImageTestEnvironment {
                name: "podman".into(),
                kind: ImageTestEnvironmentKind::Container,
                description: String::new(),
                profile: Default::default(),
            },
            sample: Default::default(),
            results: vec![
                result('a', ReproTestVerdict::Reproduced),
                result('b', ReproTestVerdict::Diverged),
            ],
            artifacts: vec![ImageTestArtifact {
                name: "b.log".into(),
                sha256: sha('c'),
                size: 3,
                media_type: "text/plain".into(),
            }],
        }
    }

    fn refused(r: &ReproTestReport) -> String {
        validate_report(r, RUN).expect_err("report should be refused")
    }

    #[test]
    fn a_well_formed_report_validates_and_counts() {
        let r = report();
        validate_report(&r, RUN).unwrap();
        let (run, results, artifacts) = records(&r, "lab", "2026-10-06T10:42:00Z");
        assert_eq!(run.finished_at, "2026-10-06T10:41:12Z");
        assert_eq!(run.counts, ReproTestCounts { reproduced: 1, diverged: 1, ..Default::default() });
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].ord, 1);
        assert_eq!(artifacts[0].name, "b.log");
    }

    #[test]
    fn identity_and_shape_are_enforced() {
        let mut r = report();
        r.schema = 2;
        assert!(refused(&r).contains("schema 2"));
        assert!(validate_report(&report(), "01K4ZQ3VZ8K6H3T1Y0B7C4D5E7")
            .unwrap_err()
            .contains("does not match the path"));

        let mut r = report();
        r.results.clear();
        assert!(refused(&r).contains("results is empty"));

        let mut r = report();
        r.results[1].record = sha('a');
        assert!(refused(&r).contains("twice"));

        let mut r = report();
        r.results[0].record = "A".repeat(64);
        assert!(refused(&r).contains("64 lowercase hex"));

        let mut r = report();
        r.results[1].artifacts = vec!["nope.log".into()];
        assert!(refused(&r).contains("does not declare"));

        let mut r = report();
        r.environment.name = "Bad Name".into();
        assert!(refused(&r).contains("environment.name"));
    }

    #[test]
    fn a_pass_must_be_a_whole_pass_with_no_evidence() {
        let mut r = report();
        r.results[0].outputs.unverified = 1;
        assert!(refused(&r).contains("is reproduced, but"));

        let mut r = report();
        r.results[0].outputs = ReproTestOutputs::default();
        assert!(refused(&r).contains("is reproduced, but"));

        let mut r = report();
        r.results[0].artifacts = vec!["b.log".into()];
        assert!(refused(&r).contains("a pass uploads none"));
    }

    #[test]
    fn verdict_tokens_round_trip() {
        for v in [
            ReproTestVerdict::Reproduced,
            ReproTestVerdict::Diverged,
            ReproTestVerdict::Incomplete,
            ReproTestVerdict::Error,
        ] {
            assert_eq!(parse_verdict(verdict_token(v)), Some(v));
        }
        assert_eq!(parse_verdict("pass"), None);
    }

    fn write_record(root: &Path, name: &str, version: &str, release: u32) -> String {
        let body = format!(
            "[buildroot]\nkind = \"buildroot-attestation\"\nschema = 7\nbuild_id = \"b\"\n\
             registry = \"base\"\nregistry_sha = \"\"\nbuildroot_repo = \"Buildroot-6.4\"\n\
             source_date_epoch = 1\npublished = 1\nenv_fingerprint = \"\"\nwinning_probe = \"make\"\n\n\
             [recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n\
             source_sha256 = \"\"\n"
        );
        let sha = hex::encode(Sha256::digest(body.as_bytes()));
        let p = repo_layout::provenance_path(root, &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        sha
    }

    #[test]
    fn a_result_must_name_a_published_record_and_its_recipe() {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("Base");
        let common = td.path().join("Common");
        std::fs::create_dir_all(&base).unwrap();
        let rec = write_record(&common, "cpio", "2.15", 6);
        let roots = vec![base, common];

        check_published(&roots, &rec, "cpio", "2.15", 6).unwrap();
        let e = check_published(&roots, &rec, "cpio", "2.15", 7).unwrap_err();
        assert!(e.contains("is the build of cpio 2.15-6"), "{e}");
        let e = check_published(&roots, &sha('d'), "cpio", "2.15", 6).unwrap_err();
        assert!(e.contains("no repo on this host publishes"), "{e}");
    }

    #[test]
    fn only_records_gone_from_every_repo_are_unpublished() {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("Base");
        let kept = write_record(&base, "cpio", "2.15", 6);
        let gone = sha('e');
        let roots = vec![base];
        assert_eq!(unpublished(&roots, &[kept, gone.clone()]), vec![gone.clone()]);
        // No root on disk: nothing is reported as retired.
        assert!(unpublished(&[td.path().join("unmounted")], &[gone]).is_empty());
    }

    #[test]
    fn reaping_forgets_retired_builds_and_their_blobs() {
        use crate::state::StateStore;
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("Base");
        let kept = write_record(&base, "cpio", "2.15", 6);
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let mut r = report();
        r.results[0].record = kept.clone();
        r.results[1].record = sha('f');
        let (run, results, artifacts) = records(&r, "lab", "t");
        store.insert_repro_test_run(&run, "{}", &results, &artifacts).unwrap();
        let blobs = crate::image_tests::BlobStore::new(&td.path().join("repro-results"));
        let blob = blobs.path(&sha('c'));
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, "log").unwrap();

        assert_eq!(reap(&store, std::slice::from_ref(&base), &blobs).unwrap(), 1);
        assert_eq!(store.repro_test_records().unwrap(), [kept]);
        assert!(blob.exists(), "the run keeps a result, so its artifacts stay");
        assert_eq!(reap(&store, &[base], &blobs).unwrap(), 0);
    }

    fn at(record: char, host: &str, finished: &str, run: &str, v: ReproTestVerdict) -> ReproTestBuildResult {
        ReproTestBuildResult {
            run_id: run.into(),
            host: host.into(),
            environment: "podman".into(),
            finished_at: finished.into(),
            result: result(record, v),
        }
    }

    #[test]
    fn a_pairs_newest_result_is_its_verdict() {
        let results = vec![
            at('a', "h1", "2026-10-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('a', "h1", "2026-10-02T00:00:00Z", "R2", ReproTestVerdict::Reproduced),
            at('a', "h2", "2026-10-01T00:00:00Z", "R3", ReproTestVerdict::Error),
            at('b', "h1", "2026-10-03T00:00:00Z", "R4", ReproTestVerdict::Diverged),
        ];
        let builds = build_summaries(&results);
        assert_eq!(builds[0].record, sha('b'));
        let a = &builds[1];
        assert_eq!(a.latest_result_at, "2026-10-02T00:00:00Z");
        assert_eq!(a.pairs.len(), 2);
        assert_eq!(a.pairs[0].verdict, ReproTestVerdict::Reproduced);
        assert_eq!(a.pairs[1].verdict, ReproTestVerdict::Error);

        let s = overall(&builds, "x".into());
        assert_eq!(s.builds, 2);
        assert_eq!(s.hosts, 2);
        assert_eq!(
            s.counts,
            ReproTestCounts { reproduced: 1, diverged: 1, incomplete: 0, error: 1 }
        );
    }
}
