//! Reproducibility test results: report validation, the record check against
//! the published repos, aggregation, retention, and what to rebuild next.
//! docs/design/repro-testing.md.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use autobuilder_api::{
    REPRO_TEST_REPORT_SCHEMA, ReproTestBuildSummary, ReproTestClearing, ReproTestSupersede,
    ReproTestCounts, ReproTestFinding,
    ReproTestPairVerdict, ReproTestReport, ReproTestRunSummary, ReproTestSummary,
    ReproTestVerdict,
};
use sha2::{Digest, Sha256};

use crate::image_tests::{
    MAX_MESSAGE_BYTES, MAX_MESSAGES_PER_CHECK, is_environment_name, is_sha256_hex, is_ulid,
    normalized, parse_time, validate_artifacts,
};
use crate::state::{ImageTestArtifactRow, ReproTestLine, ReproTestResultRecord, ReproTestRunRecord};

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

/// The rows one validated report becomes, leaving out the results naming a
/// record in `dropped`. `host` is the token's `sub`.
pub fn records(
    r: &ReproTestReport,
    host: &str,
    received_at: &str,
    dropped: &[String],
) -> (ReproTestRunRecord, Vec<ReproTestResultRecord>, Vec<ImageTestArtifactRow>) {
    let kept = |res: &&autobuilder_api::ReproTestResult| !dropped.contains(&res.record);
    let mut counts = ReproTestCounts::default();
    for res in r.results.iter().filter(kept) {
        bump(&mut counts, res.verdict);
    }
    let run = ReproTestRunRecord {
        run_id: r.run_id.clone(),
        host: host.to_string(),
        environment: r.environment.name.clone(),
        environment_kind: r.environment.kind,
        started_at: normalized(&r.started_at),
        finished_at: normalized(&r.finished_at),
        received_at: received_at.to_string(),
        counts,
        report_sha256: report_digest(r),
    };
    let results = r
        .results
        .iter()
        .enumerate()
        .filter(|(_, res)| kept(res))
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

/// One record's results, newest received first. "Newest" is by the
/// dispatcher's receipt, never by a test host's clock: one host running
/// ahead would otherwise outrank every later result.
struct RecordResults<'a> {
    lines: Vec<&'a ReproTestLine>,
}

fn order_key(l: &ReproTestLine) -> (&str, &str) {
    (l.received_at.as_str(), l.run_id.as_str())
}

fn passed(l: &ReproTestLine) -> bool {
    l.verdict == ReproTestVerdict::Reproduced
}

impl<'a> RecordResults<'a> {
    fn newest(&self) -> &'a ReproTestLine {
        self.lines[0]
    }

    /// Each `(host, environment)` pair's newest line, the pair's verdict.
    fn pairs(&self) -> BTreeMap<(&'a str, &'a str), &'a ReproTestLine> {
        let mut out = BTreeMap::new();
        for &l in &self.lines {
            out.entry((l.host.as_str(), l.environment.as_str())).or_insert(l);
        }
        out
    }

    /// Every line, from any pair, since the earliest failure of a failing
    /// pair's current run of failures; 0 when no pair is failing. Passes
    /// elsewhere do not reset it, so a pair only one host can clear backs
    /// off instead of being retried at the first delay for good.
    fn failing_streak(&self) -> u32 {
        let mut open: HashSet<(&str, &str)> = self
            .pairs()
            .into_iter()
            .filter(|(_, l)| !passed(l))
            .map(|(k, _)| k)
            .collect();
        let mut streak = 0;
        for (i, l) in self.lines.iter().enumerate() {
            let key = (l.host.as_str(), l.environment.as_str());
            if !open.contains(&key) {
                continue;
            }
            if passed(l) {
                open.remove(&key);
            } else {
                streak = i + 1;
            }
        }
        streak as u32
    }
}

fn group(lines: &[ReproTestLine]) -> BTreeMap<&str, RecordResults<'_>> {
    let mut out: BTreeMap<&str, RecordResults<'_>> = BTreeMap::new();
    for l in lines {
        out.entry(l.record.as_str())
            .or_insert_with(|| RecordResults { lines: Vec::new() })
            .lines
            .push(l);
    }
    for r in out.values_mut() {
        r.lines.sort_by(|a, b| order_key(b).cmp(&order_key(a)));
    }
    out
}

/// One headline per build, newest result first. Each `(host, environment)`
/// pair is represented by its newest result; older ones are history.
pub fn build_summaries(lines: &[ReproTestLine]) -> Vec<ReproTestBuildSummary> {
    let mut out: Vec<(&ReproTestLine, ReproTestBuildSummary)> = group(lines)
        .into_values()
        .map(|rs| {
            let newest = rs.newest();
            let (version, release, arch) = rs
                .lines
                .iter()
                .find_map(|l| l.shown.clone())
                .unwrap_or_default();
            let summary = ReproTestBuildSummary {
                record: newest.record.clone(),
                name: newest.name.clone(),
                version,
                release,
                arch,
                pairs: rs
                    .pairs()
                    .into_values()
                    .map(|l| ReproTestPairVerdict {
                        host: l.host.clone(),
                        environment: l.environment.clone(),
                        verdict: l.verdict,
                        run_id: l.run_id.clone(),
                        finished_at: l.finished_at.clone(),
                    })
                    .collect(),
                latest_result_at: newest.finished_at.clone(),
            };
            (newest, summary)
        })
        .collect();
    out.sort_by(|(a, x), (b, y)| order_key(b).cmp(&order_key(a)).then_with(|| x.name.cmp(&y.name)));
    out.into_iter().map(|(_, b)| b).collect()
}

/// The builds whose record is current. `None` -- realizing repos that pin
/// nothing readable -- keeps every build, so a missing mount hides nothing.
pub fn current_only(
    builds: Vec<ReproTestBuildSummary>,
    current: Option<&BTreeSet<String>>,
) -> Vec<ReproTestBuildSummary> {
    match current {
        Some(c) => builds.into_iter().filter(|b| c.contains(&b.record)).collect(),
        None => builds,
    }
}

/// A verdict that opens a finding; `error` is the host's, not the build's.
fn finds(v: ReproTestVerdict) -> bool {
    matches!(v, ReproTestVerdict::Diverged | ReproTestVerdict::Incomplete)
}

/// What one record's results add up to, for its finding.
struct Tally<'a> {
    rebuilds: u32,
    failures: u32,
    reproduced: u32,
    first_failure: Option<&'a ReproTestLine>,
    first_pass: Option<&'a ReproTestLine>,
    /// The first pass after the newest failure, when every failure is a
    /// harness miss.
    pass_after_misses: Option<&'a ReproTestLine>,
}

fn tally<'a>(rs: &RecordResults<'a>) -> Tally<'a> {
    // `lines` is newest first, so the last match is the first received.
    Tally {
        rebuilds: rs.lines.len() as u32,
        failures: rs.lines.iter().filter(|l| finds(l.verdict)).count() as u32,
        reproduced: rs.lines.iter().filter(|l| passed(l)).count() as u32,
        first_failure: rs.lines.iter().rev().find(|l| finds(l.verdict)).copied(),
        first_pass: rs.lines.iter().rev().find(|l| passed(l)).copied(),
        pass_after_misses: if rs.lines.iter().filter(|l| finds(l.verdict)).all(|l| l.harness_miss) {
            rs.lines.iter().take_while(|l| !finds(l.verdict)).filter(|l| passed(l)).last().copied()
        } else {
            None
        },
    }
}

/// What realizing repos pin now: the records, and the package names.
pub struct Pinned {
    pub records: BTreeSet<String>,
    pub names: BTreeSet<String>,
}

/// The findings that `lines` open or change, given the `known` ones: new
/// findings, grown counts, and clearings. `None` pins clear nothing; a
/// removal from pins clears at `now`. docs/design/repro-testing.md, "Findings".
pub fn refresh_findings(
    known: &[ReproTestFinding],
    lines: &[ReproTestLine],
    pinned: Option<&Pinned>,
    now: &str,
) -> Vec<ReproTestFinding> {
    let current = pinned.map(|p| &p.records);
    let groups = group(lines);
    let tallies: BTreeMap<&str, Tally<'_>> = groups.iter().map(|(r, rs)| (*r, tally(rs))).collect();
    let builds = build_summaries(lines);
    let by_record: BTreeMap<&str, &ReproTestBuildSummary> =
        builds.iter().map(|b| (b.record.as_str(), b)).collect();

    let mut findings: BTreeMap<String, ReproTestFinding> =
        known.iter().map(|f| (f.record.clone(), f.clone())).collect();
    for (record, t) in &tallies {
        let (Some(first), Some(b)) = (t.first_failure, by_record.get(record)) else {
            continue;
        };
        findings.entry(record.to_string()).or_insert_with(|| ReproTestFinding {
            record: b.record.clone(),
            name: b.name.clone(),
            version: b.version.clone(),
            release: b.release,
            arch: b.arch.clone(),
            verdict: first.verdict,
            found_at: first.received_at.clone(),
            found_run_id: first.run_id.clone(),
            rebuilds: 0,
            failures: 0,
            cleared: None,
        });
    }

    // Per package, the current builds that could clear a finding, or none
    // while any current build of it has a failing pair.
    let mut clearers: BTreeMap<&str, Option<Vec<&ReproTestBuildSummary>>> = BTreeMap::new();
    if let Some(c) = current {
        for b in builds.iter().filter(|b| c.contains(&b.record)) {
            let slot = clearers.entry(b.name.as_str()).or_insert_with(|| Some(Vec::new()));
            if b.pairs.iter().any(|p| finds(p.verdict)) {
                *slot = None;
            } else if let Some(v) = slot
                && b.pairs.iter().any(|p| p.verdict == ReproTestVerdict::Reproduced)
            {
                v.push(b);
            }
        }
    }

    let mut out = Vec::new();
    for (record, before) in findings {
        let mut f = before.clone();
        if let Some(t) = tallies.get(record.as_str()) {
            f.rebuilds = f.rebuilds.max(t.rebuilds);
            f.failures = f.failures.max(t.failures);
        }
        let superseded = current.is_some_and(|c| !c.contains(&f.record));
        if f.cleared.is_none() && superseded {
            let first_pass = clearers
                .get(f.name.as_str())
                .and_then(|c| c.as_ref())
                .into_iter()
                .flatten()
                .filter(|b| b.record != f.record)
                .filter_map(|b| Some((*b, tallies.get(b.record.as_str())?.first_pass?)))
                .min_by(|(_, x), (_, y)| order_key(x).cmp(&order_key(y)));
            if let Some((b, pass)) = first_pass {
                f.cleared = Some(ReproTestClearing {
                    at: pass.received_at.clone().max(f.found_at.clone()),
                    superseded_by: Some(ReproTestSupersede {
                        record: b.record.clone(),
                        version: b.version.clone(),
                        release: b.release,
                        run_id: pass.run_id.clone(),
                        rebuilds: 0,
                        reproduced: 0,
                    }),
                });
            } else if pinned.is_some_and(|p| !p.names.contains(&f.name)) {
                f.cleared = Some(ReproTestClearing {
                    at: now.to_string().max(f.found_at.clone()),
                    superseded_by: None,
                });
            }
        }
        if f.cleared.is_none()
            && let Some(b) = by_record.get(record.as_str())
            && clearers
                .get(f.name.as_str())
                .and_then(|c| c.as_ref())
                .is_some_and(|c| c.iter().any(|x| x.record == f.record))
            && let Some(pass) = tallies.get(record.as_str()).and_then(|t| t.pass_after_misses)
        {
            f.cleared = Some(ReproTestClearing {
                at: pass.received_at.clone().max(f.found_at.clone()),
                superseded_by: Some(ReproTestSupersede {
                    record: b.record.clone(),
                    version: b.version.clone(),
                    release: b.release,
                    run_id: pass.run_id.clone(),
                    rebuilds: 0,
                    reproduced: 0,
                }),
            });
        }
        if let Some(c) = f.cleared.as_mut().and_then(|c| c.superseded_by.as_mut())
            && let Some(t) = tallies.get(c.record.as_str())
        {
            c.rebuilds = c.rebuilds.max(t.rebuilds);
            c.reproduced = c.reproduced.max(t.reproduced);
        }
        if before != f || !known.iter().any(|k| k.record == f.record) {
            out.push(f);
        }
    }
    out
}

/// Open findings newest found first, then cleared ones newest cleared first.
pub fn order_findings(findings: &mut [ReproTestFinding]) {
    findings.sort_by(|a, b| {
        let key = |f: &ReproTestFinding| (f.cleared.is_some(), f.cleared.as_ref().map(|c| c.at.clone()));
        key(a)
            .0
            .cmp(&key(b).0)
            .then_with(|| key(b).1.cmp(&key(a).1))
            .then_with(|| b.found_at.cmp(&a.found_at))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.record.cmp(&b.record))
    });
}

/// What realizing repos pin now, or `None` when they pin nothing readable
/// -- see [`current_only`].
pub fn pinned(store: &dyn crate::state::StateStore, realizing_roots: &[PathBuf]) -> Option<Pinned> {
    if !realizing_roots.iter().any(|r| r.is_dir()) {
        return None;
    }
    let universe = cached_universe(store, realizing_roots);
    (!universe.is_empty()).then(|| Pinned {
        names: universe.iter().map(|b| b.name.clone()).collect(),
        records: universe.into_iter().map(|b| b.record).collect(),
    })
}

/// The records realizing repos pin now; see [`pinned`].
pub fn current_records(
    store: &dyn crate::state::StateStore,
    realizing_roots: &[PathBuf],
) -> Option<BTreeSet<String>> {
    pinned(store, realizing_roots).map(|p| p.records)
}

/// Bring the stored findings up to date with every result; returns how
/// many rows changed.
pub fn refresh(
    store: &dyn crate::state::StateStore,
    realizing_roots: &[PathBuf],
) -> Result<usize, crate::Error> {
    let pinned = pinned(store, realizing_roots);
    let changed = refresh_findings(
        &store.repro_test_findings()?,
        &store.repro_test_lines()?,
        pinned.as_ref(),
        &crate::image_tests::utc_now(),
    );
    store.put_repro_test_findings(&changed)?;
    Ok(changed.len())
}

pub fn overall(builds: &[ReproTestBuildSummary], latest_report_at: String) -> ReproTestSummary {
    let mut counts = ReproTestCounts::default();
    let mut hosts = BTreeSet::new();
    for b in builds {
        let verdicts: HashSet<ReproTestVerdict> = b.pairs.iter().map(|p| p.verdict).collect();
        for v in verdicts {
            bump(&mut counts, v);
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

/// A build a stage repo pins now, named by its provenance record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    /// The farm job that built it, from the record stub.
    pub build_id: String,
    /// That job's wall time, while its row survives.
    pub cost_secs: Option<u64>,
}

/// Every build the roots pin, once per record. A name pinned in two repos
/// at one build is one build; at two builds, two.
pub fn published_builds(repo_roots: &[PathBuf]) -> Vec<Published> {
    let mut out: BTreeMap<String, Published> = BTreeMap::new();
    for root in repo_roots {
        for (name, (version, release)) in crate::pin_reconcile::observed_pins(root) {
            if let Some(b) = pinned_build(root, &name, &version, release) {
                out.entry(b.record.clone()).or_insert(b);
            }
        }
    }
    out.into_values().collect()
}

/// The record stub of one pinned build: any subpkg's will do, since every
/// output of a build shares one record. `bin` and an arch-specific one
/// first, so the arch shown is the build's own rather than `noarch`.
fn pinned_build(root: &Path, name: &str, version: &str, release: u32) -> Option<Published> {
    let pkg_dir = root.join("pkgs").join(name);
    let mut subpkgs = dir_names(&pkg_dir);
    subpkgs.sort_by_key(|s| (s != "bin", s.clone()));
    for sub in subpkgs {
        let rel_dir = pkg_dir.join(&sub).join(version).join(release.to_string());
        let mut arches = dir_names(&rel_dir);
        arches.sort_by_key(|a| (a == "noarch", a.clone()));
        for arch in arches {
            let Ok(text) = std::fs::read_to_string(rel_dir.join(&arch).join("provenance.toml")) else {
                continue;
            };
            let Ok(stub) = pkg_format::provenance::parse_stub(&text) else {
                continue;
            };
            let Some(record) = stub.provenance.record_sha().filter(|r| is_sha256_hex(r)) else {
                continue;
            };
            return Some(Published {
                record: record.to_string(),
                name: name.to_string(),
                version: version.to_string(),
                release,
                arch,
                build_id: stub.provenance.build_id.clone(),
                cost_secs: None,
            });
        }
    }
    None
}

fn dir_names(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

/// Cost each build by the farm job that built it.
pub fn cost(store: &dyn crate::state::StateStore, builds: &mut [Published]) {
    for b in builds {
        b.cost_secs = store
            .get_job(&autobuilder_api::JobId(b.build_id.clone()))
            .ok()
            .flatten()
            .and_then(|j| j.duration_s);
    }
}

/// Walking every pinned name's stub is a few thousand small reads; a test
/// host asks once per run, so the answer is reused for this long.
const UNIVERSE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

type Universe = (std::time::Instant, Vec<PathBuf>, Vec<Published>);

static UNIVERSE: std::sync::Mutex<Option<Universe>> = std::sync::Mutex::new(None);

/// [`published_builds`], costed, reused for [`UNIVERSE_TTL`] per set of roots.
/// A pin moved within the TTL is not seen until it lapses.
pub fn cached_universe(store: &dyn crate::state::StateStore, repo_roots: &[PathBuf]) -> Vec<Published> {
    universe_in(&UNIVERSE, UNIVERSE_TTL, &std::time::Instant::now, store, repo_roots)
}

fn universe_in(
    cache: &std::sync::Mutex<Option<Universe>>,
    ttl: std::time::Duration,
    now: &dyn Fn() -> std::time::Instant,
    store: &dyn crate::state::StateStore,
    repo_roots: &[PathBuf],
) -> Vec<Published> {
    let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, roots, builds)) = slot.as_ref()
        && roots == repo_roots
        && now().saturating_duration_since(*at) < ttl
    {
        return builds.clone();
    }
    let mut builds = published_builds(repo_roots);
    cost(store, &mut builds);
    *slot = Some((now(), repo_roots.to_vec(), builds.clone()));
    builds
}

/// The `[repro_tests]` policy as the picker reads it.
#[derive(Debug, Clone)]
pub struct NextPolicy {
    pub retest_after_secs: u64,
    pub retest_max_secs: u64,
    pub retest_share: f64,
    pub max_build_secs: u64,
    pub exclude: Vec<String>,
}

impl NextPolicy {
    pub fn from_config(c: &crate::config::ReproTestsConfig) -> NextPolicy {
        NextPolicy {
            retest_after_secs: c.retest_after_secs,
            retest_max_secs: c.retest_max_secs,
            retest_share: c.retest_share.get(),
            max_build_secs: c.max_build_secs,
            exclude: c.exclude.clone(),
        }
    }
}

/// What the results say about one record.
struct History {
    /// When the dispatcher received the newest result.
    newest_at: i64,
    failing_streak: u32,
    /// Some pair's newest result is not `reproduced`.
    any_pair_failing: bool,
    /// This host's own pair is one of the failing ones.
    failing_here: bool,
    tried_here: bool,
}

fn histories<'a>(lines: &'a [ReproTestLine], host: &str) -> BTreeMap<&'a str, History> {
    group(lines)
        .into_iter()
        .map(|(record, rs)| {
            let h = History {
                newest_at: crate::compose_converge::parse_rfc3339_epoch(&rs.newest().received_at)
                    .unwrap_or(0),
                failing_streak: rs.failing_streak(),
                any_pair_failing: rs.pairs().values().any(|l| !passed(l)),
                failing_here: rs.pairs().iter().any(|((h, _), l)| *h == host && !passed(l)),
                tried_here: rs.lines.iter().any(|l| l.host == host),
            };
            (record, h)
        })
        .collect()
}

/// The doubling retest delay after `streak` non-reproduced results.
fn retest_delay(p: &NextPolicy, streak: u32) -> u64 {
    let doublings = streak.saturating_sub(1).min(63);
    p.retest_after_secs
        .saturating_mul(1u64 << doublings)
        .min(p.retest_max_secs)
}

fn median(mut known: Vec<u64>) -> u64 {
    if known.is_empty() {
        return 0;
    }
    known.sort_unstable();
    let mid = known.len() / 2;
    if known.len() % 2 == 1 {
        known[mid]
    } else {
        (known[mid - 1] + known[mid]) / 2
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// splitmix64: enough to spread hosts over the untested builds, and seedable
/// so the order is testable.
fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed;
    for i in (1..items.len()).rev() {
        let j = (splitmix64(&mut state) % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

/// One `next` request: who asks, when, for how many, under what ceiling.
#[derive(Debug, Clone, Copy)]
pub struct NextAsk<'a> {
    pub host: &'a str,
    pub now: i64,
    pub count: usize,
    pub max_build_secs: u64,
    /// Orders the untested builds.
    pub seed: u64,
}

/// What `next` answers. docs/design/repro-testing.md, "How builds are
/// picked" and "What a rebuild costs".
pub fn pick_next(
    universe: &[Published],
    results: &[ReproTestLine],
    ask: &NextAsk,
    policy: &NextPolicy,
) -> Vec<autobuilder_api::ReproTestNextBuild> {
    use autobuilder_api::ReproTestNextReason as Reason;
    let NextAsk { host, now, count, max_build_secs, seed } = *ask;

    let fallback = median(universe.iter().filter_map(|b| b.cost_secs).collect());
    let ceiling = max_build_secs.min(policy.max_build_secs);
    let history = histories(results, host);

    let mut retest: Vec<((bool, bool), i64, &Published, u64)> = Vec::new();
    let mut untested: Vec<(&Published, u64)> = Vec::new();
    let mut recheck: Vec<(i64, &Published, u64)> = Vec::new();
    for b in universe {
        if policy.exclude.iter().any(|n| n == &b.name) {
            continue;
        }
        let est = b.cost_secs.unwrap_or(fallback);
        if est > ceiling {
            continue;
        }
        let age = |h: &History| now.saturating_sub(h.newest_at).max(0) as u64;
        match history.get(b.record.as_str()) {
            None => untested.push((b, est)),
            Some(h) if h.any_pair_failing => {
                if age(h) >= retest_delay(policy, h.failing_streak.max(1)) {
                    retest.push(((!h.failing_here, h.tried_here), h.newest_at, b, est));
                }
            }
            Some(h) => recheck.push((h.newest_at, b, est)),
        }
    }

    retest.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
    shuffle(&mut untested, seed);
    recheck.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));

    let retest_cap = (count as f64 * policy.retest_share).ceil() as usize;
    let as_next = |b: &Published, reason: Reason, est: u64| autobuilder_api::ReproTestNextBuild {
        record: b.record.clone(),
        name: b.name.clone(),
        version: b.version.clone(),
        release: b.release,
        arch: b.arch.clone(),
        reason,
        estimated_secs: est,
    };
    let mut out: Vec<autobuilder_api::ReproTestNextBuild> = retest
        .iter()
        .take(retest_cap.min(count))
        .map(|(_, _, b, est)| as_next(b, Reason::Retest, *est))
        .collect();
    out.extend(
        untested
            .iter()
            .take(count - out.len())
            .map(|(b, est)| as_next(b, Reason::Untested, *est)),
    );
    let left = count - out.len();
    out.extend(
        recheck
            .iter()
            .take(left)
            .map(|(_, b, est)| as_next(b, Reason::Recheck, *est)),
    );
    out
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
        let (run, results, artifacts) = records(&r, "lab", "2026-10-06T10:42:00Z", &[]);
        assert_eq!(run.finished_at, "2026-10-06T10:41:12Z");
        assert_eq!(run.counts, ReproTestCounts { reproduced: 1, diverged: 1, ..Default::default() });
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].ord, 1);
        assert_eq!(artifacts[0].name, "b.log");
        let (run, results, _) = records(&r, "lab", "t", &[r.results[1].record.clone()]);
        assert_eq!(run.counts, ReproTestCounts { reproduced: 1, ..Default::default() });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].ord, 0);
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
    fn the_results_root_sits_beside_the_state_dir() {
        assert_eq!(
            results_root_beside_state(Path::new("/var/lib/dispatcher/state")),
            Path::new("/var/lib/dispatcher/repro-results")
        );
        assert_eq!(results_root_beside_state(Path::new("/")), Path::new("/repro-results"));
    }

    #[test]
    fn times_tool_and_identity_fields_are_each_checked() {
        let mut r = report();
        r.finished_at = r.started_at.clone();
        validate_report(&r, RUN).unwrap();
        r.finished_at = "2026-10-06T09:59:59Z".into();
        assert!(refused(&r).contains("before started_at"));

        let mut r = report();
        r.tool.name.clear();
        assert!(refused(&r).contains("tool.name"));
        let mut r = report();
        r.tool.version.clear();
        assert!(refused(&r).contains("tool.name"));

        let mut r = report();
        r.results[1].name.clear();
        assert!(refused(&r).contains("name and version are required"));
        let mut r = report();
        r.results[1].version.clear();
        assert!(refused(&r).contains("name and version are required"));
    }

    #[test]
    fn result_and_message_limits_are_inclusive() {
        let mut r = report();
        let fail = result('b', ReproTestVerdict::Diverged);
        r.results = (0..MAX_RESULTS)
            .map(|i| ReproTestResult { record: format!("{i:064x}"), ..fail.clone() })
            .collect();
        validate_report(&r, RUN).unwrap();
        r.results.push(ReproTestResult { record: sha('f'), ..fail.clone() });
        assert!(refused(&r).contains("exceeds the limit of"));

        let mut r = report();
        r.results[1].messages = vec!["m".into(); MAX_MESSAGES_PER_CHECK];
        validate_report(&r, RUN).unwrap();
        r.results[1].messages.push("m".into());
        assert!(refused(&r).contains("messages exceeds"));

        let mut r = report();
        r.results[1].messages = vec!["x".repeat(MAX_MESSAGE_BYTES)];
        validate_report(&r, RUN).unwrap();
        r.results[1].messages = vec!["ok".into(), "x".repeat(MAX_MESSAGE_BYTES + 1)];
        assert!(refused(&r).contains("a message of"));
    }

    #[test]
    fn a_pass_with_any_bad_output_is_refused() {
        let mut r = report();
        r.results[0].outputs.diverged = 1;
        r.results[0].outputs.missing = 1;
        assert!(refused(&r).contains("is reproduced, but"));
        let mut r = report();
        r.results[0].outputs.diverged = 1;
        r.results[0].outputs.extra = 1;
        assert!(refused(&r).contains("is reproduced, but"));
        for set in [|o: &mut ReproTestOutputs| o.missing = 1, |o: &mut ReproTestOutputs| o.extra = 1] {
            let mut r = report();
            set(&mut r.results[0].outputs);
            assert!(refused(&r).contains("is reproduced, but"));
        }
    }

    #[test]
    fn every_verdict_is_counted() {
        let mut r = report();
        r.results.push(result('d', ReproTestVerdict::Incomplete));
        r.results.push(result('e', ReproTestVerdict::Error));
        let (run, _, _) = records(&r, "lab", "t", &[]);
        assert_eq!(run.counts, ReproTestCounts { reproduced: 1, diverged: 1, incomplete: 1, error: 1 });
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
        assert!(check_published(&roots, &rec, "cpio", "2.16", 6).is_err());
        assert!(check_published(&roots, &rec, "pax", "2.15", 6).is_err());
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
        let (run, results, artifacts) = records(&r, "lab", "t", &[]);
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

    fn at(record: char, host: &str, finished: &str, run: &str, v: ReproTestVerdict) -> ReproTestLine {
        ReproTestLine {
            record: sha(record),
            name: format!("pkg{record}"),
            verdict: v,
            run_id: run.into(),
            host: host.into(),
            environment: "podman".into(),
            finished_at: finished.into(),
            received_at: finished.into(),
            shown: Some(("1.0".into(), 2, "x86_64".into())),
            harness_miss: false,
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

    fn of(name: &str, release: u32, mut r: ReproTestLine) -> ReproTestLine {
        r.name = name.into();
        r.shown = Some(("1.0".into(), release, "x86_64".into()));
        r
    }

    fn current_set(rs: &[char]) -> BTreeSet<String> {
        rs.iter().map(|&r| sha(r)).collect()
    }

    #[test]
    fn only_current_builds_count_and_no_realizing_root_keeps_all() {
        let builds = build_summaries(&[
            at('a', "h1", "2026-10-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('b', "h1", "2026-10-02T00:00:00Z", "R2", ReproTestVerdict::Reproduced),
        ]);
        let kept = current_only(builds.clone(), Some(&current_set(&['b'])));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].record, sha('b'));
        assert_eq!(current_only(builds, None).len(), 2);
    }

    const NOW: &str = "2026-10-30T00:00:00Z";

    fn pin(records: &[char], names: &[&str]) -> Pinned {
        Pinned {
            records: current_set(records),
            names: names.iter().map(|n| n.to_string()).collect(),
        }
    }

    fn jq(release: u32, record: char, host: &str, when: &str, run: &str, v: ReproTestVerdict) -> ReproTestLine {
        of("jq", release, at(record, host, when, run, v))
    }

    /// Apply `refresh_findings` the way the store does: changed rows replace
    /// their stored ones.
    fn settle(known: &mut Vec<ReproTestFinding>, lines: &[ReproTestLine], pinned: Option<&Pinned>) {
        for f in refresh_findings(known, lines, pinned, NOW) {
            known.retain(|k| k.record != f.record);
            known.push(f);
        }
        order_findings(known);
    }

    use ReproTestVerdict::{Diverged, Error as Errored, Incomplete, Reproduced};

    #[test]
    fn a_divergence_opens_a_finding_and_an_error_does_not() {
        let lines = [
            jq(1, 'a', "h1", "2026-10-02T00:00:00Z", "R2", Diverged),
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Reproduced),
            jq(1, 'a', "h2", "2026-10-03T00:00:00Z", "R3", Diverged),
            of("sed", 1, at('b', "h1", "2026-10-01T00:00:00Z", "R1", Errored)),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['a', 'b'], &["jq", "sed"])));
        assert_eq!(known.len(), 1);
        let f = &known[0];
        assert_eq!((f.name.as_str(), f.release, f.verdict), ("jq", 1, Diverged));
        assert_eq!((f.found_at.as_str(), f.found_run_id.as_str()), ("2026-10-02T00:00:00Z", "R2"));
        assert_eq!((f.rebuilds, f.failures), (3, 2));
        assert!(f.cleared.is_none());
        assert!(refresh_findings(&known, &lines, Some(&pin(&['a'], &["jq"])), NOW).is_empty(), "nothing changed");
    }

    #[test]
    fn a_pass_of_the_failing_build_itself_never_clears() {
        let lines = [
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged),
            jq(1, 'a', "h1", "2026-10-02T00:00:00Z", "R2", Reproduced),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['a'], &["jq"])));
        settle(&mut known, &lines, Some(&pin(&['b'], &["jq"])));
        assert!(known[0].cleared.is_none(), "still the current build, or nothing replaced it");
    }

    fn missed(l: ReproTestLine) -> ReproTestLine {
        ReproTestLine { harness_miss: true, ..l }
    }

    #[test]
    fn a_harness_miss_clears_on_the_next_pass_of_its_own_build() {
        let mut lines = vec![
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Reproduced),
            missed(jq(1, 'a', "h1", "2026-10-02T00:00:00Z", "R2", Diverged)),
            missed(jq(1, 'a', "h2", "2026-10-03T00:00:00Z", "R3", Diverged)),
            jq(1, 'a', "h1", "2026-10-04T00:00:00Z", "R4", Reproduced),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['a'], &["jq"])));
        assert!(known[0].cleared.is_none(), "h2's newest still diverges");

        lines.push(jq(1, 'a', "h2", "2026-10-05T00:00:00Z", "R5", Reproduced));
        lines.push(jq(1, 'a', "h2", "2026-10-06T00:00:00Z", "R6", Reproduced));
        settle(&mut known, &lines, Some(&pin(&['a'], &["jq"])));
        let c = known[0].cleared.clone().expect("cleared by its own pass");
        let by = c.superseded_by.unwrap();
        assert_eq!((by.record, by.run_id.as_str()), (sha('a'), "R4"), "the first pass after the newest miss");
        assert_eq!((c.at.as_str(), by.rebuilds, by.reproduced), ("2026-10-04T00:00:00Z", 6, 4));
    }

    #[test]
    fn one_real_divergence_keeps_a_harness_miss_open() {
        let lines = [
            missed(jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged)),
            jq(1, 'a', "h2", "2026-10-02T00:00:00Z", "R2", Diverged),
            jq(1, 'a', "h1", "2026-10-03T00:00:00Z", "R3", Reproduced),
            jq(1, 'a', "h2", "2026-10-04T00:00:00Z", "R4", Reproduced),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['a'], &["jq"])));
        assert!(known[0].cleared.is_none());
        settle(&mut known, &lines[..1], None);

        let only_misses = [lines[0].clone(), lines[2].clone()];
        let mut known = Vec::new();
        settle(&mut known, &only_misses, None);
        assert!(known[0].cleared.is_none(), "no readable pins clear nothing");
    }

    #[test]
    fn a_superseding_build_clears_once_and_rechecks_only_grow_its_counts() {
        let mut lines = vec![
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged),
            jq(2, 'b', "h2", "2026-10-03T00:00:00Z", "R3", Reproduced),
            jq(2, 'b', "h1", "2026-10-04T00:00:00Z", "R4", Errored),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['b'], &["jq"])));
        let c = known[0].cleared.clone().expect("cleared by release 2");
        let by = c.superseded_by.expect("a superseding build");
        assert_eq!((by.record, by.release, by.run_id.as_str()), (sha('b'), 2, "R3"));
        assert_eq!((c.at.as_str(), by.rebuilds, by.reproduced), ("2026-10-03T00:00:00Z", 2, 1));

        lines.push(jq(2, 'b', "h1", "2026-10-09T00:00:00Z", "R9", Reproduced));
        settle(&mut known, &lines, Some(&pin(&['b'], &["jq"])));
        let again = known[0].cleared.clone().unwrap();
        let by = again.superseded_by.unwrap();
        assert_eq!((again.at.as_str(), by.run_id.as_str()), ("2026-10-03T00:00:00Z", "R3"));
        assert_eq!((by.rebuilds, by.reproduced), (3, 2));

        // A later failure of the superseding build is its own finding.
        lines.push(jq(2, 'b', "h1", "2026-10-10T00:00:00Z", "R10", Diverged));
        settle(&mut known, &lines, Some(&pin(&['b'], &["jq"])));
        assert_eq!(known.len(), 2);
        assert_eq!(known[0].record, sha('b'), "open first");
        assert_eq!(known[1].cleared.as_ref().unwrap().superseded_by.as_ref().unwrap().run_id, "R3");
    }

    #[test]
    fn a_failing_or_untested_current_build_clears_nothing() {
        let old = jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Incomplete);
        let mut known = Vec::new();
        settle(&mut known, std::slice::from_ref(&old), Some(&pin(&['b'], &["jq"])));
        assert!(known[0].cleared.is_none(), "b has no result");

        let only_errors = [old.clone(), jq(2, 'b', "h1", "2026-10-02T00:00:00Z", "R2", Errored)];
        settle(&mut known, &only_errors, Some(&pin(&['b'], &["jq"])));
        assert!(known[0].cleared.is_none(), "an error is no reproduction");

        let other_repo_fails = [
            old.clone(),
            jq(2, 'b', "h1", "2026-10-02T00:00:00Z", "R2", Reproduced),
            jq(3, 'c', "h1", "2026-10-02T00:00:00Z", "R3", Diverged),
        ];
        settle(&mut known, &other_repo_fails, Some(&pin(&['b', 'c'], &["jq"])));
        assert!(known.iter().all(|f| f.cleared.is_none()));

        settle(&mut known, &other_repo_fails[..2], None);
        assert!(known.iter().all(|f| f.cleared.is_none()), "no readable pins clear nothing");
    }

    #[test]
    fn the_first_received_pass_clears_and_never_before_the_finding() {
        let lines = [
            received(jq(1, 'a', "h1", "2026-10-05T00:00:00Z", "R5", Diverged), "2026-10-05T00:00:00Z"),
            received(jq(2, 'b', "h1", "2026-10-09T00:00:00Z", "R2", Reproduced), "2026-10-02T00:00:00Z"),
            received(jq(2, 'c', "h1", "2026-10-01T00:00:00Z", "R3", Reproduced), "2026-10-03T00:00:00Z"),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['b', 'c'], &["jq"])));
        let c = known[0].cleared.as_ref().unwrap();
        assert_eq!(c.superseded_by.as_ref().unwrap().record, sha('b'), "received first, though finished last");
        assert_eq!(c.at, "2026-10-05T00:00:00Z", "a pass from before the failure clears at the finding");
    }

    #[test]
    fn counts_survive_reaped_results_and_order_is_open_then_newest_cleared() {
        let lines = [
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged),
            jq(1, 'a', "h1", "2026-10-02T00:00:00Z", "R2", Diverged),
            jq(2, 'b', "h1", "2026-10-03T00:00:00Z", "R3", Reproduced),
            of("sed", 1, at('c', "h1", "2026-10-01T00:00:00Z", "R1", Diverged)),
            of("sed", 2, at('d', "h1", "2026-10-06T00:00:00Z", "R6", Reproduced)),
            of("cpio", 1, at('e', "h1", "2026-10-04T00:00:00Z", "R4", Diverged)),
        ];
        let current = pin(&['b', 'd', 'e'], &["jq", "sed", "cpio"]);
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&current));
        let order: Vec<&str> = known.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(order, ["cpio", "sed", "jq"]);

        // a's results reaped: its finding and counts stay.
        settle(&mut known, &lines[2..], Some(&current));
        let jq = known.iter().find(|f| f.name == "jq").unwrap();
        assert_eq!((jq.rebuilds, jq.failures), (2, 2));
    }

    #[test]
    fn the_store_never_replaces_a_clearing_or_lowers_a_count() {
        use crate::state::StateStore;
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let lines = [
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged),
            jq(2, 'b', "h1", "2026-10-03T00:00:00Z", "R3", Reproduced),
        ];
        let first = refresh_findings(&[], &lines, Some(&pin(&['b'], &["jq"])), NOW);
        store.put_repro_test_findings(&first).unwrap();
        assert_eq!(store.repro_test_findings().unwrap(), first);

        let mut forged = first.clone();
        forged[0].rebuilds = 0;
        let c = forged[0].cleared.as_mut().unwrap();
        c.at = "2026-10-20T00:00:00Z".into();
        let by = c.superseded_by.as_mut().unwrap();
        by.record = sha('z');
        by.reproduced = 0;
        store.put_repro_test_findings(&forged).unwrap();
        assert_eq!(store.repro_test_findings().unwrap(), first);

        forged[0].cleared.as_mut().unwrap().superseded_by = None;
        store.put_repro_test_findings(&forged).unwrap();
        assert_eq!(store.repro_test_findings().unwrap(), first, "nor turns it into a removal");
    }

    #[test]
    fn a_package_removed_from_pins_clears_once_with_no_successor() {
        let lines = [
            jq(1, 'a', "h1", "2026-10-01T00:00:00Z", "R1", Diverged),
            jq(1, 'a', "h1", "2026-10-02T00:00:00Z", "R2", Reproduced),
        ];
        let mut known = Vec::new();
        settle(&mut known, &lines, Some(&pin(&['b'], &["jq"])));
        assert!(known[0].cleared.is_none(), "an untested jq is still pinned");
        settle(&mut known, &lines, None);
        assert!(known[0].cleared.is_none(), "no readable pins clear nothing");

        settle(&mut known, &lines, Some(&pin(&['z'], &["sed"])));
        let c = known[0].cleared.clone().expect("jq is no longer pinned");
        assert_eq!((c.at.as_str(), &c.superseded_by), (NOW, &None));
        assert_eq!((known[0].rebuilds, known[0].failures), (2, 1));

        let back = [lines[0].clone(), jq(2, 'b', "h1", "2026-10-31T00:00:00Z", "R9", Reproduced)];
        settle(&mut known, &back, Some(&pin(&['b'], &["jq"])));
        assert_eq!(known[0].cleared, Some(c), "a later pin of the name moves nothing");

        let late = [received(jq(1, 'c', "h1", "2026-11-02T00:00:00Z", "R3", Diverged), "2026-11-02T00:00:00Z")];
        let fresh = refresh_findings(&[], &late, Some(&pin(&[], &["sed"])), NOW);
        assert_eq!(fresh[0].cleared.as_ref().unwrap().at, "2026-11-02T00:00:00Z", "never before the finding");

        use crate::state::StateStore;
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        store.put_repro_test_findings(&known).unwrap();
        assert_eq!(store.repro_test_findings().unwrap(), known);
    }

    fn published(record: char, cost: Option<u64>) -> Published {
        Published {
            record: sha(record),
            name: format!("pkg{record}"),
            version: "1.0".into(),
            release: 2,
            arch: "x86_64".into(),
            build_id: format!("job-{record}"),
            cost_secs: cost,
        }
    }

    fn policy() -> NextPolicy {
        NextPolicy::from_config(&crate::config::ReproTestsConfig::default())
    }

    const DAY0: &str = "2026-10-01T00:00:00Z";
    const H: i64 = 3600;

    fn day0() -> i64 {
        crate::compose_converge::parse_rfc3339_epoch(DAY0).unwrap()
    }

    fn ask(host: &str, now: i64, count: usize) -> NextAsk<'_> {
        NextAsk { host, now, count, max_build_secs: u64::MAX, seed: 1 }
    }

    fn names(next: &[autobuilder_api::ReproTestNextBuild]) -> Vec<&str> {
        next.iter().map(|b| b.name.as_str()).collect()
    }

    #[test]
    fn untested_ignores_cost_but_never_goes_over_the_ceiling() {
        let universe = [
            published('a', Some(30)),
            published('b', Some(5000)),
            published('c', Some(200)),
            published('d', None),
        ];
        let next = pick_next(&universe, &[], &NextAsk { seed: 7, ..ask("h1", day0(), 10) }, &policy());
        assert!(!names(&next).contains(&"pkgb"), "over max_build_secs in any class");
        let d = next.iter().find(|b| b.name == "pkgd").unwrap();
        assert_eq!(d.estimated_secs, 200, "an uncosted build takes the median of the known");
        assert_eq!(next.len(), 3);
        assert!(next.iter().all(|b| b.reason == autobuilder_api::ReproTestNextReason::Untested));
    }

    #[test]
    fn a_host_may_lower_the_ceiling_but_not_raise_it() {
        let universe = [published('a', Some(30)), published('b', Some(5000))];
        let low = pick_next(&universe, &[], &NextAsk { max_build_secs: 100, ..ask("h1", day0(), 10) }, &policy());
        assert_eq!(names(&low), ["pkga"]);
        let high = pick_next(&universe, &[], &NextAsk { max_build_secs: 1_000_000, ..ask("h1", day0(), 10) }, &policy());
        assert_eq!(names(&high), ["pkga"]);
    }

    #[test]
    fn a_build_costing_exactly_the_ceiling_is_handed_out() {
        let universe = [published('a', Some(30)), published('b', Some(31))];
        let next = pick_next(&universe, &[], &NextAsk { max_build_secs: 30, ..ask("h1", day0(), 10) }, &policy());
        assert_eq!(names(&next), ["pkga"]);
    }

    #[test]
    fn splitmix64_matches_the_reference_sequence() {
        let mut state = 0;
        let seq: Vec<u64> = (0..3).map(|_| splitmix64(&mut state)).collect();
        assert_eq!(seq, [0xe220_a839_7b1d_cdaf, 0x6e78_9e6a_a1b9_65f4, 0x06c4_5d18_8009_454f]);
    }

    #[test]
    fn a_seeded_shuffle_is_a_fixed_fisher_yates_order() {
        for (seed, want) in [(1, [4, 3, 2, 7, 5, 6, 0, 1]), (7, [1, 4, 5, 2, 6, 0, 3, 7])] {
            let mut items: Vec<u32> = (0..8).collect();
            shuffle(&mut items, seed);
            assert_eq!(items, want, "seed {seed}");
        }
    }

    #[test]
    fn the_median_of_an_even_count_is_the_mean_of_its_middle() {
        assert_eq!(median(vec![30, 10]), 20);
        assert_eq!(median(vec![5, 1, 9]), 5);
        assert_eq!(median(Vec::new()), 0);
    }

    #[test]
    fn untested_builds_shuffle_across_costs() {
        let universe: Vec<Published> = ('a'..='h')
            .map(|c| published(c, Some(if c < 'e' { 100 } else { 1000 })))
            .collect();
        let orders: BTreeSet<Vec<String>> = (0..16)
            .map(|seed| {
                let next = pick_next(&universe, &[], &NextAsk { seed, ..ask("h1", day0(), 8) }, &policy());
                next.iter().map(|b| b.name.clone()).collect()
            })
            .collect();
        assert!(orders.len() > 1, "hosts asking at once are spread out");
        assert!(
            orders.iter().any(|o| o[0].as_str() >= "pkge"),
            "a dear build can lead: cost does not order the rotation"
        );
    }

    #[test]
    fn a_failing_build_is_retested_after_a_doubling_delay_up_to_the_cap() {
        let universe = [published('a', Some(30))];
        let p = policy();
        let one = [at('a', "h1", DAY0, "R1", ReproTestVerdict::Diverged)];
        let due = |results: &[ReproTestLine], after: i64| {
            !pick_next(&universe, results, &ask("h2", day0() + after, 2), &p).is_empty()
        };
        assert!(!due(&one, 6 * H - 1));
        assert!(due(&one, 6 * H));

        let two = [
            at('a', "h1", "2026-09-30T00:00:00Z", "R0", ReproTestVerdict::Error),
            at('a', "h1", DAY0, "R1", ReproTestVerdict::Diverged),
        ];
        assert!(!due(&two, 12 * H - 1), "the second failure in a row doubles it");
        assert!(due(&two, 12 * H));

        let many: Vec<ReproTestLine> = (1..=9)
            .map(|d| at('a', "h1", &format!("2026-09-{:02}T00:00:00Z", 20 + d), &format!("R{d}"), ReproTestVerdict::Diverged))
            .chain([at('a', "h1", DAY0, "RZ", ReproTestVerdict::Diverged)])
            .collect();
        assert!(!due(&many, 7 * 24 * H - 1));
        assert!(due(&many, 7 * 24 * H), "capped at retest_max_secs");
    }

    #[test]
    fn a_pass_since_the_failure_ends_the_retest() {
        let universe = [published('a', Some(30))];
        let results = [
            at('a', "h1", "2026-09-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('a', "h1", DAY0, "R2", ReproTestVerdict::Reproduced),
        ];
        let next = pick_next(&universe, &results, &ask("h1", day0() + 40 * 24 * H, 2), &policy());
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].reason, autobuilder_api::ReproTestNextReason::Recheck);
    }

    #[test]
    fn retests_take_at_most_their_share_and_untried_hosts_come_first() {
        let universe = [
            published('a', Some(30)),
            published('b', Some(30)),
            published('c', Some(30)),
            published('u', Some(30)),
            published('v', Some(30)),
        ];
        let results = [
            at('a', "h1", "2026-09-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('b', "h2", "2026-09-03T00:00:00Z", "R2", ReproTestVerdict::Diverged),
            at('c', "h2", "2026-09-02T00:00:00Z", "R3", ReproTestVerdict::Error),
        ];
        let next = pick_next(&universe, &results, &ask("h1", day0(), 4), &policy());
        use autobuilder_api::ReproTestNextReason as R;
        let reasons: Vec<R> = next.iter().map(|b| b.reason).collect();
        assert_eq!(reasons, [R::Retest, R::Retest, R::Untested, R::Untested]);
        assert_eq!(names(&next[..2]), ["pkga", "pkgc"], "h1's own failing pair, then builds h1 never tried, oldest first");
    }

    #[test]
    fn a_hosts_own_failing_pair_is_retested_there_first() {
        let universe = [published('a', Some(30)), published('b', Some(30))];
        let results = [
            at('a', "h2", "2026-09-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('b', "h1", "2026-09-03T00:00:00Z", "R2", ReproTestVerdict::Incomplete),
            at('b', "h2", "2026-09-04T00:00:00Z", "R3", ReproTestVerdict::Reproduced),
        ];
        let next = pick_next(&universe, &results, &ask("h1", day0(), 1), &policy());
        assert_eq!(names(&next), ["pkgb"], "only h1 can end its own pair");
        let next = pick_next(&universe, &results, &ask("h2", day0(), 1), &policy());
        assert_eq!(names(&next), ["pkga"]);
    }

    // Rounded down, a host that asks for one build at a time would never be
    // handed a retest at all.
    #[test]
    fn a_single_build_request_can_be_a_retest() {
        let universe = [published('a', Some(30)), published('u', Some(30))];
        let results = [at('a', "h2", "2026-09-01T00:00:00Z", "R1", ReproTestVerdict::Diverged)];
        let next = pick_next(&universe, &results, &ask("h1", day0(), 1), &policy());
        assert_eq!(names(&next), ["pkga"]);
    }

    #[test]
    fn excluded_builds_are_not_handed_out_and_a_pass_comes_round_again() {
        let universe = [published('a', Some(30)), published('b', Some(30))];
        let mut p = policy();
        p.exclude = vec!["pkga".into()];
        let results = [at('b', "h1", DAY0, "R1", ReproTestVerdict::Reproduced)];
        let next = pick_next(&universe, &results, &ask("h1", day0() + H, 10), &p);
        assert_eq!(names(&next), ["pkgb"]);
        assert_eq!(next[0].reason, autobuilder_api::ReproTestNextReason::Recheck);
    }

    #[test]
    fn the_rotation_hands_out_untested_then_the_oldest_pass() {
        let universe = [
            published('a', Some(30)),
            published('b', Some(30)),
            published('c', Some(30)),
            published('u', Some(30)),
        ];
        let results = [
            at('a', "h1", DAY0, "R3", ReproTestVerdict::Reproduced),
            at('b', "h1", "2026-09-01T00:00:00Z", "R1", ReproTestVerdict::Reproduced),
            at('c', "h1", "2026-09-15T00:00:00Z", "R2", ReproTestVerdict::Reproduced),
        ];
        let next = pick_next(&universe, &results, &ask("h1", day0() + H, 3), &policy());
        assert_eq!(names(&next), ["pkgu", "pkgb", "pkgc"]);
    }

    fn pin_and_stub(root: &Path, name: &str, record: &str, builds: &[(&str, &str)]) {
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        let pins = serde_json::json!({"pins": {name: {"version": "1.0", "release": 2}}});
        std::fs::write(root.join(repo_server::PROVISIONAL_PINS_FILE), pins.to_string()).unwrap();
        for (sub, arch) in builds {
            let dir = root.join("pkgs").join(name).join(sub).join("1.0/2").join(arch);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("provenance.toml"),
                format!("[provenance]\nschema = 7\nbuild_id = \"job-{name}\"\nrecord = \"sha256:{record}\"\n"),
            )
            .unwrap();
        }
    }

    #[test]
    fn published_builds_are_read_from_pins_and_stubs_once_per_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, common) = (tmp.path().join("Base"), tmp.path().join("Common"));
        pin_and_stub(&base, "cpio", &sha('c'), &[("data", "noarch"), ("bin", "x86_64")]);
        pin_and_stub(&common, "cpio", &sha('c'), &[("bin", "x86_64")]);
        let builds = published_builds(&[base, common]);
        assert_eq!(builds.len(), 1);
        let b = &builds[0];
        assert_eq!((b.name.as_str(), b.version.as_str(), b.release), ("cpio", "1.0", 2));
        assert_eq!(b.arch, "x86_64", "the build's own arch, not noarch");
        assert_eq!(b.record, sha('c'));
        assert_eq!(b.build_id, "job-cpio");
    }

    #[test]
    fn a_build_with_a_noarch_and_an_arch_output_shows_the_arch() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("Base");
        pin_and_stub(&base, "cpio", &sha('c'), &[("bin", "noarch"), ("bin", "x86_64")]);
        assert_eq!(published_builds(&[base])[0].arch, "x86_64");
    }

    #[test]
    fn a_build_is_costed_by_the_job_that_built_it() {
        use crate::state::StateStore;
        use autobuilder_api::{BuildMode, Job, JobId, JobKind, JobState, RegistryName, Run, RunId, RunSummary, StageRepoName, Trigger};
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        store
            .create_run(&Run {
                id: RunId::from("R"),
                trigger: Trigger::Scheduled,
                mode: BuildMode::Release,
                kind: JobKind::Build,
                registry: RegistryName::from("base"),
                registry_sha: String::new(),
                stage_repo: StageRepoName::from("Base"),
                started_at: DAY0.into(),
                finished_at: None,
                summary: RunSummary { recipes_total: 1, recipes_ok: 1, recipes_fail: 0, recipes_skip: 0 },
                recipe_path: None,
            })
            .unwrap();
        store
            .create_job(&Job {
                id: JobId::from("job-a"),
                run_id: RunId::from("R"),
                recipe: "pkga".into(),
                kind: JobKind::Build,
                state: JobState::Succeeded,
                started_at: None,
                finished_at: None,
                duration_s: Some(420),
                artifacts: Vec::new(),
                log_path: None,
                failure_kind: None,
                version: "1.0".into(),
                release: 2,
                check: None,
            })
            .unwrap();
        let mut builds = [published('a', Some(1)), published('b', Some(1))];
        cost(&store, &mut builds);
        assert_eq!(builds.map(|b| b.cost_secs), [Some(420), None]);
    }

    #[test]
    fn the_universe_is_reused_for_the_same_roots_until_the_ttl_lapses() {
        let tmp = tempfile::tempdir().unwrap();
        let (base, other) = (tmp.path().join("Base"), tmp.path().join("Other"));
        pin_and_stub(&base, "cpio", &sha('c'), &[("bin", "x86_64")]);
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let cache = std::sync::Mutex::new(None);
        let hour = std::time::Duration::from_secs(3600);
        let records = |roots: &[PathBuf], ttl| -> Vec<String> {
            universe_in(&cache, ttl, &std::time::Instant::now, &store, roots).into_iter().map(|b| b.record).collect()
        };
        let base_only = [base.clone()];
        assert_eq!(records(&base_only, hour), [sha('c')]);
        pin_and_stub(&base, "cpio", &sha('d'), &[("bin", "x86_64")]);
        assert_eq!(records(&base_only, hour), [sha('c')], "a repin stays unseen within the TTL");
        assert_eq!(records(&[base.clone(), other], hour), [sha('d')], "other roots miss the cache");
        assert_eq!(records(&base_only, hour), [sha('d')]);
        pin_and_stub(&base, "cpio", &sha('e'), &[("bin", "x86_64")]);
        assert_eq!(records(&base_only, std::time::Duration::ZERO), [sha('e')], "a lapsed TTL re-walks");
    }

    #[test]
    fn the_universe_lapses_at_exactly_the_ttl() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("Base");
        pin_and_stub(&base, "cpio", &sha('c'), &[("bin", "x86_64")]);
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let cache = std::sync::Mutex::new(None);
        let ttl = std::time::Duration::from_secs(300);
        let t0 = std::time::Instant::now();
        let clock = std::cell::Cell::new(t0);
        let now = || clock.get();
        let roots = [base.clone()];
        let records = || -> Vec<String> {
            universe_in(&cache, ttl, &now, &store, &roots).into_iter().map(|b| b.record).collect()
        };
        assert_eq!(records(), [sha('c')]);
        pin_and_stub(&base, "cpio", &sha('d'), &[("bin", "x86_64")]);
        clock.set(t0 + ttl - std::time::Duration::from_nanos(1));
        assert_eq!(records(), [sha('c')]);
        clock.set(t0 + ttl);
        assert_eq!(records(), [sha('d')]);
    }

    fn received(mut l: ReproTestLine, at: &str) -> ReproTestLine {
        l.received_at = at.into();
        l
    }

    #[test]
    fn a_future_dated_result_orders_by_when_it_was_received() {
        let universe = [published('a', Some(30))];
        let ahead = [received(at('a', "h1", "2099-01-01T00:00:00Z", "R1", ReproTestVerdict::Diverged), DAY0)];
        let next = pick_next(&universe, &ahead, &ask("h2", day0() + 6 * H, 2), &policy());
        assert_eq!(names(&next), ["pkga"], "due six hours after receipt, not after 2099");
        assert_eq!(next[0].reason, autobuilder_api::ReproTestNextReason::Retest);

        let lines = [
            received(at('a', "h1", "2099-01-01T00:00:00Z", "R1", ReproTestVerdict::Reproduced), DAY0),
            received(at('a', "h1", "2026-10-02T00:00:00Z", "R2", ReproTestVerdict::Diverged), "2026-10-02T00:01:00Z"),
        ];
        let builds = build_summaries(&lines);
        assert_eq!(builds[0].pairs.len(), 1);
        assert_eq!(builds[0].pairs[0].verdict, ReproTestVerdict::Diverged, "the later report wins");
        assert_eq!(builds[0].latest_result_at, "2026-10-02T00:00:00Z", "finished_at is still what is shown");
    }

    #[test]
    fn passes_elsewhere_do_not_reset_a_silent_hosts_failure_backoff() {
        let universe = [published('a', Some(30))];
        let mut lines = vec![at('a', "gone", "2026-08-01T00:00:00Z", "R00", ReproTestVerdict::Diverged)];
        lines.extend((1..=30).map(|d| {
            at('a', "h2", &format!("2026-08-{:02}T12:00:00Z", d), &format!("R{d:02}"), ReproTestVerdict::Reproduced)
        }));
        let last = crate::compose_converge::parse_rfc3339_epoch("2026-08-30T12:00:00Z").unwrap();
        let due = |after: i64| !pick_next(&universe, &lines, &ask("h2", last + after, 1), &policy()).is_empty();
        assert!(!due(7 * H), "thirty attempts since the failure back it off");
        assert!(due(7 * 24 * H), "but never past retest_max_secs");
        assert_eq!(group(&lines)[sha('a').as_str()].failing_streak(), 31);

        let cleared = [
            at('a', "h1", "2026-08-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('a', "h2", "2026-08-02T00:00:00Z", "R2", ReproTestVerdict::Reproduced),
            at('a', "h1", "2026-08-03T00:00:00Z", "R3", ReproTestVerdict::Reproduced),
        ];
        assert_eq!(group(&cleared)[sha('a').as_str()].failing_streak(), 0);
        let again = [
            at('a', "h1", "2026-08-01T00:00:00Z", "R1", ReproTestVerdict::Diverged),
            at('a', "h1", "2026-08-02T00:00:00Z", "R2", ReproTestVerdict::Reproduced),
            at('a', "h2", "2026-08-03T00:00:00Z", "R3", ReproTestVerdict::Reproduced),
            at('a', "h1", "2026-08-04T00:00:00Z", "R4", ReproTestVerdict::Error),
        ];
        assert_eq!(group(&again)[sha('a').as_str()].failing_streak(), 1, "only the current run of failures counts");
    }
}
