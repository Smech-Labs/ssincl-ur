//! Image test results: report validation, the artifact blob store, and the
//! per-build aggregation. docs/design/image-testing.md.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use autobuilder_api::{
    IMAGE_TEST_REPORT_SCHEMA, ImageTestArtifact, ImageTestBuildSummary, ImageTestBuildView,
    ImageTestCheckRow, ImageTestClosure, ImageTestClosureComposition, ImageTestClosureImages,
    ImageTestCheck, ImageTestCounts, ImageTestEnvironmentKind, ImageTestFile, ImageTestReport,
    ImageTestRunSummary, ImageTestStatus, JobId, JobKind,
};
use sha2::{Digest, Sha256};

use crate::publisher_images::{ArtifactFile, ImagePublisher};
use crate::scheduler::ClosureOverlay;
use crate::state::{ImageTestArtifactRow, ImageTestCheckRecord, ImageTestRunRecord, StateStore};

pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHECKS: usize = 2000;
pub const MAX_MESSAGES_PER_CHECK: usize = 100;
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;
pub const MAX_ARTIFACTS: usize = 500;
pub const MAX_BLOB_BYTES: u64 = 512 * 1024 * 1024;

/// Served back on the SPA's origin under a bare sandbox CSP, which is what
/// makes `text/html` safe to accept.
pub const MEDIA_TYPES: &[&str] = &[
    "text/plain",
    "text/html",
    "application/json",
    "image/png",
    "image/jpeg",
    "application/octet-stream",
];

/// Beside `images/` under the data root, and unlike it never web-served.
pub const RESULTS_DIR: &str = "test-results";

pub fn results_root_beside(images_root: &Path) -> PathBuf {
    images_root
        .parent()
        .map_or_else(|| images_root.join(RESULTS_DIR), |p| p.join(RESULTS_DIR))
}

pub fn status_token(s: ImageTestStatus) -> &'static str {
    match s {
        ImageTestStatus::Pass => "pass",
        ImageTestStatus::Fail => "fail",
        ImageTestStatus::Skip => "skip",
        ImageTestStatus::Error => "error",
    }
}

pub fn parse_status(s: &str) -> Option<ImageTestStatus> {
    Some(match s {
        "pass" => ImageTestStatus::Pass,
        "fail" => ImageTestStatus::Fail,
        "skip" => ImageTestStatus::Skip,
        "error" => ImageTestStatus::Error,
        _ => return None,
    })
}

pub fn kind_token(k: ImageTestEnvironmentKind) -> &'static str {
    match k {
        ImageTestEnvironmentKind::Vm => "vm",
        ImageTestEnvironmentKind::Container => "container",
        ImageTestEnvironmentKind::Hardware => "hardware",
    }
}

pub fn parse_kind(s: &str) -> Option<ImageTestEnvironmentKind> {
    Some(match s {
        "vm" => ImageTestEnvironmentKind::Vm,
        "container" => ImageTestEnvironmentKind::Container,
        "hardware" => ImageTestEnvironmentKind::Hardware,
        _ => return None,
    })
}

fn is_token(s: &str, max: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= max && first(b[0]) && b[1..].iter().all(|&c| rest(c))
}

fn lower_alnum(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// A tester token's `sub`. Safe as a label and as a path segment.
pub fn is_host_name(s: &str) -> bool {
    is_token(s, 63, lower_alnum, |c| lower_alnum(c) || matches!(c, b'.' | b'-'))
}

pub fn is_environment_name(s: &str) -> bool {
    is_token(s, 63, lower_alnum, |c| lower_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_check_id(s: &str) -> bool {
    is_token(s, 128, lower_alnum, |c| lower_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// An artifact name, a composition or a build id: joined onto filesystem
/// paths and URLs, so no separator and no leading dot.
pub fn is_name_segment(s: &str) -> bool {
    is_token(s, 128, |c| c.is_ascii_alphanumeric(), |c| {
        c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
    })
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_ulid(s: &str) -> bool {
    ulid::Ulid::from_string(s).is_ok_and(|u| u.to_string() == s)
}

pub(crate) fn parse_time(field: &str, s: &str) -> Result<time::OffsetDateTime, String> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map_err(|e| format!("{field} '{s}' is not RFC3339: {e}"))
}

/// Whole seconds in UTC, so stored timestamps sort lexically. RFC3339 allows
/// any offset and any number of fractional digits, and either breaks a
/// string compare.
fn utc_seconds(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub fn utc_now() -> String {
    utc_seconds(time::OffsetDateTime::now_utc())
}

pub(crate) fn normalized(s: &str) -> String {
    parse_time("", s).map(utc_seconds).unwrap_or_else(|_| s.to_string())
}

/// Refuse a report that breaks docs/design/image-testing.md, "The report".
/// The message names the first problem, for a harness author to act on.
pub fn validate_report(r: &ImageTestReport, path_run_id: &str) -> Result<(), String> {
    if r.schema != IMAGE_TEST_REPORT_SCHEMA {
        return Err(format!(
            "schema {} is not supported; this daemon reads {IMAGE_TEST_REPORT_SCHEMA}",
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

    let image = &r.image;
    if !is_name_segment(&image.composition) {
        return Err(format!("image.composition '{}' is not a valid name", image.composition));
    }
    if !is_name_segment(&image.build_id) {
        return Err(format!("image.build_id '{}' is not a valid build id", image.build_id));
    }
    if let Some(c) = image.closure.as_deref().filter(|c| !is_name_segment(c)) {
        return Err(format!("image.closure '{c}' is not a valid closure name"));
    }
    if image.files.is_empty() {
        return Err("image.files is empty: name the files that were tested".into());
    }
    let mut paths = HashSet::new();
    for f in &image.files {
        if !is_sha256_hex(&f.sha256) {
            return Err(format!("image.files '{}': sha256 is not 64 lowercase hex", f.path));
        }
        if !paths.insert(f.path.as_str()) {
            return Err(format!("image.files lists '{}' twice", f.path));
        }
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
    validate_checks(&r.checks, &names)
}

/// The checks of a report that carries them, against the artifact names it
/// declares. Shared with package test reports.
pub fn validate_checks(checks: &[ImageTestCheck], names: &HashSet<&str>) -> Result<(), String> {
    if checks.is_empty() {
        return Err("checks is empty: a run with no checks has no verdict".into());
    }
    if checks.len() > MAX_CHECKS {
        return Err(format!(
            "{} checks exceeds the limit of {MAX_CHECKS}",
            checks.len()
        ));
    }
    let mut ids = HashSet::new();
    for c in checks {
        if !is_check_id(&c.id) {
            return Err(format!(
                "check id '{}' must match ^[a-z0-9][a-z0-9._-]{{0,127}}$",
                c.id
            ));
        }
        if !ids.insert(c.id.as_str()) {
            return Err(format!("check '{}' appears twice", c.id));
        }
        if c.messages.len() > MAX_MESSAGES_PER_CHECK {
            return Err(format!(
                "check '{}': {} messages exceeds the limit of {MAX_MESSAGES_PER_CHECK}",
                c.id,
                c.messages.len()
            ));
        }
        if let Some(m) = c.messages.iter().find(|m| m.len() > MAX_MESSAGE_BYTES) {
            return Err(format!(
                "check '{}': a message of {} bytes exceeds the limit of {MAX_MESSAGE_BYTES}",
                c.id,
                m.len()
            ));
        }
        if let Some(n) = c.artifacts.iter().find(|n| !names.contains(n.as_str())) {
            return Err(format!(
                "check '{}' cites artifact '{n}', which the report does not declare",
                c.id
            ));
        }
    }
    Ok(())
}

/// The run's artifact declarations, shared by every report shape that
/// uploads through a blob store. Returns the declared names.
pub fn validate_artifacts(artifacts: &[ImageTestArtifact]) -> Result<HashSet<&str>, String> {
    if artifacts.len() > MAX_ARTIFACTS {
        return Err(format!(
            "{} artifacts exceeds the limit of {MAX_ARTIFACTS}",
            artifacts.len()
        ));
    }
    let mut names = HashSet::new();
    let mut sizes: HashMap<&str, u64> = HashMap::new();
    for a in artifacts {
        if !is_name_segment(&a.name) {
            return Err(format!(
                "artifact name '{}' must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$",
                a.name
            ));
        }
        if !names.insert(a.name.as_str()) {
            return Err(format!("artifact '{}' is declared twice", a.name));
        }
        if !is_sha256_hex(&a.sha256) {
            return Err(format!("artifact '{}': sha256 is not 64 lowercase hex", a.name));
        }
        if a.size > MAX_BLOB_BYTES {
            return Err(format!(
                "artifact '{}': {} bytes exceeds the limit of {MAX_BLOB_BYTES}",
                a.name, a.size
            ));
        }
        if !MEDIA_TYPES.contains(&a.media_type.as_str()) {
            return Err(format!(
                "artifact '{}': media type '{}' is not one of {}",
                a.name,
                a.media_type,
                MEDIA_TYPES.join(", ")
            ));
        }
        if *sizes.entry(a.sha256.as_str()).or_insert(a.size) != a.size {
            return Err(format!(
                "artifact '{}': sha256 {} is declared with two different sizes",
                a.name, a.sha256
            ));
        }
    }

    Ok(names)
}

/// Every tested file must be one the build's `image.json` lists, byte for
/// byte. Otherwise the host tested something other than what it names.
pub fn files_match_manifest(tested: &[ImageTestFile], manifest: &[ArtifactFile]) -> Result<(), String> {
    let by_path: HashMap<&str, &ArtifactFile> =
        manifest.iter().map(|f| (f.path.as_str(), f)).collect();
    for t in tested {
        let Some(m) = by_path.get(t.path.as_str()) else {
            return Err(format!("image.files '{}' is not a file of this build", t.path));
        };
        if m.sha256 != t.sha256 || m.size != t.size {
            return Err(format!(
                "image.files '{}' is {} ({} bytes), but this build's is {} ({} bytes)",
                t.path, t.sha256, t.size, m.sha256, m.size
            ));
        }
    }
    Ok(())
}

pub fn counts(r: &ImageTestReport) -> ImageTestCounts {
    check_counts(&r.checks)
}

pub fn check_counts(checks: &[ImageTestCheck]) -> ImageTestCounts {
    let mut c = ImageTestCounts::default();
    for check in checks {
        match check.status {
            ImageTestStatus::Pass => c.pass += 1,
            ImageTestStatus::Fail => c.fail += 1,
            ImageTestStatus::Skip => c.skip += 1,
            ImageTestStatus::Error => c.error += 1,
        }
    }
    c
}

pub fn passed(c: &ImageTestCounts) -> bool {
    c.fail == 0 && c.error == 0
}

/// Compared on replay. Taken over the parsed report, so a harness that
/// re-serializes on a retry does not turn an identical report into a
/// conflict.
pub fn report_digest(r: &ImageTestReport) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(r).unwrap_or_default()))
}

/// The rows one validated report becomes. `host` is the token's `sub`;
/// `closure` is where ingest found the build.
pub fn records(
    r: &ImageTestReport,
    host: &str,
    closure: Option<&str>,
    received_at: &str,
) -> (ImageTestRunRecord, Vec<ImageTestCheckRecord>, Vec<ImageTestArtifactRow>) {
    let run = ImageTestRunRecord {
        run_id: r.run_id.clone(),
        host: host.to_string(),
        composition: r.image.composition.clone(),
        build_id: r.image.build_id.clone(),
        closure: closure.map(str::to_string),
        environment: r.environment.name.clone(),
        environment_kind: r.environment.kind,
        started_at: normalized(&r.started_at),
        finished_at: normalized(&r.finished_at),
        received_at: received_at.to_string(),
        signature_verified: r.image.signature_verified,
        counts: counts(r),
        report_sha256: report_digest(r),
        reaped_at: None,
    };
    let checks = r
        .checks
        .iter()
        .enumerate()
        .map(|(ord, c)| ImageTestCheckRecord {
            run_id: r.run_id.clone(),
            ord: ord as u32,
            check_id: c.id.clone(),
            family: c.family.clone(),
            title: c.title.clone(),
            status: c.status,
            duration_ms: c.duration_ms,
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
    (run, checks, artifacts)
}

pub fn summary(rec: &ImageTestRunRecord, complete: bool) -> ImageTestRunSummary {
    ImageTestRunSummary {
        run_id: rec.run_id.clone(),
        host: rec.host.clone(),
        composition: rec.composition.clone(),
        build_id: rec.build_id.clone(),
        closure: rec.closure.clone(),
        environment: rec.environment.clone(),
        environment_kind: rec.environment_kind,
        started_at: rec.started_at.clone(),
        finished_at: rec.finished_at.clone(),
        received_at: rec.received_at.clone(),
        signature_verified: rec.signature_verified,
        counts: rec.counts,
        passed: passed(&rec.counts),
        complete,
        reaped: rec.reaped_at.is_some(),
    }
}

/// The newest run of every `(host, environment)` pair, ordered by host then
/// environment. An older run of the same pair is history, not a vote.
pub fn newest_per_pair(runs: Vec<ImageTestRunSummary>) -> Vec<ImageTestRunSummary> {
    let mut newest: BTreeMap<(String, String), ImageTestRunSummary> = BTreeMap::new();
    for run in runs {
        let key = (run.host.clone(), run.environment.clone());
        let newer = newest.get(&key).is_none_or(|cur| {
            (run.finished_at.as_str(), run.run_id.as_str())
                > (cur.finished_at.as_str(), cur.run_id.as_str())
        });
        if newer {
            newest.insert(key, run);
        }
    }
    newest.into_values().collect()
}

/// One headline per build, newest build first. Build ids are job ULIDs, so
/// their order is publish order.
pub fn build_summaries(runs: Vec<ImageTestRunSummary>) -> Vec<ImageTestBuildSummary> {
    let mut by_build: BTreeMap<(String, String), Vec<ImageTestRunSummary>> = BTreeMap::new();
    for run in runs {
        by_build
            .entry((run.composition.clone(), run.build_id.clone()))
            .or_default()
            .push(run);
    }
    let mut out: Vec<ImageTestBuildSummary> = by_build
        .into_iter()
        .map(|((composition, build_id), runs)| {
            let closure = runs.iter().find_map(|r| r.closure.clone());
            let latest_report_at = runs
                .iter()
                .map(|r| r.received_at.as_str())
                .max()
                .unwrap_or_default()
                .to_string();
            let newest = newest_per_pair(runs);
            let reaped = newest.iter().any(|r| r.reaped);
            let count = |f: fn(&ImageTestRunSummary) -> bool| {
                newest.iter().filter(|r| f(r)).count() as u32
            };
            ImageTestBuildSummary {
                composition,
                build_id,
                closure,
                reporting: newest.len() as u32,
                passing: count(|r| r.passed),
                failing: count(|r| !r.passed),
                incomplete: count(|r| !r.complete),
                unverified: count(|r| !r.signature_verified),
                latest_report_at,
                reaped,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.build_id
            .cmp(&a.build_id)
            .then_with(|| a.composition.cmp(&b.composition))
    });
    out
}

/// The matrix for one build. `checks` holds each run's check rows in report
/// order; a check id's first appearance fixes its row position.
pub fn build_view(
    composition: &str,
    build_id: &str,
    closure: Option<String>,
    runs: Vec<ImageTestRunSummary>,
    checks: &HashMap<String, Vec<ImageTestCheckRecord>>,
) -> ImageTestBuildView {
    let runs = newest_per_pair(runs);
    let mut rows: Vec<ImageTestCheckRow> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (col, run) in runs.iter().enumerate() {
        for c in checks.get(&run.run_id).map(Vec::as_slice).unwrap_or_default() {
            let at = *index.entry(c.check_id.clone()).or_insert_with(|| {
                rows.push(ImageTestCheckRow {
                    id: c.check_id.clone(),
                    family: c.family.clone(),
                    title: c.title.clone(),
                    statuses: vec![None; runs.len()],
                });
                rows.len() - 1
            });
            rows[at].statuses[col] = Some(c.status);
        }
    }
    let reaped = runs.iter().any(|r| r.reaped);
    ImageTestBuildView {
        composition: composition.to_string(),
        build_id: build_id.to_string(),
        closure,
        runs,
        checks: rows,
        reaped,
    }
}

/// A closure's name: the directory holding its store, which is also the
/// segment its images are served under.
/// Designer's mark on a closure it has abandoned or completed, beside the
/// store (designer's `closed_marker`). Its images stay on disk until GC
/// takes them, but no test host is offered them.
pub const CLOSED_MARKER: &str = "closed";

fn is_closed(store: &Path) -> bool {
    store.parent().is_some_and(|d| d.join(CLOSED_MARKER).is_file())
}

pub fn closure_name(store: &Path) -> Option<String> {
    let name = store.parent()?.file_name()?.to_str()?;
    is_name_segment(name).then(|| name.to_string())
}

/// Where a reported build is, found by its build id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildLocation {
    /// `image.json` is on disk under `images_root`; `closure` is `None` for
    /// the main store.
    Found {
        images_root: PathBuf,
        closure: Option<String>,
    },
    /// Its compose job exists, its directory does not.
    Gone,
    Unknown,
}

/// The build's compose job says where it was published: the `images/`
/// sibling of the closure store its run recorded, or else the main store.
/// The report has no say.
pub fn locate_build(
    store: &dyn StateStore,
    main_images: Option<&Path>,
    composition: &str,
    build_id: &str,
) -> Result<BuildLocation, crate::Error> {
    let job = store
        .get_job(&JobId::from(build_id))?
        .filter(|j| j.kind == JobKind::Compose && j.recipe.as_str() == composition);
    let mut closure_store = None;
    if let Some(job) = &job {
        let closure_run = store.get_run(&job.run_id)?.is_some_and(|r| {
            r.registry.as_str() == crate::scheduler_local::CLOSURE_COMPOSITION_RUN_REGISTRY
        });
        if closure_run {
            closure_store = store.run_closure_store(&job.run_id)?.map(PathBuf::from);
        }
    }
    let (root, closure) = match &closure_store {
        Some(s) => match closure_name(s) {
            Some(name) => (Some(ClosureOverlay::images_root(s)), Some(name)),
            None => return Ok(BuildLocation::Unknown),
        },
        None => (main_images.map(Path::to_path_buf), None),
    };
    if let Some(root) = root {
        let manifest = root
            .join(composition)
            .join(crate::publisher_images::BUILDS_DIR)
            .join(build_id)
            .join(crate::publisher_images::MANIFEST_FILE);
        if manifest.is_file() {
            return Ok(BuildLocation::Found {
                images_root: root,
                closure,
            });
        }
    }
    Ok(if job.is_some() {
        BuildLocation::Gone
    } else {
        BuildLocation::Unknown
    })
}

/// Delete the results of builds that no longer exist, then unlink the blobs
/// nothing references. Returns how many builds had results.
pub fn forget_builds(
    store: &dyn StateStore,
    blobs: Option<&BlobStore>,
    builds: &[(String, String)],
) -> Result<usize, crate::Error> {
    for (composition, build_id) in builds {
        for sha in store.forget_image_test_build(composition, build_id)? {
            if let Some(Err(e)) = blobs.map(|b| b.remove(&sha)) {
                eprintln!("image-tests: unlink test artifact {sha}: {e}");
            }
        }
    }
    Ok(builds.len())
}

/// Designer can delete a closure's directory without the dispatcher, so the
/// results of a closure build are kept only while it can still be located.
pub fn prune_closure_results(store: &dyn StateStore, blobs: &BlobStore) -> Result<usize, crate::Error> {
    let mut gone = Vec::new();
    for (composition, build_id) in store.image_test_closure_builds()? {
        let found = matches!(
            locate_build(store, None, &composition, &build_id)?,
            BuildLocation::Found { closure: Some(_), .. }
        );
        if !found {
            gone.push((composition, build_id));
        }
    }
    forget_builds(store, Some(blobs), &gone)
}

/// Every closure with images on disk and each composition's `latest`,
/// newest first, from the closure stores closure composes recorded.
pub fn closure_images(store: &dyn StateStore) -> Result<ImageTestClosureImages, crate::Error> {
    let mut closures: BTreeMap<String, Vec<ImageTestClosureComposition>> = BTreeMap::new();
    for closure_store in store.closure_compose_stores()? {
        let closure_store = PathBuf::from(closure_store);
        let Some(name) = closure_name(&closure_store) else { continue };
        if closures.contains_key(&name) || is_closed(&closure_store) {
            continue;
        }
        let publisher = ImagePublisher::new(ClosureOverlay::images_root(&closure_store));
        let mut comps: Vec<ImageTestClosureComposition> = publisher
            .compositions()
            .into_iter()
            .filter_map(|c| {
                let latest = publisher.latest_build(&c)?;
                publisher.read_manifest(&c, &latest).ok()?;
                let patched = read_index(&publisher, &c)
                    .builds
                    .iter()
                    .any(|b| b.build_id == latest && b.patched);
                Some(ImageTestClosureComposition { name: c, latest, patched })
            })
            .collect();
        if comps.is_empty() {
            continue;
        }
        comps.sort_by(|a, b| b.latest.cmp(&a.latest).then_with(|| a.name.cmp(&b.name)));
        closures.insert(name, comps);
    }
    let mut out: Vec<ImageTestClosure> = closures
        .into_iter()
        .map(|(name, compositions)| ImageTestClosure { name, compositions })
        .collect();
    out.sort_by(|a, b| {
        b.compositions[0]
            .latest
            .cmp(&a.compositions[0].latest)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(ImageTestClosureImages { closures: out })
}

fn read_index(publisher: &ImagePublisher, composition: &str) -> crate::publisher_images::Index {
    std::fs::read(
        publisher
            .composition_dir(composition)
            .join(crate::publisher_images::INDEX_FILE),
    )
    .ok()
    .and_then(|b| serde_json::from_slice(&b).ok())
    .unwrap_or_default()
}

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("body exceeds the declared size of {declared} bytes")]
    TooLarge { declared: u64 },
    #[error("body is {got} bytes, but {declared} were declared")]
    SizeMismatch { got: u64, declared: u64 },
    #[error("body hashes to {got}, not to the sha256 it was uploaded under")]
    DigestMismatch { got: String },
    #[error("reading the request body: {0}")]
    Body(String),
    #[error("blob store: {0}")]
    Io(#[from] std::io::Error),
}

/// Content-addressed artifact bytes: `<test-results>/blobs/<sha[0:2]>/<sha>`.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(test_results_root: &Path) -> BlobStore {
        BlobStore {
            root: test_results_root.join("blobs"),
        }
    }

    pub fn path(&self, sha256: &str) -> PathBuf {
        self.root.join(sha256.get(..2).unwrap_or("__")).join(sha256)
    }

    pub fn contains(&self, sha256: &str) -> bool {
        self.path(sha256).is_file()
    }

    /// Idempotent: a blob that is already gone is not an error.
    pub fn remove(&self, sha256: &str) -> std::io::Result<()> {
        match std::fs::remove_file(self.path(sha256)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Copy a blob already verified in another store, through a temporary
    /// file so a torn copy never becomes a blob.
    pub fn copy_in(&self, sha256: &str, from: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let dest = self.path(sha256);
        let dir = dest.parent().unwrap_or(&self.root).to_path_buf();
        std::fs::DirBuilder::new().recursive(true).mode(0o750).create(&dir)?;
        let tmp = dir.join(format!(".tmp-{}", ulid::Ulid::new()));
        let copied = std::fs::copy(from, &tmp).and_then(|_| std::fs::rename(&tmp, &dest));
        if copied.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        copied
    }

    /// Stream `body` in under `sha256`. The bytes land in a temporary file
    /// beside their final name and are renamed into place only once the
    /// length and the digest both check out, so a torn or lying upload never
    /// becomes a blob.
    pub async fn put<S, E>(&self, sha256: &str, declared: u64, mut body: S) -> Result<(), BlobError>
    where
        S: tokio_stream::Stream<Item = Result<axum::body::Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        use tokio::io::AsyncWriteExt;
        use tokio_stream::StreamExt;

        let dest = self.path(sha256);
        let dir = dest.parent().unwrap_or(&self.root).to_path_buf();
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true).mode(0o750);
        builder.create(&dir).await?;
        let tmp = dir.join(format!(".tmp-{}", ulid::Ulid::new()));

        let written = async {
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut hasher = Sha256::new();
            let mut got: u64 = 0;
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(|e| BlobError::Body(e.to_string()))?;
                got += chunk.len() as u64;
                if got > declared {
                    return Err(BlobError::TooLarge { declared });
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            if got != declared {
                return Err(BlobError::SizeMismatch { got, declared });
            }
            let digest = hex::encode(hasher.finalize());
            if digest != sha256 {
                return Err(BlobError::DigestMismatch { got: digest });
            }
            file.sync_all().await?;
            tokio::fs::rename(&tmp, &dest).await?;
            Ok::<(), BlobError>(())
        }
        .await;

        if written.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autobuilder_api::{
        ImageTestArtifact, ImageTestCheck, ImageTestEnvironment, ImageTestEnvironmentKind,
        ImageTestImage, ImageTestTool,
    };
    use axum::body::Bytes;

    const RUN: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E6";

    fn sha(fill: char) -> String {
        fill.to_string().repeat(64)
    }

    fn check(id: &str, status: ImageTestStatus) -> ImageTestCheck {
        ImageTestCheck {
            id: id.into(),
            family: id.split('.').next().unwrap_or(id).into(),
            title: format!("{id} title"),
            status,
            duration_ms: 5,
            messages: vec!["m".into()],
            artifacts: Vec::new(),
        }
    }

    fn report() -> ImageTestReport {
        ImageTestReport {
            schema: IMAGE_TEST_REPORT_SCHEMA,
            run_id: RUN.into(),
            started_at: "2026-09-13T10:00:00Z".into(),
            finished_at: "2026-09-13T10:01:02Z".into(),
            image: ImageTestImage {
                composition: "generic-cloud".into(),
                build_id: "01K4ZNDBMQSQN1EGQHRK0P23Q0".into(),
                closure: None,
                signature_verified: true,
                files: vec![ImageTestFile {
                    path: "generic-cloud.qcow2".into(),
                    sha256: sha('a'),
                    size: 10,
                }],
            },
            tool: ImageTestTool {
                name: "ur-test".into(),
                version: "0.1.0".into(),
                details: Default::default(),
            },
            environment: ImageTestEnvironment {
                name: "q35-ovmf-4g".into(),
                kind: ImageTestEnvironmentKind::Vm,
                description: "qemu".into(),
                profile: Default::default(),
            },
            checks: vec![
                ImageTestCheck {
                    artifacts: vec!["serial.log".into()],
                    ..check("boot.system-running", ImageTestStatus::Pass)
                },
                check("net.pkg-update", ImageTestStatus::Fail),
                check("screen.not-blank", ImageTestStatus::Skip),
            ],
            artifacts: vec![ImageTestArtifact {
                name: "serial.log".into(),
                sha256: sha('b'),
                size: 3,
                media_type: "text/plain".into(),
            }],
        }
    }

    fn refused(r: &ImageTestReport) -> String {
        validate_report(r, RUN).expect_err("report should be refused")
    }

    #[test]
    fn a_well_formed_report_validates() {
        validate_report(&report(), RUN).unwrap();
    }

    #[test]
    fn host_names_are_lowercase_labels() {
        for ok in ["ur-test-1", "lab.lan", "a", "x86-box-07"] {
            assert!(is_host_name(ok), "{ok}");
        }
        for bad in ["", "-lead", ".lead", "Upper", "a/b", "a_b", &"a".repeat(64)] {
            assert!(!is_host_name(bad), "{bad}");
        }
    }

    #[test]
    fn name_segments_cannot_escape_a_directory() {
        for bad in ["..", ".hidden", "a/b", "", "a b"] {
            assert!(!is_name_segment(bad), "{bad}");
        }
        assert!(is_name_segment("desktop.actual.png"));
    }

    #[test]
    fn ulids_must_be_canonical() {
        assert!(is_ulid(RUN));
        assert!(!is_ulid(&RUN.to_lowercase()));
        assert!(!is_ulid("not-a-ulid"));
    }

    #[test]
    fn schema_and_identity_are_enforced() {
        let mut r = report();
        r.schema = 2;
        assert!(refused(&r).contains("schema 2"));

        assert!(validate_report(&report(), "01K4ZQ3VZ8K6H3T1Y0B7C4D5E7")
            .unwrap_err()
            .contains("does not match the path"));

        let mut r = report();
        r.finished_at = "2026-09-13T09:00:00Z".into();
        assert!(refused(&r).contains("before started_at"));

        let mut r = report();
        r.image.composition = "../keys".into();
        assert!(refused(&r).contains("image.composition"));

        let mut r = report();
        r.image.files.clear();
        assert!(refused(&r).contains("image.files is empty"));
    }

    #[test]
    fn checks_are_unique_bounded_and_cite_declared_artifacts() {
        let mut r = report();
        r.checks.clear();
        assert!(refused(&r).contains("no verdict"));

        let mut r = report();
        r.checks.push(check("boot.system-running", ImageTestStatus::Pass));
        assert!(refused(&r).contains("appears twice"));

        let mut r = report();
        r.checks[1].artifacts = vec!["missing.png".into()];
        assert!(refused(&r).contains("does not declare"));

        let mut r = report();
        r.checks[0].messages = vec!["x".repeat(MAX_MESSAGE_BYTES + 1)];
        assert!(refused(&r).contains("exceeds the limit"));

        let mut r = report();
        r.checks[0].messages = vec!["x".into(); MAX_MESSAGES_PER_CHECK + 1];
        assert!(refused(&r).contains("messages exceeds"));
    }

    #[test]
    fn artifacts_are_named_typed_and_sized() {
        let mut r = report();
        r.artifacts[0].media_type = "image/svg+xml".into();
        assert!(refused(&r).contains("media type 'image/svg+xml'"));

        let mut r = report();
        r.artifacts[0].media_type = "text/html".into();
        validate_report(&r, RUN).unwrap();

        let mut r = report();
        r.artifacts[0].size = MAX_BLOB_BYTES + 1;
        assert!(refused(&r).contains("exceeds the limit"));

        let mut r = report();
        r.artifacts[0].name = "../serial.log".into();
        r.checks[0].artifacts.clear();
        assert!(refused(&r).contains("artifact name"));

        let mut r = report();
        let mut twin = r.artifacts[0].clone();
        twin.name = "serial-copy.log".into();
        twin.size = 4;
        r.artifacts.push(twin);
        assert!(refused(&r).contains("two different sizes"));
    }

    #[test]
    fn a_report_without_a_closure_keeps_its_digest() {
        let r = report();
        assert!(!serde_json::to_string(&r).unwrap().contains("closure"));
        let mut named = r.clone();
        named.image.closure = Some("gnome".into());
        validate_report(&named, RUN).unwrap();
        assert_ne!(report_digest(&r), report_digest(&named), "a replay that adds it is a change");
        named.image.closure = Some("../gnome".into());
        assert!(refused(&named).contains("image.closure"));
    }

    #[test]
    fn a_closure_is_named_for_the_directory_holding_its_store() {
        assert_eq!(
            closure_name(Path::new("/var/lib/dispatcher/designer/closures/gnome-51/store")).as_deref(),
            Some("gnome-51")
        );
        assert_eq!(closure_name(Path::new("/store")), None);
    }

    fn closure_compose(store: &crate::state_sqlite::SqliteStateStore, build_id: &str, closure_store: &Path) {
        use autobuilder_api::{BuildMode, Job, JobState, Run, RunSummary, Trigger};
        let run = Run {
            id: format!("r-{build_id}").as_str().into(),
            trigger: Trigger::Scheduled,
            mode: BuildMode::Release,
            kind: JobKind::Compose,
            registry: crate::scheduler_local::CLOSURE_COMPOSITION_RUN_REGISTRY.into(),
            registry_sha: "aa".into(),
            stage_repo: "Common".into(),
            started_at: "2026-09-12T00:00:00Z".into(),
            finished_at: None,
            summary: RunSummary { recipes_total: 1, recipes_ok: 1, recipes_fail: 0, recipes_skip: 0 },
            recipe_path: None,
        };
        let job = Job {
            id: build_id.into(),
            run_id: run.id.clone(),
            recipe: "live-usb".into(),
            kind: JobKind::Compose,
            state: JobState::Succeeded,
            started_at: None,
            finished_at: None,
            duration_s: None,
            artifacts: Vec::new(),
            log_path: None,
            failure_kind: None,
            version: String::new(),
            release: 0,
            check: None,
        };
        store
            .create_run_with_jobs(&run, &[job], Some(closure_store.to_str().unwrap()), None)
            .unwrap();
    }

    fn publish(closure_store: &Path, build_id: &str, latest: bool) {
        let comp = closure_store.with_file_name("images").join("live-usb");
        let dir = comp.join("builds").join(build_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("image.json"),
            serde_json::to_vec(&serde_json::json!({
                "schema": 1, "composition": "live-usb", "type": "disk", "build_id": build_id,
                "run_id": "r", "started_at": "t", "finished_at": "t", "composition_sha256": "aa",
                "closure": [], "artifact": "a", "files": [], "total_bytes": 0,
            }))
            .unwrap(),
        )
        .unwrap();
        if latest {
            let _ = std::fs::remove_file(comp.join("latest"));
            std::os::unix::fs::symlink(format!("builds/{build_id}"), comp.join("latest")).unwrap();
        }
    }

    #[test]
    fn a_reaped_closure_builds_results_are_pruned_by_the_sweep() {
        use crate::state::ImageTestInsert;
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let blobs = BlobStore::new(&tmp.path().join("test-results"));
        let closures = tmp.path().join("closures");
        let (kept, reaped) = ("01K4ZNDBMQSQN1EGQHRK0P23Q1", "01K4ZNDBMQSQN1EGQHRK0P23Q2");
        for (i, (closure, build)) in [("gnome", kept), ("kde", reaped)].into_iter().enumerate() {
            let cstore = closures.join(closure).join("store");
            std::fs::create_dir_all(&cstore).unwrap();
            closure_compose(&store, build, &cstore);
            publish(&cstore, build, true);
            let mut r = report();
            r.run_id = format!("01K4ZQ3VZ8K6H3T1Y0B7C4D5E{i}");
            r.image.composition = "live-usb".into();
            r.image.build_id = build.into();
            r.artifacts[0].sha256 = sha_of(closure.as_bytes());
            assert_eq!(
                locate_build(&store, None, "live-usb", build).unwrap(),
                BuildLocation::Found {
                    images_root: cstore.with_file_name("images"),
                    closure: Some(closure.to_string())
                }
            );
            let (run, checks, artifacts) = records(&r, "lab-1", Some(closure), "t");
            assert_eq!(
                store.insert_image_test_run(&run, "{}", &checks, &artifacts).unwrap(),
                ImageTestInsert::Inserted
            );
            std::fs::create_dir_all(blobs.path(&artifacts[0].sha256).parent().unwrap()).unwrap();
            std::fs::write(blobs.path(&artifacts[0].sha256), b"x").unwrap();
        }

        assert_eq!(prune_closure_results(&store, &blobs).unwrap(), 0, "both builds are on disk");
        std::fs::remove_dir_all(closures.join("kde")).unwrap();
        assert_eq!(locate_build(&store, None, "live-usb", reaped).unwrap(), BuildLocation::Gone);
        assert_eq!(prune_closure_results(&store, &blobs).unwrap(), 1);
        assert_eq!(
            store.image_test_closure_builds().unwrap(),
            [("live-usb".to_string(), kept.to_string())]
        );
        assert!(!blobs.contains(&sha_of(b"kde")));
        assert!(blobs.contains(&sha_of(b"gnome")));
        assert_eq!(
            locate_build(&store, None, "live-usb", "01K4ZNDBMQSQN1EGQHRK0P23Q9").unwrap(),
            BuildLocation::Unknown
        );
    }

    #[test]
    fn closure_images_list_each_compositions_latest_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::state_sqlite::SqliteStateStore::open_in_memory().unwrap();
        let closures = tmp.path().join("closures");
        let at = |c: &str| closures.join(c).join("store");
        for (closure, build, latest) in [
            ("gnome", "01K4ZNDBMQSQN1EGQHRK0P23Q1", true),
            ("gnome", "01K4ZNDBMQSQN1EGQHRK0P23Q3", false),
            ("kde", "01K4ZNDBMQSQN1EGQHRK0P23Q2", true),
            ("empty", "01K4ZNDBMQSQN1EGQHRK0P23Q4", false),
            ("abandoned", "01K4ZNDBMQSQN1EGQHRK0P23Q6", true),
        ] {
            std::fs::create_dir_all(at(closure)).unwrap();
            closure_compose(&store, build, &at(closure));
            if closure != "empty" {
                publish(&at(closure), build, latest);
            }
        }
        std::fs::write(closures.join("abandoned").join(CLOSED_MARKER), "abandoned\n").unwrap();
        std::fs::create_dir_all(at("reaped")).unwrap();
        closure_compose(&store, "01K4ZNDBMQSQN1EGQHRK0P23Q5", &at("reaped"));
        std::fs::remove_dir_all(closures.join("reaped")).unwrap();
        let comp = at("kde").with_file_name("images").join("live-usb");
        std::fs::write(
            comp.join("index.json"),
            br#"{"builds":[{"build_id":"01K4ZNDBMQSQN1EGQHRK0P23Q2","finished_at":"t","artifact":"a","total_bytes":0,"closure_fingerprint":"f","composition_sha256":"c","latest":true,"patched":true}]}"#,
        )
        .unwrap();

        let got = closure_images(&store).unwrap();
        let flat: Vec<(&str, &str, &str, bool)> = got
            .closures
            .iter()
            .flat_map(|c| {
                c.compositions
                    .iter()
                    .map(move |p| (c.name.as_str(), p.name.as_str(), p.latest.as_str(), p.patched))
            })
            .collect();
        assert_eq!(
            flat,
            vec![
                ("kde", "live-usb", "01K4ZNDBMQSQN1EGQHRK0P23Q2", true),
                ("gnome", "live-usb", "01K4ZNDBMQSQN1EGQHRK0P23Q1", false),
            ],
            "latest, not the newest build; no closure without images, none designer closed"
        );
    }

    #[test]
    fn counts_and_verdict_come_from_the_checks() {
        let r = report();
        let c = counts(&r);
        assert_eq!((c.pass, c.fail, c.skip, c.error), (1, 1, 1, 0));
        assert!(!passed(&c));
        assert!(passed(&ImageTestCounts { pass: 3, skip: 2, ..Default::default() }));
        assert!(!passed(&ImageTestCounts { error: 1, ..Default::default() }));
    }

    #[test]
    fn digest_survives_reserialization_and_sees_changes() {
        let r = report();
        let reparsed: ImageTestReport =
            serde_json::from_str(&serde_json::to_string_pretty(&r).unwrap()).unwrap();
        assert_eq!(report_digest(&r), report_digest(&reparsed));
        let mut changed = r.clone();
        changed.checks[1].status = ImageTestStatus::Pass;
        assert_ne!(report_digest(&r), report_digest(&changed));
    }

    #[test]
    fn tested_files_must_match_the_manifest() {
        let manifest = vec![ArtifactFile {
            path: "generic-cloud.qcow2".into(),
            sha256: sha('a'),
            size: 10,
        }];
        let r = report();
        files_match_manifest(&r.image.files, &manifest).unwrap();

        let mut other = r.image.files.clone();
        other[0].sha256 = sha('c');
        assert!(files_match_manifest(&other, &manifest).unwrap_err().contains("this build's is"));

        let mut stray = r.image.files.clone();
        stray[0].path = "other.qcow2".into();
        assert!(files_match_manifest(&stray, &manifest).unwrap_err().contains("not a file of this build"));
    }

    #[test]
    fn records_normalize_timestamps_to_utc_seconds() {
        let mut r = report();
        r.started_at = "2026-09-13T12:00:00.250+02:00".into();
        r.finished_at = "2026-09-13T12:01:02.9+02:00".into();
        let (run, checks, artifacts) = records(&r, "lab-1", Some("gnome"), "2026-09-13T10:05:00Z");
        assert_eq!(run.closure.as_deref(), Some("gnome"));
        assert_eq!(run.started_at, "2026-09-13T10:00:00Z");
        assert_eq!(run.finished_at, "2026-09-13T10:01:02Z");
        assert_eq!(run.host, "lab-1");
        assert_eq!(checks.iter().map(|c| c.ord).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(artifacts[0].sha256, sha('b'));
    }

    fn run_summary(host: &str, env: &str, run_id: &str, finished: &str, passed: bool) -> ImageTestRunSummary {
        ImageTestRunSummary {
            run_id: run_id.into(),
            host: host.into(),
            composition: "generic-cloud".into(),
            build_id: "b1".into(),
            closure: None,
            environment: env.into(),
            environment_kind: ImageTestEnvironmentKind::Vm,
            started_at: finished.into(),
            finished_at: finished.into(),
            received_at: finished.into(),
            signature_verified: true,
            counts: ImageTestCounts {
                pass: 1,
                fail: u32::from(!passed),
                ..Default::default()
            },
            passed,
            complete: true,
            reaped: false,
        }
    }

    #[test]
    fn only_the_newest_run_of_a_pair_counts() {
        let runs = vec![
            run_summary("lab-2", "vm", "R3", "2026-09-13T10:00:00Z", true),
            run_summary("lab-1", "vm", "R1", "2026-09-13T09:00:00Z", false),
            run_summary("lab-1", "vm", "R2", "2026-09-13T11:00:00Z", true),
            run_summary("lab-1", "metal", "R4", "2026-09-13T08:00:00Z", false),
        ];
        let newest = newest_per_pair(runs);
        let ids: Vec<&str> = newest.iter().map(|r| r.run_id.as_str()).collect();
        assert_eq!(ids, vec!["R4", "R2", "R3"]);
    }

    #[test]
    fn a_build_headline_counts_pairs_not_runs() {
        let mut unverified = run_summary("lab-3", "vm", "R5", "2026-09-13T12:00:00Z", true);
        unverified.signature_verified = false;
        unverified.complete = false;
        let runs = vec![
            run_summary("lab-1", "vm", "R1", "2026-09-13T09:00:00Z", false),
            run_summary("lab-1", "vm", "R2", "2026-09-13T11:00:00Z", true),
            run_summary("lab-2", "vm", "R3", "2026-09-13T10:00:00Z", false),
            unverified,
        ];
        let out = build_summaries(runs);
        assert_eq!(out.len(), 1);
        let b = &out[0];
        assert_eq!((b.reporting, b.passing, b.failing), (3, 2, 1));
        assert_eq!((b.incomplete, b.unverified), (1, 1));
        assert_eq!(b.latest_report_at, "2026-09-13T12:00:00Z");
    }

    #[test]
    fn builds_are_listed_newest_build_first() {
        let mut older = run_summary("lab-1", "vm", "R1", "2026-09-13T09:00:00Z", true);
        older.build_id = "01K4Z00000000000000000000A".into();
        let mut newer = run_summary("lab-1", "vm", "R2", "2026-09-13T08:00:00Z", true);
        newer.build_id = "01K4Z00000000000000000000B".into();
        let out = build_summaries(vec![older, newer]);
        assert_eq!(out[0].build_id, "01K4Z00000000000000000000B");
    }

    #[test]
    fn the_matrix_aligns_statuses_with_runs() {
        let runs = vec![
            run_summary("lab-2", "vm", "R2", "2026-09-13T10:00:00Z", true),
            run_summary("lab-1", "vm", "R1", "2026-09-13T10:00:00Z", false),
        ];
        let rec = |run: &str, ord: u32, id: &str, status| ImageTestCheckRecord {
            run_id: run.into(),
            ord,
            check_id: id.into(),
            family: "f".into(),
            title: "t".into(),
            status,
            duration_ms: 1,
        };
        let mut checks = HashMap::new();
        checks.insert(
            "R1".to_string(),
            vec![rec("R1", 0, "boot.a", ImageTestStatus::Pass), rec("R1", 1, "net.b", ImageTestStatus::Fail)],
        );
        checks.insert(
            "R2".to_string(),
            vec![rec("R2", 0, "boot.a", ImageTestStatus::Pass), rec("R2", 1, "screen.c", ImageTestStatus::Skip)],
        );
        let view = build_view("generic-cloud", "b1", None, runs, &checks);
        assert_eq!(view.runs.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(), vec!["lab-1", "lab-2"]);
        let row = |id: &str| view.checks.iter().find(|c| c.id == id).unwrap().statuses.clone();
        assert_eq!(row("boot.a"), vec![Some(ImageTestStatus::Pass), Some(ImageTestStatus::Pass)]);
        assert_eq!(row("net.b"), vec![Some(ImageTestStatus::Fail), None]);
        assert_eq!(row("screen.c"), vec![None, Some(ImageTestStatus::Skip)]);
        assert_eq!(view.checks.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), vec!["boot.a", "net.b", "screen.c"]);
    }

    #[test]
    fn stored_tokens_match_the_wire_spelling() {
        for s in [
            ImageTestStatus::Pass,
            ImageTestStatus::Fail,
            ImageTestStatus::Skip,
            ImageTestStatus::Error,
        ] {
            assert_eq!(parse_status(status_token(s)), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), status_token(s));
        }
        for k in [
            ImageTestEnvironmentKind::Vm,
            ImageTestEnvironmentKind::Container,
            ImageTestEnvironmentKind::Hardware,
        ] {
            assert_eq!(parse_kind(kind_token(k)), Some(k));
            assert_eq!(serde_json::to_value(k).unwrap(), kind_token(k));
        }
        assert_eq!(parse_status("ok"), None);
        assert_eq!(parse_kind("metal"), None);
    }

    #[test]
    fn results_sit_beside_the_image_store() {
        assert_eq!(
            results_root_beside(Path::new("/var/lib/dispatcher/images")),
            Path::new("/var/lib/dispatcher/test-results")
        );
    }

    fn body(parts: &[&'static [u8]]) -> impl tokio_stream::Stream<Item = Result<Bytes, std::io::Error>> + Unpin {
        tokio_stream::iter(parts.iter().map(|p| Ok(Bytes::from_static(p))).collect::<Vec<_>>())
    }

    fn sha_of(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn leftovers(store: &BlobStore, sha: &str) -> Vec<String> {
        let dir = store.path(sha).parent().unwrap().to_path_buf();
        std::fs::read_dir(dir)
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_blob_lands_only_when_its_digest_and_size_match() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BlobStore::new(tmp.path());
        let good = sha_of(b"hello world");

        store.put(&good, 11, body(&[b"hello ", b"world"])).await.unwrap();
        assert!(store.contains(&good));
        assert_eq!(std::fs::read(store.path(&good)).unwrap(), b"hello world");
        assert_eq!(leftovers(&store, &good), vec![good.clone()]);

        store.remove(&good).unwrap();
        store.remove(&good).unwrap();
        assert!(!store.contains(&good));
    }

    #[tokio::test]
    async fn a_lying_or_torn_upload_leaves_nothing_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BlobStore::new(tmp.path());
        let claimed = sha_of(b"hello world");

        let e = store.put(&claimed, 11, body(&[b"hello there"])).await.unwrap_err();
        assert!(matches!(e, BlobError::DigestMismatch { .. }), "{e}");

        let e = store.put(&claimed, 11, body(&[b"hello"])).await.unwrap_err();
        assert!(matches!(e, BlobError::SizeMismatch { got: 5, declared: 11 }), "{e}");

        let e = store.put(&claimed, 11, body(&[b"hello world", b"!"])).await.unwrap_err();
        assert!(matches!(e, BlobError::TooLarge { declared: 11 }), "{e}");

        assert!(!store.contains(&claimed));
        assert!(leftovers(&store, &claimed).is_empty());
    }
}
