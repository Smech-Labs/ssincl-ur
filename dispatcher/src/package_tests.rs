//! Package test results: report validation, the record and base checks,
//! retention. docs/design/package-test-results.md.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use autobuilder_api::{
    ImageTestEnvironmentKind, PACKAGE_TEST_REPORT_SCHEMA, PackageTestReason, PackageTestReport,
    PackageTestRunSummary,
};
use sha2::{Digest, Sha256};

use crate::image_tests::{
    is_environment_name, is_name_segment, is_sha256_hex, is_ulid, normalized, parse_time,
    passed, validate_artifacts, validate_checks,
};
use crate::state::{ImageTestArtifactRow, PackageTestRunRecord, StateStore};

pub const MAX_INPUTS: usize = 2000;

/// Beside `test-results/` and `repro-results/`, apart from both so reaping
/// one never counts references in another.
pub const RESULTS_DIR: &str = "package-results";

pub fn results_root_beside_state(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map_or_else(|| state_dir.join(RESULTS_DIR), |p| p.join(RESULTS_DIR))
}

pub fn reason_token(r: PackageTestReason) -> &'static str {
    match r {
        PackageTestReason::Closure => "closure",
        PackageTestReason::Baseline => "baseline",
        PackageTestReason::Rdep => "rdep",
        PackageTestReason::Promoted => "promoted",
        PackageTestReason::Confirm => "confirm",
        PackageTestReason::TestsChanged => "tests-changed",
        PackageTestReason::InputsChanged => "inputs-changed",
        PackageTestReason::Recheck => "recheck",
        PackageTestReason::Manual => "manual",
    }
}

pub fn parse_reason(s: &str) -> Option<PackageTestReason> {
    use PackageTestReason as R;
    [
        R::Closure, R::Baseline, R::Rdep, R::Promoted, R::Confirm, R::TestsChanged,
        R::InputsChanged, R::Recheck, R::Manual,
    ]
    .into_iter()
    .find(|r| reason_token(*r) == s)
}

fn is_lower_hex(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Refuse a report that breaks docs/design/package-test-results.md, "The
/// package report". Whether the record and the base are published is
/// checked separately, against the filesystem.
pub fn validate_report(r: &PackageTestReport, path_run_id: &str) -> Result<(), String> {
    if r.kind != "package" {
        return Err(format!("kind '{}' is not a package report", r.kind));
    }
    if r.schema != PACKAGE_TEST_REPORT_SCHEMA {
        return Err(format!(
            "schema {} is not supported; this daemon reads {PACKAGE_TEST_REPORT_SCHEMA}",
            r.schema
        ));
    }
    if r.run_id != path_run_id {
        return Err(format!("run_id '{}' does not match the path's '{path_run_id}'", r.run_id));
    }
    if !is_ulid(&r.run_id) {
        return Err(format!("run_id '{}' is not a ULID", r.run_id));
    }
    let started = parse_time("started_at", &r.started_at)?;
    let finished = parse_time("finished_at", &r.finished_at)?;
    if finished < started {
        return Err("finished_at is before started_at".into());
    }

    let p = &r.package;
    if !is_sha256_hex(&p.record) {
        return Err("package.record is not 64 lowercase hex".into());
    }
    if p.name.is_empty() || p.version.is_empty() || p.arch.is_empty() {
        return Err("package.name, version and arch are required".into());
    }
    if let Some(c) = p.closure.as_deref().filter(|c| !is_name_segment(c)) {
        return Err(format!("package.closure '{c}' is not a valid closure name"));
    }
    if p.inputs.len() > MAX_INPUTS {
        return Err(format!(
            "{} package.inputs exceeds the limit of {MAX_INPUTS}",
            p.inputs.len()
        ));
    }
    for i in &p.inputs {
        if i.name.is_empty() || i.version.is_empty() {
            return Err("package.inputs: every entry needs a name and a version".into());
        }
        if let Some(d) = i.digest.as_deref().filter(|d| !is_sha256_hex(d)) {
            return Err(format!("package.inputs '{}': digest '{d}' is not 64 lowercase hex", i.name));
        }
    }

    if !is_name_segment(&r.base.composition) || !is_name_segment(&r.base.build_id) {
        return Err(format!(
            "base '{}/{}' is not a valid composition and build id",
            r.base.composition, r.base.build_id
        ));
    }

    let l = &r.library;
    if !l.verified {
        return Err(
            "library.verified is false: a run against an unverified (working-tree) library \
             cannot be reproduced by anyone else"
                .into(),
        );
    }
    if !is_lower_hex(&l.revision, 64) {
        return Err("library.revision is not lowercase hex".into());
    }
    if !is_sha256_hex(&l.index_sha256) || !is_sha256_hex(&l.tests_digest) {
        return Err("library.index_sha256 and tests_digest are 64 lowercase hex".into());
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
    if r.environment.kind == ImageTestEnvironmentKind::Hardware {
        return Err("environment.kind is container or vm for a package test".into());
    }
    let names: HashSet<&str> = validate_artifacts(&r.artifacts)?;
    validate_checks(&r.checks, &names)
}

/// Compared on replay, over the parsed report, as for image tests.
pub fn report_digest(r: &PackageTestReport) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(r).unwrap_or_default()))
}

/// The rows one validated report becomes. `host` is the token's `sub`.
pub fn records(
    r: &PackageTestReport,
    host: &str,
    received_at: &str,
) -> (PackageTestRunRecord, Vec<ImageTestArtifactRow>) {
    let p = &r.package;
    let run = PackageTestRunRecord {
        run_id: r.run_id.clone(),
        host: host.to_string(),
        record: p.record.clone(),
        name: p.name.clone(),
        version: p.version.clone(),
        release: p.release,
        arch: p.arch.clone(),
        closure: p.closure.clone(),
        reason: p.reason,
        tests_digest: r.library.tests_digest.clone(),
        library_revision: r.library.revision.clone(),
        index_sha256: r.library.index_sha256.clone(),
        base_composition: r.base.composition.clone(),
        base_build_id: r.base.build_id.clone(),
        environment: r.environment.name.clone(),
        environment_kind: r.environment.kind,
        started_at: normalized(&r.started_at),
        finished_at: normalized(&r.finished_at),
        received_at: received_at.to_string(),
        counts: crate::image_tests::check_counts(&r.checks),
        report_sha256: report_digest(r),
    };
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
    (run, artifacts)
}

pub fn summary(rec: &PackageTestRunRecord, complete: bool) -> PackageTestRunSummary {
    PackageTestRunSummary {
        run_id: rec.run_id.clone(),
        host: rec.host.clone(),
        record: rec.record.clone(),
        name: rec.name.clone(),
        version: rec.version.clone(),
        release: rec.release,
        arch: rec.arch.clone(),
        closure: rec.closure.clone(),
        reason: rec.reason,
        tests_digest: rec.tests_digest.clone(),
        library_revision: rec.library_revision.clone(),
        base_composition: rec.base_composition.clone(),
        base_build_id: rec.base_build_id.clone(),
        environment: rec.environment.clone(),
        environment_kind: rec.environment_kind,
        started_at: rec.started_at.clone(),
        finished_at: rec.finished_at.clone(),
        received_at: rec.received_at.clone(),
        counts: rec.counts,
        passed: passed(&rec.counts),
        complete,
    }
}

/// The closure store named `closure`, from the closure stores closure
/// composes recorded: the only ones the dispatcher knows of.
pub fn closure_store(store: &dyn StateStore, closure: &str) -> Result<Option<PathBuf>, crate::Error> {
    Ok(store
        .closure_compose_stores()?
        .into_iter()
        .map(PathBuf::from)
        .find(|s| crate::image_tests::closure_name(s).as_deref() == Some(closure)))
}

/// Drop the results whose record no repo publishes any more, or, for a
/// closure's build, whose closure store no longer holds it; then the blobs
/// only they cited. With no repo root on disk at all no repo build is
/// reaped: a missing mount must not read as every build retired.
pub fn reap(
    store: &dyn StateStore,
    repo_roots: &[PathBuf],
    blobs: &crate::image_tests::BlobStore,
) -> Result<usize, crate::Error> {
    let any_root = repo_roots.iter().any(|r| r.is_dir());
    let mut gone = Vec::new();
    for run in store.package_test_runs(None)? {
        let published = match &run.closure {
            None => !any_root || crate::repro_tests::find_record(repo_roots, &run.record).is_some(),
            Some(c) => closure_store(store, c)?
                .is_some_and(|s| crate::repro_tests::find_record(&[s], &run.record).is_some()),
        };
        if !published {
            gone.push(run.run_id);
        }
    }
    if gone.is_empty() {
        return Ok(0);
    }
    for sha in store.forget_package_test_runs(&gone)? {
        blobs.remove(&sha).map_err(|e| crate::Error::State {
            message: format!("remove package-test blob {sha}: {e}"),
        })?;
    }
    Ok(gone.len())
}

// -- The test library: its signed index.json, read as data. --

pub const LIBRARY_INDEX: &str = "index.json";
pub const LIBRARY_INDEX_SIG: &str = "index.json.sig";
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;
/// A package the index gives no entry of its own.
pub const DEFAULT_TARGET: &str = "container";

#[derive(Debug, Clone, Eq, PartialEq, serde::Deserialize)]
pub struct LibraryPackage {
    pub digest: String,
    #[serde(default = "default_target")]
    pub target: String,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub harness: Option<u32>,
}

fn default_target() -> String {
    DEFAULT_TARGET.to_string()
}

#[derive(Debug, Clone, Eq, PartialEq, serde::Deserialize)]
pub struct LibraryDerived {
    pub digest: String,
}

/// The fields of `index.json` the dispatcher schedules from; the rest
/// (the bundle) is the harness's.
#[derive(Debug, Clone, Eq, PartialEq, serde::Deserialize)]
pub struct LibraryIndex {
    pub schema: u32,
    pub revision: String,
    #[serde(default)]
    pub created_at: String,
    pub harness: u32,
    pub derived: LibraryDerived,
    #[serde(default)]
    pub packages: BTreeMap<String, LibraryPackage>,
}

impl LibraryIndex {
    /// sha256 of `<derived.digest>:<packages[name].digest>`, empty on the
    /// right for a package with no entry.
    pub fn tests_digest(&self, name: &str) -> String {
        let own = self.packages.get(name).map_or("", |p| p.digest.as_str());
        hex::encode(Sha256::digest(format!("{}:{own}", self.derived.digest).as_bytes()))
    }

    pub fn target(&self, name: &str) -> &str {
        self.packages.get(name).map_or(DEFAULT_TARGET, |p| p.target.as_str())
    }

    pub fn harness(&self, name: &str) -> u32 {
        self.packages.get(name).and_then(|p| p.harness).unwrap_or(self.harness)
    }

    pub fn has_own_tests(&self, name: &str) -> bool {
        self.packages.contains_key(name)
    }
}

pub fn parse_index(bytes: &[u8]) -> Result<LibraryIndex, String> {
    let index: LibraryIndex =
        serde_json::from_slice(bytes).map_err(|e| format!("index.json does not parse: {e}"))?;
    if index.schema != 1 {
        return Err(format!("index.json schema {} is not supported; this daemon reads 1", index.schema));
    }
    if !is_lower_hex(&index.revision, 64) {
        return Err("index.json revision is not lowercase hex".into());
    }
    if !is_sha256_hex(&index.derived.digest) {
        return Err("index.json derived.digest is not 64 lowercase hex".into());
    }
    if let Some((name, _)) = index.packages.iter().find(|(_, p)| !is_sha256_hex(&p.digest)) {
        return Err(format!("index.json packages.{name}.digest is not 64 lowercase hex"));
    }
    Ok(index)
}

/// `index.json.sig` is one line, `ed25519 <key-id> <128 hex>`, over the
/// exact bytes of `index.json`: the format of `image.json.sig`, and the key
/// id is the first 8 bytes of sha256 over the public key, as there.
pub fn verify_signature(body: &[u8], sig: &str, key_hex: &str) -> Result<(), String> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let key: [u8; 32] = hex::decode(key_hex)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("library_key is not 64 hex")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|e| format!("library_key: {e}"))?;
    let fields: Vec<&str> = sig.trim_end_matches('\n').split(' ').collect();
    let [alg, kid, sig_hex] = fields.as_slice() else {
        return Err("index.json.sig is not one line of `ed25519 <key-id> <signature>`".into());
    };
    if *alg != "ed25519" {
        return Err(format!("index.json.sig algorithm '{alg}' is not ed25519"));
    }
    let want = hex::encode(&Sha256::digest(key.as_bytes())[..8]);
    if *kid != want {
        return Err(format!("index.json.sig is by key {kid}, not the library key {want}"));
    }
    let raw: [u8; 64] = hex::decode(sig_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("index.json.sig signature is not 128 hex")?;
    key.verify(body, &Signature::from_bytes(&raw))
        .map_err(|_| "index.json.sig does not verify over index.json".to_string())
}

/// A verified index and when it was read.
#[derive(Debug, Clone)]
pub struct LoadedIndex {
    pub index: LibraryIndex,
    pub index_sha256: String,
    pub fetched_at: String,
}

/// The last index that verified, and why the latest refresh failed if it
/// did. Nothing is ever scheduled from an index that did not verify.
#[derive(Debug, Default)]
pub struct Library {
    current: std::sync::Mutex<Option<std::sync::Arc<LoadedIndex>>>,
    last_error: std::sync::Mutex<Option<String>>,
}

impl Library {
    pub fn current(&self) -> Option<std::sync::Arc<LoadedIndex>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Verify and take `body`; a failure keeps the last good index.
    pub fn accept(&self, body: &[u8], sig: &str, key_hex: &str, now: &str) -> Result<(), String> {
        let outcome = verify_signature(body, sig, key_hex).and_then(|()| parse_index(body));
        match outcome {
            Ok(index) => {
                let loaded = LoadedIndex {
                    index,
                    index_sha256: hex::encode(Sha256::digest(body)),
                    fetched_at: now.to_string(),
                };
                *self.current.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(loaded));
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                Ok(())
            }
            Err(e) => {
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Fetch `index.json` and its signature from under `library_url` and
    /// take them if they verify.
    pub fn refresh(
        &self,
        cfg: &crate::config::PackageTestsConfig,
        fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>,
        now: &str,
    ) -> Result<(), String> {
        if !cfg.missing_library_keys().is_empty() {
            return Err("no library configured".into());
        }
        let base = if cfg.library_url.ends_with('/') {
            cfg.library_url.clone()
        } else {
            format!("{}/", cfg.library_url)
        };
        let got = fetch(&format!("{base}{LIBRARY_INDEX}")).and_then(|body| {
            let sig = fetch(&format!("{base}{LIBRARY_INDEX_SIG}"))?;
            let sig = String::from_utf8(sig).map_err(|_| "index.json.sig is not text".to_string())?;
            Ok((body, sig))
        });
        match got {
            Ok((body, sig)) => self.accept(&body, &sig, &cfg.library_key, now),
            Err(e) => {
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.clone());
                Err(e)
            }
        }
    }
}

/// What the daemon keeps for package tests between requests: the policy,
/// the library, and `next`'s holds and recheck budgets, all in memory.
#[derive(Debug, Default)]
pub struct PackageTestsState {
    pub config: crate::config::PackageTestsConfig,
    pub library: Library,
    pub holds: std::sync::Mutex<Holds>,
    pub budgets: std::sync::Mutex<Budgets>,
    universe: std::sync::Mutex<Option<(std::time::Instant, Vec<RepoRoot>, Vec<Subject>)>>,
}

impl PackageTestsState {
    pub fn new(config: crate::config::PackageTestsConfig) -> Self {
        PackageTestsState { config, ..Default::default() }
    }
}

/// `(record, closure)` -> `(host, until)`, in unix seconds. A restart
/// forgets them, which costs at most some duplicated work.
pub type Holds = BTreeMap<(String, Option<String>), (String, i64)>;

/// Per host: the UTC day and the recheck seconds handed it that day.
pub type Budgets = BTreeMap<String, (i64, u64)>;

/// GET `url` over the system's proxy route, bounded in size and time.
pub fn http_fetch(url: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let route = net_proxy::Route::for_url(url).map_err(|e| format!("{url}: {e}"))?;
    let builder = system_tls::apply(ureq::AgentBuilder::new()).timeout(std::time::Duration::from_secs(30));
    let agent = route.apply(builder).build();
    let resp = agent.get(url).call().map_err(|e| format!("{url}: {e}{}", route.via()))?;
    let mut body = Vec::new();
    resp.into_reader()
        .take(MAX_INDEX_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("{url}: {e}"))?;
    if body.len() as u64 > MAX_INDEX_BYTES {
        return Err(format!("{url}: larger than {MAX_INDEX_BYTES} bytes"));
    }
    Ok(body)
}

// -- What is due: GET /api/v1/package-tests/next. --

/// A realizing stage repo, as `next` reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRoot {
    pub root: PathBuf,
    pub registry: String,
    /// Where test hosts install from.
    pub url: String,
}

/// A build a realizing repo pins now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub record: String,
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub registry: String,
    pub repo: String,
}

/// The registries whose builds get `inputs-changed` and `recheck`.
pub const BASE_REGISTRY: &str = "base";
pub const COMMON_REGISTRY: &str = "common";

/// Where a repo root is served: its path under the repos directory, joined
/// onto `repos_url`, or onto the library URL's origin when that is unset.
pub fn repo_url(cfg: &crate::config::PackageTestsConfig, repos_dir: &Path, root: &Path, name: &str) -> String {
    let base = if !cfg.repos_url.is_empty() {
        cfg.repos_url.trim_end_matches('/').to_string()
    } else {
        let after_scheme = cfg.library_url.find("://").map_or(0, |i| i + 3);
        let end = cfg.library_url[after_scheme..].find('/').map_or(cfg.library_url.len(), |i| i + after_scheme);
        cfg.library_url[..end].to_string()
    };
    let rel = root
        .strip_prefix(repos_dir)
        .ok()
        .and_then(|r| r.to_str())
        .filter(|r| !r.is_empty())
        .map_or_else(|| name.to_string(), str::to_string);
    format!("{base}/{rel}/")
}

/// Every build the realizing repos pin, once per record; a record pinned
/// by two repos is the first's.
pub fn subjects(roots: &[RepoRoot]) -> Vec<Subject> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in roots {
        for b in crate::repro_tests::published_builds(std::slice::from_ref(&r.root)) {
            if seen.insert(b.record.clone()) {
                out.push(Subject {
                    record: b.record,
                    name: b.name,
                    version: b.version,
                    release: b.release,
                    arch: b.arch,
                    registry: r.registry.clone(),
                    repo: r.url.clone(),
                });
            }
        }
    }
    out
}

/// Walking every pin is a few thousand small reads; reused this long.
const UNIVERSE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

impl PackageTestsState {
    /// [`subjects`], reused for [`UNIVERSE_TTL`] per set of roots.
    pub fn cached_subjects(&self, roots: &[RepoRoot]) -> Vec<Subject> {
        let mut slot = self.universe.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, r, subjects)) = slot.as_ref()
            && r == roots
            && at.elapsed() < UNIVERSE_TTL
        {
            return subjects.clone();
        }
        let fresh = subjects(roots);
        *slot = Some((std::time::Instant::now(), roots.to_vec(), fresh.clone()));
        fresh
    }

    /// A result arrived: whoever held the subject is done with it.
    pub fn release(&self, record: &str, closure: Option<&str>) {
        self.holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(record.to_string(), closure.map(str::to_string)));
    }
}

/// The `[package_tests]` policy as the picker reads it.
#[derive(Debug, Clone)]
pub struct NextPolicy {
    pub recheck_share: f64,
    pub recheck_secs_per_day: u64,
    pub recheck_base_secs: i64,
    pub recheck_common_secs: i64,
    pub confirm_after_secs: u64,
    pub confirm_max_secs: u64,
    pub max_secs: u64,
    pub exclude: Vec<String>,
}

impl NextPolicy {
    pub fn from_config(c: &crate::config::PackageTestsConfig) -> NextPolicy {
        NextPolicy {
            recheck_share: c.recheck_share.get(),
            recheck_secs_per_day: c.recheck_hours_per_day.saturating_mul(3600),
            recheck_base_secs: c.recheck_base_days.saturating_mul(86_400).min(i64::MAX as u64) as i64,
            recheck_common_secs: c.recheck_common_days.saturating_mul(86_400).min(i64::MAX as u64) as i64,
            confirm_after_secs: c.confirm_after_secs,
            confirm_max_secs: c.confirm_max_secs,
            max_secs: c.max_secs,
            exclude: c.exclude.clone(),
        }
    }
}

/// One `next` request.
#[derive(Debug, Clone)]
pub struct NextAsk<'a> {
    pub host: &'a str,
    pub now: i64,
    pub count: usize,
    pub targets: &'a [String],
    pub arch: Option<&'a str>,
    pub harness: u32,
    pub max_secs: u64,
    /// Orders the untested subjects.
    pub seed: u64,
}

/// One subject `next` picked, before it is put on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    pub subject: Subject,
    pub reason: PackageTestReason,
    pub target: String,
    pub tests_digest: String,
    pub estimated_secs: u64,
    pub hold_until: i64,
}

/// Where each class's subjects queue, in the order a request is filled.
const CLASSES: [PackageTestReason; 5] = [
    PackageTestReason::Promoted,
    PackageTestReason::Confirm,
    PackageTestReason::TestsChanged,
    PackageTestReason::InputsChanged,
    PackageTestReason::Recheck,
];

/// Unix seconds as the whole-second UTC RFC3339 every stored time uses.
pub fn utc_at(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(|t| crate::image_tests::normalized(&t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()))
        .unwrap_or_default()
}

fn epoch(s: &str) -> i64 {
    crate::compose_converge::parse_rfc3339_epoch(s).unwrap_or(0)
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let mid = v.len() / 2;
    Some(if v.len() % 2 == 1 { v[mid] } else { (v[mid - 1] + v[mid]) / 2 })
}

/// The median wall time of this package's results; else of its target
/// class's; else 300 s.
pub fn estimate(runs: &[PackageTestRunRecord], name: &str, target: &str) -> u64 {
    let secs = |r: &&PackageTestRunRecord| (epoch(&r.finished_at) - epoch(&r.started_at)).max(0) as u64;
    median(runs.iter().filter(|r| r.name == name).map(|r| secs(&r)).collect())
        .or_else(|| {
            median(
                runs.iter()
                    .filter(|r| crate::image_tests::kind_token(r.environment_kind) == target)
                    .map(|r| secs(&r))
                    .collect(),
            )
        })
        .unwrap_or(300)
}

fn order_key(r: &PackageTestRunRecord) -> (&str, &str) {
    (r.received_at.as_str(), r.run_id.as_str())
}

/// What `next` answers, holding what it hands out and charging the
/// recheck budget. docs/design/package-test-results.md, "How subjects are
/// ranked". `inputs` reads one run's installed set.
#[allow(clippy::too_many_arguments)]
pub fn pick_next(
    universe: &[Subject],
    runs: &[PackageTestRunRecord],
    inputs: &dyn Fn(&str) -> Vec<autobuilder_api::PackageTestInput>,
    index: &LibraryIndex,
    holds: &mut Holds,
    budgets: &mut Budgets,
    ask: &NextAsk,
    policy: &NextPolicy,
) -> Vec<Picked> {
    use PackageTestReason as R;
    let ceiling = ask.max_secs.min(policy.max_secs);
    let mut by_record: BTreeMap<&str, Vec<&PackageTestRunRecord>> = BTreeMap::new();
    for r in runs.iter().filter(|r| r.closure.is_none()) {
        by_record.entry(r.record.as_str()).or_default().push(r);
    }
    for rs in by_record.values_mut() {
        rs.sort_by(|a, b| order_key(b).cmp(&order_key(a)));
    }
    let mut pinned: BTreeMap<&str, HashSet<(&str, u32)>> = BTreeMap::new();
    for s in universe {
        pinned.entry(s.name.as_str()).or_default().insert((s.version.as_str(), s.release));
    }

    // (tried here, newest result, subject, reason, target, digest, estimate)
    type Queued<'a> = (bool, i64, &'a Subject, String, String, u64);
    let mut queues: BTreeMap<R, Vec<Queued>> = BTreeMap::new();
    for s in universe {
        if policy.exclude.iter().any(|n| n == &s.name) {
            continue;
        }
        let target = index.target(&s.name).to_string();
        if !ask.targets.iter().any(|t| *t == target) || index.harness(&s.name) > ask.harness {
            continue;
        }
        if ask.arch.is_some_and(|a| a != s.arch && s.arch != "noarch") {
            continue;
        }
        let est = estimate(runs, &s.name, &target);
        if est > ceiling {
            continue;
        }
        if let Some((holder, until)) = holds.get(&(s.record.clone(), None))
            && holder != ask.host
            && *until > ask.now
        {
            continue;
        }
        let digest = index.tests_digest(&s.name);
        let results = by_record.get(s.record.as_str()).map_or(&[][..], Vec::as_slice);
        let current: Vec<&&PackageTestRunRecord> = results
            .iter()
            .filter(|r| r.tests_digest == digest && crate::image_tests::kind_token(r.environment_kind) == target)
            .collect();
        let tried_here = results.iter().any(|r| r.host == ask.host);
        let newest_at = results.first().map_or(0, |r| epoch(&r.received_at));
        let periodic = s.registry == BASE_REGISTRY || s.registry == COMMON_REGISTRY;

        let reason = if results.is_empty() {
            Some(R::Promoted)
        } else if current.is_empty() {
            Some(R::TestsChanged)
        } else if !crate::image_tests::passed(&current[0].counts) {
            let hosts: HashSet<&str> = current.iter().map(|r| r.host.as_str()).collect();
            let streak = current.iter().take_while(|r| !crate::image_tests::passed(&r.counts)).count() as u32;
            let delay = policy
                .confirm_after_secs
                .saturating_mul(1u64 << streak.saturating_sub(1).min(63))
                .min(policy.confirm_max_secs);
            let age = ask.now.saturating_sub(epoch(&current[0].received_at)).max(0) as u64;
            let second_host_wanted = hosts.len() < 2 && !hosts.contains(ask.host);
            (second_host_wanted || age >= delay).then_some(R::Confirm)
        } else if !periodic {
            None
        } else {
            let newest = current[0];
            let changed = inputs(&newest.run_id).iter().any(|i| {
                pinned
                    .get(i.name.as_str())
                    .is_some_and(|vr| !vr.contains(&(i.version.as_str(), i.release)))
            });
            let stale_after =
                if s.registry == BASE_REGISTRY { policy.recheck_base_secs } else { policy.recheck_common_secs };
            if changed {
                Some(R::InputsChanged)
            } else if ask.now.saturating_sub(epoch(&newest.received_at)) > stale_after {
                Some(R::Recheck)
            } else {
                None
            }
        };
        if let Some(reason) = reason {
            queues.entry(reason).or_default().push((tried_here, newest_at, s, target, digest, est));
        }
    }

    let day = ask.now.div_euclid(86_400);
    let budget = budgets.entry(ask.host.to_string()).or_insert((day, 0));
    if budget.0 != day {
        *budget = (day, 0);
    }
    let recheck_cap = (ask.count as f64 * policy.recheck_share).ceil() as usize;
    let mut rechecks = 0usize;
    let mut out = Vec::new();
    for (n, class) in CLASSES.iter().enumerate() {
        let Some(mut q) = queues.remove(class) else { continue };
        shuffle(&mut q, ask.seed.wrapping_add(n as u64));
        q.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let budgeted = matches!(class, R::InputsChanged | R::Recheck);
        for (_, _, s, target, digest, est) in q {
            if out.len() >= ask.count {
                break;
            }
            if budgeted {
                if rechecks >= recheck_cap || budget.1.saturating_add(est) > policy.recheck_secs_per_day {
                    continue;
                }
                rechecks += 1;
                budget.1 += est;
            }
            let hold_until = ask.now + est.saturating_mul(2).max(600).min(i64::MAX as u64) as i64;
            holds.insert((s.record.clone(), None), (ask.host.to_string(), hold_until));
            out.push(Picked {
                subject: s.clone(),
                reason: *class,
                target,
                tests_digest: digest,
                estimated_secs: est,
                hold_until,
            });
        }
    }
    holds.retain(|_, (_, until)| *until > ask.now);
    out
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed;
    for i in (1..items.len()).rev() {
        let j = (splitmix64(&mut state) % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

// -- The reads over the results. --

/// Per realizing-repo build, each host's newest current result, or its
/// newest when none is current. With no index nothing is current.
pub fn package_rows(
    universe: &[Subject],
    runs: &[PackageTestRunRecord],
    index: Option<&LibraryIndex>,
) -> Vec<autobuilder_api::PackageTestPackageResults> {
    let mut by_record: BTreeMap<&str, Vec<&PackageTestRunRecord>> = BTreeMap::new();
    for r in runs.iter().filter(|r| r.closure.is_none()) {
        by_record.entry(r.record.as_str()).or_default().push(r);
    }
    let mut out: Vec<autobuilder_api::PackageTestPackageResults> = universe
        .iter()
        .map(|s| {
            let target = index.map_or(DEFAULT_TARGET, |i| i.target(&s.name)).to_string();
            let digest = index.map(|i| i.tests_digest(&s.name));
            let is_current = |r: &PackageTestRunRecord| {
                digest.as_deref() == Some(r.tests_digest.as_str())
                    && crate::image_tests::kind_token(r.environment_kind) == target
            };
            let mut per_host: BTreeMap<&str, &PackageTestRunRecord> = BTreeMap::new();
            for r in by_record.get(s.record.as_str()).map_or(&[][..], Vec::as_slice) {
                let better = per_host.get(r.host.as_str()).is_none_or(|cur| {
                    (is_current(r), order_key(r)) > (is_current(cur), order_key(cur))
                });
                if better {
                    per_host.insert(r.host.as_str(), r);
                }
            }
            let current: Vec<&autobuilder_api::ImageTestCounts> =
                per_host.values().filter(|r| is_current(r)).map(|r| &r.counts).collect();
            autobuilder_api::PackageTestPackageResults {
                verdict: verdict(&current),
                name: s.name.clone(),
                version: s.version.clone(),
                release: s.release,
                arch: s.arch.clone(),
                record: s.record.clone(),
                registry: s.registry.clone(),
                results: per_host
                    .values()
                    .map(|r| autobuilder_api::PackageTestHostResult {
                        host: r.host.clone(),
                        environment: r.environment.clone(),
                        environment_kind: r.environment_kind,
                        run_id: r.run_id.clone(),
                        finished_at: r.finished_at.clone(),
                        tests_digest: r.tests_digest.clone(),
                        counts: r.counts,
                        passed: passed(&r.counts),
                        current: is_current(r),
                    })
                    .collect(),
                target,
                tests_digest: digest,
            }
        })
        .collect();
    out.sort_by(|a, b| (&a.name, &a.registry).cmp(&(&b.name, &b.registry)));
    out
}

/// What each host's current result for one build comes to together. A
/// host's result fails on a `fail` check; one with only `error` checks is
/// the harness not finding out, and counts for neither side. One failing
/// host is not enough to call the package failing: a loaded host, a host
/// mid-upgrade or a flaky harness fails on its own, and a real failure
/// fails the same on every host (docs/design/package-test-results.md,
/// "Verdicts"). `confirm` hands such a build to a second host.
pub fn verdict(current: &[&autobuilder_api::ImageTestCounts]) -> autobuilder_api::PackageTestVerdict {
    use autobuilder_api::PackageTestVerdict as V;
    let failed = current.iter().filter(|c| c.fail > 0).count();
    let passed = current.iter().filter(|c| passed(c)).count();
    match (failed, passed) {
        _ if current.is_empty() => V::Untested,
        (0, 0) => V::Inconclusive,
        (0, _) => V::Pass,
        (_, 1..) => V::Disputed,
        (1, 0) => V::Unconfirmed,
        _ => V::Fail,
    }
}

pub fn overall(
    rows: &[autobuilder_api::PackageTestPackageResults],
    loaded: Option<&LoadedIndex>,
) -> autobuilder_api::PackageTestSummary {
    use autobuilder_api::PackageTestVerdict as V;
    let count = |v: V| rows.iter().filter(|r| r.verdict == v).count() as u32;
    let tested = rows.iter().filter(|r| !r.results.is_empty()).count() as u32;
    autobuilder_api::PackageTestSummary {
        tested,
        current: rows.iter().filter(|r| r.results.iter().any(|h| h.current)).count() as u32,
        failing: count(V::Fail),
        unconfirmed: count(V::Unconfirmed),
        disputed: count(V::Disputed),
        inconclusive: count(V::Inconclusive),
        untested: rows.len() as u32 - tested,
        library_revision: loaded.map(|l| l.index.revision.clone()),
        library_index_sha256: loaded.map(|l| l.index_sha256.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_sqlite::SqliteStateStore;

    fn report() -> PackageTestReport {
        serde_json::from_value(serde_json::json!({
            "kind": "package", "schema": 1, "run_id": "01K4ZQ3VZ8K6H3T1Y0B7C4D5E6",
            "started_at": "2026-11-03T10:00:00Z", "finished_at": "2026-11-03T10:02:10+00:00",
            "package": { "record": "1".repeat(64), "name": "jq", "version": "1.8.1", "release": 3,
                         "arch": "x86_64", "reason": "tests-changed",
                         "inputs": [{ "name": "oniguruma", "subpkg": "lib", "version": "6.9.10", "release": 2 }] },
            "base": { "composition": "container-base", "build_id": "01K4ZNDBMQSQN1EGQHRK0P23Q0",
                      "signature_verified": true },
            "library": { "revision": "a".repeat(40), "index_sha256": "b".repeat(64),
                         "tests_digest": "c".repeat(64), "verified": true },
            "tool": { "name": "ur-test", "version": "0.4.0" },
            "environment": { "name": "podman", "kind": "container" },
            "checks": [{ "id": "derived.binaries-start", "family": "derived", "title": "t",
                         "status": "pass", "duration_ms": 1 }],
        }))
        .unwrap()
    }

    const RUN: &str = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E6";

    #[test]
    fn a_sound_report_validates_and_each_rule_refuses_its_breach() {
        validate_report(&report(), RUN).unwrap();
        let breaches: Vec<(fn(&mut PackageTestReport), &str)> = vec![
            (|r| r.kind = "image".into(), "kind"),
            (|r| r.schema = 2, "schema"),
            (|r| r.run_id = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E7".into(), "path"),
            (|r| r.finished_at = "2026-11-03T09:00:00Z".into(), "before"),
            (|r| r.package.record = "XY".into(), "record"),
            (|r| r.package.name.clear(), "required"),
            (|r| r.package.closure = Some("../x".into()), "closure"),
            (|r| r.package.inputs[0].digest = Some("nothex".into()), "digest"),
            (|r| r.package.inputs[0].name.clear(), "inputs"),
            (|r| {
                let i = r.package.inputs[0].clone();
                r.package.inputs = vec![i; MAX_INPUTS + 1];
            }, "limit"),
            (|r| r.base.build_id = "a/b".into(), "base"),
            (|r| r.library.verified = false, "unverified"),
            (|r| r.library.revision = "XYZ".into(), "revision"),
            (|r| r.library.tests_digest = "0".into(), "tests_digest"),
            (|r| r.tool.version.clear(), "tool"),
            (|r| r.environment.name = "Podman".into(), "environment.name"),
            (|r| r.environment.kind = ImageTestEnvironmentKind::Hardware, "container or vm"),
            (|r| r.checks.clear(), "checks"),
            (|r| r.checks[0].artifacts = vec!["x.log".into()], "does not declare"),
        ];
        for (breach, why) in breaches {
            let mut r = report();
            breach(&mut r);
            let e = validate_report(&r, RUN).expect_err(why);
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn reasons_round_trip_their_wire_spelling() {
        use PackageTestReason as R;
        for r in [
            R::Closure, R::Baseline, R::Rdep, R::Promoted, R::Confirm, R::TestsChanged,
            R::InputsChanged, R::Recheck, R::Manual,
        ] {
            let wire = serde_json::to_value(r).unwrap();
            assert_eq!(wire.as_str(), Some(reason_token(r)));
            assert_eq!(parse_reason(reason_token(r)), Some(r));
        }
        assert_eq!(parse_reason("nope"), None);
    }

    #[test]
    fn records_normalize_times_and_derive_counts() {
        let (run, artifacts) = records(&report(), "lab-1", "2026-11-03T10:03:00Z");
        assert_eq!(run.finished_at, "2026-11-03T10:02:10Z");
        assert_eq!((run.counts.pass, run.counts.fail), (1, 0));
        assert_eq!(run.reason, PackageTestReason::TestsChanged);
        assert!(artifacts.is_empty());
        assert!(summary(&run, true).passed);
    }

    #[test]
    fn reap_drops_results_whose_record_left_every_repo_and_keeps_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let blobs = crate::image_tests::BlobStore::new(&tmp.path().join("package-results"));
        let store = SqliteStateStore::open_in_memory().unwrap();
        let keep = "1".repeat(64);
        let record = repo_layout::provenance_path(&repo, &keep).unwrap();
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, "x").unwrap();

        let mut kept = report();
        kept.artifacts = vec![autobuilder_api::ImageTestArtifact {
            name: "a.log".into(), sha256: "e".repeat(64), size: 1, media_type: "text/plain".into(),
        }];
        let mut gone = kept.clone();
        gone.run_id = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E7".into();
        gone.package.record = "2".repeat(64);
        gone.artifacts[0].sha256 = "f".repeat(64);
        let mut in_closure = report();
        in_closure.run_id = "01K4ZQ3VZ8K6H3T1Y0B7C4D5E8".into();
        in_closure.package.closure = Some("gnome".into());
        for r in [&kept, &gone, &in_closure] {
            let (run, arts) = records(r, "lab-1", "2026-11-03T10:03:00Z");
            store.insert_package_test_run(&run, "{}", &r.package.inputs, &arts).unwrap();
        }

        assert_eq!(reap(&store, &[tmp.path().join("absent")], &blobs).unwrap(), 1, "only the unknown closure's");
        assert_eq!(reap(&store, &[repo.clone()], &blobs).unwrap(), 1);
        let left: Vec<String> = store.package_test_runs(None).unwrap().into_iter().map(|r| r.run_id).collect();
        assert_eq!(left, [RUN]);
        assert_eq!(reap(&store, &[repo], &blobs).unwrap(), 0);
    }
    pub(crate) fn signed_index(seed: u8, body: &[u8]) -> (String, String) {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pk = key.verifying_key().to_bytes();
        let kid = hex::encode(&Sha256::digest(pk)[..8]);
        let sig = key.sign(body);
        (hex::encode(pk), format!("ed25519 {kid} {}\n", hex::encode(sig.to_bytes())))
    }

    pub(crate) fn index_json(revision_char: char) -> Vec<u8> {
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": 1,
            "revision": revision_char.to_string().repeat(40),
            "created_at": "2026-11-03T12:00:00Z",
            "harness": 1,
            "bundle": { "name": "bundle-x.tar.zst", "sha256": "0".repeat(64), "size": 1 },
            "derived": { "digest": "d".repeat(64) },
            "packages": { "jq": { "digest": "e".repeat(64), "target": "vm", "timeout_secs": 120, "harness": 2 } },
        }))
        .unwrap()
    }

    #[test]
    fn an_index_verifies_only_under_the_library_key_and_its_own_key_id() {
        let body = index_json('a');
        let (key, sig) = signed_index(7, &body);
        verify_signature(&body, &sig, &key).unwrap();
        let (other, _) = signed_index(8, &body);
        assert!(verify_signature(&body, &sig, &other).unwrap_err().contains("not the library key"));
        let mut tampered = body.clone();
        tampered.push(b' ');
        assert!(verify_signature(&tampered, &sig, &key).unwrap_err().contains("does not verify"));
        for bad in ["", "rsa x y", "ed25519 0011", &sig.replace("ed25519 ", "ed25519 00")] {
            assert!(verify_signature(&body, bad, &key).is_err(), "{bad}");
        }
        let kid = sig.split(' ').nth(1).unwrap();
        assert!(verify_signature(&body, &format!("ed25519 {kid} abcd"), &key).unwrap_err().contains("128 hex"));
        assert!(verify_signature(&body, &sig, "zz").unwrap_err().contains("64 hex"));
    }

    #[test]
    fn tests_digest_target_and_harness_come_from_the_index() {
        let index = parse_index(&index_json('a')).unwrap();
        let jq = hex::encode(Sha256::digest(format!("{}:{}", "d".repeat(64), "e".repeat(64)).as_bytes()));
        assert_eq!(index.tests_digest("jq"), jq);
        let bare = hex::encode(Sha256::digest(format!("{}:", "d".repeat(64)).as_bytes()));
        assert_eq!(index.tests_digest("cpio"), bare, "no entry: an empty right-hand side");
        assert_eq!((index.target("jq"), index.target("cpio")), ("vm", "container"));
        assert_eq!((index.harness("jq"), index.harness("cpio")), (2, 1));
        assert!(index.has_own_tests("jq") && !index.has_own_tests("cpio"));
        for (field, value) in [("schema", serde_json::json!(2)), ("revision", serde_json::json!("XY"))] {
            let mut v: serde_json::Value = serde_json::from_slice(&index_json('a')).unwrap();
            v[field] = value;
            assert!(parse_index(&serde_json::to_vec(&v).unwrap()).is_err(), "{field}");
        }
        let mut v: serde_json::Value = serde_json::from_slice(&index_json('a')).unwrap();
        v["packages"]["jq"]["digest"] = serde_json::json!("short");
        assert!(parse_index(&serde_json::to_vec(&v).unwrap()).unwrap_err().contains("packages.jq"));
        assert!(parse_index(b"not json").is_err());
    }

    #[test]
    fn a_failed_refresh_keeps_the_last_verified_index() {
        let good = index_json('a');
        let (key, sig) = signed_index(7, &good);
        let cfg = crate::config::PackageTestsConfig {
            library_url: "http://ur-build.lan/test-library".into(),
            library_key: key,
            ..Default::default()
        };
        let library = Library::default();
        assert!(library.refresh(&crate::config::PackageTestsConfig::default(), &|_| Ok(Vec::new()), "t").is_err());
        let served = |body: Vec<u8>, sig: String| {
            move |url: &str| -> Result<Vec<u8>, String> {
                match url {
                    "http://ur-build.lan/test-library/index.json" => Ok(body.clone()),
                    "http://ur-build.lan/test-library/index.json.sig" => Ok(sig.clone().into_bytes()),
                    other => Err(format!("unexpected {other}")),
                }
            }
        };
        library.refresh(&cfg, &served(good.clone(), sig.clone()), "t1").unwrap();
        let first = library.current().unwrap();
        assert_eq!(first.index.revision, "a".repeat(40));
        assert_eq!(first.index_sha256, hex::encode(Sha256::digest(&good)));
        assert!(library.last_error().is_none());

        let newer = index_json('b');
        let err = library.refresh(&cfg, &served(newer.clone(), sig), "t2").unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        assert_eq!(library.current().unwrap().index.revision, "a".repeat(40), "the unverified one is never used");
        assert!(library.last_error().is_some());
        assert!(library.refresh(&cfg, &|_| Err("connection refused".into()), "t3").is_err());
        assert_eq!(library.current().unwrap().fetched_at, "t1");

        let (_, newer_sig) = signed_index(7, &newer);
        library.refresh(&cfg, &served(newer, newer_sig), "t4").unwrap();
        assert_eq!(library.current().unwrap().index.revision, "b".repeat(40));
    }

    fn subject(name: &str, record: char, registry: &str) -> Subject {
        Subject {
            record: record.to_string().repeat(64),
            name: name.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            registry: registry.into(),
            repo: "http://ur-build.lan/Base/".into(),
        }
    }

    const DAY: i64 = 86_400;
    /// 2026-11-03T00:00:00Z
    const NOW: i64 = 1_793_664_000;

    fn result(s: &Subject, index: &LibraryIndex, host: &str, received: i64, pass: bool, n: u32) -> PackageTestRunRecord {
        let mut ulid = format!("01K4ZQ3VZ8K6H3T1Y0B7C4{n:04}");
        ulid.truncate(26);
        PackageTestRunRecord {
            run_id: ulid,
            host: host.into(),
            record: s.record.clone(),
            name: s.name.clone(),
            version: s.version.clone(),
            release: s.release,
            arch: s.arch.clone(),
            closure: None,
            reason: PackageTestReason::Promoted,
            tests_digest: index.tests_digest(&s.name),
            library_revision: "a".repeat(40),
            index_sha256: "b".repeat(64),
            base_composition: "container-base".into(),
            base_build_id: "b".into(),
            environment: "podman".into(),
            environment_kind: ImageTestEnvironmentKind::Container,
            started_at: utc_at(received - 60),
            finished_at: utc_at(received),
            received_at: utc_at(received),
            counts: autobuilder_api::ImageTestCounts { pass: 1, fail: u32::from(!pass), skip: 0, error: 0 },
            report_sha256: String::new(),
        }
    }

    fn policy() -> NextPolicy {
        NextPolicy::from_config(&crate::config::PackageTestsConfig::default())
    }

    fn ask<'a>(host: &'a str, targets: &'a [String], count: usize) -> NextAsk<'a> {
        NextAsk { host, now: NOW, count, targets, arch: Some("x86_64"), harness: 1, max_secs: u64::MAX, seed: 1 }
    }

    fn reasons(p: &[Picked]) -> Vec<(String, PackageTestReason)> {
        p.iter().map(|p| (p.subject.name.clone(), p.reason)).collect()
    }

    fn no_inputs(_: &str) -> Vec<autobuilder_api::PackageTestInput> {
        Vec::new()
    }

    #[test]
    fn next_hands_out_what_is_due_in_class_order_and_nothing_else() {
        use PackageTestReason as R;
        let index = parse_index(&index_json('a')).unwrap();
        let container = vec!["container".to_string()];
        let fresh = subject("cpio", '1', "common");
        let failing = subject("zstd", '2', "base");
        let moved = subject("bash", '3', "base");
        let passing = subject("make", '4', "common");
        let local = subject("ripgrep", '5', "sandcastle");
        let universe = vec![fresh.clone(), failing.clone(), moved.clone(), passing.clone(), local.clone()];
        let mut stale = result(&moved, &index, "lab-1", NOW - 60, true, 1);
        stale.tests_digest = "0".repeat(64);
        let runs = vec![
            result(&failing, &index, "lab-1", NOW - 60, false, 2),
            stale,
            result(&passing, &index, "lab-1", NOW - 60, true, 3),
            result(&local, &index, "lab-1", NOW - 90 * DAY, true, 4),
        ];
        let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-2", &container, 10), &policy());
        assert_eq!(
            reasons(&got),
            [("cpio".into(), R::Promoted), ("zstd".into(), R::Confirm), ("bash".into(), R::TestsChanged)],
            "a current pass is not due, and a package outside base and common is never rechecked"
        );
        assert_eq!(got[0].hold_until, NOW + 600, "at least ten minutes");
        assert_eq!(got[0].estimated_secs, 60, "the median across the target class");
        assert_eq!(got[0].subject.repo, "http://ur-build.lan/Base/");

        // The failing host itself confirms only once the backoff lapses.
        let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-1", &container, 10), &policy());
        assert!(!reasons(&got).iter().any(|(n, _)| n == "zstd"), "{got:?}");
        let mut later = ask("lab-1", &container, 10);
        later.now = NOW + 3600;
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &later, &policy());
        assert!(reasons(&got).contains(&("zstd".into(), R::Confirm)));
    }

    #[test]
    fn a_held_subject_waits_for_its_holder_or_its_hold_to_lapse() {
        let index = parse_index(&index_json('a')).unwrap();
        let container = vec!["container".to_string()];
        let universe = vec![subject("cpio", '1', "base")];
        let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
        let first = pick_next(&universe, &[], &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-1", &container, 1), &policy());
        assert_eq!(first.len(), 1);
        let other = pick_next(&universe, &[], &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-2", &container, 1), &policy());
        assert!(other.is_empty(), "held for lab-1");
        let mut again = ask("lab-1", &container, 1);
        again.now = NOW + 100;
        let renewed = pick_next(&universe, &[], &no_inputs, &index, &mut holds, &mut budgets, &again, &policy());
        assert_eq!(renewed[0].hold_until, NOW + 700, "the holder is handed it again, the hold renewed");
        let mut lapsed = ask("lab-2", &container, 1);
        lapsed.now = NOW + 701;
        assert_eq!(pick_next(&universe, &[], &no_inputs, &index, &mut holds, &mut budgets, &lapsed, &policy()).len(), 1);
    }

    #[test]
    fn next_filters_by_target_harness_arch_estimate_and_exclude() {
        let index = parse_index(&index_json('a')).unwrap();
        let container = vec!["container".to_string()];
        let both = vec!["container".to_string(), "vm".to_string()];
        let jq = subject("jq", '1', "base");
        let mut arm = subject("cpio", '2', "base");
        arm.arch = "aarch64".into();
        let firefox = subject("firefox", '3', "common");
        let universe = vec![jq.clone(), arm, firefox];
        let mut p = policy();
        p.exclude = vec!["firefox".into()];
        let run = |a: &NextAsk, p: &NextPolicy| {
            let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
            reasons(&pick_next(&universe, &[], &no_inputs, &index, &mut holds, &mut budgets, a, p))
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>()
        };
        assert!(run(&ask("h", &container, 10), &p).is_empty(), "jq is a vm package, cpio another arch");
        assert!(run(&ask("h", &both, 10), &p).is_empty(), "jq needs harness 2");
        let mut a = ask("h", &both, 10);
        a.harness = 2;
        assert_eq!(run(&a, &p), ["jq"]);
        a.arch = None;
        assert_eq!(run(&a, &p).len(), 2);
        a.max_secs = 299;
        assert!(run(&a, &p).is_empty(), "an untested package is estimated at 300 s");
        let mut tight = p.clone();
        tight.max_secs = 100;
        a.max_secs = u64::MAX;
        assert!(run(&a, &tight).is_empty(), "the configured ceiling holds too");
    }

    #[test]
    fn rechecks_keep_to_the_daily_budget_and_their_share_of_an_answer() {
        use PackageTestReason as R;
        let index = parse_index(&index_json('a')).unwrap();
        let container = vec!["container".to_string()];
        let universe: Vec<Subject> = ('1'..='8').map(|c| subject(&format!("p{c}"), c, "base")).collect();
        let runs: Vec<PackageTestRunRecord> = universe
            .iter()
            .enumerate()
            .map(|(n, s)| {
                let mut r = result(s, &index, "lab-1", NOW - 10 * DAY - n as i64, true, n as u32);
                r.started_at = utc_at(epoch(&r.finished_at) - 3600);
                r
            })
            .collect();
        let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-2", &container, 8), &policy());
        assert_eq!(got.len(), 2, "a quarter of 8: {got:?}");
        assert!(got.iter().all(|p| p.reason == R::Recheck && p.estimated_secs == 3600));
        assert_eq!(got[0].subject.name, "p8", "the oldest result first");
        holds.clear();
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-2", &container, 8), &policy());
        assert_eq!(got.len(), 2, "four hours a day: two more");
        holds.clear();
        let got = pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &ask("lab-2", &container, 8), &policy());
        assert!(got.is_empty(), "the day's budget is spent");
        let mut tomorrow = ask("lab-2", &container, 8);
        tomorrow.now = NOW + DAY;
        holds.clear();
        assert_eq!(pick_next(&universe, &runs, &no_inputs, &index, &mut holds, &mut budgets, &tomorrow, &policy()).len(), 2);
    }

    #[test]
    fn a_base_build_whose_installed_set_moved_is_inputs_changed() {
        let index = parse_index(&index_json('a')).unwrap();
        let container = vec!["container".to_string()];
        let bash = subject("bash", '1', "base");
        let glibc = subject("glibc", '2', "base");
        let universe = vec![bash.clone(), glibc.clone()];
        let runs = vec![result(&bash, &index, "lab-1", NOW - 60, true, 1), result(&glibc, &index, "lab-1", NOW - 60, true, 2)];
        let installed = |pinned_release: u32| {
            move |run_id: &str| {
                if run_id.ends_with("0001") {
                    vec![
                        autobuilder_api::PackageTestInput {
                            name: "glibc".into(), subpkg: "lib".into(), version: "1.0".into(),
                            release: pinned_release, digest: None,
                        },
                        autobuilder_api::PackageTestInput {
                            name: "not-pinned".into(), subpkg: "bin".into(), version: "9".into(), release: 9, digest: None,
                        },
                    ]
                } else {
                    Vec::new()
                }
            }
        };
        let (mut holds, mut budgets) = (Holds::new(), Budgets::new());
        let same = pick_next(&universe, &runs, &installed(1), &index, &mut holds, &mut budgets, &ask("h", &container, 4), &policy());
        assert!(same.is_empty(), "the pin it was tested against, and a name no repo pins, change nothing");
        let moved = pick_next(&universe, &runs, &installed(0), &index, &mut holds, &mut budgets, &ask("h", &container, 4), &policy());
        assert_eq!(reasons(&moved), [("bash".into(), PackageTestReason::InputsChanged)]);
    }

    #[test]
    fn estimates_and_repo_urls() {
        let index = parse_index(&index_json('a')).unwrap();
        let s = subject("cpio", '1', "base");
        let mut runs = vec![result(&s, &index, "h", NOW, true, 1), result(&s, &index, "h", NOW, true, 2)];
        runs[1].started_at = utc_at(NOW - 100);
        assert_eq!(estimate(&runs, "cpio", "container"), 80);
        assert_eq!(estimate(&runs, "other", "container"), 80);
        assert_eq!(estimate(&runs, "other", "vm"), 300);

        let mut cfg = crate::config::PackageTestsConfig {
            library_url: "http://ur-build.lan/test-library/".into(),
            ..Default::default()
        };
        let repos = Path::new("/var/lib/dispatcher/repos");
        let root = repos.join("Sandcastle/Base");
        assert_eq!(repo_url(&cfg, repos, &root, "Sandcastle-Base"), "http://ur-build.lan/Sandcastle/Base/");
        assert_eq!(repo_url(&cfg, repos, Path::new("/elsewhere"), "Odd"), "http://ur-build.lan/Odd/");
        cfg.repos_url = "http://mirror.lan/repo/".into();
        assert_eq!(repo_url(&cfg, repos, &root, "x"), "http://mirror.lan/repo/Sandcastle/Base/");
        assert_eq!(utc_at(NOW), "2026-11-03T00:00:00Z");
    }

    #[test]
    fn a_failure_counts_once_a_second_host_has_it_and_an_error_never_does() {
        use autobuilder_api::PackageTestVerdict as V;
        let c = |fail: u32, error: u32| autobuilder_api::ImageTestCounts { pass: 5, fail, skip: 0, error };
        let (pass, fail, error, both) = (c(0, 0), c(1, 0), c(0, 1), c(1, 1));
        assert_eq!(verdict(&[]), V::Untested);
        assert_eq!(verdict(&[&pass]), V::Pass);
        assert_eq!(verdict(&[&pass, &error]), V::Pass, "a host that could not find out takes no side");
        assert_eq!(verdict(&[&error, &error]), V::Inconclusive);
        assert_eq!(verdict(&[&fail]), V::Unconfirmed);
        assert_eq!(verdict(&[&fail, &error]), V::Unconfirmed);
        assert_eq!(verdict(&[&fail, &both]), V::Fail);
        assert_eq!(verdict(&[&fail, &fail, &pass]), V::Disputed);
    }

    #[test]
    fn package_rows_show_each_hosts_current_result_and_the_totals_count_builds() {
        let index = parse_index(&index_json('a')).unwrap();
        let cpio = subject("cpio", '1', "base");
        let zstd = subject("zstd", '2', "common");
        let make = subject("make", '3', "common");
        let mut old = result(&cpio, &index, "lab-1", NOW - 10, true, 1);
        old.tests_digest = "0".repeat(64);
        let runs = vec![
            result(&cpio, &index, "lab-1", NOW - 100, false, 2),
            old,
            result(&cpio, &index, "lab-2", NOW - 50, true, 3),
            result(&zstd, &index, "lab-1", NOW - 50, true, 4),
        ];
        let mut stale_zstd = runs[3].clone();
        stale_zstd.tests_digest = "0".repeat(64);
        let rows = package_rows(&[cpio.clone(), zstd.clone(), make.clone()], &runs, Some(&index));
        assert_eq!(rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["cpio", "make", "zstd"]);
        let c = &rows[0];
        assert_eq!(c.results.len(), 2);
        assert!(c.results[0].current && !c.results[0].passed, "lab-1's current result beats its newer stale one");
        assert!(c.results[1].passed && c.results[1].current);
        assert!(rows[1].results.is_empty());

        let loaded = LoadedIndex { index: index.clone(), index_sha256: "5".repeat(64), fetched_at: "t".into() };
        let sum = overall(&rows, Some(&loaded));
        assert_eq!((sum.tested, sum.current, sum.failing, sum.untested), (2, 2, 0, 1));
        assert_eq!(sum.disputed, 1, "cpio fails on lab-1 and passes on lab-2");
        assert_eq!(sum.library_revision, Some("a".repeat(40)));

        let rows = package_rows(&[zstd], &[stale_zstd], None);
        assert!(!rows[0].results[0].current && rows[0].tests_digest.is_none());
        assert_eq!(overall(&rows, None).library_revision, None);
    }

}
