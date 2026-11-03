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

}
