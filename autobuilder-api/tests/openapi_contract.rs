//! Contract tests over openapi.yaml -- the hand-maintained wire spec.
//!
//! Two jobs, both run by `cargo test` (no external tooling, no YAML
//! crate -- the schemas section is small and regular, so a focused
//! scanner is cheaper than a dependency in a crate whose entire point
//! is a minimal dependency closure):
//!
//!   1. Structural integrity: the document declares OpenAPI 3.1, its
//!      info.version matches API_VERSION, and every `$ref` to a schema
//!      or response resolves to a defined component.
//!   2. Drift detection: the set of `components/schemas` names equals
//!      the set of Rust wire types, and each schema's *shape* matches
//!      its Rust type -- object property sets, enum variant sets, and
//!      scalar/union classification all agree. serde is the ground
//!      truth on the Rust side (serialize a fully-populated sample and
//!      read its JSON keys), so the check tracks the real wire form,
//!      not a hand-kept list.
//!
//! Note: this is NOT a full OpenAPI 3.1 meta-schema validation. That
//! still belongs in CI via an external validator (openapi-cli or
//! equivalent). What runs here is structural integrity + ref
//! resolution + Rust<->spec drift, which is what actually rots.

use std::collections::{BTreeMap, BTreeSet};

use autobuilder_api::*;
use serde::Serialize;

const SPEC: &str = include_str!("../openapi.yaml");

#[derive(Debug, PartialEq, Eq)]
enum Shape {
    Scalar,
    Enum(BTreeSet<String>),
    Object(BTreeSet<String>),
    Union,
}

// -- structural integrity -------------------------------------------

#[test]
fn declares_openapi_3_1() {
    let first = SPEC.lines().next().unwrap_or_default();
    assert_eq!(first.trim(), "openapi: 3.1.0", "first line: {first}");
}

#[test]
fn info_version_matches_api_version() {
    // The `version:` under `info:` -- the first top-level version key.
    let v = SPEC
        .lines()
        .find_map(|l| l.strip_prefix("  version:"))
        .map(|s| s.trim().trim_matches('"'))
        .expect("info.version present");
    assert_eq!(v, API_VERSION, "openapi info.version vs API_VERSION");
}

#[test]
fn every_schema_ref_resolves() {
    let defined = scan_section_names("  schemas:");
    let missing: Vec<_> = refs("#/components/schemas/")
        .into_iter()
        .filter(|r| !defined.contains(r))
        .collect();
    assert!(missing.is_empty(), "unresolved schema $refs: {missing:?}");
}

#[test]
fn every_response_ref_resolves() {
    let defined = scan_section_names("  responses:");
    let missing: Vec<_> = refs("#/components/responses/")
        .into_iter()
        .filter(|r| !defined.contains(r))
        .collect();
    assert!(missing.is_empty(), "unresolved response $refs: {missing:?}");
}

// -- drift detection ------------------------------------------------

#[test]
fn schema_names_match_rust_wire_types() {
    let spec: BTreeSet<String> = scan_schemas().into_keys().collect();
    let rust: BTreeSet<String> = rust_shapes().into_keys().collect();
    let spec_only: Vec<_> = spec.difference(&rust).collect();
    let rust_only: Vec<_> = rust.difference(&spec).collect();
    assert!(
        spec_only.is_empty() && rust_only.is_empty(),
        "schema set drift: spec-only={spec_only:?} rust-only={rust_only:?}"
    );
}

#[test]
fn schema_shapes_match_rust_types() {
    let spec = scan_schemas();
    let rust = rust_shapes();
    let mut problems = Vec::new();
    for (name, rshape) in &rust {
        match spec.get(name) {
            None => problems.push(format!("{name}: absent from openapi")),
            Some(sshape) if sshape != rshape => problems.push(format!(
                "{name}: shape drift\n    spec: {sshape:?}\n    rust: {rshape:?}"
            )),
            Some(_) => {}
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// -- Rust-side ground truth -----------------------------------------

fn keys<T: Serialize>(v: &T) -> BTreeSet<String> {
    match serde_json::to_value(v).unwrap() {
        serde_json::Value::Object(m) => m.keys().cloned().collect(),
        other => panic!("expected object, got {other}"),
    }
}

fn variants<T: Serialize>(vs: &[T]) -> BTreeSet<String> {
    vs.iter()
        .map(|v| {
            serde_json::to_value(v)
                .unwrap()
                .as_str()
                .expect("enum serializes to a string")
                .to_string()
        })
        .collect()
}

fn rust_shapes() -> BTreeMap<String, Shape> {
    let mut m: BTreeMap<String, Shape> = BTreeMap::new();
    let s = |x: &str| x.to_string();

    for n in ["JobId", "RunId", "RecipeName", "RegistryName", "StageRepoName"] {
        m.insert(s(n), Shape::Scalar);
    }

    m.insert(
        s("JobState"),
        Shape::Enum(variants(&[
            JobState::Pending,
            JobState::Running,
            JobState::Succeeded,
            JobState::Failed,
            JobState::Skipped,
            JobState::Cancelled,
            JobState::Interrupted,
        ])),
    );
    m.insert(
        s("JobFailureKind"),
        Shape::Enum(variants(&[
            JobFailureKind::Compile,
            JobFailureKind::Repro,
            JobFailureKind::Sandbox,
            JobFailureKind::Interrupted,
            JobFailureKind::PostPublish,
            JobFailureKind::Other,
        ])),
    );
    m.insert(
        s("BuildMode"),
        Shape::Enum(variants(&[BuildMode::Bootstrap, BuildMode::Release])),
    );
    m.insert(
        s("JobKind"),
        Shape::Enum(variants(&[JobKind::Build, JobKind::Compose])),
    );
    m.insert(
        s("Role"),
        Shape::Enum(variants(&[
            Role::Viewer,
            Role::Operator,
            Role::Submitter,
            Role::Curator,
            Role::Admin,
            Role::Signer,
            Role::Tester,
        ])),
    );
    m.insert(
        s("LogStream"),
        Shape::Enum(variants(&[LogStream::Stdout, LogStream::Stderr])),
    );
    m.insert(
        s("SourceDiffStatus"),
        Shape::Enum(variants(&[
            SourceDiffStatus::Added,
            SourceDiffStatus::Removed,
            SourceDiffStatus::Modified,
            SourceDiffStatus::Renamed,
        ])),
    );

    // Internally-tagged / adjacently-tagged unions: serde shape is an
    // object keyed on `kind`, matching the openapi `oneOf`.
    m.insert(s("Trigger"), Shape::Union);
    m.insert(s("JobEvent"), Shape::Union);

    let artifact = ArtifactRef {
        name: "m4".into(),
        subpkg: "bin".into(),
        version: "1".into(),
        release: 1,
        arch: "x86_64".into(),
        sha256: "0".repeat(64),
    };
    m.insert(s("ArtifactRef"), Shape::Object(keys(&artifact)));

    let audit = AuditEntry {
        ts: "t".into(),
        subject: "s".into(),
        action: "a".into(),
        target: "g".into(),
        token_claims_hash: "h".into(),
    };
    m.insert(s("AuditEntry"), Shape::Object(keys(&audit)));

    let check = CheckCounts {
        passed: 1,
        failed: 0,
        skipped: 0,
        errored: 0,
        xfailed: 0,
        status: "ok".into(),
        // Non-empty for the same reason `check` is Some: `extra` is
        // skip_serializing_if, so an empty map vanishes from the shape.
        extra: [("custom".to_string(), 1i64)].into_iter().collect(),
    };
    m.insert(s("CheckCounts"), Shape::Object(keys(&check)));

    let job = Job {
        id: "j".into(),
        run_id: "r".into(),
        recipe: "m4".into(),
        kind: JobKind::Build,
        state: JobState::Running,
        started_at: Some("t".into()),
        finished_at: Some("t".into()),
        duration_s: Some(1),
        artifacts: vec![artifact.clone()],
        log_path: Some("/l".into()),
        failure_kind: Some(JobFailureKind::Other),
        version: "1".into(),
        release: 1,
        // Populated, not None: `check` is skip_serializing_if, so a
        // None fixture drops the key from the shape comparison and the
        // drift-detector can never see it missing from openapi.yaml.
        check: Some(check.clone()),
    };
    m.insert(s("Job"), Shape::Object(keys(&job)));

    let summary = RunSummary {
        recipes_total: 1,
        recipes_ok: 1,
        recipes_fail: 0,
        recipes_skip: 0,
    };
    m.insert(s("RunSummary"), Shape::Object(keys(&summary)));

    let run = Run {
        id: "r".into(),
        trigger: Trigger::Scheduled,
        mode: BuildMode::Release,
        kind: JobKind::Build,
        registry: "n".into(),
        registry_sha: "s".into(),
        stage_repo: "sr".into(),
        started_at: "t".into(),
        finished_at: Some("t".into()),
        summary,
        recipe_path: Some("/p".into()),
    };
    m.insert(s("Run"), Shape::Object(keys(&run)));

    let req = JobSubmitRequest {
        registry: Some("n".into()),
        recipe: Some("m4".into()),
        recipe_path: Some("/p".into()),
        stage_repo: Some("sr".into()),
        closure_store: Some("/s".into()),
        mode: BuildMode::Release,
        attestations: Vec::new(),
    };
    m.insert(s("JobSubmitRequest"), Shape::Object(keys(&req)));

    let reg = RegistrySummary {
        name: "n".into(),
        stage_repo: "sr".into(),
        recipes_total: 1,
        git_sha: Some("g".into()),
    };
    m.insert(s("RegistrySummary"), Shape::Object(keys(&reg)));

    let build = ImageBuildSummary {
        build_id: "j-1".into(),
        run_id: "r-1".into(),
        published_at: "2026-09-06T00:00:00Z".into(),
        composition_sha256: "d".into(),
        closure_fingerprint: "f".into(),
    };
    m.insert(s("ImageBuildSummary"), Shape::Object(keys(&build)));

    let csum = CompositionSummary {
        name: "container-base".into(),
        description: "d".into(),
        kind: "oci".into(),
        arch: Some("x86_64".into()),
        version: Some("2026.09".into()),
        composition_sha256: "s".into(),
        name_matches_dir: true,
        last_build: Some(build.clone()),
        drift: Some("up-to-date".into()),
        hold_off_remaining_secs: Some(1),
        error: Some("e".into()),
    };
    m.insert(s("CompositionSummary"), Shape::Object(keys(&csum)));

    // CompositionDetail flattens the summary, so its own schema declares
    // only the two fields it adds; `keys` on the Rust type would see the
    // flattened set. Spelled out here rather than derived, matching what
    // the spec document says the schema is.
    m.insert(
        s("CompositionDetail"),
        Shape::Object(["composition_toml".to_string(), "builds".to_string()].into_iter().collect()),
    );

    let rsum = RecipeSummary {
        name: "m4".into(),
        version: "1".into(),
        release: 1,
        description: Some("d".into()),
        license_hint: Some("MIT".into()),
        build_deps_count: 0,
        has_patches: false,
    };
    m.insert(s("RecipeSummary"), Shape::Object(keys(&rsum)));

    let rfile = RecipeFile {
        name: "f".into(),
        bytes: 1,
        text: Some("t".into()),
        note: Some("n".into()),
    };
    m.insert(s("RecipeFile"), Shape::Object(keys(&rfile)));

    let rdetail = RecipeDetail {
        name: "m4".into(),
        version: "1".into(),
        release: 1,
        recipe_toml: "x".into(),
        patches: vec!["p".into()],
        files: vec![rfile],
    };
    m.insert(s("RecipeDetail"), Shape::Object(keys(&rdetail)));

    let idx = StageRepoIndex {
        name: "sr".into(),
        timestamp_signed_at: Some("t".into()),
        targets_count: 0,
        data_blob_count: 0,
        runs_count: 0,
    };
    m.insert(s("StageRepoIndex"), Shape::Object(keys(&idx)));

    let entry = SourceDiffEntry {
        path: "p".into(),
        status: SourceDiffStatus::Modified,
        old_path: Some("o".into()),
        added_lines: 1,
        removed_lines: 1,
        old_bytes: 1,
        new_bytes: 1,
        binary: false,
    };
    m.insert(s("SourceDiffEntry"), Shape::Object(keys(&entry)));

    let stat = SourceDiffStat {
        old_sha: "a".into(),
        new_sha: "b".into(),
        entries: vec![entry],
        files_changed: 1,
        added_lines: 1,
        removed_lines: 1,
        renames_truncated: false,
    };
    m.insert(s("SourceDiffStat"), Shape::Object(keys(&stat)));

    let file = SourceDiffFile {
        path: "p".into(),
        status: SourceDiffStatus::Modified,
        old_path: Some("o".into()),
        old_bytes: 1,
        new_bytes: 1,
        diff: Some("d".into()),
        note: Some("n".into()),
    };
    m.insert(s("SourceDiffFile"), Shape::Object(keys(&file)));

    let log = LogEvent {
        ts: "t".into(),
        stream: LogStream::Stdout,
        line: "l".into(),
    };
    m.insert(s("LogEvent"), Shape::Object(keys(&log)));

    let scope = Scope::unrestricted();
    m.insert(s("Scope"), Shape::Object(keys(&scope)));

    let claims = TokenClaims {
        sub: "s".into(),
        role: Role::Admin,
        scope,
        iat: 0,
        exp: 0,
        aud: TOKEN_AUDIENCE.into(),
        name: Some("Auke Kok".into()),
        email: Some("sofar@foo-projects.org".into()),
    };
    m.insert(s("TokenClaims"), Shape::Object(keys(&claims)));

    let err = ApiError {
        status: 500,
        code: "internal".into(),
        message: "m".into(),
        details: Some(serde_json::Value::Null),
    };
    m.insert(s("ApiError"), Shape::Object(keys(&err)));

    m.insert(
        s("ImageTestStatus"),
        Shape::Enum(variants(&[
            ImageTestStatus::Pass,
            ImageTestStatus::Fail,
            ImageTestStatus::Skip,
            ImageTestStatus::Error,
        ])),
    );
    m.insert(
        s("ImageTestEnvironmentKind"),
        Shape::Enum(variants(&[
            ImageTestEnvironmentKind::Vm,
            ImageTestEnvironmentKind::Container,
            ImageTestEnvironmentKind::Hardware,
        ])),
    );

    let tfile = ImageTestFile {
        path: "generic-cloud.qcow2".into(),
        sha256: "0".repeat(64),
        size: 1,
    };
    m.insert(s("ImageTestFile"), Shape::Object(keys(&tfile)));

    let timage = ImageTestImage {
        composition: "generic-cloud".into(),
        build_id: "b".into(),
        closure: Some("gnome".into()),
        signature_verified: true,
        files: vec![tfile],
    };
    m.insert(s("ImageTestImage"), Shape::Object(keys(&timage)));

    // Every map and list populated: an empty `details` is skipped on the
    // wire and would hide from the shape comparison.
    let ttool = ImageTestTool {
        name: "ur-test".into(),
        version: "0.1.0".into(),
        details: [("qemu".to_string(), "10.1.0".to_string())].into_iter().collect(),
    };
    m.insert(s("ImageTestTool"), Shape::Object(keys(&ttool)));

    let tenv = ImageTestEnvironment {
        name: "q35-ovmf-4g".into(),
        kind: ImageTestEnvironmentKind::Vm,
        description: "d".into(),
        profile: [("accel".to_string(), "kvm".to_string())].into_iter().collect(),
    };
    m.insert(s("ImageTestEnvironment"), Shape::Object(keys(&tenv)));

    let tcheck = ImageTestCheck {
        id: "boot.system-running".into(),
        family: "boot".into(),
        title: "t".into(),
        status: ImageTestStatus::Pass,
        duration_ms: 1,
        messages: vec!["running".into()],
        artifacts: vec!["serial.log".into()],
    };
    m.insert(s("ImageTestCheck"), Shape::Object(keys(&tcheck)));

    let tartifact = ImageTestArtifact {
        name: "serial.log".into(),
        sha256: "1".repeat(64),
        size: 1,
        media_type: "text/plain".into(),
    };
    m.insert(s("ImageTestArtifact"), Shape::Object(keys(&tartifact)));

    let treport = ImageTestReport {
        schema: IMAGE_TEST_REPORT_SCHEMA,
        run_id: "r".into(),
        started_at: "t".into(),
        finished_at: "t".into(),
        image: timage,
        tool: ttool,
        environment: tenv,
        checks: vec![tcheck],
        artifacts: vec![tartifact],
    };
    m.insert(s("ImageTestReport"), Shape::Object(keys(&treport)));

    let tcounts = ImageTestCounts { pass: 1, fail: 0, skip: 0, error: 0 };
    m.insert(s("ImageTestCounts"), Shape::Object(keys(&tcounts)));

    let tingest = ImageTestIngestResponse {
        run_id: "r".into(),
        complete: false,
        missing: vec!["1".repeat(64)],
    };
    m.insert(s("ImageTestIngestResponse"), Shape::Object(keys(&tingest)));

    let tsummary = ImageTestRunSummary {
        run_id: "r".into(),
        host: "h".into(),
        composition: "c".into(),
        build_id: "b".into(),
        closure: None,
        environment: "e".into(),
        environment_kind: ImageTestEnvironmentKind::Vm,
        started_at: "t".into(),
        finished_at: "t".into(),
        received_at: "t".into(),
        signature_verified: true,
        counts: tcounts,
        passed: true,
        complete: false,
        reaped: false,
    };
    m.insert(s("ImageTestRunSummary"), Shape::Object(keys(&tsummary)));

    let trun = ImageTestRun {
        summary: tsummary.clone(),
        report: treport,
        artifacts_present: vec!["serial.log".into()],
    };
    m.insert(s("ImageTestRun"), Shape::Object(keys(&trun)));

    let tbuild = ImageTestBuildSummary {
        composition: "c".into(),
        build_id: "b".into(),
        closure: None,
        reporting: 2,
        passing: 1,
        failing: 1,
        incomplete: 0,
        unverified: 0,
        latest_report_at: "t".into(),
        reaped: false,
    };
    m.insert(s("ImageTestBuildSummary"), Shape::Object(keys(&tbuild)));

    let trow = ImageTestCheckRow {
        id: "boot.system-running".into(),
        family: "boot".into(),
        title: "t".into(),
        statuses: vec![Some(ImageTestStatus::Pass), None],
    };
    m.insert(s("ImageTestCheckRow"), Shape::Object(keys(&trow)));

    let tview = ImageTestBuildView {
        composition: "c".into(),
        build_id: "b".into(),
        closure: Some("gnome".into()),
        runs: vec![tsummary],
        checks: vec![trow],
        reaped: false,
    };
    m.insert(s("ImageTestBuildView"), Shape::Object(keys(&tview)));

    let tcomp = ImageTestClosureComposition {
        name: "live-usb".into(),
        latest: "b".into(),
        patched: false,
    };
    m.insert(s("ImageTestClosureComposition"), Shape::Object(keys(&tcomp)));
    let tclosure = ImageTestClosure {
        name: "gnome".into(),
        compositions: vec![tcomp],
    };
    m.insert(s("ImageTestClosure"), Shape::Object(keys(&tclosure)));
    let tclosures = ImageTestClosureImages { closures: vec![tclosure] };
    m.insert(s("ImageTestClosureImages"), Shape::Object(keys(&tclosures)));

    m.insert(
        s("ReproTestVerdict"),
        Shape::Enum(variants(&[
            ReproTestVerdict::Reproduced,
            ReproTestVerdict::Diverged,
            ReproTestVerdict::Incomplete,
            ReproTestVerdict::Error,
        ])),
    );
    let routputs = ReproTestOutputs { total: 1, matched: 1, ..Default::default() };
    m.insert(s("ReproTestOutputs"), Shape::Object(keys(&routputs)));
    let rresult = ReproTestResult {
        record: "2".repeat(64),
        name: "cpio".into(),
        version: "2.15".into(),
        release: 6,
        arch: "x86_64".into(),
        buildroot_repo: "Buildroot-6.4".into(),
        verdict: ReproTestVerdict::Reproduced,
        duration_ms: 1,
        outputs: routputs,
        messages: vec!["m".into()],
        artifacts: vec!["a.log".into()],
    };
    m.insert(s("ReproTestResult"), Shape::Object(keys(&rresult)));
    let rreport = ReproTestReport {
        schema: REPRO_TEST_REPORT_SCHEMA,
        run_id: "r".into(),
        started_at: "2026-10-06T10:00:00Z".into(),
        finished_at: "2026-10-06T10:01:00Z".into(),
        tool: ImageTestTool { name: "ur-test".into(), version: "0".into(), details: Default::default() },
        environment: ImageTestEnvironment {
            name: "podman".into(),
            kind: ImageTestEnvironmentKind::Container,
            description: "d".into(),
            profile: Default::default(),
        },
        sample: [("seed".to_string(), "1".to_string())].into_iter().collect(),
        results: vec![rresult.clone()],
        artifacts: Vec::new(),
    };
    m.insert(s("ReproTestReport"), Shape::Object(keys(&rreport)));
    let rrejected = ReproTestRejected { record: "3".repeat(64), name: "jq".into(), why: "w".into() };
    m.insert(s("ReproTestRejected"), Shape::Object(keys(&rrejected)));
    let ringest = ReproTestIngestResponse {
        run_id: "r".into(),
        complete: true,
        missing: Vec::new(),
        rejected: vec![rrejected],
    };
    m.insert(s("ReproTestIngestResponse"), Shape::Object(keys(&ringest)));
    let rcounts = ReproTestCounts { reproduced: 1, ..Default::default() };
    m.insert(s("ReproTestCounts"), Shape::Object(keys(&rcounts)));
    let rsummary = ReproTestRunSummary {
        run_id: "r".into(),
        host: "h".into(),
        environment: "podman".into(),
        environment_kind: ImageTestEnvironmentKind::Container,
        started_at: "s".into(),
        finished_at: "f".into(),
        received_at: "r".into(),
        counts: rcounts,
        complete: true,
    };
    m.insert(s("ReproTestRunSummary"), Shape::Object(keys(&rsummary)));
    let rrun = ReproTestRun { summary: rsummary, report: rreport, artifacts_present: Vec::new() };
    m.insert(s("ReproTestRun"), Shape::Object(keys(&rrun)));
    let rbuildresult = ReproTestBuildResult {
        run_id: "r".into(),
        host: "h".into(),
        environment: "podman".into(),
        finished_at: "f".into(),
        result: rresult,
    };
    m.insert(s("ReproTestBuildResult"), Shape::Object(keys(&rbuildresult)));
    let rpair = ReproTestPairVerdict {
        host: "h".into(),
        environment: "podman".into(),
        verdict: ReproTestVerdict::Diverged,
        run_id: "r".into(),
        finished_at: "f".into(),
    };
    m.insert(s("ReproTestPairVerdict"), Shape::Object(keys(&rpair)));
    let rbuild = ReproTestBuildSummary {
        record: "2".repeat(64),
        name: "cpio".into(),
        version: "2.15".into(),
        release: 6,
        arch: "x86_64".into(),
        pairs: vec![rpair],
        latest_result_at: "f".into(),
    };
    m.insert(s("ReproTestBuildSummary"), Shape::Object(keys(&rbuild)));
    let rsum = ReproTestSummary { builds: 1, counts: rcounts, hosts: 1, latest_report_at: "f".into() };
    m.insert(s("ReproTestSummary"), Shape::Object(keys(&rsum)));
    m.insert(
        s("ReproTestNextReason"),
        Shape::Enum(variants(&[
            ReproTestNextReason::Retest,
            ReproTestNextReason::Untested,
            ReproTestNextReason::Recheck,
        ])),
    );
    let rnextbuild = ReproTestNextBuild {
        record: "2".repeat(64),
        name: "cpio".into(),
        version: "2.15".into(),
        release: 6,
        arch: "x86_64".into(),
        reason: ReproTestNextReason::Untested,
        estimated_secs: 41,
    };
    m.insert(s("ReproTestNextBuild"), Shape::Object(keys(&rnextbuild)));
    let rnext = ReproTestNext { builds: vec![rnextbuild] };
    m.insert(s("ReproTestNext"), Shape::Object(keys(&rnext)));

    use PackageTestReason as P;
    m.insert(
        s("PackageTestReason"),
        Shape::Enum(variants(&[
            P::Closure, P::Baseline, P::Rdep, P::Promoted, P::Confirm, P::TestsChanged,
            P::InputsChanged, P::Recheck, P::Manual,
        ])),
    );
    use PackageTestVerdict as V;
    m.insert(
        s("PackageTestVerdict"),
        Shape::Enum(variants(&[V::Pass, V::Fail, V::Unconfirmed, V::Disputed, V::Inconclusive, V::Untested])),
    );
    let pinput = PackageTestInput {
        name: "oniguruma".into(),
        subpkg: "lib".into(),
        version: "6.9.10".into(),
        release: 2,
        digest: Some("4".repeat(64)),
    };
    m.insert(s("PackageTestInput"), Shape::Object(keys(&pinput)));
    let psubject = PackageTestSubject {
        record: "3".repeat(64),
        name: "jq".into(),
        version: "1.8.1".into(),
        release: 3,
        arch: "x86_64".into(),
        closure: Some("gnome".into()),
        reason: P::Promoted,
        inputs: vec![pinput],
    };
    m.insert(s("PackageTestSubject"), Shape::Object(keys(&psubject)));
    let pbase = PackageTestBase { composition: "c".into(), build_id: "b".into(), signature_verified: true };
    m.insert(s("PackageTestBase"), Shape::Object(keys(&pbase)));
    let plib = PackageTestLibrary {
        revision: "a".repeat(40),
        index_sha256: "5".repeat(64),
        tests_digest: "6".repeat(64),
        verified: true,
    };
    m.insert(s("PackageTestLibrary"), Shape::Object(keys(&plib)));
    let preport = PackageTestReport {
        kind: "package".into(),
        schema: PACKAGE_TEST_REPORT_SCHEMA,
        run_id: "r".into(),
        started_at: "t".into(),
        finished_at: "t".into(),
        package: psubject,
        base: pbase,
        library: plib,
        tool: ImageTestTool { name: "ur-test".into(), version: "0.4.0".into(), details: Default::default() },
        environment: ImageTestEnvironment {
            name: "podman".into(),
            kind: ImageTestEnvironmentKind::Container,
            description: String::new(),
            profile: Default::default(),
        },
        checks: Vec::new(),
        artifacts: Vec::new(),
    };
    m.insert(s("PackageTestReport"), Shape::Object(keys(&preport)));
    let pcounts = ImageTestCounts { pass: 1, fail: 0, skip: 0, error: 0 };
    let psummary = PackageTestRunSummary {
        run_id: "r".into(),
        host: "h".into(),
        record: "3".repeat(64),
        name: "jq".into(),
        version: "1.8.1".into(),
        release: 3,
        arch: "x86_64".into(),
        closure: None,
        reason: P::Promoted,
        tests_digest: "6".repeat(64),
        library_revision: "a".repeat(40),
        base_composition: "c".into(),
        base_build_id: "b".into(),
        environment: "podman".into(),
        environment_kind: ImageTestEnvironmentKind::Container,
        started_at: "t".into(),
        finished_at: "t".into(),
        received_at: "t".into(),
        counts: pcounts,
        passed: true,
        complete: true,
    };
    m.insert(s("PackageTestRunSummary"), Shape::Object(keys(&psummary)));
    let prun = PackageTestRun { summary: psummary, report: preport, artifacts_present: Vec::new() };
    m.insert(s("PackageTestRun"), Shape::Object(keys(&prun)));
    let phost = PackageTestHostResult {
        host: "h".into(),
        environment: "podman".into(),
        environment_kind: ImageTestEnvironmentKind::Container,
        run_id: "r".into(),
        finished_at: "t".into(),
        tests_digest: "6".repeat(64),
        counts: pcounts,
        passed: true,
        current: true,
    };
    m.insert(s("PackageTestHostResult"), Shape::Object(keys(&phost)));
    let ppkg = PackageTestPackageResults {
        name: "jq".into(),
        version: "1.8.1".into(),
        release: 3,
        arch: "x86_64".into(),
        record: "3".repeat(64),
        registry: "common".into(),
        target: "container".into(),
        tests_digest: Some("6".repeat(64)),
        results: vec![phost],
        verdict: PackageTestVerdict::Pass,
    };
    m.insert(s("PackageTestPackageResults"), Shape::Object(keys(&ppkg)));
    let psum = PackageTestSummary {
        tested: 1,
        current: 1,
        failing: 0,
        unconfirmed: 0,
        disputed: 0,
        inconclusive: 0,
        untested: 0,
        library_revision: Some("a".repeat(40)),
        library_index_sha256: Some("5".repeat(64)),
    };
    m.insert(s("PackageTestSummary"), Shape::Object(keys(&psum)));
    let pnlib = PackageTestNextLibrary { revision: "a".repeat(40), index_sha256: "5".repeat(64) };
    m.insert(s("PackageTestNextLibrary"), Shape::Object(keys(&pnlib)));
    let pnsub = PackageTestNextSubject {
        record: "3".repeat(64),
        name: "jq".into(),
        version: "1.8.1".into(),
        release: 3,
        arch: "x86_64".into(),
        closure: None,
        repo: "http://ur-build.lan/Sandcastle/Common/".into(),
        reason: P::Promoted,
        target: "container".into(),
        tests_digest: "6".repeat(64),
        estimated_secs: 60,
        hold_until: "t".into(),
    };
    m.insert(s("PackageTestNextSubject"), Shape::Object(keys(&pnsub)));
    let pnext = PackageTestNext { library: pnlib, subjects: vec![pnsub] };
    m.insert(s("PackageTestNext"), Shape::Object(keys(&pnext)));

    m
}

// -- openapi.yaml scanner -------------------------------------------

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Collect the indent-4 key names directly under an indent-2 section
/// header (e.g. "  schemas:" or "  responses:"), stopping at the next
/// line indented <= 2.
fn scan_section_names(header: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut inside = false;
    for line in SPEC.lines() {
        if line.starts_with(header) {
            inside = true;
            continue;
        }
        if inside {
            if line.trim().is_empty() {
                continue;
            }
            if indent(line) <= 2 {
                break;
            }
            if indent(line) == 4 {
                if let Some(name) = line.trim().strip_suffix(':') {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

/// Parse `components/schemas` into name -> Shape. schemas is the last
/// section in the file, so it runs to EOF.
fn scan_schemas() -> BTreeMap<String, Shape> {
    let mut out = BTreeMap::new();
    let mut inside = false;
    let mut cur: Option<String> = None;
    let mut props: BTreeSet<String> = BTreeSet::new();
    let mut shape: Option<Shape> = None;
    let mut in_props = false;

    let flush = |out: &mut BTreeMap<String, Shape>,
                 cur: &Option<String>,
                 shape: Option<Shape>,
                 props: BTreeSet<String>| {
        if let Some(name) = cur {
            let sh = match shape {
                Some(Shape::Enum(v)) => Shape::Enum(v),
                Some(Shape::Union) => Shape::Union,
                _ if !props.is_empty() => Shape::Object(props),
                _ => Shape::Scalar,
            };
            out.insert(name.clone(), sh);
        }
    };

    for line in SPEC.lines() {
        if !inside {
            if line.starts_with("  schemas:") {
                inside = true;
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let ind = indent(line);

        if ind == 4 {
            // New schema: flush the previous one.
            flush(&mut out, &cur, shape.take(), std::mem::take(&mut props));
            in_props = false;
            cur = line.trim().strip_suffix(':').map(|s| s.to_string());
            continue;
        }

        if ind == 6 {
            in_props = false;
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("enum:") {
                let set = parse_inline_list(rest);
                shape = Some(Shape::Enum(set));
            } else if t == "oneOf:" {
                shape = Some(Shape::Union);
            } else if t == "properties:" {
                in_props = true;
            }
            continue;
        }

        if ind == 8 && in_props {
            if let Some(key) = line.trim().split(':').next() {
                if !key.is_empty() {
                    props.insert(key.to_string());
                }
            }
        }
        // deeper indents (allOf/nested $ref) are ignored
    }
    flush(&mut out, &cur, shape.take(), props);
    out
}

fn parse_inline_list(s: &str) -> BTreeSet<String> {
    s.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|x| x.trim().trim_matches('\'').trim_matches('"').to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Every distinct ref target under the given `#/components/<kind>/`
/// prefix, anywhere in the document.
fn refs(prefix: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, _) in SPEC.match_indices(prefix) {
        let rest = &SPEC[i + prefix.len()..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if end > 0 {
            out.insert(rest[..end].to_string());
        }
    }
    out
}
