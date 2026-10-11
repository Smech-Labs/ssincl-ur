//! Public-API smoke tests: anything depending on test-coverage-gate
//! pulls in these names. Compile-fail here is a breaking-change signal.

use std::path::PathBuf;

use test_coverage_gate::{
    Config, CoverageReport, CrateThreshold, CrateVerdict, Defaults, Metric, MetricResult,
    MetricSummary, Verdict, load_config, verify_crate,
};

#[test]
fn public_api_compiles() {
    // Constructing each public type from its public fields confirms
    // the surface stays usable without crate-internal helpers.
    let _: Metric = Metric::Line;
    assert_eq!(Metric::Line.as_str(), "line");

    let summary = MetricSummary {
        count: 100,
        covered: 95,
        percent: 95.0,
    };
    let report = CoverageReport {
        regions: summary,
        lines: summary,
        functions: summary,
        branches: summary,
    };
    let cfg = Config {
        defaults: Defaults {
            metrics: vec![Metric::Line],
            fail_under: 90.0,
        },
        crates: [("foo".to_string(), CrateThreshold { floor: 90.0 })]
            .into_iter()
            .collect(),
    };

    let verdict: CrateVerdict = verify_crate("foo", &report, &cfg);
    assert!(verdict.passed);
    let _mr: &MetricResult = verdict.measurements.first().unwrap();

    let v: Verdict = Verdict {
        crates: vec![verdict],
        passed: true,
    };
    assert!(v.passed);
}

#[test]
fn load_config_reads_workspace_file() {
    // Read the real config.toml from the parent test-coverage directory.
    // Confirms the on-disk schema and the parser stay aligned.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cfg_path = manifest_dir.join("..").join("config.toml");
    let cfg = load_config(&cfg_path).expect("load workspace config");
    assert!(cfg.crates.contains_key("pkg-tuf"));
    assert!(cfg.crates.contains_key("pkg-format"));
    assert!(cfg.crates.contains_key("pkg-lua"));
}
