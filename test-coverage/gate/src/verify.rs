use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::Error;
use crate::metric::Metric;
use crate::report::{CoverageReport, MetricSummary, load_report};

#[derive(Debug, Clone)]
pub struct MetricResult {
    pub metric: Metric,
    /// `None` when the report counts zero items for the metric (N/A).
    pub percent: Option<f64>,
    pub floor: f64,
    pub passed: bool,
}

#[derive(Debug, Clone)]
pub struct CrateVerdict {
    pub crate_name: String,
    pub floor: f64,
    pub measurements: Vec<MetricResult>,
    pub passed: bool,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub crates: Vec<CrateVerdict>,
    pub passed: bool,
}

pub fn verify_crate(
    crate_name: &str,
    report: &CoverageReport,
    config: &Config,
) -> CrateVerdict {
    let floor = config
        .crates
        .get(crate_name)
        .map(|t| t.floor)
        .unwrap_or(config.defaults.fail_under);

    let measurements: Vec<MetricResult> = config
        .defaults
        .metrics
        .iter()
        .map(|&m| {
            let pct = pick_metric(report, m).percent();
            MetricResult {
                metric: m,
                percent: pct,
                floor,
                passed: pct.is_none_or(|p| p >= floor),
            }
        })
        .collect();

    let passed = measurements.iter().all(|m| m.passed);
    CrateVerdict {
        crate_name: crate_name.to_string(),
        floor,
        measurements,
        passed,
    }
}

pub fn verify_all(config: &Config, reports_dir: &Path) -> Result<Verdict, Error> {
    let mut crates: Vec<CrateVerdict> = Vec::new();
    for name in config.crates.keys() {
        let path = report_path(reports_dir, name);
        if !path.exists() {
            return Err(Error::MissingReport(name.clone()));
        }
        let report = load_report(&path)?;
        crates.push(verify_crate(name, &report, config));
    }
    let passed = crates.iter().all(|c| c.passed);
    Ok(Verdict { crates, passed })
}

fn report_path(dir: &Path, crate_name: &str) -> PathBuf {
    dir.join(format!("{crate_name}.json"))
}

fn pick_metric(report: &CoverageReport, m: Metric) -> MetricSummary {
    match m {
        Metric::Region => report.regions,
        Metric::Line => report.lines,
        Metric::Function => report.functions,
        Metric::Branch => report.branches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CrateThreshold, Defaults};
    use std::collections::BTreeMap;

    fn defaults_for(metrics: Vec<Metric>) -> Defaults {
        Defaults {
            metrics,
            fail_under: 90.0,
        }
    }

    fn empty_config(metrics: Vec<Metric>) -> Config {
        Config {
            defaults: defaults_for(metrics),
            crates: BTreeMap::new(),
        }
    }

    fn config_with(crate_name: &str, floor: f64) -> Config {
        let mut cfg = empty_config(vec![Metric::Region, Metric::Line, Metric::Function]);
        cfg.crates.insert(
            crate_name.into(),
            CrateThreshold { floor },
        );
        cfg
    }

    fn perfect_report() -> CoverageReport {
        let m = MetricSummary {
            count: 100,
            covered: 100,
        };
        CoverageReport {
            regions: m,
            lines: m,
            functions: m,
            branches: m,
        }
    }

    fn report_with(region: f64, line: f64, function: f64) -> CoverageReport {
        let mk = |p: f64| MetricSummary {
            count: 1000,
            covered: (p * 10.0).round() as u64,
        };
        CoverageReport {
            regions: mk(region),
            lines: mk(line),
            functions: mk(function),
            branches: mk(0.0),
        }
    }

    #[test]
    fn passes_when_all_metrics_meet_floor() {
        let cfg = config_with("foo", 95.0);
        let v = verify_crate("foo", &perfect_report(), &cfg);
        assert!(v.passed);
        assert_eq!(v.floor, 95.0);
        assert_eq!(v.measurements.len(), 3);
        assert!(v.measurements.iter().all(|m| m.passed));
    }

    #[test]
    fn fails_when_any_metric_below_floor() {
        let cfg = config_with("foo", 95.0);
        // line meets floor, region drops below.
        let r = report_with(94.9, 95.0, 95.0);
        let v = verify_crate("foo", &r, &cfg);
        assert!(!v.passed);
        let region = v.measurements.iter().find(|m| m.metric == Metric::Region).unwrap();
        assert!(!region.passed);
        let line = v.measurements.iter().find(|m| m.metric == Metric::Line).unwrap();
        assert!(line.passed);
    }

    #[test]
    fn unknown_crate_uses_default_fail_under() {
        let cfg = empty_config(vec![Metric::Line]);
        // defaults.fail_under = 90.0; the unknown crate inherits it.
        let v = verify_crate("not-in-config", &report_with(0.0, 89.9, 0.0), &cfg);
        assert_eq!(v.floor, 90.0);
        assert!(!v.passed);
        let v2 = verify_crate("not-in-config", &report_with(0.0, 90.0, 0.0), &cfg);
        assert!(v2.passed);
    }

    #[test]
    fn zero_count_metric_is_not_applicable() {
        let cfg = config_with("foo", 95.0);
        let mut r = perfect_report();
        r.functions = MetricSummary { count: 0, covered: 0 };
        let v = verify_crate("foo", &r, &cfg);
        assert!(v.passed);
        let f = v.measurements.iter().find(|m| m.metric == Metric::Function).unwrap();
        assert_eq!(f.percent, None);
        assert!(f.passed);

        // N/A never masks a real breach on another metric.
        r.lines = MetricSummary { count: 100, covered: 94 };
        assert!(!verify_crate("foo", &r, &cfg).passed);
    }

    #[test]
    fn exact_floor_passes() {
        // floor comparison is `>=`, so equality is a pass.
        let cfg = config_with("foo", 90.0);
        let r = report_with(90.0, 90.0, 90.0);
        let v = verify_crate("foo", &r, &cfg);
        assert!(v.passed);
    }

    #[test]
    fn only_enforces_metrics_listed_in_defaults() {
        // Only `line` is enforced; region falls below floor but is ignored.
        let mut cfg = empty_config(vec![Metric::Line]);
        cfg.crates.insert(
            "foo".into(),
            CrateThreshold { floor: 95.0 },
        );
        let r = report_with(50.0, 95.0, 50.0);
        let v = verify_crate("foo", &r, &cfg);
        assert!(v.passed);
        assert_eq!(v.measurements.len(), 1);
        assert_eq!(v.measurements[0].metric, Metric::Line);
    }

    #[test]
    fn verify_all_missing_report_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = empty_config(vec![Metric::Line]);
        cfg.crates.insert(
            "foo".into(),
            CrateThreshold { floor: 90.0 },
        );
        let err = verify_all(&cfg, dir.path()).unwrap_err();
        match err {
            Error::MissingReport(name) => assert_eq!(name, "foo"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn verify_all_aggregates_per_crate() {
        let dir = tempfile::tempdir().unwrap();
        // Two crates: foo passes, bar fails. Overall verdict: fail.
        std::fs::write(
            dir.path().join("foo.json"),
            r#"{"data":[{"files":[],"totals":{
                "regions":{"count":1,"covered":1,"percent":100.0},
                "lines":{"count":1,"covered":1,"percent":100.0},
                "functions":{"count":1,"covered":1,"percent":100.0},
                "branches":{"count":0,"covered":0,"percent":0.0}}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("bar.json"),
            r#"{"data":[{"files":[],"totals":{
                "regions":{"count":10,"covered":5,"percent":50.0},
                "lines":{"count":10,"covered":5,"percent":50.0},
                "functions":{"count":2,"covered":1,"percent":50.0},
                "branches":{"count":0,"covered":0,"percent":0.0}}}]}"#,
        )
        .unwrap();
        let mut cfg = empty_config(vec![Metric::Line]);
        cfg.crates.insert("foo".into(), CrateThreshold { floor: 90.0 });
        cfg.crates.insert("bar".into(), CrateThreshold { floor: 90.0 });

        let v = verify_all(&cfg, dir.path()).unwrap();
        assert!(!v.passed);
        assert_eq!(v.crates.len(), 2);
        let foo = v.crates.iter().find(|c| c.crate_name == "foo").unwrap();
        assert!(foo.passed);
        let bar = v.crates.iter().find(|c| c.crate_name == "bar").unwrap();
        assert!(!bar.passed);
    }

    #[test]
    fn verify_all_iterates_in_btree_order() {
        // BTreeMap iteration is alphabetical; verify_all preserves that
        // so reports surface deterministically.
        let dir = tempfile::tempdir().unwrap();
        for name in &["zeta", "alpha", "mu"] {
            std::fs::write(
                dir.path().join(format!("{name}.json")),
                r#"{"data":[{"files":[],"totals":{
                    "regions":{"count":1,"covered":1,"percent":100.0},
                    "lines":{"count":1,"covered":1,"percent":100.0},
                    "functions":{"count":1,"covered":1,"percent":100.0},
                    "branches":{"count":0,"covered":0,"percent":0.0}}}]}"#,
            )
            .unwrap();
        }
        let mut cfg = empty_config(vec![Metric::Line]);
        for name in ["zeta", "alpha", "mu"] {
            cfg.crates.insert(name.into(), CrateThreshold { floor: 90.0 });
        }
        let v = verify_all(&cfg, dir.path()).unwrap();
        assert_eq!(
            v.crates.iter().map(|c| c.crate_name.as_str()).collect::<Vec<_>>(),
            vec!["alpha", "mu", "zeta"]
        );
    }
}
