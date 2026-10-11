use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

#[derive(Debug, Clone, Copy)]
pub struct MetricSummary {
    pub count: u64,
    pub covered: u64,
}

impl MetricSummary {
    /// `None` when `count` is zero: nothing to cover, so the metric is N/A.
    pub fn percent(&self) -> Option<f64> {
        (self.count > 0).then(|| self.covered as f64 * 100.0 / self.count as f64)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CoverageReport {
    pub regions: MetricSummary,
    pub lines: MetricSummary,
    pub functions: MetricSummary,
    pub branches: MetricSummary,
}

pub fn parse_llvm_cov_report(text: &str) -> Result<CoverageReport, Error> {
    let raw: RawExport = serde_json::from_str(text)
        .map_err(|e| Error::ReportParse(format!("json: {e}")))?;
    let Some(first) = raw.data.into_iter().next() else {
        return Err(Error::ReportParse(
            "llvm-cov export has empty `data` array".into(),
        ));
    };
    let t = first.totals;
    Ok(CoverageReport {
        regions: summary(t.regions, "regions")?,
        lines: summary(t.lines, "lines")?,
        functions: summary(t.functions, "functions")?,
        branches: summary(t.branches, "branches")?,
    })
}

fn summary(r: RawMetric, name: &str) -> Result<MetricSummary, Error> {
    if r.covered > r.count {
        return Err(Error::ReportParse(format!(
            "totals.{name}: covered {} exceeds count {}",
            r.covered, r.count
        )));
    }
    Ok(MetricSummary {
        count: r.count,
        covered: r.covered,
    })
}

pub fn load_report(path: &Path) -> Result<CoverageReport, Error> {
    let text = fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_llvm_cov_report(&text)
}

#[derive(Deserialize)]
struct RawExport {
    data: Vec<RawDatum>,
}

#[derive(Deserialize)]
struct RawDatum {
    totals: RawTotals,
}

// Older llvm-cov exports have no `branches` block; the other three are
// always present, so a missing one means a truncated or hand-edited file.
#[derive(Deserialize)]
struct RawTotals {
    regions: RawMetric,
    lines: RawMetric,
    functions: RawMetric,
    #[serde(default)]
    branches: RawMetric,
}

#[derive(Deserialize, Default, Clone, Copy)]
struct RawMetric {
    count: u64,
    covered: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "type": "llvm.coverage.json.export",
        "version": "2.0.1",
        "data": [
            {
                "files": [],
                "totals": {
                    "regions":   {"count": 260, "covered": 250, "percent": 96.15},
                    "lines":     {"count": 550, "covered": 500, "percent": 90.9},
                    "functions": {"count": 50,  "covered": 45,  "percent": 90.0},
                    "branches":  {"count": 0,   "covered": 0,   "percent": 0.0},
                    "instantiations": {"count": 50, "covered": 45, "percent": 90.0}
                }
            }
        ]
    }"#;

    #[test]
    fn parses_canonical_export() {
        let r = parse_llvm_cov_report(SAMPLE).unwrap();
        assert_eq!(r.regions.count, 260);
        assert_eq!(r.regions.covered, 250);
        assert!((r.regions.percent().unwrap() - 96.153846).abs() < 1e-5);
        assert!((r.lines.percent().unwrap() - 90.909090).abs() < 1e-5);
        assert_eq!(r.branches.percent(), None);
        assert_eq!(r.functions.covered, 45);
        assert_eq!(r.branches.count, 0);
    }

    #[test]
    fn rejects_empty_data_array() {
        let text = r#"{"type": "llvm.coverage.json.export", "data": []}"#;
        let err = parse_llvm_cov_report(text).unwrap_err();
        match err {
            Error::ReportParse(m) => assert!(m.contains("empty `data`")),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_bad_json() {
        let err = parse_llvm_cov_report("{not json").unwrap_err();
        assert!(matches!(err, Error::ReportParse(_)));
    }

    #[test]
    fn extra_fields_ignored() {
        let text = r#"{
            "data": [{
                "files": [],
                "extra_unknown_field": 42,
                "totals": {
                    "regions": {"count": 10, "covered": 9, "percent": 90.0},
                    "lines":   {"count": 20, "covered": 18, "percent": 90.0},
                    "functions": {"count": 3, "covered": 3, "percent": 100.0},
                    "branches": {"count": 0, "covered": 0, "percent": 0.0}
                }
            }]
        }"#;
        let r = parse_llvm_cov_report(text).unwrap();
        assert_eq!(r.regions.count, 10);
    }

    #[test]
    fn missing_branches_block_defaults_to_zero() {
        // Some llvm-cov versions omit `branches` if there are none.
        let text = r#"{
            "data": [{
                "files": [],
                "totals": {
                    "regions":   {"count": 5, "covered": 5, "percent": 100.0},
                    "lines":     {"count": 5, "covered": 5, "percent": 100.0},
                    "functions": {"count": 1, "covered": 1, "percent": 100.0}
                }
            }]
        }"#;
        let r = parse_llvm_cov_report(text).unwrap();
        assert_eq!(r.branches.count, 0);
        assert_eq!(r.branches.covered, 0);
    }

    #[test]
    fn percent_is_derived_not_trusted() {
        let text = r#"{"data": [{"totals": {
            "regions":   {"count": 100, "covered": 0, "percent": 100.0},
            "lines":     {"count": 4, "covered": 3, "percent": 100.0},
            "functions": {"count": 0, "covered": 0, "percent": 100.0}
        }}]}"#;
        let r = parse_llvm_cov_report(text).unwrap();
        assert_eq!(r.regions.percent(), Some(0.0));
        assert_eq!(r.lines.percent(), Some(75.0));
        assert_eq!(r.functions.percent(), None);
    }

    #[test]
    fn rejects_missing_enforceable_block() {
        let text = r#"{"data": [{"totals": {
            "regions": {"count": 5, "covered": 5},
            "lines":   {"count": 5, "covered": 5}
        }}]}"#;
        let err = parse_llvm_cov_report(text).unwrap_err();
        match err {
            Error::ReportParse(m) => assert!(m.contains("functions"), "{m}"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_count() {
        let text = r#"{"data": [{"totals": {
            "regions":   {"covered": 5, "percent": 100.0},
            "lines":     {"count": 5, "covered": 5},
            "functions": {"count": 1, "covered": 1}
        }}]}"#;
        assert!(matches!(
            parse_llvm_cov_report(text).unwrap_err(),
            Error::ReportParse(_)
        ));
    }

    #[test]
    fn rejects_covered_above_count() {
        let text = r#"{"data": [{"totals": {
            "regions":   {"count": 5, "covered": 5},
            "lines":     {"count": 5, "covered": 6},
            "functions": {"count": 1, "covered": 1}
        }}]}"#;
        match parse_llvm_cov_report(text).unwrap_err() {
            Error::ReportParse(m) => assert!(m.contains("totals.lines"), "{m}"),
            other => panic!("got {other:?}"),
        }
    }
}
