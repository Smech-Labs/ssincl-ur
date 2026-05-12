use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

#[derive(Debug, Clone, Copy)]
pub struct MetricSummary {
    pub count: u64,
    pub covered: u64,
    pub percent: f64,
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
        regions: t.regions.into(),
        lines: t.lines.into(),
        functions: t.functions.into(),
        branches: t.branches.into(),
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

#[derive(Deserialize)]
struct RawTotals {
    #[serde(default)]
    regions: RawMetric,
    #[serde(default)]
    lines: RawMetric,
    #[serde(default)]
    functions: RawMetric,
    #[serde(default)]
    branches: RawMetric,
}

#[derive(Deserialize, Default, Clone, Copy)]
struct RawMetric {
    #[serde(default)]
    count: u64,
    #[serde(default)]
    covered: u64,
    #[serde(default)]
    percent: f64,
}

impl From<RawMetric> for MetricSummary {
    fn from(r: RawMetric) -> Self {
        Self {
            count: r.count,
            covered: r.covered,
            percent: r.percent,
        }
    }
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
        assert!((r.regions.percent - 96.15).abs() < 1e-6);
        assert!((r.lines.percent - 90.9).abs() < 1e-6);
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
}
