use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;
use crate::metric::Metric;

#[derive(Debug, Clone)]
pub struct Config {
    pub defaults: Defaults,
    pub tiers: BTreeMap<String, f64>,
    pub crates: BTreeMap<String, CrateThreshold>,
    pub pending: BTreeMap<String, CrateThreshold>,
}

#[derive(Debug, Clone)]
pub struct Defaults {
    pub tool: String,
    pub metrics: Vec<Metric>,
    pub fail_under: f64,
    pub report_format: String,
    pub trend_metric: Metric,
}

#[derive(Debug, Clone)]
pub struct CrateThreshold {
    pub tier: Option<String>,
    pub floor: f64,
}

pub fn load_config(path: &Path) -> Result<Config, Error> {
    let text = fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_config(&text, path)
}

fn parse_config(text: &str, path: &Path) -> Result<Config, Error> {
    let raw: RawConfig = toml::from_str(text).map_err(|source| Error::ConfigParse {
        path: path.to_path_buf(),
        source,
    })?;

    let metrics: Vec<Metric> = raw
        .defaults
        .metrics
        .iter()
        .map(|m| Metric::parse(m))
        .collect::<Result<_, _>>()?;
    if metrics.is_empty() {
        return Err(Error::ConfigInvalid(
            "defaults.metrics must list at least one metric".into(),
        ));
    }
    let trend_metric = Metric::parse(&raw.defaults.trend_metric)?;
    validate_floor(raw.defaults.fail_under, "defaults.fail_under")?;

    let crates = build_threshold_map(raw.crates)?;
    let pending = build_threshold_map(raw.pending)?;

    Ok(Config {
        defaults: Defaults {
            tool: raw.defaults.tool,
            metrics,
            fail_under: raw.defaults.fail_under,
            report_format: raw.defaults.report_format,
            trend_metric,
        },
        tiers: raw.tiers,
        crates,
        pending,
    })
}

fn build_threshold_map(
    raw: BTreeMap<String, RawCrate>,
) -> Result<BTreeMap<String, CrateThreshold>, Error> {
    raw.into_iter()
        .map(|(name, c)| {
            validate_floor(c.floor, &format!("crate '{name}' floor"))?;
            Ok((
                name,
                CrateThreshold {
                    tier: c.tier,
                    floor: c.floor,
                },
            ))
        })
        .collect()
}

fn validate_floor(floor: f64, label: &str) -> Result<(), Error> {
    if !(0.0..=100.0).contains(&floor) || floor.is_nan() {
        return Err(Error::ConfigInvalid(format!(
            "{label} = {floor} is not in 0..=100"
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RawConfig {
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    tiers: BTreeMap<String, f64>,
    #[serde(default)]
    crates: BTreeMap<String, RawCrate>,
    #[serde(default)]
    pending: BTreeMap<String, RawCrate>,
}

#[derive(Deserialize)]
struct RawDefaults {
    #[serde(default = "default_tool")]
    tool: String,
    #[serde(default = "default_metrics")]
    metrics: Vec<String>,
    #[serde(default = "default_fail_under")]
    fail_under: f64,
    #[serde(default = "default_report_format")]
    report_format: String,
    #[serde(default = "default_trend_metric")]
    trend_metric: String,
}

impl Default for RawDefaults {
    fn default() -> Self {
        Self {
            tool: default_tool(),
            metrics: default_metrics(),
            fail_under: default_fail_under(),
            report_format: default_report_format(),
            trend_metric: default_trend_metric(),
        }
    }
}

fn default_tool() -> String {
    "cargo-llvm-cov".to_string()
}
fn default_metrics() -> Vec<String> {
    vec!["region".into(), "line".into(), "function".into()]
}
fn default_fail_under() -> f64 {
    90.0
}
fn default_report_format() -> String {
    "json".to_string()
}
fn default_trend_metric() -> String {
    "line".to_string()
}

#[derive(Deserialize)]
struct RawCrate {
    tier: Option<String>,
    floor: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fake_path() -> PathBuf {
        PathBuf::from("test-input.toml")
    }

    #[test]
    fn empty_uses_defaults() {
        let cfg = parse_config("", &fake_path()).unwrap();
        assert_eq!(cfg.defaults.tool, "cargo-llvm-cov");
        assert_eq!(
            cfg.defaults.metrics,
            vec![Metric::Region, Metric::Line, Metric::Function]
        );
        assert_eq!(cfg.defaults.fail_under, 90.0);
        assert_eq!(cfg.defaults.trend_metric, Metric::Line);
        assert!(cfg.crates.is_empty());
        assert!(cfg.pending.is_empty());
    }

    #[test]
    fn round_trip_simple() {
        let text = r#"
[defaults]
tool = "cargo-llvm-cov"
metrics = ["line"]
fail_under = 90.0
trend_metric = "line"

[crates.pkg-tuf]
tier = "crypto"
floor = 95.0
"#;
        let cfg = parse_config(text, &fake_path()).unwrap();
        assert_eq!(cfg.defaults.metrics, vec![Metric::Line]);
        let t = cfg.crates.get("pkg-tuf").unwrap();
        assert_eq!(t.tier.as_deref(), Some("crypto"));
        assert_eq!(t.floor, 95.0);
    }

    #[test]
    fn rejects_unknown_metric() {
        let text = r#"
[defaults]
metrics = ["bytes"]
"#;
        let err = parse_config(text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
    }

    #[test]
    fn rejects_empty_metrics() {
        let text = r#"
[defaults]
metrics = []
"#;
        let err = parse_config(text, &fake_path()).unwrap_err();
        match err {
            Error::ConfigInvalid(m) => assert!(m.contains("at least one")),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_out_of_range_floor() {
        let text = r#"
[crates.bad]
floor = 150.0
"#;
        let err = parse_config(text, &fake_path()).unwrap_err();
        match err {
            Error::ConfigInvalid(m) => assert!(m.contains("not in 0..=100")),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_nan_floor() {
        let text = r#"
[crates.bad]
floor = nan
"#;
        let err = parse_config(text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)));
    }

    #[test]
    fn rejects_malformed_toml() {
        let err = parse_config("this is not toml = = =", &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }));
    }

    #[test]
    fn pending_crates_round_trip() {
        let text = r#"
[pending.compose-disk]
tier = "state"
floor = 90.0
"#;
        let cfg = parse_config(text, &fake_path()).unwrap();
        assert!(cfg.crates.is_empty());
        let p = cfg.pending.get("compose-disk").unwrap();
        assert_eq!(p.floor, 90.0);
    }

    #[test]
    fn parses_real_workspace_config() {
        let bytes = include_str!("../../config.toml");
        let cfg = parse_config(bytes, &PathBuf::from("../../config.toml")).unwrap();
        // Pick anchors that should not move: crypto/parsing crates whose
        // floors are nailed by the spec, plus a stable cli_glue probe.
        assert!(cfg.crates.contains_key("pkg-tuf"));
        assert!(cfg.crates.contains_key("pkg-format"));
        assert_eq!(cfg.crates.get("pkg-tuf").unwrap().floor, 95.0);
        assert_eq!(cfg.crates.get("pkg-lua").unwrap().floor, 85.0);
        // At least one entry exists in [pending.*]; specific entries move
        // as crates join workspace.members so don't pin a name here.
        assert!(!cfg.pending.is_empty());
    }
}
