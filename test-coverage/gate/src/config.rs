use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;
use crate::metric::Metric;

#[derive(Debug, Clone)]
pub struct Config {
    pub defaults: Defaults,
    pub crates: BTreeMap<String, CrateThreshold>,
}

#[derive(Debug, Clone)]
pub struct Defaults {
    pub metrics: Vec<Metric>,
    pub fail_under: f64,
}

#[derive(Debug, Clone)]
pub struct CrateThreshold {
    pub floor: f64,
}

pub fn load_config(path: &Path) -> Result<Config, Error> {
    let text = fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_config(&text, path)
}

pub fn parse_config(text: &str, path: &Path) -> Result<Config, Error> {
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
    Metric::parse(&raw.defaults.trend_metric)?;
    validate_floor(raw.defaults.fail_under, "defaults.fail_under")?;

    let crates = build_threshold_map(raw.crates)?;
    build_threshold_map(raw.pending)?;
    if crates.is_empty() {
        return Err(Error::ConfigInvalid(
            "no [crates.*] entries: the gate would pass vacuously".into(),
        ));
    }

    Ok(Config {
        defaults: Defaults {
            metrics,
            fail_under: raw.defaults.fail_under,
        },
        crates,
    })
}

fn build_threshold_map(
    raw: BTreeMap<String, RawCrate>,
) -> Result<BTreeMap<String, CrateThreshold>, Error> {
    raw.into_iter()
        .map(|(name, c)| {
            validate_floor(c.floor, &format!("crate '{name}' floor"))?;
            Ok((name, CrateThreshold { floor: c.floor }))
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

// tool, report_format, [tiers] and tier are informational: accepted so the
// committed config.toml parses under deny_unknown_fields, never enforced.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    #[allow(dead_code)]
    tiers: BTreeMap<String, f64>,
    #[serde(default)]
    crates: BTreeMap<String, RawCrate>,
    #[serde(default)]
    pending: BTreeMap<String, RawCrate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    #[serde(default)]
    #[allow(dead_code)]
    tool: Option<String>,
    #[serde(default = "default_metrics")]
    metrics: Vec<String>,
    #[serde(default = "default_fail_under")]
    fail_under: f64,
    #[serde(default)]
    #[allow(dead_code)]
    report_format: Option<String>,
    #[serde(default = "default_trend_metric")]
    trend_metric: String,
}

impl Default for RawDefaults {
    fn default() -> Self {
        Self {
            tool: None,
            metrics: default_metrics(),
            fail_under: default_fail_under(),
            report_format: None,
            trend_metric: default_trend_metric(),
        }
    }
}

fn default_metrics() -> Vec<String> {
    vec!["region".into(), "line".into(), "function".into()]
}
fn default_fail_under() -> f64 {
    90.0
}
fn default_trend_metric() -> String {
    "line".to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCrate {
    #[serde(default)]
    #[allow(dead_code)]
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

    const ONE_CRATE: &str = "[crates.foo]\nfloor = 90.0\n";

    #[test]
    fn defaults_apply_when_section_absent() {
        let cfg = parse_config(ONE_CRATE, &fake_path()).unwrap();
        assert_eq!(
            cfg.defaults.metrics,
            vec![Metric::Region, Metric::Line, Metric::Function]
        );
        assert_eq!(cfg.defaults.fail_under, 90.0);
    }

    #[test]
    fn rejects_empty_config() {
        let err = parse_config("", &fake_path()).unwrap_err();
        match err {
            Error::ConfigInvalid(m) => assert!(m.contains("no [crates.*]"), "{m}"),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_pending_only_config() {
        let text = "[pending.compose-disk]\nfloor = 90.0\n";
        let err = parse_config(text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
    }

    #[test]
    fn rejects_misspelled_section() {
        let text = "[crate.pkg-tuf]\nfloor = 95.0\n";
        let err = parse_config(text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_unknown_defaults_key() {
        let text = format!("[defaults]\nfail_unde = 50.0\n\n{ONE_CRATE}");
        let err = parse_config(&text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_unknown_crate_key() {
        let text = "[crates.foo]\nflor = 95.0\nfloor = 90.0\n";
        let err = parse_config(text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_unknown_trend_metric() {
        let text = format!("[defaults]\ntrend_metric = \"bytes\"\n\n{ONE_CRATE}");
        let err = parse_config(&text, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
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
    fn pending_crates_are_validated_but_not_enforced() {
        let text = format!("[pending.compose-disk]\ntier = \"state\"\nfloor = 90.0\n\n{ONE_CRATE}");
        let cfg = parse_config(&text, &fake_path()).unwrap();
        assert_eq!(cfg.crates.keys().collect::<Vec<_>>(), vec!["foo"]);

        let bad = format!("[pending.compose-disk]\nfloor = 150.0\n\n{ONE_CRATE}");
        let err = parse_config(&bad, &fake_path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
    }

    #[test]
    fn parses_real_workspace_config() {
        let bytes = include_str!("../../config.toml");
        let cfg = parse_config(bytes, &PathBuf::from("../../config.toml")).unwrap();
        assert!(cfg.crates.contains_key("pkg-tuf"));
        assert!(cfg.crates.contains_key("pkg-format"));
        assert!(cfg.crates.contains_key("pkg-lua"));
    }
}
