//! `data/upstream-resolver.toml` -- a handful of per-deployment knobs.
//!
//! All optional: the resolver runs on defaults with no config file at
//! all. Kept TOML-only (no env overrides) for the same traceability
//! reason as the rest of the workspace.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    /// Overall deadline for every probe / keyserver request, seconds.
    pub http_timeout_secs: u64,
    /// Cap on a sibling checksum file (`.sha256` / `SHA256SUMS`).
    pub max_sidecar_bytes: u64,
    /// Cap on a fetched armored public key.
    pub max_key_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            http_timeout_secs: 20,
            max_sidecar_bytes: 1 << 20,
            max_key_bytes: 4 << 20,
        }
    }
}

impl Config {
    /// Read the config from `path`. A missing file is NOT an error --
    /// callers use [`Config::read_or_default`] for that. This variant
    /// surfaces a malformed file.
    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&text).map_err(|source| Error::TomlParse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read the config if present, else fall back to defaults. A
    /// malformed file still surfaces as an error (a typo should not
    /// silently degrade to defaults).
    pub fn read_or_default(path: &Path) -> Result<Self, Error> {
        if path.exists() {
            Config::read(path)
        } else {
            Ok(Config::default())
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.http_timeout_secs == 0 {
            return Err(Error::ConfigInvalid {
                field: "http_timeout_secs",
                reason: "must be >= 1".into(),
            });
        }
        if self.max_sidecar_bytes == 0 {
            return Err(Error::ConfigInvalid {
                field: "max_sidecar_bytes",
                reason: "must be >= 1".into(),
            });
        }
        if self.max_key_bytes == 0 {
            return Err(Error::ConfigInvalid {
                field: "max_key_bytes",
                reason: "must be >= 1".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_validates() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn read_or_default_missing_file_is_default() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("nope.toml");
        assert_eq!(Config::read_or_default(&p).unwrap(), Config::default());
    }

    #[test]
    fn read_or_default_present_file_is_read_not_defaulted() {
        // A present file must be parsed; replacing the body with
        // Ok(Default::default()) would silently ignore the override.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("upstream-resolver.toml");
        std::fs::write(&p, "http_timeout_secs = 7\n").unwrap();
        let cfg = Config::read_or_default(&p).unwrap();
        assert_eq!(cfg.http_timeout_secs, 7);
        assert_ne!(cfg, Config::default());
    }

    #[test]
    fn read_parses_partial_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("upstream-resolver.toml");
        std::fs::write(&p, "http_timeout_secs = 5\n").unwrap();
        let cfg = Config::read(&p).unwrap();
        assert_eq!(cfg.http_timeout_secs, 5);
        // Unset fields keep their defaults via serde(default).
        assert_eq!(cfg.max_key_bytes, Config::default().max_key_bytes);
    }

    #[test]
    fn malformed_toml_surfaces_path() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("bad.toml");
        std::fs::write(&p, "this = [ not valid").unwrap();
        match Config::read(&p).unwrap_err() {
            Error::TomlParse { path, .. } => assert_eq!(path, p),
            other => panic!("expected TomlParse, got {other:?}"),
        }
    }

    #[test]
    fn zero_timeout_rejected() {
        let cfg = Config {
            http_timeout_secs: 0,
            ..Config::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_byte_caps_rejected_by_name() {
        for (cfg, field) in [
            (
                Config {
                    max_sidecar_bytes: 0,
                    ..Config::default()
                },
                "max_sidecar_bytes",
            ),
            (
                Config {
                    max_key_bytes: 0,
                    ..Config::default()
                },
                "max_key_bytes",
            ),
        ] {
            match cfg.validate().unwrap_err() {
                Error::ConfigInvalid { field: f, .. } => assert_eq!(f, field),
                other => panic!("expected ConfigInvalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn read_rejects_an_invalid_value_and_a_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("upstream-resolver.toml");
        std::fs::write(&p, "max_key_bytes = 0\n").unwrap();
        assert!(matches!(
            Config::read(&p).unwrap_err(),
            Error::ConfigInvalid { field: "max_key_bytes", .. }
        ));
        assert!(Config::read(&tmp.path().join("nope.toml")).is_err());
    }

    #[test]
    fn round_trips_through_toml() {
        let cfg = Config::default();
        let s = toml::to_string(&cfg).unwrap();
        let back: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg, back);
    }
}
