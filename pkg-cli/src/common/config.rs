//! `/etc/pkg.toml` -- system-wide client configuration.
//!
//! Top-level `confirm`, `[install] include_subpkgs` (extra subpackages added
//! to every bare-name and set-member install), `[license]` (the licenses
//! this machine accepts) and `[network]` (the proxy repositories are reached
//! through). A missing file is an empty config, the same lenient treatment
//! as `repos.d`.

use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Top-level `confirm` key: how much confirmation system-modifying
    /// operations need. Absent (or a missing file) means `Destructive`.
    pub confirm: super::confirm::Level,
    pub install: InstallConfig,
    pub license: LicenseConfig,
    pub history: HistoryConfig,
    pub network: NetworkConfig,
}

/// `[network]` -- the fallback proxy for when the environment names none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub proxy: Option<String>,
    pub no_proxy: Vec<String>,
}

/// `[history]` -- how far back `pkg rollback` can reach on this machine.
/// See docs/design/history.md, "Retention".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    pub keep_records: usize,
    pub keep_snapshots: usize,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        let d = pkg_state::Retention::default();
        Self {
            keep_records: d.keep_records,
            keep_snapshots: d.keep_snapshots,
        }
    }
}

impl HistoryConfig {
    pub fn retention(&self) -> pkg_state::Retention {
        pkg_state::Retention {
            keep_records: self.keep_records,
            keep_snapshots: self.keep_snapshots,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.keep_records == 0 || self.keep_snapshots == 0 {
            return Err("[history] keep_records and keep_snapshots must be at least 1".into());
        }
        if self.keep_snapshots > self.keep_records {
            return Err(format!(
                "[history] keep_snapshots ({}) exceeds keep_records ({}): a snapshot \
                 without its record cannot be reached",
                self.keep_snapshots, self.keep_records
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstallConfig {
    /// Subpkg selectors always added to a bare name's expansion. Each entry is
    /// a class (`man`, matching that subpkg and, bare, all its variants) or a
    /// class/variant (`lang/zh_CN`, matching only that variant).
    pub include_subpkgs: Vec<String>,
}

/// What to do about a package whose license cannot be identified -- an
/// expression using the SPDX `LicenseRef-` escape hatch, or one that does not
/// parse at all.
///
/// Defaults to `allow`, because an absent `[license]` table must mean the
/// behaviour this machine had before the table existed. Shipping no license
/// *text* is deliberately not an axis here: it is a packaging gap on the
/// producer side (87 of 500 rows on a live install today), not a statement
/// about what the operator is willing to accept, and a policy nobody could
/// switch on is not a policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Unknown {
    #[default]
    Allow,
    Deny,
}

/// `[license]` -- which licenses this machine accepts: case-insensitive SPDX
/// ids or globs over expression terms; a non-empty `allow` is an allowlist, and
/// `deny` always wins.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LicenseConfig {
    pub deny: Vec<String>,
    pub allow: Vec<String>,
    pub unknown: Unknown,
}

impl LicenseConfig {
    /// Has the operator said anything at all? An unconfigured policy permits
    /// everything, and a check against it must say so rather than report a
    /// clean run it never performed.
    pub fn is_empty(&self) -> bool {
        self.deny.is_empty() && self.allow.is_empty() && self.unknown == Unknown::Allow
    }

    /// May this term -- a license id or a `WITH` exception -- be accepted?
    pub fn permits(&self, term: &str) -> bool {
        if self.deny.iter().any(|p| term_matches(p, term)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|p| term_matches(p, term))
    }
}

/// Case-insensitive, glob or literal.
fn term_matches(pattern: &str, term: &str) -> bool {
    let (p, t) = (pattern.to_ascii_lowercase(), term.to_ascii_lowercase());
    if super::glob::is_pattern(&p) {
        super::glob::matches(&p, &t)
    } else {
        p == t
    }
}

pub const DEFAULT_CONFIG_PATH: &str = "/etc/pkg.toml";

pub fn load(path: &Path) -> Result<Config, String> {
    let config: Config = match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    config
        .history
        .validate()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(config)
}

/// Does an `include_subpkgs` selector cover subpkg `sub`? A bare class matches
/// the class and every one of its `class/<variant>` forms; a `class/variant`
/// selector matches only that exact variant.
pub fn selects(selector: &str, sub: &str) -> bool {
    if selector == sub {
        return true;
    }
    // Bare class selector (no slash) matches any variant of that class.
    !selector.contains('/') && sub.split('/').next() == Some(selector)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_retention_defaults_and_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg.toml");
        assert_eq!(load(&path).unwrap().history.retention(), pkg_state::Retention::default());
        std::fs::write(&path, "[history]\nkeep_records = 20\nkeep_snapshots = 5\n").unwrap();
        let r = load(&path).unwrap().history.retention();
        assert_eq!((r.keep_records, r.keep_snapshots), (20, 5));
        for bad in [
            "[history]\nkeep_records = 0\n",
            "[history]\nkeep_snapshots = 0\n",
            "[history]\nkeep_records = 5\nkeep_snapshots = 6\n",
            "[history]\nkeep = 5\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(load(&path).is_err(), "{bad}");
        }
    }

    #[test]
    fn bare_class_matches_class_and_variants() {
        assert!(selects("man", "man"));
        assert!(selects("lang", "lang/af"));
        assert!(selects("lang", "lang/zh_CN"));
        assert!(!selects("man", "manual"));
        assert!(!selects("lang", "doc"));
    }

    #[test]
    fn variant_selector_is_exact() {
        assert!(selects("lang/zh_CN", "lang/zh_CN"));
        assert!(!selects("lang/zh_CN", "lang/af"));
        assert!(!selects("lang/zh_CN", "lang"));
    }

    #[test]
    fn an_absent_license_table_permits_everything() {
        let c = Config::default();
        assert!(c.license.is_empty());
        assert!(c.license.permits("AGPL-3.0-only"));
        assert_eq!(c.license.unknown, Unknown::Allow);
    }

    #[test]
    fn deny_is_case_insensitive_and_globs() {
        let c = LicenseConfig {
            deny: vec!["agpl-3.0-only".into(), "LicenseRef-*".into()],
            ..Default::default()
        };
        assert!(!c.permits("AGPL-3.0-only"));
        assert!(!c.permits("LicenseRef-vendor"));
        assert!(c.permits("MIT"));
        assert!(!c.is_empty());
    }

    #[test]
    fn a_nonempty_allow_is_an_allowlist_and_deny_still_wins() {
        let c = LicenseConfig {
            deny: vec!["MIT".into()],
            allow: vec!["MIT".into(), "BSD-*".into()],
            ..Default::default()
        };
        assert!(!c.permits("MIT"));
        assert!(c.permits("BSD-3-Clause"));
        // Not named by the allowlist, so not permitted, though nothing denies it.
        assert!(!c.permits("Apache-2.0"));
    }

    #[test]
    fn unknown_is_its_own_axis() {
        let c = LicenseConfig { unknown: Unknown::Deny, ..Default::default() };
        assert!(!c.is_empty());
        // The unknown policy does not by itself deny any named term.
        assert!(c.permits("LicenseRef-vendor"));
    }

    #[test]
    fn parses_a_license_table() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pkg.toml");
        std::fs::write(
            &p,
            "[license]\ndeny = [\"AGPL-3.0-only\"]\nunknown = \"deny\"\n",
        )
        .unwrap();
        let c = load(&p).unwrap();
        assert_eq!(c.license.deny, ["AGPL-3.0-only"]);
        assert_eq!(c.license.unknown, Unknown::Deny);
    }

    #[test]
    fn missing_file_is_empty() {
        let c = load(Path::new("/nonexistent/pkg.toml")).unwrap();
        assert!(c.install.include_subpkgs.is_empty());
    }

    #[test]
    fn parses_include_subpkgs() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pkg.toml");
        std::fs::write(&p, "[install]\ninclude_subpkgs = [\"man\", \"lang/zh_CN\"]\n").unwrap();
        let c = load(&p).unwrap();
        assert_eq!(c.install.include_subpkgs, ["man", "lang/zh_CN"]);
    }

    #[test]
    fn confirm_defaults_to_destructive_when_absent() {
        use crate::common::confirm::Level;
        // Missing file.
        let c = load(Path::new("/nonexistent/pkg.toml")).unwrap();
        assert_eq!(c.confirm, Level::Destructive);
        // File present but no confirm key.
        let c: Config = toml::from_str("[install]\ninclude_subpkgs = []\n").unwrap();
        assert_eq!(c.confirm, Level::Destructive);
    }

    #[test]
    fn confirm_parses_each_level() {
        use crate::common::confirm::Level;
        for (s, want) in [
            ("none", Level::None),
            ("dangerous", Level::Dangerous),
            ("destructive", Level::Destructive),
            ("all", Level::All),
        ] {
            let c: Config = toml::from_str(&format!("confirm = \"{s}\"\n")).unwrap();
            assert_eq!(c.confirm, want, "confirm = {s:?}");
        }
    }

    #[test]
    fn confirm_rejects_bogus_level() {
        assert!(toml::from_str::<Config>("confirm = \"sometimes\"\n").is_err());
    }

    #[test]
    fn parses_a_network_table() {
        let c: Config =
            toml::from_str("[network]\nproxy = \"http://p:3128\"\nno_proxy = [\"lan\"]\n").unwrap();
        assert_eq!(c.network.proxy.as_deref(), Some("http://p:3128"));
        assert_eq!(c.network.no_proxy, ["lan"]);
        assert_eq!(Config::default().network, NetworkConfig::default());
        assert!(toml::from_str::<Config>("[network]\nproxies = \"x\"\n").is_err());
    }

    #[test]
    fn unknown_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pkg.toml");
        std::fs::write(&p, "[install]\nbogus = 1\n").unwrap();
        assert!(load(&p).is_err());
    }
}
