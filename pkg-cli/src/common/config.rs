//! `/etc/pkg.toml` -- system-wide client configuration.
//!
//! Two tables so far: `[install] include_subpkgs`, the extra subpackages
//! pulled in on top of a bare name's runtime content for every install (and,
//! once groups land, every group member), and `[license]`, the licenses this
//! machine accepts. A missing file is an empty config, the same lenient
//! treatment as `repos.d`.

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

/// `[license]` -- which licenses this machine accepts.
///
/// `deny` and `allow` hold SPDX ids, or `*`/`?` globs over them, and are
/// matched case-insensitively (SPDX ids are case-insensitive; their canonical
/// spelling is not something an operator should have to reproduce). A
/// non-empty `allow` switches to allowlist mode: a term must match it. `deny`
/// always wins over `allow`.
///
/// Both lists name *terms* -- license ids and `WITH` exceptions alike -- and
/// the decision is never a test over an expression's id list. See
/// `pkg_format::spdx::Expr::satisfying_set`: `Apache-2.0 OR MIT` with
/// Apache-2.0 denied is still installable under MIT.
///
/// Deliberately not here yet: prompting before accepting a license, and the
/// acceptance cache that goes with it. Those need a terminal and a decision
/// record, and land with the install-time gate rather than with a report.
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
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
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
    fn unknown_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pkg.toml");
        std::fs::write(&p, "[install]\nbogus = 1\n").unwrap();
        assert!(load(&p).is_err());
    }
}
