//! `/etc/pkg.toml` -- system-wide client configuration.
//!
//! Currently one table: `[install] include_subpkgs`, the extra subpackages
//! pulled in on top of a bare name's runtime content for every install (and,
//! once groups land, every group member). A missing file is an empty config,
//! the same lenient treatment as `repos.d`.

use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Top-level `confirm` key: how much confirmation system-modifying
    /// operations need. Absent (or a missing file) means `Destructive`.
    pub confirm: super::confirm::Level,
    pub install: InstallConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstallConfig {
    /// Subpkg selectors always added to a bare name's expansion. Each entry is
    /// a class (`man`, matching that subpkg and, bare, all its variants) or a
    /// class/variant (`lang/zh_CN`, matching only that variant).
    pub include_subpkgs: Vec<String>,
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
    fn missing_file_is_empty() {
        let c = load(Path::new("/nonexistent/pkg.toml")).unwrap();
        assert!(c.install.include_subpkgs.is_empty());
    }

    #[test]
    fn parses_include_subpkgs() {
        let dir = std::env::temp_dir().join(format!("pkgcfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pkg.toml");
        std::fs::write(&p, "[install]\ninclude_subpkgs = [\"man\", \"lang/zh_CN\"]\n").unwrap();
        let c = load(&p).unwrap();
        assert_eq!(c.install.include_subpkgs, ["man", "lang/zh_CN"]);
        let _ = std::fs::remove_dir_all(&dir);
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
        let dir = std::env::temp_dir().join(format!("pkgcfg-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pkg.toml");
        std::fs::write(&p, "[install]\nbogus = 1\n").unwrap();
        assert!(load(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
