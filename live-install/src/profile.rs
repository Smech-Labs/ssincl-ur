//! The closed list of things this medium can install.
//!
//! A profile is a whole `composition.toml` shipped beside the index, not a
//! branch inside one. Nothing about the composition schema changes, and a new
//! profile is a new file in this package.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Resolved against the index's own directory.
    pub composition: PathBuf,
    #[serde(default)]
    pub default: bool,
}

#[derive(Debug, Deserialize)]
struct Index {
    #[serde(default, rename = "profile")]
    profiles: Vec<Profile>,
}

/// Where the package puts the index. Overridable for tests and for running
/// out of a build tree.
pub const DEFAULT_DIR: &str = "/usr/share/live-install";

/// Read `profiles.toml` from `dir` and resolve each composition path against
/// it.
///
/// Every rule here is a refusal rather than a repair: a malformed index is a
/// packaging error, and the installer that ships with one should say so
/// rather than offer a subset of what its author meant.
pub fn profiles(dir: &Path) -> Result<Vec<Profile>, Error> {
    let path = dir.join("profiles.toml");
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    let index: Index =
        toml::from_str(&text).map_err(|e| Error::Profile(format!("{}: {e}", path.display())))?;
    let mut out = index.profiles;
    if out.is_empty() {
        return Err(Error::Profile(format!("{}: no profiles", path.display())));
    }
    for p in &mut out {
        p.composition = dir.join(&p.composition);
        if !p.composition.is_file() {
            return Err(Error::Profile(format!(
                "profile {:?} names {}, which does not exist",
                p.id,
                p.composition.display()
            )));
        }
    }
    let mut ids: Vec<&str> = out.iter().map(|p| p.id.as_str()).collect();
    ids.sort_unstable();
    let before = ids.len();
    ids.dedup();
    if ids.len() != before {
        return Err(Error::Profile("duplicate profile id".into()));
    }
    match out.iter().filter(|p| p.default).count() {
        1 => Ok(out),
        n => Err(Error::Profile(format!(
            "exactly one profile must be default, found {n}"
        ))),
    }
}

/// The preselected row.
pub fn default_of(profiles: &[Profile]) -> Option<&Profile> {
    profiles.iter().find(|p| p.default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(body: &str, compositions: &[&str]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("profiles.toml"), body).unwrap();
        for c in compositions {
            std::fs::write(d.path().join(c), "[composition]\n").unwrap();
        }
        d
    }

    const TWO: &str = r#"
[[profile]]
id = "desktop"
name = "Desktop"
description = "The GNOME desktop this medium is running."
composition = "desktop.toml"
default = true

[[profile]]
id = "server"
name = "Server"
description = "No desktop."
composition = "server.toml"
"#;

    #[test]
    fn an_index_resolves_its_compositions_against_its_own_directory() {
        let d = fixture(TWO, &["desktop.toml", "server.toml"]);
        let p = profiles(d.path()).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].composition, d.path().join("desktop.toml"));
        assert_eq!(default_of(&p).unwrap().id, "desktop");
    }

    /// The failure this catches is a recipe that renamed a descriptor and not
    /// the index, which otherwise surfaces as a profile that cannot install.
    #[test]
    fn a_named_composition_that_is_missing_is_an_error() {
        let d = fixture(TWO, &["desktop.toml"]);
        let e = profiles(d.path()).unwrap_err().to_string();
        assert!(e.contains("server.toml"), "{e}");
    }

    #[test]
    fn exactly_one_default_is_required() {
        let none = TWO.replace("default = true\n", "");
        let d = fixture(&none, &["desktop.toml", "server.toml"]);
        assert!(
            profiles(d.path())
                .unwrap_err()
                .to_string()
                .contains("found 0")
        );

        let two = TWO.replace(
            "composition = \"server.toml\"",
            "composition = \"server.toml\"\ndefault = true",
        );
        let d = fixture(&two, &["desktop.toml", "server.toml"]);
        assert!(
            profiles(d.path())
                .unwrap_err()
                .to_string()
                .contains("found 2")
        );
    }

    #[test]
    fn duplicate_ids_are_refused() {
        let dup = TWO.replace("id = \"server\"", "id = \"desktop\"");
        let d = fixture(&dup, &["desktop.toml", "server.toml"]);
        assert!(
            profiles(d.path())
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn an_empty_index_is_refused() {
        let d = fixture("", &[]);
        assert!(
            profiles(d.path())
                .unwrap_err()
                .to_string()
                .contains("no profiles")
        );
    }
}
