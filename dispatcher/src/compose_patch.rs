//! A closure compose's package patch: removals from and appends to the
//! descriptor's `[packages]` lists, nothing else. See
//! docs/design/image-store.md, "A package patch".

use serde::Deserialize;

pub const MAX_PATCH_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    #[serde(default)]
    packages: Packages,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packages {
    #[serde(default)]
    remove: Lists,
    #[serde(default)]
    append: Lists,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lists {
    #[serde(default)]
    needed: Vec<String>,
    #[serde(default)]
    excluded: Vec<String>,
}

impl Lists {
    fn get(&self, key: &str) -> &[String] {
        if key == "needed" { &self.needed } else { &self.excluded }
    }
}

const KEYS: [&str; 2] = ["needed", "excluded"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagePatch {
    remove: Lists,
    append: Lists,
}

impl PackagePatch {
    /// `None` for a patch that changes nothing (blank, or only comments and
    /// empty lists), so it is never recorded as one.
    pub fn parse(text: &str) -> Result<Option<PackagePatch>, String> {
        if text.len() > MAX_PATCH_BYTES {
            return Err(format!("patch is {} bytes; the limit is {MAX_PATCH_BYTES}", text.len()));
        }
        let doc: Doc = toml::from_str(text).map_err(|e| format!("patch: {}", e.message()))?;
        let Packages { remove, append } = doc.packages;
        let mut problems = Vec::new();
        for (verb, lists) in [("remove", &remove), ("append", &append)] {
            for key in KEYS {
                let mut seen = std::collections::BTreeSet::new();
                for name in lists.get(key) {
                    if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        problems.push(format!("packages.{verb}.{key}: {name:?} is not a package name"));
                    } else if !seen.insert(name) {
                        problems.push(format!("packages.{verb}.{key}: {name} is listed twice"));
                    }
                }
            }
        }
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        let empty = KEYS.iter().all(|k| remove.get(k).is_empty() && append.get(k).is_empty());
        Ok((!empty).then_some(PackagePatch { remove, append }))
    }

    /// Remove, then append, in the descriptor's `[packages]`. Every
    /// problem is reported at once, and `doc` is left as it was on error.
    pub fn apply(&self, doc: &mut toml::Table) -> Result<(), String> {
        let mut packages = match doc.get("packages") {
            None => toml::Table::new(),
            Some(toml::Value::Table(t)) => t.clone(),
            Some(_) => return Err("[packages] is not a table".to_string()),
        };
        let mut problems = Vec::new();
        for key in KEYS {
            let (rm, add) = (self.remove.get(key), self.append.get(key));
            if rm.is_empty() && add.is_empty() {
                continue;
            }
            let mut list = match packages.get(key) {
                None => Vec::new(),
                Some(toml::Value::Array(a)) => a.clone(),
                Some(_) => {
                    problems.push(format!("[packages].{key} is not an array"));
                    continue;
                }
            };
            for name in rm {
                match list.iter().position(|v| v.as_str() == Some(name)) {
                    Some(i) => {
                        list.remove(i);
                    }
                    None => problems.push(format!(
                        "packages.remove.{key}: {name} is not in [packages].{key}"
                    )),
                }
            }
            for name in add {
                if list.iter().any(|v| v.as_str() == Some(name)) {
                    problems.push(format!(
                        "packages.append.{key}: {name} is already in [packages].{key}"
                    ));
                } else {
                    list.push(toml::Value::String(name.clone()));
                }
            }
            packages.insert(key.to_string(), toml::Value::Array(list));
        }
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        doc.insert("packages".to_string(), toml::Value::Table(packages));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> toml::Table {
        toml::from_str(
            "[composition]\nname = \"live-usb\"\n[packages]\n\
             needed = [\"+gnome-desktop\", \"gnome-software\", \"kernel\"]\n",
        )
        .unwrap()
    }

    fn list(doc: &toml::Table, key: &str) -> Vec<String> {
        doc["packages"][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn removals_apply_before_appends() {
        let p = PackagePatch::parse(
            "[packages.remove]\nneeded = [\"gnome-software\"]\n\
             [packages.append]\nneeded = [\"gnome-weather\", \"+gnome-games\"]\n\
             excluded = [\"gnome-tour\"]\n",
        )
        .unwrap()
        .unwrap();
        let mut doc = descriptor();
        p.apply(&mut doc).unwrap();
        assert_eq!(list(&doc, "needed"), ["+gnome-desktop", "kernel", "gnome-weather", "+gnome-games"]);
        assert_eq!(list(&doc, "excluded"), ["gnome-tour"]);
        assert_eq!(doc["composition"]["name"].as_str(), Some("live-usb"));
    }

    #[test]
    fn a_patch_that_changes_nothing_is_no_patch() {
        for text in ["", "  \n# just a note\n", "[packages.append]\nneeded = []\n"] {
            assert_eq!(PackagePatch::parse(text).unwrap(), None, "{text:?}");
        }
    }

    #[test]
    fn only_the_four_lists_are_accepted() {
        for text in [
            "[[repos]]\nname = \"evil\"\nurl = \"https://x/\"\n",
            "[packages]\nneeded = [\"x\"]\n",
            "[packages.append]\nrepos = [\"x\"]\n",
            "[packages.replace]\nneeded = [\"x\"]\n",
            "[seed]\npath = \"/etc\"\n",
        ] {
            assert!(PackagePatch::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn names_are_single_tokens_listed_once() {
        let e = PackagePatch::parse("[packages.append]\nneeded = [\"a b\", \"\", \"c\", \"c\"]\n").unwrap_err();
        assert!(e.contains("\"a b\" is not a package name"), "{e}");
        assert!(e.contains("\"\" is not a package name"), "{e}");
        assert!(e.contains("c is listed twice"), "{e}");
    }

    #[test]
    fn an_oversized_patch_is_refused_before_parsing() {
        let e = PackagePatch::parse(&"#".repeat(MAX_PATCH_BYTES + 1)).unwrap_err();
        assert!(e.contains("the limit is"), "{e}");
    }

    #[test]
    fn a_removal_must_match_literally_and_an_append_must_be_new() {
        let p = PackagePatch::parse(
            "[packages.remove]\nneeded = [\"gnome-shell\"]\nexcluded = [\"x\"]\n\
             [packages.append]\nneeded = [\"kernel\"]\n",
        )
        .unwrap()
        .unwrap();
        let mut doc = descriptor();
        let before = doc.clone();
        let e = p.apply(&mut doc).unwrap_err();
        assert!(e.contains("gnome-shell is not in [packages].needed"), "{e}");
        assert!(e.contains("x is not in [packages].excluded"), "{e}");
        assert!(e.contains("kernel is already in [packages].needed"), "{e}");
        assert_eq!(doc, before);
    }

    #[test]
    fn a_descriptor_without_packages_takes_appends() {
        let p = PackagePatch::parse("[packages.append]\nneeded = [\"htop\"]\n").unwrap().unwrap();
        let mut doc: toml::Table = toml::from_str("[composition]\nname = \"x\"\n").unwrap();
        p.apply(&mut doc).unwrap();
        assert_eq!(list(&doc, "needed"), ["htop"]);
        assert!(doc["packages"].get("excluded").is_none());
    }

    #[test]
    fn a_malformed_descriptor_list_is_reported() {
        let p = PackagePatch::parse("[packages.append]\nneeded = [\"htop\"]\n").unwrap().unwrap();
        let mut doc: toml::Table = toml::from_str("packages = 3\n").unwrap();
        assert!(p.apply(&mut doc).unwrap_err().contains("not a table"));
        let mut doc: toml::Table = toml::from_str("[packages]\nneeded = \"htop\"\n").unwrap();
        assert!(p.apply(&mut doc).unwrap_err().contains("not an array"));
    }
}
