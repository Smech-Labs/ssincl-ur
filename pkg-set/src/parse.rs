use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDef {
    pub name: String,
    pub description: Option<String>,
    /// Kept unparsed so the published sets.json is a faithful copy of the registry.
    pub members: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetToml {
    set: SetSection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSection {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    members: Vec<String>,
}

/// Parse one registry-side `sets/<name>.toml` document.
pub fn parse_set_toml(doc: &str) -> Result<SetDef, Error> {
    let parsed: SetToml = toml::from_str(doc)?;
    let name = parsed.set.name;
    crate::model::check_set_name(&name)?;
    // Surface a bad member at registry load rather than at expand time.
    for raw in &parsed.set.members {
        crate::model::parse_member(raw, &name)?;
    }
    Ok(SetDef {
        name,
        description: parsed.set.description,
        members: parsed.set.members,
    })
}

/// One repo's `metadata/sets.json`; no built-ness gate (docs/design/repo.md).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetsJson {
    #[serde(default)]
    pub sets: BTreeMap<String, SetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub members: Vec<String>,
}

impl SetsJson {
    pub fn from_defs(defs: impl IntoIterator<Item = SetDef>) -> Self {
        let sets = defs
            .into_iter()
            .map(|d| {
                (
                    d.name,
                    SetEntry {
                        description: d.description,
                        members: d.members,
                    },
                )
            })
            .collect();
        Self { sets }
    }

    pub fn to_json(&self) -> Result<String, Error> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Members stay unchecked until expand, but a malformed set name fails the whole document.
    pub fn from_json(s: &str) -> Result<Self, Error> {
        let parsed: Self = serde_json::from_str(s)?;
        for name in parsed.sets.keys() {
            crate::model::check_set_name(name)?;
        }
        Ok(parsed)
    }
}
