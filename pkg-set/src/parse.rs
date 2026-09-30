use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// A single set definition as declared in a registry `sets/<name>.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDef {
    pub name: String,
    pub description: Option<String>,
    /// Raw member strings, verbatim (`"gcc"`, `"+rust-toolchain"`). Kept
    /// unparsed so the published sets.json is a faithful copy and nested
    /// refs stay expandable across the whole chain.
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
    if name.is_empty() {
        return Err(Error::EmptyName);
    }
    if name.starts_with('+') {
        return Err(Error::SigiledName(name));
    }
    // Validate each member classifies (empty / bad sigil surface here rather
    // than at expand time).
    for raw in &parsed.set.members {
        crate::model::parse_member(raw, &name)?;
    }
    Ok(SetDef {
        name,
        description: parsed.set.description,
        members: parsed.set.members,
    })
}

/// The published `metadata/sets.json` shape: one repo's set contributions.
/// A near-verbatim copy of that repo's registry definitions (no built-ness
/// gate). See docs/design/repo.md "sets.json".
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
    /// Build a repo's sets.json from its parsed set definitions.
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
        serde_json::to_string_pretty(self).map_err(|e| Error::Json(e.to_string()))
    }

    pub fn from_json(s: &str) -> Result<Self, Error> {
        serde_json::from_str(s).map_err(|e| Error::Json(e.to_string()))
    }
}
