use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub caught: u32,
    pub missed: u32,
    pub unviable: u32,
    pub timeout: u32,
}

impl Counts {
    /// Unviable is excluded; a Timeout is a hung suite and counts as missed.
    pub fn scored(&self) -> u32 {
        self.caught + self.missed + self.timeout
    }

    /// `None` when the run yielded only Unviable mutants or none at all.
    pub fn kill_rate(&self) -> Option<f64> {
        let denom = self.scored();
        if denom == 0 {
            None
        } else {
            Some(self.caught as f64 / denom as f64 * 100.0)
        }
    }
}

#[derive(Debug, Default)]
pub struct Outcomes {
    pub by_package: BTreeMap<String, Counts>,
}

impl Outcomes {
    pub fn get(&self, id: &str) -> Option<&Counts> {
        self.by_package.get(id)
    }
}

/// Only the fields the gate needs; the rest of the cargo-mutants schema
/// is ignored so additive releases do not break the gate.
#[derive(Debug, Deserialize)]
struct Root {
    outcomes: Vec<Outcome>,
}

#[derive(Debug, Deserialize)]
struct Outcome {
    scenario: Scenario,
    summary: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Scenario {
    Tag(String),
    Mutant {
        #[serde(rename = "Mutant")]
        mutant: MutantScenario,
    },
}

#[derive(Debug, Deserialize)]
struct MutantScenario {
    package: String,
}

pub fn parse_outcomes(path: &Path) -> Result<Outcomes, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    outcomes_from_str(path, &text)
}

pub(crate) fn outcomes_from_str(path: &Path, text: &str) -> Result<Outcomes, Error> {
    let root: Root = serde_json::from_str(text).map_err(|e| Error::ParseOutcomes {
        path: path.to_path_buf(),
        source: e,
    })?;
    let schema = |detail: String| Error::OutcomesSchema {
        path: path.to_path_buf(),
        detail,
    };

    let mut by_package: BTreeMap<String, Counts> = BTreeMap::new();
    for outcome in root.outcomes {
        let package = match outcome.scenario {
            Scenario::Mutant { mutant } => mutant.package,
            Scenario::Tag(tag) if tag == "Baseline" => continue,
            Scenario::Tag(tag) => return Err(schema(format!("unknown scenario {tag:?}"))),
        };
        let counts = by_package.entry(package).or_default();
        let slot = match outcome.summary.as_str() {
            Some("CaughtMutant") => &mut counts.caught,
            Some("MissedMutant") => &mut counts.missed,
            Some("Unviable") => &mut counts.unviable,
            Some("Timeout") => &mut counts.timeout,
            _ => {
                return Err(schema(format!(
                    "unknown mutant summary {}",
                    outcome.summary
                )));
            }
        };
        *slot += 1;
    }
    Ok(Outcomes { by_package })
}
