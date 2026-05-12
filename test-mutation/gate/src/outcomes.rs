use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

/// Aggregated outcome counts for one crate.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub caught: u32,
    pub missed: u32,
    pub unviable: u32,
    pub timeout: u32,
}

impl Counts {
    /// Denominator excludes Unviable and Timeout (tooling artefacts).
    pub fn scored(&self) -> u32 {
        self.caught + self.missed
    }

    /// Returns `None` when no mutants contributed to the denominator
    /// (i.e., the run yielded only Unviable/Timeout/no mutants at all).
    pub fn kill_rate(&self) -> Option<f64> {
        let denom = self.scored();
        if denom == 0 {
            None
        } else {
            Some(self.caught as f64 / denom as f64 * 100.0)
        }
    }
}

/// Per-crate outcome aggregates, keyed by package id.
#[derive(Debug, Default)]
pub struct Outcomes {
    pub by_package: BTreeMap<String, Counts>,
}

impl Outcomes {
    pub fn get(&self, id: &str) -> Option<&Counts> {
        self.by_package.get(id)
    }
}

/// Minimal slice of cargo-mutants `outcomes.json` -- only the fields
/// the gate cares about. The full schema has scenarios, durations,
/// argv arrays, diff paths, etc.; ignoring them keeps the gate
/// resilient to additions in future cargo-mutants releases.
#[derive(Debug, Deserialize)]
struct Root {
    outcomes: Vec<Outcome>,
}

#[derive(Debug, Deserialize)]
struct Outcome {
    scenario: Scenario,
    summary: Summary,
}

/// `scenario` is either the string `"Baseline"` or an object
/// `{ "Mutant": { "package": ..., ... } }`. Untagged enum picks the
/// right shape per element; the `Tag` arm exists so serde accepts
/// the `"Baseline"` variant without erroring.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Scenario {
    #[allow(dead_code)]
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

/// `summary` is either the bare string `"Success" | "CaughtMutant" |
/// "MissedMutant" | "Unviable" | "Timeout"` or an object like
/// `{ "Failure": <int> }`. We only need to bucket the bare-string
/// variants for Mutant scenarios; everything else is ignored.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Summary {
    Tag(String),
    #[allow(dead_code)]
    Tagged(serde_json::Value),
}

pub fn parse_outcomes(path: &Path) -> Result<Outcomes, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let root: Root = serde_json::from_str(&text).map_err(|e| Error::ParseOutcomes {
        path: path.to_path_buf(),
        source: e,
    })?;

    let mut by_package: BTreeMap<String, Counts> = BTreeMap::new();
    for outcome in root.outcomes {
        let Scenario::Mutant { mutant } = outcome.scenario else {
            continue;
        };
        let Summary::Tag(tag) = outcome.summary else {
            continue;
        };
        let counts = by_package.entry(mutant.package).or_default();
        match tag.as_str() {
            "CaughtMutant" => counts.caught += 1,
            "MissedMutant" => counts.missed += 1,
            "Unviable" => counts.unviable += 1,
            "Timeout" => counts.timeout += 1,
            _ => {}
        }
    }
    Ok(Outcomes { by_package })
}
