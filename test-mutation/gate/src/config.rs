use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

/// Parsed `ci/schedule.toml` -- the per-crate gate contract.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    #[serde(rename = "crate", default)]
    pub crates: Vec<CrateTarget>,
}

/// One `[[crate]]` entry in `ci/schedule.toml`.
///
/// Only fields the gate runner needs for verdict computation are
/// deserialized; `path`, `frequency`, `max_run_seconds`, `description`
/// and `classification` are left for a CI driver that does not exist
/// yet. Unknown fields are tolerated for forward compatibility.
#[derive(Debug, Deserialize)]
pub struct CrateTarget {
    pub id: String,
    pub kill_rate_target: u32,
}

impl Schedule {
    pub fn find(&self, id: &str) -> Option<&CrateTarget> {
        self.crates.iter().find(|c| c.id == id)
    }
}

pub fn load_schedule(path: &Path) -> Result<Schedule, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let schedule: Schedule = toml::from_str(&text).map_err(|e| Error::ParseSchedule {
        path: path.to_path_buf(),
        source: e,
    })?;
    if schedule.crates.is_empty() {
        return Err(Error::EmptySchedule {
            path: path.to_path_buf(),
        });
    }
    let mut seen = std::collections::BTreeSet::new();
    for c in &schedule.crates {
        if !seen.insert(c.id.as_str()) {
            return Err(Error::DuplicateCrate { name: c.id.clone() });
        }
        if c.kill_rate_target > 100 {
            return Err(Error::InvalidTarget {
                name: c.id.clone(),
                value: c.kill_rate_target,
            });
        }
    }
    Ok(schedule)
}
