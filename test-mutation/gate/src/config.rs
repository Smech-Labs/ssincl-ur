use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

/// Parsed `ci/schedule.toml` -- the per-crate gate contract.
#[derive(Debug, Deserialize)]
pub struct Schedule {
    #[serde(rename = "crate", default)]
    pub crates: Vec<CrateTarget>,
}

/// One `[[crate]]` entry in `ci/schedule.toml`.
///
/// Only fields the gate runner needs for verdict computation are
/// deserialized; `frequency`, `max_run_seconds`, `description`, and
/// `classification` are consumed by the CI driver, not by the gate
/// itself. `#[serde(deny_unknown_fields)]` would force the gate to
/// roll with every new field; we tolerate forward compatibility
/// instead.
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
    for c in &schedule.crates {
        if c.kill_rate_target > 100 {
            return Err(Error::InvalidTarget {
                name: c.id.clone(),
                value: c.kill_rate_target,
            });
        }
    }
    Ok(schedule)
}
