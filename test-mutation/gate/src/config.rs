use std::path::Path;

use serde::Deserialize;

use crate::error::Error;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    #[serde(rename = "crate", default)]
    pub crates: Vec<CrateTarget>,
}

/// Other `[[crate]]` keys belong to the (unbuilt) CI driver and are ignored.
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
    schedule_from_str(path, &text)
}

pub(crate) fn schedule_from_str(path: &Path, text: &str) -> Result<Schedule, Error> {
    let schedule: Schedule = toml::from_str(text).map_err(|e| Error::ParseSchedule {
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
