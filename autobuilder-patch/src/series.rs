use std::path::Path;

use crate::{Error, PatchSeries};

pub fn parse_series(series_file: &Path) -> Result<PatchSeries, Error> {
    let content = std::fs::read_to_string(series_file).map_err(|source| Error::Read {
        path: series_file.to_path_buf(),
        source,
    })?;
    let mut series: PatchSeries = toml::from_str(&content).map_err(|source| Error::Parse {
        path: series_file.to_path_buf(),
        source,
    })?;
    if let Some(parent) = series_file.parent() {
        for entry in &mut series.patches {
            if entry.file.is_relative() {
                entry.file = parent.join(&entry.file);
            }
        }
    }
    Ok(series)
}
