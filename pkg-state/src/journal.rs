use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Error, PackageId};

pub(crate) const PLAN_FILE: &str = "plan.toml";
pub(crate) const APPLIED_MARKER: &str = "applied";

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Plan {
    #[serde(default, rename = "add")]
    pub adds: Vec<PlanEntry>,
    #[serde(default, rename = "remove")]
    pub removes: Vec<PlanEntry>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PlanEntry {
    pub name: String,
    pub subpkg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl PlanEntry {
    pub(crate) fn id(&self) -> PackageId {
        match &self.variant {
            Some(v) => PackageId::with_variant(&self.name, &self.subpkg, v),
            None => PackageId::new(&self.name, &self.subpkg),
        }
    }
}

impl From<&PackageId> for PlanEntry {
    fn from(id: &PackageId) -> Self {
        Self {
            name: id.name.clone(),
            subpkg: id.subpkg.clone(),
            variant: id.variant.clone(),
        }
    }
}

impl Plan {
    pub(crate) fn write_durably(&self, path: &Path) -> Result<(), Error> {
        let s = toml::to_string(self).expect("plan serialization is total");
        let mut f = File::create(path).map_err(|e| Error::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        f.write_all(s.as_bytes()).map_err(|e| Error::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        f.sync_all().map_err(|e| Error::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Ok(())
    }

    pub(crate) fn read(path: &Path) -> Result<Self, Error> {
        let bytes = fs::read(path).map_err(|e| Error::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let s = std::str::from_utf8(&bytes).map_err(|_| Error::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "plan is not utf-8"),
        })?;
        toml::from_str(s).map_err(|_| Error::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "plan is not valid toml"),
        })
    }
}

pub(crate) fn write_applied_marker(txn_dir: &Path) -> Result<(), Error> {
    let path = txn_dir.join(APPLIED_MARKER);
    let mut f = File::create(&path).map_err(|e| Error::Io {
        path: path.clone(),
        source: e,
    })?;
    f.sync_all().map_err(|e| Error::Io {
        path: path.clone(),
        source: e,
    })?;
    Ok(())
}
