use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path};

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

    // Recovery turns id().relative_path() into installed.join(...) and
    // then remove_dir_all / rename. A tampered or corrupt plan.toml with
    // name/subpkg/variant = ".." (or with a path separator, or absolute)
    // would let recovery delete or move directories outside installed/.
    // serde does not validate these (unlike pkg_format::parse), so the
    // recovery path -- which runs unattended at open() -- must fail
    // closed: name and variant are single safe segments; subpkg is a
    // safe multi-segment relative path (no "..", absolute, or empty
    // segment), matching what Transaction::add commits.
    fn validate(&self, path: &Path) -> Result<(), Error> {
        if !is_safe_component(&self.name) {
            return Err(invalid_data(
                path,
                "plan entry name is not a safe path component",
            ));
        }
        if !is_safe_subpkg(&self.subpkg) {
            return Err(invalid_data(
                path,
                "plan entry subpkg is not a safe path",
            ));
        }
        if let Some(v) = &self.variant {
            if !is_safe_component(v) {
                return Err(invalid_data(
                    path,
                    "plan entry variant is not a safe path component",
                ));
            }
        }
        Ok(())
    }
}

// Subpkg depth bound. A logical subpkg name is one or more
// `/`-separated segments today (`bin`, `lang/en`); pkg-format caps
// the on-disk walk at the same headroom. relative_path() pushes the
// raw subpkg string, so recovery must accept the same multi-segment
// shape Transaction::add committed -- a single-component check would
// brick State::open for any locale slice.
const MAX_SUBPKG_SEGMENTS: usize = 4;

// A subpkg is a non-empty relative path of safe segments: rejects
// "", ".", "..", absolute/rooted forms, empty (leading/trailing/
// doubled-slash) segments, and anything deeper than the cap.
fn is_safe_subpkg(s: &str) -> bool {
    let segments: Vec<&str> = s.split('/').collect();
    !segments.is_empty()
        && segments.len() <= MAX_SUBPKG_SEGMENTS
        && segments.iter().all(|seg| is_safe_component(seg))
}

// True only for a single normal path segment: rejects "", ".", "..",
// anything containing a separator, and absolute/rooted forms. The
// equality check against the original string also rejects a trailing
// slash (which Path::components would otherwise normalize away).
fn is_safe_component(s: &str) -> bool {
    let mut comps = Path::new(s).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(c)), None) => c == OsStr::new(s),
        _ => false,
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
    // atomic_write fsyncs the file, renames, and fsyncs the parent
    // (txn) dir, so a crash leaves either no plan.toml (recovery
    // discards the txn) or a complete one -- never a torn plan that
    // would error recovery at the next open.
    pub(crate) fn write_durably(&self, path: &Path) -> Result<(), Error> {
        let s = toml::to_string(self).expect("plan serialization is total");
        repo_layout::atomic_write(path, s.as_bytes()).map_err(|e| Error::io(path, e))
    }

    pub(crate) fn read(path: &Path) -> Result<Self, Error> {
        let bytes = fs::read(path).map_err(|e| Error::io(path, e))?;
        let s = std::str::from_utf8(&bytes).map_err(|_| invalid_data(path, "plan is not utf-8"))?;
        let plan: Plan =
            toml::from_str(s).map_err(|_| invalid_data(path, "plan is not valid toml"))?;
        for entry in plan.adds.iter().chain(plan.removes.iter()) {
            entry.validate(path)?;
        }
        Ok(plan)
    }
}

fn invalid_data(path: &Path, msg: &'static str) -> Error {
    Error::io(
        path,
        std::io::Error::new(std::io::ErrorKind::InvalidData, msg),
    )
}

pub(crate) fn write_applied_marker(txn_dir: &Path) -> Result<(), Error> {
    let path = txn_dir.join(APPLIED_MARKER);
    repo_layout::atomic_write(&path, b"").map_err(|e| Error::io(&path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_safe_component_accepts_single_segments_rejects_traversal() {
        for ok in ["glibc", "lib", "6.1.0-2", "a.b", "name-with-dash"] {
            assert!(is_safe_component(ok), "{ok:?} should be accepted");
        }
        for bad in ["", ".", "..", "a/b", "/abs", "a/", "../x", "."] {
            assert!(!is_safe_component(bad), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn read_rejects_plan_with_traversal_components() {
        let dir = tempfile::tempdir().unwrap();
        let plan_path = dir.path().join(PLAN_FILE);

        // name = ".." would make recovery remove_dir_all a directory
        // above installed/. Must fail closed.
        std::fs::write(&plan_path, "[[add]]\nname = \"..\"\nsubpkg = \"bin\"\n").unwrap();
        let err = Plan::read(&plan_path)
            .err()
            .expect("traversal name must reject");
        assert!(
            format!("{err:?}").contains("safe path component"),
            "{err:?}"
        );

        // A subpkg carrying a separator is equally unsafe.
        std::fs::write(
            &plan_path,
            "[[remove]]\nname = \"glibc\"\nsubpkg = \"../../etc\"\n",
        )
        .unwrap();
        assert!(
            Plan::read(&plan_path).is_err(),
            "separator subpkg must reject"
        );

        // An unsafe variant on an otherwise-valid entry.
        std::fs::write(
            &plan_path,
            "[[add]]\nname = \"kernel\"\nsubpkg = \"bin\"\nvariant = \"..\"\n",
        )
        .unwrap();
        assert!(
            Plan::read(&plan_path).is_err(),
            "traversal variant must reject"
        );
    }

    #[test]
    fn read_accepts_well_formed_plan() {
        let dir = tempfile::tempdir().unwrap();
        let plan_path = dir.path().join(PLAN_FILE);
        std::fs::write(
            &plan_path,
            "[[add]]\nname = \"glibc\"\nsubpkg = \"bin\"\n\
             [[remove]]\nname = \"kernel\"\nsubpkg = \"bin\"\nvariant = \"6.1.0-2\"\n",
        )
        .unwrap();
        let plan = Plan::read(&plan_path).expect("well-formed plan loads");
        assert_eq!(plan.adds.len(), 1);
        assert_eq!(plan.removes.len(), 1);
    }
}
