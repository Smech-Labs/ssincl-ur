use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::{Error, MANIFEST_FILE, PackageId};

pub(crate) const PLAN_FILE: &str = "plan.toml";
pub(crate) const APPLIED_MARKER: &str = "applied";

// deny_unknown_fields: a plan from a later layout must stop recovery, not
// be half-replayed as the subset this pkg understands.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    #[serde(default, rename = "add")]
    pub adds: Vec<PlanEntry>,
    #[serde(default, rename = "remove")]
    pub removes: Vec<PlanEntry>,
    /// Set when the transaction replaces `roots.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roots: Option<RootsPlan>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RootsPlan {
    /// Whether a `roots.toml` existed to back up. Without one, rolling
    /// back means removing whatever the commit put there.
    pub existed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    // closed.
    fn validate(&self, path: &Path) -> Result<(), Error> {
        check_id(&self.id()).map_err(|why| invalid_data(path, why.to_string()))
    }
}

// The one predicate for "this id is safe to compose into a path under
// installed/". Recovery reads plans through it and Transaction refuses
// to commit anything it rejects, because a plan pkg-state can write but
// not read back bricks State::open permanently: recovery runs on every
// open and is the only thing that clears the orphan txn.
pub(crate) fn check_id(id: &PackageId) -> Result<(), &'static str> {
    if !is_safe_component(&id.name) {
        return Err("package name is not a safe path component");
    }
    if !is_safe_subpkg(&id.subpkg) {
        return Err("subpkg is not a safe path");
    }
    match &id.variant {
        Some(v) if !is_safe_component(v) => Err("variant is not a safe path component"),
        _ => Ok(()),
    }
}

// pkg_format::check_subpkg's own sanity cap. Mirrored rather than
// invented so the reader accepts every subpkg a published manifest can
// carry; it also bounds the depth relative_path() can reach.
const MAX_SUBPKG_BYTES: usize = 256;

// A subpkg is a non-empty relative path of safe segments: rejects
// "", ".", "..", absolute/rooted forms and empty (leading/trailing/
// doubled-slash) segments. Segment count is deliberately uncapped --
// pkg_format::check_subpkg caps bytes, not segments.
fn is_safe_subpkg(s: &str) -> bool {
    s.len() <= MAX_SUBPKG_BYTES && s.split('/').all(is_safe_component)
}

// True only for a single normal path segment: rejects "", ".", "..",
// anything containing a separator, and absolute/rooted forms. The
// equality check against the original string also rejects a trailing
// slash (which Path::components would otherwise normalize away).
//
// "manifest.toml" is rejected too. The store keeps a package's manifest
// under that name at every level, so a subpkg ending in that segment
// wants a directory exactly where an enclosing package's manifest file
// sits: the add's rename fails with EISDIR, its rollback's remove_file
// fails the same way, and State::open replays that rollback on every
// open -- the store never opens again. pkg-format has no reason to
// care about the name; this is pkg-state's own layout.
fn is_safe_component(s: &str) -> bool {
    if s == MANIFEST_FILE {
        return false;
    }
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
        Self::parse(path, &bytes)
    }

    pub(crate) fn parse(path: &Path, bytes: &[u8]) -> Result<Self, Error> {
        let s = std::str::from_utf8(bytes)
            .map_err(|e| invalid_data(path, format!("plan is not utf-8: {e}")))?;
        let plan: Plan = toml::from_str(s)
            .map_err(|e| invalid_data(path, format!("plan is not valid toml: {e}")))?;
        for entry in plan.adds.iter().chain(plan.removes.iter()) {
            entry.validate(path)?;
        }
        Ok(plan)
    }
}

fn invalid_data(path: &Path, msg: String) -> Error {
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

    // check_id is all that keeps recovery's remove_file/rename inside
    // installed/, so whatever it accepts must compose to a path that stays
    // there and never lands on a manifest file.
    fn path_ish() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        prop_oneof![
            "[a./]{0,10}",
            "(manifest\\.toml|\\.\\.|\\.|a|/){0,4}",
            any::<String>(),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]
        #[test]
        fn an_accepted_id_stays_under_installed(
            name in path_ish(),
            subpkg in path_ish(),
            variant in proptest::option::of(path_ish()),
        ) {
            let id = PackageId { name, subpkg, variant };
            if check_id(&id).is_ok() {
                let rel = id.relative_path();
                for c in rel.components() {
                    let Component::Normal(seg) = c else {
                        panic!("{rel:?} has a non-normal component");
                    };
                    proptest::prop_assert_ne!(seg, OsStr::new(MANIFEST_FILE));
                }
                proptest::prop_assert!(Path::new("/r").join(&rel).starts_with("/r"));
            }
        }
    }

    #[test]
    fn is_safe_component_accepts_single_segments_rejects_traversal() {
        for ok in ["glibc", "lib", "6.1.0-2", "a.b", "name-with-dash"] {
            assert!(is_safe_component(ok), "{ok:?} should be accepted");
        }
        for bad in ["", ".", "..", "a/b", "/abs", "a/", "../x", "manifest.toml"] {
            assert!(!is_safe_component(bad), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn is_safe_subpkg_is_uncapped_in_depth_but_capped_in_bytes() {
        for ok in ["bin", "lang/en", "a/b/c/d/e", "a/b/c/d/e/f/g/h/i/j"] {
            assert!(is_safe_subpkg(ok), "{ok:?} should be accepted");
        }
        let at_cap = "a/".repeat(MAX_SUBPKG_BYTES / 2 - 1) + "a";
        assert_eq!(at_cap.len(), MAX_SUBPKG_BYTES - 1);
        assert!(is_safe_subpkg(&at_cap));
        for bad in [
            "",
            "/lang",
            "lang/",
            "lang//en",
            "lang/../etc",
            "lang/./en",
            "manifest.toml",
            "lang/manifest.toml",
        ] {
            assert!(!is_safe_subpkg(bad), "{bad:?} should be rejected");
        }
        assert!(!is_safe_subpkg(&"a".repeat(MAX_SUBPKG_BYTES + 1)));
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

    // A corrupt plan fails every open, so the error has to say where.
    #[test]
    fn read_reports_where_a_plan_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let plan_path = dir.path().join(PLAN_FILE);
        std::fs::write(&plan_path, "[[add]]\nname = \"a\"\nsubpkg = \n").unwrap();
        let err = Plan::read(&plan_path).err().expect("malformed plan");
        assert!(format!("{err}").contains("line 3"), "{err}");
    }

    #[test]
    fn read_refuses_a_field_this_pkg_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let plan_path = dir.path().join(PLAN_FILE);
        for (text, field) in [
            ("[[add]]\nname = \"a\"\nsubpkg = \"bin\"\n[future]\nx = 1\n", "future"),
            ("[roots]\nexisted = true\nparked = \"x\"\n", "parked"),
            ("[[remove]]\nname = \"a\"\nsubpkg = \"bin\"\nepoch = 1\n", "epoch"),
        ] {
            std::fs::write(&plan_path, text).unwrap();
            let err = Plan::read(&plan_path).err().expect("unknown field");
            assert!(format!("{err}").contains(field), "{err}");
        }
    }

    #[test]
    fn read_accepts_a_plan_with_roots() {
        let dir = tempfile::tempdir().unwrap();
        let plan_path = dir.path().join(PLAN_FILE);
        std::fs::write(
            &plan_path,
            "[[add]]\nname = \"a\"\nsubpkg = \"bin\"\n[roots]\nexisted = false\n",
        )
        .unwrap();
        let plan = Plan::read(&plan_path).expect("today's plan layout loads");
        assert!(plan.roots.is_some_and(|r| !r.existed));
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
