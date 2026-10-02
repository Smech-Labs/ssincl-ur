//! The parsers pkg-state runs on on-disk bytes at every open, over a slice,
//! for the test-fuzz harnesses. A panic here is the bug.

use std::ffi::OsStr;
use std::path::{Component, Path};

use crate::MANIFEST_FILE;
use crate::journal::Plan;
use crate::roots::Roots;

/// Recovery composes every id a plan names into a path under installed/
/// and removes or renames there, so an accepted plan must stay inside it.
pub fn plan_read(bytes: &[u8]) -> bool {
    let Ok(plan) = Plan::parse(Path::new("plan.toml"), bytes) else {
        return false;
    };
    for entry in plan.adds.iter().chain(plan.removes.iter()) {
        let rel = entry.id().relative_path();
        for c in rel.components() {
            assert!(
                matches!(c, Component::Normal(s) if s != OsStr::new(MANIFEST_FILE)),
                "accepted plan escapes installed/: {rel:?}"
            );
        }
        assert!(Path::new("/r").join(&rel).starts_with("/r"), "{rel:?}");
    }
    true
}

/// update_roots writes back what load read, so the two must round-trip.
pub fn roots_load(bytes: &[u8]) -> bool {
    let Ok(roots) = Roots::parse(Path::new("roots.toml"), bytes) else {
        return false;
    };
    let text = roots.to_toml().expect("loaded roots serialize");
    let again = Roots::parse(Path::new("roots.toml"), text.as_bytes())
        .expect("serialized roots load back");
    assert_eq!(roots, again, "roots.toml did not round-trip");
    true
}

/// `pkg history` parses every record and a snapshot on each run, and a
/// snapshot must reproduce its own digest to be used at all.
pub fn history_parse(bytes: &[u8]) -> bool {
    let path = Path::new("00000001.toml");
    let record = crate::history::parse_toml::<crate::Record>(path, bytes).is_ok();
    let snapshot = crate::history::parse_toml::<crate::Snapshot>(path, bytes)
        .map(|s| {
            let text = toml::to_string(&s).expect("parsed snapshot serializes");
            let again: crate::Snapshot = toml::from_str(&text).expect("and loads back");
            assert_eq!(s, again, "snapshot did not round-trip");
        })
        .is_ok();
    record || snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_points_answer_over_bytes() {
        assert!(plan_read(b"[[add]]\nname = \"a\"\nsubpkg = \"lang/en\"\n"));
        assert!(!plan_read(b"[[add]]\nname = \"..\"\nsubpkg = \"bin\"\n"));
        assert!(!plan_read(b"\xff"));
        assert!(roots_load(b"packages = [\"gcc\"]\nsets = [\"dev\"]\n"));
        assert!(!roots_load(b"packages = 3\n"));
        assert!(history_parse(
            b"schema = 1\nseq = 1\nstate = \"sha256:x\"\n[[installed]]\nname = \"a\"\n\
              subpkg = \"bin\"\nversion = \"1\"\nrelease = 1\narch = \"x\"\nsha256 = \"y\"\n"
        ));
        assert!(!history_parse(b"seq = \"one\"\n"));
    }
}
