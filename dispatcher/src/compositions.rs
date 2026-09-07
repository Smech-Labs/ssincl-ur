//! The composition descriptor scan.
//!
//! One `<name>/composition.toml` per immediate child of
//! `<state_dir>/compositions`. The directory *is* the enumeration: there is
//! no manifest above it, so there is nothing that could disagree with what
//! is on disk. See docs/design/images.md, "Descriptor directory".
//!
//! This module reads *identity* -- name, description, type, arch, version --
//! plus the descriptor's content hash, and transcribes `[[repos]]` for the
//! published manifest's provenance record. Nothing here is interpreted:
//! `[packages]`, the backend tables, and the meaning of a repo entry are
//! deliberately not parsed, because a compose job execs `pkg compose`, which
//! owns the authoritative parser and its refusals. A second full parser in
//! the daemon would drift, and the failure mode of that drift is composing
//! something other than what `pkg compose` would have composed from the same
//! file, silently. Unknown fields are therefore ignored rather than
//! rejected.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The backend a descriptor names in `[composition].type`.
///
/// Mirrors `pkg-cli`'s `composition_toml::Kind`. Held as a typed value
/// rather than a string so the one case the store has an opinion about --
/// `fhs`, which composes onto a live `/` and has no artifact to publish --
/// is a match arm rather than a string compare at each call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Slice,
    Disk,
    Oci,
    Pkgtar,
    Fhs,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Slice => "slice",
            Kind::Disk => "disk",
            Kind::Oci => "oci",
            Kind::Pkgtar => "pkgtar",
            Kind::Fhs => "fhs",
        }
    }

    /// Whether composing this kind yields an artifact the image store can
    /// hold. `fhs` targets the live system, so a run produces nothing to
    /// publish; the store refuses it by name rather than writing an empty
    /// build directory.
    pub fn publishes_artifact(self) -> bool {
        !matches!(self, Kind::Fhs)
    }

    /// The artifact's extension for this kind, or `None` for `oci`, whose
    /// artifact is a directory (an OCI image layout) rather than a file.
    pub fn artifact_extension(self) -> Option<&'static str> {
        match self {
            Kind::Disk => Some("qcow2"),
            Kind::Slice => Some("erofs"),
            Kind::Pkgtar => Some("pkgtar"),
            Kind::Oci | Kind::Fhs => None,
        }
    }
}

/// One `[[repos]]` entry, transcribed.
///
/// Recorded, never interpreted. The daemon does not resolve these, does not
/// check that a path exists or that a URL answers, and does not care which
/// of `path`/`url` is set -- `pkg compose` does all of that. They are here
/// because a published image's manifest has to say where its packages came
/// from, and an operator reading `image.json` should not have to go find the
/// descriptor to learn it. A field this struct has never heard of is
/// dropped rather than refused, same as everywhere else in this module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRef {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_key_file: Option<String>,
}

/// Just enough of `[composition]` to list and identify a descriptor.
#[derive(Debug, Clone, Deserialize)]
struct CompositionMeta {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DescriptorHead {
    composition: CompositionMeta,
    #[serde(default)]
    repos: Vec<RepoRef>,
}

/// One descriptor that parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompositionRef {
    /// The directory name, which is the composition's identity as far as
    /// the daemon is concerned: it names the job, the store subtree and the
    /// API path. `[composition].name` may differ (see `name_matches_dir`).
    pub dir_name: String,
    /// `[composition].name` as the descriptor spells it.
    pub declared_name: String,
    pub description: String,
    pub kind: Kind,
    pub arch: Option<String>,
    pub version: Option<String>,
    /// Absolute path to the `composition.toml`.
    pub path: PathBuf,
    /// sha256 of the descriptor's bytes. Half of the drift signal; the other
    /// half is the resolved closure.
    pub toml_sha256: String,
    /// The descriptor's `[[repos]]`, transcribed for the published
    /// manifest. See [`RepoRef`]: recorded, never interpreted.
    pub repos: Vec<RepoRef>,
}

impl CompositionRef {
    /// Whether `[composition].name` agrees with the directory name.
    ///
    /// A mismatch is reported, not refused. The directory name wins
    /// everywhere the daemon uses one, so a disagreement is a cosmetic
    /// surprise rather than an ambiguity -- but it is exactly the kind of
    /// surprise that makes someone hunt for an image under the wrong name,
    /// so it is surfaced.
    pub fn name_matches_dir(&self) -> bool {
        self.declared_name == self.dir_name
    }
}

/// A directory under the compositions root that could not be read as a
/// descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompositionProblem {
    pub dir_name: String,
    pub path: PathBuf,
    pub error: String,
}

/// The result of one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Scan {
    /// Descriptors that parsed, sorted by directory name.
    pub compositions: Vec<CompositionRef>,
    /// Directories that did not, sorted by directory name. Listing these
    /// rather than failing the scan is deliberate: one unparseable
    /// descriptor must not blind the daemon to every other composition, and
    /// a directory that silently vanishes from the listing is a worse
    /// diagnostic than one that appears with its error attached.
    pub problems: Vec<CompositionProblem>,
}

impl Scan {
    pub fn get(&self, dir_name: &str) -> Option<&CompositionRef> {
        self.compositions.iter().find(|c| c.dir_name == dir_name)
    }
}

/// Scan `root` for composition descriptors.
///
/// An absent root is an empty scan, not an error: a deployment that has not
/// been given any composition yet is a normal state, and the API's empty
/// list says so more usefully than a 500 would.
pub fn scan(root: &Path) -> Scan {
    let mut scan = Scan::default();

    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return scan,
    };

    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(dir_name) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        // A dot-directory is the operator's business, not ours: an editor's
        // scratch dir or a `.git` alongside hand-archived descriptors should
        // not read as a broken composition.
        if dir_name.starts_with('.') {
            continue;
        }

        let path = dir.join("composition.toml");
        match load(&path, &dir_name) {
            Ok(c) => scan.compositions.push(c),
            Err(error) => scan.problems.push(CompositionProblem { dir_name, path, error }),
        }
    }

    scan.compositions.sort_by(|a, b| a.dir_name.cmp(&b.dir_name));
    scan.problems.sort_by(|a, b| a.dir_name.cmp(&b.dir_name));
    scan
}

fn load(path: &Path, dir_name: &str) -> Result<CompositionRef, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("not utf-8: {e}"))?;
    let head: DescriptorHead = toml::from_str(text).map_err(|e| format!("parse: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let toml_sha256 = hex(&hasher.finalize());

    Ok(CompositionRef {
        dir_name: dir_name.to_owned(),
        declared_name: head.composition.name,
        description: head.composition.description,
        kind: head.composition.kind,
        arch: head.composition.arch,
        version: head.composition.version,
        path: path.to_path_buf(),
        toml_sha256,
        repos: head.repos,
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const OCI: &str = r#"
[composition]
name        = "container-base"
description = "The container floor"
type        = "oci"
arch        = "x86_64"
version     = "2026.09"

[[repos]]
name      = "Sandcastle-Base"
url       = "http://ur-build.lan/Sandcastle/Base"
tuf_root  = "/etc/pkg/sandcastle-base.root.json"
trust_key = "9c8084eb"

[packages]
needed = ["filesystem", "glibc", "bash"]

[oci]
layer_strategy = "merged"
labels = { "org.opencontainers.image.title" = "container-base" }
"#;

    const MINIMAL: &str = r#"
[composition]
name = "tiny"
type = "disk"
"#;

    fn write(root: &Path, dir: &str, file: &str, body: &str) {
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(file), body).unwrap();
    }

    #[test]
    fn a_descriptor_yields_its_identity_and_a_hash() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "container-base", "composition.toml", OCI);

        let s = scan(tmp.path());
        assert!(s.problems.is_empty(), "{:?}", s.problems);
        assert_eq!(s.compositions.len(), 1);

        let c = &s.compositions[0];
        assert_eq!(c.dir_name, "container-base");
        assert_eq!(c.declared_name, "container-base");
        assert_eq!(c.description, "The container floor");
        assert_eq!(c.kind, Kind::Oci);
        assert_eq!(c.arch.as_deref(), Some("x86_64"));
        assert_eq!(c.version.as_deref(), Some("2026.09"));
        assert!(c.name_matches_dir());
        assert_eq!(c.toml_sha256.len(), 64);
    }

    #[test]
    fn the_hash_is_over_the_whole_file_not_the_parsed_head() {
        // The drift signal has to notice a change to any part of the
        // descriptor -- a package added to [packages].needed, a repo
        // repointed -- and none of that reaches the parsed head. Hashing
        // the parse would make exactly the edits that matter invisible.
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        let before = scan(tmp.path()).compositions[0].toml_sha256.clone();

        write(
            tmp.path(),
            "c",
            "composition.toml",
            &OCI.replace(r#"needed = ["filesystem", "glibc", "bash"]"#, r#"needed = ["filesystem"]"#),
        );
        let after = scan(tmp.path()).compositions[0].toml_sha256.clone();

        assert_ne!(before, after);
    }

    #[test]
    fn optional_identity_fields_may_be_absent() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "tiny", "composition.toml", MINIMAL);

        let s = scan(tmp.path());
        assert!(s.problems.is_empty(), "{:?}", s.problems);
        let c = &s.compositions[0];
        assert_eq!(c.description, "");
        assert_eq!(c.arch, None);
        assert_eq!(c.version, None);
    }

    #[test]
    fn unknown_tables_and_fields_are_ignored_not_refused() {
        // pkg-cli owns the real schema. If a descriptor grows a table this
        // module has never heard of, the daemon must still be able to list
        // and dispatch it -- refusing here would mean a pkg-cli feature
        // release silently emptied the compositions view.
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "future",
            "composition.toml",
            "[composition]\nname = \"future\"\ntype = \"oci\"\nnovel_field = 7\n\n[not_a_backend]\nx = 1\n",
        );

        let s = scan(tmp.path());
        assert!(s.problems.is_empty(), "{:?}", s.problems);
        assert_eq!(s.compositions[0].kind, Kind::Oci);
    }

    #[test]
    fn a_bad_descriptor_is_listed_with_its_error_and_the_rest_still_scan() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "good", "composition.toml", OCI);
        write(tmp.path(), "unparseable", "composition.toml", "[composition\n");
        write(tmp.path(), "wrong-kind", "composition.toml", "[composition]\nname=\"x\"\ntype=\"vhd\"\n");
        std::fs::create_dir_all(tmp.path().join("empty")).unwrap();

        let s = scan(tmp.path());

        assert_eq!(s.compositions.len(), 1);
        assert_eq!(s.compositions[0].dir_name, "good");

        let names: Vec<&str> = s.problems.iter().map(|p| p.dir_name.as_str()).collect();
        assert_eq!(names, ["empty", "unparseable", "wrong-kind"]);
        assert!(s.problems[0].error.starts_with("read:"), "{}", s.problems[0].error);
        assert!(s.problems[1].error.starts_with("parse:"), "{}", s.problems[1].error);
        assert!(s.problems[2].error.starts_with("parse:"), "{}", s.problems[2].error);
    }

    #[test]
    fn a_name_that_disagrees_with_its_directory_is_reported_not_refused() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "on-disk", "composition.toml", MINIMAL);

        let s = scan(tmp.path());
        assert!(s.problems.is_empty());
        let c = &s.compositions[0];
        assert_eq!(c.dir_name, "on-disk");
        assert_eq!(c.declared_name, "tiny");
        assert!(!c.name_matches_dir());
    }

    #[test]
    fn files_and_dot_directories_are_not_compositions() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "real", "composition.toml", MINIMAL);
        write(tmp.path(), ".git", "composition.toml", "garbage");
        std::fs::write(tmp.path().join("README.md"), "notes").unwrap();

        let s = scan(tmp.path());
        assert_eq!(s.compositions.len(), 1);
        assert_eq!(s.compositions[0].dir_name, "real");
        assert!(s.problems.is_empty(), "{:?}", s.problems);
    }

    #[test]
    fn an_absent_root_is_an_empty_scan_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let s = scan(&tmp.path().join("never-created"));
        assert!(s.compositions.is_empty());
        assert!(s.problems.is_empty());
    }

    #[test]
    fn listings_are_sorted_so_the_api_is_stable_across_readdir_order() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["zebra", "alpha", "middle"] {
            write(tmp.path(), d, "composition.toml", MINIMAL);
        }
        let s = scan(tmp.path());
        let names: Vec<&str> = s.compositions.iter().map(|c| c.dir_name.as_str()).collect();
        assert_eq!(names, ["alpha", "middle", "zebra"]);
    }

    #[test]
    fn fhs_is_the_one_kind_with_nothing_to_publish() {
        for k in [Kind::Slice, Kind::Disk, Kind::Oci, Kind::Pkgtar] {
            assert!(k.publishes_artifact(), "{}", k.as_str());
        }
        assert!(!Kind::Fhs.publishes_artifact());
    }

    #[test]
    fn oci_is_the_one_kind_whose_artifact_is_a_directory() {
        assert_eq!(Kind::Oci.artifact_extension(), None);
        assert_eq!(Kind::Disk.artifact_extension(), Some("qcow2"));
        assert_eq!(Kind::Slice.artifact_extension(), Some("erofs"));
        assert_eq!(Kind::Pkgtar.artifact_extension(), Some("pkgtar"));
    }
}
