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
    Wsl,
    Pkgtar,
    Fhs,
    Pins,
    Squashfs,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Slice => "slice",
            Kind::Disk => "disk",
            Kind::Oci => "oci",
            Kind::Wsl => "wsl",
            Kind::Pkgtar => "pkgtar",
            Kind::Fhs => "fhs",
            Kind::Pins => "pins",
            Kind::Squashfs => "squashfs",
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
            Kind::Wsl => Some("wsl"),
            Kind::Pkgtar => Some("pkgtar"),
            Kind::Pins => Some("pins.toml"),
            Kind::Squashfs => Some("squashfs"),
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

impl RepoRef {
    /// A string entry (`repos = ["Dev"]`): resolved from the topology, not
    /// described in the file.
    pub fn is_named(&self) -> bool {
        self.path.is_none() && self.url.is_none()
    }
}

/// `repos` entries are tables or bare names; a name becomes a `RepoRef` with
/// only `name` set.
fn repo_refs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<RepoRef>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Named(String),
        Table(RepoRef),
    }
    Ok(Vec::<Entry>::deserialize(d)?
        .into_iter()
        .map(|e| match e {
            Entry::Named(name) => RepoRef {
                name,
                path: None,
                url: None,
                trust_key: None,
                trust_key_file: None,
            },
            Entry::Table(r) => r,
        })
        .collect())
}

/// Whether the descriptor at `path` names a repo, so its compose needs the
/// topology as `--repos-dir`. An unreadable descriptor names none here;
/// `pkg compose` reports why it is unreadable.
pub fn names_a_repo(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| toml::from_str::<DescriptorHead>(&t).ok())
        .is_some_and(|h| h.repos.iter().any(RepoRef::is_named))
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

#[derive(Debug, Clone, Default, Deserialize)]
struct DiskHead {
    #[serde(default)]
    format: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DescriptorHead {
    composition: CompositionMeta,
    #[serde(default, deserialize_with = "repo_refs")]
    repos: Vec<RepoRef>,
    /// The one backend table this module looks inside, and only for
    /// `format`. Everything else under `[disk]` -- sizes, firmware,
    /// filesystem -- stays `pkg compose`'s business. `format` is different
    /// because it decides what the published artifact IS, and the store has
    /// to name the file it serves. Getting it wrong publishes raw bytes
    /// under a `.qcow2` name, which is a lie told to every client that
    /// downloads it.
    #[serde(default)]
    disk: Option<DiskHead>,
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
    /// sha256 over every file in the descriptor's directory, not just
    /// `composition.toml`. Half of the drift signal; the other half is the
    /// resolved closure.
    ///
    /// The whole directory, because a descriptor is not always one file. A
    /// disk composition carries `seed/user-data`, and that document decides
    /// which account the image creates and which repositories it updates
    /// from -- inputs at least as load-bearing as anything in the toml.
    /// Hashing only the toml would let an operator change the seeded account
    /// and never get a rebuild, and the drift would surface as an image that
    /// disagrees with the descriptor beside it.
    pub descriptor_sha256: String,
    /// The descriptor's `[[repos]]`, transcribed for the published
    /// manifest. See [`RepoRef`]: recorded, never interpreted.
    pub repos: Vec<RepoRef>,
    /// `[disk].format`, verbatim, when the descriptor sets one.
    pub disk_format: Option<String>,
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

    /// The extension the published artifact should carry.
    ///
    /// [`Kind::artifact_extension`] answers for the kind alone, which is
    /// enough for every backend but `disk`: a disk composition chooses
    /// between qcow2, raw and iso, and live-usb chooses raw because a physical
    /// medium takes the image byte for byte. `pkg compose` honours
    /// `--output` literally, so naming it by kind would write raw bytes to
    /// a `.qcow2` path and publish them under that name -- readable by dd
    /// and rejected by everything that trusts the extension.
    ///
    /// An unrecognised `format` falls back to the kind's default, matching
    /// pkg-cli's own `_ => Qcow2` arm rather than inventing a second
    /// opinion about what a bad value means.
    pub fn artifact_extension(&self) -> Option<&'static str> {
        match (self.kind, self.disk_format.as_deref()) {
            (Kind::Disk, Some("raw")) => Some("img"),
            (Kind::Disk, Some("iso")) => Some("iso"),
            _ => self.kind.artifact_extension(),
        }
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

    let dir = path.parent().ok_or("descriptor has no parent directory")?;
    let descriptor_sha256 = hash_tree(dir)?;

    Ok(CompositionRef {
        dir_name: dir_name.to_owned(),
        declared_name: head.composition.name,
        description: head.composition.description,
        kind: head.composition.kind,
        arch: head.composition.arch,
        version: head.composition.version,
        path: path.to_path_buf(),
        descriptor_sha256,
        repos: head.repos,
        disk_format: head.disk.and_then(|d| d.format),
    })
}

/// sha256 over every regular file under `dir`, path and content both.
///
/// Deterministic by construction: paths are collected, sorted, and fed in
/// that order, so a rescan of unchanged bytes always yields the same digest
/// regardless of what order the filesystem hands entries back.
///
/// Each file contributes its directory-relative path, its length and its
/// bytes, with the length in between. Without it, moving a byte across a
/// file boundary -- `seed/a` holding "xy" and `seed/b` empty, versus `a`
/// holding "x" and `b` holding "y" -- would hash identically, and a rename
/// that shifts content between two seed documents is exactly the edit this
/// is meant to catch.
///
/// Dot-entries are skipped at every level, matching the rule `scan` applies
/// to the composition directories themselves: an editor swap file or a
/// `.git` next to a hand-archived descriptor is the operator's business, and
/// letting one recompose an image would make every `vim seed/user-data`
/// a build trigger.
fn hash_tree(dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect(dir, dir, &mut files)?;
    files.sort();

    let mut hasher = Sha256::new();
    for rel in &files {
        let bytes = std::fs::read(dir.join(rel))
            .map_err(|e| format!("read {}: {e}", rel.display()))?;
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update(b"\0");
        hasher.update(bytes.len().to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read dir: {e}"))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        // Symlinks are followed by `is_file`, which is what an operator who
        // symlinks a shared seed into two descriptors would expect: the
        // content is the input, wherever it is stored.
        if path.is_dir() {
            collect(root, &path, out)?;
        } else if path.is_file() {
            match path.strip_prefix(root) {
                Ok(rel) => out.push(rel.to_path_buf()),
                Err(e) => return Err(format!("relativize {}: {e}", path.display())),
            }
        }
    }
    Ok(())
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
        let path = root.join(dir).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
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
        assert_eq!(c.descriptor_sha256.len(), 64);
    }

    #[test]
    fn the_hash_is_over_the_whole_file_not_the_parsed_head() {
        // The drift signal has to notice a change to any part of the
        // descriptor -- a package added to [packages].needed, a repo
        // repointed -- and none of that reaches the parsed head. Hashing
        // the parse would make exactly the edits that matter invisible.
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        let before = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        write(
            tmp.path(),
            "c",
            "composition.toml",
            &OCI.replace(r#"needed = ["filesystem", "glibc", "bash"]"#, r#"needed = ["filesystem"]"#),
        );
        let after = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        assert_ne!(before, after);
    }

    #[test]
    fn the_hash_covers_a_sibling_seed_file_not_only_the_toml() {
        // A disk composition's seed/user-data names the account the image
        // creates and the repositories it updates from. Hashing only the
        // toml would let that change without ever recomposing, leaving a
        // published image that disagrees with the descriptor beside it.
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        write(tmp.path(), "c", "seed/user-data", "#cloud-config\nhostname: a\n");
        let before = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        write(tmp.path(), "c", "seed/user-data", "#cloud-config\nhostname: b\n");
        let after = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        assert_ne!(before, after);
    }

    #[test]
    fn adding_a_seed_file_moves_the_hash() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        let before = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        write(tmp.path(), "c", "seed/meta-data", "instance-id: iid\n");
        let after = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        assert_ne!(before, after);
    }

    #[test]
    fn moving_content_between_two_seed_files_moves_the_hash() {
        // The length delimiter earns its place here: concatenating contents
        // alone hashes "xy" + "" the same as "x" + "y", so a rename that
        // shifts a line from one seed document to another would be
        // invisible.
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        write(tmp.path(), "c", "seed/a", "xy");
        write(tmp.path(), "c", "seed/b", "");
        let before = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        write(tmp.path(), "c", "seed/a", "x");
        write(tmp.path(), "c", "seed/b", "y");
        let after = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        assert_ne!(before, after);
    }

    #[test]
    fn an_editor_swap_file_does_not_move_the_hash() {
        // Every `vim seed/user-data` would otherwise be a build trigger.
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        let before = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        write(tmp.path(), "c", ".user-data.swp", "junk");
        write(tmp.path(), "c", ".git/HEAD", "ref: refs/heads/main\n");
        let after = scan(tmp.path()).compositions[0].descriptor_sha256.clone();

        assert_eq!(before, after);
    }

    #[test]
    fn the_hash_is_stable_across_rescans() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "c", "composition.toml", OCI);
        write(tmp.path(), "c", "seed/user-data", "a");
        write(tmp.path(), "c", "seed/meta-data", "b");
        write(tmp.path(), "c", "README.md", "c");

        let first = scan(tmp.path()).compositions[0].descriptor_sha256.clone();
        for _ in 0..5 {
            assert_eq!(scan(tmp.path()).compositions[0].descriptor_sha256, first);
        }
    }

    #[test]
    fn two_descriptors_with_the_same_toml_differ_by_their_seeds() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "one", "composition.toml", OCI);
        write(tmp.path(), "one", "seed/user-data", "one");
        write(tmp.path(), "two", "composition.toml", OCI);
        write(tmp.path(), "two", "seed/user-data", "two");

        let s = scan(tmp.path());
        assert_ne!(s.compositions[0].descriptor_sha256, s.compositions[1].descriptor_sha256);
    }

    #[test]
    fn a_raw_disk_is_named_img_not_qcow2() {
        // live-usb sets format = "raw" because a USB stick takes the image
        // byte for byte. `pkg compose` honours --output literally, so naming
        // the artifact by kind alone would write raw bytes to a .qcow2 path
        // and publish them under that name.
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "live-usb",
            "composition.toml",
            "[composition]\nname=\"live-usb\"\ntype=\"disk\"\n\n[disk]\nsize_mib=14336\nformat=\"raw\"\n",
        );

        let c = &scan(tmp.path()).compositions[0];
        assert_eq!(c.disk_format.as_deref(), Some("raw"));
        assert_eq!(c.artifact_extension(), Some("img"));
    }

    #[test]
    fn an_iso_disk_is_named_iso() {
        // An ISO-only provider's upload form checks the extension, and the
        // bytes are an ISO9660 image, not a disk.
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "live-iso",
            "composition.toml",
            "[composition]\nname=\"live-iso\"\ntype=\"disk\"\n\n[disk]\nformat=\"iso\"\n",
        );

        let c = &scan(tmp.path()).compositions[0];
        assert_eq!(c.disk_format.as_deref(), Some("iso"));
        assert_eq!(c.artifact_extension(), Some("iso"));
    }

    #[test]
    fn a_disk_with_no_format_stays_qcow2() {
        // generic-cloud names no format, and composed a qcow2 before any of
        // this existed. It has to keep composing one.
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "generic-cloud",
            "composition.toml",
            "[composition]\nname=\"generic-cloud\"\ntype=\"disk\"\n\n[disk]\nsize_mib=4096\n",
        );

        let c = &scan(tmp.path()).compositions[0];
        assert_eq!(c.disk_format, None);
        assert_eq!(c.artifact_extension(), Some("qcow2"));
    }

    #[test]
    fn an_unknown_format_falls_back_to_the_kinds_default() {
        // pkg-cli's own match ends `_ => Qcow2`. A second opinion here would
        // mean the store naming a file the composer did not write.
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "d",
            "composition.toml",
            "[composition]\nname=\"d\"\ntype=\"disk\"\n\n[disk]\nformat=\"vmdk\"\n",
        );

        assert_eq!(scan(tmp.path()).compositions[0].artifact_extension(), Some("qcow2"));
    }

    #[test]
    fn a_format_on_a_non_disk_kind_is_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "c",
            "composition.toml",
            "[composition]\nname=\"c\"\ntype=\"oci\"\n\n[disk]\nformat=\"raw\"\n",
        );

        assert_eq!(scan(tmp.path()).compositions[0].artifact_extension(), None);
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
    fn a_named_repo_is_listed_by_name_and_marks_the_descriptor() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "named",
            "composition.toml",
            "repos = [\"Dev\", { name = \"X\", path = \"/x\" }]\n[composition]\nname = \"named\"\ntype = \"oci\"\n",
        );
        write(
            tmp.path(),
            "tables",
            "composition.toml",
            "[composition]\nname = \"tables\"\ntype = \"oci\"\n[[repos]]\nname = \"X\"\nurl = \"https://x/\"\n",
        );
        let s = scan(tmp.path());
        assert!(s.problems.is_empty(), "{:?}", s.problems);
        let named = s.get("named").unwrap();
        assert_eq!(named.repos[0].name, "Dev");
        assert!(named.repos[0].is_named() && !named.repos[1].is_named());
        assert!(names_a_repo(&named.path));
        assert!(!names_a_repo(&s.get("tables").unwrap().path));
        assert!(!names_a_repo(&tmp.path().join("absent.toml")));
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
        for k in [
            Kind::Slice,
            Kind::Disk,
            Kind::Oci,
            Kind::Wsl,
            Kind::Pkgtar,
            Kind::Pins,
            Kind::Squashfs,
        ] {
            assert!(k.publishes_artifact(), "{}", k.as_str());
        }
        assert!(!Kind::Fhs.publishes_artifact());
    }

    #[test]
    fn oci_is_the_one_kind_whose_artifact_is_a_directory() {
        assert_eq!(Kind::Oci.artifact_extension(), None);
        assert_eq!(Kind::Disk.artifact_extension(), Some("qcow2"));
        assert_eq!(Kind::Slice.artifact_extension(), Some("erofs"));
        assert_eq!(Kind::Wsl.artifact_extension(), Some("wsl"));
        assert_eq!(Kind::Pkgtar.artifact_extension(), Some("pkgtar"));
        assert_eq!(Kind::Pins.artifact_extension(), Some("pins.toml"));
        assert_eq!(Kind::Squashfs.artifact_extension(), Some("squashfs"));
    }

    #[test]
    fn a_squashfs_descriptor_scans_as_its_kind() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "appliance-root",
            "composition.toml",
            "[composition]\nname = \"appliance-root\"\ntype = \"squashfs\"\n\
             [packages]\nneeded = [\"+sys\"]\n[squashfs]\ncompression = \"xz\"\n",
        );
        let c = &scan(tmp.path()).compositions[0];
        assert_eq!(c.kind, Kind::Squashfs);
        assert_eq!(c.kind.as_str(), "squashfs");
        assert_eq!(c.artifact_extension(), Some("squashfs"));
    }
}
