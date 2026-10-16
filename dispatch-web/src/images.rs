//! Local image-store read endpoints.
//!
//! `GET /local/images` and `GET /local/images/{composition}/{build}` -- not
//! proxied. dispatch-web reads the published store under `<data-dir>/images/`
//! directly.
//!
//! Read locally for the same reason packages are: the store is a projection
//! of files under the data dir, and the daemon holds nothing about a
//! published build that the build's own manifest does not already say.
//! Compositions go the other way -- `#/compositions` calls the daemon,
//! because a descriptor's drift state is live state and not a file. That
//! split mirrors packages (local) against registries (daemon).
//!
//! The manifests are the source of truth; `index.json` is the store's cache
//! of them. This reads the index because it is one file per composition
//! rather than N, and falls back to the manifests when it is missing or
//! stale -- a hand-deleted build must not leave the page claiming an image
//! that is not there.
//!
//! Layout and write order: docs/design/image-store.md.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Read-side handle: the image store root (`<data-dir>/images`). `None` when
/// dispatch-web was launched without a data-dir.
#[derive(Clone, Default)]
pub struct LocalImages {
    pub images_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ImagesView {
    /// Every composition with at least one published build, by name.
    pub compositions: Vec<CompositionImages>,
    pub totals: Totals,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct Totals {
    pub compositions: u64,
    pub builds: u64,
    pub bytes: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CompositionImages {
    pub name: String,
    /// The build `latest` resolves to, if the link is intact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    /// Builds, newest first.
    pub builds: Vec<BuildView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct BuildView {
    pub build_id: String,
    pub finished_at: String,
    /// The artifact's name inside the build directory: a file, or a
    /// directory for an OCI layout.
    pub artifact: String,
    pub total_bytes: u64,
    pub closure_fingerprint: String,
    pub composition_sha256: String,
    pub latest: bool,
    /// Absent only on a build whose signature never landed -- which the
    /// store's write order makes unreachable through `latest`, but a
    /// half-written build directory can still be listed.
    pub signed: bool,
    /// Composed with a closure compose's package patch
    /// (docs/design/image-store.md, "A package patch").
    pub patched: bool,
}

/// One build in full: its manifest, as published.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct BuildDetail {
    pub composition: String,
    pub build_id: String,
    pub latest: bool,
    pub signed: bool,
    /// The signature line as written (`<algorithm> <key_id> <hex>`), for an
    /// operator who wants to verify by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// `image.json`, parsed. Passed through rather than reshaped: the
    /// manifest is the published artifact's own description and the page
    /// should show what it says, not this crate's idea of it.
    pub manifest: serde_json::Value,
}

// -- The store's on-disk shapes, as much of them as this reads. --------

#[derive(Debug, Deserialize)]
struct Index {
    #[serde(default)]
    builds: Vec<IndexEntry>,
}

#[derive(Debug, Deserialize)]
struct IndexEntry {
    build_id: String,
    #[serde(default)]
    finished_at: String,
    #[serde(default)]
    artifact: String,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    closure_fingerprint: String,
    #[serde(default)]
    composition_sha256: String,
    #[serde(default)]
    patched: bool,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(default)]
    build_id: String,
    #[serde(default)]
    finished_at: String,
    #[serde(default)]
    artifact: String,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    composition_sha256: String,
    #[serde(default)]
    patch: Option<String>,
}

const BUILDS_DIR: &str = "builds";
const MANIFEST_FILE: &str = "image.json";
const SIGNATURE_FILE: &str = "image.json.sig";
const INDEX_FILE: &str = "index.json";
const LATEST_LINK: &str = "latest";

/// Project the whole store.
impl ImagesView {
    /// A store with nothing in it.
    pub fn empty() -> Self {
        ImagesView {
            compositions: Vec::new(),
            totals: Totals::default(),
        }
    }
}

pub fn load_view(root: &Path) -> Result<ImagesView, String> {
    let entries = std::fs::read_dir(root).map_err(|e| format!("read {}: {e}", root.display()))?;

    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        // A publish stages under `.staging-<job>` in this directory and
        // renames out of it. Listing one would show a half-composed image as
        // a composition with no builds.
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();

    let mut totals = Totals::default();
    let mut compositions = Vec::new();
    for name in names {
        let c = load_composition(root, &name);
        if c.builds.is_empty() {
            // A composition directory with no readable build is not an
            // image; it is a leftover. Counting it would put a row on the
            // page that can never be opened.
            continue;
        }
        totals.compositions += 1;
        totals.builds += c.builds.len() as u64;
        totals.bytes += c.builds.iter().map(|b| b.total_bytes).sum::<u64>();
        compositions.push(c);
    }

    Ok(ImagesView {
        compositions,
        totals,
    })
}

fn load_composition(root: &Path, name: &str) -> CompositionImages {
    let dir = root.join(name);
    let latest = read_latest(&dir);

    // index.json first: one file rather than N. Every entry is confirmed
    // against the build directory it names, so a stale index (a hand-deleted
    // build, a crash between the `latest` swap and the index rewrite) cannot
    // put a row on the page for an image that is not there.
    let mut builds: Vec<BuildView> = Vec::new();
    if let Some(idx) = read_index(&dir) {
        for e in idx.builds {
            let bdir = dir.join(BUILDS_DIR).join(&e.build_id);
            if !bdir.join(MANIFEST_FILE).is_file() {
                continue;
            }
            builds.push(BuildView {
                latest: latest.as_deref() == Some(e.build_id.as_str()),
                signed: bdir.join(SIGNATURE_FILE).is_file(),
                build_id: e.build_id,
                finished_at: e.finished_at,
                artifact: e.artifact,
                total_bytes: e.total_bytes,
                closure_fingerprint: e.closure_fingerprint,
                composition_sha256: e.composition_sha256,
                patched: e.patched,
            });
        }
    }

    // No index, or an index that named nothing still on disk: fall back to
    // the manifests, which are the source of truth. An unpublished index is
    // a cache miss, not an empty store.
    if builds.is_empty() {
        builds = scan_manifests(&dir, latest.as_deref());
    }

    builds.sort_by(|a, b| {
        b.finished_at
            .cmp(&a.finished_at)
            .then_with(|| b.build_id.cmp(&a.build_id))
    });

    CompositionImages {
        name: name.to_string(),
        latest,
        builds,
    }
}

fn scan_manifests(dir: &Path, latest: Option<&str>) -> Vec<BuildView> {
    let Ok(entries) = std::fs::read_dir(dir.join(BUILDS_DIR)) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let bdir = e.path();
            let m = read_manifest(&bdir)?;
            let build_id = if m.build_id.is_empty() {
                bdir.file_name()?.to_str()?.to_owned()
            } else {
                m.build_id.clone()
            };
            Some(BuildView {
                latest: latest == Some(build_id.as_str()),
                signed: bdir.join(SIGNATURE_FILE).is_file(),
                build_id,
                finished_at: m.finished_at,
                artifact: m.artifact,
                total_bytes: m.total_bytes,
                // Not recomputed here. The fingerprint is the daemon's
                // canonical hash over the closure, and a second
                // implementation of it in the read path would be a second
                // thing to keep in step for a value the index already
                // carries.
                closure_fingerprint: String::new(),
                composition_sha256: m.composition_sha256,
                patched: m.patch.is_some(),
            })
        })
        .collect()
}

/// One build in full.
pub fn load_build(root: &Path, composition: &str, build_id: &str) -> Result<BuildDetail, String> {
    for c in [composition, build_id] {
        if !repo_layout::is_safe_path_component(c) {
            return Err(format!("{c:?} is not a single path component"));
        }
    }
    let dir = root.join(composition);
    let bdir = dir.join(BUILDS_DIR).join(build_id);
    let path = bdir.join(MANIFEST_FILE);

    let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;

    let signature = std::fs::read_to_string(bdir.join(SIGNATURE_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(BuildDetail {
        composition: composition.to_string(),
        build_id: build_id.to_string(),
        latest: read_latest(&dir).as_deref() == Some(build_id),
        signed: signature.is_some(),
        signature,
        manifest,
    })
}

fn read_latest(dir: &Path) -> Option<String> {
    let target = std::fs::read_link(dir.join(LATEST_LINK)).ok()?;
    Some(target.file_name()?.to_str()?.to_owned())
}

fn read_index(dir: &Path) -> Option<Index> {
    serde_json::from_slice(&std::fs::read(dir.join(INDEX_FILE)).ok()?).ok()
}

fn read_manifest(bdir: &Path) -> Option<Manifest> {
    serde_json::from_slice(&std::fs::read(bdir.join(MANIFEST_FILE)).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_build_refuses_a_traversing_component() {
        let d = tempfile::tempdir().unwrap();
        for (c, b) in [("..", "b"), ("a/b", "b"), ("", "b"), ("c", ".."), ("c", "x/y"), ("c", "")] {
            let err = load_build(d.path(), c, b).unwrap_err();
            assert!(err.contains("single path component"), "{c:?} {b:?}: {err}");
        }
    }

    /// A published build, written the way the store writes one.
    fn write_build(root: &Path, comp: &str, id: &str, finished: &str, signed: bool) {
        let bdir = root.join(comp).join(BUILDS_DIR).join(id);
        std::fs::create_dir_all(&bdir).unwrap();
        std::fs::write(bdir.join("artifact.qcow2"), b"bytes").unwrap();
        std::fs::write(
            bdir.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": 1,
                "composition": comp,
                "type": "disk",
                "build_id": id,
                "run_id": format!("r-{id}"),
                "started_at": finished,
                "finished_at": finished,
                "composition_sha256": "abc",
                "artifact": "artifact.qcow2",
                "total_bytes": 5,
                "files": [{"path": "artifact.qcow2", "sha256": "aa", "size": 5}],
                "closure": [
                    {"name": "glibc", "subpkg": "lib", "version": "2.41", "release": 3,
                     "digest": "d1d1d1d1d1d1d1"},
                    {"name": "bash", "subpkg": "bin", "version": "5.3", "release": 1,
                     "digest": "d2d2d2d2d2d2d2"},
                ],
            }))
            .unwrap(),
        )
        .unwrap();
        if signed {
            std::fs::write(bdir.join(SIGNATURE_FILE), "ed25519 kid abcdef\n").unwrap();
        }
    }

    fn write_index(root: &Path, comp: &str, ids: &[(&str, &str)]) {
        let builds: Vec<serde_json::Value> = ids
            .iter()
            .map(|(id, at)| {
                serde_json::json!({
                    "build_id": id,
                    "finished_at": at,
                    "artifact": "artifact.qcow2",
                    "total_bytes": 5,
                    "closure_fingerprint": "fp",
                    "composition_sha256": "abc",
                    "latest": false,
                })
            })
            .collect();
        std::fs::write(
            root.join(comp).join(INDEX_FILE),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": 1, "composition": comp, "builds": builds
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn link_latest(root: &Path, comp: &str, id: &str) {
        std::os::unix::fs::symlink(
            PathBuf::from(BUILDS_DIR).join(id),
            root.join(comp).join(LATEST_LINK),
        )
        .unwrap();
    }

    #[test]
    fn a_store_projects_its_builds_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        write_build(root, "generic-cloud", "j-2", "2026-09-06T02:00:00Z", true);
        write_index(
            root,
            "generic-cloud",
            &[("j-2", "2026-09-06T02:00:00Z"), ("j-1", "2026-09-06T01:00:00Z")],
        );
        link_latest(root, "generic-cloud", "j-2");

        let v = load_view(root).unwrap();
        assert_eq!(v.totals.compositions, 1);
        assert_eq!(v.totals.builds, 2);
        assert_eq!(v.totals.bytes, 10);

        let c = &v.compositions[0];
        assert_eq!(c.name, "generic-cloud");
        assert_eq!(c.latest.as_deref(), Some("j-2"));
        assert_eq!(c.builds.iter().map(|b| b.build_id.as_str()).collect::<Vec<_>>(), ["j-2", "j-1"]);
        assert!(c.builds[0].latest);
        assert!(!c.builds[1].latest);
        assert!(c.builds.iter().all(|b| b.signed));
    }

    /// A stale index must not put a row on the page for an image that is not
    /// there. Every entry is confirmed against its build directory.
    #[test]
    fn an_index_naming_a_reaped_build_does_not_list_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-2", "2026-09-06T02:00:00Z", true);
        write_index(
            root,
            "generic-cloud",
            &[("j-2", "2026-09-06T02:00:00Z"), ("j-1", "2026-09-06T01:00:00Z")],
        );

        let v = load_view(root).unwrap();
        let ids: Vec<&str> = v.compositions[0].builds.iter().map(|b| b.build_id.as_str()).collect();
        assert_eq!(ids, ["j-2"]);
    }

    /// A missing index is a cache miss, not an empty store: the manifests
    /// are the source of truth and the view falls back to them.
    #[test]
    fn a_store_with_no_index_falls_back_to_the_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        write_build(root, "generic-cloud", "j-2", "2026-09-06T02:00:00Z", true);
        link_latest(root, "generic-cloud", "j-2");

        let v = load_view(root).unwrap();
        let ids: Vec<&str> = v.compositions[0].builds.iter().map(|b| b.build_id.as_str()).collect();
        assert_eq!(ids, ["j-2", "j-1"]);
        assert!(v.compositions[0].builds[0].latest);
    }

    /// A patched build says so from the index row, and from its manifest
    /// when there is no index.
    #[test]
    fn a_patched_build_is_marked_with_or_without_an_index() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "live-usb", "j-1", "2026-09-06T01:00:00Z", true);
        write_build(root, "live-usb", "j-2", "2026-09-06T02:00:00Z", true);
        let m = root.join("live-usb/builds/j-2").join(MANIFEST_FILE);
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&m).unwrap()).unwrap();
        v["patch"] = serde_json::json!("[packages.append]\nneeded = [\"htop\"]\n");
        std::fs::write(&m, serde_json::to_vec(&v).unwrap()).unwrap();
        let patched = |root: &Path| -> Vec<bool> {
            load_view(root).unwrap().compositions[0].builds.iter().map(|b| b.patched).collect()
        };
        assert_eq!(patched(root), [true, false]);

        write_index(root, "live-usb", &[("j-2", "2026-09-06T02:00:00Z"), ("j-1", "2026-09-06T01:00:00Z")]);
        let idx = root.join("live-usb").join(INDEX_FILE);
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&idx).unwrap()).unwrap();
        v["builds"][0]["patched"] = serde_json::json!(true);
        std::fs::write(&idx, serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(patched(root), [true, false]);
    }

    /// A publish stages under `.staging-<job>` in this directory. Listing it
    /// would show a half-composed image as a composition.
    #[test]
    fn a_staging_directory_is_not_a_composition() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        std::fs::create_dir_all(root.join(".staging-j-9/builds")).unwrap();

        let v = load_view(root).unwrap();
        assert_eq!(v.compositions.len(), 1);
        assert_eq!(v.compositions[0].name, "generic-cloud");
    }

    /// A composition directory with no readable build is a leftover, not an
    /// image. A row for it could never be opened.
    #[test]
    fn a_composition_with_no_readable_build_is_not_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        std::fs::create_dir_all(root.join("abandoned/builds")).unwrap();

        let v = load_view(root).unwrap();
        assert_eq!(v.compositions.len(), 1);
        assert_eq!(v.totals.compositions, 1);
    }

    /// The store's write order makes an unsigned build unreachable through
    /// `latest`, but a crashed publish can leave one on disk. Report it as
    /// unsigned rather than hiding it -- an operator looking for what went
    /// wrong needs to see it.
    #[test]
    fn an_unsigned_build_is_listed_and_flagged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", false);

        let v = load_view(root).unwrap();
        assert!(!v.compositions[0].builds[0].signed);
    }

    #[test]
    fn an_empty_store_is_an_empty_view_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let v = load_view(tmp.path()).unwrap();
        assert!(v.compositions.is_empty());
        assert_eq!(v.totals.builds, 0);
    }

    #[test]
    fn an_absent_store_is_an_error_the_handler_turns_into_a_404() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(load_view(&tmp.path().join("never-created")).is_err());
    }

    /// The manifest is passed through rather than reshaped: it is the
    /// published artifact's own description, and the page should show what
    /// it says.
    #[test]
    fn a_build_detail_carries_the_manifest_verbatim_and_its_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_build(root, "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        link_latest(root, "generic-cloud", "j-1");

        let d = load_build(root, "generic-cloud", "j-1").unwrap();
        assert!(d.latest);
        assert!(d.signed);
        assert_eq!(d.signature.as_deref(), Some("ed25519 kid abcdef"));
        assert_eq!(d.manifest["composition"], "generic-cloud");
        assert_eq!(d.manifest["files"][0]["sha256"], "aa");
        // Recorded in full, so a year from now "did this ship the vulnerable
        // glibc" is answerable off the artifact alone.
        assert_eq!(d.manifest["closure"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn an_absent_build_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        write_build(tmp.path(), "generic-cloud", "j-1", "2026-09-06T01:00:00Z", true);
        assert!(load_build(tmp.path(), "generic-cloud", "j-9").is_err());
    }


}
