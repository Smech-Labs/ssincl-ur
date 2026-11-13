//! The image store: where a composed artifact lands, and what is recorded
//! beside it.
//!
//! ```text
//! <images_root>/<composition>/
//!   builds/<build-id>/
//!     <artifact>          a file, or a directory for oci
//!     image.json          the manifest
//!     image.json.sig      detached Ed25519 over image.json, hex
//!   latest -> builds/<build-id>
//!   index.json            every build, newest first
//! ```
//!
//! Deliberately not part of [`crate::publisher_fs::FilesystemPublisher`]:
//! that type's whole contract is TUF roll-forward inside a stage repo, and
//! an image has nothing to do with TUF. Authoritative spec:
//! docs/design/image-store.md.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::compositions::{CompositionRef, RepoRef};
use crate::signing::{SigningKeyRole, SigningService};

pub const MANIFEST_FILE: &str = "image.json";
pub const SIGNATURE_FILE: &str = "image.json.sig";
pub const INDEX_FILE: &str = "index.json";
pub const BUILDS_DIR: &str = "builds";
pub const LATEST_LINK: &str = "latest";
const ORPHAN_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// One package in the artifact's resolved closure.
///
/// Recorded in full rather than as a fingerprint because the manifest has
/// to outlive the repo state it was resolved against. A year from now the
/// question asked of an image is "did this ship the glibc with that CVE",
/// and a hash cannot answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureEntry {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    #[serde(default)]
    pub release: u32,
    /// The payload's sha256. The strongest drift signal there is: it moves
    /// on any rebuild at all, including one that keeps the same N-V-R.
    #[serde(default)]
    pub digest: String,
}

/// One file published in the build directory.
///
/// The artifact's own files, plus the SBOM and licence reports written
/// beside it. Not `image.json` or its signature: a manifest cannot list its
/// own hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactFile {
    /// Path relative to the build directory. For a disk image the artifact
    /// is one entry; for an OCI layout it is every blob and index file.
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// `image.json`: what this artifact is, and what it was built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifest {
    /// Bumped when a reader would misread an older document. Readers should
    /// refuse a version they do not know rather than guess at the shape.
    pub schema: u32,

    // -- identity, from [composition] --
    pub composition: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,

    // -- provenance --
    pub build_id: String,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    /// sha256 of the `composition.toml` this was composed from. With the
    /// descriptor archived in git, this is what ties an artifact back to an
    /// exact reviewable input.
    pub composition_sha256: String,
    /// Version string of the `pkg` binary that composed it. The daemon does
    /// not link the compose backends, so daemon and composer can skew; this
    /// keeps a skewed artifact identifiable after the fact.
    #[serde(default)]
    pub composed_by: String,
    /// When `version` was first composed: the SBOMs' date. Carried forward
    /// from any retained build at the same label; absent without a version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<String>,

    // -- inputs --
    #[serde(default)]
    pub repos: Vec<RepoRef>,
    /// A closure compose's package patch, verbatim: the descriptor
    /// `composition_sha256` names was composed with these changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    pub closure: Vec<ClosureEntry>,

    // -- outputs --
    pub artifact: String,
    pub files: Vec<ArtifactFile>,
    pub total_bytes: u64,
}

pub const MANIFEST_SCHEMA: u32 = 1;

/// One row of `index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub build_id: String,
    pub finished_at: String,
    pub artifact: String,
    pub total_bytes: u64,
    pub closure_fingerprint: String,
    pub composition_sha256: String,
    pub latest: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub patched: bool,
}

/// `index.json`: every build of one composition, newest first.
///
/// Exists so a reader can enumerate builds in one fetch rather than relying
/// on a directory listing the web server may not offer, and so a list view
/// does not have to read N manifests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub composition: String,
    #[serde(default)]
    pub builds: Vec<IndexEntry>,
}

/// What a caller hands the publisher after a successful compose.
pub struct PublishRequest<'a> {
    pub composition: &'a CompositionRef,
    pub build_id: String,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub composed_by: String,
    /// See [`ImageManifest::released_at`].
    pub released_at: Option<String>,
    pub closure: Vec<ClosureEntry>,
    /// The composed output, still in its staging location. Moved, not
    /// copied, so a 4 GiB disk image is not written twice -- which means
    /// staging must be on the same filesystem as the store.
    pub staged_artifact: PathBuf,
    /// The SBOM and licence reports `pkg compose` wrote beside the artifact,
    /// still in staging. Moved into the build directory *before* the tree is
    /// hashed, so they land in `files` and are covered by the signature over
    /// `image.json` -- the same coverage the artifact gets, with no second
    /// signing step and no second key.
    ///
    /// Empty when the composer was too old to write them; an image publishes
    /// either way.
    pub staged_reports: Vec<PathBuf>,
    /// The package patch the descriptor was composed with, if any.
    pub patch: Option<String>,
}

/// What the publisher wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedImage {
    pub build_dir: PathBuf,
    pub manifest: ImageManifest,
    pub closure_fingerprint: String,
}

/// Fingerprint a resolved closure.
///
/// Over the canonically-sorted `(name, subpkg, version, release, digest)`
/// tuples, so the value does not move with resolver iteration order. This
/// is one half of the drift signal; the descriptor hash is the other.
pub fn closure_fingerprint(closure: &[ClosureEntry]) -> String {
    let mut lines: Vec<String> = closure
        .iter()
        .map(|c| {
            format!("{}/{} {}-{} {}", c.name, c.subpkg, c.version, c.release, c.digest)
        })
        .collect();
    lines.sort();
    lines.dedup();
    let mut h = Sha256::new();
    for l in &lines {
        h.update(l.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Writes composed artifacts into the image store.
pub struct ImagePublisher {
    root: PathBuf,
}

impl ImagePublisher {
    pub fn new(root: PathBuf) -> Self {
        ImagePublisher { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The store subtree for one composition.
    pub fn composition_dir(&self, composition: &str) -> PathBuf {
        self.root.join(composition)
    }

    /// Publish one composed artifact.
    ///
    /// Write order is the contract, and it mirrors the TUF timestamp swap in
    /// `repo-server`: the last rename is the commit point, so a reader
    /// following `latest` never sees a build that lacks its signature.
    ///
    /// 1. rename the staged artifact into `builds/<build-id>/`
    /// 2. write `image.json`, then `image.json.sig`
    /// 3. swap `latest`
    /// 4. rewrite `index.json`
    ///
    /// A crash before (3) leaves an unreferenced build directory, which
    /// retention reaps. A crash between (3) and (4) leaves `index.json` one
    /// build stale, which the next publish corrects. Neither is visible
    /// through `latest` as a broken image.
    pub fn publish(
        &self,
        req: PublishRequest<'_>,
        signer: &dyn SigningService,
    ) -> Result<PublishedImage, Error> {
        let c = req.composition;
        if !c.kind.publishes_artifact() {
            return Err(Error::CompositionInvalid {
                name: c.dir_name.clone(),
                message: format!(
                    "type = \"{}\" produces no artifact; nothing to publish",
                    c.kind.as_str()
                ),
            });
        }

        let comp_dir = self.composition_dir(&c.dir_name);
        let builds = comp_dir.join(BUILDS_DIR);
        mkdirs(&builds)?;

        let build_dir = builds.join(&req.build_id);
        if build_dir.exists() {
            // Build ids are job ids and job ids are unique, so this means a
            // retry over a partial publish. Clear it rather than merging
            // into it: a half-written OCI layout plus a fresh one is not a
            // valid image, and the manifest would hash files from both.
            remove_any(&build_dir)?;
        }
        mkdirs(&build_dir)?;
        let mut orphan_guard = RemoveOnDrop(Some(build_dir.clone()));

        let artifact_name = artifact_file_name(c, &req.staged_artifact);
        let dest = build_dir.join(&artifact_name);
        std::fs::rename(&req.staged_artifact, &dest).map_err(|e| Error::Publish {
            message: format!(
                "move composed artifact {} -> {}: {e} \
                 (staging must share a filesystem with the image store)",
                req.staged_artifact.display(),
                dest.display()
            ),
        })?;

        // Moved before the tree is hashed, and hashed into the same `files`
        // list: a report sitting in a published build unlisted would be
        // unsigned, which is worse than not shipping it at all.
        let mut moved: Vec<PathBuf> = Vec::with_capacity(req.staged_reports.len());
        for report in &req.staged_reports {
            let Some(name) = report.file_name() else { continue };
            let to = build_dir.join(name);
            std::fs::rename(report, &to).map_err(|e| Error::Publish {
                message: format!("move report {} -> {}: {e}", report.display(), to.display()),
            })?;
            moved.push(to);
        }

        let mut files = hash_tree(&build_dir, &dest)?;
        for report in &moved {
            files.push(hash_one(&build_dir, report)?);
        }
        // Re-sorted with the reports in it, for the same reason hash_tree
        // sorts: two publishes of identical bytes produce identical
        // manifests.
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let total_bytes = files.iter().map(|f| f.size).sum();

        let manifest = ImageManifest {
            schema: MANIFEST_SCHEMA,
            composition: c.dir_name.clone(),
            description: c.description.clone(),
            kind: c.kind.as_str().to_string(),
            arch: c.arch.clone(),
            version: c.version.clone(),
            build_id: req.build_id.clone(),
            run_id: req.run_id.clone(),
            started_at: req.started_at.clone(),
            finished_at: req.finished_at.clone(),
            composition_sha256: c.descriptor_sha256.clone(),
            composed_by: req.composed_by.clone(),
            released_at: req.released_at.clone(),
            repos: c.repos.clone(),
            patch: req.patch.clone(),
            closure: req.closure.clone(),
            artifact: artifact_name.clone(),
            files,
            total_bytes,
        };

        // Serialize once and sign those exact bytes. Re-serializing for the
        // signature would let a formatting difference produce a signature
        // over something other than the file on disk.
        let body = serde_json::to_vec_pretty(&manifest).map_err(|e| Error::Publish {
            message: format!("serialize image manifest: {e}"),
        })?;
        let sig = signer.sign_manifest(SigningKeyRole::Image, &body)?;

        write_atomic(&build_dir.join(MANIFEST_FILE), &body)?;
        write_atomic(
            &build_dir.join(SIGNATURE_FILE),
            format!("{} {} {}\n", sig.algorithm, sig.key_id, hex::encode(&sig.bytes)).as_bytes(),
        )?;

        orphan_guard.0 = None;
        swap_latest(&comp_dir, &req.build_id)?;

        let fingerprint = closure_fingerprint(&manifest.closure);
        self.rewrite_index(&c.dir_name)?;

        Ok(PublishedImage {
            build_dir,
            manifest,
            closure_fingerprint: fingerprint,
        })
    }

    /// Read one build's manifest.
    pub fn read_manifest(
        &self,
        composition: &str,
        build_id: &str,
    ) -> Result<ImageManifest, Error> {
        let p = self
            .composition_dir(composition)
            .join(BUILDS_DIR)
            .join(build_id)
            .join(MANIFEST_FILE);
        let bytes = std::fs::read(&p).map_err(|e| Error::Publish {
            message: format!("read {}: {e}", p.display()),
        })?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Publish {
            message: format!("parse {}: {e}", p.display()),
        })
    }

    /// Every build of one composition, newest first, rebuilt from the
    /// manifests on disk.
    ///
    /// The manifests are the source of truth and `index.json` is a cache of
    /// them, so a hand-deleted build or a crashed publish self-corrects on
    /// the next pass instead of leaving the index lying.
    pub fn scan_builds(&self, composition: &str) -> Vec<ImageManifest> {
        let builds = self.composition_dir(composition).join(BUILDS_DIR);
        let Ok(entries) = std::fs::read_dir(&builds) else {
            return Vec::new();
        };
        let mut out: Vec<ImageManifest> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_owned();
                self.read_manifest(composition, &name).ok()
            })
            .collect();
        // Newest first. `finished_at` is RFC3339 with a fixed offset, so a
        // lexical compare is a chronological one; the build id breaks ties
        // so the order is total.
        out.sort_by(|a, b| {
            b.finished_at
                .cmp(&a.finished_at)
                .then_with(|| b.build_id.cmp(&a.build_id))
        });
        out
    }

    /// When `version` of `composition` was first composed, from its retained
    /// builds: a recorded `released_at`, else the earliest `started_at`.
    /// `None` when no retained build carries the label.
    pub fn release_cut(&self, composition: &str, version: &str) -> Option<String> {
        self.scan_builds(composition)
            .into_iter()
            .filter(|m| m.version.as_deref() == Some(version))
            .map(|m| m.released_at.unwrap_or(m.started_at))
            .min()
    }

    /// The build id `latest` points at, if the link resolves.
    pub fn latest_build(&self, composition: &str) -> Option<String> {
        let link = self.composition_dir(composition).join(LATEST_LINK);
        let target = std::fs::read_link(&link).ok()?;
        Some(target.file_name()?.to_str()?.to_owned())
    }

    /// Rewrite `index.json` from the manifests on disk.
    pub fn rewrite_index(&self, composition: &str) -> Result<(), Error> {
        let latest = self.latest_build(composition);
        let index = Index {
            schema: MANIFEST_SCHEMA,
            composition: composition.to_string(),
            builds: self
                .scan_builds(composition)
                .into_iter()
                .map(|m| IndexEntry {
                    latest: latest.as_deref() == Some(m.build_id.as_str()),
                    patched: m.patch.is_some(),
                    closure_fingerprint: closure_fingerprint(&m.closure),
                    build_id: m.build_id,
                    finished_at: m.finished_at,
                    artifact: m.artifact,
                    total_bytes: m.total_bytes,
                    composition_sha256: m.composition_sha256,
                })
                .collect(),
        };
        let body = serde_json::to_vec_pretty(&index).map_err(|e| Error::Publish {
            message: format!("serialize image index: {e}"),
        })?;
        write_atomic(&self.composition_dir(composition).join(INDEX_FILE), &body)
    }

    /// Remove build dirs with no readable manifest once they are older than
    /// [`ORPHAN_GRACE`]; younger ones may be a publish still hashing.
    fn reap_orphans(&self, composition: &str) -> Vec<String> {
        let builds = self.composition_dir(composition).join(BUILDS_DIR);
        let Ok(entries) = std::fs::read_dir(&builds) else {
            return Vec::new();
        };
        let latest = self.latest_build(composition);
        let mut removed = Vec::new();
        for e in entries.flatten() {
            let Some(name) = e.file_name().to_str().map(str::to_owned) else { continue };
            if latest.as_deref() == Some(name.as_str())
                || self.read_manifest(composition, &name).is_ok()
            {
                continue;
            }
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > ORPHAN_GRACE);
            if !old {
                continue;
            }
            match remove_any(&e.path()) {
                Ok(()) => removed.push(name),
                Err(e) => eprintln!("image reap: {e}"),
            }
        }
        removed
    }

    /// Reap all but the newest `keep` builds of one composition.
    ///
    /// `latest` is never reaped, even when it falls outside the window: a
    /// composition whose recent builds all failed keeps serving its last
    /// good image. Returns the build ids removed.
    /// Every composition with a directory in this store, sorted.
    pub fn compositions(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|n| !n.starts_with('.'))
            .collect();
        out.sort();
        out
    }

    /// Remove one build, `latest` included: the link moves to the newest
    /// build left, and a composition with none left goes entirely. `false`
    /// when there was no such build.
    pub fn remove_build(&self, composition: &str, build_id: &str) -> Result<bool, Error> {
        let dir = self.composition_dir(composition).join(BUILDS_DIR).join(build_id);
        if std::fs::symlink_metadata(&dir).is_err() {
            return Ok(false);
        }
        remove_any(&dir)?;
        let comp_dir = self.composition_dir(composition);
        match self.scan_builds(composition).first() {
            None => remove_any(&comp_dir)?,
            Some(newest) => {
                let live = self
                    .latest_build(composition)
                    .is_some_and(|l| comp_dir.join(BUILDS_DIR).join(l).is_dir());
                if !live {
                    swap_latest(&comp_dir, &newest.build_id)?;
                }
                self.rewrite_index(composition)?;
            }
        }
        Ok(true)
    }

    /// Remove a composition's whole subtree; the builds it held, newest
    /// first.
    pub fn remove_composition(&self, composition: &str) -> Result<Vec<String>, Error> {
        let ids = self.scan_builds(composition).into_iter().map(|m| m.build_id).collect();
        let dir = self.composition_dir(composition);
        if std::fs::symlink_metadata(&dir).is_ok() {
            remove_any(&dir)?;
        }
        Ok(ids)
    }

    pub fn reap(&self, composition: &str, keep: usize) -> Result<Vec<String>, Error> {
        let keep = keep.max(1);
        let builds = self.scan_builds(composition);
        if builds.len() <= keep {
            return Ok(self.reap_orphans(composition));
        }
        let latest = self.latest_build(composition);

        let orphans = self.reap_orphans(composition);
        let mut removed = Vec::new();
        for m in builds.into_iter().skip(keep) {
            if latest.as_deref() == Some(m.build_id.as_str()) {
                continue;
            }
            let dir = self
                .composition_dir(composition)
                .join(BUILDS_DIR)
                .join(&m.build_id);
            remove_any(&dir)?;
            removed.push(m.build_id);
        }
        if !removed.is_empty() {
            self.rewrite_index(composition)?;
        }
        removed.extend(orphans);
        Ok(removed)
    }
}

/// Removes a half-published build dir on an early return; cleared once
/// the build is complete enough for `latest` to name it.
struct RemoveOnDrop(Option<PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = remove_any(&p);
        }
    }
}

/// What the artifact is called inside the build directory.
///
/// The staged name is kept when it already carries the right extension,
/// so `pkg compose`'s own naming survives; otherwise the composition name
/// plus the kind's extension. An `oci` artifact is a directory and takes
/// the composition's name bare.
fn artifact_file_name(c: &CompositionRef, staged: &Path) -> String {
    match c.artifact_extension() {
        Some(ext) => {
            let staged_name = staged.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if staged_name.ends_with(&format!(".{ext}")) {
                staged_name.to_string()
            } else {
                format!("{}.{ext}", c.dir_name)
            }
        }
        None => c.dir_name.clone(),
    }
}

/// Hash every file of the artifact, relative to the build directory.
fn hash_one(build_dir: &Path, p: &Path) -> Result<ArtifactFile, Error> {
    let rel = p
        .strip_prefix(build_dir)
        .unwrap_or(p)
        .to_string_lossy()
        .into_owned();
    let mut h = Sha256::new();
    let size = std::fs::File::open(p)
        .and_then(|mut f| std::io::copy(&mut f, &mut h))
        .map_err(|e| Error::Publish {
            message: format!("hash {}: {e}", p.display()),
        })?;
    Ok(ArtifactFile {
        path: rel,
        sha256: hex::encode(h.finalize()),
        size,
    })
}

fn hash_tree(build_dir: &Path, artifact: &Path) -> Result<Vec<ArtifactFile>, Error> {
    let mut out = Vec::new();
    walk(artifact, &mut |p: &Path| {
        out.push(hash_one(build_dir, p)?);
        Ok(())
    })?;
    // Sorted so two publishes of identical bytes produce identical
    // manifests -- the reproducibility claim has to survive readdir order.
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn walk(p: &Path, f: &mut dyn FnMut(&Path) -> Result<(), Error>) -> Result<(), Error> {
    if p.is_dir() {
        let entries = std::fs::read_dir(p).map_err(|e| Error::Publish {
            message: format!("read dir {}: {e}", p.display()),
        })?;
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for c in paths {
            walk(&c, f)?;
        }
        Ok(())
    } else {
        f(p)
    }
}

/// Point `<comp_dir>/latest` at `builds/<build_id>`, atomically.
///
/// A symlink cannot be renamed onto an existing one, so this writes a
/// uniquely-named temporary link and renames it over -- the same trick the
/// topology writer uses for its file. A reader that follows `latest` sees
/// either the old target or the new one, never nothing.
fn swap_latest(comp_dir: &Path, build_id: &str) -> Result<(), Error> {
    let link = comp_dir.join(LATEST_LINK);
    let tmp = comp_dir.join(format!(".{LATEST_LINK}.{build_id}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let target = PathBuf::from(BUILDS_DIR).join(build_id);
    std::os::unix::fs::symlink(&target, &tmp).map_err(|e| Error::Publish {
        message: format!("link {} -> {}: {e}", tmp.display(), target.display()),
    })?;
    std::fs::rename(&tmp, &link).map_err(|e| Error::Publish {
        message: format!("swap {}: {e}", link.display()),
    })
}

fn write_atomic(path: &Path, body: &[u8]) -> Result<(), Error> {
    repo_layout::atomic_write(path, body).map_err(|e| Error::Publish {
        message: format!("write {}: {e}", path.display()),
    })
}

fn mkdirs(p: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(p).map_err(|e| Error::Publish {
        message: format!("create {}: {e}", p.display()),
    })
}

fn remove_any(p: &Path) -> Result<(), Error> {
    // remove_tree, not remove_dir_all: a composed tree carries directories
    // a prebake trigger left 0555, and their entries cannot be unlinked
    // until write permission comes back. See worker_compose::remove_tree.
    let r = if p.is_dir() {
        crate::worker_compose::remove_tree(p)
    } else {
        std::fs::remove_file(p)
    };
    r.map_err(|e| Error::Publish {
        message: format!("remove {}: {e}", p.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compositions::Kind;
    use crate::signing_hot::HotSigningService;

    #[test]
    fn concurrent_index_writes_both_land_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(INDEX_FILE);
        let bodies = [vec![b'a'; 64 * 1024], vec![b'b'; 64 * 1024]];
        std::thread::scope(|sc| {
            for body in &bodies {
                let path = &path;
                sc.spawn(move || {
                    for _ in 0..50 {
                        write_atomic(path, body).expect("concurrent write");
                    }
                });
            }
        });
        let got = std::fs::read(&path).unwrap();
        assert!(bodies.contains(&got), "index must be one whole body");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(leftovers.len(), 1, "no tmp file may be left behind");
    }

    #[test]
    fn hash_one_streams_a_multi_mib_file_and_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.img");
        let bytes: Vec<u8> = (0..3 * 1024 * 1024 + 7).map(|i| (i % 251) as u8).collect();
        std::fs::write(&big, &bytes).unwrap();
        let f = hash_one(dir.path(), &big).unwrap();
        assert_eq!(f.path, "big.img");
        assert_eq!(f.size, bytes.len() as u64);
        assert_eq!(f.sha256, hex::encode(Sha256::digest(&bytes)));

        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        let f = hash_one(dir.path(), &empty).unwrap();
        assert_eq!(f.size, 0);
        assert_eq!(
            f.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(hash_one(dir.path(), &dir.path().join("missing")).is_err());
    }

    fn comp(name: &str, kind: Kind) -> CompositionRef {
        CompositionRef {
            dir_name: name.to_string(),
            declared_name: name.to_string(),
            description: "a test composition".into(),
            kind,
            arch: Some("x86_64".into()),
            version: Some("2026.09".into()),
            path: PathBuf::from("/nowhere/composition.toml"),
            descriptor_sha256: "a".repeat(64),
            disk_format: None,
            repos: vec![RepoRef {
                name: "Sandcastle-Base".into(),
                path: None,
                url: Some("http://ur-build.lan/Sandcastle/Base".into()),
                trust_key: Some("9c8084eb".into()),
                trust_key_file: None,
            }],
        }
    }

    fn closure() -> Vec<ClosureEntry> {
        vec![
            ClosureEntry {
                name: "glibc".into(),
                subpkg: "lib".into(),
                version: "2.41".into(),
                release: 3,
                digest: "d1".into(),
            },
            ClosureEntry {
                name: "bash".into(),
                subpkg: "bin".into(),
                version: "5.3".into(),
                release: 1,
                digest: "d2".into(),
            },
        ]
    }

    fn signer() -> HotSigningService {
        HotSigningService::new().with_image_seed([7u8; 32])
    }

    /// Compose into a staging dir on the same filesystem as the store, the
    /// way the worker does.
    fn staged(root: &Path, name: &str, body: &[u8]) -> PathBuf {
        let dir = root.join("staging");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn req<'a>(
        c: &'a CompositionRef,
        build: &str,
        artifact: PathBuf,
        finished: &str,
    ) -> PublishRequest<'a> {
        PublishRequest {
            composition: c,
            build_id: build.to_string(),
            run_id: format!("run-{build}"),
            started_at: "2026-09-06T00:00:00Z".into(),
            finished_at: finished.to_string(),
            composed_by: "pkg 0.0.9".into(),
            released_at: None,
            closure: closure(),
            staged_artifact: artifact,
            staged_reports: Vec::new(),
            patch: None,
        }
    }

    /// The reports ship with the image, and are covered by the same
    /// signature: they are hashed into `image.json`, and `image.json.sig`
    /// signs that. No second key, no second step, and no unsigned file in a
    /// published build.
    /// A release is cut by its first build: the earliest start among the
    /// retained builds at the label, or the time one of them recorded.
    #[test]
    fn a_release_is_cut_by_its_first_retained_build() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        assert_eq!(pubr.release_cut("generic-cloud", "2026.09"), None);
        let publish = |build: &str, started: &str, released: Option<&str>, c: &CompositionRef| {
            let mut r = req(c, build, staged(tmp.path(), "generic-cloud.qcow2", b"d"), "2026-09-07T00:00:00Z");
            r.started_at = started.into();
            r.released_at = released.map(str::to_string);
            pubr.publish(r, &signer()).unwrap();
        };
        publish("j-2", "2026-09-06T05:00:00Z", None, &c);
        publish("j-1", "2026-09-06T03:00:00Z", None, &c);
        assert_eq!(pubr.release_cut("generic-cloud", "2026.09").as_deref(), Some("2026-09-06T03:00:00Z"));
        publish("j-3", "2026-09-06T06:00:00Z", Some("2026-09-01T00:00:00Z"), &c);
        assert_eq!(pubr.release_cut("generic-cloud", "2026.09").as_deref(), Some("2026-09-01T00:00:00Z"));
        let next = CompositionRef { version: Some("2026.10".into()), ..comp("generic-cloud", Kind::Disk) };
        publish("j-4", "2026-10-02T00:00:00Z", None, &next);
        assert_eq!(pubr.release_cut("generic-cloud", "2026.10").as_deref(), Some("2026-10-02T00:00:00Z"));
        assert_eq!(pubr.release_cut("generic-cloud", "2026.11"), None);
    }

    #[test]
    fn reports_publish_beside_the_artifact_and_land_in_the_signed_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        let a = staged(tmp.path(), "generic-cloud.qcow2", b"disk bytes");
        let reports = vec![
            staged(tmp.path(), "generic-cloud.qcow2.spdx.json", b"{\"spdxVersion\":\"SPDX-2.3\"}"),
            staged(tmp.path(), "generic-cloud.qcow2.cdx.json", b"{\"bomFormat\":\"CycloneDX\"}"),
            staged(tmp.path(), "generic-cloud.qcow2.licenses.json", b"{\"schema\":1}"),
        ];
        let mut r = req(&c, "j-1", a, "2026-09-06T01:00:00Z");
        r.staged_reports = reports;

        let out = pubr.publish(r, &signer()).unwrap();

        for name in [
            "generic-cloud.qcow2.spdx.json",
            "generic-cloud.qcow2.cdx.json",
            "generic-cloud.qcow2.licenses.json",
        ] {
            assert!(out.build_dir.join(name).is_file(), "{name} not published");
            let listed = out.manifest.files.iter().find(|f| f.path == name);
            let listed = listed.unwrap_or_else(|| panic!("{name} missing from image.json files"));
            assert_eq!(listed.sha256.len(), 64);
            assert!(listed.size > 0);
        }
        // The artifact is still the artifact; a report is not it.
        assert_eq!(out.manifest.artifact, "generic-cloud.qcow2");
        // Manifest and signature are not hashed into files, so the count is
        // the artifact plus its three reports.
        assert_eq!(out.manifest.files.len(), 4);

        // And the signature really covers those hashes.
        let body = std::fs::read(out.build_dir.join(MANIFEST_FILE)).unwrap();
        let parsed: ImageManifest = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.files, out.manifest.files);
    }

    #[test]
    fn a_patched_build_says_so_in_its_manifest_and_index_row() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("live-usb", Kind::Disk);
        let a = staged(tmp.path(), "live-usb.img", b"plain");
        pubr.publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer()).unwrap();
        let a = staged(tmp.path(), "live-usb.img", b"patched");
        let mut r = req(&c, "j-2", a, "2026-09-06T02:00:00Z");
        r.patch = Some("[packages.append]\nneeded = [\"htop\"]\n".into());
        pubr.publish(r, &signer()).unwrap();

        let m = pubr.read_manifest("live-usb", "j-2").unwrap();
        assert_eq!(m.patch.as_deref(), Some("[packages.append]\nneeded = [\"htop\"]\n"));
        assert_eq!(pubr.read_manifest("live-usb", "j-1").unwrap().patch, None);
        let index: serde_json::Value = serde_json::from_slice(
            &std::fs::read(tmp.path().join("images/live-usb").join(INDEX_FILE)).unwrap(),
        )
        .unwrap();
        let rows = index["builds"].as_array().unwrap();
        assert_eq!(rows[0]["build_id"], "j-2");
        assert_eq!(rows[0]["patched"], true);
        assert!(rows[1].get("patched").is_none(), "an unpatched row stays as it was");
    }

    /// A composer too old for the flags writes none, and the image publishes
    /// exactly as it did before they existed.
    #[test]
    fn no_reports_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        let a = staged(tmp.path(), "generic-cloud.qcow2", b"disk bytes");
        let out = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer())
            .unwrap();
        assert_eq!(out.manifest.files.len(), 1);
    }

    #[test]
    fn a_publish_lands_artifact_manifest_signature_latest_and_index() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        let a = staged(tmp.path(), "generic-cloud.qcow2", b"disk bytes");

        let out = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer())
            .unwrap();

        assert!(out.build_dir.join("generic-cloud.qcow2").is_file());
        assert!(out.build_dir.join(MANIFEST_FILE).is_file());
        assert!(out.build_dir.join(SIGNATURE_FILE).is_file());

        let m = pubr.read_manifest("generic-cloud", "j-1").unwrap();
        assert_eq!(m.schema, MANIFEST_SCHEMA);
        assert_eq!(m.kind, "disk");
        assert_eq!(m.composed_by, "pkg 0.0.9");
        assert_eq!(m.composition_sha256, "a".repeat(64));
        assert_eq!(m.files.len(), 1);
        assert_eq!(m.files[0].path, "generic-cloud.qcow2");
        assert_eq!(m.total_bytes, 10);
        // The repos are transcribed onto the artifact so an operator reading
        // image.json need not go find the descriptor.
        assert_eq!(m.repos.len(), 1);
        assert_eq!(m.repos[0].name, "Sandcastle-Base");
        // The closure is recorded in full, not fingerprinted: a year from
        // now the question is "did this ship the vulnerable glibc".
        assert_eq!(m.closure.len(), 2);

        assert_eq!(pubr.latest_build("generic-cloud").as_deref(), Some("j-1"));

        let idx: Index = serde_json::from_slice(
            &std::fs::read(pubr.composition_dir("generic-cloud").join(INDEX_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(idx.builds.len(), 1);
        assert!(idx.builds[0].latest);
        assert_eq!(idx.builds[0].closure_fingerprint, out.closure_fingerprint);
    }

    /// The signature must be over the bytes actually on disk. Signing a
    /// re-serialization would let a formatting difference produce a
    /// signature over something the file does not say.
    #[test]
    fn the_signature_verifies_against_the_manifest_file_verbatim() {
        use ed25519_dalek::{Signature as Sig, Verifier, VerifyingKey};

        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("container-base", Kind::Oci);
        let a = staged(tmp.path(), "container-base", b"");
        std::fs::remove_file(&a).unwrap();
        std::fs::create_dir_all(a.join("blobs/sha256")).unwrap();
        std::fs::write(a.join("oci-layout"), b"{}").unwrap();
        std::fs::write(a.join("blobs/sha256/deadbeef"), b"layer").unwrap();

        let s = signer();
        let out = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &s)
            .unwrap();

        let body = std::fs::read(out.build_dir.join(MANIFEST_FILE)).unwrap();
        let sig_line = std::fs::read_to_string(out.build_dir.join(SIGNATURE_FILE)).unwrap();
        let hexsig = sig_line.split_whitespace().nth(2).unwrap();

        let pk = VerifyingKey::from_bytes(&s.public_key(SigningKeyRole::Image).unwrap()).unwrap();
        let raw: Vec<u8> = (0..hexsig.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hexsig[i..i + 2], 16).unwrap())
            .collect();
        pk.verify(&body, &Sig::from_slice(&raw).unwrap()).expect("signature over image.json");
    }

    /// An OCI artifact is a directory, and every blob in it has to be
    /// covered -- one signature over a manifest that hashes every file is
    /// what makes that work.
    #[test]
    fn an_oci_layout_is_hashed_file_by_file() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("container-base", Kind::Oci);

        let a = tmp.path().join("staging/container-base");
        std::fs::create_dir_all(a.join("blobs/sha256")).unwrap();
        std::fs::write(a.join("oci-layout"), b"{}").unwrap();
        std::fs::write(a.join("index.json"), b"{}").unwrap();
        std::fs::write(a.join("blobs/sha256/aa"), b"layer-a").unwrap();
        std::fs::write(a.join("blobs/sha256/bb"), b"layer-b").unwrap();

        let out = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer())
            .unwrap();

        let paths: Vec<&str> = out.manifest.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "container-base/blobs/sha256/aa",
                "container-base/blobs/sha256/bb",
                "container-base/index.json",
                "container-base/oci-layout",
            ],
            "sorted, and relative to the build dir"
        );
        assert_eq!(out.manifest.artifact, "container-base");
    }

    #[test]
    fn latest_moves_to_the_newest_publish() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);

        for (id, t) in [("j-1", "2026-09-06T01:00:00Z"), ("j-2", "2026-09-06T02:00:00Z")] {
            let a = staged(tmp.path(), "generic-cloud.qcow2", id.as_bytes());
            pubr.publish(req(&c, id, a, t), &signer()).unwrap();
        }

        assert_eq!(pubr.latest_build("generic-cloud").as_deref(), Some("j-2"));
        // Both builds survive; latest is a pointer, not a mover.
        assert_eq!(pubr.scan_builds("generic-cloud").len(), 2);
        // Newest first.
        let ids: Vec<String> =
            pubr.scan_builds("generic-cloud").into_iter().map(|m| m.build_id).collect();
        assert_eq!(ids, ["j-2", "j-1"]);
    }

    #[test]
    fn retention_keeps_n_and_never_reaps_latest() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);

        for (id, t) in [
            ("j-1", "2026-09-06T01:00:00Z"),
            ("j-2", "2026-09-06T02:00:00Z"),
            ("j-3", "2026-09-06T03:00:00Z"),
        ] {
            let a = staged(tmp.path(), "generic-cloud.qcow2", id.as_bytes());
            pubr.publish(req(&c, id, a, t), &signer()).unwrap();
        }

        let removed = pubr.reap("generic-cloud", 2).unwrap();
        assert_eq!(removed, ["j-1"]);
        assert_eq!(pubr.scan_builds("generic-cloud").len(), 2);
        // The index is rewritten, not left claiming a build that is gone.
        let idx: Index = serde_json::from_slice(
            &std::fs::read(pubr.composition_dir("generic-cloud").join(INDEX_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(idx.builds.len(), 2);
    }

    fn three_builds(tmp: &Path) -> ImagePublisher {
        let pubr = ImagePublisher::new(tmp.join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        for (id, t) in [
            ("j-1", "2026-09-06T01:00:00Z"),
            ("j-2", "2026-09-06T02:00:00Z"),
            ("j-3", "2026-09-06T03:00:00Z"),
        ] {
            let a = staged(tmp, "generic-cloud.qcow2", id.as_bytes());
            pubr.publish(req(&c, id, a, t), &signer()).unwrap();
        }
        pubr
    }

    fn indexed(pubr: &ImagePublisher) -> Vec<(String, bool)> {
        let idx: Index = serde_json::from_slice(
            &std::fs::read(pubr.composition_dir("generic-cloud").join(INDEX_FILE)).unwrap(),
        )
        .unwrap();
        idx.builds.into_iter().map(|b| (b.build_id, b.latest)).collect()
    }

    #[test]
    fn removing_latest_moves_it_to_the_newest_left() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = three_builds(tmp.path());

        assert!(pubr.remove_build("generic-cloud", "j-3").unwrap());
        assert_eq!(pubr.latest_build("generic-cloud").as_deref(), Some("j-2"));
        assert_eq!(indexed(&pubr), [("j-2".into(), true), ("j-1".into(), false)]);

        assert!(pubr.remove_build("generic-cloud", "j-1").unwrap());
        assert_eq!(indexed(&pubr), [("j-2".into(), true)]);
        assert!(!pubr.remove_build("generic-cloud", "j-9").unwrap(), "no such build");
    }

    #[test]
    fn removing_the_last_build_removes_the_composition() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = three_builds(tmp.path());
        for id in ["j-1", "j-2", "j-3"] {
            pubr.remove_build("generic-cloud", id).unwrap();
        }
        assert!(!pubr.composition_dir("generic-cloud").exists());
        assert!(pubr.compositions().is_empty());
    }

    #[test]
    fn remove_composition_names_every_build_it_took() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = three_builds(tmp.path());
        std::fs::create_dir_all(tmp.path().join("images/.staging-j-4")).unwrap();
        assert_eq!(pubr.compositions(), ["generic-cloud"]);
        assert_eq!(pubr.remove_composition("generic-cloud").unwrap(), ["j-3", "j-2", "j-1"]);
        assert!(!pubr.composition_dir("generic-cloud").exists());
        assert!(pubr.remove_composition("generic-cloud").unwrap().is_empty());
    }

    #[test]
    fn a_failed_publish_removes_its_build_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        let a = staged(tmp.path(), "generic-cloud.qcow2", b"img");
        let unkeyed = HotSigningService::new();
        assert!(pubr.publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &unkeyed).is_err());
        let builds = pubr.composition_dir("generic-cloud").join(BUILDS_DIR);
        assert!(!builds.join("j-1").exists(), "half-published build dir must go");
    }

    #[test]
    fn reap_removes_old_manifestless_build_dirs_and_keeps_fresh_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        let a = staged(tmp.path(), "generic-cloud.qcow2", b"img");
        pubr.publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer()).unwrap();

        let builds = pubr.composition_dir("generic-cloud").join(BUILDS_DIR);
        let stale = builds.join("j-stale");
        let fresh = builds.join("j-fresh");
        for d in [&stale, &fresh] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("generic-cloud.qcow2"), b"partial").unwrap();
        }
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::open(&stale).unwrap().set_modified(two_hours_ago).unwrap();

        let removed = pubr.reap("generic-cloud", 2).unwrap();
        assert_eq!(removed, ["j-stale"]);
        assert!(!stale.exists());
        assert!(fresh.exists(), "a young dir may be a publish still hashing");
        assert!(builds.join("j-1").exists());
    }

    /// A composition whose recent builds all failed keeps serving its last
    /// good image, even when that build is older than the retention window.
    #[test]
    fn latest_survives_falling_outside_the_retention_window() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);

        for (id, t) in [
            ("j-1", "2026-09-06T01:00:00Z"),
            ("j-2", "2026-09-06T02:00:00Z"),
            ("j-3", "2026-09-06T03:00:00Z"),
        ] {
            let a = staged(tmp.path(), "generic-cloud.qcow2", id.as_bytes());
            pubr.publish(req(&c, id, a, t), &signer()).unwrap();
        }
        // Force latest back to the oldest, as if the two newer builds were
        // published and then found bad.
        swap_latest(&pubr.composition_dir("generic-cloud"), "j-1").unwrap();

        let removed = pubr.reap("generic-cloud", 1).unwrap();
        assert_eq!(removed, ["j-2"], "j-1 is latest and must be spared");
        assert!(pubr.read_manifest("generic-cloud", "j-1").is_ok());
        assert_eq!(pubr.latest_build("generic-cloud").as_deref(), Some("j-1"));
    }

    /// The manifests on disk are the source of truth; index.json caches
    /// them. A hand-deleted build must self-correct rather than leave the
    /// index lying about what is there.
    #[test]
    fn the_index_is_rebuilt_from_manifests_not_trusted() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("generic-cloud", Kind::Disk);
        for (id, t) in [("j-1", "2026-09-06T01:00:00Z"), ("j-2", "2026-09-06T02:00:00Z")] {
            let a = staged(tmp.path(), "generic-cloud.qcow2", id.as_bytes());
            pubr.publish(req(&c, id, a, t), &signer()).unwrap();
        }

        std::fs::remove_dir_all(
            pubr.composition_dir("generic-cloud").join(BUILDS_DIR).join("j-1"),
        )
        .unwrap();
        pubr.rewrite_index("generic-cloud").unwrap();

        let idx: Index = serde_json::from_slice(
            &std::fs::read(pubr.composition_dir("generic-cloud").join(INDEX_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(idx.builds.len(), 1);
        assert_eq!(idx.builds[0].build_id, "j-2");
    }

    /// A retry over a half-written build must not merge into it: a partial
    /// OCI layout plus a fresh one is not a valid image, and the manifest
    /// would hash files from both.
    #[test]
    fn republishing_a_build_id_replaces_it_rather_than_merging() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("container-base", Kind::Oci);

        let a = tmp.path().join("staging/container-base");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::write(a.join("stale-blob"), b"x").unwrap();
        pubr.publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer()).unwrap();

        let b = tmp.path().join("staging2/container-base");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("fresh-blob"), b"y").unwrap();
        let out = pubr
            .publish(req(&c, "j-1", b, "2026-09-06T02:00:00Z"), &signer())
            .unwrap();

        let paths: Vec<&str> = out.manifest.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["container-base/fresh-blob"]);
    }

    #[test]
    fn an_fhs_composition_is_refused_rather_than_publishing_an_empty_build() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("live-system", Kind::Fhs);
        let a = staged(tmp.path(), "live-system", b"");

        let err = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer())
            .unwrap_err();
        assert!(format!("{err}").contains("no artifact"), "{err}");
    }

    #[test]
    fn a_pins_composition_publishes_its_pins_file_as_the_artifact() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("baremetal", Kind::Pins);
        let a = staged(tmp.path(), "baremetal.pins.toml", b"schema = 1\n");

        let out = pubr
            .publish(req(&c, "j-1", a, "2026-09-06T01:00:00Z"), &signer())
            .unwrap();

        assert!(out.build_dir.join("baremetal.pins.toml").is_file());
        let m = pubr.read_manifest("baremetal", "j-1").unwrap();
        assert_eq!(m.kind, "pins");
        assert_eq!(m.artifact, "baremetal.pins.toml");
        assert_eq!(pubr.latest_build("baremetal").as_deref(), Some("j-1"));
    }

    #[test]
    fn a_squashfs_composition_publishes_its_image_as_the_artifact() {
        let tmp = tempfile::tempdir().unwrap();
        let pubr = ImagePublisher::new(tmp.path().join("images"));
        let c = comp("appliance-root", Kind::Squashfs);
        let a = staged(tmp.path(), "appliance-root.squashfs", b"hsqs image bytes");
        let mut r = req(&c, "j-1", a, "2026-09-06T01:00:00Z");
        r.staged_reports = vec![staged(
            tmp.path(),
            "appliance-root.squashfs.spdx.json",
            b"{\"spdxVersion\":\"SPDX-2.3\"}",
        )];

        let out = pubr.publish(r, &signer()).unwrap();

        assert!(out.build_dir.join("appliance-root.squashfs").is_file());
        let m = pubr.read_manifest("appliance-root", "j-1").unwrap();
        assert_eq!(m.kind, "squashfs");
        assert_eq!(m.artifact, "appliance-root.squashfs");
        let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "appliance-root.squashfs",
                "appliance-root.squashfs.spdx.json"
            ]
        );
        assert_eq!(pubr.latest_build("appliance-root").as_deref(), Some("j-1"));
    }

    #[test]
    fn the_closure_fingerprint_ignores_order_but_not_content() {
        let mut reordered = closure();
        reordered.reverse();
        assert_eq!(closure_fingerprint(&closure()), closure_fingerprint(&reordered));

        // A rebuild at the same N-V-R still moves the digest, and that is
        // exactly the drift a version-only fingerprint would miss.
        let mut rebuilt = closure();
        rebuilt[0].digest = "d1-rebuilt".into();
        assert_ne!(closure_fingerprint(&closure()), closure_fingerprint(&rebuilt));

        // So does a release bump.
        let mut bumped = closure();
        bumped[0].release = 4;
        assert_ne!(closure_fingerprint(&closure()), closure_fingerprint(&bumped));
    }
}
