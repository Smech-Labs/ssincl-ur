//! Local-packages read endpoint.
//!
//! `GET /local/packages` -- not proxied; dispatch-web reads each
//! configured stage repo's TUF `targets.json` directly (no fetch
//! through the dispatcher, no network) and projects it into a
//! grouped wire shape: package -> subpackage -> versions. Each
//! version row carries the source repo name so the SPA can label
//! cross-repo views.
//!
//! Two source modes:
//!
//! - **Multi-repo (default).** When `LocalPackages.repo_root` is
//!   set (every trivial-startup data tree), enumerates every
//!   immediate child of `<repo_root>` carrying
//!   `metadata/targets.json` and unions their target lists. The
//!   handler accepts `?repo=<name>` to narrow to one repo.
//! - **Override (legacy).** When `--stage-repo <path>` was passed
//!   and `repo_root` is unset, the single `metadata_dir` is used
//!   and the repo name is derived from the parent directory's
//!   basename (or `unknown` if the path is unusual).
//!
//! Schema knowledge is intentionally narrow: only `signed.targets`
//! is parsed. Target paths of the form
//! `pkgs/<name>/<sub>/<ver>/<rel>/<arch>/pkg-meta` group into the
//! tree; anything else lands in `skipped_targets`. Signatures are
//! not verified here -- the catalog view validates the
//! catalog->trust-root chain, and the dedicated `/local/trust`
//! endpoint covers TUF role verification.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server.
///
/// - `repo_root` drives the multi-repo enumeration used by the
///   normal `/local/packages` flow.
/// - `metadata_dir` is the legacy single-repo pin used by
///   `--stage-repo` overrides and the `/contents` drill-down.
///
/// Both `None` disables the endpoint; either-or-both set wires the
/// available modes (the handler picks).
#[derive(Clone, Default)]
pub struct LocalPackages {
    pub metadata_dir: Option<Arc<PathBuf>>,
    pub repo_root: Option<Arc<PathBuf>>,
    /// Scratch-publish root (`Layout::scratch_repos()`). When set,
    /// the `/contents` endpoint accepts `?scratch=<job_id>` to read
    /// pkg-meta from `<scratch_root>/<job_id>/` instead of the stage
    /// repo -- used by the designer target page to show the build
    /// outputs that led to a promotion proposal before promotion
    /// actually copies them into the stage repo.
    pub scratch_root: Option<Arc<PathBuf>>,
    /// Per-closure store parent (`<data-dir>/designer/closures/`).
    /// A designer closure member publishes into
    /// `<closures_root>/<closure>/store/pkgs/...` keyed by N-V-R, so
    /// the per-job `scratch_root` never holds it. The `/contents`
    /// `?scratch=<job_id>` path scans here when the per-job scratch dir
    /// has no matching pkg-meta.
    pub closures_root: Option<Arc<PathBuf>>,
}

impl LocalPackages {
    /// Resolve the stage_root that holds
    /// `pkgs/<name>/<sub...>/<version>/<release>/<arch>/pkg-meta` for a
    /// scratch job. A bare scratch dispatch publishes into the per-job
    /// dir `<scratch_root>/<job_id>/`; a designer closure member
    /// publishes into a per-closure store keyed by N-V-R. Prefer the
    /// per-job dir when it carries the N-V-R, else the first closure
    /// store under `closures_root` that does. Falls back to the per-job
    /// dir (for a coherent not-found message) when neither matches.
    pub fn scratch_contents_root(
        &self,
        job_id: &str,
        name: &str,
        version: &str,
        release: u32,
    ) -> Option<PathBuf> {
        if ![job_id, name, version].iter().all(|c| repo_layout::is_safe_path_component(c)) {
            return None;
        }
        let per_job = self.scratch_root.as_deref().map(|r| r.join(job_id));
        if let Some(ref dir) = per_job {
            if root_has_nvr(dir, name, version, release) {
                return Some(dir.clone());
            }
        }
        if let Some(closures) = self.closures_root.as_deref() {
            if let Some(store) = closure_store_for_nvr(closures, name, version, release) {
                return Some(store);
            }
        }
        per_job
    }
}

/// First per-closure store under `closures_root` whose `store/` holds
/// the N-V-R. Stores are `<closures_root>/<closure>/store`; a closure
/// member's build lands there keyed by N-V-R (not job-id). Sorted so
/// the choice is deterministic when more than one store carries it
/// (contents are content-addressed and identical, so any is correct).
pub(crate) fn closure_store_for_nvr(
    closures_root: &Path,
    name: &str,
    version: &str,
    release: u32,
) -> Option<PathBuf> {
    let rd = std::fs::read_dir(closures_root).ok()?;
    let mut stores: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path().join("store"))
        .filter(|s| root_has_nvr(s, name, version, release))
        .collect();
    stores.sort();
    stores.into_iter().next()
}

/// True when `<root>/pkgs/<name>/.../<version>/<release>/<arch>/pkg-meta`
/// exists for some arch. The subpkg segment is variable-depth, so walk
/// `pkgs/<name>` looking for a `pkg-meta` whose grandparent is `release`
/// and great-grandparent is `version`.
pub(crate) fn root_has_nvr(root: &Path, name: &str, version: &str, release: u32) -> bool {
    let pkgs_name = root.join("pkgs").join(name);
    if !pkgs_name.is_dir() {
        return false;
    }
    let release = release.to_string();
    let mut stack = vec![pkgs_name];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
                let rel_ok = p
                    .parent()
                    .and_then(|arch| arch.parent())
                    .and_then(|r| r.file_name())
                    .and_then(|s| s.to_str())
                    == Some(release.as_str());
                let ver_ok = p
                    .parent()
                    .and_then(|arch| arch.parent())
                    .and_then(|r| r.parent())
                    .and_then(|v| v.file_name())
                    .and_then(|s| s.to_str())
                    == Some(version);
                if rel_ok && ver_ok {
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackagesView {
    pub repos_included: Vec<RepoInclusionView>,
    pub packages: Vec<PackageView>,
    pub totals: Totals,
    pub skipped_targets: u64,
}

impl PackagesView {
    /// Keep only the package called `name`, with totals to match.
    pub fn retain_name(&mut self, name: &str) {
        self.packages.retain(|p| p.name == name);
        self.totals = Totals {
            packages: self.packages.len() as u64,
            subpackages: self.packages.iter().map(|p| p.subpackages.len() as u64).sum(),
            versions: self.packages.iter().map(|p| p.total_versions).sum(),
        };
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoInclusionView {
    pub name: String,
    pub metadata_dir: String,
    pub tuf_version: u64,
    pub tuf_expires: String,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct Totals {
    pub packages: u64,
    pub subpackages: u64,
    pub versions: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackageView {
    pub name: String,
    pub subpackages: Vec<SubpackageView>,
    pub total_versions: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SubpackageView {
    pub name: String,
    pub versions: Vec<VersionView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VersionView {
    pub repo: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// `pkg-data` tar.zst blob size (`[payload].size`).
    pub compressed: u64,
    /// Unpacked payload size: sum of every regular file's recorded size.
    pub uncompressed: u64,
    pub sha256: String,
    /// The N-V-R the repo's pin file names as current for this name.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
}

#[derive(Debug, Deserialize)]
struct TargetsFile {
    signed: TargetsSigned,
}

/// The cold full-history index (`metadata/archive.json`): the complete
/// `pkgs/.../pkg-meta` target map, from which the packages view reads every
/// version. Not a signed role -- a plain `{"targets": {...}}` blob.
#[derive(Debug, Deserialize)]
struct ArchiveFile {
    #[serde(default)]
    targets: BTreeMap<String, TargetMeta>,
}

#[derive(Debug, Deserialize)]
struct TargetsSigned {
    #[serde(default)]
    version: u64,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    targets: BTreeMap<String, TargetMeta>,
}

#[derive(Debug, Deserialize)]
struct TargetMeta {
    #[serde(default)]
    hashes: BTreeMap<String, String>,
    /// TUF target `custom`: carries denormalized payload sizes for
    /// `pkgs/...` targets published by repo-server. Kept as an opaque
    /// Value so a target with no/other custom never fails the parse;
    /// `payload_sizes_from_custom` reads the contract keys when present.
    #[serde(default)]
    custom: Option<serde_json::Value>,
}

/// Read denormalized `(compressed, uncompressed)` payload sizes from a
/// target's TUF `custom` object, keyed by the [`repo_layout`] contract
/// constants. `None` when the field is absent (a target published before
/// the denormalization landed) or malformed, so the caller can fall back
/// to parsing the pkg-meta.
fn payload_sizes_from_custom(custom: &Option<serde_json::Value>) -> Option<(u64, u64)> {
    let obj = custom.as_ref()?.as_object()?;
    let compressed = obj
        .get(repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE)
        .and_then(|v| v.as_u64())?;
    let uncompressed = obj
        .get(repo_layout::TARGET_CUSTOM_UNCOMPRESSED_SIZE)
        .and_then(|v| v.as_u64())?;
    Some((compressed, uncompressed))
}

/// Cache for `payload_sizes`: full pkg-meta parse per path is the
/// dominant cost of the packages and scratch views (CPU-bound; the
/// 2026-06-06 perf sweep measured the whole-repo re-parse at 1.5-2s
/// per request). Published pkg-metas are immutable, so (mtime, len)
/// identity is a safe validity key. Entries for swept scratch paths
/// linger; the clear-on-cap below bounds that growth.
struct SizeCacheEntry {
    mtime: SystemTime,
    len: u64,
    sizes: (u64, u64),
}

static SIZE_CACHE: LazyLock<Mutex<HashMap<PathBuf, SizeCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Entries are ~100 bytes each; the cap only exists so swept scratch
/// paths can't grow the map without bound across a long-lived server.
const SIZE_CACHE_MAX_ENTRIES: usize = 1_000_000;

/// Read a pkg-meta and return its `(compressed, uncompressed)` payload
/// bytes: `[payload].size` is the tar.zst `pkg-data` blob; the
/// uncompressed total is the sum of every regular file's recorded
/// size in the `[[files]]` table. Best-effort -- an unreadable or
/// unparseable pkg-meta yields `(0, 0)` so one bad shard never fails
/// the whole catalog view. Results are memoized per path, keyed by
/// (mtime, len).
pub(crate) fn payload_sizes(pkg_meta_path: &Path) -> (u64, u64) {
    let Ok(md) = std::fs::metadata(pkg_meta_path) else {
        return (0, 0);
    };
    let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let len = md.len();
    if let Ok(cache) = SIZE_CACHE.lock() {
        if let Some(e) = cache.get(pkg_meta_path) {
            if e.mtime == mtime && e.len == len {
                return e.sizes;
            }
        }
    }
    let Some(sizes) = parse_payload_sizes(pkg_meta_path) else {
        return (0, 0);
    };
    if let Ok(mut cache) = SIZE_CACHE.lock() {
        crate::memo::insert_bounded(
            &mut cache,
            SIZE_CACHE_MAX_ENTRIES,
            pkg_meta_path.to_path_buf(),
            SizeCacheEntry { mtime, len, sizes },
        );
    }
    sizes
}

fn parse_payload_sizes(pkg_meta_path: &Path) -> Option<(u64, u64)> {
    let bytes = std::fs::read(pkg_meta_path).ok()?;
    let m = pkg_format::parse(&bytes).ok()?;
    let uncompressed = m
        .files
        .iter()
        .filter_map(|f| match f {
            pkg_format::FileEntry::Regular(r) => Some(r.size),
            _ => None,
        })
        .sum();
    Some((m.payload.size, uncompressed))
}

/// One stage repo's metadata dir + the logical name to tag rows
/// with.
pub struct RepoSpec<'a> {
    pub name: &'a str,
    pub metadata_dir: &'a Path,
}

/// Load + project. `repos` may carry one entry (single-repo case)
/// or many (multi-repo aggregate). When empty, returns an empty
/// PackagesView -- callers usually filter that case earlier.
pub fn load_view(repos: &[RepoSpec<'_>]) -> Result<PackagesView, String> {
    let mut grouped: BTreeMap<String, BTreeMap<String, Vec<VersionView>>> = BTreeMap::new();
    let mut skipped_targets: u64 = 0;
    let mut repos_included: Vec<RepoInclusionView> = Vec::new();
    for spec in repos {
        let (incl, parsed) = read_repo(spec)?;
        repos_included.push(incl);
        let pins = read_pins(spec.metadata_dir);
        absorb(parsed, &pins, spec.name, spec.metadata_dir, &mut grouped, &mut skipped_targets);
    }
    Ok(finalise(repos_included, grouped, skipped_targets))
}

fn read_repo(spec: &RepoSpec<'_>) -> Result<(RepoInclusionView, TargetsFile), String> {
    let targets_path = spec.metadata_dir.join("targets.json");
    if !targets_path.is_file() {
        return Err(format!(
            "targets.json {} does not exist (is the stage repo populated?)",
            targets_path.display()
        ));
    }
    let raw = std::fs::read(&targets_path)
        .map_err(|e| format!("read {}: {e}", targets_path.display()))?;
    let mut parsed: TargetsFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse {}: {e}", targets_path.display()))?;
    // targets.json now carries only the current pinned set; the full version
    // history moved to archive.json. Overlay the archive's map so the packages
    // view shows every version. Fall back to targets.json (a pre-split repo, or
    // an unreadable archive) rather than failing. tuf_version/expires stay from
    // the signed targets.json.
    let archive_path = spec.metadata_dir.join("archive.json");
    if let Ok(bytes) = std::fs::read(&archive_path) {
        if let Ok(archive) = serde_json::from_slice::<ArchiveFile>(&bytes) {
            parsed.signed.targets = archive.targets;
        }
    }
    Ok((
        RepoInclusionView {
            name: spec.name.to_string(),
            metadata_dir: spec.metadata_dir.display().to_string(),
            tuf_version: parsed.signed.version,
            tuf_expires: parsed.signed.expires.clone(),
        },
        parsed,
    ))
}

/// name -> (version, release) from the curated `pins.json`, else
/// `provisional_pins.json` -- the client's order. Empty when neither reads.
fn read_pins(metadata_dir: &Path) -> BTreeMap<String, (String, String)> {
    for file in ["pins.json", "provisional_pins.json"] {
        let Some(doc) = std::fs::read(metadata_dir.join(file))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            continue;
        };
        let Some(pins) = doc.get("pins").and_then(|p| p.as_object()) else { continue };
        return pins
            .iter()
            .filter_map(|(name, nvr)| {
                let version = nvr.get("version")?.as_str()?.to_string();
                let release = match nvr.get("release")? {
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::String(r) => r.clone(),
                    _ => return None,
                };
                Some((name.clone(), (version, release)))
            })
            .collect();
    }
    BTreeMap::new()
}

fn absorb(
    file: TargetsFile,
    pins: &BTreeMap<String, (String, String)>,
    repo: &str,
    metadata_dir: &Path,
    grouped: &mut BTreeMap<String, BTreeMap<String, Vec<VersionView>>>,
    skipped: &mut u64,
) {
    // pkg-meta files live beside the metadata dir at
    // `<stage_root>/<target-key>`, where the target key already encodes
    // the on-disk subpkg form -- join it verbatim.
    let stage_root = metadata_dir.parent();
    for (path, meta) in file.signed.targets {
        match repo_layout::parse_pkgs_target_key(&path) {
            Some(t) => {
                let sha256 = meta.hashes.get("sha256").cloned().unwrap_or_default();
                let pinned = pins.get(&t.name).is_some_and(|(v, r)| *v == t.version && *r == t.release);
                // Prefer the sizes denormalized into targets.json at
                // publish; only parse the pkg-meta off disk when a target
                // predates the denormalization (the slow cold path that
                // this whole field exists to avoid).
                let (compressed, uncompressed) = payload_sizes_from_custom(&meta.custom)
                    .or_else(|| stage_root.map(|root| payload_sizes(&root.join(&path))))
                    .unwrap_or((0, 0));
                grouped
                    .entry(t.name)
                    .or_default()
                    .entry(t.subpkg)
                    .or_default()
                    .push(VersionView {
                        repo: repo.to_string(),
                        version: t.version,
                        release: t.release,
                        arch: t.arch,
                        compressed,
                        uncompressed,
                        sha256,
                        pinned,
                    });
            }
            None => *skipped += 1,
        }
    }
}

fn finalise(
    repos_included: Vec<RepoInclusionView>,
    grouped: BTreeMap<String, BTreeMap<String, Vec<VersionView>>>,
    skipped_targets: u64,
) -> PackagesView {
    let mut packages: Vec<PackageView> = grouped
        .into_iter()
        .map(|(name, subs)| {
            let subpackages: Vec<SubpackageView> = subs
                .into_iter()
                .map(|(sub_name, mut versions)| {
                    versions.sort_by(|a, b| {
                        // Newest first: N-V-R descending via the shared
                        // cmp_nvr (rpmvercmp version, then numeric release --
                        // release parses to u64 so 11 > 9, not lexical), then
                        // arch and repo ascending.
                        let ra = pkg_resolve::parse_release(&a.release);
                        let rb = pkg_resolve::parse_release(&b.release);
                        pkg_resolve::cmp_nvr(&b.version, rb, &a.version, ra)
                            .then(a.arch.cmp(&b.arch))
                            .then(a.repo.cmp(&b.repo))
                    });
                    SubpackageView {
                        name: sub_name,
                        versions,
                    }
                })
                .collect();
            let total_versions = subpackages.iter().map(|s| s.versions.len() as u64).sum();
            PackageView {
                name,
                subpackages,
                total_versions,
            }
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    let totals = Totals {
        packages: packages.len() as u64,
        subpackages: packages.iter().map(|p| p.subpackages.len() as u64).sum(),
        versions: packages.iter().map(|p| p.total_versions).sum(),
    };
    PackagesView {
        repos_included,
        packages,
        totals,
        skipped_targets,
    }
}

/// Derive a logical repo name from a stage repo's metadata dir path.
/// `/.../repo/stage-dev/metadata/` -> `"stage-dev"`. Used by the
/// `--stage-repo` override flow where no catalog-declared name is
/// available.
pub fn name_from_metadata_dir(metadata_dir: &Path) -> String {
    metadata_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_targets(dir: &Path, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("targets.json"), body).unwrap();
    }

    // Valid pkg-meta: compressed payload (`[payload].size`) = 2907,
    // two regular files (12345 + 100) plus a zero-size directory, so
    // the uncompressed total is 12445.
    const VALID_PKG_META: &[u8] = br#"[package]
name    = "hello"
subpkg  = "bin"
version = "1.0.0"
release = 1
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 2907

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[[files]]
mode = "0755"
path = "/usr/bin"
type = "directory"

[[files]]
type   = "regular"
mode   = "0755"
path   = "/usr/bin/hello"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size   = 12345

[[files]]
type   = "regular"
mode   = "0644"
path   = "/usr/share/doc/hello/README"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size   = 100

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#;

    const TARGETS_M4: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 7,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta":   {"length": 917,  "hashes": {"sha256": "aa"}},
          "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta":     {"length": 1825, "hashes": {"sha256": "bb"}},
          "pkgs/m4/doc/1.4.19/1/x86_64/pkg-meta":      {"length": 995,  "hashes": {"sha256": "cc"}},
          "pkgs/m4/lang/bg/1.4.19/1/x86_64/pkg-meta":  {"length": 1032, "hashes": {"sha256": "dd"}}
        }
      },
      "signatures": []
    }"#;

    const TARGETS_GLIBC_OLDER: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 4,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/glibc-compat/bin/2.31/1/x86_64/pkg-meta": {"length": 100, "hashes": {"sha256": "ee"}}
        }
      },
      "signatures": []
    }"#;

    const TARGETS_GLIBC_NEWER: &str = r#"{
      "signed": {
        "_type": "targets",
        "version": 9,
        "expires": "2099-01-01T00:00:00Z",
        "targets": {
          "pkgs/glibc-compat/bin/2.39/1/x86_64/pkg-meta": {"length": 200, "hashes": {"sha256": "ff"}}
        }
      },
      "signatures": []
    }"#;

    #[test]
    fn rejects_missing_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn rejects_malformed_targets_json() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("targets.json"), "not json").unwrap();
        let err = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap_err();
        assert!(err.contains("parse"), "got: {err}");
    }

    #[test]
    fn reads_payload_sizes_from_target_custom_without_parsing_pkg_meta() {
        let tmp = tempfile::tempdir().unwrap();
        // No pkg-meta is written to disk: a fall-back parse would read
        // (0, 0). The non-zero sizes must come from the target `custom`,
        // proving the denormalized fast path is taken.
        let body = format!(
            r#"{{"signed":{{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{{"pkgs/zlib/lib/1.3/1/x86_64/pkg-meta":{{"length":900,"hashes":{{"sha256":"aa"}},"custom":{{"{psz}":4096,"{usz}":12288}}}}}}}},"signatures":[]}}"#,
            psz = repo_layout::TARGET_CUSTOM_PAYLOAD_SIZE,
            usz = repo_layout::TARGET_CUSTOM_UNCOMPRESSED_SIZE,
        );
        write_targets(tmp.path(), &body);
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        let zlib = v.packages.iter().find(|p| p.name == "zlib").unwrap();
        let lib = zlib.subpackages.iter().find(|s| s.name == "lib").unwrap();
        assert_eq!(lib.versions.len(), 1);
        assert_eq!(lib.versions[0].compressed, 4096);
        assert_eq!(lib.versions[0].uncompressed, 12288);
    }

    #[test]
    fn groups_target_paths_by_package_and_subpackage_with_repo() {
        let tmp = tempfile::tempdir().unwrap();
        write_targets(tmp.path(), TARGETS_M4);
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        assert_eq!(v.repos_included.len(), 1);
        assert_eq!(v.repos_included[0].name, "stage-dev");
        assert_eq!(v.repos_included[0].tuf_version, 7);
        assert_eq!(v.totals.packages, 2);
        let m4 = v.packages.iter().find(|p| p.name == "m4").unwrap();
        let sub_names: Vec<&str> = m4.subpackages.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(sub_names, vec!["bin", "doc", "lang/bg"]);
        for sub in &m4.subpackages {
            for ver in &sub.versions {
                assert_eq!(ver.repo, "stage-dev");
            }
        }
    }

    #[test]
    fn aggregates_versions_across_repos_with_repo_tag() {
        let dev_dir = tempfile::tempdir().unwrap();
        let gnome_dir = tempfile::tempdir().unwrap();
        write_targets(dev_dir.path(), TARGETS_GLIBC_NEWER);
        write_targets(gnome_dir.path(), TARGETS_GLIBC_OLDER);

        let v = load_view(&[
            RepoSpec {
                name: "stage-dev",
                metadata_dir: dev_dir.path(),
            },
            RepoSpec {
                name: "stage-gnome",
                metadata_dir: gnome_dir.path(),
            },
        ])
        .unwrap();
        let glibc = v.packages.iter().find(|p| p.name == "glibc-compat").unwrap();
        let main = glibc.subpackages.iter().find(|s| s.name == "bin").unwrap();
        assert_eq!(main.versions.len(), 2);
        // Newest version first; repo tag is preserved on each row so
        // a UI can show the overlay relationship.
        assert_eq!(main.versions[0].version, "2.39");
        assert_eq!(main.versions[0].repo, "stage-dev");
        assert_eq!(main.versions[1].version, "2.31");
        assert_eq!(main.versions[1].repo, "stage-gnome");
        // repos_included carries both entries with their own TUF
        // metadata so the SPA can show per-repo health up front.
        let names: Vec<&str> = v.repos_included.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["stage-dev", "stage-gnome"]);
    }

    #[test]
    fn marks_the_pinned_nvr_preferring_curated_pins() {
        let tmp = tempfile::tempdir().unwrap();
        write_targets(tmp.path(), TARGETS_M4);
        let pinned = |v: &PackagesView| -> Vec<(String, String)> {
            v.packages
                .iter()
                .flat_map(|p| p.subpackages.iter().flat_map(move |s| s.versions.iter().map(move |x| (p, s, x))))
                .filter(|(_, _, x)| x.pinned)
                .map(|(p, s, _)| (p.name.clone(), s.name.clone()))
                .collect()
        };
        let load = || load_view(&[RepoSpec { name: "r", metadata_dir: tmp.path() }]).unwrap();
        assert!(pinned(&load()).is_empty(), "no pin file pins nothing");

        std::fs::write(
            tmp.path().join("provisional_pins.json"),
            r#"{"schema":1,"pins":{"m4":{"version":"1.4.19","release":1},"hello":{"version":"1.0.0","release":2}}}"#,
        )
        .unwrap();
        let v = load();
        assert_eq!(pinned(&v).len(), 3, "every m4 subpackage at the pinned N-V-R; hello's pin is another release");
        assert!(pinned(&v).iter().all(|(n, _)| n == "m4"));
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(json.matches("\"pinned\":true").count(), 3);
        assert!(!json.contains("\"pinned\":false"), "an unpinned row carries no flag");

        std::fs::write(tmp.path().join("pins.json"), r#"{"schema":1,"pins":{"hello":{"version":"1.0.0","release":1}}}"#)
            .unwrap();
        let v = load();
        assert_eq!(pinned(&v), [("hello".to_string(), "bin".to_string())], "pins.json wins over provisional");
    }

    #[test]
    fn read_pins_takes_string_releases_and_drops_malformed_entries() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(read_pins(&tmp.path().join("absent")).is_empty(), "a missing metadata dir pins nothing");
        std::fs::write(
            tmp.path().join("pins.json"),
            r#"{"pins":{
                "a":{"version":"1.0","release":3},
                "b":{"version":"2.0","release":"3"},
                "c":{"release":1},
                "d":{"version":"4.0"},
                "e":{"version":"5.0","release":true},
                "f":{"version":6,"release":1}
            }}"#,
        )
        .unwrap();
        let pins = read_pins(tmp.path());
        let want: BTreeMap<String, (String, String)> = [
            ("a".to_string(), ("1.0".to_string(), "3".to_string())),
            ("b".to_string(), ("2.0".to_string(), "3".to_string())),
        ]
        .into();
        assert_eq!(pins, want);
    }

    #[test]
    fn skips_non_pkgs_targets() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("targets.json"),
            r#"{
              "signed": {
                "_type": "targets",
                "version": 1,
                "expires": "2099-01-01T00:00:00Z",
                "targets": {
                  "pkgs/a/bin/1.0/1/x86_64/pkg-meta": {"length": 10, "hashes": {"sha256": "ff"}},
                  "compose/manifest.json":             {"length": 20, "hashes": {"sha256": "ee"}},
                  "pkgs/bad-shape":                    {"length": 30, "hashes": {"sha256": "dd"}}
                }
              },
              "signatures": []
            }"#,
        )
        .unwrap();
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        assert_eq!(v.totals.packages, 1);
        assert_eq!(v.skipped_targets, 2);
    }

    #[test]
    fn sorts_versions_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("targets.json"),
            r#"{
              "signed": {
                "_type": "targets",
                "version": 1,
                "expires": "2099-01-01T00:00:00Z",
                "targets": {
                  "pkgs/x/bin/1.0.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "a"}},
                  "pkgs/x/bin/1.0.0/2/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "b"}},
                  "pkgs/x/bin/0.9.0/1/x86_64/pkg-meta": {"length": 1, "hashes": {"sha256": "c"}}
                }
              },
              "signatures": []
            }"#,
        )
        .unwrap();
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        let versions = &v.packages[0].subpackages[0].versions;
        assert_eq!(versions.len(), 3);
        assert_eq!((versions[0].version.as_str(), versions[0].release.as_str()), ("1.0.0", "2"));
        assert_eq!((versions[1].version.as_str(), versions[1].release.as_str()), ("1.0.0", "1"));
        assert_eq!((versions[2].version.as_str(), versions[2].release.as_str()), ("0.9.0", "1"));
    }

    #[test]
    fn locale_modifier_subpkg_surfaces_as_logical_name() {
        // The target-key shape and subpkg decode are exercised in
        // repo-layout; here we only confirm the packages view runs the
        // on-disk repo_layout-encoded subpkg back through the decoder so
        // a contents link round-trips through the renderer.
        let on_disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        assert_eq!(on_disk, "lang/en\\x40boldquot");
        // The on-disk form carries a literal backslash; escape it for the
        // JSON string literal in targets.json.
        let on_disk_json = on_disk.replace('\\', "\\\\");
        let tmp = tempfile::tempdir().unwrap();
        write_targets(
            tmp.path(),
            &format!(
                r#"{{"signed":{{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{{"pkgs/elfutils/{on_disk_json}/0.190/1/x86_64/pkg-meta":{{"length":12,"hashes":{{"sha256":"aa"}}}}}}}},"signatures":[]}}"#
            ),
        );
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        let elfutils = v.packages.iter().find(|p| p.name == "elfutils").unwrap();
        let sub_names: Vec<&str> = elfutils.subpackages.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(sub_names, vec!["lang/en@boldquot"]);
    }

    #[test]
    fn version_sizes_come_from_pkg_meta_payload() {
        // Lay out a real stage repo: metadata dir beside the pkgs
        // tree, so `metadata_dir.parent()` resolves the pkg-meta.
        let tmp = tempfile::tempdir().unwrap();
        let stage_root = tmp.path().join("stage-dev");
        let metadata_dir = stage_root.join("metadata");
        let key = "pkgs/hello/bin/1.0.0/1/x86_64/pkg-meta";
        write_targets(
            &metadata_dir,
            &format!(
                r#"{{"signed":{{"_type":"targets","version":1,"expires":"2099-01-01T00:00:00Z","targets":{{"{key}":{{"length":917,"hashes":{{"sha256":"aa"}}}}}}}},"signatures":[]}}"#
            ),
        );
        let pkg_meta = stage_root.join(key);
        std::fs::create_dir_all(pkg_meta.parent().unwrap()).unwrap();
        std::fs::write(&pkg_meta, VALID_PKG_META).unwrap();

        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: &metadata_dir,
        }])
        .unwrap();
        let ver = &v.packages[0].subpackages[0].versions[0];
        // compressed = `[payload].size`; uncompressed = 12345 + 100
        // (the regular files; the directory contributes nothing). The
        // TUF `length` (917, the pkg-meta file's own size) is no
        // longer surfaced.
        assert_eq!(ver.compressed, 2907);
        assert_eq!(ver.uncompressed, 12445);
    }

    #[test]
    fn missing_pkg_meta_yields_zero_sizes_not_an_error() {
        // targets.json references a target whose pkg-meta is absent on
        // disk -- the view still loads, with (0, 0) sizes for that
        // shard rather than failing the whole catalog.
        let tmp = tempfile::tempdir().unwrap();
        write_targets(tmp.path(), TARGETS_M4);
        let v = load_view(&[RepoSpec {
            name: "stage-dev",
            metadata_dir: tmp.path(),
        }])
        .unwrap();
        let hello = v.packages.iter().find(|p| p.name == "hello").unwrap();
        let ver = &hello.subpackages[0].versions[0];
        assert_eq!(ver.compressed, 0);
        assert_eq!(ver.uncompressed, 0);
    }

    fn stamped(p: &Path, body: &str, secs: u64) {
        std::fs::write(p, body).unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs)).unwrap();
    }

    #[test]
    fn payload_sizes_cache_is_keyed_on_mtime_and_length() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkg-meta");
        let other = tmp.path().join("other-pkg-meta");
        let with = |size: &str| {
            String::from_utf8(VALID_PKG_META.to_vec()).unwrap().replace("size      = 2907", &format!("size      = {size}"))
        };
        stamped(&p, &with("2907"), 1_000_000);
        assert_eq!(payload_sizes(&p), (2907, 12445));
        std::fs::write(&other, VALID_PKG_META).unwrap();
        assert_eq!(payload_sizes(&other), (2907, 12445));
        stamped(&p, &with("3907"), 1_000_000);
        assert_eq!(payload_sizes(&p), (2907, 12445));
        stamped(&p, &with("39070"), 1_000_000);
        assert_eq!(payload_sizes(&p), (39070, 12445));
        stamped(&p, &with("49070"), 2_000_000);
        assert_eq!(payload_sizes(&p), (49070, 12445));
    }

    #[test]
    fn payload_sizes_cache_revalidates_on_rewrite() {
        // First parse populates the cache; rewriting the file with
        // different sizes (different length -> identity key changes)
        // must re-parse rather than serve the stale entry.
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkg-meta");
        std::fs::write(&p, VALID_PKG_META).unwrap();
        assert_eq!(payload_sizes(&p), (2907, 12445));
        let grown = String::from_utf8(VALID_PKG_META.to_vec())
            .unwrap()
            .replace("size      = 2907", "size      = 40000")
            .replace("size   = 12345", "size   = 123456");
        std::fs::write(&p, grown).unwrap();
        assert_eq!(payload_sizes(&p), (40000, 123556));
        // Unchanged file: second call serves the cached pair.
        assert_eq!(payload_sizes(&p), (40000, 123556));
    }

    #[test]
    fn payload_sizes_missing_file_is_zero_and_uncached() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkg-meta");
        assert_eq!(payload_sizes(&p), (0, 0));
        // The path materializing later must be picked up, not pinned
        // to the miss.
        std::fs::write(&p, VALID_PKG_META).unwrap();
        assert_eq!(payload_sizes(&p), (2907, 12445));
    }

    #[test]
    fn payload_sizes_does_not_pin_an_unparseable_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkg-meta");
        let partial = &VALID_PKG_META[..VALID_PKG_META.len() / 2];
        std::fs::write(&p, partial).unwrap();
        assert_eq!(payload_sizes(&p), (0, 0));
        assert!(!SIZE_CACHE.lock().unwrap().contains_key(&p));
    }

    #[test]
    fn name_from_metadata_dir_takes_parent_basename() {
        assert_eq!(
            name_from_metadata_dir(Path::new("/data/repo/stage-dev/metadata")),
            "stage-dev"
        );
        // Empty/odd path falls back to "unknown" rather than panicking.
        assert_eq!(name_from_metadata_dir(Path::new("metadata")), "unknown");
    }

    fn touch_meta(root: &Path, name: &str, sub: &str, ver: &str, rel: &str, arch: &str) {
        let p = root
            .join("pkgs")
            .join(name)
            .join(sub)
            .join(ver)
            .join(rel)
            .join(arch)
            .join("pkg-meta");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"x").unwrap();
    }

    #[test]
    fn scratch_contents_root_refuses_a_traversing_component() {
        let lp = LocalPackages {
            metadata_dir: None,
            repo_root: None,
            scratch_root: Some(Arc::new(PathBuf::from("/tmp/scratch"))),
            closures_root: None,
        };
        for (j, n, v) in [("..", "a", "1"), ("a/b", "a", "1"), ("", "a", "1"), ("J", "..", "1"), ("J", "a", "x/y")] {
            assert!(lp.scratch_contents_root(j, n, v, 1).is_none(), "{j:?} {n:?} {v:?}");
        }
    }

    #[test]
    fn scratch_contents_root_prefers_per_job_then_closure_store() {
        let tmp = tempfile::tempdir().unwrap();
        let scratch = tmp.path().join("repo").join("scratch");
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join("libcrypt-soname").join("store");

        // A closure member's bash lands only in the per-closure store.
        touch_meta(&store, "bash", "bin", "5.3", "6", "x86_64");

        let lp = LocalPackages {
            metadata_dir: None,
            repo_root: None,
            scratch_root: Some(Arc::new(scratch.clone())),
            closures_root: Some(Arc::new(closures.clone())),
        };

        // No per-job scratch dir -> resolve to the closure store.
        assert_eq!(
            lp.scratch_contents_root("JOB", "bash", "5.3", 6).unwrap(),
            store
        );

        // A bare scratch publish in the per-job dir wins over the store.
        touch_meta(&scratch.join("JOB"), "bash", "bin", "5.3", "6", "x86_64");
        assert_eq!(
            lp.scratch_contents_root("JOB", "bash", "5.3", 6).unwrap(),
            scratch.join("JOB")
        );

        // Unknown N-V-R -> fall back to the per-job dir for a coherent 404.
        assert_eq!(
            lp.scratch_contents_root("OTHER", "bash", "9.9", 1).unwrap(),
            scratch.join("OTHER")
        );
    }

    #[test]
    fn root_has_nvr_matches_exact_version_release() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        touch_meta(root, "bash", "bin", "5.3", "6", "x86_64");
        assert!(root_has_nvr(root, "bash", "5.3", 6));
        // Right name, wrong release / version -> no match.
        assert!(!root_has_nvr(root, "bash", "5.3", 7));
        assert!(!root_has_nvr(root, "bash", "5.2", 6));
        // Missing package dir entirely.
        assert!(!root_has_nvr(root, "patch", "5.3", 6));
    }
}
