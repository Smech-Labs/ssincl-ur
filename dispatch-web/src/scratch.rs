//! Per-attempt scratch-publish read endpoint.
//!
//! `GET /local/scratch` -- not proxied; dispatch-web walks the
//! scratch-publish root on disk and groups its `pkg-meta` files by
//! job-id. Designer attempts (and any other scratch dispatch) drop
//! their build outputs under
//! `<scratch_root>/<job-id>/pkgs/<name>/<sub>/<ver>/<rel>/<arch>/pkg-meta`
//! (matching the canonical stage-repo path layout, but without TUF
//! metadata -- scratch publishes are unsigned and exist purely for
//! the developer to inspect a build's outputs).
//!
//! Schema knowledge here is intentionally narrow: we walk the
//! directory tree, parse the per-file path into the same
//! (name, subpkg, version, release, arch) tuple the canonical
//! `/local/packages` view uses, and bucket by job-id.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

/// Read-side handle threaded into the server. `root` is the
/// absolute path to the dispatcher's `scratch_repo_root` (default
/// `Layout::scratch_repos()`). `None` when no scratch root was
/// resolved (no data-dir, or no scratch directory present).
#[derive(Clone, Default)]
pub struct LocalScratch {
    pub root: Option<Arc<PathBuf>>,
    /// Per-closure store parent (`<data-dir>/designer/closures/`). A
    /// closure member publishes into `<closures_root>/<closure>/store`
    /// keyed by N-V-R, never under the per-job scratch dir, so a
    /// `?job=` lookup for one falls back here when the caller also
    /// supplies the N-V-R. `None` disables the fallback.
    pub closures_root: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ScratchView {
    pub scratch_root: String,
    pub attempts: Vec<ScratchAttempt>,
    pub totals: ScratchTotals,
    pub skipped_files: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct ScratchTotals {
    pub attempts: u64,
    pub pkg_metas: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ScratchAttempt {
    pub job_id: String,
    pub packages: Vec<ScratchPkg>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ScratchPkg {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// `pkg-data` tar.zst blob size (`[payload].size`).
    pub compressed: u64,
    /// Unpacked payload size: sum of every regular file's recorded size.
    pub uncompressed: u64,
}

pub fn load_view(scratch_root: &Path) -> Result<ScratchView, String> {
    // The dispatcher creates the root at its first scratch publish.
    if !scratch_root.exists() {
        return Ok(finalise(scratch_root, BTreeMap::new(), 0));
    }
    if !scratch_root.is_dir() {
        return Err(format!("scratch root {} is not a directory", scratch_root.display()));
    }
    let mut attempts: BTreeMap<String, Vec<ScratchPkg>> = BTreeMap::new();
    let mut skipped: u64 = 0;
    let job_entries = match fs::read_dir(scratch_root) {
        Ok(rd) => rd,
        Err(e) => return Err(format!("read {}: {e}", scratch_root.display())),
    };
    for job_entry in job_entries.flatten() {
        let job_path = job_entry.path();
        if !job_path.is_dir() {
            continue;
        }
        let Some(job_id) = job_path.file_name().and_then(|s| s.to_str()).map(String::from) else {
            continue;
        };
        let mut pkgs: Vec<ScratchPkg> = Vec::new();
        collect_pkg_metas(&job_path, &mut pkgs, &mut skipped);
        // Always insert an entry even if pkgs is empty, so the
        // attempt shows up in the UI (a worker that errored before
        // emitting any pkg-meta is still visible as an empty
        // attempt directory).
        attempts.insert(job_id, pkgs);
    }
    Ok(finalise(scratch_root, attempts, skipped))
}

/// Single-job variant for `?job=<id>`: walks only
/// `<scratch_root>/<job_id>/` instead of every attempt. Used by the
/// designer target page's build-outputs expander and the job-detail
/// size join, which previously paid the whole-tree walk to locate
/// one job. A missing job directory yields an empty attempts list
/// (same wire shape), not an error -- the attempt may have been
/// swept.
pub fn load_view_for_job(scratch_root: &Path, job_id: &str) -> Result<ScratchView, String> {
    if !repo_layout::is_safe_path_component(job_id) {
        return Err(format!("job id {job_id:?} is not a single path component"));
    }
    if !scratch_root.exists() {
        return Ok(finalise(scratch_root, BTreeMap::new(), 0));
    }
    if !scratch_root.is_dir() {
        return Err(format!("scratch root {} is not a directory", scratch_root.display()));
    }
    let mut attempts: BTreeMap<String, Vec<ScratchPkg>> = BTreeMap::new();
    let mut skipped: u64 = 0;
    let job_path = scratch_root.join(job_id);
    if job_path.is_dir() {
        let mut pkgs: Vec<ScratchPkg> = Vec::new();
        collect_pkg_metas(&job_path, &mut pkgs, &mut skipped);
        attempts.insert(job_id.to_string(), pkgs);
    }
    Ok(finalise(scratch_root, attempts, skipped))
}

/// Closure-member fallback for `load_view_for_job`: a closure build
/// publishes into `<closures_root>/<closure>/store` keyed by N-V-R, not
/// under the per-job scratch dir, so locate the store holding this
/// N-V-R and project its matching packages as if they were the job's
/// scratch attempt. An absent store (no closure carries the N-V-R)
/// yields an empty attempts list, same wire shape as a swept job.
pub fn load_view_for_closure_nvr(
    closures_root: &Path,
    job_id: &str,
    name: &str,
    version: &str,
    release: u32,
) -> Result<ScratchView, String> {
    let Some(store) = crate::packages::closure_store_for_nvr(closures_root, name, version, release)
    else {
        return Ok(finalise(closures_root, BTreeMap::new(), 0));
    };
    let mut pkgs: Vec<ScratchPkg> = Vec::new();
    let mut skipped: u64 = 0;
    collect_pkg_metas(&store, &mut pkgs, &mut skipped);
    let release = release.to_string();
    pkgs.retain(|p| pkg_matches_nvr(p, name, version, &release));
    let mut attempts: BTreeMap<String, Vec<ScratchPkg>> = BTreeMap::new();
    attempts.insert(job_id.to_string(), pkgs);
    Ok(finalise(&store, attempts, skipped))
}

/// A scratch package belongs to the requested closure NVR only when
/// name, version, and release all match.
fn pkg_matches_nvr(p: &ScratchPkg, name: &str, version: &str, release: &str) -> bool {
    p.name == name && p.version == version && p.release == release
}

fn finalise(
    scratch_root: &Path,
    attempts: BTreeMap<String, Vec<ScratchPkg>>,
    skipped: u64,
) -> ScratchView {
    let mut as_vec: Vec<ScratchAttempt> = attempts
        .into_iter()
        .map(|(job_id, mut packages)| {
            packages.sort_by(|a, b| {
                let ra = pkg_resolve::parse_release(&a.release);
                let rb = pkg_resolve::parse_release(&b.release);
                a.name
                    .cmp(&b.name)
                    .then(a.subpkg.cmp(&b.subpkg))
                    .then(pkg_resolve::cmp_nvr(&a.version, ra, &b.version, rb))
                    .then(a.arch.cmp(&b.arch))
            });
            ScratchAttempt { job_id, packages }
        })
        .collect();
    // Newest attempts first by job-id (ULIDs are monotone-ish, so
    // lexical descending puts recent ones at the top).
    as_vec.sort_by(|a, b| b.job_id.cmp(&a.job_id));
    let totals = ScratchTotals {
        attempts: as_vec.len() as u64,
        pkg_metas: as_vec.iter().map(|a| a.packages.len() as u64).sum(),
    };
    ScratchView {
        scratch_root: scratch_root.display().to_string(),
        attempts: as_vec,
        totals,
        skipped_files: skipped,
    }
}

/// Per-closure on-disk footprint for the closures list: package count
/// and summed compressed (`pkg-data` tar.zst) bytes under
/// `<closures_root>/<closure>/store`. A closure with no published build
/// (absent store) yields `(0, 0)`. Computed server-side so the columns
/// no longer depend on the fragile job->run->closure client join.
pub fn closure_footprint(closures_root: &Path, closure: &str) -> (i64, u64) {
    let store = closures_root.join(closure).join("store");
    if !store.is_dir() {
        return (0, 0);
    }
    let mut pkgs: Vec<ScratchPkg> = Vec::new();
    let mut skipped: u64 = 0;
    collect_pkg_metas(&store, &mut pkgs, &mut skipped);
    let bytes = pkgs.iter().map(|p| p.compressed).sum();
    (pkgs.len() as i64, bytes)
}

/// Every package name published in a closure `store`, sorted and
/// deduplicated across versions and subpkgs. Read off the pkg-meta paths
/// alone: a name is all a compose patch takes.
pub fn closure_package_names(store: &Path) -> Vec<String> {
    if !store.is_dir() {
        return Vec::new();
    }
    let mut names = std::collections::BTreeSet::new();
    for p in repo_layout::pkg_meta_paths(store).filter_map(Result::ok) {
        let Ok(rel) = p.strip_prefix(store) else { continue };
        let key = rel.iter().filter_map(|s| s.to_str()).collect::<Vec<_>>().join("/");
        if let Some(t) = repo_layout::parse_pkgs_target_key(&key) {
            names.insert(t.name);
        }
    }
    names.into_iter().collect()
}

/// The footprint walk cost 6.7s per `GET /local/designer` (2026-09-07)
/// and no journal column moves when a member publishes, so entries
/// expire on time; a live closure can trail a publish by up to this.
const FOOTPRINT_TTL: Duration = Duration::from_secs(60);

/// Reaped closures leave their entry behind. The cap only exists so
/// that cannot grow without bound across a long-lived server.
const FOOTPRINT_CACHE_MAX_ENTRIES: usize = 4096;

struct FootprintEntry {
    value: (i64, u64),
    computed_at: Instant,
}

static FOOTPRINT_CACHE: LazyLock<Mutex<HashMap<String, FootprintEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static FOOTPRINT_REFRESHING: AtomicBool = AtomicBool::new(false);

/// Clears the in-flight flag even if the refresh thread unwinds, so a
/// single panic cannot wedge every later refresh.
struct RefreshGuard;

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        FOOTPRINT_REFRESHING.store(false, Ordering::Release);
    }
}

/// Split `names` against `cache`: what can be answered from it now,
/// which names have no entry at all (the caller must walk those before
/// it can answer), and which entries have aged out (refreshed off the
/// request path).
/// (answerable now, never walked, aged out).
type Partitioned = (HashMap<String, (i64, u64)>, Vec<String>, Vec<String>);

fn partition_footprints(
    cache: &HashMap<String, FootprintEntry>,
    names: &[String],
    now: Instant,
    ttl: Duration,
) -> Partitioned {
    let mut ready = HashMap::new();
    let mut missing = Vec::new();
    let mut expired = Vec::new();
    for name in names {
        match cache.get(name) {
            Some(entry) => {
                ready.insert(name.clone(), entry.value);
                if now.saturating_duration_since(entry.computed_at) >= ttl {
                    expired.push(name.clone());
                }
            }
            None => missing.push(name.clone()),
        }
    }
    (ready, missing, expired)
}

fn store_footprint(closure: &str, value: (i64, u64)) {
    if let Ok(mut cache) = FOOTPRINT_CACHE.lock() {
        crate::memo::insert_bounded(
            &mut cache,
            FOOTPRINT_CACHE_MAX_ENTRIES,
            closure.to_string(),
            FootprintEntry { value, computed_at: Instant::now() },
        );
    }
}

/// Footprints for a whole closures list. Cached entries answer
/// immediately; an unseen closure is walked inline so a cold server
/// still reports real numbers; aged entries are served stale while one
/// background thread re-walks them all.
pub fn closure_footprints(
    closures_root: &Path,
    names: &[String],
) -> HashMap<String, (i64, u64)> {
    footprints_aged_past(closures_root, names, FOOTPRINT_TTL)
}

fn footprints_aged_past(
    closures_root: &Path,
    names: &[String],
    ttl: Duration,
) -> HashMap<String, (i64, u64)> {
    let Ok(cache) = FOOTPRINT_CACHE.lock() else {
        return names
            .iter()
            .map(|n| (n.clone(), closure_footprint(closures_root, n)))
            .collect();
    };
    let (mut ready, missing, expired) =
        partition_footprints(&cache, names, Instant::now(), ttl);
    drop(cache);

    for name in missing {
        let value = closure_footprint(closures_root, &name);
        store_footprint(&name, value);
        ready.insert(name, value);
    }

    if expired.is_empty() || FOOTPRINT_REFRESHING.swap(true, Ordering::AcqRel) {
        return ready;
    }
    let root = closures_root.to_path_buf();
    std::thread::spawn(move || {
        let _guard = RefreshGuard;
        for name in expired {
            let value = closure_footprint(&root, &name);
            store_footprint(&name, value);
        }
    });
    ready
}

/// Walk one job's directory recursively, treating any file named
/// `pkg-meta` whose path matches `pkgs/<name>/<sub.../...>/<ver>/<rel>/<arch>/pkg-meta`
/// as a scratch publish output. Anything else is counted in `skipped`.
fn collect_pkg_metas(job_root: &Path, out: &mut Vec<ScratchPkg>, skipped: &mut u64) {
    for p in repo_layout::pkg_meta_paths(job_root).filter_map(Result::ok) {
        match read_pkg(job_root, &p) {
            Some(pkg) => out.push(pkg),
            None => *skipped += 1,
        }
    }
}

fn read_pkg(job_root: &Path, path: &Path) -> Option<ScratchPkg> {
    let rel = path.strip_prefix(job_root).ok()?;
    let key = rel
        .iter()
        .filter_map(|s| s.to_str())
        .collect::<Vec<_>>()
        .join("/");
    // repo-layout owns the pkg-meta key shape and the subpkg decode (the
    // on-disk lang/en\x40boldquot -> logical lang/en@boldquot the SPA
    // speaks), so a locale-modifier slice round-trips when its link is
    // followed.
    let t = repo_layout::parse_pkgs_target_key(&key)?;
    let (compressed, uncompressed) = crate::packages::payload_sizes(path);
    Some(ScratchPkg {
        name: t.name,
        subpkg: t.subpkg,
        version: t.version,
        release: t.release,
        arch: t.arch,
        compressed,
        uncompressed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_view_for_job_refuses_a_traversing_job_id() {
        let d = tempfile::tempdir().unwrap();
        for j in ["..", "a/b", ""] {
            assert!(load_view_for_job(d.path(), j).is_err(), "{j:?}");
        }
    }

    fn write(p: &Path, body: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    // Valid pkg-meta: compressed payload (`[payload].size`) = 2907,
    // one regular file of 12345 bytes (plus a zero-size directory) so
    // the uncompressed total is 12345.
    const VALID_PKG_META: &[u8] = br#"[package]
name    = "tar"
subpkg  = "lang/fr"
version = "1.35"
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
path = "/usr/share"
type = "directory"

[[files]]
type   = "regular"
mode   = "0644"
path   = "/usr/share/locale/fr/LC_MESSAGES/tar.mo"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size   = 12345

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#;

    #[test]
    fn a_scratch_root_not_created_yet_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("no-such-dir");
        assert_eq!(load_view(&missing).unwrap().totals.attempts, 0);
        assert_eq!(load_view_for_job(&missing, "J").unwrap().totals.attempts, 0);
        assert!(!missing.exists(), "a read must not create the root");
    }

    #[test]
    fn rejects_a_scratch_root_that_is_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("f");
        std::fs::write(&file, "").unwrap();
        let err = load_view(&file).unwrap_err();
        assert!(err.contains("not a directory"), "got: {err}");
    }

    #[test]
    fn empty_scratch_root_yields_zero_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.totals.attempts, 0);
        assert_eq!(v.totals.pkg_metas, 0);
        assert!(v.attempts.is_empty());
    }

    #[test]
    fn one_attempt_with_three_pkg_metas_groups_correctly() {
        let tmp = tempfile::tempdir().unwrap();
        let job = tmp.path().join("01KSJOBA");
        write(
            &job.join("pkgs/patch/bin/2.8/1/x86_64/pkg-meta"),
            b"patch-main",
        );
        write(
            &job.join("pkgs/patch/doc/2.8/1/x86_64/pkg-meta"),
            b"patch-doc",
        );
        write(
            &job.join("pkgs/tar/lang/fr/1.35/1/x86_64/pkg-meta"),
            VALID_PKG_META,
        );
        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.totals.attempts, 1);
        assert_eq!(v.totals.pkg_metas, 3);
        let attempt = &v.attempts[0];
        assert_eq!(attempt.job_id, "01KSJOBA");
        let names: Vec<&str> = attempt
            .packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, vec!["patch", "patch", "tar"]);
        let lang_pkg = attempt
            .packages
            .iter()
            .find(|p| p.subpkg == "lang/fr")
            .expect("lang/fr present");
        assert_eq!(lang_pkg.name, "tar");
        assert_eq!(lang_pkg.version, "1.35");
        assert_eq!(lang_pkg.release, "1");
        assert_eq!(lang_pkg.arch, "x86_64");
        // Sizes come from the pkg-meta payload, not the file's own
        // byte length: compressed = `[payload].size`, uncompressed =
        // sum of the regular-file sizes in `[[files]]`.
        assert_eq!(lang_pkg.compressed, 2907);
        assert_eq!(lang_pkg.uncompressed, 12345);
    }

    #[test]
    fn locale_modifier_subpkg_dir_decodes_to_logical_name() {
        // elfutils' gettext quote locale lands on disk under the
        // repo_layout-encoded directory lang/en\x40boldquot; the SPA
        // must surface the logical lang/en@boldquot so its contents
        // link round-trips through the renderer (which re-encodes).
        let tmp = tempfile::tempdir().unwrap();
        let on_disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        assert_eq!(on_disk, "lang/en\\x40boldquot");
        write(
            &tmp.path()
                .join("01KSJOB/pkgs/elfutils")
                .join(&on_disk)
                .join("0.190/1/noarch/pkg-meta"),
            b"x",
        );
        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.totals.pkg_metas, 1);
        let pkg = &v.attempts[0].packages[0];
        assert_eq!(pkg.subpkg, "lang/en@boldquot");
        assert_eq!(pkg.name, "elfutils");
    }

    #[test]
    fn multiple_attempts_sorted_newest_first_by_job_id() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            &tmp.path().join("01KS00A/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"a",
        );
        write(
            &tmp.path().join("01KS99Z/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"b",
        );
        write(
            &tmp.path().join("01KS50M/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"c",
        );
        let v = load_view(tmp.path()).unwrap();
        let ids: Vec<&str> = v.attempts.iter().map(|a| a.job_id.as_str()).collect();
        assert_eq!(ids, vec!["01KS99Z", "01KS50M", "01KS00A"]);
    }

    #[test]
    fn job_scoped_view_walks_only_that_job() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            &tmp.path().join("01KSWANT/pkgs/tar/lang/fr/1.35/1/x86_64/pkg-meta"),
            VALID_PKG_META,
        );
        write(
            &tmp.path().join("01KSOTHR/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"other",
        );
        let v = load_view_for_job(tmp.path(), "01KSWANT").unwrap();
        assert_eq!(v.totals.attempts, 1);
        assert_eq!(v.totals.pkg_metas, 1);
        assert_eq!(v.attempts[0].job_id, "01KSWANT");
        assert_eq!(v.attempts[0].packages[0].name, "tar");
    }

    #[test]
    fn job_scoped_view_missing_job_dir_yields_empty_attempts() {
        // A swept attempt is an empty view, not an error -- the SPA
        // renders its existing "not on disk" message off the empty
        // attempts list.
        let tmp = tempfile::tempdir().unwrap();
        write(
            &tmp.path().join("01KSOTHR/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"other",
        );
        let v = load_view_for_job(tmp.path(), "01KSGONE").unwrap();
        assert_eq!(v.totals.attempts, 0);
        assert!(v.attempts.is_empty());
    }

    #[test]
    fn empty_attempt_directory_still_lists() {
        let tmp = tempfile::tempdir().unwrap();
        // Just a job-id directory, no pkg-meta inside (build errored
        // before publish, or attempt is still in-flight).
        fs::create_dir_all(tmp.path().join("01KSEMPTY")).unwrap();
        let v = load_view(tmp.path()).unwrap();
        assert_eq!(v.totals.attempts, 1);
        assert_eq!(v.totals.pkg_metas, 0);
        assert_eq!(v.attempts[0].job_id, "01KSEMPTY");
        assert!(v.attempts[0].packages.is_empty());
    }

    #[test]
    fn unrelated_files_under_attempt_are_skipped_not_listed() {
        let tmp = tempfile::tempdir().unwrap();
        // Real pkg-meta:
        write(
            &tmp.path().join("01KSJOB/pkgs/foo/bin/1/1/x86_64/pkg-meta"),
            b"ok",
        );
        // Stray file under the same attempt:
        write(&tmp.path().join("01KSJOB/notes.txt"), b"junk");
        // pkg-meta under a malformed path (missing 'pkgs' prefix):
        write(
            &tmp.path().join("01KSJOB/wrong/foo/bin/1/1/x86_64/pkg-meta"),
            b"bad",
        );
        let v = load_view(tmp.path()).unwrap();
        // Only the one well-formed pkg-meta counts; notes.txt is
        // ignored (wrong filename); the bad pkg-meta is `skipped`.
        assert_eq!(v.totals.attempts, 1);
        assert_eq!(v.totals.pkg_metas, 1);
        assert_eq!(v.skipped_files, 1);
    }

    #[test]
    fn closure_nvr_fallback_projects_store_outputs_for_the_job() {
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join("libcrypt-soname").join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        // A different recipe sharing the store must not leak in.
        write(
            &store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),
            VALID_PKG_META,
        );

        let v = load_view_for_closure_nvr(&closures, "01KJOB", "bash", "5.3", 6).unwrap();
        assert_eq!(v.totals.attempts, 1);
        let a = &v.attempts[0];
        assert_eq!(a.job_id, "01KJOB");
        assert_eq!(a.packages.len(), 1);
        assert_eq!(a.packages[0].name, "bash");
        assert_eq!(a.packages[0].subpkg, "bin");
        assert_eq!(a.packages[0].compressed, 2907);
    }

    #[test]
    fn closure_nvr_fallback_empty_when_no_store_carries_the_nvr() {
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        write(
            &closures.join("other/store/pkgs/bash/bin/5.3/6/x86_64/pkg-meta"),
            VALID_PKG_META,
        );
        // Same name, different version/release -> no store matches.
        let v = load_view_for_closure_nvr(&closures, "01KJOB", "bash", "9.9", 1).unwrap();
        assert_eq!(v.totals.pkg_metas, 0);
    }

    #[test]
    fn closure_footprint_sums_pkgs_and_compressed_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join("abi-rebuilds").join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        write(
            &store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),
            VALID_PKG_META,
        );

        let (pkgs, bytes) = closure_footprint(&closures, "abi-rebuilds");
        assert_eq!(pkgs, 2);
        assert_eq!(bytes, 2907 * 2);
    }

    #[test]
    fn closure_package_names_dedupe_subpkgs_and_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join("c").join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        write(&store.join("pkgs/bash/doc/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        write(&store.join("pkgs/bash/bin/5.3/7/x86_64/pkg-meta"), VALID_PKG_META);
        write(&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"), VALID_PKG_META);
        assert_eq!(closure_package_names(&store), ["bash", "libxcrypt"]);
        assert!(closure_package_names(&closures.join("never-built/store")).is_empty());
    }

    #[test]
    fn closure_footprint_zero_when_store_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        // No store dir for this closure at all.
        assert_eq!(closure_footprint(&closures, "never-built"), (0, 0));
    }

    /// Ages an entry by moving the observation time forward rather than
    /// its `computed_at` back: `Instant` has no origin guarantee, so
    /// subtracting from `now` can underflow on a freshly booted host.
    fn entry(value: (i64, u64)) -> FootprintEntry {
        FootprintEntry { value, computed_at: Instant::now() }
    }

    #[test]
    fn partition_serves_a_fresh_entry_without_scheduling_a_walk() {
        let mut cache = HashMap::new();
        cache.insert("live".to_string(), entry((3, 90)));

        let (ready, missing, expired) = partition_footprints(
            &cache,
            &["live".to_string()],
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(60),
        );

        assert_eq!(ready.get("live"), Some(&(3, 90)));
        assert!(missing.is_empty());
        assert!(expired.is_empty());
    }

    #[test]
    fn partition_serves_an_aged_entry_stale_and_marks_it_for_refresh() {
        let mut cache = HashMap::new();
        cache.insert("aged".to_string(), entry((3, 90)));

        let (ready, missing, expired) = partition_footprints(
            &cache,
            &["aged".to_string()],
            Instant::now() + Duration::from_secs(61),
            Duration::from_secs(60),
        );

        // Still answered from the cache -- the walk happens off the
        // request path, so the caller never blocks on it.
        assert_eq!(ready.get("aged"), Some(&(3, 90)));
        assert!(missing.is_empty());
        assert_eq!(expired, vec!["aged".to_string()]);
    }

    #[test]
    fn partition_reports_an_unseen_closure_as_missing() {
        let cache = HashMap::new();
        let (ready, missing, expired) = partition_footprints(
            &cache,
            &["cold".to_string()],
            Instant::now(),
            Duration::from_secs(60),
        );

        assert!(ready.is_empty());
        assert_eq!(missing, vec!["cold".to_string()]);
        assert!(expired.is_empty());
    }

    #[test]
    fn footprints_walk_on_first_call_then_serve_the_cached_value() {
        // Distinct name: the cache is process-global, so a shared key
        // would couple this test to any other that walks a closure.
        let closure = "footprint-cache-hit";
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join(closure).join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);

        let names = vec![closure.to_string()];
        let first = closure_footprints(&closures, &names);
        assert_eq!(first.get(closure), Some(&(1, 2907)));

        // A second package appears; within the TTL the cached pair is
        // served rather than re-walked.
        write(
            &store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"),
            VALID_PKG_META,
        );
        let second = closure_footprints(&closures, &names);
        assert_eq!(second.get(closure), Some(&(1, 2907)));
    }

    static REFRESH_FLAG: Mutex<()> = Mutex::new(());

    fn aged_count(closures: &Path, closure: &str) -> i64 {
        footprints_aged_past(closures, &[closure.to_string()], Duration::ZERO)[closure].0
    }

    fn no_refresh_in_flight() {
        for _ in 0..500 {
            if !FOOTPRINT_REFRESHING.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("a footprint refresh never finished");
    }

    fn settles_at(closures: &Path, closure: &str, want: i64) {
        for _ in 0..500 {
            if aged_count(closures, closure) == want {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("footprint never refreshed to {want}");
    }

    #[test]
    fn an_aged_footprint_is_served_stale_and_refreshed_each_time_it_ages() {
        let _serial = REFRESH_FLAG.lock().unwrap_or_else(|e| e.into_inner());
        no_refresh_in_flight();
        let closure = "footprint-cache-refresh";
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join(closure).join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        assert_eq!(aged_count(&closures, closure), 1);
        write(&store.join("pkgs/libxcrypt/lib/4.5.2/10/x86_64/pkg-meta"), VALID_PKG_META);
        settles_at(&closures, closure, 2);
        write(&store.join("pkgs/zlib/lib/1.3/1/x86_64/pkg-meta"), VALID_PKG_META);
        settles_at(&closures, closure, 3);
    }

    #[test]
    fn a_refresh_in_flight_holds_off_another() {
        let _serial = REFRESH_FLAG.lock().unwrap_or_else(|e| e.into_inner());
        no_refresh_in_flight();
        let closure = "footprint-cache-in-flight";
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");
        let store = closures.join(closure).join("store");
        write(&store.join("pkgs/bash/bin/5.3/6/x86_64/pkg-meta"), VALID_PKG_META);
        assert_eq!(aged_count(&closures, closure), 1);
        FOOTPRINT_REFRESHING.store(true, Ordering::Release);
        write(&store.join("pkgs/zlib/lib/1.3/1/x86_64/pkg-meta"), VALID_PKG_META);
        for _ in 0..5 {
            assert_eq!(aged_count(&closures, closure), 1);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(aged_count(&closures, closure), 1);
        drop(RefreshGuard);
        settles_at(&closures, closure, 2);
    }

    #[test]
    fn footprints_report_zero_for_a_closure_with_no_store() {
        let closure = "footprint-cache-no-store";
        let tmp = tempfile::tempdir().unwrap();
        let closures = tmp.path().join("designer").join("closures");

        let got = closure_footprints(&closures, &[closure.to_string()]);
        assert_eq!(got.get(closure), Some(&(0, 0)));
    }

    #[test]
    fn pkg_matches_nvr_requires_all_three_fields() {
        let p = ScratchPkg {
            name: "bash".into(),
            subpkg: "bin".into(),
            version: "5.3".into(),
            release: "6".into(),
            arch: "x86_64".into(),
            compressed: 0,
            uncompressed: 0,
        };
        assert!(pkg_matches_nvr(&p, "bash", "5.3", "6"));
        assert!(!pkg_matches_nvr(&p, "tar", "5.3", "6"));
        assert!(!pkg_matches_nvr(&p, "bash", "5.2", "6"));
        assert!(!pkg_matches_nvr(&p, "bash", "5.3", "7"));
    }
}
