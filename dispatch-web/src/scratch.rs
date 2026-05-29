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

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

/// Read-side handle threaded into the server. `root` is the
/// absolute path to the dispatcher's `scratch_repo_root` (default
/// `<data-dir>/repo/scratch/`). `None` when no scratch root was
/// resolved (no data-dir, or no scratch directory present).
#[derive(Clone, Default)]
pub struct LocalScratch {
    pub root: Option<Arc<PathBuf>>,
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
    pub size: u64,
}

pub fn load_view(scratch_root: &Path) -> Result<ScratchView, String> {
    if !scratch_root.is_dir() {
        return Err(format!(
            "scratch root {} is not a directory (no scratch attempts yet?)",
            scratch_root.display()
        ));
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
        collect_pkg_metas(&job_path, &job_path, &mut pkgs, &mut skipped);
        // Always insert an entry even if pkgs is empty, so the
        // attempt shows up in the UI (a worker that errored before
        // emitting any pkg-meta is still visible as an empty
        // attempt directory).
        attempts.insert(job_id, pkgs);
    }
    let mut as_vec: Vec<ScratchAttempt> = attempts
        .into_iter()
        .map(|(job_id, mut packages)| {
            packages.sort_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then(a.subpkg.cmp(&b.subpkg))
                    .then(a.version.cmp(&b.version))
                    .then(a.release.cmp(&b.release))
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
    Ok(ScratchView {
        scratch_root: scratch_root.display().to_string(),
        attempts: as_vec,
        totals,
        skipped_files: skipped,
    })
}

/// Walk one job's directory recursively, treating any file named
/// `pkg-meta` whose path matches `pkgs/<name>/<sub.../...>/<ver>/<rel>/<arch>/pkg-meta`
/// as a scratch publish output. Anything else is counted in
/// `skipped`.
fn collect_pkg_metas(
    job_root: &Path,
    cur: &Path,
    out: &mut Vec<ScratchPkg>,
    skipped: &mut u64,
) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_pkg_metas(job_root, &p, out, skipped);
        } else if p.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
            match read_pkg(job_root, &p) {
                Some(pkg) => out.push(pkg),
                None => *skipped += 1,
            }
        }
    }
}

fn read_pkg(job_root: &Path, path: &Path) -> Option<ScratchPkg> {
    let rel = path.strip_prefix(job_root).ok()?;
    let segs: Vec<&str> = rel
        .iter()
        .filter_map(|s| s.to_str())
        .collect();
    // Expect at least: pkgs / name / sub / ver / rel / arch / pkg-meta = 7
    if segs.first().copied()? != "pkgs" {
        return None;
    }
    if segs.last().copied()? != "pkg-meta" {
        return None;
    }
    if segs.len() < 7 {
        return None;
    }
    let arch = segs[segs.len() - 2];
    let rel_str = segs[segs.len() - 3];
    let ver = segs[segs.len() - 4];
    let name = segs[1];
    let sub_segs = &segs[2..segs.len() - 4];
    if sub_segs.is_empty() {
        return None;
    }
    // On disk the subpkg components are repo_layout-encoded
    // (lang/en\x40boldquot); the SPA and the contents endpoint speak
    // the logical name (lang/en@boldquot). Decode here so a
    // locale-modifier slice round-trips when its link is followed.
    let sub = repo_layout::decode_subpkg_path(&sub_segs.join("/")).ok()?;
    if [name, sub.as_str(), ver, rel_str, arch]
        .iter()
        .any(|s| s.is_empty())
    {
        return None;
    }
    let size = fs::metadata(path).ok()?.len();
    Some(ScratchPkg {
        name: name.to_string(),
        subpkg: sub,
        version: ver.to_string(),
        release: rel_str.to_string(),
        arch: arch.to_string(),
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, body: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    #[test]
    fn rejects_missing_scratch_root() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("no-such-dir");
        let err = load_view(&missing).unwrap_err();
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
            &job.join("pkgs/patch/main/2.8/1/x86_64/pkg-meta"),
            b"patch-main",
        );
        write(
            &job.join("pkgs/patch/doc/2.8/1/x86_64/pkg-meta"),
            b"patch-doc",
        );
        write(
            &job.join("pkgs/tar/lang/fr/1.35/1/x86_64/pkg-meta"),
            b"tar-fr",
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
        assert_eq!(lang_pkg.size, 6);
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
            &tmp.path().join("01KS00A/pkgs/foo/main/1/1/x86_64/pkg-meta"),
            b"a",
        );
        write(
            &tmp.path().join("01KS99Z/pkgs/foo/main/1/1/x86_64/pkg-meta"),
            b"b",
        );
        write(
            &tmp.path().join("01KS50M/pkgs/foo/main/1/1/x86_64/pkg-meta"),
            b"c",
        );
        let v = load_view(tmp.path()).unwrap();
        let ids: Vec<&str> = v.attempts.iter().map(|a| a.job_id.as_str()).collect();
        assert_eq!(ids, vec!["01KS99Z", "01KS50M", "01KS00A"]);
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
            &tmp.path().join("01KSJOB/pkgs/foo/main/1/1/x86_64/pkg-meta"),
            b"ok",
        );
        // Stray file under the same attempt:
        write(&tmp.path().join("01KSJOB/notes.txt"), b"junk");
        // pkg-meta under a malformed path (missing 'pkgs' prefix):
        write(
            &tmp.path().join("01KSJOB/wrong/foo/main/1/1/x86_64/pkg-meta"),
            b"bad",
        );
        let v = load_view(tmp.path()).unwrap();
        // Only the one well-formed pkg-meta counts; notes.txt is
        // ignored (wrong filename); the bad pkg-meta is `skipped`.
        assert_eq!(v.totals.attempts, 1);
        assert_eq!(v.totals.pkg_metas, 1);
        assert_eq!(v.skipped_files, 1);
    }
}
