//! Keep the files the reproducibility gate saw diverge.
//!
//! A failed job's work dir holds both build trees, but it is one of only
//! `max_kept_failures` and a busy closure reaps it within hours. On a gate
//! failure the worker copies just the diverging files of both runs to
//! `<state_dir>/logs/<job>.repro/`, beside the job's log and on the same
//! `log_retention_days` clock, so the two sides can be fetched and compared
//! (`GET /api/v1/jobs/{id}/repro`).
//!
//! Layout: `1/<path>` and `2/<path>` hold the first and second run's bytes
//! of each kept regular file; `index.json` names every diverging path with
//! both sides' manifest entries and whether, and why not, each was kept.
//! The index is written last, so a dir without one is an interrupted copy.

use std::io;
use std::path::{Component, Path, PathBuf};

use autobuilder_core::DivergedFile;
use pkg_format::FileEntry;
use serde_json::{Value, json};

/// A single side's file larger than this is listed but not copied.
pub const FILE_MAX: u64 = 64 << 20;
/// What one job may keep in all, both sides together.
pub const TOTAL_MAX: u64 = 256 << 20;
pub const INDEX: &str = "index.json";

/// `<state_dir>/logs/<job>.repro`, beside the job's log.
pub fn dir_for_job(state_dir: &Path, job_id: &str) -> PathBuf {
    state_dir.join("logs").join(format!("{job_id}.repro"))
}

/// The on-disk path of a manifest path under a run's root, or `None` when
/// it is not a plain relative path (no `..`, no root once the leading `/`
/// is gone).
pub fn under(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = Path::new(path.trim_start_matches('/'));
    let plain = rel.components().all(|c| matches!(c, Component::Normal(_)));
    (plain && rel.components().next().is_some()).then(|| root.join(rel))
}

/// Open `path` under `root` for reading only if it is a regular file
/// reached through real directories: a symlinked parent inside a build
/// tree may point anywhere on the host.
pub fn open_regular(root: &Path, path: &str) -> io::Result<(std::fs::File, u64)> {
    let target = under(root, path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("not a plain path: {path}")))?;
    let mut at = root.to_path_buf();
    let rel = target.strip_prefix(root).unwrap_or(&target).to_path_buf();
    let mut parts = rel.components().peekable();
    while let Some(c) = parts.next() {
        at.push(c);
        let md = std::fs::symlink_metadata(&at)?;
        let last = parts.peek().is_none();
        if md.file_type().is_symlink() || (!last && !md.is_dir()) || (last && !md.is_file()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file reached through directories", at.display()),
            ));
        }
    }
    let file = std::fs::File::open(&at)?;
    let len = file.metadata()?.len();
    Ok((file, len))
}

fn entry_json(e: &FileEntry) -> Value {
    match e {
        FileEntry::Regular(r) => json!({
            "type": "file", "size": r.size, "sha256": r.sha256,
            "mode": format!("{:o}", r.mode), "uid": r.uid, "gid": r.gid, "build_id": r.build_id,
        }),
        FileEntry::Symlink(s) => json!({ "type": "symlink", "target": s.target, "uid": s.uid, "gid": s.gid }),
        FileEntry::Directory(d) => json!({
            "type": "dir", "mode": format!("{:o}", d.mode), "uid": d.uid, "gid": d.gid,
        }),
    }
}

fn copy_out(tree: &Path, path: &str, dest: &Path) -> io::Result<u64> {
    use std::os::unix::fs::PermissionsExt;
    let (mut src, _) = open_regular(tree, path)?;
    let out = under(dest, path).ok_or_else(|| io::Error::other("unreachable: path was checked"))?;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::File::create(&out)?;
    let n = io::copy(&mut src, &mut f)?;
    // The build's own mode is in the index; the copy only has to be readable.
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(n)
}

/// Copy both runs' bytes of each diverging regular file from `trees`
/// (each run's merged install root) into `dest`, replacing what a previous
/// attempt of the job left. Pairs are kept smallest first, so the job cap
/// drops the largest files rather than the most of them; a pair is kept
/// whole or not at all. Returns the index it wrote.
pub fn keep(dest: &Path, trees: [&Path; 2], diverged: &[DivergedFile]) -> io::Result<Value> {
    keep_capped(dest, trees, diverged, [FILE_MAX, TOTAL_MAX])
}

fn keep_capped(dest: &Path, trees: [&Path; 2], diverged: &[DivergedFile], caps: [u64; 2]) -> io::Result<Value> {
    let [file_max, total_max] = caps;
    match std::fs::remove_dir_all(dest) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::create_dir_all(dest)?;

    let side_size = |e: &Option<FileEntry>| match e {
        Some(FileEntry::Regular(r)) => Some(r.size),
        _ => None,
    };
    let mut order: Vec<usize> = (0..diverged.len()).collect();
    order.sort_by_key(|&i| {
        let d = &diverged[i];
        side_size(&d.first).unwrap_or(0) + side_size(&d.second).unwrap_or(0)
    });

    let mut rows: Vec<Value> = diverged
        .iter()
        .map(|d| {
            let change = match (&d.first, &d.second) {
                (Some(_), Some(_)) => "changed",
                (Some(_), None) => "only_first",
                _ => "only_second",
            };
            let side = |e: &Option<FileEntry>| e.as_ref().map(entry_json).unwrap_or(Value::Null);
            json!({ "path": d.path, "change": change, "first": side(&d.first), "second": side(&d.second) })
        })
        .collect();

    let mut kept_bytes = 0u64;
    let mut not_kept = 0usize;
    for i in order {
        let d = &diverged[i];
        let sizes = [side_size(&d.first), side_size(&d.second)];
        let wanted: u64 = sizes.iter().flatten().sum();
        let refusal = if sizes.iter().all(Option::is_none) {
            None // nothing but symlinks and dirs: the index says it all
        } else if sizes.iter().flatten().any(|&n| n > file_max) {
            Some(format!("larger than the {} MiB a file may keep", file_max >> 20))
        } else if kept_bytes + wanted > total_max {
            Some(format!("the job's {} MiB of kept files was used up", total_max >> 20))
        } else {
            None
        };
        let sides: Vec<usize> = (0..2).filter(|&n| sizes[n].is_some()).collect();
        let refusal = refusal.or_else(|| {
            let mut copied: Vec<(PathBuf, u64)> = Vec::new();
            for &n in &sides {
                let side_dest = dest.join((n + 1).to_string());
                match copy_out(trees[n], &d.path, &side_dest) {
                    Ok(bytes) => copied.push((side_dest, bytes)),
                    Err(e) => {
                        // A lone side has nothing to diff against: roll back the other.
                        for (side_dest, _) in &copied {
                            if let Some(p) = under(side_dest, &d.path) {
                                let _ = std::fs::remove_file(p);
                            }
                        }
                        return Some(format!("not copied: {e}"));
                    }
                }
            }
            kept_bytes += copied.iter().map(|(_, b)| b).sum::<u64>();
            None
        });
        for n in sides {
            let row = &mut rows[i][["first", "second"][n]];
            match &refusal {
                Some(why) => {
                    row["kept"] = json!(false);
                    row["note"] = json!(why);
                    not_kept += 1;
                }
                None => row["kept"] = json!(true),
            }
        }
    }

    let index = json!({
        "files": rows,
        "kept_bytes": kept_bytes,
        "not_kept": not_kept,
        "file_max": file_max,
        "total_max": total_max,
    });
    let tmp = dest.join(format!("{INDEX}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(&index).map_err(io::Error::other)?)?;
    std::fs::rename(&tmp, dest.join(INDEX))?;
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{RegularFile, SymlinkEntry};

    fn reg(path: &str, size: u64) -> FileEntry {
        FileEntry::Regular(RegularFile { path: path.into(), mode: 0o755, sha256: "s".into(), size, ..Default::default() })
    }

    fn put(root: &Path, path: &str, body: &[u8]) {
        let p = under(root, path).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn diverged(path: &str, first: Option<FileEntry>, second: Option<FileEntry>) -> DivergedFile {
        DivergedFile { path: path.into(), first, second }
    }

    #[test]
    fn both_sides_of_a_drifted_file_are_kept_and_indexed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, dest) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("k"));
        put(&a, "/usr/bin/foo", b"one");
        put(&b, "/usr/bin/foo", b"two!");
        put(&b, "/usr/share/new", b"x");
        let link = FileEntry::Symlink(SymlinkEntry { path: "/l".into(), target: "a".into(), ..Default::default() });
        let link2 = FileEntry::Symlink(SymlinkEntry { path: "/l".into(), target: "b".into(), ..Default::default() });
        let d = [
            diverged("/l", Some(link), Some(link2)),
            diverged("/usr/bin/foo", Some(reg("/usr/bin/foo", 3)), Some(reg("/usr/bin/foo", 4))),
            diverged("/usr/share/new", None, Some(reg("/usr/share/new", 1))),
        ];
        let index = keep(&dest, [&a, &b], &d).unwrap();
        assert_eq!(std::fs::read(dest.join("1/usr/bin/foo")).unwrap(), b"one");
        assert_eq!(std::fs::read(dest.join("2/usr/bin/foo")).unwrap(), b"two!");
        assert_eq!(std::fs::read(dest.join("2/usr/share/new")).unwrap(), b"x");
        assert!(!dest.join("1/usr/share/new").exists());
        let on_disk: Value = serde_json::from_slice(&std::fs::read(dest.join(INDEX)).unwrap()).unwrap();
        assert_eq!(on_disk, index);
        let files = index["files"].as_array().unwrap();
        assert_eq!(files[0]["first"]["target"], "a");
        assert_eq!(files[0]["first"].get("kept"), None);
        assert_eq!(files[1]["change"], "changed");
        assert_eq!(files[1]["first"]["mode"], "755");
        assert_eq!(files[1]["second"]["kept"], true);
        assert_eq!(files[2]["change"], "only_second");
        assert_eq!(files[2]["first"], Value::Null);
        assert_eq!(index["kept_bytes"], 8);
        assert_eq!(index["not_kept"], 0);
    }

    #[test]
    fn an_oversized_file_is_listed_not_copied_and_a_rerun_starts_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, dest) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("k"));
        put(&a, "/big", b"a");
        put(&b, "/big", b"b");
        std::fs::create_dir_all(dest.join("1")).unwrap();
        std::fs::write(dest.join("1/stale"), b"old attempt").unwrap();
        let d = [diverged("/big", Some(reg("/big", FILE_MAX + 1)), Some(reg("/big", 1)))];
        let index = keep(&dest, [&a, &b], &d).unwrap();
        let row = &index["files"][0];
        assert_eq!(row["first"]["kept"], false);
        assert!(row["first"]["note"].as_str().unwrap().contains("64 MiB"), "{row}");
        assert_eq!(row["second"]["kept"], false, "a pair is kept whole or not at all");
        assert!(!dest.join("2/big").exists());
        assert!(!dest.join("1/stale").exists());
        assert_eq!(index["not_kept"], 2);
    }

    #[test]
    fn the_job_cap_keeps_the_smallest_pairs_and_drops_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, dest) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("k"));
        let mut d = Vec::new();
        for (path, n) in [("/d", 4usize), ("/a", 1), ("/c", 3), ("/b", 2)] {
            put(&a, path, &vec![b'1'; n]);
            put(&b, path, &vec![b'2'; n]);
            d.push(diverged(path, Some(reg(path, n as u64)), Some(reg(path, n as u64))));
        }
        let index = keep_capped(&dest, [&a, &b], &d, [FILE_MAX, 10]).unwrap();
        let rows = &index["files"];
        for (i, kept) in [(1, true), (3, true), (2, false), (0, false)] {
            for side in ["first", "second"] {
                assert_eq!(rows[i][side]["kept"], kept, "{}", rows[i]);
            }
            if !kept {
                assert!(rows[i]["first"]["note"].as_str().unwrap().contains("used up"), "{}", rows[i]);
                assert!(!dest.join("1").join(&rows[i]["path"].as_str().unwrap()[1..]).exists());
            }
        }
        assert_eq!(index["kept_bytes"], 6);
        assert_eq!(index["not_kept"], 4);
        assert_eq!(index["total_max"], 10);
    }

    #[test]
    fn a_pair_whose_second_side_fails_to_copy_is_rolled_back_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, dest) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("k"));
        put(&a, "/gone", b"first");
        put(&a, "/linked", b"first");
        put(&b, "/elsewhere", b"second");
        std::os::unix::fs::symlink(b.join("elsewhere"), b.join("linked")).unwrap();
        let d = [
            diverged("/gone", Some(reg("/gone", 5)), Some(reg("/gone", 6))),
            diverged("/linked", Some(reg("/linked", 5)), Some(reg("/linked", 6))),
        ];
        let index = keep(&dest, [&a, &b], &d).unwrap();
        for (i, path) in ["/gone", "/linked"].into_iter().enumerate() {
            let row = &index["files"][i];
            for side in ["first", "second"] {
                assert_eq!(row[side]["kept"], false, "{row}");
                assert!(row[side]["note"].as_str().unwrap().starts_with("not copied: "), "{row}");
            }
            assert!(!under(&dest.join("1"), path).unwrap().exists(), "{path} side 1 was not rolled back");
        }
        assert_eq!(index["kept_bytes"], 0);
        assert_eq!(index["not_kept"], 4);
    }

    #[test]
    fn under_never_leaves_its_root_for_any_short_path() {
        let root = Path::new("/kept/1");
        let alphabet = ['/', '.', 'a', '\\', '\0'];
        let mut level = vec![String::new()];
        let mut paths = level.clone();
        for _ in 0..6 {
            level = level.iter().flat_map(|p| alphabet.iter().map(move |c| format!("{p}{c}"))).collect();
            paths.extend(level.iter().cloned());
        }
        for path in &paths {
            if let Some(p) = under(root, path) {
                let rel = p.strip_prefix(root).unwrap_or_else(|_| panic!("{path:?} -> {p:?}"));
                assert!(rel.components().all(|c| matches!(c, Component::Normal(_))), "{path:?} -> {p:?}");
                assert!(rel.components().next().is_some(), "{path:?} is the root itself");
            }
        }
    }

    #[test]
    fn a_symlinked_parent_is_never_followed_out_of_the_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, outside) = (tmp.path().join("a"), tmp.path().join("outside"));
        put(&outside, "/secret", b"host file");
        std::fs::create_dir_all(&a).unwrap();
        std::os::unix::fs::symlink(&outside, a.join("usr")).unwrap();
        assert!(open_regular(&a, "/usr/secret").is_err());
        assert!(open_regular(&a, "/../outside/secret").is_err());
        assert!(under(&a, "/").is_none());
    }
}
