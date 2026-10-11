//! Source-diff between two cached release tarballs, unpacked exactly as the
//! build pipeline does, for curator review of upstream bumps.
//!
//! Materialized pairs are bounded by an in-memory LRU (the scratch root is
//! wiped on construction), and one mutex serializes all work: this is
//! low-volume review traffic.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use autobuilder_api::{SourceDiffEntry, SourceDiffFile, SourceDiffStat, SourceDiffStatus};
use similar::{ChangeTag, TextDiff};

use crate::Error;

/// Most materialized sha-pair scratch trees kept on disk at once.
/// Past this, the least-recently-used pair is reaped.
const MAX_PAIRS: usize = 16;

/// Content-similarity ratio at or above which a remove+add pair is
/// reported as a rename. Matches git's default rename threshold.
const RENAME_THRESHOLD: f32 = 0.5;

/// Rename detection is O(removed * added) tarball reads. Past this
/// many candidate pairs, skip it and flag `renames_truncated` so a
/// pathological release (mass move) cannot stall a stat request.
const RENAME_PAIR_BUDGET: usize = 4_000;

/// Rendered-diff byte cap for the `file` endpoint. Nobody reads a
/// 40k-line regenerated `configure` inline; the diffstat row already
/// told the story. The cap is on the unified-diff output, not the file
/// size: a small change to a large file still renders, while a wholesale
/// rewrite returns sizes only.
const FILE_DIFF_MAX_BYTES: u64 = 1 << 20;

/// Wall-clock bound on the Myers diff. A small edit to a large file
/// converges well under this; a wholesale rewrite would otherwise be
/// O(N*D) and stall the request, so past the deadline `similar` falls
/// back to a coarser (larger) diff that the byte cap then rejects.
const FILE_DIFF_TIMEOUT: Duration = Duration::from_millis(500);

/// Bytes sniffed for a NUL when deciding "binary".
const BINARY_SNIFF_BYTES: usize = 8192;

/// Shared, mutex-guarded materializer for source-diff scratch trees.
pub struct SourceDiffCache {
    /// `<state_dir>/source-diff`; holds one `<old>.<new>/` dir per
    /// live pair, each with `old/` and `new/` unpacked trees.
    root: PathBuf,
    /// `<state_dir>/cache`; the content-addressed tarball cache.
    cache_root: PathBuf,
    inner: Mutex<Lru>,
}

/// LRU order of live pair keys; most-recently-used at the back.
struct Lru {
    order: Vec<String>,
}

struct Pair {
    old: PathBuf,
    new: PathBuf,
}

impl SourceDiffCache {
    pub fn new(state_dir: &Path) -> Self {
        let root = state_dir.join("source-diff");
        // Stale scratch from a prior run is untracked by the in-memory
        // LRU; wipe it so the disk bound holds from the first request.
        let _ = std::fs::remove_dir_all(&root);
        SourceDiffCache {
            root,
            cache_root: state_dir.join("cache"),
            inner: Mutex::new(Lru { order: Vec::new() }),
        }
    }

    /// Diffstat for the `(old, new)` pair. An identical pair succeeds
    /// with empty entries and zero totals.
    pub fn stat(&self, old: &str, new: &str, repo_roots: &[PathBuf]) -> Result<SourceDiffStat, Error> {
        let mut lru = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pair = self.materialize(&mut lru, old, new, repo_roots)?;
        compute_stat(&pair.old, &pair.new, old, new)
    }

    /// Unified diff for one `path` in the `(old, new)` pair.
    pub fn file(&self, old: &str, new: &str, path: &str, repo_roots: &[PathBuf]) -> Result<SourceDiffFile, Error> {
        let rel = sanitize_rel(path)?;
        let mut lru = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pair = self.materialize(&mut lru, old, new, repo_roots)?;
        compute_file(&pair.old, &pair.new, path, &rel)
    }

    fn materialize(&self, lru: &mut Lru, old: &str, new: &str, repo_roots: &[PathBuf]) -> Result<Pair, Error> {
        let key = format!("{old}.{new}");
        let dir = self.root.join(&key);
        let pair = Pair {
            old: dir.join("old"),
            new: dir.join("new"),
        };

        if let Some(pos) = lru.order.iter().position(|k| k == &key) {
            let k = lru.order.remove(pos);
            lru.order.push(k);
            return Ok(pair);
        }

        let old_tar = self.cached_tarball(old, repo_roots)?;
        let new_tar = self.cached_tarball(new, repo_roots)?;
        // Defensive: post-new() the dir should not exist, but a prior
        // failed materialize could have left a half-unpacked tree.
        let _ = std::fs::remove_dir_all(&dir);
        let unpacked = autobuilder_core::unpack(&old_tar, &pair.old)
            .and_then(|_| autobuilder_core::unpack(&new_tar, &pair.new));
        if let Err(e) = unpacked {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e.into());
        }
        lru.order.push(key);
        self.evict(lru);
        Ok(pair)
    }

    /// The cached tarball, seeded from a stage repo's `sources/` store when
    /// the cache has lost it.
    fn cached_tarball(&self, sha: &str, repo_roots: &[PathBuf]) -> Result<PathBuf, Error> {
        let path = autobuilder_core::cache_path(&self.cache_root, sha)?;
        if !crate::source_store::seed_cache(&self.cache_root, sha, repo_roots) {
            return Err(Error::SourceNotCached {
                sha: sha.to_string(),
            });
        }
        Ok(path)
    }

    fn evict(&self, lru: &mut Lru) {
        while lru.order.len() > MAX_PAIRS {
            let victim = lru.order.remove(0);
            let dir = self.root.join(&victim);
            let bytes = dir_size(&dir);
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => eprintln!(
                    "source-diff: evicted LRU scratch pair {victim} ({bytes} bytes reclaimed)"
                ),
                Err(e) => {
                    eprintln!("source-diff: failed to reap scratch pair {victim}: {e}")
                }
            }
        }
    }
}

/// Reject absolute paths, `..`, `.`, and empty components; normalize
/// to a forward-slash relative `PathBuf`. A traversal attempt is a
/// bad request, not a path-missing 404.
fn sanitize_rel(path: &str) -> Result<PathBuf, Error> {
    if path.is_empty() {
        return Err(Error::SourceDiffPathInvalid {
            path: path.to_string(),
        });
    }
    let mut out = PathBuf::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::SourceDiffPathInvalid {
                path: path.to_string(),
            });
        }
        out.push(seg);
    }
    Ok(out)
}

// -- Tree walking ---------------------------------------------------

struct Node {
    abs: PathBuf,
    symlink: bool,
    size: u64,
}

/// Walk every regular file and symlink under `root` (directories are
/// implied by their contents). Keyed by forward-slash relative path,
/// sorted for deterministic output.
fn walk(root: &Path) -> Result<BTreeMap<String, Node>, Error> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|e| read_err(&dir, e))?;
        for ent in rd {
            let ent = ent.map_err(|e| read_err(&dir, e))?;
            let ft = ent.file_type().map_err(|e| read_err(&ent.path(), e))?;
            let abs = ent.path();
            if ft.is_dir() {
                stack.push(abs);
                continue;
            }
            let rel = match abs.strip_prefix(root) {
                Ok(r) => r.to_string_lossy().into_owned(),
                Err(_) => continue,
            };
            let (symlink, size) = if ft.is_symlink() {
                let tgt = std::fs::read_link(&abs).map_err(|e| read_err(&abs, e))?;
                (true, tgt.as_os_str().as_bytes().len() as u64)
            } else {
                (false, ent.metadata().map_err(|e| read_err(&abs, e))?.len())
            };
            out.insert(rel, Node { abs, symlink, size });
        }
    }
    Ok(out)
}

fn read_node(node: &Node) -> Result<Vec<u8>, Error> {
    if node.symlink {
        let tgt = std::fs::read_link(&node.abs).map_err(|e| read_err(&node.abs, e))?;
        Ok(tgt.as_os_str().as_bytes().to_vec())
    } else {
        std::fs::read(&node.abs).map_err(|e| read_err(&node.abs, e))
    }
}

fn read_err(path: &Path, source: std::io::Error) -> Error {
    Error::State {
        message: format!("source-diff read {}: {source}", path.display()),
    }
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_dir() {
                stack.push(ent.path());
            } else if let Ok(md) = ent.metadata() {
                total += md.len();
            }
        }
    }
    total
}

// -- stat -----------------------------------------------------------

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(BINARY_SNIFF_BYTES).any(|&b| b == 0)
}

fn as_text(bytes: &[u8]) -> Option<&str> {
    if is_binary(bytes) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

fn count_lines(text: &str) -> u64 {
    if text.is_empty() {
        0
    } else {
        text.lines().count() as u64
    }
}

/// Unified-diff insert/delete line counts for a modified text pair.
/// Returns `(0, 0, true)` if either side is binary or non-UTF-8.
fn line_delta(old: &[u8], new: &[u8]) -> (u64, u64, bool) {
    let (Some(ot), Some(nt)) = (as_text(old), as_text(new)) else {
        return (0, 0, true);
    };
    let diff = TextDiff::configure()
        .timeout(FILE_DIFF_TIMEOUT)
        .diff_lines(ot, nt);
    let mut added = 0;
    let mut removed = 0;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    (added, removed, false)
}

fn compute_stat(
    old_root: &Path,
    new_root: &Path,
    old_sha: &str,
    new_sha: &str,
) -> Result<SourceDiffStat, Error> {
    let old = walk(old_root)?;
    let new = walk(new_root)?;

    let mut entries: Vec<SourceDiffEntry> = Vec::new();
    let mut removed_paths: Vec<String> = Vec::new();

    for (path, onode) in &old {
        match new.get(path) {
            Some(nnode) => {
                let oc = read_node(onode)?;
                let nc = read_node(nnode)?;
                if oc == nc {
                    continue;
                }
                let (added, removed, binary) = line_delta(&oc, &nc);
                entries.push(SourceDiffEntry {
                    path: path.clone(),
                    status: SourceDiffStatus::Modified,
                    old_path: None,
                    added_lines: added,
                    removed_lines: removed,
                    old_bytes: onode.size,
                    new_bytes: nnode.size,
                    binary,
                });
            }
            None => removed_paths.push(path.clone()),
        }
    }
    let added_paths: Vec<String> = new
        .keys()
        .filter(|p| !old.contains_key(*p))
        .cloned()
        .collect();

    let (renames, renames_truncated) =
        detect_renames(&old, &new, &removed_paths, &added_paths)?;
    let renamed_old: HashSet<&String> = renames.iter().map(|(o, _)| o).collect();
    let renamed_new: HashSet<&String> = renames.iter().map(|(_, n)| n).collect();

    for (old_path, new_path) in &renames {
        let oc = read_node(&old[old_path])?;
        let nc = read_node(&new[new_path])?;
        let (added, removed, binary) = line_delta(&oc, &nc);
        entries.push(SourceDiffEntry {
            path: new_path.clone(),
            status: SourceDiffStatus::Renamed,
            old_path: Some(old_path.clone()),
            added_lines: added,
            removed_lines: removed,
            old_bytes: old[old_path].size,
            new_bytes: new[new_path].size,
            binary,
        });
    }

    for path in &removed_paths {
        if renamed_old.contains(path) {
            continue;
        }
        let content = read_node(&old[path])?;
        let (lines, binary) = match as_text(&content) {
            Some(t) => (count_lines(t), false),
            None => (0, true),
        };
        entries.push(SourceDiffEntry {
            path: path.clone(),
            status: SourceDiffStatus::Removed,
            old_path: None,
            added_lines: 0,
            removed_lines: lines,
            old_bytes: old[path].size,
            new_bytes: 0,
            binary,
        });
    }

    for path in &added_paths {
        if renamed_new.contains(path) {
            continue;
        }
        let content = read_node(&new[path])?;
        let (lines, binary) = match as_text(&content) {
            Some(t) => (count_lines(t), false),
            None => (0, true),
        };
        entries.push(SourceDiffEntry {
            path: path.clone(),
            status: SourceDiffStatus::Added,
            old_path: None,
            added_lines: lines,
            removed_lines: 0,
            old_bytes: 0,
            new_bytes: new[path].size,
            binary,
        });
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let added_lines = entries.iter().map(|e| e.added_lines).sum();
    let removed_lines = entries.iter().map(|e| e.removed_lines).sum();

    Ok(SourceDiffStat {
        old_sha: old_sha.to_string(),
        new_sha: new_sha.to_string(),
        files_changed: entries.len() as u64,
        added_lines,
        removed_lines,
        entries,
        renames_truncated,
    })
}

/// Greedy rename pairing: each removed text file claims the most
/// content-similar unclaimed added text file at or above
/// [`RENAME_THRESHOLD`]. Binary/non-UTF-8 files never pair. Returns
/// the pairs plus a `truncated` flag when the candidate set exceeded
/// [`RENAME_PAIR_BUDGET`] and detection was skipped.
fn detect_renames(
    old: &BTreeMap<String, Node>,
    new: &BTreeMap<String, Node>,
    removed: &[String],
    added: &[String],
) -> Result<(Vec<(String, String)>, bool), Error> {
    if removed.is_empty() || added.is_empty() {
        return Ok((Vec::new(), false));
    }
    if removed.len().saturating_mul(added.len()) > RENAME_PAIR_BUDGET {
        return Ok((Vec::new(), true));
    }

    let added_text: Vec<Option<String>> = added
        .iter()
        .map(|p| read_node(&new[p]).map(|b| as_text(&b).map(|t| t.to_string())))
        .collect::<Result<_, _>>()?;

    let mut used: HashSet<usize> = HashSet::new();
    let mut pairs = Vec::new();
    for rp in removed {
        let rc = read_node(&old[rp])?;
        let Some(rt) = as_text(&rc) else { continue };
        let mut best: Option<(usize, f32)> = None;
        for (i, at) in added_text.iter().enumerate() {
            if used.contains(&i) {
                continue;
            }
            let Some(at) = at else { continue };
            let ratio = TextDiff::configure()
                .timeout(FILE_DIFF_TIMEOUT)
                .diff_lines(rt, at.as_str())
                .ratio();
            if ratio >= RENAME_THRESHOLD && best.is_none_or(|(_, br)| ratio > br) {
                best = Some((i, ratio));
            }
        }
        if let Some((i, _)) = best {
            used.insert(i);
            pairs.push((rp.clone(), added[i].clone()));
        }
    }
    Ok((pairs, false))
}

// -- file -----------------------------------------------------------

struct Side {
    bytes: Vec<u8>,
    size: u64,
}

fn load_side(root: &Path, rel: &Path) -> Result<Option<Side>, Error> {
    let mut prefix = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(c) = comps.next() {
        if comps.peek().is_none() {
            break;
        }
        prefix.push(c);
        match std::fs::symlink_metadata(&prefix) {
            Ok(m) if m.file_type().is_symlink() => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(read_err(&prefix, e)),
        }
    }
    let abs = root.join(rel);
    let md = match std::fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read_err(&abs, e)),
    };
    if md.is_dir() {
        // A directory occupying the path is not a file diff; treat as
        // absent on this side.
        return Ok(None);
    }
    if md.file_type().is_symlink() {
        let tgt = std::fs::read_link(&abs).map_err(|e| read_err(&abs, e))?;
        let bytes = tgt.as_os_str().as_bytes().to_vec();
        let size = bytes.len() as u64;
        Ok(Some(Side { bytes, size }))
    } else {
        let bytes = std::fs::read(&abs).map_err(|e| read_err(&abs, e))?;
        let size = bytes.len() as u64;
        Ok(Some(Side { bytes, size }))
    }
}

fn unified_diff(path: &str, old: &str, new: &str) -> String {
    TextDiff::configure()
        .timeout(FILE_DIFF_TIMEOUT)
        .diff_lines(old, new)
        .unified_diff()
        .header(&format!("a/{path}"), &format!("b/{path}"))
        .to_string()
}

fn compute_file(
    old_root: &Path,
    new_root: &Path,
    path: &str,
    rel: &Path,
) -> Result<SourceDiffFile, Error> {
    let old = load_side(old_root, rel)?;
    let new = load_side(new_root, rel)?;

    let (status, old_path) = match (old.is_some(), new.is_some()) {
        (true, true) => (SourceDiffStatus::Modified, None),
        (false, true) => (SourceDiffStatus::Added, None),
        (true, false) => (SourceDiffStatus::Removed, None),
        (false, false) => {
            return Err(Error::SourceDiffPathMissing {
                path: path.to_string(),
            });
        }
    };

    let old_bytes = old.as_ref().map(|s| s.size).unwrap_or(0);
    let new_bytes = new.as_ref().map(|s| s.size).unwrap_or(0);

    let any_binary = old.as_ref().is_some_and(|s| is_binary(&s.bytes))
        || new.as_ref().is_some_and(|s| is_binary(&s.bytes));

    let (diff, note) = if any_binary {
        (None, Some("binary; sizes only".to_string()))
    } else {
        let empty: &[u8] = &[];
        let old_b = old.as_ref().map(|s| s.bytes.as_slice()).unwrap_or(empty);
        let new_b = new.as_ref().map(|s| s.bytes.as_slice()).unwrap_or(empty);
        match (std::str::from_utf8(old_b), std::str::from_utf8(new_b)) {
            (Ok(ot), Ok(nt)) if ot == nt => {
                (None, Some("no content change".to_string()))
            }
            (Ok(ot), Ok(nt)) => {
                let text = unified_diff(path, ot, nt);
                if text.len() as u64 > FILE_DIFF_MAX_BYTES {
                    (
                        None,
                        Some(format!(
                            "diff exceeds {FILE_DIFF_MAX_BYTES}-byte cap; sizes only"
                        )),
                    )
                } else {
                    (Some(text), None)
                }
            }
            _ => (None, Some("not valid UTF-8; sizes only".to_string())),
        }
    };

    Ok(SourceDiffFile {
        path: path.to_string(),
        status,
        old_path,
        old_bytes,
        new_bytes,
        diff,
        note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Build a zstd-compressed tar (the unpacker sniffs by magic; a
    /// plain tar is not a recognized format).
    fn tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            for (path, content) in entries {
                let mut h = tar::Header::new_gnu();
                h.set_size(content.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, path, *content).unwrap();
            }
            b.finish().unwrap();
        }
        zstd::stream::encode_all(&tar_bytes[..], 0).unwrap()
    }

    fn seed(cache_root: &Path, entries: &[(&str, &[u8])]) -> String {
        let bytes = tarball(entries);
        let sha = hex::encode(Sha256::digest(&bytes));
        let p = autobuilder_core::cache_path(cache_root, &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &bytes).unwrap();
        sha
    }

    fn setup() -> (tempfile::TempDir, SourceDiffCache, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let cache_root = dir.join("cache");
        std::fs::create_dir_all(&cache_root).unwrap();
        let cache = SourceDiffCache::new(&dir);
        (tmp, cache, cache_root)
    }

    fn entry<'a>(stat: &'a SourceDiffStat, path: &str) -> &'a SourceDiffEntry {
        stat.entries.iter().find(|e| e.path == path).unwrap()
    }

    #[test]
    fn modified_file_counts_added_lines_under_stripped_prefix() {
        let (_t, cache, cr) = setup();
        // Version-prefixed top dirs are stripped by the unpacker, so
        // a.txt lines up across the two tarballs.
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"one\ntwo\n"), ("pkg-1.0/b.txt", b"x\n")]);
        let new = seed(
            &cr,
            &[("pkg-1.1/a.txt", b"one\ntwo\nthree\n"), ("pkg-1.1/b.txt", b"x\n")],
        );
        let s = cache.stat(&old, &new, &[]).unwrap();
        assert_eq!(s.files_changed, 1);
        let e = entry(&s, "a.txt");
        assert!(matches!(e.status, SourceDiffStatus::Modified));
        assert_eq!(e.added_lines, 1);
        assert_eq!(e.removed_lines, 0);
        assert!(!e.binary);
        assert_eq!(s.added_lines, 1);
        assert_eq!(s.removed_lines, 0);
        assert!(!s.renames_truncated);
    }

    #[test]
    fn added_and_removed_files_carry_line_counts() {
        let (_t, cache, cr) = setup();
        let old = seed(
            &cr,
            &[("pkg-1.0/keep.txt", b"k\n"), ("pkg-1.0/gone.txt", b"g1\ng2\n")],
        );
        let new = seed(
            &cr,
            &[("pkg-1.1/keep.txt", b"k\n"), ("pkg-1.1/added.txt", b"a1\na2\na3\n")],
        );
        let s = cache.stat(&old, &new, &[]).unwrap();
        assert_eq!(s.files_changed, 2);
        let gone = entry(&s, "gone.txt");
        assert!(matches!(gone.status, SourceDiffStatus::Removed));
        assert_eq!(gone.removed_lines, 2);
        assert_eq!(gone.new_bytes, 0);
        let added = entry(&s, "added.txt");
        assert!(matches!(added.status, SourceDiffStatus::Added));
        assert_eq!(added.added_lines, 3);
        assert_eq!(added.old_bytes, 0);
    }

    #[test]
    fn rename_detected_above_threshold() {
        let (_t, cache, cr) = setup();
        let old = seed(
            &cr,
            &[("pkg-1.0/keep.txt", b"k\n"), ("pkg-1.0/old.txt", b"l1\nl2\nl3\nl4\n")],
        );
        let new = seed(
            &cr,
            &[("pkg-1.1/keep.txt", b"k\n"), ("pkg-1.1/new.txt", b"l1\nl2\nl3\nl4\nl5\n")],
        );
        let s = cache.stat(&old, &new, &[]).unwrap();
        assert_eq!(s.files_changed, 1, "rename must not read as delete+add");
        let e = entry(&s, "new.txt");
        assert!(matches!(e.status, SourceDiffStatus::Renamed));
        assert_eq!(e.old_path.as_deref(), Some("old.txt"));
        assert_eq!(e.added_lines, 1);
        assert!(!s.entries.iter().any(|e| matches!(e.status, SourceDiffStatus::Removed)));
    }

    #[test]
    fn identical_trees_yield_zero_summary() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"same\n")]);
        let new = seed(&cr, &[("pkg-1.1/a.txt", b"same\n")]);
        let s = cache.stat(&old, &new, &[]).unwrap();
        assert_eq!(s.files_changed, 0);
        assert!(s.entries.is_empty());
        assert_eq!(s.added_lines, 0);
        assert_eq!(s.removed_lines, 0);
        assert!(!s.renames_truncated);
    }

    #[test]
    fn binary_modification_flagged_without_line_counts() {
        let (_t, cache, cr) = setup();
        let old = seed(
            &cr,
            &[("pkg-1.0/keep.txt", b"k\n"), ("pkg-1.0/bin.dat", b"\x00\x01\x02")],
        );
        let new = seed(
            &cr,
            &[("pkg-1.1/keep.txt", b"k\n"), ("pkg-1.1/bin.dat", b"\x00\x01\x03")],
        );
        let s = cache.stat(&old, &new, &[]).unwrap();
        let e = entry(&s, "bin.dat");
        assert!(matches!(e.status, SourceDiffStatus::Modified));
        assert!(e.binary);
        assert_eq!(e.added_lines, 0);
        assert_eq!(e.removed_lines, 0);
    }

    #[test]
    fn cache_miss_is_distinct_error() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"x\n")]);
        let absent = "f".repeat(64);
        let err = cache.stat(&old, &absent, &[]).unwrap_err();
        match err {
            Error::SourceNotCached { sha } => assert_eq!(sha, absent),
            other => panic!("expected SourceNotCached, got {other:?}"),
        }
    }

    #[test]
    fn a_tarball_the_cache_lost_is_read_from_a_repo_sources_store() {
        let (t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"x\n")]);
        let bytes = tarball(&[("pkg-1.1/a.txt", b"y\n")]);
        let new = hex::encode(Sha256::digest(&bytes));
        let repo = t.path().join("repo");
        let stored = repo_layout::sources_path(&repo, &new).unwrap();
        std::fs::create_dir_all(stored.parent().unwrap()).unwrap();
        std::fs::write(&stored, &bytes).unwrap();
        let s = cache.stat(&old, &new, &[repo]).unwrap();
        assert_eq!(entry(&s, "a.txt").added_lines, 1);
        assert!(autobuilder_core::cache_path(&cr, &new).unwrap().is_file());
    }

    #[test]
    fn file_endpoint_returns_unified_diff() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"one\ntwo\n")]);
        let new = seed(&cr, &[("pkg-1.1/a.txt", b"one\ntwo\nthree\n")]);
        let f = cache.file(&old, &new, "a.txt", &[]).unwrap();
        assert!(matches!(f.status, SourceDiffStatus::Modified));
        let diff = f.diff.expect("text diff");
        assert!(diff.contains("+three"), "diff was: {diff}");
        assert!(f.note.is_none());
    }

    #[test]
    fn file_endpoint_caps_on_diff_size_not_file_size() {
        // A wholesale rewrite of a big file: every line changes, so the
        // rendered diff is roughly twice the file -- past the cap.
        let (_t, cache, cr) = setup();
        let lines = (FILE_DIFF_MAX_BYTES / 8 + 8) as usize;
        let big_old: String = (0..lines).map(|i| format!("old{i}\n")).collect();
        let big_new: String = (0..lines).map(|i| format!("new{i}\n")).collect();
        let old = seed(&cr, &[("pkg-1.0/big.txt", big_old.as_bytes())]);
        let new = seed(&cr, &[("pkg-1.1/big.txt", big_new.as_bytes())]);
        let f = cache.file(&old, &new, "big.txt", &[]).unwrap();
        assert!(f.diff.is_none());
        assert!(f.note.unwrap().contains("cap"));
    }

    #[test]
    fn file_endpoint_renders_small_diff_of_large_file() {
        // A big file with a one-line change: file size is past the cap,
        // but the diff is tiny, so it must still render inline.
        let (_t, cache, cr) = setup();
        let lines = (FILE_DIFF_MAX_BYTES / 8 + 8) as usize;
        let big_old: String = (0..lines).map(|i| format!("line{i}\n")).collect();
        let big_new = big_old.replacen("line0\n", "changed0\n", 1);
        let old = seed(&cr, &[("pkg-1.0/big.txt", big_old.as_bytes())]);
        let new = seed(&cr, &[("pkg-1.1/big.txt", big_new.as_bytes())]);
        assert!(big_old.len() as u64 > FILE_DIFF_MAX_BYTES);
        let f = cache.file(&old, &new, "big.txt", &[]).unwrap();
        assert!(f.note.is_none(), "note was: {:?}", f.note);
        let diff = f.diff.expect("text diff");
        assert!(diff.contains("-line0"), "diff was: {diff}");
        assert!(diff.contains("+changed0"), "diff was: {diff}");
        assert!(f.new_bytes > FILE_DIFF_MAX_BYTES);
    }

    #[test]
    fn file_endpoint_binary_fallback() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/b.dat", b"\x00a")]);
        let new = seed(&cr, &[("pkg-1.1/b.dat", b"\x00b")]);
        let f = cache.file(&old, &new, "b.dat", &[]).unwrap();
        assert!(f.diff.is_none());
        assert!(f.note.unwrap().contains("binary"));
    }

    #[test]
    fn file_endpoint_missing_path_is_loud() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"x\n")]);
        let new = seed(&cr, &[("pkg-1.1/a.txt", b"x\n")]);
        let err = cache.file(&old, &new, "nope.txt", &[]).unwrap_err();
        assert!(matches!(err, Error::SourceDiffPathMissing { .. }));
    }

    #[test]
    fn file_endpoint_added_and_removed_status() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/keep.txt", b"k\n"), ("pkg-1.0/gone.txt", b"g\n")]);
        let new = seed(&cr, &[("pkg-1.1/keep.txt", b"k\n"), ("pkg-1.1/born.txt", b"b\n")]);
        let added = cache.file(&old, &new, "born.txt", &[]).unwrap();
        assert!(matches!(added.status, SourceDiffStatus::Added));
        assert_eq!(added.old_bytes, 0);
        let removed = cache.file(&old, &new, "gone.txt", &[]).unwrap();
        assert!(matches!(removed.status, SourceDiffStatus::Removed));
        assert_eq!(removed.new_bytes, 0);
    }

    #[test]
    fn sanitize_rel_guards_traversal() {
        assert!(sanitize_rel("a/b").is_ok());
        assert!(sanitize_rel("foo.txt").is_ok());
        assert!(sanitize_rel("").is_err());
        assert!(sanitize_rel("/a").is_err());
        assert!(sanitize_rel("../a").is_err());
        assert!(sanitize_rel("a/../b").is_err());
        assert!(sanitize_rel("a//b").is_err());
        assert!(sanitize_rel("a/./b").is_err());
    }

    #[test]
    fn lru_evicts_oldest_past_cap() {
        let (_t, cache, cr) = setup();
        let mut pairs = Vec::new();
        for i in 0..(MAX_PAIRS + 1) {
            let o = seed(&cr, &[("pkg-1.0/a.txt", format!("old{i}\n").as_bytes())]);
            let n = seed(&cr, &[("pkg-1.1/a.txt", format!("new{i}\n").as_bytes())]);
            cache.stat(&o, &n, &[]).unwrap();
            pairs.push((o, n));
        }
        let live = std::fs::read_dir(&cache.root).unwrap().count();
        assert_eq!(live, MAX_PAIRS, "scratch dirs must stay bounded");
        let (o0, n0) = &pairs[0];
        assert!(
            !cache.root.join(format!("{o0}.{n0}")).exists(),
            "the least-recently-used pair must be reaped"
        );
        // Re-requesting the evicted pair re-materializes cleanly.
        assert!(cache.stat(o0, n0, &[]).is_ok());
    }

    #[test]
    fn rename_detection_truncates_on_huge_candidate_set() {
        let (_t, cache, cr) = setup();
        // 63 removed * 64 added = 4032 > RENAME_PAIR_BUDGET, so detection
        // is skipped (short-circuits before any ratio work).
        let mut old_entries: Vec<(String, Vec<u8>)> =
            vec![("pkg-1.0/keep.txt".into(), b"k\n".to_vec())];
        for i in 0..63 {
            old_entries.push((format!("pkg-1.0/r{i}.txt"), format!("r{i}\n").into_bytes()));
        }
        let mut new_entries: Vec<(String, Vec<u8>)> =
            vec![("pkg-1.1/keep.txt".into(), b"k\n".to_vec())];
        for i in 0..64 {
            new_entries.push((format!("pkg-1.1/a{i}.txt"), format!("a{i}\n").into_bytes()));
        }
        let old_slice: Vec<(&str, &[u8])> =
            old_entries.iter().map(|(p, c)| (p.as_str(), c.as_slice())).collect();
        let new_slice: Vec<(&str, &[u8])> =
            new_entries.iter().map(|(p, c)| (p.as_str(), c.as_slice())).collect();
        let old = seed(&cr, &old_slice);
        let new = seed(&cr, &new_slice);
        let s = cache.stat(&old, &new, &[]).unwrap();
        assert!(s.renames_truncated);
        assert!(s.entries.iter().any(|e| matches!(e.status, SourceDiffStatus::Removed)));
        assert!(s.entries.iter().any(|e| matches!(e.status, SourceDiffStatus::Added)));
    }

    #[test]
    fn dir_size_sums_every_regular_file() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), vec![0u8; 100]).unwrap();
        let sub = d.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("b"), vec![0u8; 23]).unwrap();
        assert_eq!(dir_size(d.path()), 123);
    }

    #[test]
    fn line_delta_counts_inserts_and_deletes() {
        let (added, removed, binary) = line_delta(b"a\nb\nc\n", b"a\nX\nc\nd\n");
        assert!(!binary);
        assert_eq!(removed, 1, "b deleted");
        assert_eq!(added, 2, "X and d added");
    }

    #[test]
    fn a_failed_unpack_leaves_no_scratch_tree() {
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"x\n")]);
        let bad = "e".repeat(64);
        let p = autobuilder_core::cache_path(&cr, &bad).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"not a tarball").unwrap();
        assert!(cache.stat(&old, &bad, &[]).is_err());
        assert!(!cache.root.join(format!("{old}.{bad}")).exists());
    }

    #[test]
    fn line_delta_of_a_wholesale_rewrite_is_bounded_by_the_deadline() {
        let old: String = (0..30_000).map(|i| format!("old{i}\n")).collect();
        let new: String = (0..30_000).map(|i| format!("new{i}\n")).collect();
        let start = std::time::Instant::now();
        let (added, removed, binary) = line_delta(old.as_bytes(), new.as_bytes());
        assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
        assert!(!binary);
        assert_eq!((added, removed), (30_000, 30_000));
    }

    #[test]
    fn line_delta_flags_binary_pairs() {
        let (added, removed, binary) = line_delta(b"a\x00b", b"text");
        assert!(binary);
        assert_eq!((added, removed), (0, 0));
    }

    #[test]
    fn load_side_propagates_non_not_found_errors() {
        let d = tempfile::tempdir().unwrap();
        // A file occupies a path component, so descending into it is
        // ENOTDIR -- not NotFound, so it must surface as Err.
        std::fs::write(d.path().join("file"), "x").unwrap();
        assert!(
            load_side(d.path(), Path::new("file/below")).is_err(),
            "ENOTDIR must propagate as an error, not a silent None"
        );
        assert!(load_side(d.path(), Path::new("file/below/deeper")).is_err());
        // A genuinely-absent path is None, not an error.
        assert!(load_side(d.path(), Path::new("absent")).unwrap().is_none());
        assert!(load_side(d.path(), Path::new("absent/below")).unwrap().is_none());
    }

    #[test]
    fn load_side_never_follows_an_intermediate_symlink() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"SECRET").unwrap();
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("d")).unwrap();
        assert!(load_side(d.path(), Path::new("d/secret.txt")).unwrap().is_none());
        let link = load_side(d.path(), Path::new("d")).unwrap().expect("final symlink");
        assert_eq!(link.bytes, outside.path().as_os_str().as_bytes());
        std::fs::create_dir_all(d.path().join("real/sub")).unwrap();
        std::fs::write(d.path().join("real/sub/f.txt"), b"ok\n").unwrap();
        let side = load_side(d.path(), Path::new("real/sub/f.txt")).unwrap().unwrap();
        assert_eq!(side.bytes, b"ok\n");
    }

    #[test]
    fn file_endpoint_does_not_leak_through_a_symlinked_dir() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"SECRET").unwrap();
        let (_t, cache, cr) = setup();
        let old = seed(&cr, &[("pkg-1.0/a.txt", b"x\n")]);
        let new = seed(&cr, &[("pkg-1.1/a.txt", b"y\n")]);
        cache.stat(&old, &new, &[]).unwrap();
        let new_root = cache.root.join(format!("{old}.{new}")).join("new");
        std::os::unix::fs::symlink(outside.path(), new_root.join("d")).unwrap();
        let err = cache.file(&old, &new, "d/secret.txt", &[]).unwrap_err();
        assert!(matches!(err, Error::SourceDiffPathMissing { .. }), "{err:?}");
    }

    fn compute(old_root: &Path, new_root: &Path, rel: &str) -> SourceDiffFile {
        compute_file(old_root, new_root, rel, Path::new(rel)).unwrap()
    }

    #[test]
    fn compute_file_flags_a_binary_side_without_diffing() {
        let o = tempfile::tempdir().unwrap();
        let n = tempfile::tempdir().unwrap();
        std::fs::write(o.path().join("f"), b"plain text\n").unwrap();
        std::fs::write(n.path().join("f"), b"has a \x00 null").unwrap();
        let f = compute(o.path(), n.path(), "f");
        assert!(f.diff.is_none());
        assert_eq!(f.note.as_deref(), Some("binary; sizes only"));
    }

    #[test]
    fn compute_file_reports_no_content_change_for_identical_bytes() {
        let o = tempfile::tempdir().unwrap();
        let n = tempfile::tempdir().unwrap();
        std::fs::write(o.path().join("f"), b"same\nlines\n").unwrap();
        std::fs::write(n.path().join("f"), b"same\nlines\n").unwrap();
        let f = compute(o.path(), n.path(), "f");
        assert!(matches!(f.status, SourceDiffStatus::Modified));
        assert!(f.diff.is_none());
        assert_eq!(f.note.as_deref(), Some("no content change"));
    }

    #[test]
    fn compute_file_diffs_changed_text() {
        let o = tempfile::tempdir().unwrap();
        let n = tempfile::tempdir().unwrap();
        std::fs::write(o.path().join("f"), b"one\ntwo\n").unwrap();
        std::fs::write(n.path().join("f"), b"one\nTWO\n").unwrap();
        let f = compute(o.path(), n.path(), "f");
        assert!(f.note.is_none());
        let diff = f.diff.expect("a diff");
        assert!(diff.contains("-two") && diff.contains("+TWO"), "{diff}");
    }

    #[test]
    fn compute_file_renders_a_diff_of_exactly_the_cap() {
        let o = tempfile::tempdir().unwrap();
        let n = tempfile::tempdir().unwrap();
        std::fs::write(o.path().join("f"), b"").unwrap();
        let header = unified_diff("f", "", "x\n").len() as u64 - 2;
        let line = "x".repeat((FILE_DIFF_MAX_BYTES - header - 1) as usize) + "\n";
        assert_eq!(unified_diff("f", "", &line).len() as u64, FILE_DIFF_MAX_BYTES);
        std::fs::write(n.path().join("f"), &line).unwrap();
        let f = compute(o.path(), n.path(), "f");
        assert_eq!(f.diff.map(|d| d.len() as u64), Some(FILE_DIFF_MAX_BYTES));
        std::fs::write(n.path().join("f"), format!("y{line}")).unwrap();
        let f = compute(o.path(), n.path(), "f");
        assert!(f.diff.is_none());
        assert!(f.note.unwrap().contains("cap"));
    }

    fn rename_fixture(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (name, body) in files {
            std::fs::write(d.path().join(name), body).unwrap();
        }
        d
    }

    fn rename_maps(d: &Path, names: &[&str]) -> BTreeMap<String, Node> {
        names
            .iter()
            .map(|n| {
                (
                    n.to_string(),
                    Node {
                        abs: d.join(n),
                        symlink: false,
                        size: 0,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn detect_renames_picks_the_highest_ratio_even_when_listed_last() {
        // `low` (0.6 ratio) is listed before `high` (0.8); the greedy pass
        // must still claim `high`, which only holds if the "strictly more
        // similar" comparison is a real `>`.
        let d = rename_fixture(&[
            ("old.txt", "A\nB\nC\nD\nE\n"),
            ("low.txt", "A\nB\nC\nY\nZ\n"),
            ("high.txt", "A\nB\nC\nD\nX\n"),
        ]);
        let old = rename_maps(d.path(), &["old.txt"]);
        let new = rename_maps(d.path(), &["low.txt", "high.txt"]);
        let (pairs, _) = detect_renames(
            &old,
            &new,
            &["old.txt".to_string()],
            &["low.txt".to_string(), "high.txt".to_string()],
        )
        .unwrap();
        assert_eq!(pairs, vec![("old.txt".to_string(), "high.txt".to_string())]);
    }

    #[test]
    fn detect_renames_breaks_ratio_ties_toward_the_first_candidate() {
        // Two equally-similar candidates: a strict `>` keeps the first one
        // seen; `>=` would flip to the second.
        let d = rename_fixture(&[
            ("old.txt", "A\nB\nC\nD\nE\n"),
            ("tie_a.txt", "A\nB\nC\nD\nX\n"),
            ("tie_b.txt", "A\nB\nC\nD\nY\n"),
        ]);
        let old = rename_maps(d.path(), &["old.txt"]);
        let new = rename_maps(d.path(), &["tie_a.txt", "tie_b.txt"]);
        let (pairs, _) = detect_renames(
            &old,
            &new,
            &["old.txt".to_string()],
            &["tie_a.txt".to_string(), "tie_b.txt".to_string()],
        )
        .unwrap();
        assert_eq!(pairs, vec![("old.txt".to_string(), "tie_a.txt".to_string())]);
    }

    #[test]
    fn detect_renames_reads_nothing_when_one_side_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let ghosts = rename_maps(d.path(), &["ghost.txt"]);
        let none = BTreeMap::new();
        let ghost = ["ghost.txt".to_string()];
        let (pairs, truncated) = detect_renames(&none, &ghosts, &[], &ghost).unwrap();
        assert!(pairs.is_empty() && !truncated);
        let (pairs, truncated) = detect_renames(&ghosts, &none, &ghost, &[]).unwrap();
        assert!(pairs.is_empty() && !truncated);
    }

    #[test]
    fn detect_renames_runs_at_exactly_the_pair_budget() {
        let d = rename_fixture(&[("bin", "\0"), ("txt", "t\n")]);
        let at = |name: &str, prefix: &str, n: usize| -> (BTreeMap<String, Node>, Vec<String>) {
            let paths: Vec<String> = (0..n).map(|i| format!("{prefix}{i}")).collect();
            let map = paths
                .iter()
                .map(|p| (p.clone(), Node { abs: d.path().join(name), symlink: false, size: 0 }))
                .collect();
            (map, paths)
        };
        let (old, removed) = at("bin", "r", 40);
        let (new, added) = at("txt", "a", RENAME_PAIR_BUDGET / 40);
        let (pairs, truncated) = detect_renames(&old, &new, &removed, &added).unwrap();
        assert!(pairs.is_empty());
        assert!(!truncated, "{} pairs is within the budget", removed.len() * added.len());
    }
}
