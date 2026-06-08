//! Source-diff between two cached release tarballs.
//!
//! When designer bumps a recipe `foo-1.2 -> foo-1.3`, the curator
//! approving the proposal wants to see what upstream actually changed
//! between the two tarballs -- the supply-chain review surface where
//! xz-backdoor-shaped changes hide. Both tarballs are already in the
//! dispatcher's content-addressed cache at review time; this module
//! materializes the pair exactly as the build pipeline sees it (via
//! `autobuilder_core::unpack`, so the pax prefix-strip and hard-link
//! rebase agree with pipeline reality) and computes:
//!
//! - [`SourceDiffCache::stat`]: a cheap diffstat, always rendered.
//! - [`SourceDiffCache::file`]: an on-demand unified diff for one path.
//!
//! Materialized trees are shared across calls and bounded by an LRU on
//! the `(old, new)` sha pair so the scratch root cannot reprise the
//! work-dir disk-full bug. The scratch root is wiped on construction:
//! the LRU lives in memory only, so a daemon restart starts clean.
//!
//! A single mutex serializes all source-diff work. This is curator
//! review traffic (a handful of requests per proposal), so the
//! simplicity of never racing two materializations of the same pair
//! is worth more than the lost concurrency.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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

/// Per-side byte cap for the `file` endpoint. Nobody reads a 40k-line
/// regenerated `configure` inline; the diffstat row already told the
/// story. Beyond this, `file` returns sizes only.
const FILE_DIFF_MAX_BYTES: u64 = 1 << 20;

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
    pub fn stat(&self, old: &str, new: &str) -> Result<SourceDiffStat, Error> {
        let mut lru = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pair = self.materialize(&mut lru, old, new)?;
        compute_stat(&pair.old, &pair.new, old, new)
    }

    /// Unified diff for one `path` in the `(old, new)` pair.
    pub fn file(&self, old: &str, new: &str, path: &str) -> Result<SourceDiffFile, Error> {
        let rel = sanitize_rel(path)?;
        let mut lru = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pair = self.materialize(&mut lru, old, new)?;
        compute_file(&pair.old, &pair.new, path, &rel)
    }

    fn materialize(&self, lru: &mut Lru, old: &str, new: &str) -> Result<Pair, Error> {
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

        let old_tar = self.cached_tarball(old)?;
        let new_tar = self.cached_tarball(new)?;
        // Defensive: post-new() the dir should not exist, but a prior
        // failed materialize could have left a half-unpacked tree.
        let _ = std::fs::remove_dir_all(&dir);
        autobuilder_core::unpack(&old_tar, &pair.old)?;
        autobuilder_core::unpack(&new_tar, &pair.new)?;
        lru.order.push(key);
        self.evict(lru);
        Ok(pair)
    }

    fn cached_tarball(&self, sha: &str) -> Result<PathBuf, Error> {
        let path = autobuilder_core::cache_path(&self.cache_root, sha)?;
        if !path.exists() {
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
    let diff = TextDiff::from_lines(ot, nt);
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
            let ratio = TextDiff::from_lines(rt, at.as_str()).ratio();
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
    let too_large = old_bytes > FILE_DIFF_MAX_BYTES || new_bytes > FILE_DIFF_MAX_BYTES;

    let (diff, note) = if any_binary {
        (None, Some("binary; sizes only".to_string()))
    } else if too_large {
        (
            None,
            Some(format!(
                "file exceeds {FILE_DIFF_MAX_BYTES}-byte diff cap; sizes only"
            )),
        )
    } else {
        let empty: &[u8] = &[];
        let old_b = old.as_ref().map(|s| s.bytes.as_slice()).unwrap_or(empty);
        let new_b = new.as_ref().map(|s| s.bytes.as_slice()).unwrap_or(empty);
        match (std::str::from_utf8(old_b), std::str::from_utf8(new_b)) {
            (Ok(ot), Ok(nt)) if ot == nt => {
                (None, Some("no content change".to_string()))
            }
            (Ok(ot), Ok(nt)) => {
                let text = TextDiff::from_lines(ot, nt)
                    .unified_diff()
                    .header(&format!("a/{path}"), &format!("b/{path}"))
                    .to_string();
                (Some(text), None)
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
