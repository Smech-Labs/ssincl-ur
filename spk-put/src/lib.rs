#![forbid(unsafe_code)]
//! spk-put: upload a repo built by `smech-pkg build --out REPO` to a destination.
//!
//! The order is what matters. A client reading the repo trusts `metadata/` and then fetches the
//! files it names, so the files must be in place first. The upload therefore runs in three steps:
//! 1. every file outside `metadata/` (content-addressed, so an existing file is never rewritten),
//! 2. `metadata/` except `timestamp.json`,
//! 3. `metadata/timestamp.json`, the last thing a client reads first.
//!
//! A destination is a local directory, or `host:path` / `user@host:path` / `ssh://...`, which runs
//! `rsync` in the same three steps.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dest {
    Local(PathBuf),
    Remote(String),
}

pub fn parse_dest(s: &str) -> Dest {
    let looks_remote = s.starts_with("ssh://") || s.starts_with("rsync://") || (s.contains(':') && !s.starts_with('/') && !s.starts_with('.') && !s.as_bytes().get(1).is_some_and(|c| *c == b':'));
    if looks_remote {
        Dest::Remote(s.trim_start_matches("ssh://").to_string())
    } else {
        Dest::Local(PathBuf::from(s))
    }
}

/// Files of the repo in upload order, as paths relative to `repo`.
pub fn plan(repo: &Path) -> Result<Vec<Vec<PathBuf>>, String> {
    if !repo.join("metadata").is_dir() {
        return Err(format!("{} has no metadata/ directory: not a repo built by `smech-pkg build`", repo.display()));
    }
    let (mut files, mut meta, mut ts) = (Vec::new(), Vec::new(), Vec::new());
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let rd = fs::read_dir(repo.join(&rel)).map_err(|e| format!("{}: {e}", repo.join(&rel).display()))?;
        for e in rd.flatten() {
            let r = rel.join(e.file_name());
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(r);
            } else if name.starts_with('.') || name.ends_with(".tmp") {
                continue;
            } else if r == Path::new("metadata/timestamp.json") {
                ts.push(r);
            } else if r.starts_with("metadata") {
                meta.push(r);
            } else {
                files.push(r);
            }
        }
    }
    if ts.is_empty() {
        return Err("metadata/timestamp.json is missing; the repo is not complete".into());
    }
    for v in [&mut files, &mut meta] {
        v.sort();
    }
    Ok(vec![files, meta, ts])
}

fn copy_one(repo: &Path, dest: &Path, rel: &Path, overwrite: bool) -> Result<bool, String> {
    let to = dest.join(rel);
    if !overwrite && to.exists() {
        return Ok(false);
    }
    if let Some(p) = to.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let tmp = to.with_file_name(format!(".{}.put-tmp", to.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    fs::copy(repo.join(rel), &tmp).map_err(|e| format!("copy {}: {e}", rel.display()))?;
    fs::rename(&tmp, &to).map_err(|e| format!("rename {}: {e}", to.display()))?;
    Ok(true)
}

/// Upload to a local directory. Returns (files copied, files already there).
pub fn put_local(repo: &Path, dest: &Path, dry_run: bool) -> Result<(usize, usize), String> {
    let steps = plan(repo)?;
    let (mut copied, mut skipped) = (0, 0);
    for (i, step) in steps.iter().enumerate() {
        for rel in step {
            if dry_run {
                println!("put {}", rel.display());
                copied += 1;
            } else if copy_one(repo, dest, rel, i > 0)? {
                copied += 1;
            } else {
                skipped += 1;
            }
        }
    }
    Ok((copied, skipped))
}

/// The `rsync` invocations for a remote destination, in order.
pub fn rsync_commands(repo: &Path, dest: &str, dry_run: bool) -> Vec<Vec<String>> {
    let src = format!("{}/", repo.display());
    let dst = format!("{}/", dest.trim_end_matches('/'));
    let base = |extra: &[&str]| {
        let mut c = vec!["rsync".to_string(), "-a".into(), "--ignore-existing".into()];
        if dry_run {
            c.push("--dry-run".into());
            c.push("-v".into());
        }
        c.extend(extra.iter().map(|s| s.to_string()));
        c
    };
    // step 1: everything but metadata/, never overwriting (content-addressed)
    let mut s1 = base(&["--exclude=/metadata/"]);
    s1.extend([src.clone(), dst.clone()]);
    // step 2: metadata except timestamp.json, overwriting
    let mut s2 = vec!["rsync".to_string(), "-a".into(), "--exclude=/timestamp.json".into()];
    if dry_run {
        s2.extend(["--dry-run".to_string(), "-v".into()]);
    }
    s2.extend([format!("{src}metadata/"), format!("{dst}metadata/")]);
    // step 3: timestamp.json last
    let mut s3 = vec!["rsync".to_string(), "-a".into()];
    if dry_run {
        s3.extend(["--dry-run".to_string(), "-v".into()]);
    }
    s3.extend([format!("{src}metadata/timestamp.json"), format!("{dst}metadata/timestamp.json")]);
    vec![s1, s2, s3]
}
