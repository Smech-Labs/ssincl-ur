use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: i32,
    pub command: String,
    pub mapped_paths: Vec<PathBuf>,
}

/// Walks proc_dir/<pid>/maps for every numeric entry. Resilient: an entry
/// that disappears mid-scan (exited process) is skipped rather than erroring.
pub fn scan(proc_dir: &Path) -> io::Result<Vec<ProcEntry>> {
    let mut out = Vec::new();
    let dir = match fs::read_dir(proc_dir) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in dir {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        let Ok(pid) = name_str.parse::<i32>() else { continue };
        let pid_dir = entry.path();
        if let Some(p) = read_one(&pid_dir, pid) {
            out.push(p);
        }
    }
    out.sort_by_key(|e| e.pid);
    Ok(out)
}

fn read_one(pid_dir: &Path, pid: i32) -> Option<ProcEntry> {
    let maps = match fs::read_to_string(pid_dir.join("maps")) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let command = read_command(pid_dir);
    let mapped_paths = parse_maps(&maps);
    Some(ProcEntry { pid, command, mapped_paths })
}

fn read_command(pid_dir: &Path) -> String {
    if let Ok(s) = fs::read_to_string(pid_dir.join("comm")) {
        return s.trim_end_matches('\n').to_string();
    }
    if let Ok(bytes) = fs::read(pid_dir.join("cmdline")) {
        let stop = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        return String::from_utf8_lossy(&bytes[..stop]).into_owned();
    }
    String::new()
}

fn parse_maps(text: &str) -> Vec<PathBuf> {
    // format: addr perms offset dev inode  pathname
    // example: 7f0c2cf6e000-7f0c2cf73000 r--p 00000000 fd:00 1234  /usr/lib/libfoo.so.1
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(path) = parse_line(line) {
            // A busy process maps the same library dozens of times, one line
            // per segment; a linear rescan of the kept list per line makes
            // this quadratic in a maps file that runs to thousands of lines.
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
    }
    out
}

fn parse_line(line: &str) -> Option<PathBuf> {
    let mut iter = line.split_whitespace();
    iter.next()?; // addr range
    iter.next()?; // perms
    iter.next()?; // offset
    iter.next()?; // dev
    iter.next()?; // inode
    let rest = iter.collect::<Vec<&str>>().join(" ");
    if rest.is_empty() {
        return None;
    }
    if rest.starts_with('[') {
        return None;
    }
    if rest.starts_with("anon_inode:") {
        return None;
    }
    // The Linux kernel appends " (deleted)" to a mapping whose backing
    // file has been unlinked or replaced -- precisely the case
    // check_removable's process_blocker and needs_restart exist to
    // surface (an upgrade replaces a library while a process still
    // has the old inode mapped). Strip the suffix here so that
    // downstream set-membership checks against clean manifest paths
    // still match.
    let path = rest.strip_suffix(" (deleted)").unwrap_or(&rest);
    Some(PathBuf::from(path))
}
