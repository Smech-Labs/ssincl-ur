use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: i32,
    /// Control characters are escaped, so it is safe to print.
    pub command: String,
    pub mapped_paths: Vec<PathBuf>,
}

/// Walks proc_dir/<pid>/maps for every numeric entry. A process that exits
/// mid-scan is skipped; any other read error fails the scan, because a
/// process we could not read may be the one holding the file.
pub fn scan(proc_dir: &Path) -> io::Result<Vec<ProcEntry>> {
    let mut out = Vec::new();
    let dir = match fs::read_dir(proc_dir) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        let Ok(pid) = name_str.parse::<i32>() else { continue };
        let pid_dir = entry.path();
        if let Some(p) = read_one(&pid_dir, pid)? {
            out.push(p);
        }
    }
    out.sort_by_key(|e| e.pid);
    Ok(out)
}

const ESRCH: i32 = 3;

fn read_one(pid_dir: &Path, pid: i32) -> io::Result<Option<ProcEntry>> {
    let maps = match fs::read(pid_dir.join("maps")) {
        Ok(m) => m,
        // Exited between readdir and the read.
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(ESRCH) => {
            return Ok(None);
        }
        Err(e) => return Err(io::Error::new(e.kind(), format!("pid {pid} maps: {e}"))),
    };
    let command = read_command(pid_dir);
    let mapped_paths = parse_maps(&maps);
    Ok(Some(ProcEntry { pid, command, mapped_paths }))
}

fn read_command(pid_dir: &Path) -> String {
    let raw = if let Ok(b) = fs::read(pid_dir.join("comm")) {
        String::from_utf8_lossy(b.strip_suffix(b"\n").unwrap_or(&b)).into_owned()
    } else if let Ok(b) = fs::read(pid_dir.join("cmdline")) {
        let stop = b.iter().position(|c| *c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..stop]).into_owned()
    } else {
        return String::new();
    };
    display_safe(&raw)
}

fn display_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_maps(text: &[u8]) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.split(|b| *b == b'\n') {
        if let Some(path) = parse_line(line) {
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
    }
    out
}

fn skip_field(line: &[u8]) -> Option<&[u8]> {
    let start = line.iter().position(|b| *b != b' ')?;
    let rest = &line[start..];
    let end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
    Some(&rest[end..])
}

fn parse_line(line: &[u8]) -> Option<PathBuf> {
    // addr, perms, offset, dev, inode; the path after them is raw bytes, kept verbatim
    let mut rest = line;
    for _ in 0..5 {
        rest = skip_field(rest)?;
    }
    let start = rest.iter().position(|b| *b != b' ')?;
    let rest = &rest[start..];
    if rest.starts_with(b"[") || rest.starts_with(b"anon_inode:") {
        return None;
    }
    // the kernel suffixes replaced/unlinked mappings; manifest paths are clean
    let path = rest.strip_suffix(b" (deleted)").unwrap_or(rest);
    Some(PathBuf::from(OsStr::from_bytes(path)))
}
