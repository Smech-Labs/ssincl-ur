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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn write_proc_pid_raw_maps(proc_dir: &Path, pid: i32, command: &str, maps: &[u8]) {
        let dir = proc_dir.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("comm"), format!("{command}\n")).unwrap();
        fs::write(dir.join("maps"), maps).unwrap();
    }

    fn maps_for(mapped: &[&str], suffix: &str) -> String {
        let mut maps = String::new();
        for (i, path) in mapped.iter().enumerate() {
            maps.push_str(&format!("7f0c{i:08x}-7f0d{i:08x} r-xp 00000000 fd:00 {i}     {path}{suffix}\n"));
        }
        maps
    }

    fn write_proc_pid(proc_dir: &Path, pid: i32, command: &str, mapped: &[&str]) {
        let mut maps = maps_for(mapped, "");
        maps.push_str("7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0     [stack]\n");
        write_proc_pid_raw_maps(proc_dir, pid, command, maps.as_bytes());
    }

    fn write_proc_pid_deleted(proc_dir: &Path, pid: i32, command: &str, mapped: &[&str]) {
        write_proc_pid_raw_maps(proc_dir, pid, command, maps_for(mapped, " (deleted)").as_bytes());
    }

    #[test]
    fn extracts_mapped_paths() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        write_proc_pid(
            &proc_dir,
            1234,
            "myapp",
            &["/usr/lib64/libfoo.so.1", "/usr/bin/myapp"],
        );

        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.pid, 1234);
        assert_eq!(e.command, "myapp");
        assert!(e.mapped_paths.iter().any(|p| p.to_str() == Some("/usr/lib64/libfoo.so.1")));
        assert!(e.mapped_paths.iter().any(|p| p.to_str() == Some("/usr/bin/myapp")));
    }

    #[test]
    fn skips_anonymous_mappings() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        write_proc_pid(&proc_dir, 5, "x", &["/usr/lib/libx.so"]);

        let entries = scan(&proc_dir).unwrap();
        let paths = &entries[0].mapped_paths;
        // [stack] line was added by helper; should be filtered out
        assert!(paths.iter().all(|p| !p.to_str().unwrap().starts_with('[')));
    }

    #[test]
    fn ignores_non_numeric_proc_entries() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        std::fs::create_dir_all(proc_dir.join("self")).unwrap();
        std::fs::write(proc_dir.join("self/maps"), "not parsed").unwrap();
        write_proc_pid(&proc_dir, 7, "x", &["/usr/lib/libx.so"]);

        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pid, 7);
    }

    #[test]
    fn entries_sorted_by_pid() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        for &pid in &[42, 7, 999, 1] {
            write_proc_pid(&proc_dir, pid, "x", &["/usr/lib/libx.so"]);
        }
        let entries = scan(&proc_dir).unwrap();
        let pids: Vec<i32> = entries.iter().map(|e| e.pid).collect();
        assert_eq!(pids, vec![1, 7, 42, 999]);
    }

    #[test]
    fn missing_proc_dir_returns_empty() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("does-not-exist");
        let entries = scan(&proc_dir).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn pid_dir_without_maps_is_skipped() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let pid_dir = proc_dir.join("100");
        std::fs::create_dir_all(&pid_dir).unwrap();
        // simulates a pid that exited between read_dir and read_to_string
        let entries = scan(&proc_dir).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn deleted_suffix_is_stripped_from_mapped_paths() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        write_proc_pid_deleted(
            &proc_dir,
            4321,
            "stale-app",
            &["/usr/lib64/libfoo.so.1", "/usr/bin/stale-app"],
        );

        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        let paths = &entries[0].mapped_paths;
        assert!(
            paths.contains(&PathBuf::from("/usr/lib64/libfoo.so.1")),
            "expected clean path, got {paths:?}"
        );
        assert!(
            paths.contains(&PathBuf::from("/usr/bin/stale-app")),
            "expected clean path, got {paths:?}"
        );
        // Belt-and-suspenders: ensure no path retained the suffix.
        for p in paths {
            assert!(
                !p.to_string_lossy().contains("(deleted)"),
                "suffix leaked through into PathBuf: {p:?}"
            );
        }
    }

    #[test]
    fn non_utf8_mapping_does_not_hide_the_process() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let maps = b"7f00-7f01 r--p 00000000 fd:00 11     /home/u/x\xff\n\
    7f01-7f02 r-xp 00000000 fd:00 12     /usr/lib/libssl.so.3\n";
        write_proc_pid_raw_maps(&proc_dir, 88, "indexer", maps);

        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].mapped_paths,
            vec![
                PathBuf::from(OsStr::from_bytes(b"/home/u/x\xff")),
                PathBuf::from("/usr/lib/libssl.so.3"),
            ]
        );
    }

    #[test]
    fn whitespace_in_paths_round_trips_exactly() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let paths = ["/opt/a  b/lib.so", "/opt/tab\there.so", "/opt/trailing.so ", "/opt/x\r"];
        let mut maps = String::new();
        for (i, p) in paths.iter().enumerate() {
            maps.push_str(&format!("7f0{i}-7f1{i} r-xp 00000000 fd:00 {i}     {p}\n"));
        }
        maps.push_str("7f20-7f21 r-xp 00000000 fd:00 9     /opt/d  d.so (deleted)\n");
        write_proc_pid_raw_maps(&proc_dir, 9, "x", maps.as_bytes());

        let entries = scan(&proc_dir).unwrap();
        let mut want: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
        want.push(PathBuf::from("/opt/d  d.so"));
        assert_eq!(entries[0].mapped_paths, want);
    }

    #[test]
    fn control_characters_in_comm_are_escaped() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        write_proc_pid(&proc_dir, 3, "a\x1b[2K\x07\x7fb", &["/usr/lib/libx.so"]);

        let entries = scan(&proc_dir).unwrap();
        let cmd = &entries[0].command;
        assert!(cmd.chars().all(|c| !c.is_control()), "{cmd:?}");
        assert_eq!(cmd, "a\\u{1b}[2K\\u{7}\\u{7f}b");
    }

    #[test]
    fn control_characters_in_cmdline_fallback_are_escaped() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let pid_dir = proc_dir.join("4");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("maps"), "").unwrap();
        std::fs::write(pid_dir.join("cmdline"), b"x\x1b]0;t\x07\0arg").unwrap();

        let entries = scan(&proc_dir).unwrap();
        let cmd = &entries[0].command;
        assert!(cmd.chars().all(|c| !c.is_control()), "{cmd:?}");
        assert_eq!(cmd, "x\\u{1b}]0;t\\u{7}");
    }

    #[test]
    fn proc_maps_scan_on_a_file_returns_error() {
        // proc_dir is a regular file; read_dir returns a non-NotFound error
        // (NotADirectory on Linux). The scanner propagates it.
        let dir = tempdir().unwrap();
        let path = dir.path().join("not-a-dir");
        fs::write(&path, b"\0").unwrap();
        let err = scan(&path).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn proc_maps_skips_anon_inode_and_pathless_lines() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let pid_dir = proc_dir.join("123");
        fs::create_dir_all(&pid_dir).unwrap();
        fs::write(pid_dir.join("comm"), "x\n").unwrap();
        // Lines covering: real path, anon_inode, pathless (only addr/perms/etc),
        // and a heap label (already exercised elsewhere but kept here for clarity).
        let maps = "\
    7f0000000000-7f0000001000 r-xp 00000000 fd:00 1   /usr/lib/libreal.so\n\
    7f0000001000-7f0000002000 r--p 00000000 00:00 0   anon_inode:[eventfd]\n\
    7f0000002000-7f0000003000 rw-p 00000000 00:00 0\n\
    7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0   [heap]\n";
        fs::write(pid_dir.join("maps"), maps).unwrap();

        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        let paths: Vec<&str> = entries[0]
            .mapped_paths
            .iter()
            .map(|p| p.to_str().unwrap())
            .collect();
        assert_eq!(paths, vec!["/usr/lib/libreal.so"]);
    }

    #[test]
    fn proc_maps_falls_back_to_cmdline_when_comm_missing() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        let pid_dir = proc_dir.join("77");
        fs::create_dir_all(&pid_dir).unwrap();
        // No /proc/77/comm; cmdline is the fallback (NUL-terminated args).
        fs::write(pid_dir.join("cmdline"), b"/sbin/init\0--switched-root\0").unwrap();
        fs::write(
            pid_dir.join("maps"),
            "7f0000000000-7f0000001000 r-xp 00000000 fd:00 1   /sbin/init\n",
        )
        .unwrap();
        let entries = scan(&proc_dir).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].command, "/sbin/init");
    }
}
