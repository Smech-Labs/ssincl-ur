use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

/// Reads loaded kernel module names from `<proc_dir>/modules`. Returns
/// empty set if the file is missing (non-Linux test env, kernel without
/// /proc/modules).
pub fn loaded(proc_dir: &Path) -> io::Result<BTreeSet<String>> {
    let text = match fs::read_to_string(proc_dir.join("modules")) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    };
    Ok(text.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_owned).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_proc_modules(proc_dir: &Path, modules: &[&str]) {
        fs::create_dir_all(proc_dir).unwrap();
        let text: String = modules.iter().map(|m| format!("{m} 16384 0 - Live 0xffffffffc0000000\n")).collect();
        fs::write(proc_dir.join("modules"), text).unwrap();
    }

    #[test]
    fn parses_loaded_modules() {
        let dir = tempdir().unwrap();
        let proc_dir = dir.path().join("proc");
        write_proc_modules(&proc_dir, &["nvme", "ext4", "xfs"]);
        let loaded = loaded(&proc_dir).unwrap();
        assert_eq!(loaded, ["ext4", "nvme", "xfs"].map(String::from).into());
    }

    #[test]
    fn missing_modules_file_returns_empty() {
        let dir = tempdir().unwrap();
        let loaded = loaded(dir.path()).unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn empty_modules_file_returns_empty() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("modules"), "").unwrap();
        let loaded = loaded(dir.path()).unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn proc_modules_propagates_non_notfound_errors() {
        // Pass a regular file as proc_dir; <file>/modules is not traversable,
        // surfacing a non-NotFound IO error rather than the empty-list shortcut.
        let dir = tempdir().unwrap();
        let path = dir.path().join("notadir");
        fs::write(&path, b"\0").unwrap();
        let err = loaded(&path).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
