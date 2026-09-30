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
