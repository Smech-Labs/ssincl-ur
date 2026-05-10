use std::fs;
use std::io;
use std::path::Path;

/// Reads loaded kernel module names from `<proc_dir>/modules`. Returns
/// empty list if the file is missing (non-Linux test env, kernel without
/// /proc/modules).
pub fn loaded(proc_dir: &Path) -> io::Result<Vec<String>> {
    let path = proc_dir.join("modules");
    let text = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.split_whitespace().next() {
            if !name.is_empty() {
                out.push(name.to_string());
            }
        }
    }
    Ok(out)
}
