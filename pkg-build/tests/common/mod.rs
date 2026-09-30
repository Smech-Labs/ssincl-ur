use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

/// A pivot sysroot holding only `bins` and their libraries.
pub fn bare_sysroot(root: &Path, bins: &[&str]) -> bool {
    for sub in ["usr/bin", "usr/lib", "usr/lib64", "etc"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    let mut libs = Vec::new();
    for bin in bins {
        let Ok(out) = StdCommand::new("/usr/bin/ldd").arg(bin).output() else { return false };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            for tok in line.split_whitespace() {
                if tok.starts_with('/') {
                    libs.push(PathBuf::from(tok));
                }
            }
        }
        let name = Path::new(bin).file_name().unwrap();
        if std::fs::copy(bin, root.join("usr/bin").join(name)).is_err() {
            return false;
        }
    }
    if libs.is_empty() {
        return false;
    }
    for lib in libs {
        let Some(name) = lib.file_name() else { continue };
        for sub in ["usr/lib", "usr/lib64"] {
            if std::fs::copy(&lib, root.join(sub).join(name)).is_err() {
                return false;
            }
        }
    }
    true
}
