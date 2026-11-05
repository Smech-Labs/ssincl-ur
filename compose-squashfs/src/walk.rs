use std::path::{Path, PathBuf};

use crate::Error;

/// Every staged file and symlink as a `/`-rooted logical path, the shape
/// trigger rules match on. Directories are structural and not listed.
pub(crate) fn changed_paths(root: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    rec(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn rec(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    for ent in std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))? {
        let path = ent.map_err(|e| Error::io(dir, e))?.path();
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|e| Error::io(&path, e))?
            .file_type();
        if kind.is_dir() {
            rec(root, &path, out)?;
        } else if kind.is_file() || kind.is_symlink() {
            let rel = path.strip_prefix(root).expect("walked under root");
            out.push(Path::new("/").join(rel));
        } else {
            return Err(Error::io(
                &path,
                std::io::Error::other("unsupported file type"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_symlinks_are_listed_rooted_and_sorted_directories_are_not() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("usr/lib/empty")).unwrap();
        std::fs::write(r.join("usr/lib/libz.so.1"), b"z").unwrap();
        std::fs::write(r.join("a"), b"a").unwrap();
        std::os::unix::fs::symlink("usr/lib", r.join("lib")).unwrap();
        let got = changed_paths(r).unwrap();
        let want: Vec<PathBuf> = ["/a", "/lib", "/usr/lib/libz.so.1"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_fifo_is_refused_by_path() {
        let t = tempfile::tempdir().unwrap();
        let fifo = t.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        match changed_paths(t.path()) {
            Err(Error::Io { path, source }) => {
                assert_eq!(path, fifo);
                assert!(source.to_string().contains("unsupported file type"));
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn an_unlistable_directory_names_its_path() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("locked");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&d).is_ok() {
            eprintln!("skip: running with CAP_DAC_OVERRIDE");
            return;
        }
        let r = changed_paths(t.path());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(r, Err(Error::Io { ref path, .. }) if *path == d),
            "{r:?}"
        );
    }
}
