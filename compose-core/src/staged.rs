//! The staged-tree helpers every offline backend shares: the changed-path
//! walk prebake matches rules against, and the output-placement check.

use std::path::{Component, Path, PathBuf};

use crate::{Error, TriggerResults};

/// Every staged file and symlink as a `/`-rooted logical path, sorted.
/// Directories are structural and not listed; a symlink to one is listed and
/// not descended. Anything else is refused: the payload format carries no
/// special files, so one here did not come from a package.
pub fn staged_paths(staging_dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    walk(staging_dir, staging_dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// [`staged_paths`] handed to [`crate::run_prebake_triggers`].
pub fn prebake_staged(staging_dir: &Path) -> Result<TriggerResults, Error> {
    let changed = staged_paths(staging_dir)?;
    Ok(crate::run_prebake_triggers(staging_dir, &changed))
}

fn staged(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Staged {
        path: path.to_path_buf(),
        source,
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    for ent in std::fs::read_dir(dir).map_err(staged(dir))? {
        let path = ent.map_err(staged(dir))?.path();
        let kind = std::fs::symlink_metadata(&path)
            .map_err(staged(&path))?
            .file_type();
        if kind.is_dir() {
            walk(root, &path, out)?;
        } else if kind.is_file() || kind.is_symlink() {
            let rel = path
                .strip_prefix(root)
                .expect("read_dir yields children of root");
            out.push(Path::new("/").join(rel));
        } else {
            return Err(staged(&path)(std::io::Error::other(
                "not a file, directory or symlink",
            )));
        }
    }
    Ok(())
}

/// Whether `path` lies at or below `dir`, both resolved: so a symlinked
/// parent or a `..` cannot hide an output inside the tree it images.
pub fn path_within(path: &Path, dir: &Path) -> bool {
    resolved(path).starts_with(resolved(dir))
}

/// `p` with its deepest existing ancestor canonicalized and the rest applied
/// lexically, so a path not created yet still resolves.
fn resolved(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let comps: Vec<Component> = abs.components().collect();
    for split in (0..=comps.len()).rev() {
        let head: PathBuf = comps[..split].iter().collect();
        let Ok(mut out) = head.canonicalize() else {
            continue;
        };
        for c in &comps[split..] {
            match c {
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(n) => out.push(n),
                _ => {}
            }
        }
        return out;
    }
    abs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_symlinks_are_listed_rooted_and_sorted() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("usr/lib/empty")).unwrap();
        std::fs::write(r.join("usr/lib/libz.so.1"), b"z").unwrap();
        std::fs::write(r.join("b"), b"b").unwrap();
        std::fs::write(r.join("a"), b"a").unwrap();
        std::os::unix::fs::symlink("usr/lib", r.join("lib")).unwrap();
        let want: Vec<PathBuf> = ["/a", "/b", "/lib", "/usr/lib/libz.so.1"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(staged_paths(r).unwrap(), want);
    }

    #[test]
    fn non_utf8_names_keep_their_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let t = tempfile::tempdir().unwrap();
        let name = std::ffi::OsStr::from_bytes(b"f\xff");
        std::fs::write(t.path().join(name), b"z").unwrap();
        assert_eq!(staged_paths(t.path()).unwrap(), [Path::new("/").join(name)]);
    }

    #[test]
    fn an_empty_tree_lists_nothing() {
        let t = tempfile::tempdir().unwrap();
        assert!(staged_paths(t.path()).unwrap().is_empty());
        assert!(prebake_staged(t.path()).unwrap().results.is_empty());
    }

    /// Dispatch, not success: the tree carries no systemd-sysusers to run,
    /// but the staged drop must reach the rule that would realize it.
    #[test]
    fn prebake_staged_dispatches_the_rules_its_paths_match() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("usr/lib/sysusers.d")).unwrap();
        std::fs::write(t.path().join("usr/lib/sysusers.d/x.conf"), b"u x - -\n").unwrap();
        let rules: Vec<String> = prebake_staged(t.path())
            .unwrap()
            .results
            .into_iter()
            .map(|r| r.rule_name)
            .collect();
        assert_eq!(rules, ["systemd-sysusers"]);
    }

    #[test]
    fn prebake_staged_refuses_what_staged_paths_refuses() {
        let t = tempfile::tempdir().unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(t.path().join("p"))
                .status()
                .unwrap()
                .success()
        );
        assert!(matches!(
            prebake_staged(t.path()),
            Err(Error::Staged { .. })
        ));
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
        match staged_paths(t.path()) {
            Err(Error::Staged { path, source }) => {
                assert_eq!(path, fifo);
                assert!(source.to_string().contains("not a file"), "{source}");
            }
            other => panic!("expected Staged, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_tree_is_refused_by_path() {
        let t = tempfile::tempdir().unwrap();
        let gone = t.path().join("gone");
        assert!(matches!(staged_paths(&gone), Err(Error::Staged { path, .. }) if path == gone));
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
        let r = staged_paths(t.path());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(r, Err(Error::Staged { ref path, .. }) if *path == d),
            "{r:?}"
        );
    }

    #[test]
    fn a_path_inside_is_within_however_it_is_spelled() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("img.staging");
        std::fs::create_dir_all(staging.join("usr")).unwrap();
        std::os::unix::fs::symlink(&staging, t.path().join("alias")).unwrap();
        for p in [
            staging.join("o"),
            staging.join("usr/../o"),
            staging.join("not/yet/o"),
            t.path().join("alias/o"),
            t.path().join("x/../img.staging/o"),
            staging.clone(),
        ] {
            assert!(path_within(&p, &staging), "{p:?}");
        }
        assert!(path_within(&staging.join("o"), &t.path().join("alias")));
    }

    #[test]
    fn a_path_beside_is_not_within() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("img.staging");
        std::fs::create_dir_all(&staging).unwrap();
        for p in [
            t.path().join("img.squashfs"),
            t.path().join("img.staging2"),
            staging.join("../img.squashfs"),
            PathBuf::from("/"),
        ] {
            assert!(!path_within(&p, &staging), "{p:?}");
        }
    }

    #[test]
    fn resolved_makes_a_relative_path_absolute() {
        assert!(resolved(Path::new("relative/x")).is_absolute());
    }
}
