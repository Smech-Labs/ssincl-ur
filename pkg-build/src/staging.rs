use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};
use sha2::{Digest, Sha256};

use crate::error::Error;

const HASH_BUF_BYTES: usize = 64 * 1024;

/// Deterministic walk of the staging tree.
///
/// Returns a `Vec<FileEntry>` sorted by `path` so two byte-identical
/// staging trees yield byte-identical entry sequences. Hardlinks are
/// not detected -- pkg-payload deduplicates by sha256 downstream.
/// Special files (block/char devices, fifos, sockets) are rejected.
pub(crate) fn walk_staging(staging: &Path) -> Result<Vec<FileEntry>, Error> {
    let mut out: Vec<FileEntry> = Vec::new();
    visit(staging, staging, &mut out)?;
    out.sort_by(|a, b| a.path().cmp(b.path()));
    Ok(out)
}

fn visit(root: &Path, dir: &Path, out: &mut Vec<FileEntry>) -> Result<(), Error> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|source| Error::StagingWalk {
            path: dir.to_path_buf(),
            source,
        })?
        .map(|r| {
            r.map(|e| e.path()).map_err(|source| Error::StagingWalk {
                path: dir.to_path_buf(),
                source,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();

    for entry_path in entries {
        let meta = fs::symlink_metadata(&entry_path).map_err(|source| Error::StagingWalk {
            path: entry_path.clone(),
            source,
        })?;
        let ft = meta.file_type();
        let install_path = install_path_for(root, &entry_path)?;

        if ft.is_symlink() {
            let target = fs::read_link(&entry_path).map_err(|source| Error::StagingWalk {
                path: entry_path.clone(),
                source,
            })?;
            let target_str = target
                .to_str()
                .ok_or_else(|| Error::NonUtf8Path(target.clone()))?
                .to_string();
            if target_str.is_empty() {
                return Err(Error::EmptySymlinkTarget(entry_path));
            }
            out.push(FileEntry::Symlink(SymlinkEntry {
                path: install_path,
                target: target_str,
            }));
        } else if ft.is_dir() {
            out.push(FileEntry::Directory(DirectoryEntry {
                path: install_path,
                mode: (meta.mode() & 0o7777),
            }));
            visit(root, &entry_path, out)?;
        } else if ft.is_file() {
            let (sha256, size) = hash_file(&entry_path)?;
            out.push(FileEntry::Regular(RegularFile {
                path: install_path,
                mode: (meta.mode() & 0o7777),
                sha256,
                size,
            }));
        } else {
            return Err(Error::UnsupportedFileType {
                path: entry_path,
                mode: meta.permissions().mode(),
            });
        }
    }
    Ok(())
}

fn install_path_for(root: &Path, entry: &Path) -> Result<String, Error> {
    let rel = entry
        .strip_prefix(root)
        .map_err(|_| Error::StagingEscapedRoot {
            root: root.to_path_buf(),
            entry: entry.to_path_buf(),
        })?;
    let rel_str = rel
        .to_str()
        .ok_or_else(|| Error::NonUtf8Path(rel.to_path_buf()))?;
    Ok(format!("/{rel_str}"))
}

fn hash_file(path: &Path) -> Result<(String, u64), Error> {
    let mut f = File::open(path).map_err(|source| Error::StagingWalk {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUF_BYTES];
    let mut size: u64 = 0;
    loop {
        let n = f.read(&mut buf).map_err(|source| Error::StagingWalk {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut hex_str = String::with_capacity(64);
    for byte in digest {
        hex_str.push_str(&format!("{byte:02x}"));
    }
    Ok((hex_str, size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn td() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn write_file(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(path).unwrap();
        f.write_all(content).unwrap();
    }

    #[test]
    fn empty_staging_yields_no_entries() {
        let d = td();
        assert!(walk_staging(d.path()).unwrap().is_empty());
    }

    #[test]
    fn regular_file_emits_size_and_hex_sha256() {
        let d = td();
        write_file(&d.path().join("usr/bin/hello"), b"hello\n");
        let entries = walk_staging(d.path()).unwrap();
        assert_eq!(
            entries.len(),
            3,
            "expected /usr + /usr/bin + /usr/bin/hello: {entries:?}"
        );
        match entries.iter().find(|e| matches!(e, FileEntry::Regular(_))) {
            Some(FileEntry::Regular(r)) => {
                assert_eq!(r.path, "/usr/bin/hello");
                assert_eq!(r.size, 6);
                assert_eq!(r.sha256.len(), 64);
                assert!(r.sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
                assert_eq!(
                    r.sha256,
                    "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
                );
            }
            other => panic!("expected Regular, got {other:?}"),
        }
    }

    #[test]
    fn symlink_is_captured_without_following() {
        let d = td();
        fs::create_dir_all(d.path().join("usr/bin")).unwrap();
        symlink("../../etc/elsewhere", d.path().join("usr/bin/link")).unwrap();
        let entries = walk_staging(d.path()).unwrap();
        let link = entries
            .iter()
            .find(|e| matches!(e, FileEntry::Symlink(_)))
            .expect("symlink entry");
        match link {
            FileEntry::Symlink(s) => {
                assert_eq!(s.path, "/usr/bin/link");
                assert_eq!(s.target, "../../etc/elsewhere");
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn directory_mode_captured_and_masked_to_perm_bits() {
        let d = td();
        let sub = d.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o751)).unwrap();
        let entries = walk_staging(d.path()).unwrap();
        match entries.iter().find(|e| matches!(e, FileEntry::Directory(_))) {
            Some(FileEntry::Directory(de)) => {
                assert_eq!(de.path, "/sub");
                assert_eq!(de.mode, 0o751);
            }
            other => panic!("expected Directory, got {other:?}"),
        }
    }

    #[test]
    fn output_is_sorted_by_path_for_reproducibility() {
        let d = td();
        write_file(&d.path().join("z/last"), b"last");
        write_file(&d.path().join("a/first"), b"first");
        write_file(&d.path().join("m/middle"), b"middle");
        let entries = walk_staging(d.path()).unwrap();
        let paths: Vec<&str> = entries.iter().map(|e| e.path()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
    }

    #[test]
    fn walk_is_stable_across_repeated_runs() {
        let d = td();
        write_file(&d.path().join("a/x"), b"X");
        write_file(&d.path().join("a/y"), b"Y");
        write_file(&d.path().join("b/z"), b"Z");
        let first = walk_staging(d.path()).unwrap();
        let second = walk_staging(d.path()).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn unsupported_file_type_is_rejected() {
        use std::os::unix::net::UnixListener;
        let d = td();
        let sock = d.path().join("sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        match walk_staging(d.path()) {
            Err(Error::UnsupportedFileType { path, .. }) => assert_eq!(path, sock),
            other => panic!("expected UnsupportedFileType, got {other:?}"),
        }
    }

    #[test]
    fn unreadable_subdir_surfaces_as_staging_walk_error() {
        let d = td();
        let unreadable = d.path().join("unreadable");
        fs::create_dir(&unreadable).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let result = walk_staging(d.path());
        // Restore perms so tempdir cleanup can recurse in.
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755));
        match result {
            Err(Error::StagingWalk { path, .. }) => assert_eq!(path, unreadable),
            other => panic!("expected StagingWalk on unreadable dir, got {other:?}"),
        }
    }

    #[test]
    fn non_utf8_filename_rejected_as_non_utf8_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let d = td();
        let bad_name = OsStr::from_bytes(b"name-\xFF\xFE-not-utf8");
        let bad_path = d.path().join(bad_name);
        write_file(&bad_path, b"x");
        match walk_staging(d.path()) {
            Err(Error::NonUtf8Path(_)) => {}
            other => panic!("expected NonUtf8Path, got {other:?}"),
        }
    }

    #[test]
    fn regular_file_mode_is_masked_to_perm_bits() {
        let d = td();
        let f = d.path().join("script");
        write_file(&f, b"#!/bin/sh\n");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        let entries = walk_staging(d.path()).unwrap();
        match entries.iter().find(|e| matches!(e, FileEntry::Regular(_))) {
            Some(FileEntry::Regular(r)) => assert_eq!(r.mode, 0o755),
            other => panic!("expected Regular, got {other:?}"),
        }
    }
}
