use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};
use sha2::{Digest, Sha256};

use crate::error::Error;

const HASH_BUF_BYTES: usize = 64 * 1024;

const FILE_ENTRY_TAG_REGULAR: u8 = 0;
const FILE_ENTRY_TAG_SYMLINK: u8 = 1;
const FILE_ENTRY_TAG_DIRECTORY: u8 = 2;

/// Canonical per-entry encoding of a `FileEntry`. This is the
/// reproducibility-canary encoding: `BuildOutput::files_hash` is the
/// SHA-256 over the concatenation of these byte strings for the
/// path-sorted entry list, and `test-repro` hashes individual entries
/// with the same encoding for per-file drift reports. Changing this
/// encoding changes every `files_hash` ever computed; pinned KATs here
/// and downstream will fail until recomputed.
///
/// Layout:
///   1 byte tag (0=Regular, 1=Symlink, 2=Directory)
///   4 LE bytes path length, path bytes
///   Regular:   4 LE bytes mode, 8 LE bytes size, 64 ASCII sha256 hex
///   Symlink:   4 LE bytes target length, target bytes
///   Directory: 4 LE bytes mode
pub fn entry_digest_bytes(entry: &FileEntry) -> Vec<u8> {
    let mut out = Vec::new();
    match entry {
        FileEntry::Regular(r) => {
            out.push(FILE_ENTRY_TAG_REGULAR);
            out.extend_from_slice(&(r.path.len() as u32).to_le_bytes());
            out.extend_from_slice(r.path.as_bytes());
            out.extend_from_slice(&r.mode.to_le_bytes());
            out.extend_from_slice(&r.size.to_le_bytes());
            out.extend_from_slice(r.sha256.as_bytes());
        }
        FileEntry::Symlink(s) => {
            out.push(FILE_ENTRY_TAG_SYMLINK);
            out.extend_from_slice(&(s.path.len() as u32).to_le_bytes());
            out.extend_from_slice(s.path.as_bytes());
            out.extend_from_slice(&(s.target.len() as u32).to_le_bytes());
            out.extend_from_slice(s.target.as_bytes());
        }
        FileEntry::Directory(d) => {
            out.push(FILE_ENTRY_TAG_DIRECTORY);
            out.extend_from_slice(&(d.path.len() as u32).to_le_bytes());
            out.extend_from_slice(d.path.as_bytes());
            out.extend_from_slice(&d.mode.to_le_bytes());
        }
    }
    out
}

pub(crate) fn files_hash(files: &[FileEntry]) -> [u8; 32] {
    let mut sorted: Vec<&FileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.path().cmp(b.path()));

    let mut hasher = Sha256::new();
    for entry in sorted {
        hasher.update(entry_digest_bytes(entry));
    }
    hasher.finalize().into()
}

/// Deterministic walk of the staging tree.
///
/// Returns a `Vec<FileEntry>` sorted by `path` so two byte-identical
/// staging trees yield byte-identical entry sequences. Hardlinks are
/// not detected -- pkg-payload deduplicates by sha256 downstream.
/// Special files (block/char devices, fifos, sockets) are rejected.
///
/// `install_uid_map`, when `Some`, is the userns uid/gid map that
/// was in effect during the install phase. Each captured inode
/// uid/gid (which is the *outside* view) is translated back to its
/// *inside* (namespace) value via this map before being recorded
/// in the FileEntry. The translation matters because pkg-meta
/// must record the recipe's installation intent ("root owns this",
/// "mail owns that"), not the host-side projection of the userns
/// mapping. Outside values that don't fall in any declared range
/// are recorded as-is (defensive: an unmapped uid is a recipe
/// anomaly worth surfacing in pkg-meta rather than silently
/// rewriting). `None` skips translation -- used by tests and by
/// callers that don't run an install phase.
pub(crate) fn walk_staging(
    staging: &Path,
    install_uid_map: Option<&pkg_sandbox::UidMap>,
) -> Result<Vec<FileEntry>, Error> {
    let mut out: Vec<FileEntry> = Vec::new();
    visit(staging, staging, &mut out, install_uid_map)?;
    out.sort_by(|a, b| a.path().cmp(b.path()));
    Ok(out)
}

fn translate_id(outside: u32, ranges: &[pkg_sandbox::IdRange]) -> u32 {
    for r in ranges {
        let end = r.outside.saturating_add(r.count);
        if outside >= r.outside && outside < end {
            return r.inside + (outside - r.outside);
        }
    }
    outside
}

fn visit(
    root: &Path,
    dir: &Path,
    out: &mut Vec<FileEntry>,
    install_uid_map: Option<&pkg_sandbox::UidMap>,
) -> Result<(), Error> {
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

        let (uid, gid) = match install_uid_map {
            Some(m) => (
                translate_id(meta.uid(), &m.uid_ranges),
                translate_id(meta.gid(), &m.gid_ranges),
            ),
            None => (meta.uid(), meta.gid()),
        };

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
                uid,
                gid,
            }));
        } else if ft.is_dir() {
            out.push(FileEntry::Directory(DirectoryEntry {
                path: install_path,
                mode: (meta.mode() & 0o7777),
                uid,
                gid,
            }));
            visit(root, &entry_path, out, install_uid_map)?;
        } else if ft.is_file() {
            let (sha256, size) = hash_file(&entry_path)?;
            out.push(FileEntry::Regular(RegularFile {
                path: install_path,
                mode: (meta.mode() & 0o7777),
                sha256,
                size,
                uid,
                gid,
                build_id: None,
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
    Ok((hex::encode(hasher.finalize()), size))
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
        assert!(walk_staging(d.path(), None).unwrap().is_empty());
    }

    #[test]
    fn translate_id_maps_outside_to_inside_within_range() {
        use pkg_sandbox::IdRange;
        let ranges = [
            IdRange { inside: 0, outside: 1000, count: 1 },
            IdRange { inside: 1, outside: 524288, count: 65536 },
        ];
        // Operator-as-root range.
        assert_eq!(translate_id(1000, &ranges), 0);
        // Subordinate range: outside 524288 -> inside 1; outside
        // 524295 -> inside 8 (the standard mail uid).
        assert_eq!(translate_id(524288, &ranges), 1);
        assert_eq!(translate_id(524295, &ranges), 8);
        // Edge of subordinate range: outside 589823 (= 524288+65535)
        // -> inside 65536.
        assert_eq!(translate_id(589823, &ranges), 65536);
        // Just past the end: unchanged (no mapping found).
        assert_eq!(translate_id(589824, &ranges), 589824);
        // Below all ranges: unchanged.
        assert_eq!(translate_id(0, &ranges), 0);
        assert_eq!(translate_id(999, &ranges), 999);
    }

    #[test]
    fn walk_staging_translates_uid_gid_via_install_map() {
        use pkg_sandbox::{IdRange, UidMap};
        let d = td();
        write_file(&d.path().join("usr/bin/hello"), b"hello\n");
        // Test runs as the operator's actual uid/gid (current process
        // owns the freshly-written staging file). Build a uid_map
        // that pretends operator-as-root: outside operator-uid maps
        // to inside 0. After translation pkg-meta should record 0.
        // Discover the operator's uid/gid via MetadataExt on the
        // freshly-written tempdir rather than calling libc::getuid
        // (which would force an `unsafe` block that the crate
        // forbids outside `src/uid.rs`).
        let probe = std::fs::metadata(d.path()).unwrap();
        let outside_uid = probe.uid();
        let outside_gid = probe.gid();
        let map = UidMap {
            uid_ranges: vec![IdRange {
                inside: 0,
                outside: outside_uid,
                count: 1,
            }],
            gid_ranges: vec![IdRange {
                inside: 0,
                outside: outside_gid,
                count: 1,
            }],
        };
        let entries = walk_staging(d.path(), Some(&map)).unwrap();
        for e in &entries {
            let (u, g) = match e {
                FileEntry::Regular(r) => (r.uid, r.gid),
                FileEntry::Directory(dd) => (dd.uid, dd.gid),
                FileEntry::Symlink(s) => (s.uid, s.gid),
            };
            assert_eq!(u, 0, "outside operator -> inside 0 expected for {e:?}");
            assert_eq!(g, 0, "outside operator -> inside 0 expected for {e:?}");
        }
    }

    #[test]
    fn walk_staging_records_outside_uid_when_map_is_none() {
        let d = td();
        write_file(&d.path().join("usr/bin/hello"), b"hello\n");
        let outside_uid = std::fs::metadata(d.path()).unwrap().uid();
        let entries = walk_staging(d.path(), None).unwrap();
        for e in &entries {
            let u = match e {
                FileEntry::Regular(r) => r.uid,
                FileEntry::Directory(dd) => dd.uid,
                FileEntry::Symlink(s) => s.uid,
            };
            assert_eq!(u, outside_uid, "no translation expected when map is None");
        }
    }

    #[test]
    fn regular_file_emits_size_and_hex_sha256() {
        let d = td();
        write_file(&d.path().join("usr/bin/hello"), b"hello\n");
        let entries = walk_staging(d.path(), None).unwrap();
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
        let entries = walk_staging(d.path(), None).unwrap();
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
        let entries = walk_staging(d.path(), None).unwrap();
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
        let entries = walk_staging(d.path(), None).unwrap();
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
        let first = walk_staging(d.path(), None).unwrap();
        let second = walk_staging(d.path(), None).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn unsupported_file_type_is_rejected() {
        use std::os::unix::net::UnixListener;
        let d = td();
        let sock = d.path().join("sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        match walk_staging(d.path(), None) {
            Err(Error::UnsupportedFileType { path, .. }) => assert_eq!(path, sock),
            other => panic!("expected UnsupportedFileType, got {other:?}"),
        }
    }

    #[test]
    fn files_hash_is_deterministic() {
        let f1 = vec![
            FileEntry::Directory(DirectoryEntry {
                path: "/usr".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/x".into(),
                mode: 0o755,
                sha256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
                    .into(),
                size: 6,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ];
        assert_eq!(files_hash(&f1), files_hash(&f1));
    }

    #[test]
    fn files_hash_is_order_independent() {
        let a = vec![
            FileEntry::Directory(DirectoryEntry {
                path: "/usr".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/x".into(),
                mode: 0o755,
                sha256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
                    .into(),
                size: 6,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(files_hash(&a), files_hash(&b));
    }

    #[test]
    fn files_hash_distinguishes_path_mode_size_sha_target() {
        let base = vec![FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 1,
            uid: 0,
            gid: 0,
            build_id: None,
        })];
        let mut changed_path = base.clone();
        if let FileEntry::Regular(r) = &mut changed_path[0] {
            r.path = "/b".into();
        }
        let mut changed_mode = base.clone();
        if let FileEntry::Regular(r) = &mut changed_mode[0] {
            r.mode = 0o755;
        }
        let mut changed_size = base.clone();
        if let FileEntry::Regular(r) = &mut changed_size[0] {
            r.size = 2;
        }
        let mut changed_sha = base.clone();
        if let FileEntry::Regular(r) = &mut changed_sha[0] {
            r.sha256 = "1".repeat(64);
        }
        let h_base = files_hash(&base);
        assert_ne!(h_base, files_hash(&changed_path));
        assert_ne!(h_base, files_hash(&changed_mode));
        assert_ne!(h_base, files_hash(&changed_size));
        assert_ne!(h_base, files_hash(&changed_sha));

        let sym_a = vec![FileEntry::Symlink(SymlinkEntry {
            path: "/l".into(),
            target: "x".into(),
            uid: 0,
            gid: 0,
        })];
        let sym_b = vec![FileEntry::Symlink(SymlinkEntry {
            path: "/l".into(),
            target: "y".into(),
            uid: 0,
            gid: 0,
        })];
        assert_ne!(files_hash(&sym_a), files_hash(&sym_b));
    }

    #[test]
    fn files_hash_distinguishes_variant_tag() {
        let dir = vec![FileEntry::Directory(DirectoryEntry {
            path: "/a".into(),
            mode: 0o644,
            uid: 0,
            gid: 0,
        })];
        let sym = vec![FileEntry::Symlink(SymlinkEntry {
            path: "/a".into(),
            target: "".into(),
            uid: 0,
            gid: 0,
        })];
        assert_ne!(files_hash(&dir), files_hash(&sym));
    }

    #[test]
    fn files_hash_kat_three_entry_install() {
        // Known-answer vector: /usr (dir 0755), /usr/bin (dir 0755),
        // /usr/bin/greet (regular 0755, "hello\n" sha256, size 6).
        // Pin lets cross-host runs catch encoding drift.
        let files = vec![
            FileEntry::Directory(DirectoryEntry {
                path: "/usr".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/bin".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/greet".into(),
                mode: 0o755,
                sha256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
                    .into(),
                size: 6,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ];
        let h = files_hash(&files);
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "8ed1efa92e2f4770f34b1f0552c47cc3db1fdc5951a2af29f4a35288a54698b3"
        );
    }

    #[test]
    fn entry_digest_bytes_kat_regular() {
        let e = FileEntry::Regular(RegularFile {
            path: "/a".into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 1,
            uid: 0,
            gid: 0,
            build_id: None,
        });
        let mut expected = vec![0u8]; // tag
        expected.extend_from_slice(&2u32.to_le_bytes()); // path len
        expected.extend_from_slice(b"/a");
        expected.extend_from_slice(&0o644u32.to_le_bytes());
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice("0".repeat(64).as_bytes());
        assert_eq!(entry_digest_bytes(&e), expected);
    }

    #[test]
    fn entry_digest_bytes_kat_symlink() {
        let e = FileEntry::Symlink(SymlinkEntry {
            path: "/l".into(),
            target: "x".into(),
            uid: 0,
            gid: 0,
        });
        let mut expected = vec![1u8]; // tag
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(b"/l");
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(b"x");
        assert_eq!(entry_digest_bytes(&e), expected);
    }

    #[test]
    fn entry_digest_bytes_kat_directory() {
        let e = FileEntry::Directory(DirectoryEntry {
            path: "/d".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        });
        let mut expected = vec![2u8]; // tag
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(b"/d");
        expected.extend_from_slice(&0o755u32.to_le_bytes());
        assert_eq!(entry_digest_bytes(&e), expected);
    }

    #[test]
    fn unreadable_subdir_surfaces_as_staging_walk_error() {
        let d = td();
        let unreadable = d.path().join("unreadable");
        fs::create_dir(&unreadable).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let result = walk_staging(d.path(), None);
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
        match walk_staging(d.path(), None) {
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
        let entries = walk_staging(d.path(), None).unwrap();
        match entries.iter().find(|e| matches!(e, FileEntry::Regular(_))) {
            Some(FileEntry::Regular(r)) => assert_eq!(r.mode, 0o755),
            other => panic!("expected Regular, got {other:?}"),
        }
    }

    #[test]
    fn unreadable_file_surfaces_as_staging_walk_error() {
        let d = td();
        let f = d.path().join("secret");
        write_file(&f, b"x");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&f).is_ok() {
            return;
        }
        match walk_staging(d.path(), None) {
            Err(Error::StagingWalk { path, source }) => {
                assert_eq!(path, f);
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            }
            other => panic!("expected StagingWalk on unreadable file, got {other:?}"),
        }
    }

    #[test]
    fn dangling_symlink_is_captured_not_followed() {
        let d = td();
        symlink("does-not-exist", d.path().join("dangling")).unwrap();
        let entries = walk_staging(d.path(), None).unwrap();
        match entries.as_slice() {
            [FileEntry::Symlink(s)] => {
                assert_eq!(s.path, "/dangling");
                assert_eq!(s.target, "does-not-exist");
            }
            other => panic!("expected one Symlink, got {other:?}"),
        }
    }

    #[test]
    fn non_utf8_symlink_target_rejected_as_non_utf8_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let d = td();
        symlink(OsStr::from_bytes(b"t-\xFF"), d.path().join("l")).unwrap();
        match walk_staging(d.path(), None) {
            Err(Error::NonUtf8Path(p)) => assert_eq!(p.as_os_str().as_bytes(), b"t-\xFF"),
            other => panic!("expected NonUtf8Path, got {other:?}"),
        }
    }

    #[test]
    fn missing_staging_root_surfaces_as_staging_walk_error() {
        let d = td();
        let gone = d.path().join("gone");
        match walk_staging(&gone, None) {
            Err(Error::StagingWalk { path, source }) => {
                assert_eq!(path, gone);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("expected StagingWalk, got {other:?}"),
        }
    }

    #[test]
    fn install_path_for_rejects_entry_outside_root() {
        match install_path_for(Path::new("/stage"), Path::new("/elsewhere/f")) {
            Err(Error::StagingEscapedRoot { root, entry }) => {
                assert_eq!(root, Path::new("/stage"));
                assert_eq!(entry, Path::new("/elsewhere/f"));
            }
            other => panic!("expected StagingEscapedRoot, got {other:?}"),
        }
        assert_eq!(install_path_for(Path::new("/stage"), Path::new("/stage/a/b")).unwrap(), "/a/b");
    }

    #[test]
    fn hash_buffer_is_64_kib() {
        // Pins the buffer size against `* -> +` mutants on the
        // `64 * 1024` constant. The buffer is internal; pinning the
        // numeric value is the smallest useful test.
        assert_eq!(HASH_BUF_BYTES, 65_536);
    }
}
