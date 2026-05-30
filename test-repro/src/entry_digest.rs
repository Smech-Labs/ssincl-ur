use pkg_format::FileEntry;
use sha2::{Digest, Sha256};

/// Tags mirror `pkg_build::staging::files_hash`'s per-entry tag bytes so
/// the per-entry encoding is consistent with the aggregate canary
/// (`BuildOutput::files_hash`). Changing these is a breaking change to
/// the public Mismatch hash semantics.
const TAG_REGULAR: u8 = 0;
const TAG_SYMLINK: u8 = 1;
const TAG_DIRECTORY: u8 = 2;

/// SHA-256 over a canonical per-entry encoding. The encoding matches the
/// per-entry section of `pkg-build`'s `files_hash`: tag byte, LE-u32
/// path length, path bytes, then variant-specific fields.
///
/// Two `FileEntry` values produce the same digest iff every observable
/// field is byte-equal -- so two rebuilds producing the same digest for
/// a given path means that path's entry is byte-reproducible.
pub(crate) fn entry_digest(entry: &FileEntry) -> [u8; 32] {
    let mut h = Sha256::new();
    match entry {
        FileEntry::Regular(r) => {
            h.update([TAG_REGULAR]);
            h.update((r.path.len() as u32).to_le_bytes());
            h.update(r.path.as_bytes());
            h.update(r.mode.to_le_bytes());
            h.update(r.size.to_le_bytes());
            h.update(r.sha256.as_bytes());
        }
        FileEntry::Symlink(s) => {
            h.update([TAG_SYMLINK]);
            h.update((s.path.len() as u32).to_le_bytes());
            h.update(s.path.as_bytes());
            h.update((s.target.len() as u32).to_le_bytes());
            h.update(s.target.as_bytes());
        }
        FileEntry::Directory(d) => {
            h.update([TAG_DIRECTORY]);
            h.update((d.path.len() as u32).to_le_bytes());
            h.update(d.path.as_bytes());
            h.update(d.mode.to_le_bytes());
        }
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use pkg_build::{BuildOutput, EnvHash};
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    use super::*;

    fn regular(path: &str, mode: u32, size: u64, sha: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode,
            size,
            sha256: sha.into(),
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    #[test]
    fn deterministic() {
        let a = regular("usr/bin/foo", 0o755, 12, "deadbeef");
        let b = regular("usr/bin/foo", 0o755, 12, "deadbeef");
        assert_eq!(entry_digest(&a), entry_digest(&b));
    }

    #[test]
    fn distinguishes_every_regular_field() {
        let base = regular("usr/bin/foo", 0o755, 12, "deadbeef");
        let h_base = entry_digest(&base);
        assert_ne!(h_base, entry_digest(&regular("usr/bin/bar", 0o755, 12, "deadbeef")));
        assert_ne!(h_base, entry_digest(&regular("usr/bin/foo", 0o644, 12, "deadbeef")));
        assert_ne!(h_base, entry_digest(&regular("usr/bin/foo", 0o755, 13, "deadbeef")));
        assert_ne!(h_base, entry_digest(&regular("usr/bin/foo", 0o755, 12, "cafef00d")));
    }

    #[test]
    fn distinguishes_symlink_target() {
        let a = FileEntry::Symlink(SymlinkEntry {
            path: "usr/lib/libfoo.so".into(),
            target: "libfoo.so.1".into(),
            uid: 0,
            gid: 0,
        });
        let b = FileEntry::Symlink(SymlinkEntry {
            path: "usr/lib/libfoo.so".into(),
            target: "libfoo.so.2".into(),
            uid: 0,
            gid: 0,
        });
        assert_ne!(entry_digest(&a), entry_digest(&b));
    }

    #[test]
    fn distinguishes_directory_mode() {
        let a = FileEntry::Directory(DirectoryEntry {
            path: "var/lib/foo".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        });
        let b = FileEntry::Directory(DirectoryEntry {
            path: "var/lib/foo".into(),
            mode: 0o700,
            uid: 0,
            gid: 0,
        });
        assert_ne!(entry_digest(&a), entry_digest(&b));
    }

    // Drift guard: entry_digest hand-copies pkg-build's per-entry encoding,
    // which is pub(crate) there. For a single entry, files_hash sorts a
    // 1-element list (no-op) and emits exactly that entry's encoding with no
    // extra framing, so files_hash([e]) == entry_digest(e) iff the two
    // encodings still agree. This fails the build if pkg-build's encoding drifts.
    fn aggregate_of_one(entry: &FileEntry) -> [u8; 32] {
        BuildOutput {
            staging: PathBuf::new(),
            files: vec![entry.clone()],
            log: Vec::new(),
            env_hash: EnvHash([0u8; 32]),
        }
        .files_hash()
    }

    #[test]
    fn matches_pkg_build_per_entry_encoding() {
        let regular = regular("usr/bin/foo", 0o755, 12, "deadbeef");
        let symlink = FileEntry::Symlink(SymlinkEntry {
            path: "usr/lib/libfoo.so".into(),
            target: "libfoo.so.1".into(),
            uid: 0,
            gid: 0,
        });
        let directory = FileEntry::Directory(DirectoryEntry {
            path: "var/lib/foo".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        });
        for entry in [&regular, &symlink, &directory] {
            assert_eq!(entry_digest(entry), aggregate_of_one(entry));
        }
    }

    #[test]
    fn distinguishes_variant_tag() {
        let reg = regular("usr/bin/foo", 0o755, 0, "");
        let dir = FileEntry::Directory(DirectoryEntry {
            path: "usr/bin/foo".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        });
        assert_ne!(entry_digest(&reg), entry_digest(&dir));
    }
}
