use pkg_format::FileEntry;
use sha2::{Digest, Sha256};

/// SHA-256 over `pkg_build::entry_digest_bytes`, the canonical per-entry
/// encoding that `BuildOutput::files_hash` aggregates. Consuming the
/// exported encoder (rather than re-deriving the byte layout here) keeps
/// the per-entry digests consistent with the aggregate canary by
/// construction.
///
/// Two `FileEntry` values produce the same digest iff every observable
/// field is byte-equal -- so two rebuilds producing the same digest for
/// a given path means that path's entry is byte-reproducible.
pub(crate) fn entry_digest(entry: &FileEntry) -> [u8; 32] {
    Sha256::digest(pkg_build::entry_digest_bytes(entry)).into()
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

    // Aggregate-vs-per-entry guard: entry_digest now consumes pkg-build's
    // exported entry_digest_bytes, so there is no second encoding to drift.
    // What this KAT pins instead is the relationship between the per-entry
    // digest and the aggregate canary: for a single entry, files_hash sorts
    // a 1-element list (no-op) and hashes exactly that entry's encoding with
    // no extra framing, so files_hash([e]) == entry_digest(e). If pkg-build
    // ever adds aggregate-level framing (count prefix, separators), this
    // fails and the Mismatch hash semantics must be revisited.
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
