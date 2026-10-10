//! Pinned source tarballs the stage repos already publish under `sources/`,
//! copied into the build cache so a build or a source diff never depends on
//! an upstream that has moved, expired or gone.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Make sure `cache_root` holds the tarball `sha256` names, copying it from
/// the first stage repo `sources/` store whose copy hashes to it. True once
/// the cache has the file. A copy that does not hash right is never cached.
pub(crate) fn seed_cache(cache_root: &Path, sha256: &str, repo_roots: &[PathBuf]) -> bool {
    let Ok(dest) = autobuilder_core::cache_path(cache_root, sha256) else {
        return false;
    };
    if dest.is_file() {
        return true;
    }
    repo_roots
        .iter()
        .filter_map(|root| repo_layout::sources_path(root, sha256).ok())
        .filter(|src| src.is_file())
        .any(|src| copy_verified(&src, &dest, sha256).is_ok())
}

fn copy_verified(src: &Path, dest: &Path, sha256: &str) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("seed-tmp");
    let copied = (|| {
        let mut from = std::fs::File::open(src)?;
        let mut to = std::fs::File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = from.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            to.write_all(&buf[..n])?;
        }
        to.sync_all()?;
        if hex::encode(hasher.finalize()) != sha256 {
            return Err(std::io::Error::other(format!("{} does not hash to {sha256}", src.display())));
        }
        std::fs::rename(&tmp, dest)
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    copied
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(root: &Path, bytes: &[u8]) -> String {
        let sha = hex::encode(Sha256::digest(bytes));
        let p = repo_layout::sources_path(root, &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
        sha
    }

    #[test]
    fn a_stored_tarball_is_copied_into_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let (cache, empty, repo) = (tmp.path().join("cache"), tmp.path().join("empty"), tmp.path().join("repo"));
        let sha = store(&repo, b"tarball");
        assert!(seed_cache(&cache, &sha, &[empty, repo]));
        let cached = autobuilder_core::cache_path(&cache, &sha).unwrap();
        assert_eq!(std::fs::read(&cached).unwrap(), b"tarball");
        assert!(seed_cache(&cache, &sha, &[]), "an already cached tarball needs no store");
    }

    #[test]
    fn a_stored_copy_that_does_not_hash_right_is_not_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let (cache, bad, good) = (tmp.path().join("cache"), tmp.path().join("bad"), tmp.path().join("good"));
        let sha = store(&good, b"right");
        let wrong = repo_layout::sources_path(&bad, &sha).unwrap();
        std::fs::create_dir_all(wrong.parent().unwrap()).unwrap();
        std::fs::write(&wrong, b"wrong").unwrap();
        let cached = autobuilder_core::cache_path(&cache, &sha).unwrap();
        assert!(!seed_cache(&cache, &sha, std::slice::from_ref(&bad)));
        assert!(!cached.exists());
        assert_eq!(std::fs::read_dir(cached.parent().unwrap()).unwrap().count(), 0, "no temp file left");
        assert!(seed_cache(&cache, &sha, &[bad, good]));
        assert_eq!(std::fs::read(&cached).unwrap(), b"right");
    }

    #[test]
    fn nothing_held_and_a_malformed_sha_seed_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        assert!(!seed_cache(&cache, &"0".repeat(64), &[tmp.path().to_path_buf()]));
        assert!(!seed_cache(&cache, "../../etc", &[tmp.path().to_path_buf()]));
    }
}
