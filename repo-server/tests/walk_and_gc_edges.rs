//! Edge-case coverage for the pkg-meta walk filter and the gc age
//! boundary -- branches the topical suites reach but do not pin
//! tightly enough to catch a mutated comparison.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use filetime::FileTime;
use repo_server::Repo;
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn write_data_blob(root: &Path, sha: &str, bytes: &[u8]) -> PathBuf {
    let dir = root.join("data").join(&sha[..2]).join(&sha[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(sha);
    std::fs::write(&p, bytes).unwrap();
    p
}

// walk_pkg_metas filters with `is_file() && name == "pkg-meta"`. A
// non-pkg-meta file sitting in the pkgs tree must be skipped, not parsed
// as a manifest. `&& -> ||` would try to parse it and fail validation.
#[test]
fn validate_ignores_non_pkg_meta_files_in_the_pkgs_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = root.join("pkgs/libx/bin/1.0/1/x86_64");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("NOTES.txt"), b"not a manifest at all").unwrap();

    let report = Repo::open(root).unwrap().validate().unwrap();
    assert_eq!(report.manifests, 0);
}

// gc keeps orphans younger than `min_age` via `age < min_age`. A
// future-dated blob makes `duration_since(now)` error, so age saturates
// to 0; at min_age 0, `0 < 0` is false and the blob is deleted. `< -> <=`
// flips that to a keep.
#[test]
fn gc_deletes_a_zero_age_orphan_at_min_age_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = b"unreferenced-orphan";
    let sha = sha256_hex(bytes);
    let blob = write_data_blob(root, &sha, bytes);
    let future = SystemTime::now() + Duration::from_secs(3600);
    filetime::set_file_mtime(&blob, FileTime::from_system_time(future)).unwrap();

    let stats = Repo::open(root).unwrap().gc(Duration::ZERO).unwrap();
    assert_eq!(stats.deleted, 1);
    assert_eq!(stats.kept_recent, 0);
}
