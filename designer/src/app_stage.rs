//! Stage a Rust app's release tarball for `rust_plan`'s caller side: fetch,
//! verify against the caller's sha256, unpack, hand back the single
//! top-level directory, and delete the lot when the caller drops the guard.
//! designer-mcp runs this as the caller; designer-api never unpacks a tree.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::source_scan::{Container, detect_container};

/// Ceiling on a release tarball. An Ur Project source drop is single-digit
/// MB; this leaves room for a vendored tree without inviting a disk filler.
pub const MAX_APP_TARBALL_BYTES: u64 = 512 << 20;

/// Removes its directory on drop, so an early return, an error path or a
/// panic between here and the plan's end leaks no staged tree.
#[derive(Debug)]
pub struct Scratch(PathBuf);

impl Scratch {
    /// `dir` must not exist yet; the caller makes it unique per call.
    pub fn create(dir: &Path) -> Result<Scratch, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        Ok(Scratch(dir.to_path_buf()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // A 0555 directory from the tarball would stop remove_dir_all at its children.
        make_dirs_writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_dirs_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(dir) else { return };
    if !meta.is_dir() {
        return;
    }
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(meta.permissions().mode() | 0o700));
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            make_dirs_writable(&e.path());
        }
    }
}

/// Write `text` at `path` without following a link the tarball planted there.
pub fn replace_file(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => return Err(format!("{} is a directory", path.display())),
        Ok(_) => std::fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))?,
        Err(_) => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))
}

#[derive(Debug)]
pub struct Staged {
    /// Holds the staged tree alive; drop it to remove everything.
    pub scratch: Scratch,
    /// The one top-level directory the tarball unpacked to. `cargo
    /// metadata` run from here (or from a member below it) reads the lock
    /// beside it, which is why `app_lock` is written over this one.
    pub workspace_root: PathBuf,
}

/// `dir` must not exist yet; the caller makes it unique per call so
/// concurrent plans cannot collide.
pub fn stage(url: &str, sha256: &str, dir: &Path) -> Result<Staged, String> {
    let scratch = Scratch::create(dir)?;
    let work = dir.join("download");
    let tarball =
        crate::source_scan::fetch_verified(url, sha256, &work, MAX_APP_TARBALL_BYTES)?;
    let tree = dir.join("tree");
    unpack(&tarball, &tree, &work)?;
    let _ = std::fs::remove_file(&tarball);
    let workspace_root = single_top_level_dir(&tree)?;
    Ok(Staged { scratch, workspace_root })
}

/// tar-rs refuses an entry whose path would escape `dest`, so a hostile
/// tarball cannot write outside the scratch tree.
fn unpack(path: &Path, dest: &Path, work: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let open = || {
        std::fs::File::open(path)
            .map(std::io::BufReader::new)
            .map_err(|e| format!("open {}: {e}", path.display()))
    };
    match detect_container(path).map_err(|e| e.to_string())? {
        Container::Gzip => untar(flate2::read::GzDecoder::new(open()?), dest),
        Container::Bzip2 => untar(bzip2::read::BzDecoder::new(open()?), dest),
        Container::Zstd => untar(
            zstd::stream::read::Decoder::new(open()?).map_err(|e| e.to_string())?,
            dest,
        ),
        Container::PlainTar => untar(open()?, dest),
        Container::Xz => {
            let plain = work.join(format!("{}.tar", ulid::Ulid::new()));
            let result = (|| {
                let mut input = open()?;
                let mut out = std::fs::File::create(&plain)
                    .map_err(|e| format!("create {}: {e}", plain.display()))?;
                lzma_rs::xz_decompress(&mut input, &mut out)
                    .map_err(|e| format!("xz decompress {}: {e:?}", path.display()))?;
                drop(out);
                untar(
                    std::fs::File::open(&plain)
                        .map(std::io::BufReader::new)
                        .map_err(|e| format!("open {}: {e}", plain.display()))?,
                    dest,
                )
            })();
            let _ = std::fs::remove_file(&plain);
            result
        }
        Container::Zip => Err(format!(
            "{} is a zip; rust_plan stages a tar archive (gz, xz, bz2, zst or plain)",
            path.display()
        )),
    }
}

fn untar(reader: impl Read, dest: &Path) -> Result<(), String> {
    let mut archive = tar::Archive::new(reader);
    archive.set_overwrite(true);
    archive
        .unpack(dest)
        .map_err(|e| format!("unpack into {}: {e}", dest.display()))
}

/// A release tarball holds exactly one top-level directory. Anything else
/// is a tarball we have no rule for, so say which it was rather than guess.
fn single_top_level_dir(tree: &Path) -> Result<PathBuf, String> {
    let mut dirs = Vec::new();
    let mut others = Vec::new();
    let entries =
        std::fs::read_dir(tree).map_err(|e| format!("read {}: {e}", tree.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {e}", tree.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        match entry.file_type() {
            Ok(t) if t.is_dir() => dirs.push(name),
            _ => others.push(name),
        }
    }
    dirs.sort();
    others.sort();
    match (dirs.len(), others.is_empty()) {
        // Canonical, so a caller fencing a subdir against it compares like
        // with like (canonicalize resolves away any symlinked data root).
        (1, true) => {
            let p = tree.join(&dirs[0]);
            p.canonicalize().map_err(|e| format!("resolve {}: {e}", p.display()))
        }
        _ => {
            let mut all = dirs;
            all.extend(others);
            Err(format!(
                "the tarball does not unpack to exactly one top-level directory; it holds {} \
                 entries ({})",
                all.len(),
                all.join(", ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;

    fn tar_gz(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, body.as_bytes()).unwrap();
        }
        let plain = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&plain).unwrap();
        gz.finish().unwrap()
    }

    fn sha256(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(bytes);
        format!("{:x}", h.finalize())
    }

    fn served(path: &Path, bytes: &[u8]) -> (String, String) {
        std::fs::write(path, bytes).unwrap();
        (format!("file://{}", path.display()), sha256(bytes))
    }

    #[test]
    fn stage_unpacks_a_tarball_and_removes_it_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = tar_gz(&[("app-1.0/Cargo.toml", "[package]\n"), ("app-1.0/src/main.rs", "")]);
        let (url, sha) = served(&tmp.path().join("app.tar.gz"), &bytes);
        let dir = tmp.path().join("stage");
        let staged = stage(&url, &sha, &dir).unwrap();
        assert_eq!(staged.workspace_root, dir.join("tree/app-1.0").canonicalize().unwrap());
        assert!(staged.workspace_root.join("Cargo.toml").is_file());
        drop(staged);
        assert!(!dir.exists(), "the scratch tree outlived the guard");
    }

    #[test]
    fn stage_refuses_a_hash_mismatch_and_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (url, _) = served(&tmp.path().join("app.tar.gz"), &tar_gz(&[("app-1.0/Cargo.toml", "")]));
        let dir = tmp.path().join("stage");
        let e = stage(&url, &"ab".repeat(32), &dir).unwrap_err();
        assert!(e.contains("sha256 mismatch"), "{e}");
        assert!(!dir.exists(), "{e}");
    }

    #[test]
    fn stage_refuses_a_tarball_without_one_top_level_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = tar_gz(&[("a/Cargo.toml", ""), ("b/Cargo.toml", "")]);
        let (url, sha) = served(&tmp.path().join("two.tar.gz"), &bytes);
        let dir = tmp.path().join("stage");
        let e = stage(&url, &sha, &dir).unwrap_err();
        assert!(e.contains("exactly one top-level directory") && e.contains("a, b"), "{e}");
        assert!(!dir.exists());

        let flat = tar_gz(&[("Cargo.toml", "")]);
        let (url, sha) = served(&tmp.path().join("flat.tar.gz"), &flat);
        let e = stage(&url, &sha, &tmp.path().join("stage2")).unwrap_err();
        assert!(e.contains("exactly one top-level directory"), "{e}");
    }

    #[test]
    fn unpack_refuses_a_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("a.zip");
        std::fs::write(&zip, [0x50, 0x4b, 0x03, 0x04, 0, 0]).unwrap();
        let e = unpack(&zip, &tmp.path().join("out"), tmp.path()).unwrap_err();
        assert!(e.contains("is a zip"), "{e}");
    }

    /// S2 of the 2026-10-05 designer review: a link the tarball planted at
    /// the lock path is replaced, not written through.
    #[test]
    fn replace_file_does_not_write_through_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let link = tmp.path().join("Cargo.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        replace_file(&link, "lock").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "lock");
    }

    /// S4 of the same review: a 0555 directory no longer outlives the guard.
    #[test]
    fn scratch_removes_a_tree_holding_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("stage");
        let scratch = Scratch::create(&dir).unwrap();
        let ro = dir.join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(ro.join("f"), "").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        drop(scratch);
        assert!(!dir.exists(), "the scratch tree outlived the guard");
    }
}
