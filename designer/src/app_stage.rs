//! Stage a Rust app's release tarball for `rust_plan`'s caller side: fetch,
//! verify against the caller's sha256, unpack, hand back the single
//! top-level directory, and delete the lot when the caller drops the guard.
//! designer-mcp runs this as the caller; designer-api never unpacks a tree.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::source_scan::{Container, detect_container};

/// Ceiling on a release tarball. An Ur Project source drop is single-digit
/// MB; this leaves room for a vendored tree.
pub const MAX_APP_TARBALL_BYTES: u64 = 512 << 20;

/// The compressed cap says nothing about the expanded tree: 512 MiB of xz
/// or zstd unpacks to hundreds of GB.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) bytes: u64,
    pub(crate) entries: u64,
}

const LIMITS: Limits = Limits { bytes: 4 << 30, entries: 250_000 };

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
    stage_within(url, sha256, dir, LIMITS)
}

fn stage_within(url: &str, sha256: &str, dir: &Path, limits: Limits) -> Result<Staged, String> {
    let scratch = Scratch::create(dir)?;
    let work = dir.join("download");
    let tarball =
        crate::source_scan::fetch_verified(url, sha256, &work, MAX_APP_TARBALL_BYTES)?;
    let tree = dir.join("tree");
    unpack(&tarball, &tree, &work, limits)?;
    let _ = std::fs::remove_dir_all(&work);
    let workspace_root = single_top_level_dir(&tree)?;
    Ok(Staged { scratch, workspace_root })
}

/// tar-rs refuses an entry whose path would escape `dest`, so a hostile
/// tarball cannot write outside the scratch tree.
fn unpack(path: &Path, dest: &Path, work: &Path, limits: Limits) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let open = || {
        std::fs::File::open(path)
            .map(std::io::BufReader::new)
            .map_err(|e| format!("open {}: {e}", path.display()))
    };
    match detect_container(path).map_err(|e| e.to_string())? {
        Container::Gzip => untar(flate2::read::GzDecoder::new(open()?), dest, limits),
        Container::Bzip2 => untar(bzip2::read::BzDecoder::new(open()?), dest, limits),
        Container::Zstd => untar(
            zstd::stream::read::Decoder::new(open()?).map_err(|e| e.to_string())?,
            dest,
            limits,
        ),
        Container::PlainTar => untar(open()?, dest, limits),
        Container::Xz => {
            let plain = work.join(format!("{}.tar", ulid::Ulid::new()));
            let result = (|| {
                let mut input = open()?;
                let out = std::fs::File::create(&plain)
                    .map_err(|e| format!("create {}: {e}", plain.display()))?;
                let mut out = Capped { inner: out, left: limits.bytes };
                lzma_rs::xz_decompress(&mut input, &mut out).map_err(|e| match out.left {
                    0 => over_bytes(limits),
                    _ => format!("xz decompress {}: {e:?}", path.display()),
                })?;
                drop(out);
                untar(
                    std::fs::File::open(&plain)
                        .map(std::io::BufReader::new)
                        .map_err(|e| format!("open {}: {e}", plain.display()))?,
                    dest,
                    limits,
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

fn over_bytes(limits: Limits) -> String {
    format!("the tarball unpacks past {} bytes", limits.bytes)
}

/// Fails a read or write once `left` bytes have passed through.
struct Capped<T> {
    inner: T,
    left: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("unpacked size budget exhausted"));
        }
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

impl<W: std::io::Write> std::io::Write for Capped<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() as u64 > self.left {
            self.left = 0;
            return Err(std::io::Error::other("unpacked size budget exhausted"));
        }
        let n = self.inner.write(buf)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// tar-rs's own unpack loop, directories last so a 0555 one cannot block
/// its children, with an entry count and a byte budget on the stream.
pub(crate) fn untar(reader: impl Read, dest: &Path, limits: Limits) -> Result<(), String> {
    let mut capped = Capped { inner: reader, left: limits.bytes };
    let result = (|| {
        let mut archive = tar::Archive::new(&mut capped);
        archive.set_overwrite(true);
        let fail = |e: std::io::Error| format!("unpack into {}: {e}", dest.display());
        let mut directories = Vec::new();
        let mut seen = 0u64;
        for entry in archive.entries().map_err(fail)? {
            let mut entry = entry.map_err(fail)?;
            seen += 1;
            if seen > limits.entries {
                return Err(format!("the tarball holds more than {} entries", limits.entries));
            }
            if entry.header().entry_type() == tar::EntryType::Directory {
                directories.push(entry);
            } else {
                entry.unpack_in(dest).map_err(fail)?;
            }
        }
        directories.sort_by(|a, b| b.path_bytes().cmp(&a.path_bytes()));
        for mut dir in directories {
            dir.unpack_in(dest).map_err(fail)?;
        }
        Ok(())
    })();
    match result {
        Err(_) if capped.left == 0 => Err(over_bytes(limits)),
        r => r,
    }
}

/// A release tarball holds exactly one top-level directory. Zero or several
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
    // A stray LICENSE or checksum beside the one directory is not ambiguous.
    match dirs.len() {
        // Canonical, so a caller fencing a subdir against it compares like
        // with like (canonicalize resolves away any symlinked data root).
        1 => {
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

    fn plain_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *body).unwrap();
        }
        builder.into_inner().unwrap()
    }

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
    fn stage_plans_the_one_directory_beside_a_top_level_file() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = tar_gz(&[("app-1.0/Cargo.toml", ""), ("LICENSE", "MIT"), (".cargo-ok", "")]);
        let (url, sha) = served(&tmp.path().join("app.tar.gz"), &bytes);
        let dir = tmp.path().join("stage");
        let staged = stage(&url, &sha, &dir).unwrap();
        assert_eq!(staged.workspace_root, dir.join("tree/app-1.0").canonicalize().unwrap());
        assert!(!dir.join("download").exists(), "the download dir outlived the unpack");
    }

    /// S3 of the 2026-10-05 designer review: the expanded tree is bounded,
    /// not only the compressed download.
    #[test]
    fn stage_refuses_a_tarball_that_unpacks_past_the_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let zeros = vec![0u8; 2 << 20];
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&plain_tar(&[("app-1.0/zeros", &zeros)])).unwrap();
        let bomb = gz.finish().unwrap();
        assert!(bomb.len() < 64 << 10);
        let (url, sha) = served(&tmp.path().join("bomb.tar.gz"), &bomb);
        let dir = tmp.path().join("stage");
        let small = Limits { bytes: 1 << 20, entries: 100 };
        let e = stage_within(&url, &sha, &dir, small).unwrap_err();
        assert!(e.contains("unpacks past"), "{e}");
        assert!(!dir.exists(), "a partial tree outlived the refusal");

        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &plain_tar(&[("app-1.0/zeros", &zeros)])[..], &mut xz).unwrap();
        let (url, sha) = served(&tmp.path().join("bomb.tar.xz"), &xz);
        let e = stage_within(&url, &sha, &dir, small).unwrap_err();
        assert!(e.contains("unpacks past"), "{e}");
        assert!(!dir.exists());

        let many: Vec<(String, &[u8])> =
            (0..20).map(|i| (format!("app-1.0/f{i}"), &b""[..])).collect();
        let many: Vec<(&str, &[u8])> = many.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let (url, sha) = served(&tmp.path().join("many.tar"), &plain_tar(&many));
        let few = Limits { bytes: 1 << 20, entries: 10 };
        let e = stage_within(&url, &sha, &dir, few).unwrap_err();
        assert!(e.contains("more than 10 entries"), "{e}");
        assert!(!dir.exists());
    }

    /// One raw entry, name bytes written unchecked so `..` and absolute
    /// names survive (`set_path` refuses them).
    fn raw_entry(name: &str, kind: tar::EntryType, link: &str, body: &[u8]) -> Vec<u8> {
        let mut header = tar::Header::new_old();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
        header.set_entry_type(kind);
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        let mut out = header.as_bytes().to_vec();
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    /// T1 (review 2026-10-27): no member of an untrusted tarball lands
    /// outside dest, whether named `..`, absolute, or through a link.
    #[test]
    fn untar_writes_nothing_outside_dest() {
        use tar::EntryType::{Link, Regular, Symlink};
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"secret").unwrap();
        let o = outside.display().to_string();
        let cases: [Vec<Vec<u8>>; 4] = [
            vec![raw_entry("../outside/up", Regular, "", b"x")],
            vec![raw_entry(&format!("{o}/abs"), Regular, "", b"x")],
            vec![raw_entry("a", Symlink, &o, b""), raw_entry("a/through", Regular, "", b"x")],
            vec![raw_entry("h", Link, &secret.display().to_string(), b"")],
        ];
        for (i, entries) in cases.iter().enumerate() {
            let dest = tmp.path().join(format!("dest{i}"));
            std::fs::create_dir(&dest).unwrap();
            let mut tar = entries.concat();
            tar.resize(tar.len() + 1024, 0);
            let _ = untar(&tar[..], &dest, LIMITS);
            let mut names: Vec<_> =
                std::fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name()).collect();
            names.sort();
            assert_eq!(names, ["secret"], "case {i} wrote outside dest");
            assert_eq!(std::fs::read(&secret).unwrap(), b"secret");
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&secret).unwrap().nlink(), 1, "case {i} linked to an outside file");
        }
    }

    #[test]
    fn stage_unpacks_every_tar_container() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = plain_tar(&[("app-1.0/Cargo.toml", b"[package]\n")]);
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &tar[..], &mut xz).unwrap();
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&tar).unwrap();
        let bz = bz.finish().unwrap();
        let zst = zstd::stream::encode_all(&tar[..], 3).unwrap();
        for (name, bytes) in [("a.tar.xz", xz), ("a.tar.bz2", bz), ("a.tar.zst", zst), ("a.tar", tar.clone())] {
            let (url, sha) = served(&tmp.path().join(name), &bytes);
            let dir = tmp.path().join(format!("stage-{name}"));
            let staged = stage(&url, &sha, &dir).unwrap_or_else(|e| panic!("{name}: {e}"));
            let toml = std::fs::read_to_string(staged.workspace_root.join("Cargo.toml")).unwrap();
            assert_eq!(toml, "[package]\n", "{name}");
        }
    }

    #[test]
    fn unpack_refuses_a_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("a.zip");
        std::fs::write(&zip, [0x50, 0x4b, 0x03, 0x04, 0, 0]).unwrap();
        let e = unpack(&zip, &tmp.path().join("out"), tmp.path(), LIMITS).unwrap_err();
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
