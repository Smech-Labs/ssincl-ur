//! The layer tarball: a staged tree turned into one deterministic tar
//! stream, hashed as it is written.
//!
//! Media type is `application/vnd.oci.image.layer.v1.tar` -- uncompressed.
//! That is spec-valid and every runtime reads it, it costs no new
//! dependency (`tar` is already a workspace dep and `flate2` is not), and
//! it makes the layer digest and the config's `diff_id` the same value, so
//! there is one hash to reason about rather than two. Compression is a
//! later change to this one function.
//!
//! Determinism follows pkg-tar's precedent: fixed mtime, uid/gid 0, empty
//! owner names, zeroed device numbers, and entries emitted in sorted order.
//! Permission bits are the only thing carried over from the staged tree,
//! because they are content -- an executable that loses its `x` bit is a
//! broken image, not a non-reproducible one.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tar::{EntryType, Header};

use crate::Error;

/// A content-addressed blob: the identity half of an OCI descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// `sha256:<hex>`, the spelling OCI descriptors use.
    pub digest: String,
    pub size: u64,
}

/// What a staged path becomes in the tar stream. Directories carry only
/// their mode; regular files carry mode plus where to read the bytes;
/// symlinks carry their target.
enum Staged {
    Dir { mode: u32 },
    File { mode: u32, src: PathBuf },
    Symlink { target: PathBuf },
}

/// Write `staging` as a deterministic tar stream at `out`, returning the
/// blob identity of the bytes written.
pub fn write_layer(staging: &Path, out: &Path) -> Result<Blob, Error> {
    let file = std::fs::File::create(out).map_err(|e| Error::io(out, e))?;
    let mut sink = HashWriter::new(io::BufWriter::new(file));
    write_tar(staging, &mut sink, out)?;
    sink.flush().map_err(|e| Error::io(out, e))?;

    Ok(sink.finish())
}

/// The blob identity of an existing file's bytes.
pub(crate) fn digest_of_file(path: &Path) -> Result<Blob, Error> {
    let mut file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut sink = HashWriter::new(io::sink());
    io::copy(&mut file, &mut sink).map_err(|e| Error::io(path, e))?;
    Ok(sink.finish())
}

/// Write `staging` as the same tar stream [`write_layer`] produces,
/// gzip-compressed, at `out`: a root filesystem tarball as WSL imports it.
///
/// The gzip header is pinned (mtime 0, no file name, OS 255) because its
/// defaults are the only thing that could make two runs over one tree
/// differ.
pub fn write_rootfs_gz(staging: &Path, out: &Path) -> Result<(), Error> {
    let file = std::fs::File::create(out).map_err(|e| Error::io(out, e))?;
    let mut gz = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(io::BufWriter::new(file), flate2::Compression::default());
    write_tar(staging, &mut gz, out)?;
    gz.finish()
        .and_then(|mut w| w.flush())
        .map_err(|e| Error::io(out, e))
}

fn write_tar<W: Write>(staging: &Path, sink: W, out: &Path) -> Result<(), Error> {
    let entries = walk(staging)?;
    let mut builder = tar::Builder::new(sink);
    for (rel, staged) in &entries {
        append(&mut builder, rel, staged)?;
    }
    builder.finish().map_err(|e| Error::io(out, e))
}

fn append<W: Write>(
    builder: &mut tar::Builder<W>,
    rel: &Path,
    staged: &Staged,
) -> Result<(), Error> {
    let name = rel
        .to_str()
        .ok_or_else(|| Error::NonUtf8Path { path: rel.into() })?;

    let mut header = Header::new_gnu();
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("").map_err(|e| Error::io(rel, e))?;
    header.set_groupname("").map_err(|e| Error::io(rel, e))?;
    header.set_device_major(0).map_err(|e| Error::io(rel, e))?;
    header.set_device_minor(0).map_err(|e| Error::io(rel, e))?;

    match staged {
        Staged::Dir { mode } => {
            header.set_entry_type(EntryType::Directory);
            header.set_mode(*mode);
            header.set_size(0);
            // Trailing slash: tar's own convention for a directory, and
            // what every extractor keys on.
            builder
                .append_data(&mut header, format!("{name}/"), io::empty())
                .map_err(|e| Error::io(rel, e))
        }
        Staged::File { mode, src } => {
            let bytes = std::fs::File::open(src).map_err(|e| Error::io(src, e))?;
            let len = bytes.metadata().map_err(|e| Error::io(src, e))?.len();
            header.set_entry_type(EntryType::Regular);
            header.set_mode(*mode);
            header.set_size(len);
            builder
                .append_data(&mut header, name, bytes)
                .map_err(|e| Error::io(rel, e))
        }
        Staged::Symlink { target } => {
            header.set_entry_type(EntryType::Symlink);
            header.set_mode(0o777);
            header.set_size(0);
            builder
                .append_link(&mut header, name, target)
                .map_err(|e| Error::io(rel, e))
        }
    }
}

/// Collect every staged path, keyed by its path relative to `root`.
///
/// A `BTreeMap` is the determinism: `read_dir` order is the filesystem's
/// business, and sorting by relative path also happens to emit every
/// parent before its children, so no extractor has to create a directory
/// it has not been told about.
///
/// Entries that are neither directory, regular file, nor symlink (device
/// nodes, fifos, sockets) are skipped: a container runtime supplies
/// `/dev` itself, and a package payload has no business shipping one.
fn walk(root: &Path) -> Result<BTreeMap<PathBuf, Staged>, Error> {
    fn rec(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Staged>) -> Result<(), Error> {
        let rd = std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))?;
        for ent in rd {
            let ent = ent.map_err(|e| Error::io(dir, e))?;
            let path = ent.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
            let rel = path
                .strip_prefix(root)
                .map_err(|_| Error::io(&path, io::Error::other("path escaped the staging root")))?
                .to_path_buf();
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = std::fs::read_link(&path).map_err(|e| Error::io(&path, e))?;
                out.insert(rel, Staged::Symlink { target });
            } else if ft.is_dir() {
                out.insert(
                    rel,
                    Staged::Dir {
                        mode: mode_of(&meta),
                    },
                );
                rec(root, &path, out)?;
            } else if ft.is_file() {
                out.insert(
                    rel,
                    Staged::File {
                        mode: mode_of(&meta),
                        src: path,
                    },
                );
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    rec(root, root, &mut out)?;
    Ok(out)
}

fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

/// A `Write` that hashes and counts on the way through, so the layer is
/// identified in the single pass that writes it.
struct HashWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashWriter<W> {
    fn new(inner: W) -> Self {
        HashWriter {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> Blob {
        Blob {
            digest: format!("sha256:{}", hex::encode(self.hasher.finalize())),
            size: self.written,
        }
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The `/`-rooted logical paths of everything staged, for trigger
/// matching.
///
/// Trigger rules match on the installed FHS path (`/usr/lib/libc.so.6`),
/// not on the staged one, and `triggers-runner` roots execution at the
/// staging dir in Prebake mode. Same contract compose-slice's prebake
/// uses.
pub fn changed_paths(root: &Path) -> Result<Vec<PathBuf>, Error> {
    Ok(walk(root)?
        .keys()
        .map(|rel| Path::new("/").join(rel))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_writer_reports_the_digest_and_length_of_what_passed_through() {
        let mut w = HashWriter::new(Vec::new());
        w.write_all(b"abc").unwrap();
        let blob = w.finish();
        assert_eq!(blob.size, 3);
        assert_eq!(
            blob.digest,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn walk_orders_parents_before_children_and_classifies_by_type() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("usr/bin")).unwrap();
        std::fs::write(d.path().join("usr/bin/tool"), b"x").unwrap();
        std::os::unix::fs::symlink("bin/tool", d.path().join("usr/link")).unwrap();

        let got = walk(d.path()).unwrap();
        let names: Vec<String> = got
            .keys()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["usr", "usr/bin", "usr/bin/tool", "usr/link"]);
        assert!(matches!(got[Path::new("usr")], Staged::Dir { .. }));
        assert!(matches!(
            got[Path::new("usr/bin/tool")],
            Staged::File { .. }
        ));
        assert!(matches!(got[Path::new("usr/link")], Staged::Symlink { .. }));
    }

    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_back(layer: &Path) -> BTreeMap<String, (EntryType, u32, Option<String>)> {
        let mut archive = tar::Archive::new(std::fs::File::open(layer).unwrap());
        archive
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                let link = e
                    .link_name()
                    .unwrap()
                    .map(|l| l.to_string_lossy().into_owned());
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    (h.entry_type(), h.mode().unwrap(), link),
                )
            })
            .collect()
    }

    #[test]
    fn write_layer_carries_special_modes_and_symlink_targets_and_skips_fifos() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("stage");
        std::fs::create_dir_all(st.join("usr/bin")).unwrap();
        std::fs::write(st.join("usr/bin/su"), b"x").unwrap();
        set_mode(&st.join("usr/bin/su"), 0o4755);
        std::fs::create_dir(st.join("tmp")).unwrap();
        set_mode(&st.join("tmp"), 0o1777);
        std::os::unix::fs::symlink("/usr/bin/su", st.join("abs")).unwrap();
        let long = format!("usr/{}/target", "d".repeat(120));
        std::os::unix::fs::symlink(&long, st.join("long")).unwrap();
        let fifo = std::process::Command::new("mkfifo")
            .arg(st.join("fifo"))
            .status()
            .is_ok_and(|s| s.success());

        let out = d.path().join("layer.tar");
        let blob = write_layer(&st, &out).unwrap();
        assert_eq!(blob, digest_of_file(&out).unwrap());

        let got = read_back(&out);
        assert_eq!(got["usr/bin/su"].0, EntryType::Regular);
        assert_eq!(got["usr/bin/su"].1, 0o4755);
        assert_eq!(got["tmp/"].0, EntryType::Directory);
        assert_eq!(got["tmp/"].1, 0o1777);
        assert_eq!(got["abs"].0, EntryType::Symlink);
        assert_eq!(got["abs"].2.as_deref(), Some("/usr/bin/su"));
        assert_eq!(got["long"].2.as_deref(), Some(long.as_str()));
        if fifo {
            assert!(st.join("fifo").exists());
        }
        assert!(!got.contains_key("fifo"), "a fifo reached the layer");
    }

    #[test]
    fn write_layer_refuses_a_non_utf8_name() {
        use std::os::unix::ffi::OsStrExt;
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("stage");
        std::fs::create_dir(&st).unwrap();
        std::fs::write(st.join(std::ffi::OsStr::from_bytes(b"bad\xff")), b"x").unwrap();
        let err = write_layer(&st, &d.path().join("layer.tar")).unwrap_err();
        assert!(matches!(err, Error::NonUtf8Path { .. }), "got {err}");
    }

    #[test]
    fn write_layer_errors_on_a_missing_staging_dir() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nope");
        let err = write_layer(&missing, &d.path().join("layer.tar")).unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == missing), "got {err}");
    }

    #[test]
    fn write_layer_errors_on_an_unreadable_file() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("stage");
        std::fs::create_dir(&st).unwrap();
        let secret = st.join("secret");
        std::fs::write(&secret, b"x").unwrap();
        set_mode(&secret, 0o000);
        if std::fs::File::open(&secret).is_ok() {
            eprintln!("skip: running with CAP_DAC_OVERRIDE");
            return;
        }
        let err = write_layer(&st, &d.path().join("layer.tar")).unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == secret), "got {err}");
    }
}
