//! The layer: a staged tree as one deterministic zstd-compressed tar
//! stream, hashed as it is written. Permission bits and owners come from the
//! tree; the composing user's own ids are written as root's.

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

/// Pinned zstd framing, pkg-payload's, so the bytes do not depend on the
/// worker count.
const LAYER_JOB_SIZE: u32 = 8_388_608;
const LAYER_OVERLAP_LOG: u32 = 6;

/// A written layer: the compressed blob and the `diff_id` of its tar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layer {
    pub blob: Blob,
    pub diff_id: String,
}

/// What a staged path becomes in the tar stream.
enum Staged {
    Dir { mode: u32, owner: Owner },
    File { mode: u32, owner: Owner, src: PathBuf },
    Symlink { target: PathBuf },
}

#[derive(Clone, Copy)]
struct Owner {
    uid: u64,
    gid: u64,
}

/// Write `staging` as a deterministic zstd tar stream at `out`, returning
/// the compressed blob's identity and the uncompressed tar's digest.
pub(crate) fn write_layer(staging: &Path, out: &Path) -> Result<Layer, Error> {
    let file = std::fs::File::create(out).map_err(|e| Error::io(out, e))?;
    let compressed = HashWriter::new(io::BufWriter::new(file));
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    let encoder = zstd_encoder(compressed, workers).map_err(|e| Error::io(out, e))?;
    let mut tar_sink = HashWriter::new(encoder);
    write_tar(staging, &mut tar_sink, out)?;

    let (encoder, tar_blob) = tar_sink.into_parts();
    let mut compressed = encoder.finish().map_err(|e| Error::io(out, e))?;
    compressed.flush().map_err(|e| Error::io(out, e))?;
    Ok(Layer {
        blob: compressed.finish(),
        diff_id: tar_blob.digest,
    })
}

fn zstd_encoder<W: Write>(out: W, workers: u32) -> io::Result<zstd::stream::write::Encoder<'static, W>> {
    use zstd::stream::raw::CParameter;
    let mut encoder = zstd::stream::write::Encoder::new(out, 0)?;
    // Multithreaded even at one worker, so the framing never changes.
    encoder.multithread(workers.max(1))?;
    encoder.set_parameter(CParameter::JobSize(LAYER_JOB_SIZE))?;
    encoder.set_parameter(CParameter::OverlapSizeLog(LAYER_OVERLAP_LOG))?;
    Ok(encoder)
}

/// The blob identity of an existing file's bytes.
pub(crate) fn digest_of_file(path: &Path) -> Result<Blob, Error> {
    let mut file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let mut sink = HashWriter::new(io::sink());
    io::copy(&mut file, &mut sink).map_err(|e| Error::io(path, e))?;
    Ok(sink.finish())
}

/// Write the [`write_layer`] tar stream gzip-compressed at `out`, with the gzip
/// header pinned (mtime 0, no name, OS 255) for reproducibility.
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
    let entries = walk(staging, composer_ids()?)?;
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
    let owner = match staged {
        Staged::Dir { owner, .. } | Staged::File { owner, .. } => *owner,
        Staged::Symlink { .. } => Owner { uid: 0, gid: 0 },
    };
    header.set_uid(owner.uid);
    header.set_gid(owner.gid);
    header.set_username("").map_err(|e| Error::io(rel, e))?;
    header.set_groupname("").map_err(|e| Error::io(rel, e))?;
    header.set_device_major(0).map_err(|e| Error::io(rel, e))?;
    header.set_device_minor(0).map_err(|e| Error::io(rel, e))?;

    match staged {
        Staged::Dir { mode, .. } => {
            header.set_entry_type(EntryType::Directory);
            header.set_mode(*mode);
            header.set_size(0);
            // Trailing slash: what every extractor keys a directory on.
            builder
                .append_data(&mut header, format!("{name}/"), io::empty())
                .map_err(|e| Error::io(rel, e))
        }
        Staged::File { mode, src, .. } => {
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

/// The ids this process stages files as. Extraction gives a file its
/// manifest owner where it can (inside `pkg compose`'s user namespace, uid 0
/// and the subordinate ids above it); a file it could not chown is left with
/// these, and is root's in the image.
fn composer_ids() -> Result<Owner, Error> {
    use std::os::unix::fs::MetadataExt;
    let p = Path::new("/proc/self");
    let meta = std::fs::metadata(p).map_err(|e| Error::io(p, e))?;
    Ok(Owner {
        uid: meta.uid().into(),
        gid: meta.gid().into(),
    })
}

/// A staged path's owner as the image records it. Without this a set-id file
/// staged with its manifest's non-root owner -- util-linux's setgid-tty wall
/// -- would ship set-id to root.
fn owner_of(meta: &std::fs::Metadata, me: Owner) -> Owner {
    use std::os::unix::fs::MetadataExt;
    let id = |staged: u32, mine: u64| if u64::from(staged) == mine { 0 } else { staged.into() };
    Owner {
        uid: id(meta.uid(), me.uid),
        gid: id(meta.gid(), me.gid),
    }
}

/// Every staged path by relative path, sorted so parents precede children;
/// device nodes, fifos and sockets are skipped.
fn walk(root: &Path, me: Owner) -> Result<BTreeMap<PathBuf, Staged>, Error> {
    fn rec(
        root: &Path,
        dir: &Path,
        me: Owner,
        out: &mut BTreeMap<PathBuf, Staged>,
    ) -> Result<(), Error> {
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
                        owner: owner_of(&meta, me),
                    },
                );
                rec(root, &path, me, out)?;
            } else if ft.is_file() {
                out.insert(
                    rel,
                    Staged::File {
                        mode: mode_of(&meta),
                        owner: owner_of(&meta, me),
                        src: path,
                    },
                );
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    rec(root, root, me, &mut out)?;
    Ok(out)
}

fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

/// A `Write` that hashes and counts what passes through.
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
        self.into_parts().1
    }

    fn into_parts(self) -> (W, Blob) {
        let blob = Blob {
            digest: format!("sha256:{}", hex::encode(self.hasher.finalize())),
            size: self.written,
        };
        (self.inner, blob)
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

/// The `/`-rooted installed paths of everything staged, for trigger matching.
pub(crate) fn changed_paths(root: &Path) -> Result<Vec<PathBuf>, Error> {
    Ok(walk(root, Owner { uid: 0, gid: 0 })?
        .keys()
        .map(|rel| Path::new("/").join(rel))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_writer_flushes_its_inner_writer() {
        struct Flushes(u32);
        impl Write for Flushes {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0 += 1;
                Ok(())
            }
        }
        let mut w = HashWriter::new(Flushes(0));
        w.flush().unwrap();
        assert_eq!(w.into_parts().0 .0, 1);
    }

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
    fn the_zstd_framing_does_not_depend_on_the_worker_count() {
        // Over two job sizes, so the stream really is split into jobs.
        let data: Vec<u8> = (0..(2 * LAYER_JOB_SIZE as usize + 4096))
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let compress = |workers| {
            let mut e = zstd_encoder(Vec::new(), workers).unwrap();
            e.write_all(&data).unwrap();
            e.finish().unwrap()
        };
        let one = compress(1);
        assert_eq!(one, compress(4));
        assert_eq!(zstd::decode_all(&one[..]).unwrap(), data);
    }

    #[test]
    fn walk_orders_parents_before_children_and_classifies_by_type() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("usr/bin")).unwrap();
        std::fs::write(d.path().join("usr/bin/tool"), b"x").unwrap();
        std::os::unix::fs::symlink("bin/tool", d.path().join("usr/link")).unwrap();

        let got = walk(d.path(), composer_ids().unwrap()).unwrap();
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

    #[test]
    fn a_staged_owner_is_kept_unless_it_is_the_composers_own() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("wall");
        std::fs::write(&f, b"x").unwrap();
        let meta = std::fs::metadata(&f).unwrap();
        let (uid, gid) = (u64::from(meta.uid()), u64::from(meta.gid()));

        let mine = owner_of(&meta, Owner { uid, gid });
        assert_eq!((mine.uid, mine.gid), (0, 0), "the composer's own ids are root's");

        let theirs = owner_of(&meta, Owner { uid: uid + 1, gid: gid + 1 });
        assert_eq!((theirs.uid, theirs.gid), (uid, gid), "another owner is carried over");
    }

    fn owners_in_tar(staging: &Path, me: Owner) -> BTreeMap<String, (u64, u64)> {
        let mut builder = tar::Builder::new(Vec::new());
        for (rel, staged) in &walk(staging, me).unwrap() {
            append(&mut builder, rel, staged).unwrap();
        }
        let bytes = builder.into_inner().unwrap();
        tar::Archive::new(&bytes[..])
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                let path = e.path().unwrap().to_string_lossy().into_owned();
                (path, (h.uid().unwrap(), h.gid().unwrap()))
            })
            .collect()
    }

    #[test]
    fn the_tar_header_carries_a_staged_owner_and_maps_the_composers_to_root() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("bin")).unwrap();
        std::fs::write(d.path().join("bin/wall"), b"x").unwrap();
        set_mode(&d.path().join("bin/wall"), 0o2755);
        std::fs::write(d.path().join("bin/plain"), b"y").unwrap();
        std::os::unix::fs::symlink("wall", d.path().join("bin/link")).unwrap();
        let meta = std::fs::metadata(d.path().join("bin/wall")).unwrap();
        let real = (u64::from(meta.uid()), u64::from(meta.gid()));

        let other = owners_in_tar(d.path(), Owner { uid: real.0 + 1, gid: real.1 + 1 });
        for p in ["bin/", "bin/wall", "bin/plain"] {
            assert_eq!(other[p], real, "{p} lost its staged owner");
        }
        assert_eq!(other["bin/link"], (0, 0), "a symlink is always root's");

        let mine = owners_in_tar(d.path(), Owner { uid: real.0, gid: real.1 });
        assert!(mine.values().all(|o| *o == (0, 0)), "{mine:?}");
    }

    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_back(layer: &Path) -> BTreeMap<String, (EntryType, u32, Option<String>)> {
        let file = std::fs::File::open(layer).unwrap();
        let mut archive = tar::Archive::new(zstd::stream::read::Decoder::new(file).unwrap());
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

        let out = d.path().join("layer.tar.zst");
        let layer = write_layer(&st, &out).unwrap();
        assert_eq!(layer.blob, digest_of_file(&out).unwrap());
        let tar = zstd::decode_all(std::fs::File::open(&out).unwrap()).unwrap();
        assert_eq!(layer.diff_id, format!("sha256:{}", hex::encode(Sha256::digest(&tar))));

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
    fn a_layer_or_rootfs_out_path_that_cannot_be_created_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("missing/layer.tar.zst");
        let err = write_layer(d.path(), &out).unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == out), "got {err}");
        let err = write_rootfs_gz(d.path(), &out).unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == out), "got {err}");
    }

    #[test]
    fn a_full_disk_fails_the_layer_and_the_rootfs_tarball() {
        let full = Path::new("/dev/full");
        if !full.exists() {
            eprintln!("skip: no /dev/full");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("data"), vec![7u8; 1 << 20]).unwrap();
        assert!(write_layer(d.path(), full).is_err(), "a layer write to a full disk succeeded");
        assert!(write_rootfs_gz(d.path(), full).is_err(), "a rootfs write to a full disk succeeded");
    }

    #[test]
    fn write_rootfs_gz_errors_on_a_missing_staging_dir() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nope");
        let err = write_rootfs_gz(&missing, &d.path().join("rootfs.tar.gz")).unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == missing), "got {err}");
    }

    #[test]
    fn write_layer_errors_on_an_unreadable_subdirectory() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join("stage");
        let locked = st.join("locked");
        std::fs::create_dir_all(locked.join("inner")).unwrap();
        set_mode(&locked, 0o000);
        let readable = std::fs::read_dir(&locked).is_ok();
        let r = write_layer(&st, &d.path().join("layer.tar.zst"));
        set_mode(&locked, 0o755);
        if readable {
            eprintln!("skip: running with CAP_DAC_OVERRIDE");
            return;
        }
        let err = r.unwrap_err();
        assert!(matches!(err, Error::Io { ref path, .. } if *path == locked), "got {err}");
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
