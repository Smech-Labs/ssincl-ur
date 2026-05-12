use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::Error;

/// Archive compression / container shape, detected from the file's
/// magic bytes (not the URL or extension -- upstream filenames lie).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    TarGzip,
    TarXz,
    TarBzip2,
    TarZstd,
    Zip,
}

impl ArchiveFormat {
    pub fn name(self) -> &'static str {
        match self {
            ArchiveFormat::TarGzip => "tar.gz",
            ArchiveFormat::TarXz => "tar.xz",
            ArchiveFormat::TarBzip2 => "tar.bz2",
            ArchiveFormat::TarZstd => "tar.zst",
            ArchiveFormat::Zip => "zip",
        }
    }
}

/// Identify an archive by reading its first few bytes. The magic
/// numbers are stable across container versions.
pub fn detect_format(path: &Path) -> Result<ArchiveFormat, Error> {
    let mut head = [0u8; 8];
    let mut f = fs::File::open(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let n = read_full(&mut f, &mut head).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    detect_format_bytes(&head[..n]).ok_or_else(|| Error::UnpackUnknownFormat {
        path: path.to_path_buf(),
    })
}

fn detect_format_bytes(head: &[u8]) -> Option<ArchiveFormat> {
    match head {
        // gzip: 1f 8b
        [0x1f, 0x8b, ..] => Some(ArchiveFormat::TarGzip),
        // xz:   fd 37 7a 58 5a 00
        [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, ..] => Some(ArchiveFormat::TarXz),
        // bzip2: 42 5a 68 ("BZh") + 1 byte block size + signature
        [0x42, 0x5a, 0x68, ..] => Some(ArchiveFormat::TarBzip2),
        // zstd:  28 b5 2f fd
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Some(ArchiveFormat::TarZstd),
        // zip:   50 4b ?? ??  (PK header, three legitimate forms)
        [0x50, 0x4b, 0x03, 0x04, ..]
        | [0x50, 0x4b, 0x05, 0x06, ..]
        | [0x50, 0x4b, 0x07, 0x08, ..] => Some(ArchiveFormat::Zip),
        _ => None,
    }
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

/// Unpack an archive into `dest`. `dest` is created if missing.
///
/// Path-traversal safety: every entry's path must be relative and
/// must not contain `..` segments. Symlink targets are likewise
/// rejected if they would escape `dest`. Both tar's
/// `Archive::unpack` and zip's `enclosed_name` provide the same
/// guarantees underneath; the explicit pre-checks here keep the
/// guarantee visible at this layer.
pub fn unpack(archive: &Path, dest: &Path) -> Result<(), Error> {
    fs::create_dir_all(dest).map_err(|source| Error::Read {
        path: dest.to_path_buf(),
        source,
    })?;
    let fmt = detect_format(archive)?;
    let file = fs::File::open(archive).map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })?;
    match fmt {
        ArchiveFormat::TarGzip => {
            unpack_tar(flate2::read::GzDecoder::new(file), archive, dest)
        }
        ArchiveFormat::TarZstd => {
            let dec = zstd::Decoder::new(file).map_err(|source| Error::Read {
                path: archive.to_path_buf(),
                source,
            })?;
            unpack_tar(dec, archive, dest)
        }
        ArchiveFormat::TarBzip2 => {
            unpack_tar(bzip2_rs::DecoderReader::new(file), archive, dest)
        }
        ArchiveFormat::TarXz => {
            // lzma-rs has no streaming Reader; decompress to a Vec
            // and feed it to tar. 99% of upstream tarballs fit
            // happily in RAM at unpack time.
            let mut buffered = io::BufReader::new(file);
            let mut out = Vec::new();
            lzma_rs::xz_decompress(&mut buffered, &mut out).map_err(|e| {
                Error::UnpackDecompress {
                    path: archive.to_path_buf(),
                    message: e.to_string(),
                }
            })?;
            unpack_tar(io::Cursor::new(out), archive, dest)
        }
        ArchiveFormat::Zip => unpack_zip(archive, dest),
    }
}

fn unpack_tar<R: Read>(reader: R, archive: &Path, dest: &Path) -> Result<(), Error> {
    let mut ar = tar::Archive::new(reader);
    for entry in ar
        .entries()
        .map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?
    {
        let mut entry = entry.map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        let entry_path = entry.path().map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
        check_safe_relative(&entry_path).map_err(|_| Error::UnpackUnsafePath {
            archive: archive.to_path_buf(),
            entry: entry_path.to_path_buf(),
        })?;
        entry.unpack_in(dest).map_err(|source| Error::Read {
            path: archive.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn unpack_zip(archive: &Path, dest: &Path) -> Result<(), Error> {
    let file = fs::File::open(archive).map_err(|source| Error::Read {
        path: archive.to_path_buf(),
        source,
    })?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| Error::UnpackDecompress {
        path: archive.to_path_buf(),
        message: e.to_string(),
    })?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| Error::UnpackDecompress {
            path: archive.to_path_buf(),
            message: e.to_string(),
        })?;
        let raw_name = PathBuf::from(entry.name());
        let safe_name = entry.enclosed_name().ok_or_else(|| Error::UnpackUnsafePath {
            archive: archive.to_path_buf(),
            entry: raw_name.clone(),
        })?;
        let out_path = dest.join(&safe_name);
        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|source| Error::Read {
                path: out_path.clone(),
                source,
            })?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|source| Error::Read {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let mut out = fs::File::create(&out_path).map_err(|source| Error::Read {
            path: out_path.clone(),
            source,
        })?;
        io::copy(&mut entry, &mut out).map_err(|source| Error::Read {
            path: out_path.clone(),
            source,
        })?;
        out.flush().map_err(|source| Error::Read {
            path: out_path.clone(),
            source,
        })?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode));
        }
    }
    Ok(())
}

fn check_safe_relative(p: &Path) -> Result<(), ()> {
    if p.is_absolute() {
        return Err(());
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write(path: &Path, data: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::File::create(path).unwrap().write_all(data).unwrap();
    }

    fn read(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()
    }

    // -- magic-byte detection --

    #[test]
    fn detect_gzip() {
        assert_eq!(
            detect_format_bytes(&[0x1f, 0x8b, 0x08, 0x00]),
            Some(ArchiveFormat::TarGzip)
        );
    }

    #[test]
    fn detect_xz() {
        assert_eq!(
            detect_format_bytes(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04]),
            Some(ArchiveFormat::TarXz)
        );
    }

    #[test]
    fn detect_bzip2() {
        assert_eq!(
            detect_format_bytes(&[0x42, 0x5a, 0x68, 0x39]),
            Some(ArchiveFormat::TarBzip2)
        );
    }

    #[test]
    fn detect_zstd() {
        assert_eq!(
            detect_format_bytes(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58]),
            Some(ArchiveFormat::TarZstd)
        );
    }

    #[test]
    fn detect_zip_pk_034() {
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x03, 0x04, 0x14]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_zip_pk_056() {
        // Empty zip header (no entries).
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x05, 0x06]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_zip_pk_078() {
        // Spanned zip data descriptor signature.
        assert_eq!(
            detect_format_bytes(&[0x50, 0x4b, 0x07, 0x08]),
            Some(ArchiveFormat::Zip)
        );
    }

    #[test]
    fn detect_unknown() {
        assert_eq!(detect_format_bytes(&[0xff, 0xff, 0xff]), None);
        assert_eq!(detect_format_bytes(&[]), None);
    }

    #[test]
    fn detect_format_from_file() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("a.gz");
        write(&p, &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(detect_format(&p).unwrap(), ArchiveFormat::TarGzip);
    }

    #[test]
    fn detect_format_unknown_errors() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("blob");
        write(&p, b"not an archive");
        match detect_format(&p) {
            Err(Error::UnpackUnknownFormat { path }) => assert_eq!(path, p),
            other => panic!("expected UnpackUnknownFormat, got {other:?}"),
        }
    }

    // -- safety --

    #[test]
    fn safe_relative_accepts_ordinary_path() {
        assert!(check_safe_relative(Path::new("foo/bar/baz")).is_ok());
        assert!(check_safe_relative(Path::new("./foo/bar")).is_ok());
        assert!(check_safe_relative(Path::new("foo")).is_ok());
    }

    #[test]
    fn safe_relative_rejects_absolute() {
        assert!(check_safe_relative(Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn safe_relative_rejects_parent_dir() {
        assert!(check_safe_relative(Path::new("../escape")).is_err());
        assert!(check_safe_relative(Path::new("a/../../escape")).is_err());
    }

    // -- archive helpers (generate small archives in-memory) --

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            ar.append_data(&mut header, name, *body).unwrap();
        }
        ar.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn zstd_compress(bytes: &[u8]) -> Vec<u8> {
        zstd::encode_all(bytes, 0).unwrap()
    }

    // -- tar.gz round-trip --

    #[test]
    fn unpack_tar_gz_round_trips() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[("hello.txt", b"hi\n"), ("dir/file", b"abc")]);
        let archive = tmp.path().join("test.tar.gz");
        write(&archive, &gzip(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello.txt")), b"hi\n");
        assert_eq!(read(&dest.join("dir").join("file")), b"abc");
    }

    // -- tar.zst round-trip --

    #[test]
    fn unpack_tar_zst_round_trips() {
        let tmp = tempdir().unwrap();
        let tarball = build_tar(&[("x", b"X"), ("y", b"YY")]);
        let archive = tmp.path().join("test.tar.zst");
        write(&archive, &zstd_compress(&tarball));

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("x")), b"X");
        assert_eq!(read(&dest.join("y")), b"YY");
    }

    // -- tar.bz2 round-trip via embedded fixture --
    //
    // bzip2-rs is decompress-only; we use a tiny pre-compressed
    // fixture so the test does not need a bzip2 compressor.
    //
    // Fixture content (when decompressed): a tarball of one entry
    // named "hello" with body b"hi\n". Generated locally with
    // `tar cf - -C /tmp/a hello | bzip2 -1`.

    const FIXTURE_TAR_BZ2: &[u8] = include_bytes!("../tests/fixtures/hello.tar.bz2");

    #[test]
    fn unpack_tar_bz2_round_trips() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("hello.tar.bz2");
        write(&archive, FIXTURE_TAR_BZ2);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello")), b"hi\n");
    }

    // -- tar.xz round-trip via embedded fixture --

    const FIXTURE_TAR_XZ: &[u8] = include_bytes!("../tests/fixtures/hello.tar.xz");

    #[test]
    fn unpack_tar_xz_round_trips() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("hello.tar.xz");
        write(&archive, FIXTURE_TAR_XZ);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("hello")), b"hi\n");
    }

    // -- zip round-trip --

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let buf = io::Cursor::new(Vec::new());
        let mut w = zip::ZipWriter::new(buf);
        let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, body) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(body).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn unpack_zip_round_trips() {
        let tmp = tempdir().unwrap();
        let bytes = build_zip(&[("a.txt", b"alpha"), ("nested/b.txt", b"beta")]);
        let archive = tmp.path().join("test.zip");
        write(&archive, &bytes);

        let dest = tmp.path().join("out");
        unpack(&archive, &dest).unwrap();
        assert_eq!(read(&dest.join("a.txt")), b"alpha");
        assert_eq!(read(&dest.join("nested").join("b.txt")), b"beta");
    }

    // -- path-traversal safety on real archives --

    /// Hand-rolled tarball with two malicious entries: one absolute
    /// (`/etc/escape`) and one with a `..` segment (`../escape`).
    /// The `tar` crate's safe Builder refuses to emit either, so we
    /// can't construct this in-line -- the fixture is committed as
    /// raw 3 KiB of tar header bytes and gzipped at test time so it
    /// flows through the same magic-byte detection path as a real
    /// archive.
    const FIXTURE_EVIL_TAR: &[u8] = include_bytes!("../tests/fixtures/evil.tar");

    #[test]
    fn unpack_tar_rejects_unsafe_entry_paths() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("evil.tar.gz");
        write(&archive, &gzip(FIXTURE_EVIL_TAR));

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { archive: a, entry }) => {
                assert_eq!(a, archive);
                // The fixture lists the absolute entry first, so
                // that's the one the extractor surfaces.
                assert_eq!(entry, Path::new("/etc/escape"));
            }
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
        // Defense-in-depth: nothing leaked outside dest.
        assert!(!Path::new("/etc/escape").exists());
    }

    #[test]
    fn unpack_zip_rejects_parent_traversal() {
        let tmp = tempdir().unwrap();
        let bytes = build_zip(&[("../escape", b"x")]);
        let archive = tmp.path().join("evil.zip");
        write(&archive, &bytes);

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnsafePath { .. }) => {}
            other => panic!("expected UnpackUnsafePath, got {other:?}"),
        }
    }

    // -- unknown format --

    #[test]
    fn unpack_unknown_format_errors() {
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("blob");
        write(&archive, b"random bytes that match no magic");

        let dest = tmp.path().join("out");
        match unpack(&archive, &dest) {
            Err(Error::UnpackUnknownFormat { .. }) => {}
            other => panic!("expected UnpackUnknownFormat, got {other:?}"),
        }
    }
}
