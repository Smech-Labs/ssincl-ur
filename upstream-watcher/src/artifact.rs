//! Artifact download + sha256.
//!
//! Computes the sha256 that [`crate::bump::bump_recipe`] stamps on
//! the primary source, by streaming the new artifact through the
//! hasher -- a tarball is never buffered in memory, and a byte cap
//! aborts a runaway (or hostile) response. Separate from
//! [`crate::fetcher::Fetcher`] on purpose: that trait carries a
//! `String` body sized for JSON API responses; this one hands back
//! a reader.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::error::Error;

/// Default artifact byte cap: generous for source tarballs (gcc is
/// well under 200 MiB) while still bounding a runaway download.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const ARTIFACT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

const READ_CHUNK: usize = 64 * 1024;

pub trait ByteSource: Send + Sync {
    /// Open `url` for reading. Non-2xx statuses come back as
    /// [`Error::HttpStatus`]; transport errors as [`Error::Http`].
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error>;
}

pub struct UreqByteSource {
    agent: ureq::Agent,
}

impl UreqByteSource {
    pub fn new() -> Self {
        Self { agent: crate::fetcher::agent(ARTIFACT_TIMEOUT) }
    }
}

impl Default for UreqByteSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteSource for UreqByteSource {
    fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
        match self.agent.get(url).call() {
            Ok(resp) => Ok(Box::new(resp.into_reader())),
            // Unlike Fetcher::get there is no 404-as-data case for
            // an artifact download: any non-2xx is a hard error.
            Err(ureq::Error::Status(status, _)) => Err(Error::HttpStatus {
                url: url.to_string(),
                status,
            }),
            Err(source) => Err(Error::Http {
                url: url.to_string(),
                source: Box::new(source),
            }),
        }
    }
}

/// Download `url` through `source` and return the lowercase-hex
/// sha256 of its bytes. Aborts with [`Error::BadResponse`] once more
/// than `max_bytes` have been read.
pub fn fetch_sha256(url: &str, source: &dyn ByteSource, max_bytes: u64) -> Result<String, Error> {
    stream_sha256(url, source, None, max_bytes)
}

/// The shared download-and-hash loop. `dest` present tees the bytes to
/// that file and removes the partial on a cap abort.
fn stream_sha256(
    url: &str,
    source: &dyn ByteSource,
    dest: Option<&Path>,
    max_bytes: u64,
) -> Result<String, Error> {
    let mut reader = source.open(url)?;
    let mut file = match dest {
        Some(dest) => Some(std::fs::File::create(dest).map_err(|source| Error::Write {
            path: dest.to_path_buf(),
            source,
        })?),
        None => None,
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; READ_CHUNK];
    let mut total: u64 = 0;
    while let n @ 1.. = reader.read(&mut buf).map_err(|source| Error::Http {
        url: url.to_string(),
        source: Box::new(source),
    })? {
        total += n as u64;
        if total > max_bytes {
            if let Some(dest) = dest {
                let _ = std::fs::remove_file(dest);
            }
            return Err(Error::BadResponse {
                url: url.to_string(),
                message: format!("artifact exceeds {max_bytes} byte cap"),
            });
        }
        if let (Some(file), Some(dest)) = (file.as_mut(), dest) {
            file.write_all(&buf[..n]).map_err(|source| Error::Write {
                path: dest.to_path_buf(),
                source,
            })?;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Download `url` through `source` into `dest`, returning the
/// lowercase-hex sha256 of its bytes -- the tee the rust_plan lane needs
/// (it must both keep the archive to unpack AND record its exact digest
/// as the root's `[[source]] sha256`). Aborts, and removes the partial
/// file, once more than `max_bytes` have been read.
pub fn fetch_to_file(
    url: &str,
    source: &dyn ByteSource,
    dest: &Path,
    max_bytes: u64,
) -> Result<String, Error> {
    stream_sha256(url, source, Some(dest), max_bytes)
}

/// Unpack `archive` into `dest` by shelling system `tar`, which
/// auto-detects gz/xz/bz2/zst (and the gzip `.crate` shape) uniformly --
/// no compression crate to add or keep reproducible. `dest` is created if
/// absent.
pub fn unpack_archive(archive: &Path, dest: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dest).map_err(|source| Error::Write {
        path: dest.to_path_buf(),
        source,
    })?;
    let out = Command::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| Error::Unpack {
            path: archive.to_path_buf(),
            message: format!("spawn tar: {e}"),
        })?;
    if !out.status.success() {
        return Err(Error::Unpack {
            path: archive.to_path_buf(),
            message: format!(
                "tar exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}

/// The crate root inside an unpacked release tree: `dir` itself when it
/// holds a `Cargo.toml`, else the sole immediate subdirectory that does
/// (release tarballs ship a single top-level dir). `None` when no
/// `Cargo.toml` is found -- the caller skips-and-flags such a release
/// (rust_plan needs a real manifest).
pub fn find_cargo_root(dir: &Path) -> Option<PathBuf> {
    if dir.join("Cargo.toml").is_file() {
        return Some(dir.to_path_buf());
    }
    let mut candidate = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.join("Cargo.toml").is_file() {
            if candidate.is_some() {
                // More than one manifest-bearing subdir: ambiguous, bail.
                return None;
            }
            candidate = Some(p);
        }
    }
    candidate
}

/// Pick the workspace member of an unpacked release to plan.
///
/// designer's planner needs a manifest with a `[package]`; a virtual
/// workspace root has none, and the lock is one per workspace, so naming a
/// member is how the caller chooses what gets planned. `member` is the
/// curated override; absent one, match the recipe name against each
/// member's package name (`-` and `_` fold together, as cargo and our
/// recipe names disagree: `rsvg_convert` vs `rsvg-convert`). Falling back
/// to `root` keeps every single-package tarball working untouched.
pub fn select_cargo_member(
    root: &Path,
    recipe: &str,
    member: Option<&str>,
) -> Result<PathBuf, Error> {
    if let Some(m) = member {
        let dir = root.join(m);
        if !dir.join("Cargo.toml").is_file() {
            return Err(Error::Unpack {
                path: dir,
                message: format!("rust_member {m:?} has no Cargo.toml in this release"),
            });
        }
        return Ok(dir);
    }
    if manifest_package_name(&root.join("Cargo.toml")).is_some() {
        return Ok(root.to_path_buf());
    }
    let want = fold_name(recipe);
    let mut found = None;
    let mut entries: Vec<PathBuf> = std::fs::read_dir(root)
        .map_err(|source| Error::Read {
            path: root.to_path_buf(),
            source,
        })?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for dir in entries {
        let Some(pkg) = manifest_package_name(&dir.join("Cargo.toml")) else {
            continue;
        };
        if fold_name(&pkg) == want {
            found = Some(dir);
            break;
        }
    }
    found.ok_or_else(|| Error::Unpack {
        path: root.to_path_buf(),
        message: format!(
            "no workspace member packages {recipe:?} (virtual workspace root); \
             set one with `assign --recipe {recipe} --rust-member <dir>`"
        ),
    })
}

/// `[package] name` of a manifest, or `None` when the file is absent or
/// declares no package (a virtual workspace root).
fn manifest_package_name(manifest: &Path) -> Option<String> {
    let text = std::fs::read_to_string(manifest).ok()?;
    let doc: toml::Value = text.parse().ok()?;
    doc.get("package")?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

fn fold_name(s: &str) -> String {
    s.replace('_', "-").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn default_max_artifact_bytes_is_4_gib() {
        // Pins the 4 * 1024 * 1024 * 1024 product; any `* -> +` shrinks
        // the cap drastically.
        assert_eq!(DEFAULT_MAX_ARTIFACT_BYTES, 4_294_967_296);
    }

    #[test]
    fn a_download_gets_half_an_hour_in_64_kib_reads() {
        assert_eq!(ARTIFACT_TIMEOUT, std::time::Duration::from_secs(1800));
        assert_eq!(READ_CHUNK, 65_536);
    }

    #[test]
    fn the_real_byte_source_maps_status_and_transport_failures() {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for resp in [
                &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"[..],
                &b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..],
            ] {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf);
                conn.write_all(resp).unwrap();
            }
        });
        let src = UreqByteSource::default();
        let url = format!("http://{addr}/a.tar.gz");
        assert_eq!(
            fetch_sha256(&url, &src, 1024).unwrap(),
            format!("{:x}", Sha256::digest(b"abc"))
        );
        let err = fetch_sha256(&url, &src, 1024).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 404, .. }), "{err:?}");
        server.join().unwrap();
        let err = fetch_sha256(&url, &src, 1024).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
    }

    #[test]
    fn find_cargo_root_gives_up_on_two_manifest_dirs() {
        let d = tempfile::tempdir().unwrap();
        for sub in ["a", "b"] {
            std::fs::create_dir_all(d.path().join(sub)).unwrap();
            std::fs::write(d.path().join(sub).join("Cargo.toml"), "").unwrap();
        }
        assert_eq!(find_cargo_root(d.path()), None);
    }

    #[test]
    fn a_dripping_download_hits_the_overall_timeout() {
        use std::time::{Duration, Instant};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
            for _ in 0..40 {
                if conn.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let src = UreqByteSource { agent: crate::fetcher::agent(Duration::from_millis(400)) };
        let start = Instant::now();
        let r = fetch_sha256(&format!("http://{addr}/a.tar.gz"), &src, DEFAULT_MAX_ARTIFACT_BYTES);
        assert!(r.is_err(), "{r:?}");
        assert!(start.elapsed() < Duration::from_millis(1500));
        server.join().unwrap();
    }

    struct MemSource(Vec<u8>);

    impl ByteSource for MemSource {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            Ok(Box::new(io::Cursor::new(self.0.clone())))
        }
    }

    struct FailingOpen;

    impl ByteSource for FailingOpen {
        fn open(&self, url: &str) -> Result<Box<dyn Read>, Error> {
            Err(Error::HttpStatus {
                url: url.to_string(),
                status: 404,
            })
        }
    }

    struct FailingRead;

    impl ByteSource for FailingRead {
        fn open(&self, _url: &str) -> Result<Box<dyn Read>, Error> {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("connection reset"))
                }
            }
            Ok(Box::new(Broken))
        }
    }

    #[test]
    fn hashes_known_bytes() {
        let s = MemSource(b"hello world".to_vec());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn hashes_empty_body() {
        let s = MemSource(Vec::new());
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hashes_bodies_larger_than_one_read_buffer() {
        let body = vec![0xabu8; 200 * 1024];
        let expected = format!("{:x}", Sha256::digest(&body));
        let s = MemSource(body);
        assert_eq!(
            fetch_sha256("u", &s, DEFAULT_MAX_ARTIFACT_BYTES).unwrap(),
            expected
        );
    }

    #[test]
    fn enforces_byte_cap() {
        let s = MemSource(vec![0u8; 1000]);
        let err = fetch_sha256("u", &s, 999).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("999 byte cap"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn body_exactly_at_cap_passes() {
        let s = MemSource(vec![0u8; 1000]);
        fetch_sha256("u", &s, 1000).unwrap();
    }

    #[test]
    fn surfaces_open_failure() {
        let err = fetch_sha256("u", &FailingOpen, 10).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn surfaces_mid_stream_read_failure() {
        let err = fetch_sha256("u", &FailingRead, 10).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
    }

    #[test]
    fn fetch_to_file_writes_bytes_and_returns_matching_sha() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let s = MemSource(b"hello world".to_vec());
        let sha = fetch_to_file("u", &s, &dest, DEFAULT_MAX_ARTIFACT_BYTES).unwrap();
        assert_eq!(
            sha,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello world");
    }

    #[test]
    fn fetch_to_file_caps_and_removes_the_partial() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let s = MemSource(vec![0u8; 1000]);
        let err = fetch_to_file("u", &s, &dest, 999).unwrap_err();
        assert!(matches!(err, Error::BadResponse { .. }), "{err:?}");
        assert!(!dest.exists(), "partial download must be removed");
    }

    /// librsvg 2.58.94's real shape: a virtual workspace root plus members
    /// whose directory names do not match their package names. Planning the
    /// root is what left the three rsvg rows dead.
    fn librsvg_tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        for (dir, pkg) in [
            ("rsvg", "librsvg"),
            ("gdk-pixbuf-loader", "pixbufloader-svg"),
            ("rsvg_convert", "rsvg_convert"),
        ] {
            let m = d.path().join(dir);
            std::fs::create_dir_all(&m).unwrap();
            let manifest = format!("[package]\nname = \"{pkg}\"\n");
            std::fs::write(m.join("Cargo.toml"), manifest).unwrap();
        }
        d
    }

    #[test]
    fn member_is_derived_from_the_recipe_name() {
        let d = librsvg_tree();
        let got = select_cargo_member(d.path(), "librsvg", None).unwrap();
        assert_eq!(got, d.path().join("rsvg"));
    }

    #[test]
    fn member_derivation_folds_underscores_against_the_recipe_name() {
        // Recipe `rsvg-convert`, cargo package `rsvg_convert`.
        let d = librsvg_tree();
        let got = select_cargo_member(d.path(), "rsvg-convert", None).unwrap();
        assert_eq!(got, d.path().join("rsvg_convert"));
    }

    #[test]
    fn an_underivable_member_says_how_to_set_it() {
        // Recipe `librsvg-pixbuf-loader` packages `pixbufloader-svg`:
        // nothing links the two, so the curator has to say.
        let d = librsvg_tree();
        let err = select_cargo_member(d.path(), "librsvg-pixbuf-loader", None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("virtual workspace root"), "{msg}");
        assert!(msg.contains("--rust-member"), "{msg}");
    }

    #[test]
    fn an_explicit_member_overrides_derivation() {
        let d = librsvg_tree();
        let m = Some("gdk-pixbuf-loader");
        let got = select_cargo_member(d.path(), "librsvg-pixbuf-loader", m).unwrap();
        assert_eq!(got, d.path().join("gdk-pixbuf-loader"));
    }

    #[test]
    fn an_explicit_member_that_is_not_there_is_an_error() {
        let d = librsvg_tree();
        let err = select_cargo_member(d.path(), "librsvg", Some("nope")).unwrap_err();
        assert!(err.to_string().contains("no Cargo.toml"), "{err}");
    }

    #[test]
    fn a_single_package_tarball_still_plans_its_root() {
        // cbindgen and every other non-workspace crate: unchanged.
        let d = tempfile::tempdir().unwrap();
        let manifest = "[package]\nname = \"cbindgen\"\n";
        std::fs::write(d.path().join("Cargo.toml"), manifest).unwrap();
        let pick = |recipe| select_cargo_member(d.path(), recipe, None).unwrap();
        assert_eq!(pick("cbindgen"), d.path());
        // Even when the recipe name disagrees with the package name: a root
        // package is unambiguous, so there is nothing to choose between.
        assert_eq!(pick("whatever"), d.path());
    }

    #[test]
    fn find_cargo_root_handles_flat_and_single_subdir_layouts() {
        // Flat: Cargo.toml directly in dir.
        let flat = tempfile::tempdir().unwrap();
        std::fs::write(flat.path().join("Cargo.toml"), "x").unwrap();
        assert_eq!(find_cargo_root(flat.path()), Some(flat.path().to_path_buf()));

        // Single top-level dir (the usual release tarball shape).
        let nested = tempfile::tempdir().unwrap();
        let inner = nested.path().join("app-1.0");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("Cargo.toml"), "x").unwrap();
        assert_eq!(find_cargo_root(nested.path()), Some(inner));

        // No manifest anywhere.
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(find_cargo_root(empty.path()), None);
    }

    #[test]
    fn unpack_archive_extracts_a_tarball() {
        // Build a small tarball with the system tar, then unpack it.
        let src = tempfile::tempdir().unwrap();
        let inner = src.path().join("app-1.0");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(inner.join("Cargo.toml"), "[package]\nname=\"app\"\n").unwrap();
        std::fs::write(inner.join("Cargo.lock"), "# lock\n").unwrap();
        let tarball = src.path().join("app.tar.gz");
        let status = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tarball)
            .arg("-C")
            .arg(src.path())
            .arg("app-1.0")
            .status()
            .unwrap();
        assert!(status.success());

        let dest = tempfile::tempdir().unwrap();
        unpack_archive(&tarball, dest.path()).unwrap();
        let root = find_cargo_root(dest.path()).unwrap();
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("Cargo.lock").is_file());
    }

    #[test]
    fn unpack_archive_reports_a_bad_tarball() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("not-a-tar.bin");
        std::fs::write(&bogus, b"definitely not a tar archive").unwrap();
        let dest = dir.path().join("out");
        let err = unpack_archive(&bogus, &dest).unwrap_err();
        assert!(matches!(err, Error::Unpack { .. }), "{err:?}");
    }

    #[test]
    fn unpack_archive_refuses_members_that_escape_dest() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let victim = dir.path().join("victim");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, src.join("a")).unwrap();
        std::fs::write(src.join("x"), "1").unwrap();
        std::fs::write(src.join("y"), "2").unwrap();
        let evil = dir.path().join("evil.tar");
        let tar = |extra: &[&str]| {
            let st = Command::new("tar").current_dir(&src).args(extra).arg("-f").arg(&evil).status().unwrap();
            assert!(st.success(), "{extra:?}");
        };
        tar(&["-c", "a"]);
        tar(&["-r", "--transform", "s,^x$,a/pwned,", "x"]);
        tar(&["-r", "--transform", "s,^y$,../dotdot,", "y"]);
        let dest = dir.path().join("out");
        let err = unpack_archive(&evil, &dest).unwrap_err();
        assert!(matches!(err, Error::Unpack { .. }), "{err:?}");
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 0);
        assert!(!dir.path().join("dotdot").exists());
    }
}
