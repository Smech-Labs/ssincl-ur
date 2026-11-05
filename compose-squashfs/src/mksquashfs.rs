use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use crate::{Compression, Error, IMAGE_EPOCH_SECS, MIN_MKSQUASHFS, SquashfsOptions};

/// The full mksquashfs argument vector. Pure, so every determinism flag is
/// asserted by a test rather than trusted to survive an edit.
pub(crate) fn args(staging: &Path, output: &Path, opts: &SquashfsOptions) -> Vec<OsString> {
    let epoch = IMAGE_EPOCH_SECS.to_string();
    let mut v: Vec<OsString> = vec![staging.into(), output.into()];
    v.extend(
        [
            "-noappend",
            "-reproducible",
            "-quiet",
            "-no-progress",
            "-mkfs-time",
            &epoch,
            "-all-time",
            &epoch,
            "-root-mode",
            "0755",
            "-root-uid",
            "0",
            "-root-gid",
            "0",
            "-no-xattrs",
            "-comp",
            opts.compression.name(),
        ]
        .map(OsString::from),
    );
    if let Some(level) = opts.compression.level() {
        v.push("-Xcompression-level".into());
        v.push(level.to_string().into());
    }
    v.push("-b".into());
    v.push(opts.block_size.to_string().into());
    v
}

/// `(major, minor)` from `mksquashfs -version` output, whose first line is
/// `mksquashfs version 4.7.5 (2026/03/01)`.
pub(crate) fn parse_version(out: &str) -> Option<(u32, u32)> {
    let line = out.lines().next()?;
    let mut words = line.split_whitespace();
    words.find(|w| *w == "version")?;
    let mut nums = words.next()?.split('.');
    let major = nums.next()?.parse().ok()?;
    let minor = nums
        .next()?
        .trim_end_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()?;
    Some((major, minor))
}

/// Refuse a mksquashfs older than [`MIN_MKSQUASHFS`]: it would fail on an
/// unknown option with a usage dump that does not name the version needed.
pub(crate) fn check_version(program: &Path) -> Result<(), Error> {
    let out = Command::new(program)
        .arg("-version")
        .output()
        .map_err(|e| spawn_err(program, e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    match parse_version(&text) {
        Some(v) if v >= MIN_MKSQUASHFS => Ok(()),
        _ => Err(Error::MksquashfsTooOld {
            found: text.lines().next().unwrap_or("").trim().to_string(),
        }),
    }
}

pub(crate) fn build_with(
    program: &Path,
    staging: &Path,
    output: &Path,
    opts: &SquashfsOptions,
) -> Result<u64, Error> {
    opts.validate()?;
    check_version(program)?;
    match std::fs::symlink_metadata(output) {
        Ok(m) if m.is_dir() => {
            return Err(Error::io(
                output,
                std::io::Error::other("output is a directory"),
            ));
        }
        Ok(_) => std::fs::remove_file(output).map_err(|e| Error::io(output, e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(output, e)),
    }
    let out = Command::new(program)
        .args(args(staging, output, opts))
        .output()
        .map_err(|e| spawn_err(program, e))?;
    if !out.status.success() {
        return Err(Error::Mksquashfs {
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(std::fs::metadata(output)
        .map_err(|e| Error::io(output, e))?
        .len())
}

fn spawn_err(tool: &Path, e: std::io::Error) -> Error {
    if compose_core::spawn_missing(&e) {
        Error::MksquashfsMissing
    } else {
        Error::Spawn {
            tool: tool.to_path_buf(),
            source: e,
        }
    }
}

impl Compression {
    fn name(&self) -> &'static str {
        match self {
            Compression::Gzip { .. } => "gzip",
            Compression::Xz => "xz",
            Compression::Zstd { .. } => "zstd",
            Compression::Lz4 => "lz4",
            Compression::Lzo { .. } => "lzo",
        }
    }

    fn level(&self) -> Option<u8> {
        match *self {
            Compression::Gzip { level }
            | Compression::Zstd { level }
            | Compression::Lzo { level } => level,
            Compression::Xz | Compression::Lz4 => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn argv(c: Compression) -> Vec<String> {
        let opts = SquashfsOptions {
            compression: c,
            block_size: 65536,
        };
        args(Path::new("/s"), Path::new("/o.squashfs"), &opts)
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect()
    }

    fn expected(comp: &str, level: Option<&str>) -> Vec<String> {
        let mut v: Vec<&str> = vec![
            "/s",
            "/o.squashfs",
            "-noappend",
            "-reproducible",
            "-quiet",
            "-no-progress",
            "-mkfs-time",
            "1",
            "-all-time",
            "1",
            "-root-mode",
            "0755",
            "-root-uid",
            "0",
            "-root-gid",
            "0",
            "-no-xattrs",
            "-comp",
            comp,
        ];
        if let Some(l) = level {
            v.extend(["-Xcompression-level", l]);
        }
        v.extend(["-b", "65536"]);
        v.into_iter().map(String::from).collect()
    }

    #[test]
    fn the_argument_vector_for_every_compression_is_exact() {
        let cases = [
            (Compression::Gzip { level: None }, "gzip", None),
            (Compression::Gzip { level: Some(9) }, "gzip", Some("9")),
            (Compression::Xz, "xz", None),
            (Compression::Zstd { level: None }, "zstd", None),
            (Compression::Zstd { level: Some(19) }, "zstd", Some("19")),
            (Compression::Lz4, "lz4", None),
            (Compression::Lzo { level: None }, "lzo", None),
            (Compression::Lzo { level: Some(1) }, "lzo", Some("1")),
        ];
        for (c, name, level) in cases {
            assert_eq!(argv(c), expected(name, level), "{c:?}");
        }
    }

    #[test]
    fn the_epoch_in_the_arguments_is_the_image_epoch() {
        let a = argv(Compression::Xz);
        let at = |flag: &str| &a[a.iter().position(|x| x == flag).unwrap() + 1];
        assert_eq!(at("-mkfs-time"), &IMAGE_EPOCH_SECS.to_string());
        assert_eq!(at("-all-time"), &IMAGE_EPOCH_SECS.to_string());
    }

    #[test]
    fn version_strings_parse_to_major_minor() {
        assert_eq!(
            parse_version("mksquashfs version 4.5 (2021/07/22)\ncopyright"),
            Some((4, 5))
        );
        assert_eq!(
            parse_version("mksquashfs version 4.6 (2023/03/25)\n"),
            Some((4, 6))
        );
        assert_eq!(
            parse_version("mksquashfs version 4.7.5 (2026/03/01)\n"),
            Some((4, 7))
        );
        assert_eq!(
            parse_version("mksquashfs version 4.6.1-git (2023/04/01)"),
            Some((4, 6))
        );
        assert_eq!(
            parse_version("mksquashfs version 4.10 (2030/01/01)"),
            Some((4, 10))
        );
        assert_eq!(parse_version(""), None);
        assert_eq!(parse_version("garbage"), None);
        assert_eq!(parse_version("mksquashfs version"), None);
        assert_eq!(parse_version("mksquashfs version x.y"), None);
        assert_eq!(parse_version("mksquashfs version 4"), None);
        assert_eq!(parse_version("copyright\nmksquashfs version 4.6"), None);
    }

    #[test]
    fn the_version_floor_is_four_six() {
        assert!((4, 5) < MIN_MKSQUASHFS);
        assert!((4, 6) >= MIN_MKSQUASHFS);
        assert!((5, 0) >= MIN_MKSQUASHFS);
    }

    /// A shell script standing in for mksquashfs.
    /// Installed by a child process: a write fd held in this one leaks into
    /// any test thread's fork, and exec then fails with ETXTBSY.
    fn fake(dir: &Path, body: &str) -> PathBuf {
        let src = dir.join("mksquashfs.src");
        std::fs::write(&src, format!("#!/bin/sh\n{body}\n")).unwrap();
        let p = dir.join("mksquashfs");
        let st = std::process::Command::new("install")
            .arg("-m755")
            .arg(&src)
            .arg(&p)
            .status()
            .unwrap();
        assert!(st.success());
        p
    }

    fn reporting(version: &str, then: &str) -> String {
        format!(
            "if [ \"$1\" = -version ]; then echo 'mksquashfs version {version} (2026/03/01)'; exit 0; fi\n{then}"
        )
    }

    #[test]
    fn a_missing_binary_is_mksquashfs_missing() {
        let t = tempfile::tempdir().unwrap();
        let r = build_with(
            Path::new("/nonexistent/mksquashfs"),
            t.path(),
            &t.path().join("o"),
            &SquashfsOptions::default(),
        );
        assert!(matches!(r, Err(Error::MksquashfsMissing)), "{r:?}");
    }

    #[test]
    fn an_unexecutable_binary_is_a_spawn_error_naming_it() {
        let t = tempfile::tempdir().unwrap();
        let p = fake(t.path(), "exit 0");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        match build_with(
            &p,
            t.path(),
            &t.path().join("o"),
            &SquashfsOptions::default(),
        ) {
            Err(Error::Spawn { tool, .. }) => assert_eq!(tool, p),
            other => panic!("expected Spawn, got {other:?}"),
        }
    }

    #[test]
    fn a_4_5_mksquashfs_is_refused_before_it_runs() {
        let t = tempfile::tempdir().unwrap();
        let ran = t.path().join("ran");
        let p = fake(
            t.path(),
            &reporting("4.5", &format!("touch {}", ran.display())),
        );
        match build_with(
            &p,
            t.path(),
            &t.path().join("o"),
            &SquashfsOptions::default(),
        ) {
            Err(Error::MksquashfsTooOld { found }) => assert!(found.contains("4.5"), "{found}"),
            other => panic!("expected MksquashfsTooOld, got {other:?}"),
        }
        assert!(!ran.exists());
    }

    #[test]
    fn unparseable_version_output_is_too_old_and_quotes_it() {
        let t = tempfile::tempdir().unwrap();
        let p = fake(t.path(), "echo 'usage: frobnicate'");
        match build_with(
            &p,
            t.path(),
            &t.path().join("o"),
            &SquashfsOptions::default(),
        ) {
            Err(Error::MksquashfsTooOld { found }) => assert_eq!(found, "usage: frobnicate"),
            other => panic!("expected MksquashfsTooOld, got {other:?}"),
        }
    }

    #[test]
    fn a_failing_mksquashfs_carries_its_exit_code_and_stderr() {
        let t = tempfile::tempdir().unwrap();
        let p = fake(
            t.path(),
            &reporting("4.7.5", "echo 'FATAL ERROR: no space' >&2; exit 3"),
        );
        match build_with(
            &p,
            t.path(),
            &t.path().join("o"),
            &SquashfsOptions::default(),
        ) {
            Err(Error::Mksquashfs { code, stderr }) => {
                assert_eq!(code, 3);
                assert_eq!(stderr, "FATAL ERROR: no space");
            }
            other => panic!("expected Mksquashfs, got {other:?}"),
        }
    }

    #[test]
    fn an_output_that_is_a_directory_is_an_io_error_naming_it() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("o.squashfs");
        std::fs::create_dir(&out).unwrap();
        let p = fake(t.path(), &reporting("4.7.5", "exit 0"));
        match build_with(&p, t.path(), &out, &SquashfsOptions::default()) {
            Err(Error::Io { path, source }) => {
                assert_eq!(path, out);
                assert_eq!(source.to_string(), "output is a directory");
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(out.is_dir(), "a directory output must be left alone");
    }

    #[test]
    fn an_output_that_cannot_be_examined_is_refused_before_mksquashfs_runs() {
        let t = tempfile::tempdir().unwrap();
        let not_a_dir = t.path().join("file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let out = not_a_dir.join("o.squashfs");
        let ran = t.path().join("ran");
        let p = fake(
            t.path(),
            &reporting("4.7.5", &format!("touch {}", ran.display())),
        );
        match build_with(&p, t.path(), &out, &SquashfsOptions::default()) {
            Err(Error::Io { path, source }) => {
                assert_eq!(path, out);
                assert_eq!(source.kind(), std::io::ErrorKind::NotADirectory);
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            !ran.exists(),
            "mksquashfs ran against an output it could not examine"
        );
    }

    #[test]
    fn a_stale_output_is_removed_before_mksquashfs_runs() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("o.squashfs");
        std::fs::write(&out, b"stale").unwrap();
        let seen = t.path().join("seen");
        let body = format!(
            "if [ -e {o} ]; then echo present > {s}; else echo absent > {s}; fi; printf new > {o}",
            o = out.display(),
            s = seen.display()
        );
        let p = fake(t.path(), &reporting("4.7.5", &body));
        let size = build_with(&p, t.path(), &out, &SquashfsOptions::default()).unwrap();
        assert_eq!(std::fs::read_to_string(&seen).unwrap().trim(), "absent");
        assert_eq!(size, 3);
    }

    #[test]
    fn invalid_options_are_refused_before_mksquashfs_is_looked_for() {
        let t = tempfile::tempdir().unwrap();
        let opts = SquashfsOptions {
            block_size: 3,
            ..SquashfsOptions::default()
        };
        let r = build_with(
            Path::new("/nonexistent/mksquashfs"),
            t.path(),
            &t.path().join("o"),
            &opts,
        );
        assert!(matches!(r, Err(Error::InvalidOption(_))), "{r:?}");
    }

    #[test]
    fn an_output_that_vanishes_after_a_zero_exit_is_an_io_error() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("o.squashfs");
        let p = fake(t.path(), &reporting("4.7.5", "exit 0"));
        match build_with(&p, t.path(), &out, &SquashfsOptions::default()) {
            Err(Error::Io { path, .. }) => assert_eq!(path, out),
            other => panic!("expected Io, got {other:?}"),
        }
    }
}
