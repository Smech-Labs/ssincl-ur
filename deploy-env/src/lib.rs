//! deploy-env -- one shared answer to "where is the data tree?".
//!
//! The systemd units read `~/.config/urlinux/deploy.env` via
//! `EnvironmentFile=`; CLI binaries link this crate so an omitted
//! `<data-dir>` argument resolves the same way. Precedence: explicit
//! argument, then the `URLINUX_DATA_ROOT` process environment
//! variable, then the deploy.env file.
//!
//! The parser covers the subset of systemd's EnvironmentFile syntax
//! that `make install-units` writes: `KEY=VALUE` lines, blank lines,
//! `#`/`;` comments, optional matching surrounding quotes. No line
//! continuations, no escapes. A non-conforming line is a hard error,
//! never silently skipped -- a typo in deploy.env must not degrade
//! into "missing <data-dir>".

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub const DATA_ROOT_VAR: &str = "URLINUX_DATA_ROOT";
pub const DEPLOY_ENV_SUBPATH: &str = ".config/urlinux/deploy.env";

/// Out-of-band sink for timing/performance lines. When set to a file path,
/// `perf_log` appends there; when unset (the default), perf lines are
/// dropped so the journal and build logs carry operational errors only.
pub const PERF_LOG_VAR: &str = "URLINUX_PERF_LOG";

/// Append a timing/performance line to the file named by `URLINUX_PERF_LOG`.
///
/// Unset (default) -> the line is dropped: timing never reaches stderr/the
/// journal, leaving it for actual errors. Set to a path -> the line is
/// appended, prefixed with UNIX-epoch milliseconds for correlation. `line`
/// has no trailing newline. Any I/O failure is swallowed -- perf logging is
/// best-effort and must never perturb a daemon or a build.
pub fn perf_log(line: &str) {
    let Some(path) = std::env::var_os(PERF_LOG_VAR) else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{ms} {line}");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Explicit,
    EnvVar,
    DeployEnv(PathBuf),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Explicit => write!(f, "explicit argument"),
            Source::EnvVar => write!(f, "{DATA_ROOT_VAR} environment variable"),
            Source::DeployEnv(p) => write!(f, "{}", p.display()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub path: PathBuf,
    pub source: Source,
}

impl Resolved {
    fn suffixed(self, suffix: &str) -> Resolved {
        if suffix.is_empty() {
            self
        } else {
            Resolved {
                path: self.path.join(suffix),
                source: self.source,
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io { path: PathBuf, err: io::Error },
    Parse { path: PathBuf, line: usize, text: String },
    Unresolved,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, err } => write!(f, "read {}: {err}", path.display()),
            Error::Parse { path, line, text } => write!(
                f,
                "{}:{line}: not a KEY=VALUE line: {text:?}",
                path.display()
            ),
            Error::Unresolved => write!(
                f,
                "no data dir: pass <data-dir>, set {DATA_ROOT_VAR}, \
                 or install ~/{DEPLOY_ENV_SUBPATH} (make install-units writes it)"
            ),
        }
    }
}

impl std::error::Error for Error {}

fn unquote(v: &str) -> &str {
    let b = v.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn parse(text: &str) -> Result<BTreeMap<String, String>, (usize, String)> {
    let mut map = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err((i + 1, raw.to_string()));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err((i + 1, raw.to_string()));
        }
        map.insert(key.to_string(), unquote(value.trim()).to_string());
    }
    Ok(map)
}

pub fn read_env_file(path: &Path) -> Result<BTreeMap<String, String>, Error> {
    let text = std::fs::read_to_string(path).map_err(|err| Error::Io {
        path: path.to_path_buf(),
        err,
    })?;
    parse(&text).map_err(|(line, text)| Error::Parse {
        path: path.to_path_buf(),
        line,
        text,
    })
}

pub fn deploy_env_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| Path::new(&h).join(DEPLOY_ENV_SUBPATH))
}

fn data_root_from(
    env_value: Option<String>,
    file: Option<&Path>,
) -> Result<Option<Resolved>, Error> {
    if let Some(v) = env_value {
        if !v.is_empty() {
            return Ok(Some(Resolved {
                path: PathBuf::from(v),
                source: Source::EnvVar,
            }));
        }
    }
    if let Some(path) = file {
        if path.exists() {
            if let Some(v) = read_env_file(path)?.get(DATA_ROOT_VAR) {
                if !v.is_empty() {
                    return Ok(Some(Resolved {
                        path: PathBuf::from(v),
                        source: Source::DeployEnv(path.to_path_buf()),
                    }));
                }
            }
        }
    }
    Ok(None)
}

pub fn data_root() -> Result<Option<Resolved>, Error> {
    data_root_from(
        std::env::var(DATA_ROOT_VAR).ok(),
        deploy_env_path().as_deref(),
    )
}

/// The one call sites use: explicit argument wins; otherwise the
/// resolved data root with `suffix` appended (`""` for the root
/// itself, `"designer"` for `<root>/designer`, ...). `Unresolved`
/// when nothing answers.
pub fn resolve_data_dir(explicit: Option<PathBuf>, suffix: &str) -> Result<Resolved, Error> {
    if let Some(path) = explicit {
        return Ok(Resolved {
            path,
            source: Source::Explicit,
        });
    }
    match data_root()? {
        Some(root) => Ok(root.suffixed(suffix)),
        None => Err(Error::Unresolved),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn write_file(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(text.as_bytes()).unwrap();
        p
    }

    #[test]
    fn parse_basic_and_comments() {
        let m = parse("# c\n; also c\n\nA=1\n  B = two \n").unwrap();
        assert_eq!(m.get("A").unwrap(), "1");
        assert_eq!(m.get("B").unwrap(), "two");
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn parse_quotes_stripped_when_matching() {
        let m = parse("A=\"/data\"\nB='/x'\nC=\"half\nD='a\"\n").unwrap();
        assert_eq!(m.get("A").unwrap(), "/data");
        assert_eq!(m.get("B").unwrap(), "/x");
        assert_eq!(m.get("C").unwrap(), "\"half");
        assert_eq!(m.get("D").unwrap(), "'a\"");
    }

    #[test]
    fn parse_later_key_overrides() {
        let m = parse("A=1\nA=2\n").unwrap();
        assert_eq!(m.get("A").unwrap(), "2");
    }

    #[test]
    fn parse_rejects_no_equals_with_line_number() {
        assert_eq!(parse("A=1\nbogus\n").unwrap_err().0, 2);
    }

    #[test]
    fn parse_rejects_empty_key() {
        assert_eq!(parse("=v\n").unwrap_err().0, 1);
    }

    #[test]
    fn read_env_file_missing_is_io_error() {
        let e = read_env_file(Path::new("/nonexistent/deploy.env")).unwrap_err();
        assert!(matches!(e, Error::Io { .. }), "{e}");
    }

    #[test]
    fn read_env_file_malformed_names_path_and_line() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "deploy.env", "URLINUX_DATA_ROOT\n");
        let e = read_env_file(&p).unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("deploy.env:1"), "{msg}");
    }

    #[test]
    fn env_var_wins_over_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "deploy.env", "URLINUX_DATA_ROOT=/from-file\n");
        let r = data_root_from(Some("/from-env".into()), Some(&p))
            .unwrap()
            .unwrap();
        assert_eq!(r.path, Path::new("/from-env"));
        assert_eq!(r.source, Source::EnvVar);
    }

    #[test]
    fn empty_env_var_falls_through_to_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "deploy.env", "URLINUX_DATA_ROOT=/from-file\n");
        let r = data_root_from(Some(String::new()), Some(&p)).unwrap().unwrap();
        assert_eq!(r.path, Path::new("/from-file"));
        assert_eq!(r.source, Source::DeployEnv(p));
    }

    #[test]
    fn absent_file_and_env_resolve_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("deploy.env");
        assert!(data_root_from(None, Some(&p)).unwrap().is_none());
        assert!(data_root_from(None, None).unwrap().is_none());
    }

    #[test]
    fn file_without_key_or_empty_value_resolves_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "deploy.env", "OTHER=1\n");
        assert!(data_root_from(None, Some(&p)).unwrap().is_none());
        let p = write_file(tmp.path(), "deploy2.env", "URLINUX_DATA_ROOT=\n");
        assert!(data_root_from(None, Some(&p)).unwrap().is_none());
    }

    #[test]
    fn malformed_file_is_loud_not_none() {
        let tmp = tempfile::tempdir().unwrap();
        let p = write_file(tmp.path(), "deploy.env", "URLINUX_DATA_ROOT /data\n");
        assert!(data_root_from(None, Some(&p)).is_err());
    }

    #[test]
    fn explicit_wins_without_consulting_anything() {
        let r = resolve_data_dir(Some(PathBuf::from("/explicit")), "designer").unwrap();
        assert_eq!(r.path, Path::new("/explicit"));
        assert_eq!(r.source, Source::Explicit);
    }

    #[test]
    fn suffix_appends_to_root_only() {
        let root = Resolved {
            path: PathBuf::from("/data"),
            source: Source::EnvVar,
        };
        assert_eq!(
            root.clone().suffixed("designer").path,
            Path::new("/data/designer")
        );
        assert_eq!(root.suffixed("").path, Path::new("/data"));
    }

    #[test]
    fn unresolved_error_names_the_var_and_file() {
        let msg = format!("{}", Error::Unresolved);
        assert!(msg.contains(DATA_ROOT_VAR), "{msg}");
        assert!(msg.contains(DEPLOY_ENV_SUBPATH), "{msg}");
    }

    #[test]
    fn source_display_forms() {
        assert_eq!(format!("{}", Source::Explicit), "explicit argument");
        assert!(format!("{}", Source::EnvVar).contains(DATA_ROOT_VAR));
        assert_eq!(
            format!("{}", Source::DeployEnv(PathBuf::from("/h/d.env"))),
            "/h/d.env"
        );
    }

    // The two process-env entry points read real env vars, so they sit
    // apart from the pure-arg tests above. No other test in this crate
    // touches HOME or URLINUX_DATA_ROOT, so manipulating them here does
    // not race the rest of the suite.
    #[test]
    fn env_entry_points_read_the_process_environment() {
        unsafe {
            std::env::set_var("HOME", "/env-home");
            std::env::remove_var(DATA_ROOT_VAR);
        }
        assert_eq!(
            deploy_env_path(),
            Some(PathBuf::from("/env-home").join(DEPLOY_ENV_SUBPATH)),
            "deploy_env_path must join HOME with the subpath, not return None or an empty path"
        );

        unsafe {
            std::env::set_var(DATA_ROOT_VAR, "/from-real-env");
        }
        let r = data_root().unwrap().expect("env var set, must resolve");
        assert_eq!(r.path, Path::new("/from-real-env"));
        assert_eq!(r.source, Source::EnvVar);

        unsafe {
            std::env::remove_var(DATA_ROOT_VAR);
        }
    }

    // perf_log is the only reader/writer of PERF_LOG_VAR in the suite, so
    // toggling it here does not race the rest.
    #[test]
    fn perf_log_appends_only_when_var_set() {
        let path =
            std::env::temp_dir().join(format!("urlinux-perf-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);

        unsafe {
            std::env::remove_var(PERF_LOG_VAR);
        }
        perf_log("dropped while unset");
        assert!(!path.exists(), "unset PERF_LOG_VAR must drop the line");

        unsafe {
            std::env::set_var(PERF_LOG_VAR, "");
        }
        perf_log("dropped while empty");
        assert!(!path.exists(), "empty PERF_LOG_VAR must drop the line");

        unsafe {
            std::env::set_var(PERF_LOG_VAR, &path);
        }
        perf_log("first line");
        perf_log("second line");
        let body = std::fs::read_to_string(&path).expect("perf log must exist once set");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2, "both calls must append");
        assert!(
            lines[0].ends_with(" first line") && lines[1].ends_with(" second line"),
            "lines append in order with a numeric ms prefix: {body:?}"
        );
        assert!(
            lines[0].split(' ').next().unwrap().parse::<u128>().is_ok(),
            "each line is prefixed with epoch ms: {body:?}"
        );

        unsafe {
            std::env::remove_var(PERF_LOG_VAR);
        }
        let _ = std::fs::remove_file(&path);
    }
}
