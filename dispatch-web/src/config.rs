//! TOML config for `dispatch-web`.
//!
//! Per-host shape: the listen address (default `127.0.0.1:8081`)
//! and the dispatcher UDS path to proxy to (default
//! `/run/dispatch/api.sock`). Layout mode instead reads `listen` and
//! `allowed_hosts` from `dispatch.toml`'s `[web]` section.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,

    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,

    /// Path to a file containing a single PASETO v4 public Viewer-role
    /// token (whitespace-trimmed). When set, dispatch-web injects
    /// `Authorization: Bearer <token>` on every proxied request that
    /// lacks an explicit Authorization header. This is the v0
    /// trust-bridge: the browser carries no credentials, dispatch-web
    /// holds the read token. See
    /// docs/components/dispatch-web.md.
    #[serde(default)]
    pub viewer_token_path: Option<PathBuf>,

    /// Unix socket of the designer-api process. When set, the
    /// `/designer/v1/*` approval surface is proxied there with the
    /// operator's bearer token forwarded unchanged (no viewer-token
    /// injection -- designer decisions need a real per-user token).
    /// See docs/design/rbac.md.
    #[serde(default)]
    pub designer_api_socket: Option<PathBuf>,
    /// license-api Unix socket. When `Some`, `/license/v1/*` is proxied
    /// there with the operator's bearer token forwarded unchanged --
    /// same model as `designer_api_socket`. The license corpus is
    /// global, so the role gate is registry-agnostic.
    #[serde(default)]
    pub license_api_socket: Option<PathBuf>,
    /// cve-api Unix socket. When `Some`, `/cve/v1/*` is proxied there with
    /// the operator's bearer token forwarded unchanged -- same model as
    /// `license_api_socket`. The CVE journal is global, so the role gate is
    /// registry-agnostic.
    #[serde(default)]
    pub cve_api_socket: Option<PathBuf>,

    /// malware-api Unix socket. When `Some`, `/malware/v1/*` is proxied
    /// there with the caller's own token -- the fourth ingest
    /// criterion's review surface. `None` leaves the route unmounted.
    pub malware_api_socket: Option<PathBuf>,

    /// Extra `Host` names accepted beside localhost, this machine's
    /// hostname and IP literals; anything else is refused (DNS rebinding).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            socket_path: default_socket_path(),
            viewer_token_path: None,
            designer_api_socket: None,
            license_api_socket: None,
            cve_api_socket: None,
            malware_api_socket: None,
            allowed_hosts: Vec::new(),
        }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8081".parse().expect("default listen parses")
}

fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/dispatch/api.sock")
}

pub fn load_config(path: &Path) -> Result<Config, Error> {
    let bytes = fs::read_to_string(path).map_err(|source| Error::ConfigRead {
        path: path.to_path_buf(),
        source,
    })?;
    let config: Config = toml::from_str(&bytes).map_err(|source| Error::ConfigParse {
        path: path.to_path_buf(),
        source,
    })?;
    validate(&config)?;
    Ok(config)
}

/// The `[web]` section of the daemon's `dispatch.toml`; the rest of that
/// file is the daemon's and is ignored here.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSection {
    listen: Option<SocketAddr>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

#[derive(Deserialize)]
struct DispatchToml {
    #[serde(default)]
    web: WebSection,
}

/// Applies `dispatch.toml`'s `[web]` onto `config`. A missing file means the
/// defaults; anything unreadable or malformed is an error, so a typo cannot
/// fall back to loopback unnoticed.
pub(crate) fn apply_web_section(config: &mut Config, path: &Path) -> Result<(), Error> {
    let bytes = match fs::read_to_string(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(Error::ConfigRead {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let file: DispatchToml = toml::from_str(&bytes).map_err(|source| Error::ConfigParse {
        path: path.to_path_buf(),
        source,
    })?;
    if let Some(listen) = file.web.listen {
        config.listen = listen;
    }
    config.allowed_hosts.extend(file.web.allowed_hosts);
    Ok(())
}

fn validate(config: &Config) -> Result<(), Error> {
    if config.socket_path.as_os_str().is_empty() {
        return Err(Error::ConfigInvalid("socket_path must not be empty".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_dispatch_toml_is_an_error_and_a_missing_one_is_not() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Config::default();
        assert!(matches!(apply_web_section(&mut c, d.path()), Err(Error::ConfigRead { .. })));
        apply_web_section(&mut c, &d.path().join("absent.toml")).unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn defaults_round_trip() {
        let c = Config::default();
        let s = toml::to_string(&c).unwrap();
        let back: Config = toml::from_str(&s).unwrap();
        assert_eq!(c, back);
    }

    #[test]
    fn parses_minimal() {
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn parses_overrides() {
        let c: Config = toml::from_str(
            r#"
listen = "0.0.0.0:9000"
socket_path = "/tmp/api.sock"
"#,
        )
        .unwrap();
        assert_eq!(c.listen, "0.0.0.0:9000".parse::<SocketAddr>().unwrap());
        assert_eq!(c.socket_path, PathBuf::from("/tmp/api.sock"));
    }

    #[test]
    fn rejects_empty_socket_path() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            tmp.path(),
            "listen = \"127.0.0.1:8080\"\nsocket_path = \"\"\n",
        )
        .unwrap();
        let err = load_config(tmp.path()).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid(_)), "got {err:?}");
    }

    fn web_section(body: &str) -> Result<Config, Error> {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), body).unwrap();
        let mut c = Config::default();
        apply_web_section(&mut c, tmp.path())?;
        Ok(c)
    }

    #[test]
    fn web_section_widens_the_listener_and_ignores_the_daemons_keys() {
        let c = web_section(
            "max_parallel_builds = 4\n[gc]\nenabled = true\n\n\
             [web]\nlisten = \"0.0.0.0:8081\"\nallowed_hosts = [\"ur-build.lan\"]\n",
        )
        .unwrap();
        assert_eq!(c.listen, "0.0.0.0:8081".parse::<SocketAddr>().unwrap());
        assert_eq!(c.allowed_hosts, vec!["ur-build.lan".to_string()]);
    }

    #[test]
    fn no_web_section_or_no_file_keeps_loopback() {
        assert_eq!(web_section("[gc]\nenabled = true\n").unwrap(), Config::default());
        let mut c = Config::default();
        apply_web_section(&mut c, Path::new("/nonexistent/dispatch.toml")).unwrap();
        assert_eq!(c, Config::default());
        assert!(c.listen.ip().is_loopback());
    }

    #[test]
    fn a_web_typo_or_bad_address_is_refused() {
        let e = web_section("[web]\nlisten_addr = \"0.0.0.0:8081\"\n").unwrap_err();
        assert!(matches!(e, Error::ConfigParse { .. }), "got {e:?}");
        let e = web_section("[web]\nlisten = \"ur-build.lan:8081\"\n").unwrap_err();
        assert!(matches!(e, Error::ConfigParse { .. }), "got {e:?}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), "socket = \"/tmp/api.sock\"\n").unwrap();
        let err = load_config(tmp.path()).unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }), "got {err:?}");
        let err = toml::from_str::<Config>("cors_origin = \"https://example.com\"\n").unwrap_err();
        assert!(err.to_string().contains("cors_origin"), "{err}");
    }

    #[test]
    fn missing_file_is_read_error() {
        let err = load_config(Path::new("/nonexistent/dispatch-web.toml")).unwrap_err();
        assert!(matches!(err, Error::ConfigRead { .. }), "got {err:?}");
    }
}
