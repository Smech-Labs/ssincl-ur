//! Wire-agnostic operation layer shared by the MCP and HTTP adapters.
//!
//! Each tool parses its JSON arguments, calls into the focused
//! modules ([`convention`], [`probe`], [`keycache`]), and returns a
//! JSON value or a [`ToolError`]. Keeping this here means the MCP and
//! HTTP surfaces can never diverge in behaviour -- they only differ in
//! how the result is framed (JSON-RPC content vs HTTP status).

use std::path::PathBuf;

use serde_json::{Value, json};

use crate::config::Config;
use crate::convention::{self, Ecosystem};
use crate::error::Error;
use crate::keycache::{self, KeyStore, SigInput};
use crate::probe::{self, Fetcher};

/// The four tool names this service exposes, in catalog order.
pub const TOOL_NAMES: &[&str] = &["suggest_urls", "probe_url", "sig_inspect", "key_lookup"];

/// A tool failure mapped to a transport-appropriate status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolError {
    /// Caller's fault (missing/invalid argument). HTTP 400.
    BadRequest(String),
    /// A failure talking to an upstream mirror / keyserver. HTTP 502.
    Upstream(String),
    /// Internal failure (disk, serialization). HTTP 500.
    Internal(String),
}

impl ToolError {
    pub fn http_status(&self) -> u16 {
        match self {
            ToolError::BadRequest(_) => 400,
            ToolError::Upstream(_) => 502,
            ToolError::Internal(_) => 500,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            ToolError::BadRequest(m) | ToolError::Upstream(m) | ToolError::Internal(m) => m,
        }
    }
}

impl From<Error> for ToolError {
    fn from(e: Error) -> Self {
        match e {
            Error::Http(m) => ToolError::Upstream(m),
            Error::Pgp(m) => ToolError::Upstream(format!("openpgp: {m}")),
            other => ToolError::Internal(other.to_string()),
        }
    }
}

/// Everything a tool call needs: an HTTP fetcher plus the on-disk key
/// cache locations and tunables. Cheap to build per request.
pub struct Engine<'a> {
    pub fetcher: &'a dyn Fetcher,
    pub cache_dir: PathBuf,
    pub bootstrap_list: PathBuf,
    pub cfg: Config,
}

impl<'a> Engine<'a> {
    pub fn new(
        fetcher: &'a dyn Fetcher,
        cache_dir: impl Into<PathBuf>,
        bootstrap_list: impl Into<PathBuf>,
        cfg: Config,
    ) -> Self {
        Self {
            fetcher,
            cache_dir: cache_dir.into(),
            bootstrap_list: bootstrap_list.into(),
            cfg,
        }
    }

    /// Dispatch a tool by name. Unknown names are a bad request.
    pub fn dispatch(&self, name: &str, args: &Value) -> Result<Value, ToolError> {
        match name {
            "suggest_urls" => self.suggest(args),
            "probe_url" => self.probe(args),
            "sig_inspect" => self.sig_inspect(args),
            "key_lookup" => self.key_lookup(args),
            other => Err(ToolError::BadRequest(format!("unknown tool: {other:?}"))),
        }
    }

    fn suggest(&self, args: &Value) -> Result<Value, ToolError> {
        let name = req_str(args, "name")?;
        let version = req_str(args, "version")?;
        let ecosystem = match opt_str(args, "ecosystem") {
            Some(tok) => Some(
                Ecosystem::from_token(&tok)
                    .ok_or_else(|| ToolError::BadRequest(format!("unknown ecosystem: {tok:?}")))?,
            ),
            None => None,
        };
        let repo = opt_str(args, "repo");
        let candidates = convention::suggest_urls(&name, &version, ecosystem, repo.as_deref());
        Ok(json!({ "candidates": candidates }))
    }

    fn probe(&self, args: &Value) -> Result<Value, ToolError> {
        let url = req_str(args, "url")?;
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(ToolError::BadRequest("url must be http(s)://".to_string()));
        }
        let result = probe::probe_url(self.fetcher, &url, &self.cfg)?;
        to_value(&result)
    }

    fn sig_inspect(&self, args: &Value) -> Result<Value, ToolError> {
        let input = match (opt_str(args, "sig_url"), opt_str(args, "sig_armored")) {
            (Some(url), None) => SigInput::Url(url),
            (None, Some(text)) => SigInput::Bytes(text.into_bytes()),
            (Some(_), Some(_)) => {
                return Err(ToolError::BadRequest(
                    "provide exactly one of 'sig_url' or 'sig_armored'".into(),
                ));
            }
            (None, None) => {
                return Err(ToolError::BadRequest(
                    "provide one of 'sig_url' or 'sig_armored'".into(),
                ));
            }
        };
        let info = keycache::sig_inspect(self.fetcher, input, &self.cfg)?;
        to_value(&info)
    }

    fn key_lookup(&self, args: &Value) -> Result<Value, ToolError> {
        let raw = req_str(args, "fingerprint")?;
        let fpr = keycache::normalize_fingerprint(&raw).ok_or_else(|| {
            ToolError::BadRequest(format!("fingerprint must be 16..64 hex chars: {raw:?}"))
        })?;
        let package = opt_str(args, "package");
        let maintainer = opt_str(args, "maintainer");
        let persist = opt_bool(args, "persist").unwrap_or(false);
        let store = KeyStore {
            fetcher: self.fetcher,
            cache_dir: &self.cache_dir,
            bootstrap_list: &self.bootstrap_list,
            cfg: &self.cfg,
        };
        let result = keycache::key_lookup(
            &store,
            &fpr,
            package.as_deref(),
            maintainer.as_deref(),
            persist,
        )?;
        to_value(&result)
    }
}

/// True if a `key_lookup` call would write (used by the HTTP adapter to
/// pick the minimum role). Cheap, pure read of the args.
pub fn key_lookup_persists(args: &Value) -> bool {
    opt_bool(args, "persist").unwrap_or(false)
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value, ToolError> {
    serde_json::to_value(v).map_err(|e| ToolError::Internal(format!("serialize: {e}")))
}

fn req_str(args: &Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::BadRequest(format!("missing required string field {key:?}")))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn opt_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeFetcher;

    fn engine_with<'a>(f: &'a FakeFetcher, dir: &std::path::Path) -> Engine<'a> {
        Engine::new(
            f,
            dir.join("cache"),
            dir.join("boot.list"),
            Config::default(),
        )
    }

    #[test]
    fn suggest_requires_name_and_version() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let err = e
            .dispatch("suggest_urls", &json!({"name": "tar"}))
            .unwrap_err();
        assert!(matches!(err, ToolError::BadRequest(_)));
    }

    #[test]
    fn suggest_rejects_unknown_ecosystem() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let err = e
            .dispatch(
                "suggest_urls",
                &json!({"name": "tar", "version": "1.35", "ecosystem": "nope"}),
            )
            .unwrap_err();
        assert!(matches!(err, ToolError::BadRequest(_)));
    }

    #[test]
    fn suggest_returns_candidates() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let v = e
            .dispatch(
                "suggest_urls",
                &json!({"name": "tar", "version": "1.35", "ecosystem": "gnu"}),
            )
            .unwrap();
        assert_eq!(v["candidates"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn probe_rejects_non_http_url() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let err = e
            .dispatch("probe_url", &json!({"url": "ftp://h/f.tar"}))
            .unwrap_err();
        assert!(matches!(err, ToolError::BadRequest(_)));
    }

    #[test]
    fn probe_dispatches_to_probe_url() {
        let f = FakeFetcher::new().with_text("https://h/f.tar.xz", "x");
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let v = e
            .dispatch("probe_url", &json!({"url": "https://h/f.tar.xz"}))
            .unwrap();
        assert_eq!(v["exists"], json!(true));
    }

    #[test]
    fn sig_inspect_requires_exactly_one_input() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        assert!(matches!(
            e.dispatch("sig_inspect", &json!({})).unwrap_err(),
            ToolError::BadRequest(_)
        ));
        assert!(matches!(
            e.dispatch(
                "sig_inspect",
                &json!({"sig_url": "https://h/x.sig", "sig_armored": "x"})
            )
            .unwrap_err(),
            ToolError::BadRequest(_)
        ));
    }

    #[test]
    fn key_lookup_rejects_bad_fingerprint() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        let err = e
            .dispatch("key_lookup", &json!({"fingerprint": "xyz"}))
            .unwrap_err();
        assert!(matches!(err, ToolError::BadRequest(_)));
    }

    #[test]
    fn unknown_tool_is_bad_request() {
        let f = FakeFetcher::new();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine_with(&f, tmp.path());
        assert!(matches!(
            e.dispatch("nope", &json!({})).unwrap_err(),
            ToolError::BadRequest(_)
        ));
    }

    #[test]
    fn persist_flag_is_read() {
        assert!(!key_lookup_persists(&json!({})));
        assert!(key_lookup_persists(&json!({"persist": true})));
    }

    #[test]
    fn tool_error_status_codes() {
        assert_eq!(ToolError::BadRequest("x".into()).http_status(), 400);
        assert_eq!(ToolError::Upstream("x".into()).http_status(), 502);
        assert_eq!(ToolError::Internal("x".into()).http_status(), 500);
    }

    #[test]
    fn tool_error_message_returns_the_inner_text() {
        assert_eq!(ToolError::BadRequest("bad arg".into()).message(), "bad arg");
        assert_eq!(ToolError::Upstream("mirror down".into()).message(), "mirror down");
        assert_eq!(ToolError::Internal("disk".into()).message(), "disk");
    }
}
