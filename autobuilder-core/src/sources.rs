use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::Error;

/// `sources.toml` -- the list of upstream sources to fetch.
///
/// The wire form is `[[source]]` array-of-tables. Each entry carries
/// a stable `name` (used for diagnostics + dedup), an http(s) `url`,
/// a 64-hex `sha256`, and an optional `unpack_to` (relative path
/// inside the source root, defaulting to `.`).
///
/// Order is preserved -- it's the fetch + unpack order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcesToml {
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub unpack_to: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSourcesToml {
    #[serde(default, rename = "source")]
    source: Vec<RawSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    name: String,
    url: String,
    sha256: String,
    #[serde(default)]
    unpack_to: Option<String>,
}

pub fn parse_sources(path: &Path) -> Result<SourcesToml, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_sources_str(&text)
}

pub fn parse_sources_str(text: &str) -> Result<SourcesToml, Error> {
    let raw: RawSourcesToml = toml::from_str(text).map_err(|source| Error::Parse {
        path: PathBuf::from("sources.toml"),
        source,
    })?;
    if raw.source.is_empty() {
        return Err(Error::SourcesEmpty);
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut sources = Vec::with_capacity(raw.source.len());
    for s in raw.source {
        if s.name.is_empty() {
            return Err(Error::SourcesNameEmpty);
        }
        if !seen.insert(s.name.clone()) {
            return Err(Error::SourcesDuplicateName { name: s.name });
        }
        if !is_http_url(&s.url) {
            return Err(Error::SourcesUrlInvalid { name: s.name });
        }
        if !is_sha256_hex(&s.sha256) {
            return Err(Error::SourcesShaInvalid { name: s.name });
        }
        let unpack_to = match s.unpack_to {
            Some(p) => {
                if !is_safe_relative(&p) {
                    return Err(Error::SourcesUnpackToInvalid { name: s.name, path: p });
                }
                PathBuf::from(p)
            }
            None => PathBuf::from("."),
        };
        sources.push(Source {
            name: s.name,
            url: s.url,
            sha256: s.sha256,
            unpack_to,
        });
    }
    Ok(SourcesToml { sources })
}

fn is_http_url(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://")) && s.len() > 8
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_safe_relative(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if p.starts_with('/') {
        return false;
    }
    for seg in p.split('/') {
        if seg == ".." || seg.is_empty() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SHA: &str =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    #[test]
    fn single_source_parses() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/foo-1.0.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        let s = parse_sources_str(&text).unwrap();
        assert_eq!(s.sources.len(), 1);
        assert_eq!(s.sources[0].name, "main");
        assert_eq!(s.sources[0].unpack_to, PathBuf::from("."));
    }

    #[test]
    fn multi_source_preserves_order() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"

[[source]]
name = "extra"
url = "https://example.org/b.tar.gz"
sha256 = "{VALID_SHA}"
unpack_to = "vendor/b"
"#
        );
        let s = parse_sources_str(&text).unwrap();
        assert_eq!(s.sources.len(), 2);
        assert_eq!(s.sources[0].name, "main");
        assert_eq!(s.sources[1].name, "extra");
        assert_eq!(s.sources[1].unpack_to, PathBuf::from("vendor/b"));
    }

    #[test]
    fn empty_sources_rejected() {
        assert!(matches!(parse_sources_str(""), Err(Error::SourcesEmpty)));
    }

    #[test]
    fn duplicate_name_rejected() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"

[[source]]
name = "main"
url = "https://example.org/b.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesDuplicateName { name }) => assert_eq!(name, "main"),
            other => panic!("expected duplicate name, got {other:?}"),
        }
    }

    #[test]
    fn empty_name_rejected() {
        let text = format!(
            r#"
[[source]]
name = ""
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        assert!(matches!(parse_sources_str(&text), Err(Error::SourcesNameEmpty)));
    }

    #[test]
    fn non_http_url_rejected() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "ftp://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesUrlInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected url invalid, got {other:?}"),
        }
    }

    #[test]
    fn is_http_url_requires_content_after_scheme() {
        // Scheme-only strings have nothing to fetch. "https://" is
        // exactly 8 bytes, so the `> 8` guard (not `>= 8`) rejects it.
        assert!(!is_http_url("https://"));
        assert!(!is_http_url("http://"));
        assert!(is_http_url("https://a"));
        assert!(is_http_url("http://example.org/x.tar.gz"));
        assert!(!is_http_url("ftp://example.org"));
    }

    #[test]
    fn short_sha_rejected() {
        let text = r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "abcd"
"#;
        match parse_sources_str(text) {
            Err(Error::SourcesShaInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected sha invalid, got {other:?}"),
        }
    }

    #[test]
    fn uppercase_sha_rejected() {
        let upper = VALID_SHA.to_uppercase();
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{upper}"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesShaInvalid { name }) => assert_eq!(name, "main"),
            other => panic!("expected sha invalid, got {other:?}"),
        }
    }

    #[test]
    fn unpack_to_absolute_rejected() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
unpack_to = "/etc"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesUnpackToInvalid { name, path }) => {
                assert_eq!(name, "main");
                assert_eq!(path, "/etc");
            }
            other => panic!("expected unpack_to invalid, got {other:?}"),
        }
    }

    #[test]
    fn unpack_to_with_parent_rejected() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
unpack_to = "vendor/../etc"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesUnpackToInvalid { name, .. }) => assert_eq!(name, "main"),
            other => panic!("expected unpack_to invalid, got {other:?}"),
        }
    }

    #[test]
    fn unknown_key_rejected() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
extra = "nope"
"#
        );
        assert!(matches!(parse_sources_str(&text), Err(Error::Parse { .. })));
    }
}
