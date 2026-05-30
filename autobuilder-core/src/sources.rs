use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use serde::Deserialize;

use crate::error::Error;

/// `sources.toml` -- the list of sources to materialize into the work
/// tree.
///
/// The wire form is `[[source]]` array-of-tables. Each entry carries
/// an optional `name` (a dedup/diagnostic label, defaulting to
/// `"main"`), an optional `unpack_to` (relative path inside the source
/// root, defaulting to `.`), and a location that is either **remote**
/// (`url` + `sha256`) or
/// **in-tree** (`path`, relative to the recipe root). Remote sources
/// are fetched + hash-verified + unpacked; in-tree sources are copied
/// directly out of the recipe -- the path every "virtual" package
/// (filesystem, os-release, sysusers, ...) takes, with no fake
/// tarball, no placeholder URL, and no primed cache blob.
///
/// Order is preserved -- it's the fetch + unpack order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcesToml {
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// Content identity. For remote sources this is the declared
    /// `sha256` (also the fetch cache key). For in-tree sources it is
    /// a deterministic content digest of the source dir, filled in by
    /// `parse_sources` (which knows the recipe root); `parse_sources_str`
    /// alone leaves it empty.
    pub sha256: String,
    pub unpack_to: PathBuf,
    pub origin: SourceOrigin,
}

impl Source {
    /// The remote fetch URL, or `None` for an in-tree source.
    pub fn remote_url(&self) -> Option<&str> {
        match &self.origin {
            SourceOrigin::Remote { url } => Some(url),
            SourceOrigin::InTree { .. } => None,
        }
    }
}

/// Where a source's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceOrigin {
    /// Fetched from an http(s) URL and verified against `Source::sha256`.
    Remote { url: String },
    /// Copied from a recipe-relative directory. No fetch, no network.
    InTree { path: PathBuf },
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
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    unpack_to: Option<String>,
}

pub fn parse_sources(path: &Path) -> Result<SourcesToml, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let mut parsed = parse_sources_str(&text)?;
    let root = path.parent().unwrap_or_else(|| Path::new("."));
    for s in &mut parsed.sources {
        if let SourceOrigin::InTree { path: rel } = &s.origin {
            let dir = root.join(rel);
            if !dir.is_dir() {
                return Err(Error::IntreeSourceMissing { path: dir });
            }
            s.sha256 = intree_content_digest(&dir)?;
        }
    }
    Ok(parsed)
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
        // `name` is just a dedup/diagnostic label; a single-source
        // recipe needn't spell it out. Defaults to "main".
        let name = s.name.unwrap_or_else(|| "main".to_string());
        if name.is_empty() {
            return Err(Error::SourcesNameEmpty);
        }
        if !seen.insert(name.clone()) {
            return Err(Error::SourcesDuplicateName { name });
        }
        let unpack_to = match &s.unpack_to {
            Some(p) => {
                if !is_safe_relative(p) {
                    return Err(Error::SourcesUnpackToInvalid {
                        name,
                        path: p.clone(),
                    });
                }
                PathBuf::from(p)
            }
            None => PathBuf::from("."),
        };
        let (sha256, origin) = match (s.path, s.url, s.sha256) {
            (Some(p), None, None) => {
                if !is_safe_relative(&p) {
                    return Err(Error::SourcesPathInvalid { name, path: p });
                }
                // sha256 is computed by parse_sources, which has the root.
                (String::new(), SourceOrigin::InTree { path: PathBuf::from(p) })
            }
            (None, Some(url), Some(sha)) => {
                if !is_http_url(&url) {
                    return Err(Error::SourcesUrlInvalid { name });
                }
                if !is_sha256_hex(&sha) {
                    return Err(Error::SourcesShaInvalid { name });
                }
                (sha, SourceOrigin::Remote { url })
            }
            (Some(_), _, _) => return Err(Error::SourcesLocAmbiguous { name }),
            (None, _, _) => return Err(Error::SourcesLocIncomplete { name }),
        };
        sources.push(Source {
            name,
            sha256,
            unpack_to,
            origin,
        });
    }
    Ok(SourcesToml { sources })
}

/// Deterministic content digest of an in-tree source directory.
///
/// Walks `dir` depth-first, sorts entries by relative path, and folds
/// each file's relative path, exec bit, and bytes (and each symlink's
/// target) into a single sha256. Stable across machines and runs so it
/// can stand in for a remote source's pinned `sha256` as the recipe's
/// content identity. Changing any shipped byte changes the digest.
pub fn intree_content_digest(dir: &Path) -> Result<String, Error> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    collect_intree(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, record) in entries {
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((record.len() as u64).to_le_bytes());
        hasher.update(&record);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_intree(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Error> {
    let read = std::fs::read_dir(dir).map_err(|source| Error::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in read {
        let entry = entry.map_err(|source| Error::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        if ft.is_dir() {
            collect_intree(root, &path, out)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(&path).map_err(|source| Error::Read {
                path: path.clone(),
                source,
            })?;
            let mut rec = b"L".to_vec();
            rec.extend_from_slice(target.to_string_lossy().as_bytes());
            out.push((rel, rec));
        } else {
            let bytes = std::fs::read(&path).map_err(|source| Error::Read {
                path: path.clone(),
                source,
            })?;
            let mut rec = vec![if is_executable(&path) { b'X' } else { b'F' }];
            rec.extend_from_slice(&bytes);
            out.push((rel, rec));
        }
    }
    Ok(())
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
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
    fn remote_source_has_remote_origin() {
        let text = format!(
            r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        let s = parse_sources_str(&text).unwrap();
        assert_eq!(
            s.sources[0].origin,
            SourceOrigin::Remote {
                url: "https://example.org/a.tar.gz".into()
            }
        );
        assert_eq!(s.sources[0].remote_url(), Some("https://example.org/a.tar.gz"));
    }

    #[test]
    fn intree_source_parses_without_url_or_sha() {
        let text = r#"
[[source]]
name = "main"
path = "source"
"#;
        let s = parse_sources_str(text).unwrap();
        assert_eq!(
            s.sources[0].origin,
            SourceOrigin::InTree {
                path: PathBuf::from("source")
            }
        );
        // parse_sources_str has no root, so the digest is left empty.
        assert_eq!(s.sources[0].sha256, "");
        assert_eq!(s.sources[0].remote_url(), None);
    }

    #[test]
    fn bare_intree_source_defaults_name_and_unpack_to() {
        // The whole point of the one-liner: no name, no unpack_to.
        let text = r#"
[[source]]
path = "source"
"#;
        let s = parse_sources_str(text).unwrap();
        assert_eq!(s.sources.len(), 1);
        assert_eq!(s.sources[0].name, "main");
        assert_eq!(s.sources[0].unpack_to, PathBuf::from("."));
        assert_eq!(
            s.sources[0].origin,
            SourceOrigin::InTree {
                path: PathBuf::from("source")
            }
        );
    }

    #[test]
    fn two_unnamed_sources_collide_on_default_name() {
        // Both default to "main" -> the dedup guard catches it.
        let text = r#"
[[source]]
path = "a"

[[source]]
path = "b"
"#;
        match parse_sources_str(text) {
            Err(Error::SourcesDuplicateName { name }) => assert_eq!(name, "main"),
            other => panic!("expected duplicate name, got {other:?}"),
        }
    }

    #[test]
    fn intree_with_url_is_ambiguous() {
        let text = format!(
            r#"
[[source]]
name = "main"
path = "source"
url = "https://example.org/a.tar.gz"
sha256 = "{VALID_SHA}"
"#
        );
        match parse_sources_str(&text) {
            Err(Error::SourcesLocAmbiguous { name }) => assert_eq!(name, "main"),
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn remote_missing_sha_is_incomplete() {
        let text = r#"
[[source]]
name = "main"
url = "https://example.org/a.tar.gz"
"#;
        match parse_sources_str(text) {
            Err(Error::SourcesLocIncomplete { name }) => assert_eq!(name, "main"),
            other => panic!("expected incomplete, got {other:?}"),
        }
    }

    #[test]
    fn source_with_no_location_is_incomplete() {
        let text = r#"
[[source]]
name = "main"
"#;
        match parse_sources_str(text) {
            Err(Error::SourcesLocIncomplete { name }) => assert_eq!(name, "main"),
            other => panic!("expected incomplete, got {other:?}"),
        }
    }

    #[test]
    fn intree_absolute_path_rejected() {
        let text = r#"
[[source]]
name = "main"
path = "/etc"
"#;
        match parse_sources_str(text) {
            Err(Error::SourcesPathInvalid { name, path }) => {
                assert_eq!(name, "main");
                assert_eq!(path, "/etc");
            }
            other => panic!("expected path invalid, got {other:?}"),
        }
    }

    #[test]
    fn parse_sources_fills_intree_digest_from_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("source")).unwrap();
        std::fs::write(root.join("source/Makefile"), b"all:\n\techo hi\n").unwrap();
        std::fs::write(
            root.join("sources.toml"),
            "[[source]]\nname = \"main\"\npath = \"source\"\n",
        )
        .unwrap();

        let s = parse_sources(&root.join("sources.toml")).unwrap();
        let digest = &s.sources[0].sha256;
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        // Recomputing directly matches what parse_sources stored.
        assert_eq!(digest, &intree_content_digest(&root.join("source")).unwrap());
    }

    #[test]
    fn parse_sources_missing_intree_dir_errors() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("sources.toml"),
            "[[source]]\nname = \"main\"\npath = \"source\"\n",
        )
        .unwrap();
        assert!(matches!(
            parse_sources(&tmp.path().join("sources.toml")),
            Err(Error::IntreeSourceMissing { .. })
        ));
    }

    #[test]
    fn intree_digest_is_deterministic_and_content_sensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("Makefile"), b"install:\n\ttrue\n").unwrap();

        let a = intree_content_digest(&dir).unwrap();
        let b = intree_content_digest(&dir).unwrap();
        assert_eq!(a, b, "same bytes -> same digest");

        std::fs::write(dir.join("Makefile"), b"install:\n\tfalse\n").unwrap();
        let c = intree_content_digest(&dir).unwrap();
        assert_ne!(a, c, "changed bytes -> changed digest");
    }

    #[test]
    fn intree_digest_tracks_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("source");
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
        let plain = intree_content_digest(&dir).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let exec = intree_content_digest(&dir).unwrap();
        assert_ne!(plain, exec, "exec bit is part of the identity");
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
