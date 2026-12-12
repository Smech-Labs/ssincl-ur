//! Rolling sources: a `[[source]]` with no pin that follows the newest upstream release.
//!
//! ```toml
//! [[source]]
//! name = "kio"
//! unpack_to = "."
//! [source.rolling]
//! # Each step lists an index page and keeps the entries named `<prefix><version><suffix>`;
//! # the newest version wins and is available to the next step and to `url` as {1}, {2}, ...
//! steps = [
//!   { index = "https://download.kde.org/stable/frameworks/", suffix = "/" },
//!   { index = "https://download.kde.org/stable/frameworks/{1}/", prefix = "kio-", suffix = ".tar.xz" },
//! ]
//! url = "https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz"
//! ```
//!
//! There is no sha256 in the recipe and nothing regenerates it. At build time the newest version
//! is resolved, the tarball is downloaded, hashed and stored in the content-addressed cache, and
//! the pinned `Source` (concrete url + sha256) is what the build, the provenance record and any
//! rebuild see. A rolling recipe therefore never goes stale, and every build still records exactly
//! which bytes it used. The match is a plain prefix/suffix test on the index's `href`s, not a
//! regex, so this crate gains no dependency.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::fetch::{cache_path, download_to};
use crate::sources::{Source, SourceOrigin};

/// One lookup step: which index page to read and which entries on it are versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollingStep {
    /// Index page, an http(s) URL; may use `{1}`..`{n}` from earlier steps.
    pub index: String,
    /// Text before the version in an entry (`kio-`), default empty.
    pub prefix: String,
    /// Text after the version in an entry (`.tar.xz`, `/`), default empty.
    pub suffix: String,
    /// The version must start with this (`{1}.` keeps a series), default empty.
    pub starts_with: String,
}

/// How to find the newest release of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollingSpec {
    pub steps: Vec<RollingStep>,
    /// Download URL template; `{1}`..`{n}` are the steps' results, `{version}` the last one.
    pub url: String,
    /// A pin: one version per step, used instead of asking the index pages (the stable-distribution form).
    pub pin: Option<Vec<String>>,
    /// With a pin: the sha256 the download must have.
    pub sha256: Option<String>,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const INDEX_MAX_BYTES: u64 = 8 * 1024 * 1024;
const INDEX_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const DOWNLOAD_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// A version is dot-separated numbers: `6`, `6.20`, `6.20.0`, `26.04.2`.
fn is_version(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn version_key(s: &str) -> Vec<u64> {
    s.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect()
}

/// Replace `{1}`..`{n}` with `caps[0]`..; `{version}` with the last.
pub(crate) fn expand(template: &str, caps: &[String]) -> String {
    let mut out = template.to_string();
    for (i, c) in caps.iter().enumerate() {
        out = out.replace(&format!("{{{}}}", i + 1), c);
    }
    if let Some(last) = caps.last() {
        out = out.replace("{version}", last);
    }
    out
}

/// Every `href="..."` value in an index page.
fn hrefs(page: &str) -> impl Iterator<Item = &str> {
    page.split("href=\"").skip(1).filter_map(|rest| rest.split('"').next())
}

/// The newest version `<prefix><version><suffix>` on `page` that also starts with `starts_with`.
pub(crate) fn pick_latest(page: &str, step: &RollingStep, caps: &[String]) -> Option<String> {
    let want_start = expand(&step.starts_with, caps);
    hrefs(page)
        .filter_map(|h| {
            // Last path component, keeping a trailing `/` (so `/stable/6.7.4/` and `6.7.4/` agree).
            let mut name = h.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string();
            if h.ends_with('/') {
                name.push('/');
            }
            let rest = name.strip_prefix(step.prefix.as_str())?;
            let ver = rest.strip_suffix(step.suffix.as_str())?.to_string();
            let ver = ver.as_str();
            (is_version(ver) && ver.starts_with(want_start.as_str())).then(|| ver.to_string())
        })
        .max_by(|a, b| version_key(a).cmp(&version_key(b)))
}

fn tmp_in(dir: &Path, tag: &str) -> PathBuf {
    dir.join(format!(".rolling-{tag}-{}-{}.tmp", std::process::id(), TMP_SEQ.fetch_add(1, Ordering::Relaxed)))
}

fn unresolved(url: &str, reason: impl Into<String>) -> Error {
    Error::RollingUnresolved { url: url.to_string(), reason: reason.into() }
}

/// Walk the steps and return the newest version of each, plus the final download URL.
pub fn resolve(spec: &RollingSpec, scratch: &Path) -> Result<(Vec<String>, String), Error> {
    if let Some(pin) = &spec.pin {
        return Ok((pin.clone(), expand(&spec.url, pin)));
    }
    fs::create_dir_all(scratch).map_err(|source| Error::Io { op: "create", path: scratch.to_path_buf(), source })?;
    let mut caps: Vec<String> = Vec::new();
    for step in &spec.steps {
        let index = expand(&step.index, &caps);
        let tmp = tmp_in(scratch, "index");
        download_to(&index, &tmp, INDEX_MAX_BYTES, INDEX_TIMEOUT)?;
        let page = fs::read(&tmp).map_err(|source| Error::Read { path: tmp.clone(), source });
        let _ = fs::remove_file(&tmp);
        let page = String::from_utf8_lossy(&page?).into_owned();
        let v = pick_latest(&page, step, &caps)
            .ok_or_else(|| unresolved(&index, format!("no `{}<version>{}` entry", step.prefix, step.suffix)))?;
        caps.push(v);
    }
    let url = expand(&spec.url, &caps);
    Ok((caps, url))
}

/// Resolve a rolling source to its newest release, download it into the content-addressed cache and
/// return the pinned source (url + sha256, `Remote`) with the cached archive's path and the resolved
/// version. The caller treats the pinned source exactly like a recipe-pinned one.
pub fn resolve_and_fetch(source: &Source, cache_root: &Path) -> Result<(Source, PathBuf, Vec<String>), Error> {
    let SourceOrigin::Rolling { spec } = &source.origin else {
        return Err(Error::SourcesLocIncomplete { name: source.name.clone() });
    };
    let (caps, url) = resolve(spec, cache_root)?;
    // A pin with a sha256 is a known artifact: use the cached copy without touching the network.
    if let Some(want) = &spec.sha256 {
        let target = cache_path(cache_root, want)?;
        if target.exists() && crate::fetch::verify(&target, want).is_ok() {
            let pinned = Source { name: source.name.clone(), sha256: want.clone(), unpack_to: source.unpack_to.clone(), origin: SourceOrigin::Remote { url } };
            return Ok((pinned, target, caps));
        }
    }
    let tmp = tmp_in(cache_root, "src");
    download_to(&url, &tmp, DOWNLOAD_MAX_BYTES, DOWNLOAD_TIMEOUT)?;
    let sha = (|| -> io::Result<String> {
        let mut f = fs::File::open(&tmp)?;
        let mut h = Sha256::new();
        io::copy(&mut f, &mut h)?;
        Ok(hex::encode(h.finalize()))
    })()
    .map_err(|e| {
        let _ = fs::remove_file(&tmp);
        unresolved(&url, format!("hash: {e}"))
    })?;
    if let Some(want) = &spec.sha256 {
        if *want != sha {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Sha256Mismatch { path: PathBuf::from(&url), expected: want.clone(), actual: sha });
        }
    }
    let target = cache_path(cache_root, &sha)?;
    if let Some(shard) = target.parent() {
        fs::create_dir_all(shard).map_err(|source| Error::Io { op: "create", path: shard.to_path_buf(), source })?;
    }
    if target.exists() {
        let _ = fs::remove_file(&tmp);
    } else {
        fs::rename(&tmp, &target).map_err(|src| {
            let _ = fs::remove_file(&tmp);
            Error::Io { op: "rename", path: tmp.clone(), source: src }
        })?;
    }
    let pinned = Source {
        name: source.name.clone(),
        sha256: sha,
        unpack_to: source.unpack_to.clone(),
        origin: SourceOrigin::Remote { url },
    };
    Ok((pinned, target, caps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn step(index: &str, prefix: &str, suffix: &str, starts_with: &str) -> RollingStep {
        RollingStep { index: index.into(), prefix: prefix.into(), suffix: suffix.into(), starts_with: starts_with.into() }
    }

    #[test]
    fn newest_version_is_numeric_not_lexical() {
        let page = r#"<a href="6.9.0/">x</a> <a href="6.20.1/">y</a> <a href="6.20.0/">z</a> <a href="latest/">l</a> <a href="../">up</a>"#;
        let s = step("https://x/", "", "/", "");
        assert_eq!(pick_latest(page, &s, &[]).as_deref(), Some("6.20.1"));
    }

    #[test]
    fn prefix_suffix_and_starts_with_filter_the_entries() {
        let page = r#"<a href="kio-6.20.0.tar.xz">a</a><a href="kio-6.20.0.tar.xz.sig">s</a><a href="kio-extras-9.9.9.tar.xz">e</a><a href="kio-6.19.0.tar.xz">b</a>"#;
        let s = step("https://x/", "kio-", ".tar.xz", "");
        assert_eq!(pick_latest(page, &s, &[]).as_deref(), Some("6.20.0"));
        // `kio-extras-9.9.9` is not `kio-<version>`; the `.sig` does not end in the suffix.
        let page2 = r#"<a href="6.11/">a</a><a href="7.0/">b</a><a href="5.15/">c</a>"#;
        let q = step("https://x/", "", "/", "6.");
        assert_eq!(pick_latest(page2, &q, &[]).as_deref(), Some("6.11"));
        // starts_with can use an earlier step's result
        let page3 = r#"<a href="6.10.3/">a</a><a href="6.11.2/">b</a><a href="6.11.0/">c</a>"#;
        let q2 = step("https://x/", "", "/", "{1}.");
        assert_eq!(pick_latest(page3, &q2, &["6.11".into()]).as_deref(), Some("6.11.2"));
        assert_eq!(pick_latest("<html></html>", &s, &[]), None);
    }

    #[test]
    fn urls_expand_with_the_step_results() {
        let caps = vec!["6.20".to_string(), "6.20.0".to_string()];
        assert_eq!(
            expand("https://d/frameworks/{1}/kio-{2}.tar.xz", &caps),
            "https://d/frameworks/6.20/kio-6.20.0.tar.xz"
        );
        assert_eq!(expand("https://d/{version}/k-{version}.tar.xz", &caps), "https://d/6.20.0/k-6.20.0.tar.xz");
    }

    /// Serve `routes` (path -> body) on a loopback port; returns the base URL.
    fn serve(routes: Vec<(&'static str, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => {
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                        let _ = s.write_all(body);
                    }
                    None => {
                        let _ = write!(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });
        base
    }

    #[test]
    fn resolves_the_newest_release_and_pins_what_it_downloaded() {
        let tarball = b"pretend this is kio-6.20.0.tar.xz".to_vec();
        let base = serve(vec![
            ("/frameworks/", br#"<a href="6.19/">a</a><a href="6.20/">b</a>"#.to_vec()),
            ("/frameworks/6.20/", br#"<a href="kio-6.19.0.tar.xz">a</a><a href="kio-6.20.0.tar.xz">b</a>"#.to_vec()),
            ("/frameworks/6.20/kio-6.20.0.tar.xz", tarball.clone()),
        ]);
        let spec = RollingSpec {
            steps: vec![
                step(&format!("{base}/frameworks/"), "", "/", ""),
                step(&format!("{base}/frameworks/{{1}}/"), "kio-", ".tar.xz", ""),
            ],
            url: format!("{base}/frameworks/{{1}}/kio-{{2}}.tar.xz"),
            pin: None,
            sha256: None,
        };
        let src = Source {
            name: "kio".into(),
            sha256: String::new(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Rolling { spec },
        };
        let cache = tempfile::tempdir().unwrap();
        let (pinned, path, caps) = resolve_and_fetch(&src, cache.path()).unwrap();
        assert_eq!(caps, ["6.20", "6.20.0"]);
        assert_eq!(pinned.sha256, hex::encode(Sha256::digest(&tarball)));
        assert_eq!(pinned.remote_url(), Some(format!("{base}/frameworks/6.20/kio-6.20.0.tar.xz").as_str()));
        assert_eq!(fs::read(&path).unwrap(), tarball);
        assert_eq!(path, cache_path(cache.path(), &pinned.sha256).unwrap());
    }

    fn pinned_kio(base: &str, sha: Option<String>) -> Source {
        Source {
            name: "kio".into(),
            sha256: String::new(),
            unpack_to: PathBuf::from("."),
            origin: SourceOrigin::Rolling {
                spec: RollingSpec {
                    // The index pages are not even served: a pin must not read them.
                    steps: vec![
                        step(&format!("{base}/nowhere/"), "", "/", ""),
                        step(&format!("{base}/nowhere/{{1}}/"), "kio-", ".tar.xz", ""),
                    ],
                    url: format!("{base}/frameworks/{{1}}/kio-{{2}}.tar.xz"),
                    pin: Some(vec!["6.19".into(), "6.19.0".into()]),
                    sha256: sha,
                },
            },
        }
    }

    #[test]
    fn a_pin_fixes_the_version_without_reading_the_index() {
        let tarball = b"kio 6.19.0".to_vec();
        let base = serve(vec![("/frameworks/6.19/kio-6.19.0.tar.xz", tarball.clone())]);
        let cache = tempfile::tempdir().unwrap();
        let (pinned, _, caps) = resolve_and_fetch(&pinned_kio(&base, None), cache.path()).unwrap();
        assert_eq!(caps, ["6.19", "6.19.0"]);
        assert_eq!(pinned.sha256, hex::encode(Sha256::digest(&tarball)));
    }

    #[test]
    fn a_pinned_sha256_must_match_the_download() {
        let base = serve(vec![("/frameworks/6.19/kio-6.19.0.tar.xz", b"something else".to_vec())]);
        let cache = tempfile::tempdir().unwrap();
        let wrong = hex::encode(Sha256::digest(b"what the pin expects"));
        let e = resolve_and_fetch(&pinned_kio(&base, Some(wrong)), cache.path()).unwrap_err();
        assert!(matches!(e, Error::Sha256Mismatch { .. }), "{e:?}");
        // nothing was cached for the bad download
        assert!(fs::read_dir(cache.path()).unwrap().all(|e| e.unwrap().file_name().to_string_lossy().starts_with('.')));
    }

    #[test]
    fn a_pin_with_a_cached_artifact_needs_no_network() {
        let tarball = b"kio 6.19.0".to_vec();
        let base = serve(vec![("/frameworks/6.19/kio-6.19.0.tar.xz", tarball.clone())]);
        let sha = hex::encode(Sha256::digest(&tarball));
        let cache = tempfile::tempdir().unwrap();
        let (_, first, _) = resolve_and_fetch(&pinned_kio(&base, Some(sha.clone())), cache.path()).unwrap();
        // a server that serves nothing: the second resolve must come from the cache
        let dead = serve(vec![]);
        let (pinned, second, _) = resolve_and_fetch(&pinned_kio(&dead, Some(sha.clone())), cache.path()).unwrap();
        assert_eq!((first, pinned.sha256), (second, sha));
    }

    #[test]
    fn an_index_without_a_matching_entry_is_an_error_not_a_guess() {
        let base = serve(vec![("/", br#"<a href="readme.txt">r</a>"#.to_vec())]);
        let spec = RollingSpec {
            steps: vec![step(&format!("{base}/"), "", "/", "")],
            url: format!("{base}/{{1}}.tar.xz"),
            pin: None,
            sha256: None,
        };
        let cache = tempfile::tempdir().unwrap();
        let e = resolve(&spec, cache.path()).unwrap_err();
        assert!(matches!(e, Error::RollingUnresolved { .. }), "{e:?}");
    }
}
