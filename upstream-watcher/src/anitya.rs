//! release-monitoring.org (Anitya) polling backend.
//!
//! Hits `{api_base}/api/v2/packages/?name={package}&distribution=
//! {distro}`. The distro package mapping is the disambiguator: a
//! bare `projects/?name=zstd` lookup returns the crates.io zstd,
//! not the C library, while `packages/?name=zstd&distribution=
//! Fedora` resolves to the project Fedora actually packages.
//!
//! Anitya reports versions, not artifacts; `artifact_url` carries
//! the project's ecosystem/homepage URL as context. The bump
//! planner derives the real artifact url from the recipe's pinned
//! style, so nothing downstream depends on it.
//!
//! An empty mapping (project unknown to the distro) is a loud
//! [`Error::BadResponse`], not `Ok(None)`: it is a per-upstream
//! configuration problem the operator must see, unlike "no stable
//! release yet" which legitimately yields `Ok(None)`.

use serde::Deserialize;

use crate::error::Error;
use crate::fetcher::Fetcher;
use crate::version::NewVersion;

#[derive(Debug, Deserialize)]
struct PackagesJson {
    items: Vec<PackageItem>,
}

#[derive(Debug, Deserialize)]
struct PackageItem {
    name: String,
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    stable_version: Option<String>,
}

pub(crate) fn poll(
    api_base: &str,
    distro: &str,
    package: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let url = format!(
        "{}/api/v2/packages/?name={}&distribution={}",
        api_base.trim_end_matches('/'),
        encode(package),
        encode(distro),
    );
    let resp = fetcher.get(&url)?;
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url,
            status: resp.status,
        });
    }
    let parsed: PackagesJson = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url: url.clone(),
        source,
    })?;
    let item = parsed
        .items
        .iter()
        .find(|i| i.name == package)
        .ok_or_else(|| Error::BadResponse {
            url: url.clone(),
            message: format!("no {distro} package mapping for {package:?}"),
        })?;
    match item.stable_version.as_deref() {
        None | Some("") => Ok(None),
        Some(version) => Ok(Some(NewVersion {
            raw: version.to_string(),
            artifact_url: item.ecosystem.clone(),
        })),
    }
}

/// Best-effort full version history from the PROJECTS endpoint --
/// the packages endpoint that [`poll`] uses returns only the single
/// `stable_version` (the max), which is useless for branch
/// detection. Used lazily, only to assess an already-planned bump,
/// so the extra request is rare.
///
/// Disambiguation is best-effort: the projects endpoint keys on the
/// project name (not the distro package), so an ambiguous name can
/// return several ecosystems. We take the first exact-name match.
/// A history-fetch failure is the caller's cue to skip the
/// assessment, never to fail the submission.
pub(crate) fn history(
    api_base: &str,
    package: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    let url = format!(
        "{}/api/v2/projects/?name={}",
        api_base.trim_end_matches('/'),
        encode(package),
    );
    let resp = fetcher.get(&url)?;
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url,
            status: resp.status,
        });
    }
    let parsed: ProjectsJson = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url: url.clone(),
        source,
    })?;
    let Some(item) = parsed.items.into_iter().find(|i| i.name == package) else {
        return Ok(Vec::new());
    };
    Ok(if item.stable_versions.is_empty() {
        item.versions
    } else {
        item.stable_versions
    })
}

#[derive(Debug, Deserialize)]
struct ProjectsJson {
    items: Vec<ProjectItem>,
}

#[derive(Debug, Deserialize)]
struct ProjectItem {
    name: String,
    #[serde(default)]
    stable_versions: Vec<String>,
    #[serde(default)]
    versions: Vec<String>,
}

fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::HttpResponse;
    use std::sync::Mutex;

    struct MockFetcher {
        response: Mutex<Option<Result<HttpResponse, Error>>>,
        last_url: Mutex<Option<String>>,
    }

    impl MockFetcher {
        fn ok(status: u16, body: &str) -> Self {
            Self {
                response: Mutex::new(Some(Ok(HttpResponse {
                    status,
                    body: body.into(),
                }))),
                last_url: Mutex::new(None),
            }
        }
    }

    impl Fetcher for MockFetcher {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            *self.last_url.lock().unwrap() = Some(url.to_string());
            self.response.lock().unwrap().take().expect("called twice")
        }
    }

    const MAPPED: &str = r#"{
      "items": [{
        "distribution": "Fedora",
        "ecosystem": "https://www.gnu.org/software/bash/",
        "name": "bash",
        "project": "bash",
        "stable_version": "5.3",
        "version": "5.3"
      }],
      "total_items": 1
    }"#;

    #[test]
    fn parses_stable_version_and_builds_query() {
        let m = MockFetcher::ok(200, MAPPED);
        let v = poll("https://release-monitoring.org", "Fedora", "bash", &m)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "5.3");
        assert_eq!(v.artifact_url, "https://www.gnu.org/software/bash/");
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://release-monitoring.org/api/v2/packages/?name=bash&distribution=Fedora")
        );
    }

    #[test]
    fn trims_trailing_slash_and_encodes() {
        let m = MockFetcher::ok(200, MAPPED);
        // "bash" item still matches; the query must be encoded.
        let err = poll("https://rm.example/", "My Distro", "bash+x", &m);
        assert!(err.is_err());
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://rm.example/api/v2/packages/?name=bash%2Bx&distribution=My%20Distro")
        );
    }

    #[test]
    fn empty_mapping_is_a_loud_error() {
        let m = MockFetcher::ok(200, r#"{"items": [], "total_items": 0}"#);
        let err = poll("https://rm.example", "Fedora", "nosuch", &m).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("no Fedora package mapping"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn picks_exact_name_match_among_items() {
        let body = r#"{"items": [
          {"name": "bash-completion", "ecosystem": "x", "stable_version": "9.9"},
          {"name": "bash", "ecosystem": "y", "stable_version": "5.3"}
        ]}"#;
        let m = MockFetcher::ok(200, body);
        let v = poll("https://rm.example", "Fedora", "bash", &m)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "5.3");
    }

    #[test]
    fn no_stable_version_yet_is_none() {
        for body in [
            r#"{"items": [{"name": "x", "stable_version": null}]}"#,
            r#"{"items": [{"name": "x", "stable_version": ""}]}"#,
            r#"{"items": [{"name": "x"}]}"#,
        ] {
            let m = MockFetcher::ok(200, body);
            assert_eq!(poll("https://rm.example", "Fedora", "x", &m).unwrap(), None);
        }
    }

    #[test]
    fn surfaces_non_2xx_as_http_status() {
        let m = MockFetcher::ok(503, "unavailable");
        let err = poll("https://rm.example", "Fedora", "bash", &m).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 503, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_malformed_json() {
        let m = MockFetcher::ok(200, "{nope");
        let err = poll("https://rm.example", "Fedora", "bash", &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }
}
