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
//! An empty mapping is common and not by itself an error: Anitya's
//! Fedora package table has gaps (wget, tree, talloc, iproute2 all
//! resolve as projects but carry no Fedora row). When the distro lookup
//! comes back empty we retry the `projects/` endpoint and disambiguate
//! on the recipe's own source host -- the project whose homepage is the
//! host we already download from is the project we track. Only when
//! that fails too is it a loud [`Error::BadResponse`]: a per-upstream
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
    source_host: Option<&str>,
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
    let found = parsed
        .items
        .into_iter()
        .find(|i| i.name == package)
        .map(|i| (i.stable_version, i.ecosystem));
    let (stable_version, ecosystem) = match found {
        Some(hit) => hit,
        None => project_fallback(api_base, package, source_host, fetcher).ok_or_else(|| {
            Error::BadResponse {
                url: url.clone(),
                message: format!(
                    "no {distro} package mapping for {package:?}, and no unambiguous \
                     release-monitoring.org project of that name"
                ),
            }
        })?,
    };
    match stable_version.as_deref() {
        None | Some("") => Ok(None),
        Some(version) => Ok(Some(NewVersion {
            raw: version.to_string(),
            artifact_url: ecosystem,
        })),
    }
}

/// Resolve `package` through the distro-independent `projects/`
/// endpoint when the distro table has no row for it.
///
/// The projects endpoint keys on project name alone, so it is ambiguous
/// by construction -- a bare `zstd` lookup returns the crates.io crate
/// alongside the C library. Uniqueness is therefore the primary signal:
/// one project of that name is the answer, several is a real ambiguity.
///
/// `source_host` breaks a tie when there are several. It is a weak
/// signal on its own -- Anitya records the project's HOMEPAGE, which
/// routinely lives nowhere near the download host (gptfdisk releases on
/// sourceforge but homepages on rodsbooks.com) -- so it is never
/// required, only consulted. The match is suffix-wise, since the
/// download host is so often a subdomain of the project's
/// (`ftp.gnu.org` under `gnu.org`, `mirrors.edge.kernel.org` under
/// `kernel.org`).
///
/// Names compare case-insensitively: Anitya spells several projects
/// with capitals the distro package name does not (`LPeg` vs `lpeg`).
///
/// Best-effort throughout -- a failed fallback never masks the real
/// error, and a wrong guess still has to survive the artifact fetch,
/// which 404s loudly on a version that does not exist.
fn project_fallback(
    api_base: &str,
    package: &str,
    source_host: Option<&str>,
    fetcher: &dyn Fetcher,
) -> Option<(Option<String>, String)> {
    let url = format!(
        "{}/api/v2/projects/?name={}",
        api_base.trim_end_matches('/'),
        encode(package),
    );
    let resp = fetcher.get(&url).ok()?;
    if !resp.is_success() {
        return None;
    }
    let parsed: ProjectsJson = serde_json::from_str(&resp.body).ok()?;
    let named: Vec<ProjectItem> = parsed
        .items
        .into_iter()
        .filter(|i| i.name.eq_ignore_ascii_case(package))
        .collect();
    let hit = match named.len() {
        0 => return None,
        1 => named.into_iter().next()?,
        _ => {
            let host = source_host?;
            let mut on_host = named.into_iter().filter(|i| {
                [i.homepage.as_str(), i.ecosystem.as_str()]
                    .iter()
                    .any(|u| host_of(u).is_some_and(|h| same_site(h, host)))
            });
            let one = on_host.next()?;
            if on_host.next().is_some() {
                return None;
            }
            one
        }
    };
    let latest = hit
        .stable_versions
        .first()
        .or_else(|| hit.versions.first())
        .cloned();
    Some((latest, hit.homepage))
}

/// Two hosts belong to the same site when they are equal or one is a
/// dot-suffix of the other -- `ftp.gnu.org` and `gnu.org` are the same
/// project, `gnu.org` and `notgnu.org` are not.
fn same_site(a: &str, b: &str) -> bool {
    a == b
        || a.strip_suffix(b).is_some_and(|p| p.ends_with('.'))
        || b.strip_suffix(a).is_some_and(|p| p.ends_with('.'))
}

/// The host of an absolute http(s) url, `www.`-stripped so `www.gnu.org`
/// and `gnu.org` compare equal. `None` for anything that is not such a
/// url (Anitya's ecosystem field is sometimes a bare ecosystem name like
/// `crates.io`).
pub(crate) fn host_of(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split('/').next()?.split('@').next_back()?;
    let host = host.split(':').next()?;
    let host = host.strip_prefix("www.").unwrap_or(host);
    (!host.is_empty()).then_some(host)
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
    homepage: String,
    #[serde(default)]
    ecosystem: String,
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
        let v = poll("https://release-monitoring.org", "Fedora", "bash", None, &m)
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
        // "bash+x" matches no item, so the projects fallback runs too.
        let f = SeqFetcher::new(&[MAPPED, r#"{"items": []}"#]);
        let err = poll("https://rm.example/", "My Distro", "bash+x", None, &f);
        assert!(err.is_err());
        assert_eq!(
            f.urls.lock().unwrap()[0],
            "https://rm.example/api/v2/packages/?name=bash%2Bx&distribution=My%20Distro"
        );
    }

    #[test]
    fn empty_mapping_with_no_project_is_a_loud_error() {
        let f = SeqFetcher::new(&[r#"{"items": [], "total_items": 0}"#, r#"{"items": []}"#]);
        let err = poll("https://rm.example", "Fedora", "nosuch", None, &f).unwrap_err();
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
        let v = poll("https://rm.example", "Fedora", "bash", None, &m)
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
            assert_eq!(poll("https://rm.example", "Fedora", "x", None, &m).unwrap(), None);
        }
    }

    #[test]
    fn surfaces_non_2xx_as_http_status() {
        let m = MockFetcher::ok(503, "unavailable");
        let err = poll("https://rm.example", "Fedora", "bash", None, &m).unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 503, .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_malformed_json() {
        let m = MockFetcher::ok(200, "{nope");
        let err = poll("https://rm.example", "Fedora", "bash", None, &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }

    /// Answers a scripted sequence: the empty packages/ lookup, then
    /// the projects/ fallback.
    struct SeqFetcher {
        bodies: Mutex<Vec<&'static str>>,
        urls: Mutex<Vec<String>>,
    }

    impl SeqFetcher {
        fn new(bodies: &[&'static str]) -> Self {
            Self {
                bodies: Mutex::new(bodies.iter().rev().copied().collect()),
                urls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Fetcher for SeqFetcher {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            self.urls.lock().unwrap().push(url.to_string());
            let body = self.bodies.lock().unwrap().pop().expect("ran out of responses");
            Ok(HttpResponse {
                status: 200,
                body: body.into(),
            })
        }
    }

    const NO_MAPPING: &str = r#"{"items": [], "total_items": 0}"#;

    /// The real shape of the wget lookup that wedged in production:
    /// Anitya has no Fedora row, but the project exists and its
    /// homepage is exactly the host the recipe downloads from.
    const WGET_PROJECTS: &str = r#"{"items": [{
      "name": "wget",
      "backend": "GNU project",
      "ecosystem": "http://www.gnu.org/software/wget/",
      "homepage": "http://www.gnu.org/software/wget/",
      "stable_versions": ["1.25.0", "1.24.5", "1.21.4"],
      "versions": ["1.25.0", "1.24.5"]
    }]}"#;

    #[test]
    fn missing_distro_mapping_falls_back_to_the_matching_project() {
        let f = SeqFetcher::new(&[NO_MAPPING, WGET_PROJECTS]);
        let v = poll("https://rm.example", "Fedora", "wget", Some("gnu.org"), &f)
            .unwrap()
            .unwrap();
        // stable_versions is newest-first; the head is the latest.
        assert_eq!(v.raw, "1.25.0");
        let urls = f.urls.lock().unwrap().clone();
        assert_eq!(urls.len(), 2);
        assert!(urls[1].ends_with("/api/v2/projects/?name=wget"), "{}", urls[1]);
    }

    /// The homepage Anitya records routinely lives nowhere near the
    /// download host (gptfdisk releases on sourceforge, homepages on
    /// rodsbooks.com). A sole project of the right name is the answer
    /// regardless -- requiring a host match kept these permanently red.
    #[test]
    fn a_sole_project_resolves_without_any_host_agreement() {
        let f = SeqFetcher::new(&[NO_MAPPING, WGET_PROJECTS]);
        let v = poll("https://rm.example", "Fedora", "wget", Some("elsewhere.test"), &f)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "1.25.0");
    }

    /// Anitya capitalizes several projects the distro package name does
    /// not (`LPeg` vs `lpeg`).
    #[test]
    fn fallback_matches_the_project_name_case_insensitively() {
        let body = r#"{"items": [{
          "name": "LPeg", "homepage": "http://www.inf.puc-rio.br/~roberto/lpeg/",
          "stable_versions": ["1.1.0"]
        }]}"#;
        let f = SeqFetcher::new(&[NO_MAPPING, body]);
        let v = poll("https://rm.example", "Fedora", "lpeg", None, &f)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "1.1.0");
    }

    #[test]
    fn fallback_reports_when_no_project_carries_the_name() {
        let f = SeqFetcher::new(&[NO_MAPPING, r#"{"items": []}"#]);
        let err = poll("https://rm.example", "Fedora", "liburcu", None, &f).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("no unambiguous"), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }

    /// The zstd trap: several projects share the name, so the download
    /// host decides. `ftp.gnu.org` under `gnu.org` is the same site.
    #[test]
    fn an_ambiguous_name_is_decided_by_the_source_host() {
        let body = r#"{"items": [
          {"name": "zstd", "homepage": "https://crates.io/crates/zstd", "stable_versions": ["9.9"]},
          {"name": "zstd", "homepage": "https://gnu.org/zstd", "stable_versions": ["1.5.7"]}
        ]}"#;
        let f = SeqFetcher::new(&[NO_MAPPING, body]);
        let v = poll("https://rm.example", "Fedora", "zstd", Some("ftp.gnu.org"), &f)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "1.5.7");
    }

    #[test]
    fn an_ambiguous_name_with_no_host_agreement_stays_an_error() {
        let body = r#"{"items": [
          {"name": "zstd", "homepage": "https://crates.io/crates/zstd", "stable_versions": ["9.9"]},
          {"name": "zstd", "homepage": "https://example.org/b", "stable_versions": ["2.0"]}
        ]}"#;
        for host in [Some("elsewhere.test"), None] {
            let f = SeqFetcher::new(&[NO_MAPPING, body]);
            let err = poll("https://rm.example", "Fedora", "zstd", host, &f);
            assert!(matches!(err, Err(Error::BadResponse { .. })), "{err:?}");
        }
    }

    #[test]
    fn same_site_matches_subdomains_but_not_lookalike_domains() {
        assert!(same_site("gnu.org", "gnu.org"));
        assert!(same_site("ftp.gnu.org", "gnu.org"));
        assert!(same_site("gnu.org", "mirrors.edge.gnu.org"));
        assert!(!same_site("gnu.org", "notgnu.org"));
        assert!(!same_site("gnu.org", "example.org"));
    }

    #[test]
    fn fallback_falls_through_to_versions_when_no_stable_line() {
        let body = r#"{"items": [{
          "name": "x", "homepage": "https://example.org/x",
          "stable_versions": [], "versions": ["0.9", "0.8"]
        }]}"#;
        let f = SeqFetcher::new(&[NO_MAPPING, body]);
        let v = poll("https://rm.example", "Fedora", "x", Some("example.org"), &f)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "0.9");
    }

    #[test]
    fn host_of_strips_scheme_www_port_and_path() {
        assert_eq!(host_of("https://www.gnu.org/software/bash/"), Some("gnu.org"));
        assert_eq!(host_of("http://gnu.org"), Some("gnu.org"));
        assert_eq!(host_of("https://example.org:8443/x"), Some("example.org"));
        // Anitya's ecosystem field is sometimes a bare name, not a url.
        assert_eq!(host_of("crates.io"), None);
        assert_eq!(host_of(""), None);
        assert_eq!(host_of("https://"), None);
    }
}
