//! MetaCPAN polling backend.
//!
//! Hits `{api_base}/v1/release/{distribution}`, which returns the one
//! release MetaCPAN marks `status: latest` for that distribution -- a
//! single value like GitHub's `releases/latest` or crates.io's
//! `max_stable_version`, so the common poll needs no history comparator.
//!
//! **The artifact url is why this backend exists.** Every other backend can
//! fall back to substituting a new version into the recipe's pinned url,
//! because the rest of the path is stable. A CPAN url is not derivable that
//! way: the archive lives under the uploading author's id
//! (`/authors/id/E/ET/ETHER/File-ShareDir-Install-0.14.tar.gz`), and
//! maintainership moves between releases -- so a bump can change
//! `/E/ET/ETHER/` to some other author's triple with nothing in the version
//! to predict it from. MetaCPAN answers with the real `download_url`, which
//! rides `NewVersion::artifact_url` and is what the fetch falls back to when
//! the substituted url 404s.
//!
//! A TRIAL upload (`maturity: developer`, versions like `1.36_01`) is not a
//! release: it yields `Ok(None)` (nothing stable to bump to), the same shape
//! crates.io uses for a prerelease-only crate.
//!
//! Not consumed yet: the release JSON also carries `checksum_sha256` for the
//! archive. The watcher hashes the bytes it actually downloads, which is the
//! stronger position, but the API value is an independent attestation worth
//! cross-checking if `NewVersion` ever grows a field for it.

use serde::Deserialize;

use crate::error::Error;
use crate::fetcher::Fetcher;
use crate::version::NewVersion;

/// One release row. Shared by the single-release and versions endpoints;
/// every field is optional so a shape change degrades to "no usable
/// release" rather than a parse error on an unrelated key.
#[derive(Debug, Deserialize)]
struct Release {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    maturity: Option<String>,
    #[serde(default)]
    authorized: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct VersionsResponse {
    #[serde(default)]
    releases: Vec<Release>,
}

/// A real, bumpable release: MetaCPAN's own maturity vocabulary, plus the
/// authorization flag (an upload by someone without the distribution's
/// permissions is visible on CPAN but is not that distribution's release).
/// `authorized` absent means the endpoint does not report it -- treat as
/// authorized rather than dropping every row.
fn is_release(r: &Release) -> bool {
    r.maturity.as_deref() == Some("released") && r.authorized != Some(false)
}

fn release_url(api_base: &str, path: &str) -> String {
    format!("{}/v1/release/{}", api_base.trim_end_matches('/'), path)
}

fn get(url: &str, fetcher: &dyn Fetcher) -> Result<Option<String>, Error> {
    let resp = fetcher.get(url)?;
    if resp.status == 404 {
        return Ok(None);
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url: url.to_string(),
            status: resp.status,
        });
    }
    Ok(Some(resp.body))
}

/// Poll a distribution's current release.
pub(crate) fn poll(
    api_base: &str,
    distribution: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let url = release_url(api_base, distribution);
    let Some(body) = get(&url, fetcher)? else {
        return Ok(None);
    };
    let parsed: Release = serde_json::from_str(&body).map_err(|source| Error::Json {
        url: url.clone(),
        source,
    })?;
    if !is_release(&parsed) {
        return Ok(None);
    }
    let (Some(version), Some(artifact_url)) = (parsed.version, parsed.download_url) else {
        return Ok(None);
    };
    if version.is_empty() || artifact_url.is_empty() {
        return Ok(None);
    }
    Ok(Some(NewVersion {
        artifact_url,
        raw: version,
    }))
}

/// Release history for branch detection: `{api_base}/v1/release/versions/
/// {distribution}`, which returns every release of the distribution. TRIAL
/// and unauthorized uploads are dropped -- they are not versions the
/// watcher would ever bump to, so counting them would skew the series
/// evidence. A 404 is empty, not an error.
pub(crate) fn history(
    api_base: &str,
    distribution: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    let url = release_url(api_base, &format!("versions/{distribution}"));
    let Some(body) = get(&url, fetcher)? else {
        return Ok(Vec::new());
    };
    let parsed: VersionsResponse = serde_json::from_str(&body).map_err(|source| Error::Json {
        url,
        source,
    })?;
    Ok(parsed
        .releases
        .into_iter()
        .filter(is_release)
        .filter_map(|r| r.version)
        .filter(|v| !v.is_empty())
        .collect())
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

        fn url(&self) -> Option<String> {
            self.last_url.lock().unwrap().clone()
        }
    }

    impl Fetcher for MockFetcher {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            *self.last_url.lock().unwrap() = Some(url.to_string());
            self.response.lock().unwrap().take().unwrap()
        }
    }

    /// Trimmed from the live response for Class-Inspector.
    const SAMPLE: &str = r#"{
      "name": "Class-Inspector-1.36",
      "distribution": "Class-Inspector",
      "version": "1.36",
      "status": "latest",
      "maturity": "released",
      "authorized": true,
      "author": "PLICEASE",
      "date": "2019-07-19T12:36:51",
      "checksum_sha256": "cc295d23a472687c24489d58226ead23b9fdc2588e522f0b5f0747741700694e",
      "download_url": "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36.tar.gz"
    }"#;

    #[test]
    fn parses_version_and_takes_the_download_url_verbatim() {
        let m = MockFetcher::ok(200, SAMPLE);
        let v = poll("https://fastapi.metacpan.org", "Class-Inspector", &m)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "1.36");
        // Not derived: the author triple is only knowable from the API.
        assert_eq!(
            v.artifact_url,
            "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36.tar.gz"
        );
        assert_eq!(
            m.url().as_deref(),
            Some("https://fastapi.metacpan.org/v1/release/Class-Inspector")
        );
    }

    #[test]
    fn trims_trailing_slash_on_api_base() {
        let m = MockFetcher::ok(200, SAMPLE);
        poll("https://fastapi.metacpan.org/", "Class-Inspector", &m).unwrap();
        assert_eq!(
            m.url().as_deref(),
            Some("https://fastapi.metacpan.org/v1/release/Class-Inspector")
        );
    }

    #[test]
    fn returns_none_on_404() {
        let m = MockFetcher::ok(404, r#"{"code":404,"message":"Not found"}"#);
        assert_eq!(poll("https://fastapi.metacpan.org", "No-Such-Dist", &m).unwrap(), None);
    }

    #[test]
    fn a_trial_upload_is_not_a_release() {
        let body = r#"{ "version": "1.36_01", "maturity": "developer", "authorized": true,
                        "download_url": "https://cpan.metacpan.org/authors/id/P/PL/PLICEASE/Class-Inspector-1.36_01.tar.gz" }"#;
        let m = MockFetcher::ok(200, body);
        assert_eq!(poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap(), None);
    }

    #[test]
    fn an_unauthorized_upload_is_not_a_release() {
        let body = r#"{ "version": "9.99", "maturity": "released", "authorized": false,
                        "download_url": "https://cpan.metacpan.org/authors/id/S/SQ/SQUATTER/Class-Inspector-9.99.tar.gz" }"#;
        let m = MockFetcher::ok(200, body);
        assert_eq!(poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap(), None);
    }

    #[test]
    fn a_release_with_no_download_url_yields_nothing_to_fetch() {
        let body = r#"{ "version": "1.36", "maturity": "released" }"#;
        let m = MockFetcher::ok(200, body);
        assert_eq!(poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap(), None);
    }

    #[test]
    fn an_empty_version_or_download_url_yields_nothing() {
        for body in [
            r#"{ "version": "", "maturity": "released", "download_url": "https://cpan.metacpan.org/x-1.36.tar.gz" }"#,
            r#"{ "version": "1.36", "maturity": "released", "download_url": "" }"#,
        ] {
            let m = MockFetcher::ok(200, body);
            assert_eq!(poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap(), None, "{body}");
        }
    }

    #[test]
    fn surfaces_non_2xx_as_http_status() {
        let m = MockFetcher::ok(503, "");
        let err = poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
    }

    #[test]
    fn rejects_malformed_json() {
        let m = MockFetcher::ok(200, "{not json");
        let err = poll("https://fastapi.metacpan.org", "Class-Inspector", &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }

    const VERSIONS: &str = r#"{
      "releases": [
        { "version": "2.59", "maturity": "released",  "authorized": true },
        { "version": "2.47_01", "maturity": "developer", "authorized": true },
        { "version": "2.47", "maturity": "released",  "authorized": true },
        { "version": "2.46", "maturity": "released",  "authorized": false }
      ]
    }"#;

    #[test]
    fn history_keeps_only_authorized_releases() {
        let m = MockFetcher::ok(200, VERSIONS);
        let hist = history("https://fastapi.metacpan.org", "XML-Parser", &m).unwrap();
        assert_eq!(hist, vec!["2.59", "2.47"]);
        assert_eq!(
            m.url().as_deref(),
            Some("https://fastapi.metacpan.org/v1/release/versions/XML-Parser")
        );
    }

    #[test]
    fn history_is_empty_on_404() {
        let m = MockFetcher::ok(404, "{}");
        assert!(history("https://fastapi.metacpan.org", "No-Such-Dist", &m)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn history_surfaces_non_2xx() {
        let m = MockFetcher::ok(500, "");
        let err = history("https://fastapi.metacpan.org", "XML-Parser", &m).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 500, .. }), "{err:?}");
    }
}
