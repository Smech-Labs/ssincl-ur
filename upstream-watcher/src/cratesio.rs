//! crates.io polling backend.
//!
//! Hits `{api_base}/api/v1/crates/{name}`. crates.io returns a JSON object
//! whose `crate.max_stable_version` is the newest non-prerelease version --
//! a single value, exactly like GitHub's `releases/latest`, so no history
//! comparator is needed for the common poll. The source archive is the
//! immutable `.crate` at `{api_base}/api/v1/crates/{name}/{version}/download`.
//!
//! A crate that has only prerelease versions has a null `max_stable_version`
//! -> `Ok(None)` (nothing to bump to yet), not an error.

use serde::Deserialize;

use crate::error::Error;
use crate::fetcher::Fetcher;
use crate::version::NewVersion;

#[derive(Debug, Deserialize)]
struct CrateResponse {
    #[serde(rename = "crate")]
    crate_: CrateJson,
    #[serde(default)]
    versions: Vec<VersionJson>,
}

#[derive(Debug, Deserialize)]
struct CrateJson {
    #[serde(default)]
    max_stable_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VersionJson {
    num: String,
}

fn download_url(api_base: &str, crate_name: &str, version: &str) -> String {
    format!(
        "{}/api/v1/crates/{}/{}/download",
        api_base.trim_end_matches('/'),
        crate_name,
        version,
    )
}

/// Poll a crate's newest stable version.
pub(crate) fn poll(
    api_base: &str,
    crate_name: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let url = format!(
        "{}/api/v1/crates/{}",
        api_base.trim_end_matches('/'),
        crate_name,
    );
    let resp = fetcher.get(&url)?;
    if resp.status == 404 {
        return Ok(None);
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url,
            status: resp.status,
        });
    }
    let parsed: CrateResponse = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url: url.clone(),
        source,
    })?;
    // A crate with only prereleases has no stable version yet.
    let Some(version) = parsed.crate_.max_stable_version.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    Ok(Some(NewVersion {
        artifact_url: download_url(api_base, crate_name, &version),
        raw: version,
    }))
}

/// Recent version history for branch detection: the `versions` array's `num`
/// fields (crates.io returns the full published list). A 404 is empty, not an
/// error.
pub(crate) fn history(
    api_base: &str,
    crate_name: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    let url = format!(
        "{}/api/v1/crates/{}",
        api_base.trim_end_matches('/'),
        crate_name,
    );
    let resp = fetcher.get(&url)?;
    if resp.status == 404 {
        return Ok(Vec::new());
    }
    if !resp.is_success() {
        return Err(Error::HttpStatus {
            url,
            status: resp.status,
        });
    }
    let parsed: CrateResponse = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url,
        source,
    })?;
    Ok(parsed.versions.into_iter().map(|v| v.num).collect())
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
            self.response.lock().unwrap().take().unwrap()
        }
    }

    const SAMPLE: &str = r#"{
      "crate": { "max_version": "1.0.200", "max_stable_version": "1.0.200", "newest_version": "1.0.200" },
      "versions": [ {"num": "1.0.200"}, {"num": "1.0.199"} ]
    }"#;

    #[test]
    fn parses_max_stable_version_and_builds_download_url() {
        let m = MockFetcher::ok(200, SAMPLE);
        let v = poll("https://crates.io", "serde", &m).unwrap().unwrap();
        assert_eq!(v.raw, "1.0.200");
        assert_eq!(
            v.artifact_url,
            "https://crates.io/api/v1/crates/serde/1.0.200/download"
        );
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://crates.io/api/v1/crates/serde")
        );
    }

    #[test]
    fn trims_trailing_slash_on_api_base() {
        let m = MockFetcher::ok(200, SAMPLE);
        poll("https://crates.io/", "serde", &m).unwrap();
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://crates.io/api/v1/crates/serde")
        );
    }

    #[test]
    fn returns_none_on_404() {
        let m = MockFetcher::ok(404, "{\"errors\":[]}");
        assert_eq!(poll("https://crates.io", "nope", &m).unwrap(), None);
    }

    #[test]
    fn prerelease_only_crate_has_no_stable_version() {
        let body = r#"{ "crate": { "max_stable_version": null, "max_version": "2.0.0-rc.1" }, "versions": [] }"#;
        let m = MockFetcher::ok(200, body);
        assert_eq!(poll("https://crates.io", "early", &m).unwrap(), None);
    }

    #[test]
    fn history_returns_version_nums() {
        let m = MockFetcher::ok(200, SAMPLE);
        let hist = history("https://crates.io", "serde", &m).unwrap();
        assert_eq!(hist, vec!["1.0.200", "1.0.199"]);
    }

    #[test]
    fn surfaces_non_2xx_as_http_status() {
        let m = MockFetcher::ok(503, "");
        let err = poll("https://crates.io", "serde", &m).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
    }

    #[test]
    fn rejects_malformed_json() {
        let m = MockFetcher::ok(200, "{not json");
        let err = poll("https://crates.io", "serde", &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }
}
