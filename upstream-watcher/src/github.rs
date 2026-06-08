//! GitHub releases polling backend.
//!
//! Hits `{api_base}/repos/{owner}/{repo}/releases/latest`. GitHub
//! returns the most recent non-draft, non-prerelease release as a
//! single JSON object. We pull `tag_name` (the version string) and
//! `tarball_url` (the source archive URL).
//!
//! 404 is treated as "no releases yet" -> `Ok(None)`, not a hard
//! error: an upstream that uses the GitHub Releases UI lazily, or
//! a freshly forked repo, both 404 here legitimately.

use serde::Deserialize;

use crate::error::Error;
use crate::fetcher::Fetcher;
use crate::version::NewVersion;

#[derive(Debug, Deserialize)]
struct ReleaseJson {
    tag_name: String,
    tarball_url: String,
}

/// Poll a single GitHub repository's latest release.
///
/// `api_base` is the GitHub API root (typically
/// `https://api.github.com`, or a GitHub Enterprise URL). `repo` is
/// `owner/name`.
pub(crate) fn poll(
    api_base: &str,
    repo: &str,
    fetcher: &dyn Fetcher,
) -> Result<Option<NewVersion>, Error> {
    let url = format!(
        "{}/repos/{}/releases/latest",
        api_base.trim_end_matches('/'),
        repo,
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
    let parsed: ReleaseJson = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url: url.clone(),
        source,
    })?;
    if parsed.tag_name.is_empty() {
        return Err(Error::BadResponse {
            url,
            message: "tag_name was empty".into(),
        });
    }
    if parsed.tarball_url.is_empty() {
        return Err(Error::BadResponse {
            url,
            message: "tarball_url was empty".into(),
        });
    }
    Ok(Some(NewVersion {
        raw: parsed.tag_name,
        artifact_url: parsed.tarball_url,
    }))
}

#[derive(Debug, Deserialize)]
struct TagJson {
    name: String,
}

/// Best-effort recent tag history for branch detection: one page of
/// `/repos/{repo}/tags` (up to 100), enough to expose parallel
/// release series. Returns the raw tag names; the comparator
/// normalizes them. Used lazily, only to assess a planned bump, so
/// the extra unauthenticated request is rare. A 404 (no tags) is an
/// empty history, not an error.
pub(crate) fn history(
    api_base: &str,
    repo: &str,
    fetcher: &dyn Fetcher,
) -> Result<Vec<String>, Error> {
    let url = format!(
        "{}/repos/{}/tags?per_page=100",
        api_base.trim_end_matches('/'),
        repo,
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
    let parsed: Vec<TagJson> = serde_json::from_str(&resp.body).map_err(|source| Error::Json {
        url,
        source,
    })?;
    Ok(parsed.into_iter().map(|t| t.name).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::HttpResponse;
    use std::sync::Mutex;

    /// In-memory fetcher: maps URL -> canned response.
    struct MockFetcher {
        responses: Mutex<Vec<(String, Result<HttpResponse, Error>)>>,
        last_url: Mutex<Option<String>>,
    }

    impl MockFetcher {
        fn ok(status: u16, body: &str) -> Self {
            Self {
                responses: Mutex::new(vec![(
                    String::new(),
                    Ok(HttpResponse {
                        status,
                        body: body.into(),
                    }),
                )]),
                last_url: Mutex::new(None),
            }
        }

        fn err(err: Error) -> Self {
            Self {
                responses: Mutex::new(vec![(String::new(), Err(err))]),
                last_url: Mutex::new(None),
            }
        }
    }

    impl Fetcher for MockFetcher {
        fn get(&self, url: &str) -> Result<HttpResponse, Error> {
            *self.last_url.lock().unwrap() = Some(url.to_string());
            let mut q = self.responses.lock().unwrap();
            let (_, r) = q.remove(0);
            // Clone the response since Error isn't Clone. We only
            // ever pop one in these tests.
            match r {
                Ok(r) => Ok(r),
                Err(e) => Err(e),
            }
        }
    }

    const SAMPLE_OK: &str = r#"{
      "tag_name": "v1.4.21",
      "tarball_url": "https://api.github.com/repos/owner/repo/tarball/v1.4.21",
      "name": "Release 1.4.21",
      "draft": false,
      "prerelease": false
    }"#;

    #[test]
    fn parses_tag_and_tarball_url() {
        let m = MockFetcher::ok(200, SAMPLE_OK);
        let v = poll("https://api.github.com", "owner/repo", &m)
            .unwrap()
            .unwrap();
        assert_eq!(v.raw, "v1.4.21");
        assert_eq!(
            v.artifact_url,
            "https://api.github.com/repos/owner/repo/tarball/v1.4.21"
        );
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://api.github.com/repos/owner/repo/releases/latest")
        );
    }

    #[test]
    fn trims_trailing_slash_on_api_base() {
        let m = MockFetcher::ok(200, SAMPLE_OK);
        poll("https://api.github.com/", "owner/repo", &m).unwrap();
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://api.github.com/repos/owner/repo/releases/latest")
        );
    }

    #[test]
    fn returns_none_on_404() {
        let m = MockFetcher::ok(404, "{\"message\":\"Not Found\"}");
        assert_eq!(
            poll("https://api.github.com", "owner/repo", &m).unwrap(),
            None
        );
    }

    #[test]
    fn history_returns_tag_names_from_the_tags_endpoint() {
        let body = r#"[
          {"name": "v1.4.6", "commit": {"sha": "a"}},
          {"name": "v1.4.5", "commit": {"sha": "b"}},
          {"name": "v1.3.0", "commit": {"sha": "c"}}
        ]"#;
        let m = MockFetcher::ok(200, body);
        let tags = history("https://api.github.com", "owner/repo", &m).unwrap();
        assert_eq!(tags, vec!["v1.4.6", "v1.4.5", "v1.3.0"]);
        assert_eq!(
            m.last_url.lock().unwrap().as_deref(),
            Some("https://api.github.com/repos/owner/repo/tags?per_page=100")
        );
    }

    #[test]
    fn history_404_is_empty_not_error() {
        let m = MockFetcher::ok(404, "{\"message\":\"Not Found\"}");
        assert!(history("https://api.github.com", "owner/repo", &m).unwrap().is_empty());
    }

    #[test]
    fn history_surfaces_non_2xx() {
        let m = MockFetcher::ok(503, "");
        let err = history("https://api.github.com", "owner/repo", &m).unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: 503, .. }), "{err:?}");
    }

    #[test]
    fn surfaces_non_2xx_as_http_status() {
        let m = MockFetcher::ok(503, "Service Unavailable");
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        match err {
            Error::HttpStatus { status, .. } => assert_eq!(status, 503),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn surfaces_transport_error() {
        let m = MockFetcher::err(Error::Http {
            url: "x".into(),
            source: "boom".into(),
        });
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
    }

    #[test]
    fn rejects_malformed_json() {
        let m = MockFetcher::ok(200, "{not json");
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }

    #[test]
    fn rejects_missing_required_fields() {
        let m = MockFetcher::ok(200, r#"{"tag_name": "v1.0"}"#);
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        assert!(matches!(err, Error::Json { .. }), "{err:?}");
    }

    #[test]
    fn rejects_empty_tag_name() {
        let m = MockFetcher::ok(
            200,
            r#"{"tag_name": "", "tarball_url": "https://x/tarball"}"#,
        );
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("tag_name"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rejects_empty_tarball_url() {
        let m = MockFetcher::ok(200, r#"{"tag_name": "v1.0", "tarball_url": ""}"#);
        let err = poll("https://api.github.com", "owner/repo", &m).unwrap_err();
        match err {
            Error::BadResponse { message, .. } => {
                assert!(message.contains("tarball_url"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
}
