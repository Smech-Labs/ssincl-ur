//! HTTP fetcher abstraction.
//!
//! Polling backends call into a [`Fetcher`] rather than ureq
//! directly so that tests can inject canned responses without
//! hitting the network. The default real implementation is
//! [`UreqFetcher`].

use crate::error::Error;

/// Response from a single HTTP GET.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Minimal HTTP-GET interface used by polling backends.
///
/// Implementations must be `Send + Sync` so they can be shared
/// across the watcher's per-upstream loops.
pub trait Fetcher: Send + Sync {
    /// Issue an HTTP GET. Returns the response on any HTTP status
    /// (the backend decides what counts as a failure). Transport
    /// errors -- DNS, TLS, connection refused, body read -- come
    /// back as [`Error::Http`].
    fn get(&self, url: &str) -> Result<HttpResponse, Error>;
}

/// Real fetcher backed by ureq.
pub struct UreqFetcher {
    agent: ureq::Agent,
    /// GitHub API token, attached only to `api.github.com` requests.
    token: Option<String>,
}

impl UreqFetcher {
    /// Read the GitHub token from the environment (see
    /// [`github_token_from_env`]). Unauthenticated when unset.
    pub fn new() -> Self {
        Self::with_token(github_token_from_env())
    }

    /// Construct with an explicit token (`None` = unauthenticated).
    pub fn with_token(token: Option<String>) -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .user_agent(concat!("upstream-watcher/", env!("CARGO_PKG_VERSION")))
                .build(),
            token,
        }
    }
}

/// The GitHub API token from the environment: `GITHUB_TOKEN`, then
/// `GH_TOKEN` (the `gh` CLI's variable). Empty values count as unset.
/// Authenticated polling lifts GitHub's 60 req/hr unauthenticated
/// ceiling to 5000 req/hr -- set it in the service `deploy.env`.
pub fn github_token_from_env() -> Option<String> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Host of an `http(s)://` URL (no port stripping needed for the one
/// host this gates on).
fn host_of(url: &str) -> Option<&str> {
    let after_scheme = url.split_once("://")?.1;
    Some(after_scheme.split(['/', '?', '#']).next().unwrap_or(after_scheme))
}

/// Is this a GitHub REST API request? The token is attached ONLY to
/// these -- never to Anitya, a directory-index host, or (above all) an
/// artifact mirror, where leaking a credential would be a real bug.
fn is_github_api(url: &str) -> bool {
    host_of(url) == Some("api.github.com")
}

impl Default for UreqFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetcher for UreqFetcher {
    fn get(&self, url: &str) -> Result<HttpResponse, Error> {
        let mut req = self.agent.get(url);
        if let Some(token) = &self.token {
            if is_github_api(url) {
                req = req.set("Authorization", &format!("Bearer {token}"));
            }
        }
        let resp = match req.call() {
            Ok(r) => r,
            // ureq returns Err(Status(code, response)) for non-2xx,
            // which we want to surface as a real HttpResponse so
            // backends can branch on 404 vs 500 etc.
            Err(ureq::Error::Status(_, r)) => r,
            Err(source) => {
                return Err(Error::Http {
                    url: url.to_string(),
                    source: Box::new(source),
                });
            }
        };
        let status = resp.status();
        let body = resp.into_string().map_err(|source| Error::Http {
            url: url.to_string(),
            source: Box::new(source),
        })?;
        Ok(HttpResponse { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_gates_on_the_github_api_host_only() {
        assert!(is_github_api("https://api.github.com/repos/o/r/tags?per_page=100"));
        assert!(is_github_api("http://api.github.com/repos/o/r/releases/latest"));
        // NOT the API: tarball mirror, the web host, Anitya, a listing.
        assert!(!is_github_api("https://github.com/o/r/releases/download/v1/x.tar.gz"));
        assert!(!is_github_api("https://codeload.github.com/o/r/tar.gz/v1"));
        assert!(!is_github_api("https://release-monitoring.org/api/v2/projects/?name=x"));
        assert!(!is_github_api("https://libisl.sourceforge.io/"));
        assert!(!is_github_api("https://kernel.org/pub/x.tar.xz"));
        // A look-alike host must not match.
        assert!(!is_github_api("https://api.github.com.evil.example/x"));
        assert!(!is_github_api("not a url"));
    }

    #[test]
    fn host_of_extracts_the_authority() {
        assert_eq!(host_of("https://api.github.com/x"), Some("api.github.com"));
        assert_eq!(host_of("https://h/"), Some("h"));
        assert_eq!(host_of("https://h"), Some("h"));
        assert_eq!(host_of("https://h?q"), Some("h"));
        assert_eq!(host_of("no-scheme"), None);
    }

    #[test]
    fn with_token_constructs_either_way() {
        // Smoke: constructs without panicking; the host-scoping above
        // is the security-critical part.
        let _ = UreqFetcher::with_token(None);
        let _ = UreqFetcher::with_token(Some("ghp_x".into()));
    }
}
