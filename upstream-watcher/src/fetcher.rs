//! HTTP fetcher abstraction.
//!
//! Polling backends call into a [`Fetcher`] rather than ureq
//! directly so that tests can inject canned responses without
//! hitting the network. The default real implementation is
//! [`UreqFetcher`].

use std::time::Duration;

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
        Self { agent: agent(API_TIMEOUT), token }
    }
}

pub(crate) const API_TIMEOUT: Duration = Duration::from_secs(60);

/// A stalled or byte-dripping server would otherwise block the
/// single-threaded scheduler pass forever; `overall` bounds a trickle.
pub(crate) fn agent(overall: Duration) -> ureq::Agent {
    system_tls::apply(ureq::AgentBuilder::new())
        .user_agent(&version_stamp::stamp("upstream-watcher"))
        .timeout_connect(Duration::from_secs(15).min(overall))
        .timeout_read(Duration::from_secs(60).min(overall))
        .timeout(overall)
        .build()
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
    fn the_github_token_comes_from_the_environment() {
        if let Ok(want) = std::env::var("UW_TOKEN_PROBE") {
            assert_eq!(format!("{:?}", github_token_from_env()), want);
            return;
        }
        let exe = std::env::current_exe().unwrap();
        for (github, gh, want) in [
            (Some("tok"), Some("alt"), "Some(\"tok\")"),
            (Some(""), Some("alt"), "Some(\"alt\")"),
            (None, Some("alt"), "Some(\"alt\")"),
            (Some(""), Some(""), "None"),
            (None, None, "None"),
        ] {
            let mut cmd = std::process::Command::new(&exe);
            cmd.args(["--exact", "fetcher::tests::the_github_token_comes_from_the_environment"])
                .env_remove("GITHUB_TOKEN")
                .env_remove("GH_TOKEN")
                .env("UW_TOKEN_PROBE", want);
            if let Some(v) = github {
                cmd.env("GITHUB_TOKEN", v);
            }
            if let Some(v) = gh {
                cmd.env("GH_TOKEN", v);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "GITHUB_TOKEN={github:?} GH_TOKEN={gh:?}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        }
    }

    #[test]
    fn with_token_constructs_either_way() {
        // Smoke: constructs without panicking; the host-scoping above
        // is the security-critical part.
        let _ = UreqFetcher::with_token(None);
        let _ = UreqFetcher::with_token(Some("ghp_x".into()));
    }

    #[test]
    fn a_server_that_never_answers_times_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = std::thread::spawn(move || {
            let conn = listener.accept();
            std::thread::sleep(Duration::from_secs(1));
            drop(conn);
        });
        let f = UreqFetcher { agent: agent(Duration::from_millis(300)), token: None };
        let start = std::time::Instant::now();
        let err = f.get(&format!("http://{addr}/x")).unwrap_err();
        assert!(matches!(err, Error::Http { .. }), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
        hold.join().unwrap();
    }
}
