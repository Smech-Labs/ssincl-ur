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
}

impl UreqFetcher {
    pub fn new() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .user_agent(concat!(
                    "upstream-watcher/",
                    env!("CARGO_PKG_VERSION")
                ))
                .build(),
        }
    }
}

impl Default for UreqFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetcher for UreqFetcher {
    fn get(&self, url: &str) -> Result<HttpResponse, Error> {
        let resp = match self.agent.get(url).call() {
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
