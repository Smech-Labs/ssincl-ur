use crate::error::Error;
use autobuilder_api::Role;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The subset of the layout snapshot this tool reads. Deliberately partial:
/// the dispatcher is `api_stable = false`, so unknown fields are ignored
/// rather than turned into a parse failure on the next daemon release.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub repos: Vec<Repo>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Repo {
    pub name: String,
    /// Set for a federated mirror. A mirror is read-only and must never
    /// carry a signing key.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub realizes: Option<String>,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub buildroot_repo: Option<String>,
    pub trust: Trust,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Trust {
    pub trust_root_path: String,
    pub has_signing_key: bool,
    #[serde(default)]
    pub trust_root_present: bool,
    /// Where the daemon expects this repo's seed, when the deployment gates
    /// keys through a `trust_key_dir`. This tool never derives that path
    /// itself; every script it replaces did, and every one of them named a
    /// directory the deployment has since moved off.
    #[serde(default)]
    pub signing_key_path: Option<String>,
}

impl Repo {
    pub fn federated(&self) -> bool {
        self.url.is_some()
    }
}

/// The two layout operations this tool needs. A trait so the ceremonies are
/// testable without a running daemon: the seed path comes out of the
/// snapshot, so a fake pointing at a temp dir exercises the real apply path.
pub trait LayoutApi {
    fn snapshot(&self) -> Result<Snapshot, Error>;

    /// `POST /api/v1/layout/reload-trust` -- re-read the gated key directory
    /// into the live topology. Returns the resulting snapshot.
    fn reload_trust(&self) -> Result<Snapshot, Error>;
}

/// Talks to the daemon over its Unix socket, minting a short-lived token per
/// call from the deployment's auth seed.
pub struct Uds {
    socket: PathBuf,
    auth_seed: PathBuf,
}

impl Uds {
    pub fn new(layout: &deploy_env::Layout) -> Uds {
        Uds {
            socket: layout.socket("api"),
            auth_seed: layout.key_file("auth.seed"),
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// A token good for two minutes. Short because this process is
    /// interactive and long-lived; the token should not outlive the call.
    fn token(&self, role: Role) -> Result<String, Error> {
        let seed =
            std::fs::read_to_string(&self.auth_seed).map_err(|e| Error::io(&self.auth_seed, e))?;
        dispatch_token::mint_token(seed.trim(), role, "dispatch-tui", 120)
            .map_err(|e| Error::Mint(e.to_string()))
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        role: Role,
        body: Option<&[u8]>,
    ) -> Result<Snapshot, Error> {
        let bearer = format!("Bearer {}", self.token(role)?);
        let mut headers: Vec<(&str, &str)> = vec![("authorization", &bearer)];
        if body.is_some() {
            headers.push(("content-type", "application/json"));
        }
        let resp = uds_http::Client::new(&self.socket)
            .timeout(Duration::from_secs(60))
            .request(method, path, &headers, body)
            .map_err(|source| Error::Unreachable {
                socket: self.socket.clone(),
                source,
            })?;
        if resp.status != 200 {
            return Err(Error::Api {
                method: method.to_string(),
                path: path.to_string(),
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(400)
                    .collect(),
            });
        }
        serde_json::from_slice(&resp.body).map_err(|e| Error::Wire(e.to_string()))
    }
}

impl LayoutApi for Uds {
    fn snapshot(&self) -> Result<Snapshot, Error> {
        self.call("GET", "/api/v1/layout", Role::Viewer, None)
    }

    fn reload_trust(&self) -> Result<Snapshot, Error> {
        self.call(
            "POST",
            "/api/v1/layout/reload-trust",
            Role::Admin,
            Some(b""),
        )
    }
}
