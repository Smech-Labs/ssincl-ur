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
    #[serde(default)]
    pub scratch_floor: bool,
    #[serde(default)]
    pub watch: Watch,
    pub trust: Trust,
}

/// Per-watcher opt-out flags. `malware` gates a build criterion rather than
/// a watcher, but the daemon groups it here and so does this.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
pub struct Watch {
    #[serde(default)]
    pub upstream: bool,
    #[serde(default)]
    pub cve: bool,
    #[serde(default)]
    pub bump: bool,
    #[serde(default)]
    pub malware: bool,
}

impl Watch {
    pub fn any(&self) -> bool {
        self.upstream || self.cve || self.bump || self.malware
    }

    pub fn all(&self) -> bool {
        self.upstream && self.cve && self.bump && self.malware
    }
}

/// One in-flight job, joined to the stage repo its run targets. The daemon
/// filters jobs by run and registry but not by repo, so the join happens
/// here -- the same one `converge_gate::in_flight_blockers` does server-side
/// to decide whether to refuse a mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlight {
    pub job_id: String,
    pub run_id: String,
    pub repo: String,
    pub recipe: String,
    pub state: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Job {
    pub id: String,
    pub run_id: String,
    #[serde(default)]
    pub recipe: String,
    #[serde(default)]
    pub state: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Run {
    pub id: String,
    #[serde(default)]
    pub stage_repo: String,
}

/// One `(registry, repo)` convergence status. Only the counts are kept:
/// the daemon returns every recipe name in each partition, which on this
/// deployment is thousands of strings the console has no use for.
///
/// The daemon's own vocabulary, kept verbatim, because it has already
/// decided what each state means: `unrealized` and `unsigned_repo` are
/// configuration rather than failure, `blocked` is transient waiting, and
/// `cycles` is the one that can never resolve on its own.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct Converge {
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub unrealized: bool,
    #[serde(default)]
    pub unsigned_repo: bool,
    #[serde(default, deserialize_with = "count")]
    pub built: usize,
    #[serde(default, deserialize_with = "count")]
    pub buildable: usize,
    #[serde(default, deserialize_with = "count")]
    pub blocked: usize,
    #[serde(default, deserialize_with = "count")]
    pub suppressed: usize,
    #[serde(default, deserialize_with = "count")]
    pub cycles: usize,
}

/// Deserialize a list as its length, discarding the elements.
fn count<'de, D: serde::Deserializer<'de>>(de: D) -> Result<usize, D::Error> {
    let v: Vec<serde::de::IgnoredAny> = serde::Deserialize::deserialize(de)?;
    Ok(v.len())
}

/// A sparse repo patch. Every field is a `double_option` on the wire: absent
/// leaves the field alone, `null` clears it. Serializing `Some(None)` as
/// `null` is the only way to say "unset", which is exactly what tearing a
/// repo out of the topology needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RepoPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realizes: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buildroot_repo: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_upstream: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_cve: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_bump: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch_malware: Option<bool>,
}

/// A stage repo to create. Only the fields a floor needs: the bless ceremony
/// puts a retired round back long enough to attest against it, and a repo that
/// realizes nothing and is not primary is exactly a floor -- nothing converges
/// into it, so re-adding one cannot start a build.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepoCreate {
    pub name: String,
    pub root: std::path::PathBuf,
    pub trust_root_path: std::path::PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realizes: Option<String>,
    pub primary: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buildroot_repo: Option<String>,
    pub watch_upstream: bool,
    pub watch_cve: bool,
    pub watch_bump: bool,
}

/// The daemon's answer to a round evaluation, externally tagged the way
/// `dispatcher::round::RoundOutcome` serializes. Only the two terminal
/// variants carry anything this crate reads; the rest are progress reports,
/// kept so an incomplete round says which leg is still building rather than
/// "unrecognized".
#[derive(Debug, Clone, serde::Deserialize)]
pub enum RoundOutcome {
    Stage1Incomplete { built: usize, remaining: usize },
    NotClosed(String),
    Stage2Incomplete { built: usize, remaining: usize },
    NothingToCompare {},
    Diverged { fail_count: usize, report: String },
    FixedPoint { total: usize, attestation: std::path::PathBuf },
}

impl RoundOutcome {
    pub fn attestation(&self) -> Option<&std::path::Path> {
        match self {
            RoundOutcome::FixedPoint { attestation, .. } => Some(attestation),
            _ => None,
        }
    }

    /// One line, in the daemon's own vocabulary rather than a reworded one --
    /// an operator who greps the daemon log for this string has to find it.
    pub fn summary(&self) -> String {
        match self {
            RoundOutcome::Stage1Incomplete { built, remaining } => {
                format!("stage1 building: {built} built, {remaining} remaining")
            }
            RoundOutcome::NotClosed(_) => {
                "stage1 closure escapes the registry (not self-hosting)".to_string()
            }
            RoundOutcome::Stage2Incomplete { built, remaining } => {
                format!("stage2 building: {built} built, {remaining} remaining")
            }
            RoundOutcome::NothingToCompare {} => {
                "fixed-point REFUSED: nothing to compare (both stages empty)".to_string()
            }
            RoundOutcome::Diverged { fail_count, .. } => {
                format!("fixed-point FAILED: {fail_count} target(s) diverged")
            }
            RoundOutcome::FixedPoint { total, .. } => {
                format!("fixed-point PASSED over {total} targets")
            }
        }
    }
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

    /// One request, returning the raw body. Any status outside 2xx becomes an
    /// `Error::Api` carrying the code, so a caller can tell the converge
    /// gate's 409 apart from a 404 and say something useful about it.
    fn raw(
        &self,
        method: &str,
        path: &str,
        role: Role,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.raw_within(method, path, role, body, Duration::from_secs(60))
    }

    /// As [`Uds::raw`], with the deadline named by the caller. One endpoint
    /// needs it: `/api/v1/round` reads and hashes every target in two repos
    /// before it answers, which is minutes on a real buildroot, and a client
    /// that gives up at 60s would report a timeout over a round that went on
    /// to pass and write its attestation.
    fn raw_within(
        &self,
        method: &str,
        path: &str,
        role: Role,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        let bearer = format!("Bearer {}", self.token(role)?);
        let mut headers: Vec<(&str, &str)> = vec![("authorization", &bearer)];
        if body.is_some() {
            headers.push(("content-type", "application/json"));
        }
        let resp = uds_http::Client::new(&self.socket)
            .timeout(timeout)
            .request(method, path, &headers, body)
            .map_err(|source| Error::Unreachable {
                socket: self.socket.clone(),
                source,
            })?;
        if !(200..300).contains(&resp.status) {
            return Err(Error::Api {
                method: method.to_string(),
                path: path.to_string(),
                status: resp.status,
                body: crate::style::plain(
                    &String::from_utf8_lossy(&resp.body)
                        .chars()
                        .take(400)
                        .collect::<String>(),
                ),
            });
        }
        Ok(resp.body)
    }

    fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        role: Role,
        body: Option<&[u8]>,
    ) -> Result<T, Error> {
        let bytes = self.raw(method, path, role, body)?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Wire(e.to_string()))
    }

    fn call_slow<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        role: Role,
        body: Option<&[u8]>,
    ) -> Result<T, Error> {
        let bytes = self.raw_within(method, path, role, body, Duration::from_secs(30 * 60))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Wire(e.to_string()))
    }
}

/// The maintenance surface: the in-flight picture, and the layout mutations
/// that carry the converge gate's `override` flag.
///
/// Split from [`LayoutApi`] because these are the operations that can force
/// a change past a refusal. Keeping them behind their own trait means a test
/// fake for the signing ceremony cannot accidentally acquire them.
pub trait MaintApi: LayoutApi {
    /// This same object as its supertrait. The workspace's MSRV predates
    /// trait upcasting, so the signing ceremony -- which takes a plain
    /// `&dyn LayoutApi` -- needs it spelled out.
    fn as_layout(&self) -> &dyn LayoutApi;

    /// Running and pending jobs, joined to the stage repo each one targets.
    fn in_flight(&self) -> Result<Vec<InFlight>, Error>;

    /// `GET /api/v1/converge/status`, one entry per (registry, repo) pair.
    ///
    /// Expensive on the daemon side -- it loads each registry and walks the
    /// stage tree for every recipe -- so the console fetches it on demand
    /// rather than on every list refresh.
    fn converge_status(&self) -> Result<Vec<Converge>, Error>;

    /// `PATCH /api/v1/layout/repos/{name}`. `force` sets `?override=true`.
    fn patch_repo(&self, name: &str, patch: &RepoPatch, force: bool) -> Result<Snapshot, Error>;

    /// `DELETE /api/v1/layout/repos/{name}`. `force` sets `?override=true`.
    fn delete_repo(&self, name: &str, force: bool) -> Result<Snapshot, Error>;

    /// Add a stage repo. Used by the bless ceremony to restore a retired
    /// round for the length of one attestation.
    fn create_repo(&self, new: &RepoCreate) -> Result<Snapshot, Error>;

    /// Evaluate one boundary and, on a pass, emit the signed attestation into
    /// the witness repo. The daemon does the work; this only asks.
    fn round(&self, registry: &str, stage1: &str, stage2: &str)
    -> Result<RoundOutcome, Error>;

    /// `DELETE /api/v1/jobs/{id}`, which the daemon reads as "cancel the
    /// whole run this job belongs to".
    fn cancel_run(&self, job_id: &str) -> Result<(), Error>;
}

fn gate(force: bool) -> &'static str {
    if force { "?override=true" } else { "" }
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

impl MaintApi for Uds {
    fn as_layout(&self) -> &dyn LayoutApi {
        self
    }

    fn in_flight(&self) -> Result<Vec<InFlight>, Error> {
        let runs: Vec<Run> = self.call("GET", "/api/v1/runs", Role::Viewer, None)?;
        let repo_of: std::collections::HashMap<&str, &str> = runs
            .iter()
            .map(|r| (r.id.as_str(), r.stage_repo.as_str()))
            .collect();

        let mut out = Vec::new();
        for state in ["running", "pending"] {
            let jobs: Vec<Job> = self.call(
                "GET",
                &format!("/api/v1/jobs?state={state}"),
                Role::Viewer,
                None,
            )?;
            for j in jobs {
                // A job whose run is not in the run list has no repo to
                // attribute it to. Dropping it would understate the blast
                // radius, so it is kept with an empty repo and rendered as
                // unattributed rather than silently vanishing.
                let repo = repo_of.get(j.run_id.as_str()).copied().unwrap_or("");
                out.push(InFlight {
                    job_id: j.id,
                    run_id: j.run_id,
                    repo: repo.to_string(),
                    recipe: j.recipe,
                    state: j.state,
                });
            }
        }
        Ok(out)
    }

    fn converge_status(&self) -> Result<Vec<Converge>, Error> {
        self.call("GET", "/api/v1/converge/status", Role::Viewer, None)
    }

    fn patch_repo(&self, name: &str, patch: &RepoPatch, force: bool) -> Result<Snapshot, Error> {
        let body = serde_json::to_vec(patch).map_err(|e| Error::Wire(e.to_string()))?;
        self.call(
            "PATCH",
            &format!("/api/v1/layout/repos/{name}{}", gate(force)),
            Role::Admin,
            Some(&body),
        )
    }

    fn delete_repo(&self, name: &str, force: bool) -> Result<Snapshot, Error> {
        self.call(
            "DELETE",
            &format!("/api/v1/layout/repos/{name}{}", gate(force)),
            Role::Admin,
            None,
        )
    }

    fn create_repo(&self, new: &RepoCreate) -> Result<Snapshot, Error> {
        let body = serde_json::to_vec(new).map_err(|e| Error::Wire(e.to_string()))?;
        self.call("POST", "/api/v1/layout/repos", Role::Admin, Some(&body))
    }

    fn round(
        &self,
        registry: &str,
        stage1: &str,
        stage2: &str,
    ) -> Result<RoundOutcome, Error> {
        let body = serde_json::to_vec(&serde_json::json!({
            "registry": registry,
            "stage1": stage1,
            "stage2": stage2,
        }))
        .map_err(|e| Error::Wire(e.to_string()))?;
        // The daemon walks both repo trees and hashes every target, which on
        // this deployment is minutes, not the 60s the other calls assume.
        self.call_slow("POST", "/api/v1/round", Role::Operator, Some(&body))
    }

    fn cancel_run(&self, job_id: &str) -> Result<(), Error> {
        self.raw(
            "DELETE",
            &format!("/api/v1/jobs/{job_id}"),
            Role::Operator,
            None,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::RoundOutcome;

    #[test]
    fn round_outcome_reads_nothing_to_compare() {
        let o: RoundOutcome =
            serde_json::from_value(serde_json::json!({"NothingToCompare": {}})).expect("deserialize");
        assert!(matches!(o, RoundOutcome::NothingToCompare {}));
        assert!(o.attestation().is_none());
        assert_eq!(o.summary(), "fixed-point REFUSED: nothing to compare (both stages empty)");
    }
}
