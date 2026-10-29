//! Typed client for the dispatcher's HTTP API over a Unix socket.
//!
//! Endpoint coverage today (enough to drive designer's loop):
//!
//! - `POST /api/v1/jobs`              -- submit a scratch build
//! - `GET  /api/v1/jobs?run_id=ID`    -- list jobs in a run
//! - `GET  /api/v1/jobs/{id}`         -- inspect one job
//! - `wait_for_job_done` (polling)    -- block until terminal state
//!
//! SSE on `/jobs/{id}/events` is a follow-up; polling every second
//! is below the dispatcher's per-job cost and matches the latency
//! the design loop actually cares about.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use autobuilder_api::{
    BuildMode, ComposeRequest, Job, JobId, JobState, JobSubmitRequest, Run, RunId,
    SourceAttestationInput, SourceDiffFile, SourceDiffStat, StageRepoName,
};
use serde::Deserialize;

use crate::config::TokenSource;
use crate::error::Error;

/// What every build stages before its own `[build_deps]`: the curated
/// `[floor].base`, and the tools a winning probe adds on top.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct BuildFloor {
    pub buildroot_repo: Option<String>,
    pub wholesale: bool,
    pub base: Vec<FloorEntry>,
    /// Per floor package, every subpackage the floor chain carries for it.
    #[serde(default)]
    pub chain_subpkgs: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub probe_tools: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub host_subpkgs: Vec<String>,
}

impl BuildFloor {
    fn staged(&self) -> std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> {
        let mut out: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
            Default::default();
        for e in &self.base {
            out.entry(e.package.as_str())
                .or_default()
                .extend(e.subpkgs.iter().map(String::as_str));
        }
        out
    }

    /// Whether the floor stages `package/subpkg` into every build.
    pub fn stages(&self, package: &str, subpkg: &str) -> bool {
        self.base.iter().any(|e| e.package == package && e.subpkgs.iter().any(|s| s == subpkg))
    }

    /// What naming `package` bare in `[build_deps]` adds beyond the floor:
    /// the chain's build-relevant subpackages no floor entry stages. `None`
    /// when the package is not in the floor or the chain does not carry it.
    pub fn restating_adds(&self, package: &str) -> Option<Vec<&str>> {
        let staged = self.staged();
        let have = staged.get(package)?;
        let ships = self.chain_subpkgs.get(package)?;
        Some(ships.iter().map(String::as_str).filter(|s| !have.contains(s)).collect())
    }

    /// The agent-facing view: one line per package, lists as space-joined
    /// strings. `main` is dropped from the bare-entry subpackages -- only a
    /// seed buildroot ships it, and a seed floor is wholesale.
    pub fn compact(&self) -> serde_json::Value {
        let join = |v: Vec<&str>| v.join(" ");
        let staged = self.staged();
        let mut adds = serde_json::Map::new();
        let mut not_in_chain = Vec::new();
        for package in staged.keys() {
            match self.restating_adds(package) {
                Some(a) => {
                    adds.insert(package.to_string(), join(a).into());
                }
                None => not_in_chain.push(*package),
            }
        }
        let coordinates: Vec<&str> =
            self.base.iter().filter(|e| e.entry.contains('/')).map(|e| e.entry.as_str()).collect();
        let probe_tools: serde_json::Map<String, serde_json::Value> = self
            .probe_tools
            .iter()
            .filter(|(_, tools)| !tools.is_empty())
            .map(|(p, tools)| (p.clone(), join(tools.iter().map(String::as_str).collect()).into()))
            .collect();
        let mut out = serde_json::json!({
            "buildroot_repo": self.buildroot_repo,
            "wholesale": self.wholesale,
            "bare_entry_stages": join(
                self.host_subpkgs.iter().map(String::as_str).filter(|s| *s != "main").collect()
            ),
            "coordinates": join(coordinates),
            "restating_adds": adds,
            "probe_tools": probe_tools,
        });
        if !not_in_chain.is_empty() {
            out["not_in_chain"] = join(not_in_chain).into();
        }
        out
    }
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct FloorEntry {
    pub entry: String,
    pub package: String,
    /// The subpackages this entry stages into every build.
    pub subpkgs: Vec<String>,
}

/// Identifies the dispatcher daemon designer is talking to. Cheap
/// to clone; methods take `&self`.
#[derive(Debug, Clone)]
pub struct DispatcherClient {
    socket: PathBuf,
    token: String,
    /// Where `token` came from, when it came from a [`TokenSource`]. Present
    /// -> every request re-reads it, so a token re-minted out of band (a key
    /// rotation, an expiry) reaches a long-lived daemon without a restart.
    /// A daemon that captured the startup copy 401s until someone notices,
    /// and the failure surfaces far from its cause: designer's soname-abi
    /// gate degrades to a floorless stage stack and refuses correct recipes.
    /// `None` for [`Self::new`], whose caller already holds the string.
    source: Option<TokenSource>,
    /// How long a running job's polls may fail transiently (see
    /// [`is_transient`]) before the wait gives up: comfortably above a
    /// dispatcher stop + restart.
    pub transient_grace: Duration,
}

/// Per-request socket read timeout, not a wall-clock budget for the operation.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default [`DispatcherClient::transient_grace`].
pub const TRANSIENT_POLL_GRACE: Duration = Duration::from_secs(60);

/// A failure a running job's poll should ride out: the socket is gone or
/// reset (a dispatcher restart) or the dispatcher answered 5xx.
pub fn is_transient(e: &Error) -> bool {
    match e {
        Error::Io(_) | Error::DispatcherProtocol(_) => true,
        Error::DispatcherHttp { status, .. } => *status >= 500,
        _ => false,
    }
}

/// The dispatcher answered 404 for the job: it no longer knows it.
pub fn is_unknown_job(e: &Error) -> bool {
    matches!(e, Error::DispatcherHttp { status: 404, .. })
}

impl DispatcherClient {
    /// Construct from a socket path + an already-resolved bearer
    /// token. Use [`Self::from_config`] if you want the token
    /// resolved from a TokenSource (inline or file).
    pub fn new(socket: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            socket: socket.into(),
            token: token.into(),
            source: None,
            transient_grace: TRANSIENT_POLL_GRACE,
        }
    }

    /// The bearer to present. Re-reads the token source when there is one,
    /// falling back to the last good value if the re-read fails so a
    /// momentarily unreadable file cannot take a working client down.
    fn bearer(&self) -> String {
        match &self.source {
            Some(src) => resolve_token(src).unwrap_or_else(|_| self.token.clone()),
            None => self.token.clone(),
        }
    }

    /// Resolve a [`TokenSource`] (read the file if needed) and
    /// construct the client. Errors with [`Error::DispatcherToken`]
    /// when the source can't be loaded; the message names the path
    /// so an operator can fix it.
    pub fn from_token_source(
        socket: impl Into<PathBuf>,
        source: &TokenSource,
    ) -> Result<Self, Error> {
        let mut c = Self::new(socket, resolve_token(source)?);
        c.source = Some(source.clone());
        Ok(c)
    }

    /// Submit a scratch build for a recipe directory. The recipe
    /// path must be absolute and readable by the dispatcher daemon.
    /// Returns the daemon's [`Run`] record (carries `run_id` plus
    /// orchestrator summary).
    pub fn submit_scratch(
        &self,
        recipe_path: &Path,
        stage_repo: &str,
        closure_store: Option<&Path>,
        mode: BuildMode,
        attestations: Vec<SourceAttestationInput>,
    ) -> Result<Run, Error> {
        if !recipe_path.is_absolute() {
            return Err(Error::ConfigInvalid {
                field: "recipe_path",
                reason: format!(
                    "must be absolute (daemon-readable); got {:?}",
                    recipe_path.display()
                ),
            });
        }
        let req = JobSubmitRequest {
            registry: None,
            recipe: None,
            recipe_path: Some(recipe_path.display().to_string()),
            stage_repo: Some(StageRepoName::from(stage_repo)),
            closure_store: closure_store.map(|p| p.display().to_string()),
            mode,
            attestations,
        };
        let body = serde_json::to_vec(&req)?;
        let (status, bytes) = self.post("/api/v1/jobs", &body)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        let run: Run = serde_json::from_slice(&bytes)?;
        Ok(run)
    }

    /// Queue a compose of `composition`; with the closure fields of `req`
    /// set it is a closure compose (docs/design/image-store.md, "Closure
    /// images"). Returns the run id.
    pub fn compose(&self, composition: &str, req: &ComposeRequest) -> Result<RunId, Error> {
        #[derive(Deserialize)]
        struct Queued {
            run_id: String,
        }
        let body = serde_json::to_vec(req)?;
        let path = format!("/api/v1/compositions/{}/compose", url_encode(composition));
        let (status, bytes) = self.post(&path, &body)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        let q: Queued = serde_json::from_slice(&bytes)?;
        Ok(RunId::from(q.run_id.as_str()))
    }

    /// Every composition the dispatcher holds (`GET /api/v1/compositions`),
    /// as it answers: name, kind, arch, description, drift, last build.
    pub fn compositions(&self) -> Result<serde_json::Value, Error> {
        let (status, bytes) = self.get("/api/v1/compositions")?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// One composition (`GET /api/v1/compositions/{name}`): the list row,
    /// the descriptor verbatim as `composition_toml`, and its build history.
    pub fn composition(&self, name: &str) -> Result<serde_json::Value, Error> {
        let (status, bytes) = self.get(&format!("/api/v1/compositions/{}", url_encode(name)))?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Retention over one closure's image store; the dispatcher wrote it,
    /// so it removes from it. Answers the builds removed.
    pub fn closure_images_gc(
        &self,
        req: &autobuilder_api::ClosureImagesGcRequest,
    ) -> Result<serde_json::Value, Error> {
        let body = serde_json::to_vec(req)?;
        let (status, bytes) = self.post("/api/v1/closure-images/gc", &body)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// List jobs in a run. For a scratch dispatch this is typically
    /// one job; the design loop picks the first.
    pub fn list_jobs_for_run(&self, run_id: &RunId) -> Result<Vec<Job>, Error> {
        let url = format!(
            "/api/v1/jobs?run_id={}",
            url_encode(run_id.as_str())
        );
        let (status, bytes) = self.get(&url)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        let jobs: Vec<Job> = serde_json::from_slice(&bytes)?;
        Ok(jobs)
    }

    /// Fetch the dispatcher's authoritative topology (`GET /api/v1/layout`): the repo nodes
    /// for the soname-abi floor chain and the registry list.
    pub fn layout(&self) -> Result<crate::decision::TopologyView, Error> {
        let (status, bytes) = self.get("/api/v1/layout")?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// The dispatcher's build floor (`GET /api/v1/buildroot/floor`) as a
    /// build publishing to `repo` sees it; `None` asks for the scratch floor.
    pub fn build_floor(&self, repo: Option<&str>) -> Result<BuildFloor, Error> {
        let url = match repo {
            Some(r) => format!("/api/v1/buildroot/floor?repo={}", url_encode(r)),
            None => "/api/v1/buildroot/floor".to_string(),
        };
        let (status, bytes) = self.get(&url)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Inspect one job by id.
    pub fn get_job(&self, job_id: &JobId) -> Result<Job, Error> {
        let url = format!("/api/v1/jobs/{}", url_encode(job_id.as_str()));
        let (status, bytes) = self.get(&url)?;
        if status == 404 {
            return Err(Error::DispatcherHttp {
                status,
                message: format!("job {} not found", job_id.as_str()),
            });
        }
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        let job: Job = serde_json::from_slice(&bytes)?;
        Ok(job)
    }

    /// Diffstat between two cached source tarballs (a version bump's
    /// old promoted sha vs the candidate's new sha). The dispatcher
    /// owns the cache + the unpacker; a missing tarball surfaces as a
    /// typed [`Error::DispatcherHttp`] (status 404, code
    /// `source-not-cached`), never an empty diff.
    pub fn source_diff_stat(&self, old: &str, new: &str) -> Result<SourceDiffStat, Error> {
        let url = format!(
            "/api/v1/source-diff/stat?old={}&new={}",
            url_encode(old),
            url_encode(new)
        );
        let (status, bytes) = self.get(&url)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Unified diff for one `path` between two cached source tarballs.
    pub fn source_diff_file(
        &self,
        old: &str,
        new: &str,
        path: &str,
    ) -> Result<SourceDiffFile, Error> {
        let url = format!(
            "/api/v1/source-diff/file?old={}&new={}&path={}",
            url_encode(old),
            url_encode(new),
            url_encode(path)
        );
        let (status, bytes) = self.get(&url)?;
        if !(200..300).contains(&status) {
            return Err(self.api_error(status, &bytes));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Poll `get_job` every `interval` until the job reaches a
    /// terminal state (Succeeded / Failed / Skipped / Cancelled).
    /// Returns the final Job.
    ///
    /// `total_budget` is `None` in production -- the dispatcher
    /// owns the build-side timeout (pkg-build's `PHASE_TIMEOUT`
    /// plus the dispatcher's job state machine together kill any
    /// runaway phase), so designer just waits for terminal state
    /// to be reported. A redundant designer-side cap was the
    /// previous shape and it surfaced as false "waited too long"
    /// blocks on legitimately slow recipes (gcc serial build).
    /// Tests pass `Some(short)` to keep iteration fast.
    ///
    /// A transient poll failure is retried until it has persisted for
    /// `transient_grace`; any other error returns at once.
    pub fn wait_for_job_done(
        &self,
        job_id: &JobId,
        interval: Duration,
        total_budget: Option<Duration>,
    ) -> Result<Job, Error> {
        let started = Instant::now();
        let mut failing_since: Option<Instant> = None;
        loop {
            let job = match self.get_job(job_id) {
                Ok(job) => {
                    failing_since = None;
                    job
                }
                Err(e) if is_transient(&e) => {
                    let since = *failing_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= self.transient_grace {
                        return Err(e);
                    }
                    thread::sleep(interval);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if is_terminal(job.state) {
                return Ok(job);
            }
            if let Some(budget) = total_budget
                && started.elapsed() >= budget
            {
                return Err(Error::DispatcherWaitTimeout {
                    job_id: job_id.as_str().to_string(),
                    state: format!("{:?}", job.state),
                });
            }
            thread::sleep(interval);
        }
    }

    fn client(&self) -> uds_http::Client {
        uds_http::Client::new(&self.socket).timeout(REQUEST_TIMEOUT)
    }

    fn get(&self, path: &str) -> Result<(u16, Vec<u8>), Error> {
        let auth = format!("Bearer {}", self.bearer());
        let headers = [
            ("authorization", auth.as_str()),
            ("accept", "application/json"),
        ];
        let resp = self
            .client()
            .request("GET", path, &headers, None)
            .map_err(map_transport)?;
        Ok((resp.status, resp.body))
    }

    fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let auth = format!("Bearer {}", self.bearer());
        let headers = [
            ("authorization", auth.as_str()),
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        let resp = self
            .client()
            .request("POST", path, &headers, Some(body))
            .map_err(map_transport)?;
        Ok((resp.status, resp.body))
    }

    fn api_error(&self, status: u16, bytes: &[u8]) -> Error {
        // Dispatcher returns ApiError JSON: { code, message, ... }.
        #[derive(Deserialize)]
        struct ApiErrorBody {
            #[serde(default)]
            message: String,
        }
        let message = serde_json::from_slice::<ApiErrorBody>(bytes)
            .ok()
            .filter(|e| !e.message.is_empty())
            .map(|e| e.message)
            .unwrap_or_else(|| {
                String::from_utf8_lossy(bytes).chars().take(512).collect()
            });
        Error::DispatcherHttp { status, message }
    }
}

/// Resolve a [`TokenSource`] to its bearer-token string (reading
/// the file form if needed). Shared by the dispatcher client and
/// the license-scan client, which authenticate with the same token.
pub fn resolve_token(source: &TokenSource) -> Result<String, Error> {
    let token = match source {
        TokenSource::Inline { token } => token.clone(),
        TokenSource::File { path } => std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| Error::DispatcherToken {
                reason: format!("read {path}: {e}"),
            })?,
    };
    if token.is_empty() {
        return Err(Error::DispatcherToken {
            reason: "token is empty after trim".into(),
        });
    }
    Ok(token)
}

#[cfg(test)]
mod token_refresh_tests {
    use super::*;

    /// A client built from a file source must present what the file says
    /// NOW, not what it said at construction. Regression: designer-run and
    /// designer-api both captured the startup copy, so a re-minted
    /// designer.token could not reach them and every dispatcher call 401ed
    /// until the daemon was restarted.
    #[test]
    fn a_file_backed_client_sees_a_re_minted_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("designer.token");
        std::fs::write(&path, "first\n").unwrap();
        let src = TokenSource::File {
            path: path.display().to_string(),
        };
        let c = DispatcherClient::from_token_source(dir.path().join("api.sock"), &src).unwrap();
        assert_eq!(c.bearer(), "first");

        std::fs::write(&path, "second\n").unwrap();
        assert_eq!(c.bearer(), "second", "a re-mint must reach a live client");

        // An unreadable source keeps the last good value rather than
        // breaking a client that was working a moment ago.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(c.bearer(), "first");
    }

    /// An inline token has no source to re-read and must stay put.
    #[test]
    fn an_inline_client_keeps_its_token() {
        let c = DispatcherClient::new("/tmp/x.sock", "tok");
        assert_eq!(c.bearer(), "tok");
    }
}

fn map_transport(e: uds_http::Error) -> Error {
    match e {
        uds_http::Error::Connect { source, .. } => Error::Io(source),
        uds_http::Error::Io(e) => Error::Io(e),
        uds_http::Error::Protocol(msg) => Error::DispatcherProtocol(msg),
        other => Error::DispatcherProtocol(other.to_string()),
    }
}

pub fn is_terminal(state: JobState) -> bool {
    matches!(
        state,
        JobState::Succeeded | JobState::Failed | JobState::Skipped | JobState::Cancelled
    )
}

/// Percent-encode the characters URLs care about. Designer URL-encodes
/// dispatcher IDs (ULIDs are alphanumeric so this is overkill in
/// practice, but it future-proofs the path if dispatcher IDs ever
/// grow `?`, `#`, `/`, or `&`).
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::{Receiver, sync_channel};
    use std::thread;
    use tempfile::tempdir;

    /// A stub dispatcher that accepts N connections and replies to
    /// each with a fixed canned response. Captures the raw request
    /// bytes for assertions.
    fn stub(socket: PathBuf, responses: Vec<&'static [u8]>) -> Receiver<Vec<u8>> {
        let (tx, rx) = sync_channel::<Vec<u8>>(responses.len().max(1));
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        thread::spawn(move || {
            let listener = UnixListener::bind(&socket).unwrap();
            ready_tx.send(()).unwrap();
            for resp in responses {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 65536];
                let mut read = 0;
                loop {
                    let n = conn.read(&mut buf[read..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read += n;
                    if let Some(idx) = find_marker(&buf[..read], b"\r\n\r\n") {
                        if let Some(cl) = parse_content_length(&buf[..read]) {
                            let total = idx + 4 + cl;
                            while read < total {
                                let n = conn.read(&mut buf[read..]).unwrap_or(0);
                                if n == 0 { break; }
                                read += n;
                            }
                        }
                        break;
                    }
                }
                let _ = tx.send(buf[..read].to_vec());
                conn.write_all(resp).unwrap();
                conn.flush().unwrap();
            }
        });
        ready_rx.recv().unwrap();
        rx
    }

    fn find_marker(buf: &[u8], pat: &[u8]) -> Option<usize> {
        buf.windows(pat.len()).position(|w| w == pat)
    }
    fn parse_content_length(buf: &[u8]) -> Option<usize> {
        std::str::from_utf8(buf).ok()?.split("\r\n").find_map(|l| {
            l.strip_prefix("Content-Length:")
                .or_else(|| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
        })
    }

    fn ok_with(body: &str) -> &'static [u8] {
        let s = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }

    fn accepted_with(body: &str) -> &'static [u8] {
        let s = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }

    fn err_response(status: u16, message: &str) -> &'static [u8] {
        let body = format!(r#"{{"code":"bad","message":"{message}"}}"#);
        let s = format!(
            "HTTP/1.1 {status} Boom\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(s.into_bytes().into_boxed_slice())
    }

    const SAMPLE_RUN: &str = r#"{
        "id": "01KAB000000000000000000000",
        "trigger": { "kind": "manual", "operator": "designer" },
        "mode": "release",
        "registry": "_scratch",
        "registry_sha": "",
        "stage_repo": "stage-dev",
        "started_at": "2026-05-17T00:00:00Z",
        "summary": {
            "recipes_total": 1, "recipes_ok": 0,
            "recipes_fail": 0, "recipes_skip": 0
        },
        "recipe_path": "/abs/recipe"
    }"#;

    fn sample_job(state: &str) -> String {
        format!(
            r#"{{
                "id": "01KJB000000000000000000000",
                "run_id": "01KAB000000000000000000000",
                "recipe": "m4",
                "state": "{state}",
                "artifacts": []
            }}"#
        )
    }

    #[test]
    fn submit_scratch_sends_correct_request_and_parses_run() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let rx = stub(socket.clone(), vec![accepted_with(SAMPLE_RUN)]);
        let client = DispatcherClient::new(&socket, "tok123");
        let run = client
            .submit_scratch(Path::new("/abs/recipe"), "stage-dev", None, BuildMode::Release, Vec::new())
            .unwrap();
        assert_eq!(run.id.as_str(), "01KAB000000000000000000000");
        let req = rx.recv().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.starts_with("POST /api/v1/jobs HTTP/1.1\r\n"));
        assert!(s.contains("authorization: Bearer tok123\r\n"));
        assert!(s.contains("content-type: application/json\r\n"));
        assert!(s.contains("\"recipe_path\":\"/abs/recipe\""));
        assert!(s.contains("\"stage_repo\":\"stage-dev\""));
    }

    #[test]
    fn compose_posts_the_closure_body_and_returns_the_run() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let rx = stub(socket.clone(), vec![accepted_with(r#"{"run_id":"01RUN"}"#)]);
        let client = DispatcherClient::new(&socket, "tok");
        let req = ComposeRequest {
            closure: Some("gnome".into()),
            closure_store: Some("/d/closures/gnome/store".into()),
            stage_repo: Some(StageRepoName::from("Common")),
            patch: None,
        };
        let run = client.compose("live-usb", &req).unwrap();
        assert_eq!(run.as_str(), "01RUN");
        let sent = rx.recv().unwrap();
        let s = std::str::from_utf8(&sent).unwrap();
        assert!(s.starts_with("POST /api/v1/compositions/live-usb/compose HTTP/1.1\r\n"), "{s}");
        assert!(s.contains("\"closure_store\":\"/d/closures/gnome/store\""), "{s}");
        assert!(s.contains("\"stage_repo\":\"Common\""), "{s}");
    }

    /// T5 (review 2026-10-27): closure_images' ComposeService adapters
    /// reach the right route through a LiveDispatcher, and a composition
    /// refusal keeps 404/422 but maps anything else to 502.
    #[test]
    fn compose_service_adapters_hit_their_routes() {
        use crate::closure_images::{ComposeService, LiveDispatcher, Refusal};
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let rx = stub(
            socket.clone(),
            vec![
                ok_with(r#"[{"name":"live-usb"}]"#),
                ok_with(r#"{"name":"live-usb"}"#),
                err_response(404, "no composition"),
                err_response(500, "broke"),
                accepted_with(r#"{"run_id":"01RUN"}"#),
                ok_with(r#"{"removed":[]}"#),
                ok_with(&format!("[{}]", sample_job("succeeded"))),
            ],
        );
        let live = LiveDispatcher {
            socket: socket.display().to_string(),
            token: crate::config::TokenSource::Inline { token: "tok".into() },
        };
        let sent = || String::from_utf8(rx.recv().unwrap()).unwrap();
        assert_eq!(live.compositions().unwrap()[0]["name"], "live-usb");
        assert!(sent().starts_with("GET /api/v1/compositions HTTP/1.1\r\n"));
        assert_eq!(live.composition("live-usb").unwrap()["name"], "live-usb");
        assert!(sent().starts_with("GET /api/v1/compositions/live-usb HTTP/1.1\r\n"));
        assert_eq!(live.composition("x").unwrap_err(), Refusal { status: 404, message: "no composition".into() });
        sent();
        let e = live.composition("y").unwrap_err();
        assert_eq!(e.status, 502);
        assert!(e.message.starts_with("dispatcher composition \"y\": "), "{}", e.message);
        sent();
        let req = ComposeRequest { closure: Some("c".into()), closure_store: Some("/s".into()), stage_repo: None, patch: None };
        assert_eq!(live.compose("live-usb", &req).unwrap(), "01RUN");
        assert!(sent().starts_with("POST /api/v1/compositions/live-usb/compose HTTP/1.1\r\n"));
        let gc = autobuilder_api::ClosureImagesGcRequest {
            closure_store: "/s".into(),
            composition: None,
            build_id: None,
            keep: Some(1),
        };
        assert_eq!(live.gc(&gc).unwrap(), serde_json::json!({ "removed": [] }));
        assert!(sent().starts_with("POST /api/v1/closure-images/gc HTTP/1.1\r\n"));
        let jobs = live.run_jobs("01RUN").unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(sent().starts_with("GET /api/v1/jobs?run_id=01RUN HTTP/1.1\r\n"));

        let empty = LiveDispatcher {
            socket: socket.display().to_string(),
            token: crate::config::TokenSource::Inline { token: String::new() },
        };
        assert!(empty.compositions().unwrap_err().contains("token is empty"));
        assert_eq!(empty.composition("x").unwrap_err().status, 502);
    }

    #[test]
    fn malformed_dispatcher_replies_surface_as_errors() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let plain: &'static [u8] =
            b"HTTP/1.1 500 Oops\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot json!";
        let _ = stub(socket.clone(), vec![plain, accepted_with(&SAMPLE_RUN[..40])]);
        let client = DispatcherClient::new(&socket, "tok");
        let submit = || {
            client.submit_scratch(Path::new("/abs"), "stage", None, BuildMode::Release, Vec::new())
        };
        match submit().unwrap_err() {
            Error::DispatcherHttp { status, message } => {
                assert_eq!(status, 500);
                assert_eq!(message, "not json!");
            }
            other => panic!("expected DispatcherHttp, got {other:?}"),
        }
        assert!(matches!(submit().unwrap_err(), Error::DispatcherJson(_)));
        let gone = DispatcherClient::new(tmp.path().join("absent.sock"), "tok");
        let err = gone
            .submit_scratch(Path::new("/abs"), "stage", None, BuildMode::Release, Vec::new())
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
    }

    #[test]
    fn submit_scratch_rejects_relative_path() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let client = DispatcherClient::new(&socket, "tok");
        let err = client
            .submit_scratch(Path::new("relative/path"), "stage", None, BuildMode::Release, Vec::new())
            .unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { field: "recipe_path", .. }));
    }

    #[test]
    fn submit_surfaces_http_error_body() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![err_response(400, "missing field")]);
        let client = DispatcherClient::new(&socket, "tok");
        let err = client
            .submit_scratch(Path::new("/abs"), "stage", None, BuildMode::Release, Vec::new())
            .unwrap_err();
        match err {
            Error::DispatcherHttp { status, message } => {
                assert_eq!(status, 400);
                assert!(message.contains("missing field"), "got {message:?}");
            }
            other => panic!("expected DispatcherHttp, got {other:?}"),
        }
    }

    #[test]
    fn list_jobs_uses_run_id_query() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let body = format!("[{}]", sample_job("running"));
        let leaked: &'static str = Box::leak(body.into_boxed_str());
        let rx = stub(socket.clone(), vec![ok_with(leaked)]);
        let client = DispatcherClient::new(&socket, "tok");
        let jobs = client
            .list_jobs_for_run(&RunId::from("01KAB000000000000000000000"))
            .unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].state, JobState::Running);
        let req = rx.recv().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.starts_with("GET /api/v1/jobs?run_id=01KAB000000000000000000000 HTTP/1.1\r\n"));
    }

    #[test]
    fn get_job_404_is_typed_error() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![err_response(404, "no such job")]);
        let client = DispatcherClient::new(&socket, "tok");
        let err = client.get_job(&JobId::from("X")).unwrap_err();
        match err {
            Error::DispatcherHttp { status: 404, .. } => {}
            other => panic!("expected 404, got {other:?}"),
        }
    }

    #[test]
    fn wait_for_job_done_polls_until_terminal() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let running = sample_job("running");
        let succeeded = sample_job("succeeded");
        let r1: &'static str = Box::leak(running.into_boxed_str());
        let r2: &'static str = Box::leak(succeeded.into_boxed_str());
        let _ = stub(socket.clone(), vec![ok_with(r1), ok_with(r2)]);
        let client = DispatcherClient::new(&socket, "tok");
        let job = client
            .wait_for_job_done(
                &JobId::from("01KJB000000000000000000000"),
                Duration::from_millis(10),
                Some(Duration::from_secs(5)),
            )
            .unwrap();
        assert_eq!(job.state, JobState::Succeeded);
    }

    #[test]
    fn wait_for_job_done_times_out() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let running = sample_job("running");
        let leaked: &'static str = Box::leak(running.into_boxed_str());
        // Many "running" replies; the client must give up.
        let _ = stub(socket.clone(), vec![ok_with(leaked); 8]);
        let client = DispatcherClient::new(&socket, "tok");
        let err = client
            .wait_for_job_done(
                &JobId::from("X"),
                Duration::from_millis(20),
                Some(Duration::from_millis(80)),
            )
            .unwrap_err();
        assert!(matches!(err, Error::DispatcherWaitTimeout { .. }), "got {err:?}");
    }

    #[test]
    fn wait_for_job_done_rides_out_transient_failures() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let succeeded: &'static str = Box::leak(sample_job("succeeded").into_boxed_str());
        let _ = stub(
            socket.clone(),
            vec![err_response(503, "restarting"), err_response(502, "bad gateway"), ok_with(succeeded)],
        );
        let client = DispatcherClient::new(&socket, "tok");
        let job = client
            .wait_for_job_done(&JobId::from("X"), Duration::from_millis(5), None)
            .unwrap();
        assert_eq!(job.state, JobState::Succeeded);
    }

    #[test]
    fn wait_for_job_done_gives_up_after_the_transient_grace() {
        let tmp = tempdir().unwrap();
        let mut client = DispatcherClient::new(tmp.path().join("absent.sock"), "tok");
        client.transient_grace = Duration::from_millis(40);
        let started = Instant::now();
        let err = client
            .wait_for_job_done(&JobId::from("X"), Duration::from_millis(5), None)
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)), "got {err:?}");
        assert!(started.elapsed() >= Duration::from_millis(40));
    }

    #[test]
    fn wait_for_job_done_returns_a_404_and_a_4xx_at_once() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![err_response(404, "no such job"), err_response(401, "no")]);
        let client = DispatcherClient::new(&socket, "tok");
        let err = client
            .wait_for_job_done(&JobId::from("X"), Duration::from_millis(5), None)
            .unwrap_err();
        assert!(is_unknown_job(&err) && !is_transient(&err), "got {err:?}");
        let err = client
            .wait_for_job_done(&JobId::from("X"), Duration::from_millis(5), None)
            .unwrap_err();
        assert!(!is_unknown_job(&err) && !is_transient(&err), "got {err:?}");
    }

    #[test]
    fn source_diff_stat_parses_and_sends_query() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let body = r#"{"old_sha":"aa","new_sha":"bb","entries":[],"files_changed":0,"added_lines":0,"removed_lines":0}"#;
        let rx = stub(socket.clone(), vec![ok_with(body)]);
        let client = DispatcherClient::new(&socket, "tok");
        let stat = client.source_diff_stat("aa", "bb").unwrap();
        assert_eq!(stat.old_sha, "aa");
        assert_eq!(stat.files_changed, 0);
        let req = rx.recv().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.starts_with("GET /api/v1/source-diff/stat?old=aa&new=bb HTTP/1.1\r\n"));
    }

    #[test]
    fn source_diff_file_sends_path_query_and_parses() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let body = r#"{"path":"a.c","status":"modified","old_bytes":3,"new_bytes":4,"diff":"@@"}"#;
        let rx = stub(socket.clone(), vec![ok_with(body)]);
        let client = DispatcherClient::new(&socket, "tok");
        let file = client.source_diff_file("aa", "bb", "src/a.c").unwrap();
        assert_eq!(file.path, "a.c");
        assert_eq!(file.diff.as_deref(), Some("@@"));
        let req = rx.recv().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.starts_with("GET /api/v1/source-diff/file?old=aa&new=bb&path=src%2Fa.c HTTP/1.1\r\n"));
    }

    #[test]
    fn build_floor_names_the_repo_and_parses_the_view() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let body = r#"{"buildroot_repo":"Base","wholesale":false,"base":[{"entry":"bison","package":"bison","subpkgs":["bin","data","lib","main"]}],"chain_subpkgs":{"bison":["bin"]},"probe_tools":{},"host_subpkgs":["bin","data","lib","main"]}"#;
        let rx = stub(socket.clone(), vec![ok_with(body)]);
        let floor = DispatcherClient::new(&socket, "tok").build_floor(Some("stage-dev")).unwrap();
        assert_eq!(floor.base[0].package, "bison");
        assert_eq!(floor.chain_subpkgs["bison"], vec!["bin"]);
        let req = rx.recv().unwrap();
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.starts_with("GET /api/v1/buildroot/floor?repo=stage-dev HTTP/1.1\r\n"), "{s}");
    }

    #[test]
    fn compact_floor_says_what_restating_each_package_adds() {
        let host = || ["bin", "data", "lib", "main"].map(String::from).to_vec();
        let entry = |e: &str, p: &str, subpkgs: Vec<String>| FloorEntry {
            entry: e.into(),
            package: p.into(),
            subpkgs,
        };
        let floor = BuildFloor {
            buildroot_repo: Some("Buildroot-6.4".into()),
            wholesale: false,
            base: vec![
                entry("autoconf", "autoconf", host()),
                entry("bison", "bison", host()),
                entry("glibc/dev", "glibc", vec!["dev".into()]),
                entry("ghost", "ghost", host()),
            ],
            chain_subpkgs: [
                ("autoconf", vec!["bin", "data"]),
                ("bison", vec!["bin", "dev", "staticdev"]),
                ("glibc", vec!["dev", "lib"]),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into_iter().map(String::from).collect()))
            .collect(),
            probe_tools: [("make".to_string(), vec![]), ("meson".to_string(), vec!["meson".into(), "ninja".into()])]
                .into_iter()
                .collect(),
            host_subpkgs: host(),
        };
        assert_eq!(
            floor.compact(),
            serde_json::json!({
                "buildroot_repo": "Buildroot-6.4",
                "wholesale": false,
                "bare_entry_stages": "bin data lib",
                "coordinates": "glibc/dev",
                "restating_adds": { "autoconf": "", "bison": "dev staticdev", "glibc": "lib" },
                "probe_tools": { "meson": "meson ninja" },
                "not_in_chain": "ghost",
            })
        );
    }

    #[test]
    fn source_diff_stat_surfaces_cache_miss() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let _ = stub(socket.clone(), vec![err_response(404, "source not in cache")]);
        let client = DispatcherClient::new(&socket, "tok");
        let err = client.source_diff_stat("aa", "bb").unwrap_err();
        match err {
            Error::DispatcherHttp { status: 404, message } => {
                assert!(message.contains("cache"), "got {message:?}")
            }
            other => panic!("expected 404, got {other:?}"),
        }
    }

    #[test]
    fn is_terminal_classifies_states() {
        assert!(is_terminal(JobState::Succeeded));
        assert!(is_terminal(JobState::Failed));
        assert!(is_terminal(JobState::Skipped));
        assert!(is_terminal(JobState::Cancelled));
        assert!(!is_terminal(JobState::Pending));
        assert!(!is_terminal(JobState::Running));
    }

    #[test]
    fn token_inline_round_trips() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let client = DispatcherClient::from_token_source(
            &socket,
            &TokenSource::Inline { token: "abc".into() },
        )
        .unwrap();
        assert_eq!(client.token, "abc");
    }

    #[test]
    fn token_file_strips_trailing_newline() {
        let tmp = tempdir().unwrap();
        let p = tmp.path().join("t.txt");
        std::fs::write(&p, "abc\n").unwrap();
        let socket = tmp.path().join("d.sock");
        let client = DispatcherClient::from_token_source(
            &socket,
            &TokenSource::File { path: p.to_string_lossy().into() },
        )
        .unwrap();
        assert_eq!(client.token, "abc");
    }

    #[test]
    fn token_file_missing_surfaces_typed_error() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let err = DispatcherClient::from_token_source(
            &socket,
            &TokenSource::File { path: tmp.path().join("nope").to_string_lossy().into() },
        )
        .unwrap_err();
        assert!(matches!(err, Error::DispatcherToken { .. }), "got {err:?}");
    }

    #[test]
    fn empty_inline_token_rejected() {
        let tmp = tempdir().unwrap();
        let socket = tmp.path().join("d.sock");
        let err = DispatcherClient::from_token_source(
            &socket,
            &TokenSource::Inline { token: "".into() },
        )
        .unwrap_err();
        assert!(matches!(err, Error::DispatcherToken { .. }));
    }

    #[test]
    fn url_encode_passes_safe_chars_escapes_unsafe() {
        assert_eq!(url_encode("01KAB000"), "01KAB000");
        assert_eq!(url_encode("a/b?c"), "a%2Fb%3Fc");
        assert_eq!(url_encode("x y"), "x%20y");
    }
}
