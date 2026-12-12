//! Daemon-side license scanning: the designer half of the
//! pre-build license gate.
//!
//! Trust model (docs/components/designer.md "license scan gate"):
//! the agent or person who crafts a recipe hands off an upstream
//! URL and can only query status afterwards. Designer fetches the
//! tarball itself (verifying the recipe's sha256), enumerates the
//! entries in memory ([`crate::source_scan`]), streams the bytes
//! to license-mcp's scan-session API over UDS, and records the
//! verdict in its own journal keyed by the sha-set it computed
//! from those same bytes. At no point does the submitting agent
//! hold the pen.
//!
//! The verdict is mechanical: a clean scan (computed aggregate,
//! no low-confidence hits, no policy knobs in play) records as
//! `auto`; anything ambiguous records as `needs_review` for a
//! curator to resolve through the RBAC'd designer-api route.
//! Residue unknowns stay advisory -- completion is the gate, not
//! zero unknowns (binaries and headerless files would otherwise
//! make every scan dirty).

use registry_layout::RegistryLayout;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::Error;
use crate::journal::Journal;
use crate::model::{LicenseScanStatus, ProposalState};
use crate::promote::source_sha_set;
use crate::rows::{LicenseScan, NewLicenseScan};
use crate::source_scan;

/// Raw-byte budget per scan/chunk POST. Base64 inflates by ~4/3;
/// 4 MiB raw keeps each request comfortably small while holding
/// round-trips for a big tree to a few dozen.
const CHUNK_BYTES_BUDGET: usize = 4 << 20;
/// File-count budget per chunk -- bounds JSON array size when a
/// tree is thousands of tiny files.
const CHUNK_FILES_BUDGET: usize = 256;

/// What one whole-recipe scan settled on. `aggregate` is the
/// computed SPDX expression (possibly `NOASSERTION`); the status
/// decision happens in [`verdict`].
#[derive(Debug, Clone)]
pub struct ScanRunOutcome {
    /// license-mcp journal scan id (audit pointer).
    pub scan_id: String,
    /// Computed aggregate SPDX expression.
    pub aggregate: String,
    pub submitted: usize,
    pub low_confidence: usize,
    /// Persisted resolvable unknowns (residue + low-confidence).
    pub unknowns: usize,
    /// The recipe carries a `[license_scan]` policy block. The
    /// daemon scans with the DEFAULT policy regardless (the knobs
    /// are agent-writable, so honoring them would reopen the trust
    /// hole); their presence forces human review instead.
    pub recipe_has_policy: bool,
    /// The scanned recipe's own `[recipe].license_hint`, recorded
    /// beside the verdict for the reviewer.
    pub license_hint: Option<String>,
}

/// The low-confidence count that drives the review gate. Prefer
/// the policy-aware `aggregate.low_confidence_included`: only
/// fuzzy matches in files the aggregation policy KEEPS should
/// force review. Boilerplate the policy already skips
/// (autotools/libtool headers) is noise, not a review trigger.
/// Fall back to the raw `stats.low_confidence` for an old
/// license-api that predates the aggregate field.
fn gate_low_confidence(finished: &Value) -> usize {
    finished
        .pointer("/aggregate/low_confidence_included")
        .or_else(|| finished.pointer("/stats/low_confidence"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize
}

/// Decide the journal status for a finished scan. Ambiguity goes
/// to a human; everything else records as `auto`.
pub fn verdict(outcome: &ScanRunOutcome) -> (LicenseScanStatus, Option<String>) {
    if outcome.aggregate == "NOASSERTION" {
        (LicenseScanStatus::NeedsReview, Some("noassertion".into()))
    } else if outcome.low_confidence > 0 {
        (LicenseScanStatus::NeedsReview, Some("low_confidence".into()))
    } else if outcome.recipe_has_policy {
        (LicenseScanStatus::NeedsReview, Some("recipe_policy".into()))
    } else {
        (LicenseScanStatus::Auto, None)
    }
}

/// The parsed recipe plus the two recipe-local inputs to [`verdict`]:
/// whether it carries a `[license_scan]` block, and its `license_hint`.
fn recipe_inputs(recipe_dir: &Path) -> Result<(toml::Value, bool, Option<String>), Error> {
    let recipe_toml = recipe_dir.join("recipe.toml");
    let text = crate::recipe_source::read_text(&recipe_toml)?;
    let doc: toml::Value = toml::from_str(&text)
        .map_err(|e| Error::LicenseScan(format!("parse {}: {e}", recipe_toml.display())))?;
    let recipe_has_policy = doc.get("license_scan").is_some();
    let license_hint = doc
        .get("recipe")
        .and_then(|r| r.get("license_hint"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok((doc, recipe_has_policy, license_hint))
}

/// The outcome a fresh scan of `recipe_dir` would produce, rebuilt from
/// `prior`, a reusable scan of the same sources under another name
/// ([`Journal::reusable_license_scan`]). The scan reads only the source
/// bytes; the recipe's own policy and hint are re-read here.
pub fn reused_outcome(recipe_dir: &Path, prior: &LicenseScan) -> Result<ScanRunOutcome, Error> {
    let (_, recipe_has_policy, license_hint) = recipe_inputs(recipe_dir)?;
    Ok(ScanRunOutcome {
        scan_id: prior.scan_id.clone(),
        aggregate: prior.aggregate.clone(),
        submitted: 0,
        low_confidence: 0,
        unknowns: usize::try_from(prior.unknown_unresolved).unwrap_or(0),
        recipe_has_policy,
        license_hint,
    })
}

/// The recipe directory whose `[[source]]` sha-set is exactly
/// `sha_set`: the canonical copy under `registry_root` first, then the
/// candidate recipe of any target of that name. A needs_review verdict
/// is usually a candidate's -- the pre-build gate scans a closure's
/// candidate long before it reaches the registry -- so looking only at
/// the canonical tree skips every open review item for a new version.
/// None when no recipe on disk has those sources any more.
pub fn recipe_dir_for_sources(
    journal: &Journal,
    registry_root: &Path,
    name: &str,
    sha_set: &str,
) -> Result<Option<PathBuf>, Error> {
    let matches = |dir: &Path| {
        let toml = dir.join("recipe.toml");
        toml.is_file() && source_sha_set(&toml).ok().as_deref() == Some(sha_set)
    };
    let canonical = registry_root.recipe_dir(name);
    if matches(&canonical) {
        return Ok(Some(canonical));
    }
    for t in journal.list_targets_by_name(name)? {
        if let Some(p) = t.recipe_path.map(PathBuf::from) {
            if matches(&p) {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

/// One recipe's place in a backfill pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackfillOutcome {
    /// A completed scan already covers the current source sha-set.
    Covered,
    /// No scan covered it; one was run now and recorded.
    Scanned {
        aggregate: String,
        status: LicenseScanStatus,
    },
    /// Uncoverable this pass -- never scanned in dry-run mode, an
    /// unreadable recipe, or a scan/record failure. `reason`
    /// explains which.
    Gap { reason: String },
}

/// One reported recipe from a backfill pass: its name and what
/// happened. Callers (the `license-gaps` CLI) print these and
/// derive covered/scanned/gap counts; the gap count drives the
/// non-zero exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackfillReport {
    pub name: String,
    pub outcome: BackfillOutcome,
}

/// Scan one recipe dir and record the verdict against
/// `(name, sha_set)`. `attached_by` tags the journal row and
/// prefixes its note. Any scan or insert failure collapses to a
/// `Gap` so one bad recipe never aborts a sweep.
fn scan_and_record(
    journal: &Journal,
    client: &LicenseScanClient,
    name: &str,
    recipe_dir: &Path,
    sha_set: &str,
    work_dir: &Path,
    attached_by: &str,
) -> BackfillOutcome {
    match client.scan_recipe_sources(recipe_dir, work_dir) {
        Ok(outcome) => {
            let (status, review_reason) = verdict(&outcome);
            let note = format!(
                "{attached_by} backfill: {} files, {} low-confidence, {} unknowns",
                outcome.submitted, outcome.low_confidence, outcome.unknowns,
            );
            if let Err(e) = journal.insert_license_scan(&NewLicenseScan {
                recipe_name: name.to_string(),
                source_sha256s: sha_set.to_string(),
                scan_id: outcome.scan_id.clone(),
                aggregate: outcome.aggregate.clone(),
                unknown_unresolved: outcome.unknowns as i64,
                attached_by: attached_by.to_string(),
                note: Some(note),
                status,
                review_reason,
                license_hint: outcome.license_hint.clone(),
            }) {
                return BackfillOutcome::Gap {
                    reason: format!("scan recorded ERROR: {e}"),
                };
            }
            BackfillOutcome::Scanned {
                aggregate: outcome.aggregate,
                status,
            }
        }
        Err(e) => BackfillOutcome::Gap {
            reason: format!("scan FAILED: {e}"),
        },
    }
}

/// Walk the canonical registry: for each `name`, check whether a
/// completed scan covers its current source sha-set. `client =
/// None` is the dry-run -- gaps are reported, not filled; `Some`
/// fetches + scans each gap on the spot and records the verdict.
///
/// Returns one [`BackfillReport`] per name. A journal query error
/// is fatal (propagated); a per-recipe scan/record failure is a
/// `Gap`, not an abort.
pub fn backfill_canonical_gaps(
    journal: &Journal,
    registry_root: &Path,
    names: &[String],
    client: Option<&LicenseScanClient>,
    work_dir: &Path,
) -> Result<Vec<BackfillReport>, Error> {
    let mut reports = Vec::with_capacity(names.len());
    for name in names {
        let recipe_dir = registry_root.recipe_dir(name);
        let recipe_toml = recipe_dir.join("recipe.toml");
        let outcome = if !recipe_toml.is_file() {
            BackfillOutcome::Gap {
                reason: format!("recipe.toml missing under {}", registry_root.display()),
            }
        } else {
            match source_sha_set(&recipe_toml) {
                Err(e) => BackfillOutcome::Gap {
                    reason: format!("unreadable: {e}"),
                },
                Ok(sha_set) => match journal.license_scan_for(name, &sha_set)? {
                    Some(_) => BackfillOutcome::Covered,
                    None => match client {
                        None => {
                            let prior = journal.list_license_scans_for(name)?;
                            let why = if prior.is_empty() {
                                "never scanned"
                            } else {
                                "stale (sources changed since last scan)"
                            };
                            BackfillOutcome::Gap {
                                reason: why.to_string(),
                            }
                        }
                        Some(c) => scan_and_record(
                            journal,
                            c,
                            name,
                            &recipe_dir,
                            &sha_set,
                            work_dir,
                            "license-gaps",
                        ),
                    },
                },
            }
        };
        reports.push(BackfillReport {
            name: name.clone(),
            outcome,
        });
    }
    Ok(reports)
}

/// Scan the candidate sources of every pending proposal whose
/// candidate sha-set has no completed scan. The promotion gate
/// hashes the CANDIDATE (not the canonical tree), so a path-source
/// license fix that lives in the candidate awaiting approval
/// (SPDX headers / a COPYING added under
/// `candidates/<name>/<ulid>/source`) is otherwise uncovered and
/// promote refuses it. Always scans (no dry-run mode); the CLI
/// only invokes this under `--scan`.
///
/// Proposals whose winning attempt has no recipe path, a missing
/// `recipe.toml`, or no resolvable target are silently skipped
/// (not reported) -- they cannot be promoted anyway.
pub fn backfill_pending_candidates(
    journal: &Journal,
    client: &LicenseScanClient,
    work_dir: &Path,
) -> Result<Vec<BackfillReport>, Error> {
    let pending = journal.list_proposals_by_state(ProposalState::Pending)?;
    let mut reports = Vec::new();
    for p in &pending {
        let att = match journal.get_attempt(&p.winning_attempt_id)? {
            Some(a) if !a.recipe_path.is_empty() => a,
            _ => continue,
        };
        let cand_dir = Path::new(&att.recipe_path);
        if !cand_dir.join("recipe.toml").is_file() {
            continue;
        }
        let name = match journal.get_target(&p.target_id)? {
            Some(t) => t.name,
            None => continue,
        };
        let outcome = match source_sha_set(&cand_dir.join("recipe.toml")) {
            Err(e) => BackfillOutcome::Gap {
                reason: format!("candidate unreadable: {e}"),
            },
            Ok(sha_set) => match journal.license_scan_for(&name, &sha_set)? {
                Some(_) => BackfillOutcome::Covered,
                None => scan_and_record(
                    journal,
                    client,
                    &name,
                    cand_dir,
                    &sha_set,
                    work_dir,
                    "license-gaps --scan candidate",
                ),
            },
        };
        reports.push(BackfillReport { name, outcome });
    }
    Ok(reports)
}

/// Minimal client for license-api's `/license/v1/scan/*` session
/// surface. Same transport stack as the dispatcher client
/// (uds-http over a Unix socket, bearer token).
pub struct LicenseScanClient {
    socket: PathBuf,
    token: String,
    timeout: Duration,
    max_fetch_bytes: u64,
    cache_root: Option<PathBuf>,
    repo_roots: Vec<PathBuf>,
}

impl LicenseScanClient {
    pub fn new(socket: impl Into<PathBuf>, token: impl Into<String>) -> Self {
        Self {
            socket: socket.into(),
            token: token.into(),
            // Generous: a chunk scan is CPU-bound on the server
            // (askalono over up to 256 files).
            timeout: Duration::from_secs(300),
            max_fetch_bytes: crate::config::DEFAULT_SOURCE_FETCH_MAX_BYTES,
            cache_root: None,
            repo_roots: Vec::new(),
        }
    }

    /// Download ceiling for `url =` sources (config `source_fetch_max_bytes`).
    pub fn with_max_fetch_bytes(mut self, max_bytes: u64) -> Self {
        self.max_fetch_bytes = max_bytes;
        self
    }

    /// Where a pinned tarball may already be held, read before downloading;
    /// see [`source_scan::obtain_verified`].
    pub fn with_source_stores(mut self, cache_root: Option<PathBuf>, repo_roots: Vec<PathBuf>) -> Self {
        self.cache_root = cache_root;
        self.repo_roots = repo_roots;
        self
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let auth = format!("Bearer {}", self.token);
        let headers = [
            ("authorization", auth.as_str()),
            ("accept", "application/json"),
            ("content-type", "application/json"),
        ];
        let resp = uds_http::Client::new(&self.socket)
            .timeout(self.timeout)
            .request("POST", path, &headers, Some(body.to_string().as_bytes()))
            .map_err(|e| Error::LicenseScan(format!("license-api {path}: {e}")))?;
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|_| {
            json!({ "error": String::from_utf8_lossy(&resp.body).into_owned() })
        });
        if resp.status != 200 {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("(no error body)");
            return Err(Error::LicenseScan(format!(
                "license-api {path} returned HTTP {}: {msg}",
                resp.status
            )));
        }
        Ok(parsed)
    }

    fn begin(&self) -> Result<String, Error> {
        let v = self.post("/license/v1/scan/begin", &json!({}))?;
        v.get("session_id")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| Error::LicenseScan("scan/begin response missing session_id".into()))
    }

    fn chunk(&self, session_id: &str, files: &[(String, Vec<u8>)]) -> Result<(), Error> {
        use base64::Engine as _;
        let subs: Vec<Value> = files
            .iter()
            .map(|(label, bytes)| {
                json!({
                    "label": label,
                    "bytes_base64":
                        base64::engine::general_purpose::STANDARD.encode(bytes),
                })
            })
            .collect();
        self.post(
            "/license/v1/scan/chunk",
            &json!({ "session_id": session_id, "submissions": subs }),
        )?;
        Ok(())
    }

    fn finish(&self, session_id: &str) -> Result<Value, Error> {
        self.post("/license/v1/scan/finish", &json!({ "session_id": session_id }))
    }

    fn abort(&self, session_id: &str) {
        let _ = self.post("/license/v1/scan/abort", &json!({ "session_id": session_id }));
    }

    /// Scan every source of the recipe at `recipe_dir`: fetched
    /// `[[source]]` tarballs are downloaded to `work_dir` (verified
    /// against the recipe sha256, deleted afterwards) and
    /// enumerated in memory; `path =` sources are walked from the
    /// recipe directory. Returns the finished-scan outcome; the
    /// caller records it in the journal.
    pub fn scan_recipe_sources(
        &self,
        recipe_dir: &Path,
        work_dir: &Path,
    ) -> Result<ScanRunOutcome, Error> {
        let (doc, recipe_has_policy, license_hint) = recipe_inputs(recipe_dir)?;
        let sources: Vec<&toml::Value> = doc
            .get("source")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default();

        let session_id = self.begin()?;
        let result = (|| {
            let mut batch: Vec<(String, Vec<u8>)> = Vec::new();
            let mut batch_bytes = 0usize;
            {
                let mut sink = |label: String, bytes: Vec<u8>| -> Result<(), Error> {
                    batch_bytes += bytes.len();
                    batch.push((label, bytes));
                    if batch.len() >= CHUNK_FILES_BUDGET || batch_bytes >= CHUNK_BYTES_BUDGET {
                        self.chunk(&session_id, &batch)?;
                        batch.clear();
                        batch_bytes = 0;
                    }
                    Ok(())
                };

                for src in &sources {
                    if let Some(url) = src.get("url").and_then(|v| v.as_str()) {
                        let sha256 = src
                            .get("sha256")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                Error::LicenseScan(format!(
                                    "source {url:?} has no sha256; refusing to scan \
                                     unverifiable bytes"
                                ))
                            })?;
                        let fetch = source_scan::SourceFetch {
                            cache_root: self.cache_root.as_deref(),
                            repo_roots: &self.repo_roots,
                            max_bytes: self.max_fetch_bytes,
                        };
                        let tarball = source_scan::obtain_verified(url, sha256, work_dir, &fetch)
                            .map_err(Error::LicenseScan)?;
                        source_scan::for_each_archive_file(tarball.path(), work_dir, &mut sink)?;
                    } else if let Some(rel) = src.get("path").and_then(|v| v.as_str()) {
                        let dir = source_scan::confined_source_path(recipe_dir, rel)
                            .map_err(Error::LicenseScan)?;
                        if dir.is_dir() {
                            source_scan::for_each_dir_file(&dir, &mut sink)?;
                        } else if dir.is_file() {
                            let bytes = std::fs::read(&dir)?;
                            let capped =
                                bytes[..bytes.len().min(source_scan::MAX_SCAN_FILE_BYTES)]
                                    .to_vec();
                            sink(rel.to_string(), capped)?;
                        } else {
                            return Err(Error::LicenseScan(format!(
                                "source path {:?} does not exist under {}",
                                rel,
                                recipe_dir.display()
                            )));
                        }
                    }
                }

                if !batch.is_empty() {
                    self.chunk(&session_id, &batch)?;
                }
            }

            let finished = self.finish(&session_id)?;
            let scan_id = finished
                .get("scan_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    Error::LicenseScan("scan/finish response missing scan_id".into())
                })?
                .to_string();
            let aggregate = finished
                .pointer("/aggregate/spdx")
                .and_then(|v| v.as_str())
                .unwrap_or("NOASSERTION")
                .to_string();
            let low_confidence = gate_low_confidence(&finished);
            // Post-triage finish carries counts, not bodies (a
            // gcc-class scan emits >100k unknowns; shipping them
            // blew the body cap). Fall back to the legacy array
            // shape for an old license-api.
            let unknowns = finished
                .get("unknowns_persisted")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .or_else(|| {
                    finished
                        .get("unknowns")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                })
                .unwrap_or(0);
            let submitted = finished
                .pointer("/stats/submitted")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            Ok(ScanRunOutcome {
                scan_id,
                aggregate,
                submitted,
                low_confidence,
                unknowns,
                recipe_has_policy,
                license_hint,
            })
        })();
        if result.is_err() {
            self.abort(&session_id);
        }
        result
    }
}

/// Test-only canned license-api stub, shared with the runner's
/// gate tests.
#[cfg(test)]
pub(crate) mod testutil {
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::{Receiver, channel};

    /// Minimal canned license-api: accepts connections until the
    /// listener is dropped, answers by path, and reports each
    /// request's (path, body) on a channel for assertions. Every
    /// finish reports an unambiguous ISC verdict over 2 files.
    pub(crate) fn stub_license_api(socket: std::path::PathBuf) -> Receiver<(String, Value)> {
        stub_license_api_failing(socket, None)
    }

    /// As [`stub_license_api`], but `fail_path` answers HTTP 500 with `{"error":"stub refused"}`.
    pub(crate) fn stub_license_api_failing(
        socket: std::path::PathBuf,
        fail_path: Option<&'static str>,
    ) -> Receiver<(String, Value)> {
        let (tx, rx) = channel();
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let mut reader = BufReader::new(stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let body_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

                let response = match path.as_str() {
                    "/license/v1/scan/begin" => {
                        json!({ "session_id": "S1", "started_at": "t0" })
                    }
                    "/license/v1/scan/chunk" => {
                        json!({ "session_id": "S1", "received": 1, "total_submitted": 1 })
                    }
                    "/license/v1/scan/finish" => json!({
                        "scan_id": "01STUBSCAN",
                        "aggregate": { "spdx": "ISC", "used_override": false },
                        "stats": { "submitted": 2, "low_confidence": 0 },
                        "unknowns_persisted": 0,
                        "unknowns_discarded_no_signal": 0,
                    }),
                    _ => json!({ "error": format!("no such route: {path}") }),
                };
                // Record the call BEFORE acking. `scan_recipe_sources` runs
                // synchronously in the test thread and returns the moment it
                // reads the response, so acking first races the channel send:
                // a test collecting calls right after the client returns could
                // miss the last one. Sending first makes every call visible by
                // the time the client observes its response.
                let (status, response) = if fail_path == Some(path.as_str()) {
                    ("500 Internal Server Error", json!({ "error": "stub refused" }))
                } else {
                    ("200 OK", response)
                };
                let _ = tx.send((path, body_json));
                let body = response.to_string();
                let mut stream = reader.into_inner();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
            }
        });
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(aggregate: &str, low_confidence: usize, policy: bool) -> ScanRunOutcome {
        ScanRunOutcome {
            scan_id: "01SCAN".into(),
            aggregate: aggregate.into(),
            submitted: 10,
            low_confidence,
            unknowns: 3,
            recipe_has_policy: policy,
            license_hint: None,
        }
    }

    #[test]
    fn clean_scan_is_auto_even_with_unknowns() {
        // Residue unknowns are advisory: binaries and headerless
        // files must not force review when the aggregate is solid.
        let (status, reason) = verdict(&outcome("MIT", 0, false));
        assert_eq!(status, LicenseScanStatus::Auto);
        assert!(reason.is_none());
    }

    #[test]
    fn noassertion_needs_review() {
        let (status, reason) = verdict(&outcome("NOASSERTION", 0, false));
        assert_eq!(status, LicenseScanStatus::NeedsReview);
        assert_eq!(reason.as_deref(), Some("noassertion"));
    }

    #[test]
    fn low_confidence_needs_review() {
        let (status, reason) = verdict(&outcome("MIT", 2, false));
        assert_eq!(status, LicenseScanStatus::NeedsReview);
        assert_eq!(reason.as_deref(), Some("low_confidence"));
    }

    #[test]
    fn gate_prefers_policy_aware_low_confidence() {
        // Raw stat counts skipped boilerplate (7); the policy-aware
        // field is what the gate must honor (0 -> no review).
        let finished = json!({
            "aggregate": { "spdx": "MIT", "low_confidence_included": 0 },
            "stats": { "submitted": 100, "low_confidence": 7 },
        });
        assert_eq!(gate_low_confidence(&finished), 0);
    }

    #[test]
    fn gate_counts_low_confidence_in_kept_files() {
        let finished = json!({
            "aggregate": { "spdx": "MIT", "low_confidence_included": 2 },
            "stats": { "submitted": 100, "low_confidence": 9 },
        });
        assert_eq!(gate_low_confidence(&finished), 2);
    }

    #[test]
    fn gate_falls_back_to_raw_stat_for_old_license_api() {
        // No aggregate field (old license-api): use the raw stat.
        let finished = json!({
            "aggregate": { "spdx": "MIT" },
            "stats": { "submitted": 100, "low_confidence": 4 },
        });
        assert_eq!(gate_low_confidence(&finished), 4);
    }

    #[test]
    fn recipe_policy_block_needs_review() {
        // [license_scan] knobs are agent-writable; the daemon scans
        // with the default policy and routes the final call to a
        // human instead of honoring them silently.
        let (status, reason) = verdict(&outcome("MIT", 0, true));
        assert_eq!(status, LicenseScanStatus::NeedsReview);
        assert_eq!(reason.as_deref(), Some("recipe_policy"));
    }

    // ---- end-to-end against a stub license-api ----

    use super::testutil::stub_license_api;

    #[test]
    fn scan_recipe_sources_walks_local_payload_and_finishes() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let rx = stub_license_api(socket.clone());

        // A path-source recipe: no network involved.
        let recipe_dir = tmp.path().join("recipe");
        std::fs::create_dir_all(recipe_dir.join("payload")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"local\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"ISC\"\n\n\
             [[source]]\nname = \"main\"\npath = \"payload\"\n",
        )
        .unwrap();
        std::fs::write(recipe_dir.join("payload/LICENSE"), b"ISC license text").unwrap();
        std::fs::write(recipe_dir.join("payload/x.c"), b"int x;").unwrap();

        let client = LicenseScanClient::new(&socket, "tok");
        let outcome = client
            .scan_recipe_sources(&recipe_dir, &tmp.path().join("work"))
            .unwrap();
        assert_eq!(outcome.scan_id, "01STUBSCAN");
        assert_eq!(outcome.aggregate, "ISC");
        assert_eq!(outcome.submitted, 2);
        assert_eq!(outcome.low_confidence, 0);
        assert!(!outcome.recipe_has_policy);
        assert_eq!(outcome.license_hint.as_deref(), Some("ISC"));

        // begin, one chunk (2 small files fit one batch), finish. Block for
        // the three expected calls rather than snapshotting the channel: even
        // with the stub recording before acking, a blocking recv is immune to
        // any residual scheduling skew and fails loudly (not flakily) if a
        // call never arrives.
        let calls: Vec<(String, Value)> = (0..3)
            .map(|_| {
                rx.recv_timeout(std::time::Duration::from_secs(10))
                    .expect("expected 3 license-api calls (begin/chunk/finish)")
            })
            .collect();
        let paths: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/license/v1/scan/begin",
                "/license/v1/scan/chunk",
                "/license/v1/scan/finish"
            ]
        );
        let subs = calls[1].1["submissions"].as_array().unwrap();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[0]["label"], "LICENSE");
        assert_eq!(subs[1]["label"], "x.c");
    }

    #[test]
    fn scan_recipe_sources_detects_policy_block() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());

        let recipe_dir = tmp.path().join("recipe");
        std::fs::create_dir_all(recipe_dir.join("payload")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"local\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"ISC\"\n\n\
             [license_scan]\nextra_skip = [\"docs/\"]\n\n\
             [[source]]\nname = \"main\"\npath = \"payload\"\n",
        )
        .unwrap();
        std::fs::write(recipe_dir.join("payload/LICENSE"), b"ISC").unwrap();

        let client = LicenseScanClient::new(&socket, "tok");
        let outcome = client
            .scan_recipe_sources(&recipe_dir, &tmp.path().join("work"))
            .unwrap();
        assert!(outcome.recipe_has_policy);
        let (status, reason) = verdict(&outcome);
        assert_eq!(status, LicenseScanStatus::NeedsReview);
        assert_eq!(reason.as_deref(), Some("recipe_policy"));
    }

    fn scan_paths_after(
        socket: &Path,
        fail_path: Option<&'static str>,
        recipe_dir: &Path,
        work: &Path,
    ) -> (Result<ScanRunOutcome, Error>, Vec<(String, Value)>) {
        let rx = super::testutil::stub_license_api_failing(socket.to_path_buf(), fail_path);
        let result = LicenseScanClient::new(socket, "tok").scan_recipe_sources(recipe_dir, work);
        (result, rx.try_iter().collect())
    }

    fn write_recipe(dir: &Path, sources: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"r\"\nversion = \"1\"\nrelease = 1\n\n{sources}"),
        )
        .unwrap();
    }

    #[test]
    fn a_url_source_without_sha256_is_refused_and_the_session_aborted() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(&recipe, "[[source]]\nurl = \"https://unreachable.invalid/x.tar\"\n");
        let (result, calls) =
            scan_paths_after(&tmp.path().join("s.sock"), None, &recipe, &tmp.path().join("w"));
        let err = result.unwrap_err();
        assert!(matches!(err, Error::LicenseScan(_)), "{err:?}");
        assert!(err.to_string().contains("has no sha256"), "{err}");
        assert_eq!(calls.last().unwrap().0, "/license/v1/scan/abort");
    }

    #[test]
    fn a_fetched_source_with_the_wrong_digest_errors_and_leaves_no_temp_file() {
        let tmp = tempfile::tempdir().unwrap();
        let tarball = tmp.path().join("x.tar");
        std::fs::write(&tarball, b"not the pinned bytes").unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(
            &recipe,
            &format!(
                "[[source]]\nurl = \"file://{}\"\nsha256 = \"{}\"\n",
                tarball.display(),
                "0".repeat(64)
            ),
        );
        let work = tmp.path().join("w");
        let (result, calls) = scan_paths_after(&tmp.path().join("s.sock"), None, &recipe, &work);
        assert!(result.unwrap_err().to_string().contains("fetch file://"));
        assert_eq!(calls.last().unwrap().0, "/license/v1/scan/abort");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    #[test]
    fn a_path_source_outside_the_recipe_dir_is_refused_and_aborted() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("secret"), b"not yours").unwrap();
        for (i, rel) in ["../secret", "/etc/passwd", "payload/../../secret"].iter().enumerate() {
            let recipe = tmp.path().join("recipe");
            write_recipe(&recipe, &format!("[[source]]\npath = \"{rel}\"\n"));
            let socket = tmp.path().join(format!("s{i}.sock"));
            let (result, calls) = scan_paths_after(&socket, None, &recipe, &tmp.path().join("w"));
            let err = result.unwrap_err();
            assert!(matches!(err, Error::LicenseScan(_)), "{rel}: {err:?}");
            assert!(err.to_string().contains("stay inside"), "{rel}: {err}");
            assert!(calls.iter().all(|(p, _)| p != "/license/v1/scan/chunk"), "{rel}");
            assert_eq!(calls.last().unwrap().0, "/license/v1/scan/abort");
        }
    }

    #[test]
    fn a_fetch_over_the_configured_ceiling_fails_and_leaves_no_temp_file() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let body = b"0123456789abcdef";
        let tarball = tmp.path().join("x.tar");
        std::fs::write(&tarball, body).unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(
            &recipe,
            &format!(
                "[[source]]\nurl = \"file://{}\"\nsha256 = \"{:x}\"\n",
                tarball.display(),
                Sha256::digest(body)
            ),
        );
        let socket = tmp.path().join("s.sock");
        let rx = super::testutil::stub_license_api_failing(socket.clone(), None);
        let work = tmp.path().join("w");
        let err = LicenseScanClient::new(&socket, "tok")
            .with_max_fetch_bytes(4)
            .scan_recipe_sources(&recipe, &work)
            .unwrap_err();
        assert!(err.to_string().contains("max_bytes=4"), "{err}");
        assert_eq!(rx.try_iter().last().unwrap().0, "/license/v1/scan/abort");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    #[test]
    fn a_missing_path_source_errors_and_aborts() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(&recipe, "[[source]]\npath = \"nope\"\n");
        let (result, calls) =
            scan_paths_after(&tmp.path().join("s.sock"), None, &recipe, &tmp.path().join("w"));
        assert!(result.unwrap_err().to_string().contains("does not exist"));
        assert_eq!(calls.last().unwrap().0, "/license/v1/scan/abort");
    }

    #[test]
    fn a_non_200_reply_surfaces_the_body_error_and_aborts() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(&recipe, "[[source]]\npath = \"LICENSE\"\n");
        std::fs::write(recipe.join("LICENSE"), b"ISC").unwrap();
        let (result, calls) = scan_paths_after(
            &tmp.path().join("s.sock"),
            Some("/license/v1/scan/chunk"),
            &recipe,
            &tmp.path().join("w"),
        );
        let err = result.unwrap_err().to_string();
        assert!(err.contains("HTTP 500") && err.contains("stub refused"), "{err}");
        assert_eq!(calls.last().unwrap().0, "/license/v1/scan/abort");
    }

    #[test]
    fn a_single_file_path_source_is_capped_at_the_scan_limit() {
        use base64::Engine as _;
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(&recipe, "[[source]]\npath = \"big\"\n");
        std::fs::write(recipe.join("big"), vec![b'a'; source_scan::MAX_SCAN_FILE_BYTES + 10])
            .unwrap();
        let (result, calls) =
            scan_paths_after(&tmp.path().join("s.sock"), None, &recipe, &tmp.path().join("w"));
        result.unwrap();
        let chunk = calls.iter().find(|(p, _)| p == "/license/v1/scan/chunk").unwrap();
        let sub = &chunk.1["submissions"][0];
        assert_eq!(sub["label"], "big");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(sub["bytes_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(bytes.len(), source_scan::MAX_SCAN_FILE_BYTES);
    }

    #[test]
    fn more_files_than_the_chunk_budget_flush_mid_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = tmp.path().join("recipe");
        write_recipe(&recipe, "[[source]]\npath = \"payload\"\n");
        std::fs::create_dir_all(recipe.join("payload")).unwrap();
        for i in 0..=CHUNK_FILES_BUDGET {
            std::fs::write(recipe.join(format!("payload/f{i}.c")), b"int x;").unwrap();
        }
        let (result, calls) =
            scan_paths_after(&tmp.path().join("s.sock"), None, &recipe, &tmp.path().join("w"));
        result.unwrap();
        let chunks: Vec<usize> = calls
            .iter()
            .filter(|(p, _)| p == "/license/v1/scan/chunk")
            .map(|(_, b)| b["submissions"].as_array().unwrap().len())
            .collect();
        assert_eq!(chunks, vec![CHUNK_FILES_BUDGET, 1]);
    }

    // ---- backfill passes against a stub license-api ----

    use crate::id::ClosureId;
    use crate::journal::Journal;
    use crate::rows::{NewAttempt, NewClosure, NewLicenseScan, NewProposal, NewTarget};

    fn open_journal(dir: &Path) -> Journal {
        Journal::open_or_init(&dir.join("journal.sqlite")).unwrap()
    }

    /// Write `recipes/<name>/recipe.toml` (+ a payload dir) under
    /// `root` and return that recipe dir.
    fn write_canonical_recipe(root: &Path, name: &str, release: i64) -> PathBuf {
        let dir = root.join("recipes").join(name);
        std::fs::create_dir_all(dir.join("payload")).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = {release}\n\
                 license_hint = \"ISC\"\n\n[[source]]\npath = \"payload\"\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("payload/LICENSE"), b"ISC license text").unwrap();
        dir
    }

    fn seed_target(j: &Journal, closure: &ClosureId, name: &str) -> crate::id::TargetId {
        j.insert_target(&NewTarget {
            closure_id: closure.clone(),
            name: name.to_string(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: None,
        })
        .unwrap()
    }

    fn recipe_with_source(dir: &Path, sha: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
                 [[source]]\nurl = \"https://e.invalid/x.tgz\"\nsha256 = \"{sha}\"\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn a_verdict_is_traced_to_the_canonical_or_candidate_recipe_with_its_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        let (old, new) = ("a".repeat(64), "b".repeat(64));
        recipe_with_source(&root.join("recipes").join("mesa"), &old);
        let cand = tmp.path().join("cand/mesa");
        recipe_with_source(&cand, &new);
        let closure = j
            .insert_closure(&NewClosure { name: "c".into(), spec_path: String::new() })
            .unwrap();
        j.insert_target(&NewTarget {
            closure_id: closure,
            name: "mesa".into(),
            upstream: "u".into(),
            topo_rank: 0,
            recipe_path: Some(cand.display().to_string()),
        })
        .unwrap();

        let sha = |dir: &Path| source_sha_set(&dir.join("recipe.toml")).unwrap();
        let canon_sha = sha(&root.join("recipes/mesa"));
        let cand_sha = sha(&cand);
        assert_ne!(canon_sha, cand_sha);
        assert_eq!(
            recipe_dir_for_sources(&j, &root, "mesa", &canon_sha).unwrap(),
            Some(root.join("recipes/mesa"))
        );
        assert_eq!(recipe_dir_for_sources(&j, &root, "mesa", &cand_sha).unwrap(), Some(cand));
        assert_eq!(recipe_dir_for_sources(&j, &root, "mesa", &"c".repeat(64)).unwrap(), None);
        assert_eq!(recipe_dir_for_sources(&j, &root, "other", &cand_sha).unwrap(), None);
    }

    #[test]
    fn canonical_dry_run_reports_covered_and_gaps() {
        let tmp = tempfile::tempdir().unwrap();
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        let dir = write_canonical_recipe(&root, "covered", 1);
        write_canonical_recipe(&root, "uncovered", 1);
        // Pre-record a scan covering `covered`'s current sha-set.
        let sha = crate::promote::source_sha_set(&dir.join("recipe.toml")).unwrap();
        j.insert_license_scan(&NewLicenseScan {
            recipe_name: "covered".into(),
            source_sha256s: sha,
            scan_id: "01PRIOR".into(),
            aggregate: "ISC".into(),
            unknown_unresolved: 0,
            attached_by: "test".into(),
            note: None,
            status: LicenseScanStatus::Auto,
            review_reason: None,
            license_hint: None,
        })
        .unwrap();

        let names = vec!["covered".to_string(), "uncovered".to_string(), "absent".to_string()];
        let reports =
            backfill_canonical_gaps(&j, &root, &names, None, &tmp.path().join("work")).unwrap();
        assert_eq!(reports[0].outcome, BackfillOutcome::Covered);
        assert_eq!(
            reports[1].outcome,
            BackfillOutcome::Gap { reason: "never scanned".into() }
        );
        // No recipe.toml on disk for `absent`.
        assert!(matches!(reports[2].outcome, BackfillOutcome::Gap { .. }));
    }

    #[test]
    fn backfill_journal_errors_propagate_instead_of_reading_as_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        write_canonical_recipe(&root, "zlib", 1);
        j.conn()
            .execute(
                "INSERT INTO license_scans (id, recipe_name, source_sha256s, scan_id, \
                 aggregate, unknown_unresolved, attached_by, attached_at, status) \
                 VALUES ('x', 'zlib', 'old', 's', 'MIT', 0, 't', 't', 'bogus')",
                [],
            )
            .unwrap();
        let names = vec!["zlib".to_string()];
        assert!(backfill_canonical_gaps(&j, &root, &names, None, &tmp.path().join("work")).is_err());

        j.conn().execute_batch("DROP TABLE promotions; DROP TABLE proposals;").unwrap();
        let client = LicenseScanClient::new(tmp.path().join("none.sock"), "tok");
        assert!(backfill_pending_candidates(&j, &client, &tmp.path().join("work")).is_err());
    }

    fn gap_reason(r: &BackfillReport) -> &str {
        match &r.outcome {
            BackfillOutcome::Gap { reason } => reason,
            other => panic!("{}: expected a gap, got {other:?}", r.name),
        }
    }

    #[test]
    fn canonical_dry_run_reports_unreadable_and_stale_as_gaps() {
        let tmp = tempfile::tempdir().unwrap();
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        let bad = root.join("recipes/bad");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(bad.join("recipe.toml"), "not = [toml").unwrap();
        write_canonical_recipe(&root, "moved", 1);
        j.insert_license_scan(&NewLicenseScan {
            recipe_name: "moved".into(),
            source_sha256s: "path:old".into(),
            scan_id: "01PRIOR".into(),
            aggregate: "ISC".into(),
            unknown_unresolved: 0,
            attached_by: "test".into(),
            note: None,
            status: LicenseScanStatus::Auto,
            review_reason: None,
            license_hint: None,
        })
        .unwrap();

        let names = vec!["bad".to_string(), "moved".to_string()];
        let reports =
            backfill_canonical_gaps(&j, &root, &names, None, &tmp.path().join("work")).unwrap();
        assert!(gap_reason(&reports[0]).starts_with("unreadable: "), "{reports:?}");
        assert_eq!(gap_reason(&reports[1]), "stale (sources changed since last scan)");
    }

    #[test]
    fn a_failed_scan_is_a_gap_and_the_sweep_continues() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        let broken = root.join("recipes/broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(
            broken.join("recipe.toml"),
            "[recipe]\nname = \"broken\"\nversion = \"1\"\nrelease = 1\n\n\
             [[source]]\npath = \"gone\"\n",
        )
        .unwrap();
        write_canonical_recipe(&root, "zlib", 1);

        let client = LicenseScanClient::new(&socket, "tok");
        let names = vec!["broken".to_string(), "zlib".to_string()];
        let reports =
            backfill_canonical_gaps(&j, &root, &names, Some(&client), &tmp.path().join("work"))
                .unwrap();
        assert!(gap_reason(&reports[0]).starts_with("scan FAILED: "), "{reports:?}");
        assert!(matches!(reports[1].outcome, BackfillOutcome::Scanned { .. }));
    }

    #[test]
    fn a_scan_that_cannot_be_recorded_is_a_gap() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        j.conn()
            .execute_batch(
                "CREATE TEMP TRIGGER boom BEFORE INSERT ON license_scans \
                 BEGIN SELECT RAISE(ABORT, 'boom'); END",
            )
            .unwrap();
        let root = tmp.path().join("canon");
        write_canonical_recipe(&root, "zlib", 1);
        let client = LicenseScanClient::new(&socket, "tok");
        let reports = backfill_canonical_gaps(
            &j,
            &root,
            &["zlib".to_string()],
            Some(&client),
            &tmp.path().join("work"),
        )
        .unwrap();
        assert!(gap_reason(&reports[0]).starts_with("scan recorded ERROR: "), "{reports:?}");
    }

    #[test]
    fn canonical_scan_fills_the_gap_and_records() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        let root = tmp.path().join("canon");
        write_canonical_recipe(&root, "zlib", 1);

        let client = LicenseScanClient::new(&socket, "tok");
        let names = vec!["zlib".to_string()];
        let reports =
            backfill_canonical_gaps(&j, &root, &names, Some(&client), &tmp.path().join("work"))
                .unwrap();
        assert_eq!(
            reports[0].outcome,
            BackfillOutcome::Scanned { aggregate: "ISC".into(), status: LicenseScanStatus::Auto }
        );
        // The row is now persisted: a dry-run re-walk sees it covered.
        let again =
            backfill_canonical_gaps(&j, &root, &names, None, &tmp.path().join("work")).unwrap();
        assert_eq!(again[0].outcome, BackfillOutcome::Covered);
    }

    /// Seed a pending proposal whose winning attempt points at
    /// `candidate_dir`. Returns nothing; the journal now has the row.
    fn seed_pending_proposal(j: &Journal, closure: &ClosureId, name: &str, candidate_dir: &Path) {
        let target = seed_target(j, closure, name);
        let attempt = j
            .insert_attempt(&NewAttempt {
                target_id: target.clone(),
                parent_id: None,
                recipe_path: candidate_dir.to_string_lossy().into_owned(),
                mutation: "seed".into(),
                budget_class: None,
            })
            .unwrap();
        j.propose_promotion(&NewProposal {
            target_id: target,
            winning_attempt_id: attempt,
            rationale: "t".into(),
        })
        .unwrap();
    }

    #[test]
    fn candidate_pass_scans_uncovered_candidate() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        let closure = j
            .insert_closure(&NewClosure { name: "c".into(), spec_path: String::new() })
            .unwrap();

        // A candidate dir with its own payload (a path-source recipe).
        let cand = tmp.path().join("candidates/os-release/01ABC");
        std::fs::create_dir_all(cand.join("source")).unwrap();
        std::fs::write(
            cand.join("recipe.toml"),
            "[recipe]\nname = \"os-release\"\nversion = \"1\"\nrelease = 7\n\
             license_hint = \"CC0-1.0\"\n\n[[source]]\npath = \"source\"\n",
        )
        .unwrap();
        std::fs::write(cand.join("source/COPYING"), b"ISC license text").unwrap();
        seed_pending_proposal(&j, &closure, "os-release", &cand);

        let client = LicenseScanClient::new(&socket, "tok");
        let reports =
            backfill_pending_candidates(&j, &client, &tmp.path().join("work")).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].name, "os-release");
        assert_eq!(
            reports[0].outcome,
            BackfillOutcome::Scanned { aggregate: "ISC".into(), status: LicenseScanStatus::Auto }
        );
        // Re-running sees it covered -- the candidate sha-set is now
        // recorded, which is exactly what the promotion gate checks.
        let again =
            backfill_pending_candidates(&j, &client, &tmp.path().join("work")).unwrap();
        assert_eq!(again[0].outcome, BackfillOutcome::Covered);
    }

    #[test]
    fn candidate_pass_reports_an_unreadable_candidate_as_a_gap() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        let closure = j
            .insert_closure(&NewClosure { name: "c".into(), spec_path: String::new() })
            .unwrap();
        let cand = tmp.path().join("candidates/bad/01ABC");
        std::fs::create_dir_all(&cand).unwrap();
        std::fs::write(cand.join("recipe.toml"), "not = [toml").unwrap();
        seed_pending_proposal(&j, &closure, "bad", &cand);

        let client = LicenseScanClient::new(&socket, "tok");
        let reports =
            backfill_pending_candidates(&j, &client, &tmp.path().join("work")).unwrap();
        assert!(gap_reason(&reports[0]).starts_with("candidate unreadable: "), "{reports:?}");
    }

    #[test]
    fn candidate_pass_skips_proposals_with_missing_candidate_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("license-api.sock");
        let _rx = stub_license_api(socket.clone());
        let j = open_journal(tmp.path());
        let closure = j
            .insert_closure(&NewClosure { name: "c".into(), spec_path: String::new() })
            .unwrap();
        // recipe_path points nowhere -- no recipe.toml on disk.
        seed_pending_proposal(&j, &closure, "ghost", &tmp.path().join("does/not/exist"));

        let client = LicenseScanClient::new(&socket, "tok");
        let reports =
            backfill_pending_candidates(&j, &client, &tmp.path().join("work")).unwrap();
        assert!(reports.is_empty(), "missing candidate dir is silently skipped");
    }

    #[test]
    fn unreachable_license_api_is_a_typed_error() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe_dir = tmp.path().join("recipe");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        let client = LicenseScanClient::new(tmp.path().join("absent.sock"), "tok");
        let err = client
            .scan_recipe_sources(&recipe_dir, &tmp.path().join("work"))
            .unwrap_err();
        assert!(matches!(err, Error::LicenseScan(_)), "{err}");
    }
}
