//! Push a repo to a plain static-files server with rsync, in the order
//! `docs/design/repo.md` "Mirroring" requires: freeze, content, verify, flip,
//! delete.
//!
//! Everything runs on the source host. The destination needs `sshd` and
//! `rsync` and nothing else; it is never asked to run repo-server, and it never
//! connects back. The destination may also be a local path, which is what the
//! tests use.
//!
//! Deletions are deferred through a ledger kept on the source host: a path the
//! source no longer has is recorded the first time a push sees it missing and
//! removed from the destination only once `retention` has passed since then.
//! That gives a client that started reading the destination's previous chain
//! just before the flip the same window the source gives its own readers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pkg_tuf::{Root, Signed, Snapshot, Timestamp};

use crate::{is_lowercase_hex, sha256_hex, MetadataLock};

#[derive(Debug, thiserror::Error)]
pub enum MirrorError {
    #[error("io at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{path} is missing: this repo has not rolled since it began writing \
         consistent-snapshot names; publish to it once, then push"
    )]
    NotConsistent { path: PathBuf },
    #[error("the chain timestamp.json pins does not hold together: {0}")]
    Chain(String),
    #[error("rsync ({step}) failed with {status}: {stderr}")]
    Rsync {
        step: &'static str,
        status: String,
        /// The process exit code, when it exited rather than being signalled.
        code: Option<i32>,
        stderr: String,
    },
    #[error("the destination does not hold the frozen chain; not flipping. Differs: {}", .0.join(", "))]
    Verify(Vec<String>),
    #[error("{0}")]
    Order(String),
    #[error(
        "not flipping to timestamp v{offered}: the destination already served \
         v{served} with different bytes, and every client that saw it refuses \
         an older or equal-version fork (was the metadata restored from a backup?). \
         If the repo was deliberately recreated under a new root, remove {} and push again",
        record.display()
    )]
    Backwards { served: u64, offered: u64, record: PathBuf },
    #[error("the run's time budget ran out before the content was all sent; the next run resumes it")]
    OutOfTime,
}

/// An interrupted transfer keeps what it sent here, next to the file, and the
/// next push resumes it instead of resending a multi-GB payload. A push that
/// never comes back leaves the directory behind; the source never has one, so
/// the delete step reaps it after `retention` like any other stray.
const PARTIAL_DIR: &str = "--partial-dir=.rsync-partial";

/// Subpackages whose payloads wait until every repo of the run has flipped.
/// See docs/design/repo.md "Deferred debug payloads".
const DEFERRED_SUBPKGS: &[&str] = &["debug", "debugsrc"];

/// How long one run of the mirror may spend on content before it stops
/// starting transfers and signals the ones in flight.
pub const DEFAULT_MAX_RUNTIME: Duration = Duration::from_secs(2 * 3600);

/// What the content step leaves to the metadata step or never sends.
const EXCLUDES: &[&str] = &["--exclude=/metadata/", "--exclude=/.repo.lock", "--exclude=*.tmp.[0-9]*"];

/// Parallel rsync streams for the content step, unless configured. A single
/// TCP stream reached about 2.5 Mbit/s over the producer's Starlink uplink and
/// four about 8, so the link caps each flow well below what it can carry.
pub const DEFAULT_STREAMS: usize = 4;

/// The destination serves every file to a web server running as someone else,
/// so its modes are set, not copied: the source tree is private to the
/// dispatcher. With `-a` this also corrects files already there.
const CHMOD: &str = "--chmod=D0755,F0644";

/// Where the metadata step's delta bases live on the destination.
const SEED_DIR: &str = "metadata/.seed";

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> MirrorError + '_ {
    move |source| MirrorError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Every `N.root.json` as (file name, bytes), and the newest root they verify to.
type RootChain = (Vec<(String, Vec<u8>)>, Root);

/// Held for the length of one push to one destination.
pub struct PushLock(#[allow(dead_code)] MetadataLock);

/// One source repo and where it goes.
#[derive(Debug, Clone)]
pub struct Mirror {
    /// The repo root on this host.
    pub src: PathBuf,
    /// An rsync destination: `host:/srv/repo/Common` or a local path.
    pub dst: String,
    /// Remote shell for rsync (`-e`). `None` leaves rsync's default.
    pub rsh: Option<String>,
    /// Where the ledger, the lock and the staging copy live.
    pub state_dir: PathBuf,
    /// How long a path the source dropped stays on the destination.
    pub retention: Duration,
    /// Parallel rsync streams for the content step; see [`DEFAULT_STREAMS`].
    pub streams: usize,
    /// When content transfers stop: none start after it, and those in
    /// flight are signalled and resume from their partial files next run.
    /// `None` never stops them.
    pub deadline: Option<Instant>,
    /// Report each step, each chunk and each retry on stdout. A push runs for
    /// hours and its trouble is in the shape of the work -- how much is
    /// missing, how it divided, which stream is still going -- so the journal
    /// says all of it rather than leaving an operator to `pgrep`.
    pub log: bool,
}

/// The chain one `timestamp.json` pins, copied aside so the source can keep
/// rolling and pruning while the push runs.
#[derive(Debug, Clone)]
pub struct FrozenChain {
    pub timestamp_version: u64,
    /// Write-once `metadata/` names: every root, the versioned roles, the
    /// hash-named targets. Staged under `<staging>/write-once/`.
    pub write_once: BTreeSet<String>,
    /// `pkgs/` manifests the chain's current set names, and the `data/`
    /// payloads they reference, relative to the repo root.
    pub content: BTreeSet<String>,
    /// `data/` payloads of the source's debug manifests, which the content
    /// and verify steps leave to [`Mirror::send_deferred`].
    pub deferred: BTreeSet<String>,
    staging: PathBuf,
}

/// What [`Mirror::send_deferred`] did.
#[derive(Debug, Clone, Default)]
pub struct DeferredReport {
    /// Payloads that finished on this run.
    pub sent: usize,
    /// Payloads still owed to the destination.
    pub owed: usize,
    /// The run's budget ended before the owed ones were all sent.
    pub out_of_time: bool,
}

/// What [`Mirror::run`] did.
#[derive(Debug)]
pub enum Pushed {
    /// The destination now serves `chain`.
    Flipped {
        chain: FrozenChain,
        report: DeleteReport,
    },
    /// The source has not rolled since the last push and no deletion is due.
    Unchanged,
}

/// The scheduled configuration: where repos go and which ones, in push order.
///
/// ```toml
/// remote = "repo@repo.example.org:"
/// rsh = "ssh -o BatchMode=yes -i /var/lib/dispatcher/keys/repo-mirror"
/// retention_secs = 3600
/// streams = 4
///
/// [[repo]]
/// path = "/var/lib/dispatcher/repos/Sandcastle/Base"
/// dest = "Sandcastle/Base"
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MirrorConfig {
    pub remote: String,
    pub rsh: Option<String>,
    pub retention: Option<Duration>,
    pub streams: Option<usize>,
    /// How long one run may spend on content; 0 is no limit.
    pub max_runtime: Option<Duration>,
    /// (repo root on this host, path under `remote`), in push order.
    pub repos: Vec<(PathBuf, String)>,
}

impl MirrorConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        let doc: toml::Table = text.parse().map_err(|e| format!("{e}"))?;
        for key in doc.keys() {
            if !["remote", "rsh", "retention_secs", "streams", "max_runtime_secs", "repo"].contains(&key.as_str()) {
                return Err(format!("unknown key {key:?}"));
            }
        }
        let string = |t: &toml::Table, k: &str| -> Result<Option<String>, String> {
            match t.get(k) {
                None => Ok(None),
                Some(toml::Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(format!("{k} must be a string")),
            }
        };
        let remote = string(&doc, "remote")?.ok_or("remote is required")?;
        let rsh = string(&doc, "rsh")?;
        let retention = match doc.get("retention_secs") {
            None => None,
            Some(toml::Value::Integer(n)) if *n >= 0 => Some(Duration::from_secs(*n as u64)),
            Some(_) => return Err("retention_secs must be a non-negative integer".into()),
        };
        let streams = match doc.get("streams") {
            None => None,
            Some(toml::Value::Integer(n)) if *n >= 1 => Some(*n as usize),
            Some(_) => return Err("streams must be a positive integer".into()),
        };
        let max_runtime = match doc.get("max_runtime_secs") {
            None => None,
            Some(toml::Value::Integer(n)) if *n >= 0 => Some(Duration::from_secs(*n as u64)),
            Some(_) => return Err("max_runtime_secs must be a non-negative integer".into()),
        };
        let mut repos = Vec::new();
        let entries = match doc.get("repo") {
            None => &Vec::new(),
            Some(toml::Value::Array(a)) => a,
            Some(_) => return Err("repo must be an array of tables ([[repo]])".into()),
        };
        for (i, entry) in entries.iter().enumerate() {
            let t = entry
                .as_table()
                .ok_or(format!("repo #{} is not a table", i + 1))?;
            let path = string(t, "path")?.ok_or(format!("repo #{} has no path", i + 1))?;
            let dest = string(t, "dest")?.ok_or(format!("repo #{} has no dest", i + 1))?;
            repos.push((PathBuf::from(path), dest));
        }
        Ok(Self {
            remote,
            rsh,
            retention,
            streams,
            max_runtime,
            repos,
        })
    }
}

/// What [`Mirror::delete`] did.
#[derive(Debug, Clone, Default)]
pub struct DeleteReport {
    /// Paths removed from the destination on this push.
    pub deleted: Vec<String>,
    /// Paths the source has dropped that are still inside the window.
    pub pending: usize,
}

impl Mirror {
    /// Push the repo: freeze, content, verify, flip, delete. Nothing on the
    /// destination changes meaning before the flip, and a verify failure
    /// leaves it serving its previous timestamp.
    ///
    /// Unless `force`, a repo whose `timestamp.json` is the one last pushed
    /// and whose ledger has nothing due is skipped before anything walks the
    /// tree -- a scheduled run against a quiet repo costs one file read.
    pub fn run(&self, force: bool) -> Result<Pushed, MirrorError> {
        let began = Instant::now();
        self.say(began, format_args!("push to {} ({} streams)", self.dst, self.streams));
        let lock = self.lock()?;
        let now = SystemTime::now();
        let ts_path = self.src.join("metadata/timestamp.json");
        let ts_sha = sha256_hex(&std::fs::read(&ts_path).map_err(io(&ts_path))?);
        let pushed_path = self.state_dir.join(format!("{}.pushed", self.key()));
        let last = std::fs::read_to_string(&pushed_path).unwrap_or_default();
        // "<sha>\n<version>"; a file written before the version was kept
        // holds the sha alone.
        let mut lines = last.lines();
        let last_sha = lines.next().unwrap_or_default().trim();
        let last_version: Option<u64> = lines.next().and_then(|v| v.trim().parse().ok());
        if !force && last_sha == ts_sha && !self.deletions_due(now) {
            self.say(began, format_args!("unchanged since the last push, nothing to do"));
            return Ok(Pushed::Unchanged);
        }

        let step = Instant::now();
        let chain = self.freeze(&lock)?;
        let frozen = chain.staging.join("flip/timestamp.json");
        let frozen_sha = sha256_hex(&std::fs::read(&frozen).map_err(io(&frozen))?);
        if let Some(served) = last_version
            && chain.timestamp_version <= served
            && last_sha != frozen_sha
        {
            return Err(MirrorError::Backwards {
                served,
                offered: chain.timestamp_version,
                record: pushed_path,
            });
        }
        self.say(
            began,
            format_args!(
                "froze timestamp v{} in {}: {} metadata files, {} current paths",
                chain.timestamp_version,
                human(step.elapsed()),
                chain.write_once.len(),
                chain.content.len()
            ),
        );

        self.push_content_at(&chain, false, began)?;

        let step = Instant::now();
        self.verify(&chain)?;
        self.say(began, format_args!("verified the destination in {}", human(step.elapsed())));

        let step = Instant::now();
        self.flip(&chain)?;
        self.say(
            began,
            format_args!(
                "flipped: now serving timestamp v{} ({})",
                chain.timestamp_version,
                human(step.elapsed())
            ),
        );

        let flipped = sha256_hex(&std::fs::read(chain.staging.join("flip/timestamp.json")).map_err(io(&chain.staging))?);
        let record = format!("{flipped}\n{}\n", chain.timestamp_version);
        repo_layout::atomic_write(&pushed_path, record.as_bytes()).map_err(io(&pushed_path))?;

        let step = Instant::now();
        let report = self.delete(&chain, now, false)?;
        self.say(
            began,
            format_args!(
                "deleted {} path(s), {} waiting out the window ({})",
                report.deleted.len(),
                report.pending,
                human(step.elapsed())
            ),
        );
        self.say(began, format_args!("done in {}", human(began.elapsed())));
        Ok(Pushed::Flipped { chain, report })
    }

    /// One progress line, tagged with the repo and the time since the push
    /// began. Silent when `log` is off.
    fn say(&self, since: Instant, msg: std::fmt::Arguments) {
        if self.log {
            println!("[{:>8}] {}: {msg}", human(since.elapsed()), self.name());
        }
    }

    /// The repo's name as the destination holds it, for the log tag.
    fn name(&self) -> String {
        self.dst
            .rsplit(['/', ':'])
            .find(|s| !s.is_empty())
            .unwrap_or(&self.dst)
            .to_string()
    }

    fn deletions_due(&self, now: SystemTime) -> bool {
        let now_s = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        read_ledger(&self.state_dir.join(format!("{}.pending", self.key())))
            .values()
            .any(|first| now_s.saturating_sub(*first) >= self.retention.as_secs())
    }

    /// Serialise pushes to one destination; two interleaved flips could
    /// leave the older timestamp live.
    pub fn lock(&self) -> Result<PushLock, MirrorError> {
        std::fs::create_dir_all(&self.state_dir).map_err(io(&self.state_dir))?;
        let path = self.state_dir.join(format!("{}.lock", self.key()));
        MetadataLock::acquire(&path).map(PushLock).map_err(io(&path))
    }

    /// Step 1: read `timestamp.json`, check the chain it pins, and copy that
    /// chain aside. Rewrites `<key>.staging`, which a running push reads until
    /// its flip, so it takes the push lock as proof the caller holds it.
    pub fn freeze(&self, _held: &PushLock) -> Result<FrozenChain, MirrorError> {
        let meta = self.src.join("metadata");
        let read = |name: &str| {
            let p = meta.join(name);
            match std::fs::read(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && name != "timestamp.json" => {
                    Err(MirrorError::NotConsistent { path: p })
                }
                other => other.map_err(io(&p)),
            }
        };
        let chain_err = |e: pkg_tuf::Error| MirrorError::Chain(e.to_string());
        let pinned = |what: &str, bytes: &[u8], want: Option<&String>| match want {
            Some(w) if sha256_hex(bytes) == *w => Ok(()),
            _ => Err(MirrorError::Chain(format!("{what} does not hash to what its parent pins"))),
        };

        let ts_bytes = read("timestamp.json")?;
        let ts = Signed::<Timestamp>::parse(&ts_bytes).map_err(chain_err)?.signed;
        let snap_meta = ts
            .meta
            .get("snapshot.json")
            .ok_or_else(|| MirrorError::Chain("timestamp pins no snapshot".into()))?;
        let snapshot_name = format!("{}.snapshot.json", snap_meta.version);
        let snapshot_bytes = read(&snapshot_name)?;
        let sha = |m: &pkg_tuf::MetaFile| m.hashes.as_ref().and_then(|h| h.get("sha256")).cloned();
        pinned(&snapshot_name, &snapshot_bytes, sha(snap_meta).as_ref())?;
        let snapshot = Signed::<Snapshot>::parse(&snapshot_bytes).map_err(chain_err)?.signed;
        let targets_meta = snapshot
            .meta
            .get("targets.json")
            .ok_or_else(|| MirrorError::Chain("snapshot pins no targets".into()))?;
        let targets_name = format!("{}.targets.json", targets_meta.version);
        let targets_bytes = read(&targets_name)?;
        pinned(&targets_name, &targets_bytes, sha(targets_meta).as_ref())?;

        let (roots, root) = self.root_chain(&meta)?;
        let verified = pkg_tuf::verify_chain(&root, &ts_bytes, &snapshot_bytes, &targets_bytes)
            .map_err(chain_err)?;

        let staging = self.state_dir.join(format!("{}.staging", self.key()));
        let _ = std::fs::remove_dir_all(&staging);
        let write_once_dir = staging.join("write-once");
        let flip_dir = staging.join("flip");
        for d in [&write_once_dir, &flip_dir] {
            std::fs::create_dir_all(d).map_err(io(d))?;
        }
        // Staged copies keep the mtime of the file they came from: rsync's
        // quick check is size plus mtime, and a fresh one would have the
        // destination's metadata rewritten on every push for no reason.
        let stage = |dir: &Path, name: &str, bytes: &[u8], from: &str| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).map_err(io(&p))?;
            if let Ok(when) = std::fs::metadata(meta.join(from)).and_then(|m| m.modified()) {
                if let Ok(f) = std::fs::File::options().write(true).open(&p) {
                    let _ = f.set_modified(when);
                }
            }
            Ok::<(), MirrorError>(())
        };

        let mut write_once = BTreeSet::new();
        for (name, bytes) in &roots {
            stage(&write_once_dir, name, bytes, name)?;
            write_once.insert(name.clone());
        }
        stage(&write_once_dir, &snapshot_name, &snapshot_bytes, &snapshot_name)?;
        stage(&write_once_dir, &targets_name, &targets_bytes, &targets_name)?;
        // Legacy names carry the frozen bytes, not whatever the source's
        // legacy files say by now.
        stage(&flip_dir, "snapshot.json", &snapshot_bytes, &snapshot_name)?;
        stage(&flip_dir, "targets.json", &targets_bytes, &targets_name)?;
        write_once.insert(snapshot_name);
        write_once.insert(targets_name);

        // The metadata targets first, because one of them IS the current set:
        // staging them also puts current.json's bytes within reach below.
        let mut content = BTreeSet::new();
        let mut shared = BTreeSet::new();
        let mut current_json: Option<Vec<u8>> = None;
        for (key, tf) in &verified.targets.targets {
            let want = tf.hashes.get("sha256");
            if let Some(base) = key.strip_prefix("metadata/") {
                let name = format!("{}.{base}", want.map(String::as_str).unwrap_or(""));
                let bytes = read(&name)?;
                pinned(&name, &bytes, want)?;
                stage(&write_once_dir, &name, &bytes, &name)?;
                stage(&flip_dir, base, &bytes, &name)?;
                write_once.insert(name);
                if key == pkg_tuf::CURRENT_TARGET_KEY {
                    current_json = Some(bytes);
                }
            }
        }

        // Which pkg-meta to carry. A repo that has not rolled since the split
        // still answers from targets.json; one that has answers from
        // current.json, and then targets.json names none at all -- so reading
        // the set from the wrong file mirrors a repo with no packages in it.
        let current = pkg_tuf::current_set(&verified.targets, current_json.as_deref())
            .map_err(|e| MirrorError::Chain(format!("current.json: {e}")))?;
        for (key, tf) in &current {
            let want = tf.hashes.get("sha256");
            let path = self.src.join(key);
            let bytes = std::fs::read(&path).map_err(io(&path))?;
            pinned(key, &bytes, want)?;
            let m = pkg_format::parse(&bytes)
                .map_err(|e| MirrorError::Chain(format!("{key}: {e}")))?;
            let s = &m.payload.sha256;
            if !is_lowercase_hex(s, 64) {
                return Err(MirrorError::Chain(format!("{key}: bad payload sha {s:?}")));
            }
            content.insert(key.clone());
            let blob = format!("data/{}/{}/{s}", &s[..2], &s[2..4]);
            if !DEFERRED_SUBPKGS.contains(&m.package.subpkg.as_str()) {
                shared.insert(blob.clone());
            }
            content.insert(blob);
        }
        let deferred = debug_payloads(&self.src).difference(&shared).cloned().collect();
        stage(&flip_dir, "timestamp.json", &ts_bytes, "timestamp.json")?;

        Ok(FrozenChain {
            timestamp_version: ts.version,
            write_once,
            content,
            deferred,
            staging,
        })
    }

    /// Every `<N>.root.json` in order, and the root the rotation chain ends
    /// at, each hop verified against the one before it.
    fn root_chain(&self, meta: &Path) -> Result<RootChain, MirrorError> {
        let mut roots = Vec::new();
        let mut trusted: Option<Root> = None;
        for n in 1u64.. {
            let name = format!("{n}.root.json");
            let p = meta.join(&name);
            let bytes = match std::fs::read(&p) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(MirrorError::Io { path: p, source: e }),
            };
            let root = pkg_tuf::verify_root(&bytes, trusted.as_ref())
                .map_err(|e| MirrorError::Chain(format!("{name}: {e}")))?;
            // verify_root checks succession only from hop 2 on.
            if root.version != n {
                return Err(MirrorError::Chain(format!(
                    "{name} declares version {}",
                    root.version
                )));
            }
            trusted = Some(root);
            roots.push((name, bytes));
        }
        let root = trusted.ok_or_else(|| MirrorError::Chain("no 1.root.json".into()))?;
        Ok((roots, root))
    }

    /// Step 2: everything but `metadata/`, then the frozen write-once
    /// metadata. No deletes, and nothing clients already follow is replaced.
    /// Returns how many files were (or, dry, would be) sent.
    pub fn push_content(&self, chain: &FrozenChain, dry_run: bool) -> Result<usize, MirrorError> {
        self.push_content_at(chain, dry_run, Instant::now())
    }

    fn push_content_at(
        &self,
        chain: &FrozenChain,
        dry_run: bool,
        began: Instant,
    ) -> Result<usize, MirrorError> {
        let n = if dry_run { &["-n"][..] } else { &[] };
        let src = format!("{}/", self.src.display());
        let dst = self.dst_dir("");
        // The repo directory and its top-level trees first, on their own, so
        // the parallel streams below never race to create them.
        // -a implies -r, which --dirs alone does not undo.
        let top = self.rsync(
            "content (top level)",
            &[n, &["-a", "--no-recursive", "--dirs", "--mkpath", "--itemize-changes", CHMOD], EXCLUDES]
                .concat(),
            &[&src, &dst],
        )?;
        if let Some(f) = file_lines(&top).first() {
            return Err(MirrorError::Rsync {
                step: "content (top level)",
                status: "sent files".into(),
                code: None,
                stderr: format!("the directories-only pass sent {f}; the streams would not be parallel"),
            });
        }
        // Ask what is actually missing before dividing the work. Sizing the
        // source instead cannot balance an incremental push: most of the tree
        // is already there, and the part that is not decides everything.
        let step = Instant::now();
        let plan = self.rsync_listing(
            "content (plan)",
            &[&["-n", "-a", "-r", "--itemize-changes", CHMOD], EXCLUDES].concat(),
            &[&src, &dst],
        )?;
        let (later, missing): (Vec<_>, Vec<_>) = sized(&self.src, file_lines(&plan))
            .into_iter()
            .partition(|(f, _)| chain.deferred.contains(f));
        if !dry_run {
            self.write_owed(&later.iter().map(|(f, _)| f.clone()).collect())?;
        }
        if !later.is_empty() {
            self.say(
                began,
                format_args!(
                    "deferring {} debug payload(s), {}, until every repo has flipped",
                    later.len(),
                    human_bytes(later.iter().map(|(_, b)| *b).sum())
                ),
            );
        }
        let total: u64 = missing.iter().map(|(_, b)| *b).sum();
        let largest = missing.iter().max_by_key(|(_, b)| *b);
        self.say(
            began,
            format_args!(
                "plan: {} file(s) to send, {} ({}){}",
                missing.len(),
                human_bytes(total),
                human(step.elapsed()),
                // The biggest single file is the floor on how long the push
                // can take: no number of streams divides one file.
                match largest {
                    Some((f, b)) if *b > TARGET_CHUNK_BYTES =>
                        format!("; largest {f} at {}", human_bytes(*b)),
                    _ => String::new(),
                }
            ),
        );
        let sent = if dry_run {
            missing.len()
        } else {
            self.send_content(&chain.staging, &src, &dst, &missing, total, began, &Default::default())?
        };
        let at = Instant::now();
        // A hash name has no same-name delta basis: seed the bytes under the
        // legacy names, where -yy finds them by size and mtime.
        self.rsync(
            "metadata (seed)",
            &[n, &["-a", "--mkpath", "--copy-dest=..", CHMOD, "--exclude=/timestamp.json"]].concat(),
            &[&staged(&chain.staging, "flip"), &self.dst_dir(SEED_DIR)],
        )?;
        let meta = self.rsync(
            "metadata",
            &[
                n,
                &["-a", "--checksum", "--mkpath", "--itemize-changes", "-yy", "--copy-dest=.seed", PARTIAL_DIR, CHMOD],
            ]
            .concat(),
            &[&staged(&chain.staging, "write-once"), &self.dst_dir("metadata")],
        )?;
        let meta = file_lines(&meta).len();
        if !dry_run {
            self.say(began, format_args!("metadata: {meta} file(s) in {}", human(at.elapsed())));
        }
        Ok(sent + meta)
    }

    /// The content half of step 2: `missing` in chunks over parallel streams,
    /// each chunk's list written under `lists`. Every file of a chunk that
    /// finished is added to `done`, whatever happens to the others.
    #[allow(clippy::too_many_arguments)]
    fn send_content(
        &self,
        lists: &Path,
        src: &str,
        dst: &str,
        missing: &[(String, u64)],
        total: u64,
        began: Instant,
        done_files: &std::sync::Mutex<BTreeSet<String>>,
    ) -> Result<usize, MirrorError> {
        let step = Instant::now();
        // Chunks of similar weight over a shared queue: a stream that
        // finishes takes the next one, so none idles while work is left.
        let weight: BTreeMap<&str, u64> =
            missing.iter().map(|(f, b)| (f.as_str(), *b)).collect();
        let chunks = chunk_files(missing.to_vec(), self.streams);
        let dir = lists;
        let mut lists = Vec::new();
        for (i, chunk) in chunks.into_iter().enumerate() {
            let list = dir.join(format!("content-{i}.list"));
            let body: String = chunk.iter().map(|f| format!("{f}\n")).collect();
            std::fs::write(&list, body).map_err(io(&list))?;
            let bytes: u64 = chunk.iter().filter_map(|f| weight.get(f.as_str())).sum();
            lists.push((list.display().to_string(), chunk, bytes));
        }
        let count = lists.len();
        self.say(
            began,
            format_args!(
                "{count} chunk(s) over {} stream(s), about {} each",
                self.streams,
                human_bytes(total / count.max(1) as u64)
            ),
        );
        let done = std::sync::atomic::AtomicUsize::new(0);
        let live = std::sync::atomic::AtomicUsize::new(0);
        // What each stream is on, so the heartbeat can say why a push that
        // looks stalled is not: one chunk holding one very large payload is
        // hours of work and says nothing until it finishes.
        let inflight: std::sync::Mutex<BTreeMap<String, Inflight>> = std::sync::Mutex::new(BTreeMap::new());
        let stop = std::sync::atomic::AtomicBool::new(false);
        let sent = std::thread::scope(|s| {
            s.spawn(|| {
                use std::sync::atomic::Ordering::Relaxed;
                let mut last = Instant::now();
                let mut prev: BTreeMap<String, u64> = BTreeMap::new();
                while !stop.load(Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    if last.elapsed() < HEARTBEAT {
                        continue;
                    }
                    let window = last.elapsed();
                    last = Instant::now();
                    let held: BTreeMap<String, Chunk> = inflight
                        .lock()
                        .expect("inflight")
                        .iter()
                        .map(|(k, c)| (k.clone(), c.snapshot()))
                        .collect();
                    if let Some(line) = inflight_summary(&held, &prev, window, done.load(Relaxed), count) {
                        self.say(began, format_args!("{line}"));
                    }
                    prev = held.into_iter().map(|(k, c)| (k, c.sent)).collect();
                }
            });
            let sent = drain_queue(lists, self.streams, STREAM_STAGGER, |(list, chunk, bytes)| {
                let files = chunk.len();
                use std::sync::atomic::Ordering::Relaxed;
                let running = live.fetch_add(1, Relaxed) + 1;
                let at = Instant::now();
                let name = list.rsplit('/').next().unwrap_or(&list).to_string();
                let progress = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                inflight.lock().expect("inflight").insert(
                    name.clone(),
                    Inflight { since: at, files, bytes, sent: progress.clone() },
                );
                let from = format!("--files-from={list}");
                let args = [
                    &["-a", "--mkpath", "--itemize-changes", "--info=progress2", PARTIAL_DIR, CHMOD],
                    EXCLUDES,
                    &[from.as_str()],
                ]
                .concat();
                let out = self.rsync_until("content", &args, &[src, dst], &progress);
                live.fetch_sub(1, Relaxed);
                inflight.lock().expect("inflight").remove(&name);
                let out = out?;
                done_files.lock().expect("done").extend(chunk);
                let n = file_lines(&out).len();
                self.say(
                    began,
                    format_args!(
                        "{name}: {n}/{files} file(s), {} in {} ({}) [{}/{count} chunks, {running} stream(s) busy]",
                        human_bytes(bytes),
                        human(at.elapsed()),
                        human_rate(bytes, at.elapsed()),
                        done.fetch_add(1, Relaxed) + 1,
                    ),
                );
                Ok(n)
            });
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            sent
        })?;
        self.say(
            began,
            format_args!(
                "content: {sent} file(s), {} in {} ({})",
                human_bytes(total),
                human(step.elapsed()),
                human_rate(total, step.elapsed())
            ),
        );
        Ok(sent)
    }

    /// Step 3: ask rsync what it would still send. Anything at all means the
    /// destination cannot serve the frozen chain yet. Metadata is compared by
    /// checksum; content by size and mtime, since rsync already checksums
    /// every file it transfers and content-addressed paths never change.
    pub fn verify(&self, chain: &FrozenChain) -> Result<(), MirrorError> {
        let meta = self.rsync(
            "verify metadata",
            &["-n", "-a", "--checksum", "--itemize-changes", CHMOD],
            &[&staged(&chain.staging, "write-once"), &self.dst_dir("metadata")],
        )?;
        let list = chain.staging.join("content.list");
        let body: String = chain
            .content
            .difference(&chain.deferred)
            .map(|p| format!("{p}\n"))
            .collect();
        std::fs::write(&list, body).map_err(io(&list))?;
        let content = self.rsync_listing(
            "verify content",
            &[
                "-n",
                "-a",
                "--omit-dir-times",
                "--itemize-changes",
                CHMOD,
                &format!("--files-from={}", list.display()),
            ],
            &[&format!("{}/", self.src.display()), &self.dst_dir("")],
        )?;
        let differs: Vec<String> = file_lines(&meta)
            .into_iter()
            .map(|p| format!("metadata/{p}"))
            .chain(file_lines(&content))
            .collect();
        if differs.is_empty() {
            Ok(())
        } else {
            Err(MirrorError::Verify(differs))
        }
    }

    /// Step 4: the legacy names, then `timestamp.json` on its own. rsync
    /// writes each to a temp file and renames it, so the timestamp swap is
    /// the destination's single commit point.
    pub fn flip(&self, chain: &FrozenChain) -> Result<(), MirrorError> {
        self.rsync(
            "flip legacy names",
            &["-a", "--checksum", PARTIAL_DIR, CHMOD, "--exclude=/timestamp.json"],
            &[&staged(&chain.staging, "flip"), &self.dst_dir("metadata")],
        )?;
        let ts = chain.staging.join("flip/timestamp.json");
        self.rsync(
            "flip timestamp",
            &["-a", "--checksum", PARTIAL_DIR, CHMOD],
            &[&ts.display().to_string(), &format!("{}timestamp.json", self.dst_dir("metadata"))],
        )?;
        Ok(())
    }

    /// Step 5: remove destination paths the source dropped at least
    /// `retention` before `now`. Never a path the frozen chain uses. A dry
    /// run reports and records nothing.
    pub fn delete(
        &self,
        chain: &FrozenChain,
        now: SystemTime,
        dry_run: bool,
    ) -> Result<DeleteReport, MirrorError> {
        let mut args: Vec<String> = [
            "-n",
            "-r",
            "--delete",
            "--existing",
            "--ignore-existing",
            "--itemize-changes",
            "--exclude=/metadata/timestamp.json",
            "--exclude=/.repo.lock",
            "--exclude=/metadata/.seed/",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(chain.write_once.iter().map(|n| format!("--exclude=/metadata/{n}")));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let listing = self.rsync_listing(
            "list deletions",
            &args,
            &[&format!("{}/", self.src.display()), &self.dst_dir("")],
        )?;
        // A deferred payload's partial copy is the progress of a transfer
        // that may take many runs; it goes only once its payload does.
        let keep: BTreeSet<String> = chain
            .content
            .iter()
            .cloned()
            .chain(chain.deferred.iter().filter_map(|p| {
                let (dir, name) = p.rsplit_once('/')?;
                Some(format!("{dir}/.rsync-partial/{name}"))
            }))
            .collect();
        let gone: BTreeSet<String> = listing
            .lines()
            .filter_map(|l| l.strip_prefix("*deleting"))
            .map(str::trim)
            .filter(|p| !p.ends_with('/') && !keep.contains(*p))
            .map(str::to_owned)
            .collect();

        let ledger_path = self.state_dir.join(format!("{}.pending", self.key()));
        let seen = read_ledger(&ledger_path);
        let epoch = |t: SystemTime| t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let now_s = epoch(now);
        let mut ledger = BTreeMap::new();
        let mut due = Vec::new();
        for p in gone {
            let first = seen.get(&p).copied().unwrap_or(now_s);
            if now_s.saturating_sub(first) >= self.retention.as_secs() {
                due.push((p, first));
            } else {
                ledger.insert(p, first);
            }
        }
        let (args, due) = deletion_args(&self.src, due, &mut ledger, &keep);
        if dry_run {
            return Ok(DeleteReport {
                deleted: due,
                pending: ledger.len(),
            });
        }
        if !args.is_empty() {
            let list = chain.staging.join("delete.list");
            let body: String = args.iter().map(|p| format!("{p}\n")).collect();
            std::fs::write(&list, body).map_err(io(&list))?;
            // --force: a directory the source no longer has goes with its
            // contents, which deletion_args has checked are all due.
            self.rsync(
                "delete",
                &[
                    "-r",
                    "--force",
                    "--delete-missing-args",
                    &format!("--files-from={}", list.display()),
                ],
                &[&format!("{}/", self.src.display()), &self.dst_dir("")],
            )?;
        }
        write_ledger(&ledger_path, &ledger)?;
        Ok(DeleteReport {
            deleted: due,
            pending: ledger.len(),
        })
    }

    /// Step 6: the deferred payloads the last push left owed, in chunks over
    /// the parallel streams until they are all sent or the run's deadline
    /// passes. A run whose source has not rolled still gets here, so the
    /// record of what is owed lives on this host, not in a push.
    pub fn send_deferred(&self) -> Result<DeferredReport, MirrorError> {
        let began = Instant::now();
        let _lock = self.lock()?;
        let owed = self.read_owed();
        if owed.is_empty() {
            return Ok(DeferredReport::default());
        }
        // A payload the source has dropped since is no longer owed.
        let owed: Vec<(String, u64)> = sized(&self.src, owed.into_iter().collect())
            .into_iter()
            .filter(|(f, _)| self.src.join(f).is_file())
            .collect();
        let total: u64 = owed.iter().map(|(_, b)| *b).sum();
        self.say(
            began,
            format_args!("sending {} deferred payload(s), {}", owed.len(), human_bytes(total)),
        );
        let lists = self.state_dir.join(format!("{}.deferred.d", self.key()));
        let _ = std::fs::remove_dir_all(&lists);
        std::fs::create_dir_all(&lists).map_err(io(&lists))?;
        let done = std::sync::Mutex::new(BTreeSet::new());
        let src = format!("{}/", self.src.display());
        let dst = self.dst_dir("");
        let out = self.send_content(&lists, &src, &dst, &owed, total, began, &done);
        let done = done.into_inner().expect("done");
        let left: BTreeSet<String> = owed.into_iter().map(|(f, _)| f).filter(|f| !done.contains(f)).collect();
        self.write_owed(&left)?;
        let out_of_time = match out {
            Ok(_) => false,
            Err(MirrorError::OutOfTime) => true,
            Err(e) => return Err(e),
        };
        if out_of_time {
            self.say(
                began,
                format_args!("out of time: {} deferred payload(s) still owed, resuming next run", left.len()),
            );
        }
        Ok(DeferredReport {
            sent: done.len(),
            owed: left.len(),
            out_of_time,
        })
    }

    fn owed_path(&self) -> PathBuf {
        self.state_dir.join(format!("{}.deferred", self.key()))
    }

    /// The deferred payloads the destination still lacks, one path a line.
    fn read_owed(&self) -> BTreeSet<String> {
        std::fs::read_to_string(self.owed_path())
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn write_owed(&self, owed: &BTreeSet<String>) -> Result<(), MirrorError> {
        std::fs::create_dir_all(&self.state_dir).map_err(io(&self.state_dir))?;
        let path = self.owed_path();
        let body: String = owed.iter().map(|p| format!("{p}\n")).collect();
        repo_layout::atomic_write(&path, body.as_bytes()).map_err(io(&path))
    }

    /// The destination directory `sub` under the repo, with the trailing
    /// slash rsync needs to treat it as a directory.
    fn dst_dir(&self, sub: &str) -> String {
        let base = self.dst.trim_end_matches('/');
        if sub.is_empty() {
            format!("{base}/")
        } else {
            format!("{base}/{sub}/")
        }
    }

    /// A file-name-safe name for this destination's state files.
    fn key(&self) -> String {
        self.dst
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
            .collect()
    }

    /// One rsync, retried while it fails in a way that is about the link
    /// rather than the files. Every step here is idempotent -- a dry run, a
    /// write-once transfer, a rename, a delete of what is already gone -- so
    /// a second attempt either finishes the work or reports the same problem.
    fn rsync(&self, step: &'static str, args: &[&str], paths: &[&str]) -> Result<String, MirrorError> {
        self.rsync_via(step, self.rsh.as_deref(), args, paths, None, None)
    }

    /// [`Self::rsync`] for a content transfer, which the run's deadline may
    /// cut short. Nothing else is: a flip or a delete stopped halfway is the
    /// one interruption the procedure cannot absorb.
    fn rsync_until(
        &self,
        step: &'static str,
        args: &[&str],
        paths: &[&str],
        progress: &std::sync::atomic::AtomicU64,
    ) -> Result<String, MirrorError> {
        self.rsync_via(step, self.rsh.as_deref(), args, paths, self.deadline, Some(progress))
    }

    /// A whole-tree dry run: incremental recursion stalls a round trip per
    /// directory, and only ssh compresses the file list (1m50s -> 17s on Common).
    fn rsync_listing(&self, step: &'static str, args: &[&str], paths: &[&str]) -> Result<String, MirrorError> {
        let rsh = compressed_rsh(self.rsh.as_deref(), std::env::var("RSYNC_RSH").ok().as_deref());
        let args = [&["--no-inc-recursive"], args].concat();
        self.rsync_via(step, Some(&rsh), &args, paths, None, None)
    }

    fn rsync_via(
        &self,
        step: &'static str,
        rsh: Option<&str>,
        args: &[&str],
        paths: &[&str],
        deadline: Option<Instant>,
        progress: Option<&std::sync::atomic::AtomicU64>,
    ) -> Result<String, MirrorError> {
        let mut attempt = 0;
        retrying(RSYNC_ATTEMPTS, RSYNC_BACKOFF, || {
            attempt += 1;
            let out = rsync_once(step, rsh, args, paths, deadline, progress);
            if let Err(e) = &out {
                if attempt < RSYNC_ATTEMPTS {
                    self.say(
                        Instant::now(),
                        format_args!("attempt {attempt}/{RSYNC_ATTEMPTS} of {step}: {e}"),
                    );
                }
            }
            out
        })
    }
}

fn rsync_once(
    step: &'static str,
    rsh: Option<&str>,
    args: &[&str],
    paths: &[&str],
    deadline: Option<Instant>,
    progress: Option<&std::sync::atomic::AtomicU64>,
) -> Result<String, MirrorError> {
    let mut cmd = Command::new("rsync");
    if let Some(rsh) = rsh {
        cmd.arg("-e").arg(rsh);
    }
    cmd.args(args).args(paths);
    let spawn_err = |source| MirrorError::Io {
        path: PathBuf::from("rsync"),
        source,
    };
    let out = match (deadline, progress) {
        (None, None) => cmd.output().map_err(spawn_err)?,
        _ => output_until(&mut cmd, deadline, progress)
            .map_err(spawn_err)?
            .ok_or(MirrorError::OutOfTime)?,
    };
    if !out.status.success() {
        return Err(MirrorError::Rsync {
            step,
            status: out.status.to_string(),
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// [`Command::output`], unless `deadline` passes first: then the child gets
/// SIGTERM, which rsync answers by keeping what it sent in its partial dir,
/// and the result is `None`. SIGKILL follows if it has not exited in
/// [`TERM_GRACE`]. rsync's `--info=progress2` lines go to `progress` as they
/// arrive rather than into the captured stdout.
fn output_until(
    cmd: &mut Command,
    deadline: Option<Instant>,
    progress: Option<&std::sync::atomic::AtomicU64>,
) -> std::io::Result<Option<std::process::Output>> {
    use std::io::Read;
    use std::process::Stdio;
    let passed = || deadline.is_some_and(|d| Instant::now() >= d);
    if passed() {
        return Ok(None);
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    std::thread::scope(|s| {
        let stdout = s.spawn(move || read_reporting(out_pipe, progress));
        let stderr = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if passed() {
                let _ = rustix::process::kill_process(
                    rustix::process::Pid::from_child(&child),
                    rustix::process::Signal::TERM,
                );
                let grace = Instant::now() + TERM_GRACE;
                while child.try_wait()?.is_none() {
                    if Instant::now() >= grace {
                        let _ = child.kill();
                        child.wait()?;
                        break;
                    }
                    std::thread::sleep(DEADLINE_POLL);
                }
                break None;
            }
            std::thread::sleep(DEADLINE_POLL);
        };
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        Ok(status.map(|status| std::process::Output { status, stdout, stderr }))
    })
}

/// Read a child's stdout to the end, split at `\r` as well as `\n`: each
/// progress line rsync redraws goes to `progress`, and everything else is
/// kept, one line each.
fn read_reporting(
    pipe: Option<std::process::ChildStdout>,
    progress: Option<&std::sync::atomic::AtomicU64>,
) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    let Some(mut pipe) = pipe else { return out };
    let mut line = Vec::new();
    let mut buf = [0u8; 8192];
    let take = |line: &mut Vec<u8>, out: &mut Vec<u8>| {
        if line.is_empty() {
            return;
        }
        match progress_bytes(&String::from_utf8_lossy(line)) {
            Some(n) => {
                if let Some(p) = progress {
                    p.store(n, std::sync::atomic::Ordering::Relaxed);
                }
            }
            None => {
                out.extend_from_slice(line);
                out.push(b'\n');
            }
        }
        line.clear();
    };
    while let Ok(n) = pipe.read(&mut buf) {
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if b == b'\r' || b == b'\n' {
                take(&mut line, &mut out);
            } else {
                line.push(b);
            }
        }
    }
    take(&mut line, &mut out);
    out
}

/// The byte count of an rsync `--info=progress2` line
/// (`  1,234,567  12%  2.50MB/s  0:10:00 (xfr#1, to-chk=0/1)`).
fn progress_bytes(line: &str) -> Option<u64> {
    let mut t = line.split_whitespace();
    let bytes = t.next()?;
    let pct = t.next()?.strip_suffix('%')?;
    pct.parse::<u32>().ok()?;
    if bytes.is_empty() || !bytes.bytes().all(|c| c.is_ascii_digit() || c == b',') {
        return None;
    }
    bytes.replace(',', "").parse().ok()
}

/// How often a transfer under a deadline is checked.
const DEADLINE_POLL: Duration = Duration::from_millis(250);

/// How long rsync gets to save its partial file after SIGTERM.
const TERM_GRACE: Duration = Duration::from_secs(30);

/// `rsh` with ssh compression on, when the remote shell is ssh. Falls back to
/// what rsync itself would use: `RSYNC_RSH`, then plain ssh.
fn compressed_rsh(rsh: Option<&str>, env: Option<&str>) -> String {
    let rsh = rsh.or(env).unwrap_or("ssh");
    let prog = rsh.split_whitespace().next().unwrap_or("");
    if Path::new(prog).file_name().is_some_and(|n| n == "ssh") {
        format!("{rsh} -o Compression=yes")
    } else {
        rsh.to_string()
    }
}

/// How many times one rsync is attempted before the push gives up.
const RSYNC_ATTEMPTS: u32 = 4;

/// Wait before retrying, multiplied by the attempt number. Long enough for a
/// remote sshd that is refusing new connections to drain its backlog.
const RSYNC_BACKOFF: Duration = Duration::from_secs(10);

/// Run `f`, retrying while it fails transiently, with a wait that grows by
/// `backoff` each time.
fn retrying<T>(
    attempts: u32,
    backoff: Duration,
    mut f: impl FnMut() -> Result<T, MirrorError>,
) -> Result<T, MirrorError> {
    let mut attempt = 1;
    loop {
        match f() {
            Err(MirrorError::Rsync { code, .. }) if transient(code) && attempt < attempts => {
                std::thread::sleep(backoff * attempt);
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Whether an rsync exit code is about the link rather than the files.
///
/// 255 is the one seen in practice: a remote sshd at its `MaxStartups` limit
/// resets a connection during the handshake, and a push that has been running
/// for half an hour dies on one refused connection out of hundreds.
fn transient(code: Option<i32>) -> bool {
    matches!(
        code,
        // ssh failed; socket io; timeouts; partial transfer.
        Some(255) | Some(10) | Some(11) | Some(30) | Some(35) | Some(23) | Some(24)
    )
}

/// The rsync arguments that remove `due` from the destination, and which due
/// paths they cover.
///
/// rsync skips a path whose parent the source no longer has as vanished, so
/// such a path is removed through its highest missing ancestor directory
/// instead -- but only once nothing still pending, and nothing the live chain
/// needs, lives under it. Until then
/// it goes back into `ledger` with its original first-seen time.
fn deletion_args(
    src: &Path,
    due: Vec<(String, u64)>,
    ledger: &mut BTreeMap<String, u64>,
    keep: &BTreeSet<String>,
) -> (BTreeSet<String>, Vec<String>) {
    let mut args = BTreeSet::new();
    let mut done = Vec::new();
    for (p, first) in due {
        let mut top = None;
        let mut cur = Path::new(&p).parent();
        while let Some(d) = cur.filter(|d| !d.as_os_str().is_empty()) {
            if src.join(d).exists() {
                break;
            }
            top = Some(d.to_string_lossy().into_owned());
            cur = d.parent();
        }
        match top {
            None => {
                args.insert(p.clone());
                done.push(p);
            }
            Some(dir) => {
                let prefix = format!("{dir}/");
                let inside = |k: &String| k.starts_with(&prefix);
                if ledger.keys().any(inside) || keep.iter().any(inside) {
                    ledger.insert(p, first);
                } else {
                    args.insert(dir);
                    done.push(p);
                }
            }
        }
    }
    (args, done)
}

/// The `data/` payload of every `pkg-meta` under a [`DEFERRED_SUBPKGS`]
/// subpackage in the tree, current or not. A manifest that will not read or
/// parse is left out, which only means its payload is sent with the rest.
fn debug_payloads(src: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk(&p, out);
            } else if p.file_name().is_some_and(|n| n == "pkg-meta") {
                let Ok(bytes) = std::fs::read(&p) else { continue };
                let Ok(m) = pkg_format::parse(&bytes) else { continue };
                let s = &m.payload.sha256;
                if is_lowercase_hex(s, 64) {
                    out.insert(format!("data/{}/{}/{s}", &s[..2], &s[2..4]));
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    let Ok(names) = std::fs::read_dir(src.join("pkgs")) else { return out };
    for name in names.flatten() {
        for sub in DEFERRED_SUBPKGS {
            walk(&name.path().join(sub), &mut out);
        }
    }
    out
}

/// Pair each path rsync says it would send with its size on this host, so the
/// chunker can balance by bytes. A path that has vanished since the plan ran
/// counts as zero and is still listed: rsync skips it without failing.
fn sized(src: &Path, paths: Vec<String>) -> Vec<(String, u64)> {
    paths
        .into_iter()
        .map(|p| {
            let bytes = std::fs::symlink_metadata(src.join(&p)).map_or(0, |m| m.len());
            (p, bytes)
        })
        .collect()
}

/// What one chunk should weigh. Each is an ssh connection and an rsync run,
/// so chunks much smaller than this spend the push reconnecting -- and much
/// larger, the last chunk is one stream working alone for a long time: a
/// stream moves about 2.5 Mbit/s over the producer's uplink, so this is
/// three or four minutes of tail.
const TARGET_CHUNK_BYTES: u64 = 64 * 1024 * 1024;

/// However small the files are, a chunk holds at least this many, so the
/// small-file tail of a push does not become thousands of connections.
const MIN_FILES_PER_CHUNK: usize = 250;

/// How often a push says what its streams are still working on. A chunk
/// reports only when it finishes, and one holding a multi-GB payload can run
/// for hours; without this it is indistinguishable from a hang.
const HEARTBEAT: Duration = Duration::from_secs(300);

/// Gap between one stream's first connection and the next's.
const STREAM_STAGGER: Duration = Duration::from_millis(300);

/// Ceiling on chunks per stream. [`TARGET_CHUNK_BYTES`] and
/// [`MIN_FILES_PER_CHUNK`] are what keep chunks from being too small; this
/// only bounds the count for a very large push. It was 16, which on an 86 GiB
/// first push of Common meant 342 MiB chunks -- eighteen minutes of one
/// stream working alone at the end -- when the 64 MiB target asked for far
/// more. At 64 a stream still opens a connection only every few minutes.
const CHUNKS_PER_STREAM: usize = 64;

/// Pack the files to send into chunks of similar weight: largest first into
/// whichever chunk holds least so far.
///
/// By bytes, because file sizes differ by orders of magnitude -- a debug
/// payload against a `pkg-meta` -- and a chunk that collects the big ones is
/// the stream everyone else waits for.
///
/// How many chunks follows the work, not the stream count: one per
/// [`TARGET_CHUNK_BYTES`], never fewer than `streams` (or the pool cannot
/// fill), never more than `streams * CHUNKS_PER_STREAM`, and never so many
/// that a chunk holds less than [`MIN_FILES_PER_CHUNK`]. A chunk is one ssh
/// connection, and the tail of a push is thousands of small files: cut those
/// into 256 chunks and every stream reconnects every couple of seconds,
/// which is what a remote sshd refuses.
fn chunk_files(mut files: Vec<(String, u64)>, streams: usize) -> Vec<Vec<String>> {
    if files.is_empty() {
        return Vec::new();
    }
    let streams = streams.max(1);
    let bytes: u64 = files.iter().map(|(_, b)| *b).sum();
    // A chunk is worth carrying when it holds TARGET_CHUNK_BYTES or
    // MIN_FILES_PER_CHUNK files, whichever it reaches first: huge payloads
    // give one chunk each, a tail of tiny files gives chunks of 250.
    let by_bytes = bytes.div_ceil(TARGET_CHUNK_BYTES).max(1) as usize;
    let by_files = files.len().div_ceil(MIN_FILES_PER_CHUNK).max(1);
    let n = by_bytes
        .max(by_files)
        .clamp(streams, streams.saturating_mul(CHUNKS_PER_STREAM))
        .min(files.len());
    files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut chunks: Vec<(u64, Vec<String>)> = vec![(0, Vec::new()); n];
    for (file, bytes) in files {
        let lightest = chunks
            .iter_mut()
            .min_by_key(|(held, _)| *held)
            .expect("at least one chunk");
        lightest.0 += bytes;
        lightest.1.push(file);
    }
    chunks
        .into_iter()
        .map(|(_, files)| files)
        .filter(|c| !c.is_empty())
        .collect()
}

/// Run `send` over `units` on at most `streams` threads, each taking the next
/// unit as it finishes one, and return what they sent in total. Each stream
/// waits `stagger` longer than the one before it to make its first call.
///
/// Dynamic rather than a split up front: unit sizes differ by orders of
/// magnitude, and on an incremental push most units have nothing to send at
/// all, so any fixed assignment ends with one thread carrying the tail while
/// the others sit idle. The first error stops the queue; the rest of the
/// in-flight units finish and their result is dropped.
fn drain_queue<T, F>(
    units: Vec<T>,
    streams: usize,
    stagger: Duration,
    send: F,
) -> Result<usize, MirrorError>
where
    T: Send,
    F: Fn(T) -> Result<usize, MirrorError> + Sync,
{
    let queue = std::sync::Mutex::new(units.into_iter());
    let failed = std::sync::atomic::AtomicBool::new(false);
    let outcomes: Vec<Result<usize, MirrorError>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..streams.max(1))
            .map(|i| {
                let (queue, failed, send) = (&queue, &failed, &send);
                s.spawn(move || {
                    // Stagger the first connection of each stream: sixteen
                    // handshakes at once is what trips a remote sshd's
                    // MaxStartups, and it drops one at random.
                    std::thread::sleep(stagger * i as u32);
                    let mut sent = 0;
                    loop {
                        if failed.load(std::sync::atomic::Ordering::Relaxed) {
                            return Ok(sent);
                        }
                        let Some(unit) = queue.lock().expect("queue").next() else {
                            return Ok(sent);
                        };
                        match send(unit) {
                            Ok(n) => sent += n,
                            Err(e) => {
                                failed.store(true, std::sync::atomic::Ordering::Relaxed);
                                return Err(e);
                            }
                        }
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("stream thread")).collect()
    });
    let mut sent = 0;
    for outcome in outcomes {
        sent += outcome?;
    }
    Ok(sent)
}

/// Refuse an order in which a repo is pushed before a repo it consumes: its
/// new pins could name what the consumed repo has not published yet.
/// `repos` is (name, consumes) in push order; consumed names not in the list
/// are someone else's concern.
pub fn check_push_order(repos: &[(String, Vec<String>)]) -> Result<(), MirrorError> {
    for (i, (name, consumes)) in repos.iter().enumerate() {
        for c in consumes {
            if repos[i + 1..].iter().any(|(later, _)| later == c) {
                return Err(MirrorError::Order(format!(
                    "{name} consumes {c}, so {c} has to be pushed first"
                )));
            }
        }
    }
    Ok(())
}

/// A repo's name and the repos it declares it consumes, from its pins file.
/// Falls back to the directory name when the repo attests no name.
pub fn repo_identity(root: &Path) -> (String, Vec<String>) {
    let dir_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let doc = ["metadata/pins.json", "metadata/provisional_pins.json"]
        .iter()
        .find_map(|f| std::fs::read(root.join(f)).ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let Some(doc) = doc else {
        return (dir_name, Vec::new());
    };
    let name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map_or(dir_name, str::to_owned);
    let consumes = doc
        .get("consumes")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    (name, consumes)
}

/// The heartbeat line: how many chunks are still going, and the one that has
/// been going longest. `None` when nothing is in flight.
fn inflight_summary(
    held: &BTreeMap<String, Chunk>,
    prev: &BTreeMap<String, u64>,
    window: Duration,
    done: usize,
    total: usize,
) -> Option<String> {
    let (name, c) = held.iter().max_by_key(|(_, c)| c.since.elapsed())?;
    // What each chunk moved since the last heartbeat; a chunk that started
    // after it counts from zero.
    let moved = |k: &String, c: &Chunk| c.sent.saturating_sub(prev.get(k).copied().unwrap_or(0));
    let all: u64 = held.iter().map(|(k, c)| moved(k, c)).sum();
    let streams = if held.len() > 1 {
        format!(", {} over all {} streams", human_rate(all, window), held.len())
    } else {
        String::new()
    };
    Some(format!(
        "still sending {} chunk(s); longest {name} ({} file(s), {}) for {}: {} sent ({}%), {} over the last {}{streams} [{done}/{total} chunks done]",
        held.len(),
        c.files,
        human_bytes(c.bytes),
        human(c.since.elapsed()),
        human_bytes(c.sent),
        (c.sent.saturating_mul(100) / c.bytes.max(1)).min(100),
        human_rate(moved(name, c), window),
        human(window),
    ))
}

/// A chunk a stream is sending: when it started, what it holds, and how many
/// bytes rsync reports through so far. Matched data from a partial file
/// counts as sent, so a resumed payload jumps ahead at first.
struct Inflight {
    since: Instant,
    files: usize,
    bytes: u64,
    sent: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Inflight {
    fn snapshot(&self) -> Chunk {
        Chunk {
            since: self.since,
            files: self.files,
            bytes: self.bytes,
            sent: self.sent.load(std::sync::atomic::Ordering::Relaxed),
        }
    }
}

/// [`Inflight`] read at one heartbeat.
#[derive(Debug, Clone)]
struct Chunk {
    since: Instant,
    files: usize,
    bytes: u64,
    sent: u64,
}

/// `1h02m`, `3m12s`, `4.2s`: two units, largest first, for a log line.
fn human(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=9 => format!("{:.1}s", d.as_secs_f64()),
        10..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

/// `2.7 Mbit/s` for what a transfer managed.
fn human_rate(bytes: u64, over: Duration) -> String {
    let secs = over.as_secs_f64();
    if secs <= 0.0 {
        return "-".to_string();
    }
    format!("{:.1} Mbit/s", bytes as f64 * 8.0 / secs / 1e6)
}

/// `4.0 GiB`, `812 MiB`, `19 KiB`.
fn human_bytes(b: u64) -> String {
    const UNITS: [(u64, &str); 4] = [
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
        (1, "B"),
    ];
    for (scale, name) in UNITS {
        if b >= scale {
            let v = b as f64 / scale as f64;
            return if v < 10.0 && scale > 1 {
                format!("{v:.1} {name}")
            } else {
                format!("{} {name}", v.round() as u64)
            };
        }
    }
    "0 B".to_string()
}

fn staged(staging: &Path, sub: &str) -> String {
    format!("{}/", staging.join(sub).display())
}

/// Paths of the regular files an `--itemize-changes` run sent or would send,
/// including the ones where only an attribute differs -- a file already on
/// the destination with the wrong mode is work the plan must not miss.
///
/// The format is `YXcstpoguax path`: Y the update kind, X the file type, the
/// rest one letter per attribute that differs.
fn file_lines(itemized: &str) -> Vec<String> {
    itemized
        .lines()
        .filter(|l| l.len() > 12)
        .filter(|l| {
            let b = l.as_bytes();
            b[1] == b'f'
                && (matches!(b[0], b'<' | b'>' | b'c' | b'h')
                    || b[2..11].iter().any(|c| *c != b'.'))
        })
        .map(|l| l[12..].trim().to_string())
        .collect()
}

fn read_ledger(path: &Path) -> BTreeMap<String, u64> {
    let Ok(body) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    body.lines()
        .filter_map(|l| l.split_once('\t'))
        .filter_map(|(t, p)| t.parse().ok().map(|t| (p.to_string(), t)))
        .collect()
}

fn write_ledger(path: &Path, ledger: &BTreeMap<String, u64>) -> Result<(), MirrorError> {
    let body: String = ledger.iter().map(|(p, t)| format!("{t}\t{p}\n")).collect();
    repo_layout::atomic_write(path, body.as_bytes()).map_err(io(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itemized_file_lines_skip_dirs_and_deletions() {
        let out = "cd+++++++++ pkgs/zlib/\n\
                   >f+++++++++ pkgs/zlib/bin/1.3/1/x86_64/pkg-meta\n\
                   <f.st...... metadata/4.targets.json\n\
                   .f....p.... data/aa/bb/wrongmode\n\
                   .f......... data/aa/bb/identical\n\
                   *deleting   data/aa/bb/old\n\
                   .d..t...... data/\n";
        assert_eq!(
            file_lines(out),
            vec![
                "pkgs/zlib/bin/1.3/1/x86_64/pkg-meta",
                "metadata/4.targets.json",
                // A mode to repair is work, and the plan must carry it.
                "data/aa/bb/wrongmode",
            ]
        );
    }

    #[test]
    fn push_order_refuses_a_consumer_before_its_floor() {
        let base = ("Base".to_string(), vec![]);
        let common = ("Common".to_string(), vec!["Base".to_string()]);
        assert!(check_push_order(&[base.clone(), common.clone()]).is_ok());
        let err = check_push_order(&[common, base]).unwrap_err();
        assert!(err.to_string().contains("Base has to be pushed first"), "{err}");
    }

    #[test]
    fn config_takes_a_run_budget() {
        let c = MirrorConfig::parse("remote = \"x\"\nmax_runtime_secs = 10800\n").unwrap();
        assert_eq!(c.max_runtime, Some(Duration::from_secs(10800)));
        assert_eq!(MirrorConfig::parse("remote = \"x\"\n").unwrap().max_runtime, None);
        assert!(MirrorConfig::parse("remote = \"x\"\nmax_runtime_secs = -1\n").is_err());
    }

    // A transfer still running at the deadline is signalled, not waited out.
    #[test]
    fn output_until_stops_a_child_at_the_deadline() {
        let at = Instant::now();
        let out = output_until(Command::new("sleep").arg("30"), Some(at + Duration::from_millis(300)), None).unwrap();
        assert!(out.is_none());
        assert!(at.elapsed() < Duration::from_secs(10), "{:?}", at.elapsed());
        let out = output_until(Command::new("echo").arg("hi"), Some(Instant::now() + Duration::from_secs(30)), None)
            .unwrap()
            .unwrap();
        assert_eq!(out.stdout, b"hi\n");
        assert!(output_until(&mut Command::new("true"), Some(Instant::now()), None).unwrap().is_none());
    }

    // Redrawn progress lines feed the counter; itemized lines stay output.
    #[test]
    fn output_until_routes_progress_away_from_stdout() {
        let progress = std::sync::atomic::AtomicU64::new(0);
        let script = "printf '>f+++++++++ data/aa/bb/x\\n  1,000  50%%  1kB/s  0:00:01\\r  2,000 100%%  1kB/s  0:00:02 (xfr#1, to-chk=0/1)\\n'";
        let out = output_until(Command::new("sh").args(["-c", script]), None, Some(&progress))
            .unwrap()
            .unwrap();
        assert_eq!(progress.load(std::sync::atomic::Ordering::Relaxed), 2000);
        assert_eq!(String::from_utf8_lossy(&out.stdout), ">f+++++++++ data/aa/bb/x\n");
        assert_eq!(file_lines(&String::from_utf8_lossy(&out.stdout)), vec!["data/aa/bb/x"]);
    }

    #[test]
    fn config_parses_repos_in_order_and_rejects_unknown_keys() {
        let c = MirrorConfig::parse(
            "remote = \"r@h:\"\nretention_secs = 60\nstreams = 3\n\n[[repo]]\npath = \"/a/Base\"\ndest = \"S/Base\"\n\n[[repo]]\npath = \"/a/Common\"\ndest = \"S/Common\"\n",
        )
        .unwrap();
        assert_eq!(c.remote, "r@h:");
        assert_eq!(c.rsh, None);
        assert_eq!(c.retention, Some(Duration::from_secs(60)));
        assert_eq!(c.streams, Some(3));
        assert!(MirrorConfig::parse("remote = \"x\"\nstreams = 0\n").is_err());
        assert_eq!(
            c.repos,
            vec![
                (PathBuf::from("/a/Base"), "S/Base".to_string()),
                (PathBuf::from("/a/Common"), "S/Common".to_string()),
            ]
        );
        assert!(MirrorConfig::parse("remote = \"x\"\nremotes = 1\n").is_err());
        assert!(MirrorConfig::parse("[[repo]]\npath = \"/a\"\ndest = \"b\"\n").is_err());
        assert!(MirrorConfig::parse("remote = \"x\"\n[[repo]]\npath = \"/a\"\n").is_err());
    }

    #[test]
    fn deletion_args_names_the_highest_missing_directory() {
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("data/aa/bb")).unwrap();
        let due = vec![
            ("data/aa/bb/gone".to_string(), 1),
            ("data/aa/bb/.rsync-partial/x".to_string(), 1),
            ("data/cc/dd/y".to_string(), 1),
        ];
        let mut ledger = BTreeMap::new();
        let (args, done) = deletion_args(src.path(), due, &mut ledger, &BTreeSet::new());
        let args: Vec<_> = args.into_iter().collect();
        assert_eq!(args, vec!["data/aa/bb/.rsync-partial", "data/aa/bb/gone", "data/cc"]);
        assert_eq!(done.len(), 3);
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_missing_directory_waits_for_everything_inside_it() {
        let src = tempfile::tempdir().unwrap();
        let mut ledger = BTreeMap::new();
        ledger.insert("data/cc/dd/young".to_string(), 99);
        let due = vec![("data/cc/dd/old".to_string(), 1)];
        let (args, done) = deletion_args(src.path(), due.clone(), &mut ledger, &BTreeSet::new());
        assert!(args.is_empty() && done.is_empty());
        assert_eq!(ledger.get("data/cc/dd/old"), Some(&1), "deferred with its first-seen time");

        let mut ledger = BTreeMap::new();
        let keep: BTreeSet<String> = ["data/cc/dd/live".to_string()].into();
        let (args, _) = deletion_args(src.path(), due, &mut ledger, &keep);
        assert!(args.is_empty(), "never through a directory the live chain needs");
    }

    fn rsync_err(code: i32) -> MirrorError {
        MirrorError::Rsync {
            step: "content",
            status: format!("exit status: {code}"),
            code: Some(code),
            stderr: "kex_exchange_identification: Connection reset by peer".into(),
        }
    }

    #[test]
    fn listings_compress_only_an_ssh_remote_shell() {
        let ssh = "ssh -o BatchMode=yes -i /k";
        assert_eq!(compressed_rsh(Some(ssh), None), format!("{ssh} -o Compression=yes"));
        assert_eq!(
            compressed_rsh(Some("/usr/bin/ssh"), Some("rsh")),
            "/usr/bin/ssh -o Compression=yes"
        );
        assert_eq!(compressed_rsh(None, Some("rsh -l x")), "rsh -l x");
        assert_eq!(compressed_rsh(None, None), "ssh -o Compression=yes");
    }

    // A push runs for hours over hundreds of connections; one refused by a
    // remote sshd at its MaxStartups limit must not end it.
    #[test]
    fn a_refused_connection_is_retried_and_a_real_failure_is_not() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let out = retrying(4, Duration::ZERO, || {
            calls.set(calls.get() + 1);
            if calls.get() < 3 {
                Err(rsync_err(255))
            } else {
                Ok("done")
            }
        })
        .unwrap();
        assert_eq!((out, calls.get()), ("done", 3));

        // Out of attempts, the last error is the one reported.
        let calls = Cell::new(0);
        let err = retrying(4, Duration::ZERO, || {
            calls.set(calls.get() + 1);
            Err::<(), _>(rsync_err(255))
        })
        .unwrap_err();
        assert!(err.to_string().contains("Connection reset"));
        assert_eq!(calls.get(), 4);

        // A refusal about the files, not the link: no point trying again.
        let calls = Cell::new(0);
        let _ = retrying(4, Duration::ZERO, || {
            calls.set(calls.get() + 1);
            Err::<(), _>(rsync_err(1))
        });
        assert_eq!(calls.get(), 1);
        assert!(!transient(Some(1)) && !transient(None) && transient(Some(255)));
    }

    // The line that tells an operator a twelve-hour chunk is a large file
    // rather than a hang.
    #[test]
    fn the_heartbeat_names_the_longest_running_chunk() {
        let window = Duration::from_secs(300);
        let mut held = BTreeMap::new();
        let prev = BTreeMap::new();
        assert_eq!(inflight_summary(&held, &prev, window, 0, 10), None, "nothing in flight, nothing to say");

        let old = Instant::now() - Duration::from_secs(45_600);
        let chunk = |since, files, bytes, sent| Chunk { since, files, bytes, sent };
        held.insert("content-0.list".to_string(), chunk(old, 1, 9 << 30, 3 << 30));
        held.insert("content-9.list".to_string(), chunk(Instant::now(), 272, 21 << 20, 0));
        let line = inflight_summary(&held, &prev, window, 1023, 1024).unwrap();
        assert!(line.contains("still sending 2 chunk(s)"), "{line}");
        assert!(line.contains("longest content-0.list (1 file(s), 9.0 GiB)"), "{line}");
        assert!(line.contains("for 12h40m"), "{line}");
        assert!(line.contains("3.0 GiB sent (33%)"), "{line}");
        assert!(line.contains("[1023/1024 chunks done]"), "{line}");
    }

    // The rate is what moved since the last heartbeat, not since the start.
    #[test]
    fn the_heartbeat_rate_covers_its_own_window() {
        let window = Duration::from_secs(300);
        let since = Instant::now() - Duration::from_secs(3600);
        let mut held = BTreeMap::new();
        held.insert("content-0.list".to_string(), Chunk { since, files: 1, bytes: 21 << 30, sent: 1_000_000_000 });
        let mut prev = BTreeMap::new();
        prev.insert("content-0.list".to_string(), 906_250_000);
        let line = inflight_summary(&held, &prev, window, 0, 1).unwrap();
        // 93.75 MB in 300 s is 2.5 Mbit/s.
        assert!(line.contains(&format!("{} over the last 5m00s", human_rate(93_750_000, window))), "{line}");
        assert!(!line.contains("over all"), "{line}");
    }

    #[test]
    fn progress_lines_are_read_and_others_kept() {
        assert_eq!(progress_bytes("      1,234,567  12%    2.50MB/s    0:10:00 (xfr#1, to-chk=0/1)"), Some(1_234_567));
        assert_eq!(progress_bytes("          0   0%    0.00kB/s    0:00:00"), Some(0));
        assert_eq!(progress_bytes(">f+++++++++ data/aa/bb/x"), None);
        assert_eq!(progress_bytes("sent 12 bytes  received 34 bytes"), None);
    }

    #[test]
    fn chunks_are_packed_by_size_and_keep_every_file() {
        let big = TARGET_CHUNK_BYTES;
        let mut files: Vec<(String, u64)> = (0..600).map(|i| (format!("pkgs/m{i}"), 1)).collect();
        files.push(("data/aa/bb/big".to_string(), big));
        files.push(("data/cc/dd/mid".to_string(), big));
        let chunks = chunk_files(files.clone(), 2);
        let mut flat: Vec<String> = chunks.iter().flatten().cloned().collect();
        flat.sort();
        let mut want: Vec<String> = files.iter().map(|(f, _)| f.clone()).collect();
        want.sort();
        assert_eq!(flat, want, "every file exactly once");
        assert!(
            !chunks.iter().any(|c| c.contains(&"data/aa/bb/big".to_string())
                && c.contains(&"data/cc/dd/mid".to_string())),
            "the two heavy files landed together: {chunks:?}"
        );
    }

    // Each chunk is an ssh connection, so the count follows the work: enough
    // to fill the pool and to keep chunks near TARGET_CHUNK_BYTES, never so
    // many that the small-file tail becomes thousands of reconnections.
    #[test]
    fn the_chunk_count_follows_the_work_not_just_the_streams() {
        let n = |files: Vec<(String, u64)>, streams| chunk_files(files, streams).len();
        let many_small: Vec<(String, u64)> =
            (0..20_000).map(|i| (format!("pkgs/m{i}"), 512)).collect();
        assert_eq!(n(many_small.clone(), 16), 80, "20k tiny files in chunks of 250");

        // One chunk per file while each file is a chunk's worth on its own.
        let heavy: Vec<(String, u64)> = (0..400)
            .map(|i| (format!("data/{i}"), TARGET_CHUNK_BYTES))
            .collect();
        assert_eq!(n(heavy, 16), 400, "a chunk each");

        // Until the ceiling: a very large push does not become unbounded
        // reconnection.
        let huge: Vec<(String, u64)> = (0..5_000)
            .map(|i| (format!("data/{i}"), TARGET_CHUNK_BYTES))
            .collect();
        assert_eq!(n(huge, 16), 16 * CHUNKS_PER_STREAM, "capped per stream");

        let middling: Vec<(String, u64)> = (0..4_000)
            .map(|i| (format!("data/{i}"), TARGET_CHUNK_BYTES / 40))
            .collect();
        assert_eq!(n(middling, 16), 100, "chunks of about TARGET_CHUNK_BYTES");

        // Fewer files than streams, and nothing at all.
        assert_eq!(n(many_small[..3].to_vec(), 16), 3);
        assert_eq!(n(Vec::new(), 16), 0);
    }

    #[test]
    fn sized_reads_the_local_size_and_tolerates_a_vanished_file() {
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("data/aa")).unwrap();
        std::fs::write(src.path().join("data/aa/blob"), vec![0u8; 321]).unwrap();
        let out = sized(
            src.path(),
            vec!["data/aa/blob".to_string(), "data/aa/gone".to_string()],
        );
        assert_eq!(out, vec![("data/aa/blob".into(), 321), ("data/aa/gone".into(), 0)]);
    }

    #[test]
    fn the_queue_runs_every_unit_once_and_never_exceeds_its_streams() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        let units: Vec<String> = (0..50).map(|i| format!("data/{i:02x}")).collect();
        let seen = Mutex::new(Vec::new());
        let live = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let sent = drain_queue(units.clone(), 4, Duration::ZERO, |u| {
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            seen.lock().unwrap().push(u.to_string());
            live.fetch_sub(1, Ordering::SeqCst);
            Ok(1)
        })
        .unwrap();
        assert_eq!(sent, 50);
        let mut seen = seen.into_inner().unwrap();
        seen.sort();
        assert_eq!(seen, units, "every unit exactly once");
        assert!(peak.load(Ordering::SeqCst) <= 4, "ran {} at once", peak.load(Ordering::SeqCst));
        assert!(peak.load(Ordering::SeqCst) > 1, "never ran in parallel at all");
    }

    // The tail is where a static split hurts: one unit with everything left
    // in it, and the streams that finished early cannot help. A queue hands
    // the remaining units to whichever stream is free.
    #[test]
    fn a_free_stream_takes_the_next_unit_rather_than_waiting_its_turn() {
        use std::sync::Mutex;
        let units: Vec<String> = (0..12).map(|i| format!("u{i}")).collect();
        let per_thread: Mutex<Vec<(std::thread::ThreadId, usize)>> = Mutex::new(Vec::new());
        drain_queue(units, 3, Duration::ZERO, |u| {
            // One unit is slow; the others are instant.
            if u == "u0" {
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
            let id = std::thread::current().id();
            let mut counts = per_thread.lock().unwrap();
            match counts.iter_mut().find(|(t, _)| *t == id) {
                Some((_, n)) => *n += 1,
                None => counts.push((id, 1)),
            }
            Ok(0)
        })
        .unwrap();
        let counts = per_thread.into_inner().unwrap();
        let slowest = counts.iter().map(|(_, n)| *n).min().unwrap_or(0);
        let busiest = counts.iter().map(|(_, n)| *n).max().unwrap_or(0);
        assert!(busiest > slowest, "work did not follow the free streams: {counts:?}");
    }

    #[test]
    fn the_queue_stops_at_the_first_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let units: Vec<String> = (0..200).map(|i| format!("u{i}")).collect();
        let ran = AtomicUsize::new(0);
        let err = drain_queue(units, 2, Duration::ZERO, |_| {
            ran.fetch_add(1, Ordering::SeqCst);
            Err(MirrorError::Chain("nope".into()))
        })
        .unwrap_err();
        assert!(err.to_string().contains("nope"));
        assert!(ran.load(Ordering::SeqCst) < 200, "kept going after a failure");
    }

    #[test]
    fn ledger_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.pending");
        let mut m = BTreeMap::new();
        m.insert("data/aa/bb/cc".to_string(), 42u64);
        write_ledger(&p, &m).unwrap();
        assert_eq!(read_ledger(&p), m);
    }
}
