//! Payload eviction: whole superseded builds keep their metadata and lose
//! their payload, picked by a policy. docs/design/repo.md "Retention: payload
//! eviction".

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pkg_format::provenance::Record;

use crate::{
    ARCHIVE_FILE, Error, Repo, archive_bytes, check_path_component, commit_targets,
    current_hashes, ensure_signer_enrolled, load_archive, load_current, lock_repo,
    read_targets_or_init, restart_payload_clock, walk_pkg_metas, write_pinned,
};

/// One build: every subpackage of `name` `version`-`release`, on every arch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BuildId {
    pub name: String,
    pub version: String,
    pub release: u64,
}

impl std::fmt::Display for BuildId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}-{}", self.name, self.version, self.release)
    }
}

#[derive(Debug, Clone, Default)]
pub struct EvictOutcome {
    /// Target keys this call marked.
    pub evicted_keys: Vec<String>,
    /// Keys that already carried the mark; left as they were.
    pub already_evicted: usize,
}

/// Selectors are ANDed and each is optional; with none, every superseded
/// build past `keep` matches. The guards in [`Repo::retention_plan`] hold
/// whatever these say.
#[derive(Debug, Clone, Default)]
pub struct RetentionPolicy {
    /// Ed25519 public keys (lowercase hex); every subpackage must be signed by one.
    pub signed_by: Option<BTreeSet<String>>,
    pub published_before: Option<SystemTime>,
    /// Only builds no subpackage of which carries a provenance stub.
    pub without_provenance: bool,
    /// Only builds whose record names `Buildroot-<G>.<R>` with `G` below this.
    pub buildroot_below: Option<u32>,
    /// Superseded builds of each name kept, newest by publish time first.
    pub keep: usize,
    pub budget_bytes: Option<u64>,
    pub budget_builds: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct PlannedBuild {
    pub build: BuildId,
    pub keys: Vec<String>,
    pub published: SystemTime,
    /// What the next gc frees once this build and every one before it in the
    /// plan is evicted.
    pub frees_bytes: u64,
    pub frees_blobs: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RetentionPlan {
    /// Oldest first.
    pub builds: Vec<PlannedBuild>,
    pub frees_bytes: u64,
    pub frees_blobs: usize,
    /// Superseded builds the selectors matched, before the guards.
    pub matched: usize,
    pub kept_newest: usize,
    /// Matched builds an input of another repo's current build holds.
    pub kept_protected: usize,
    pub over_budget: usize,
    /// Builds already evicted in full, which no selector is asked about.
    pub already_evicted: usize,
}

impl Repo {
    /// Mark every target of each build evicted in `archive.json` and roll the
    /// chain once. The pkg-meta, stubs and records stay; gc reaps the
    /// payloads. Refuses, before any write, a build the archive does not hold
    /// and a build with any key in the current set.
    pub fn evict(&self, signer: &pkg_tuf::Signer, builds: &[BuildId]) -> Result<EvictOutcome, Error> {
        for b in builds {
            check_path_component("name", &b.name)?;
            check_path_component("version", &b.version)?;
        }
        let root = self.root.as_path();
        let meta_dir = root.join("metadata");
        let targets_path = meta_dir.join("targets.json");
        if !targets_path.exists() {
            return Err(Error::TufMetadataMissing { path: targets_path });
        }
        let _lock = lock_repo(root)?;
        ensure_signer_enrolled(&meta_dir, signer)?;
        let targets = read_targets_or_init(&targets_path)?;
        let mut archive = load_archive(root)?;
        let current = load_current(root, &targets)?;
        let previous_current = current_hashes(&current);

        let wanted: BTreeSet<&BuildId> = builds.iter().collect();
        let mut by_build: BTreeMap<&BuildId, Vec<String>> = BTreeMap::new();
        for key in archive.keys() {
            if let Some(b) = build_of(key).and_then(|b| wanted.get(&b).copied()) {
                by_build.entry(b).or_default().push(key.clone());
            }
        }
        for b in builds {
            let Some(keys) = by_build.get(b) else {
                return Err(Error::EvictNoMatch {
                    name: b.name.clone(),
                    version: b.version.clone(),
                    release: b.release,
                });
            };
            if let Some(key) = keys.iter().find(|k| current.contains_key(*k)) {
                return Err(Error::EvictCurrent { key: key.clone() });
            }
        }

        let stamp = pkg_tuf::format_expires(SystemTime::now());
        let mut out = EvictOutcome::default();
        for key in by_build.into_values().flatten() {
            let tf = archive.get_mut(&key).expect("key came from the archive");
            if is_evicted_target(tf) {
                out.already_evicted += 1;
                continue;
            }
            let mut custom = match tf.custom.take() {
                Some(serde_json::Value::Object(m)) => m,
                _ => serde_json::Map::new(),
            };
            custom.insert(
                repo_layout::TARGET_CUSTOM_EVICTED.to_string(),
                serde_json::Value::from(stamp.clone()),
            );
            tf.custom = Some(serde_json::Value::Object(custom));
            out.evicted_keys.push(key);
        }
        if out.evicted_keys.is_empty() {
            return Ok(out);
        }

        let mut targets = targets;
        write_pinned(root, &mut targets, ARCHIVE_FILE, &archive_bytes(&archive)?)?;
        commit_targets(root, signer, targets, &current, &previous_current, self.freshness, self.index_v1)?;

        let now = SystemTime::now();
        for key in &out.evicted_keys {
            restart_payload_clock(root, key, now);
        }
        Ok(out)
    }

    /// Which builds `policy` would evict, oldest first, within its budget.
    /// Never a build with a current key, one of the newest `keep` superseded
    /// builds of its name, or one with a payload in `protected` (another
    /// repo's current builds take it as an input). Writes nothing.
    pub fn retention_plan(
        &self,
        policy: &RetentionPolicy,
        protected: &BTreeSet<String>,
    ) -> Result<RetentionPlan, Error> {
        let root = self.root.as_path();
        let targets_path = root.join("metadata/targets.json");
        if !targets_path.exists() {
            return Err(Error::TufMetadataMissing { path: targets_path });
        }
        let targets = read_targets_or_init(&targets_path)?;
        let archive = load_archive(root)?;
        let current = load_current(root, &targets)?;
        let mut records = RecordCache::default();

        let mut builds: BTreeMap<BuildId, Build> = BTreeMap::new();
        // Live references per payload, and per record the live stubs naming
        // it: what gc would count after the evictions planned so far.
        let mut payload_refs: BTreeMap<String, usize> = BTreeMap::new();
        let mut record_refs: BTreeMap<String, usize> = BTreeMap::new();
        for (path, m) in walk_pkg_metas(root)? {
            let Some(key) = rel_key(root, &path) else { continue };
            let Some(tf) = archive.get(&key) else { continue };
            let Some(id) = build_of(&key) else { continue };
            let evicted = is_evicted_target(tf);
            let record = records.for_manifest(root, &path);
            let b = builds.entry(id).or_default();
            b.current |= current.contains_key(&key);
            b.evicted &= evicted;
            b.stub |= record.is_some();
            b.mtime = b.mtime.max(mtime(&path));
            b.signers.insert(m.signature.public_key.to_ascii_lowercase());
            if let Some((sha, rec)) = &record {
                b.published = b.published.max(rec.buildroot.published);
                b.buildroot.insert(rec.buildroot.buildroot_repo.clone());
                b.records.insert(sha.clone());
            }
            b.payloads.insert(m.payload.sha256.clone());
            b.keys.push(key);
            if !evicted {
                *payload_refs.entry(m.payload.sha256.clone()).or_default() += 1;
                if let Some((sha, _)) = &record {
                    *record_refs.entry(sha.clone()).or_default() += 1;
                }
                b.live.push((m.payload.sha256, record.map(|(s, _)| s)));
            }
        }
        let mut input_refs: BTreeMap<String, usize> = BTreeMap::new();
        for sha in record_refs.keys() {
            for inp in records.inputs(sha) {
                *input_refs.entry(inp).or_default() += 1;
            }
        }

        let mut plan = RetentionPlan::default();
        let mut by_name: BTreeMap<&str, Vec<(&BuildId, &Build)>> = BTreeMap::new();
        for (id, b) in &builds {
            if b.evicted {
                plan.already_evicted += 1;
            } else if !b.current {
                by_name.entry(id.name.as_str()).or_default().push((id, b));
            }
        }
        let mut candidates: Vec<(&BuildId, &Build)> = Vec::new();
        for list in by_name.values_mut() {
            list.sort_by_key(|(id, b)| std::cmp::Reverse((b.time(), (*id).clone())));
            for (i, (id, b)) in list.iter().enumerate() {
                if !b.matches(policy) {
                    continue;
                }
                plan.matched += 1;
                if i < policy.keep {
                    plan.kept_newest += 1;
                } else if b.payloads.iter().any(|p| protected.contains(p)) {
                    plan.kept_protected += 1;
                } else {
                    candidates.push((id, b));
                }
            }
        }
        candidates.sort_by_key(|(id, b)| (b.time(), (*id).clone()));

        let mut freed: BTreeSet<String> = BTreeSet::new();
        for (id, b) in candidates {
            let full = policy.budget_bytes.is_some_and(|max| plan.frees_bytes >= max)
                || policy.budget_builds.is_some_and(|max| plan.builds.len() >= max);
            if full {
                plan.over_budget += 1;
                continue;
            }
            let mut dropped: Vec<String> = Vec::new();
            for (payload, record) in &b.live {
                decrement(&mut payload_refs, payload);
                dropped.push(payload.clone());
                if let Some(rsha) = record {
                    if decrement(&mut record_refs, rsha) == 0 {
                        for inp in records.inputs(rsha) {
                            decrement(&mut input_refs, &inp);
                            dropped.push(inp);
                        }
                    }
                }
            }
            let (mut bytes, mut blobs) = (0u64, 0usize);
            for sha in dropped {
                let gone = payload_refs.get(&sha).copied().unwrap_or(0) == 0
                    && input_refs.get(&sha).copied().unwrap_or(0) == 0
                    && !protected.contains(&sha);
                if gone && !freed.contains(&sha) {
                    if let Some(size) = blob_size(root, &sha) {
                        bytes += size;
                        blobs += 1;
                    }
                    freed.insert(sha);
                }
            }
            plan.frees_bytes += bytes;
            plan.frees_blobs += blobs;
            plan.builds.push(PlannedBuild {
                build: id.clone(),
                keys: b.keys.clone(),
                published: b.time(),
                frees_bytes: bytes,
                frees_blobs: blobs,
            });
        }
        Ok(plan)
    }

    /// Payload shas the current builds' records take as `[[input]]` from a
    /// repo named in `from`: what that repo's retention must not evict.
    pub fn current_inputs(&self, from: &[&str]) -> Result<BTreeSet<String>, Error> {
        let root = self.root.as_path();
        let targets_path = root.join("metadata/targets.json");
        if !targets_path.exists() {
            return Ok(BTreeSet::new());
        }
        let targets = read_targets_or_init(&targets_path)?;
        let current = load_current(root, &targets)?;
        let mut records = RecordCache::default();
        let mut out = BTreeSet::new();
        for key in current.keys().filter(|k| pkg_tuf::is_pkg_meta_key(k)) {
            if let Some((_, rec)) = records.for_manifest(root, &root.join(key)) {
                out.extend(
                    rec.input
                        .iter()
                        .filter(|i| from.contains(&i.repo.as_str()))
                        .map(|i| i.payload_sha256.clone()),
                );
            }
        }
        Ok(out)
    }
}

#[derive(Debug)]
struct Build {
    keys: Vec<String>,
    current: bool,
    /// Every key evicted; starts true and is ANDed per key.
    evicted: bool,
    stub: bool,
    signers: BTreeSet<String>,
    published: u64,
    mtime: SystemTime,
    buildroot: BTreeSet<String>,
    records: BTreeSet<String>,
    payloads: BTreeSet<String>,
    /// Per non-evicted subpackage: its payload and its record.
    live: Vec<(String, Option<String>)>,
}

impl Default for Build {
    fn default() -> Self {
        Build {
            keys: Vec::new(),
            current: false,
            evicted: true,
            stub: false,
            signers: BTreeSet::new(),
            published: 0,
            mtime: UNIX_EPOCH,
            buildroot: BTreeSet::new(),
            records: BTreeSet::new(),
            payloads: BTreeSet::new(),
            live: Vec::new(),
        }
    }
}

impl Build {
    /// The record's `published`, else the newest pkg-meta mtime.
    fn time(&self) -> SystemTime {
        if self.published > 0 {
            UNIX_EPOCH + Duration::from_secs(self.published)
        } else {
            self.mtime
        }
    }

    fn matches(&self, p: &RetentionPolicy) -> bool {
        if let Some(keys) = &p.signed_by {
            if !self.signers.iter().all(|s| keys.contains(s)) {
                return false;
            }
        }
        if p.published_before.is_some_and(|t| self.time() >= t) {
            return false;
        }
        if p.without_provenance && self.stub {
            return false;
        }
        if let Some(floor) = p.buildroot_below {
            let below = !self.buildroot.is_empty()
                && self.buildroot.iter().all(|r| buildroot_generation(r).is_some_and(|g| g < floor));
            if !below {
                return false;
            }
        }
        true
    }
}

/// `Buildroot-<G>.<R>` -> `G`.
fn buildroot_generation(repo: &str) -> Option<u32> {
    let (g, r) = repo.strip_prefix("Buildroot-")?.split_once('.')?;
    r.parse::<u32>().ok()?;
    g.parse().ok()
}

#[derive(Default)]
struct RecordCache {
    parsed: BTreeMap<String, Option<Rc<Record>>>,
}

impl RecordCache {
    /// The record the stub beside `pkg_meta` points at, if both read.
    fn for_manifest(&mut self, root: &Path, pkg_meta: &Path) -> Option<(String, Rc<Record>)> {
        let text = std::fs::read_to_string(pkg_meta.with_file_name("provenance.toml")).ok()?;
        let stub = pkg_format::provenance::parse_stub(&text).ok()?;
        let sha = stub.provenance.record_sha()?.to_string();
        let rec = self
            .parsed
            .entry(sha.clone())
            .or_insert_with(|| {
                let path = repo_layout::provenance_path(root, &sha).ok()?;
                let text = std::fs::read_to_string(path).ok()?;
                pkg_format::provenance::parse_record(&text).ok().map(Rc::new)
            })
            .clone()?;
        Some((sha, rec))
    }

    fn inputs(&self, sha: &str) -> Vec<String> {
        self.parsed
            .get(sha)
            .and_then(|r| r.as_ref())
            .map(|r| r.input.iter().map(|i| i.payload_sha256.clone()).collect())
            .unwrap_or_default()
    }
}

fn decrement(map: &mut BTreeMap<String, usize>, key: &str) -> usize {
    match map.get_mut(key) {
        Some(n) => {
            *n = n.saturating_sub(1);
            *n
        }
        None => 0,
    }
}

fn blob_size(root: &Path, sha: &str) -> Option<u64> {
    let path = repo_layout::data_path(root, sha).ok()?;
    std::fs::metadata(path).ok().map(|m| m.len())
}

fn mtime(path: &Path) -> SystemTime {
    std::fs::metadata(path).and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH)
}

fn build_of(key: &str) -> Option<BuildId> {
    let t = repo_layout::parse_pkgs_target_key(key)?;
    Some(BuildId {
        name: t.name,
        version: t.version,
        release: t.release.parse().ok()?,
    })
}

fn rel_key(root: &Path, path: &Path) -> Option<String> {
    path.strip_prefix(root).ok()?.to_str().map(str::to_string)
}

fn is_evicted_target(tf: &pkg_tuf::TargetFile) -> bool {
    tf.custom
        .as_ref()
        .and_then(|c| c.get(repo_layout::TARGET_CUSTOM_EVICTED))
        .is_some()
}

/// The archive's evicted target keys, less any the current set names: a pin
/// roll copies the mark verbatim, and a current key must root its payload.
pub fn evicted_keys(root: &Path) -> Result<BTreeSet<String>, Error> {
    let targets_path = root.join("metadata/targets.json");
    let current = if targets_path.exists() {
        load_current(root, &read_targets_or_init(&targets_path)?)?
    } else {
        BTreeMap::new()
    };
    Ok(load_archive(root)?
        .into_iter()
        .filter(|(k, tf)| is_evicted_target(tf) && !current.contains_key(k))
        .map(|(k, _)| k)
        .collect())
}

pub(crate) fn is_evicted_path(root: &Path, evicted: &BTreeSet<String>, path: &Path) -> bool {
    !evicted.is_empty() && rel_key(root, path).is_some_and(|k| evicted.contains(&k))
}

/// What one pass may take: bytes the next gc frees, or builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    Bytes(u64),
    Builds(usize),
}

impl Budget {
    /// The `(budget_bytes, budget_builds)` pair of a [`RetentionPolicy`].
    pub fn split(self) -> (Option<u64>, Option<usize>) {
        match self {
            Budget::Bytes(b) => (Some(b), None),
            Budget::Builds(n) => (None, Some(n)),
        }
    }
}

/// `50G`, `500M`, `1T`, or `200builds`.
pub fn parse_budget(s: &str) -> Result<Budget, Error> {
    let bad = || Error::RetentionRefused {
        message: format!("'{s}' is not a budget: use <N>M, <N>G, <N>T or <N>builds"),
    };
    if let Some(n) = s.strip_suffix("builds") {
        let n: usize = n.parse().map_err(|_| bad())?;
        return if n == 0 { Err(bad()) } else { Ok(Budget::Builds(n)) };
    }
    let (n, shift) = match s.char_indices().last() {
        Some((i, 'M')) => (&s[..i], 20),
        Some((i, 'G')) => (&s[..i], 30),
        Some((i, 'T')) => (&s[..i], 40),
        _ => return Err(bad()),
    };
    let n: u64 = n.parse().map_err(|_| bad())?;
    match n.checked_mul(1 << shift) {
        Some(b) if b > 0 => Ok(Budget::Bytes(b)),
        _ => Err(bad()),
    }
}

/// Targets keys roots before `before_root` enroll and no root from it on
/// does: the keys a client anchored at `before_root` already refuses. The
/// chain under `meta` is verified hop by hop, as a client walks it.
pub fn retired_targets_keys(meta: &Path, before_root: u64) -> Result<BTreeSet<String>, Error> {
    let refused = |message: String| Error::RetentionRefused { message };
    let mut enrolled: Vec<Vec<String>> = Vec::new();
    let mut trusted: Option<pkg_tuf::Root> = None;
    for n in 1u64.. {
        let path = meta.join(format!("{n}.root.json"));
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(source) => return Err(Error::Io { path, source }),
        };
        let root = pkg_tuf::verify_root(&bytes, trusted.as_ref())
            .map_err(|e| refused(format!("{n}.root.json did not verify: {e}")))?;
        if root.version != n {
            return Err(refused(format!("{n}.root.json declares version {}", root.version)));
        }
        enrolled.push(targets_keys(&root));
        trusted = Some(root);
    }
    let cut = usize::try_from(before_root.saturating_sub(1)).unwrap_or(usize::MAX);
    if before_root < 2 || cut >= enrolled.len() {
        return Err(refused(format!(
            "signed before root {before_root}: the repo has roots 1 to {}, so it must be 2 to {}",
            enrolled.len(),
            enrolled.len()
        )));
    }
    let live: BTreeSet<&String> = enrolled[cut..].iter().flatten().collect();
    let keys: BTreeSet<String> =
        enrolled[..cut].iter().flatten().filter(|k| !live.contains(k)).cloned().collect();
    if keys.is_empty() {
        return Err(refused(format!(
            "every targets key roots before {before_root} enroll is still enrolled from \
             {before_root} on; nothing is signed by a retired key"
        )));
    }
    Ok(keys)
}

fn targets_keys(root: &pkg_tuf::Root) -> Vec<String> {
    let Ok(role) = root.role(pkg_tuf::RoleName::Targets) else {
        return Vec::new();
    };
    role.keyids
        .iter()
        .filter_map(|id| root.keys.get(id))
        .filter(|k| k.keytype == "ed25519")
        .map(|k| k.keyval.public.to_ascii_lowercase())
        .collect()
}

/// The payload shas the current builds of every repo in `others` take as
/// inputs from `repo`. A record names a repo by its topology name, or by its
/// pre-stream short name, the part after the first `-`.
pub fn protected_inputs(repo: &str, others: &[&Path]) -> Result<BTreeSet<String>, Error> {
    let mut names = vec![repo];
    if let Some((_, short)) = repo.split_once('-') {
        names.push(short);
    }
    let mut out = BTreeSet::new();
    for root in others.iter().filter(|r| r.exists()) {
        out.extend(Repo::open(root)?.current_inputs(&names)?);
    }
    Ok(out)
}

/// Entries `RetentionLog::append` keeps, newest last.
pub const RETENTION_LOG_KEEP: usize = 200;

/// The dispatcher's retention timer as configured, and its passes:
/// `retention.json` in the dispatcher's state directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetentionLog {
    #[serde(default)]
    pub timer: RetentionTimer,
    /// Oldest first.
    #[serde(default)]
    pub passes: Vec<RetentionPass>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetentionTimer {
    pub enabled: bool,
    pub dry_run: bool,
    pub interval_secs: u64,
    /// Repo name and its policy, as one line.
    #[serde(default)]
    pub policies: Vec<(String, String)>,
}

/// One repo in one pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RetentionPass {
    pub repo: String,
    /// RFC 3339 UTC.
    pub at: String,
    pub dry_run: bool,
    pub policy: String,
    /// Planned, or with `dry_run` false, evicted.
    pub builds: usize,
    pub evicted_keys: usize,
    /// What the next gc frees for the planned builds.
    pub frees_bytes: u64,
    pub over_budget: usize,
    pub already_evicted: usize,
    /// Reaped, or with `dry_run`, what gc would reap.
    pub gc_blobs: usize,
    pub gc_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RetentionLog {
    /// An absent file is an empty log.
    pub fn read(path: &Path) -> Result<RetentionLog, Error> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| Error::RetentionRefused {
                message: format!("{}: {e}", path.display()),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RetentionLog::default()),
            Err(source) => Err(Error::Io { path: path.to_path_buf(), source }),
        }
    }

    /// The newest pass's time for `repo`, if any.
    pub fn last(&self, repo: &str) -> Option<&RetentionPass> {
        self.passes.iter().rev().find(|p| p.repo == repo)
    }

    /// Replace the timer, add `passes`, keep the newest entries, and write
    /// the file through a rename.
    pub fn record(path: &Path, timer: RetentionTimer, passes: Vec<RetentionPass>) -> Result<(), Error> {
        let mut log = RetentionLog::read(path).unwrap_or_default();
        log.timer = timer;
        log.passes.extend(passes);
        let drop = log.passes.len().saturating_sub(RETENTION_LOG_KEEP);
        log.passes.drain(..drop);
        let bytes = serde_json::to_vec_pretty(&log).map_err(|e| Error::RetentionRefused {
            message: format!("{}: {e}", path.display()),
        })?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, bytes).map_err(|source| Error::Io { path: tmp.clone(), source })?;
        std::fs::rename(&tmp, path).map_err(|source| Error::Io { path: path.to_path_buf(), source })
    }
}

#[cfg(test)]
mod tests {
    use super::buildroot_generation;

    #[test]
    fn buildroot_generation_reads_only_buildroot_rounds() {
        assert_eq!(buildroot_generation("Buildroot-4.5"), Some(4));
        assert_eq!(buildroot_generation("Buildroot-12.1"), Some(12));
        assert_eq!(buildroot_generation("Sandcastle-Base"), None);
        assert_eq!(buildroot_generation("Buildroot-4"), None);
        assert_eq!(buildroot_generation("Buildroot-x.1"), None);
    }
}
