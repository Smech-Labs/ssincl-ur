//! One record and one snapshot per committed transaction. See
//! docs/design/history.md.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lock::StoreLock;
use crate::transaction::fsync_dir;
use crate::{Error, PackageId, Roots};

pub const SCHEMA: u32 = 1;
pub(crate) const HISTORY_DIR: &str = "history";
const RECORD_SUFFIX: &str = ".toml";
const SNAPSHOT_SUFFIX: &str = ".snap.toml";

/// Who and what a transaction is; written into its record verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnContext {
    pub kind: String,
    /// Unix seconds, recorded as UTC.
    pub time: i64,
    pub command: Option<String>,
    pub user: Option<String>,
    pub sudo_user: Option<String>,
    pub rollback_to: Option<u64>,
    pub pins_file: Option<String>,
    pub pinned: Vec<String>,
}

impl TxnContext {
    /// Timed by `SOURCE_DATE_EPOCH` when set, the wall clock otherwise.
    pub fn new(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            time: sbom_core::source_date_epoch().unwrap_or_else(now),
            command: None,
            user: None,
            sudo_user: None,
            rollback_to: None,
            pins_file: None,
            pinned: Vec::new(),
        }
    }
}

impl Default for TxnContext {
    fn default() -> Self {
        Self::new("apply")
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Root changes a transaction applies to the roots it re-read under the lock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootsEdit {
    pub add_packages: Vec<String>,
    pub remove_packages: Vec<String>,
    pub add_sets: Vec<String>,
    pub remove_sets: Vec<String>,
    /// Set the roots outright before the adds and removes; a rollback.
    pub replace: Option<Roots>,
}

impl RootsEdit {
    pub fn is_empty(&self) -> bool {
        self.replace.is_none()
            && self.add_packages.is_empty()
            && self.remove_packages.is_empty()
            && self.add_sets.is_empty()
            && self.remove_sets.is_empty()
    }

    pub fn apply(&self, roots: &mut Roots) {
        if let Some(r) = &self.replace {
            *roots = r.clone();
        }
        for p in &self.remove_packages {
            roots.remove_package(p);
        }
        for s in &self.remove_sets {
            roots.remove_set(s);
        }
        for p in &self.add_packages {
            roots.add_package(p.clone());
        }
        for s in &self.add_sets {
            roots.add_set(s.clone());
        }
    }
}

/// One side of a change: which build, by label and by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Build {
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl Build {
    fn of(m: &Manifest, id: &PackageId) -> Self {
        Self {
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            sha256: m.payload.sha256.clone(),
            variant: id.variant.clone(),
        }
    }

    pub fn label(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Install,
    Remove,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub action: Action,
    pub name: String,
    pub subpkg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Build>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Build>,
}

impl Change {
    fn id_of(&self, b: &Build) -> PackageId {
        PackageId {
            name: self.name.clone(),
            subpkg: self.subpkg.clone(),
            variant: b.variant.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootsDelta {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_sets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_sets: Vec<String>,
}

impl RootsDelta {
    fn between(before: &Roots, after: &Roots) -> Self {
        let diff = |a: Vec<&str>, b: &dyn Fn(&str) -> bool| {
            a.into_iter().filter(|x| !b(x)).map(str::to_string).collect()
        };
        Self {
            added: diff(after.packages().collect(), &|p| before.contains_package(p)),
            removed: diff(before.packages().collect(), &|p| after.contains_package(p)),
            added_sets: diff(after.sets().collect(), &|s| before.contains_set(s)),
            removed_sets: diff(before.sets().collect(), &|s| after.contains_set(s)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.added_sets.is_empty()
            && self.removed_sets.is_empty()
    }

    fn undo(&self, roots: &mut Roots) {
        for p in &self.added {
            roots.remove_package(p);
        }
        for s in &self.added_sets {
            roots.remove_set(s);
        }
        for p in &self.removed {
            roots.add_package(p.clone());
        }
        for s in &self.removed_sets {
            roots.add_set(s.clone());
        }
    }
}

// Not deny_unknown_fields: a later pkg adds fields (the repo generation)
// without a schema bump, and an older pkg must still read the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    pub seq: u64,
    pub time: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_to: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned: Vec<String>,
    pub state_before: String,
    pub state_after: String,
    #[serde(default, rename = "change", skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<Change>,
    #[serde(default)]
    pub roots: RootsDelta,
}

impl Record {
    /// "3 installed, 12 replaced, 1 removed, 1 root added, 2 pinned", zero
    /// counts left out: the one wording the log and `pkg history` share.
    pub fn summary(&self) -> String {
        let count = |a: Action| self.changes.iter().filter(|c| c.action == a).count();
        let mut parts: Vec<String> = Vec::new();
        for (n, what) in [
            (count(Action::Install), "installed"),
            (count(Action::Replace), "replaced"),
            (count(Action::Remove), "removed"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        }
        let roots = |n: usize, what: &str| match n {
            0 => None,
            1 => Some(format!("1 root {what}")),
            n => Some(format!("{n} roots {what}")),
        };
        let r = &self.roots;
        parts.extend(roots(r.added.len() + r.added_sets.len(), "added"));
        parts.extend(roots(r.removed.len() + r.removed_sets.len(), "removed"));
        if !self.pinned.is_empty() {
            parts.push(format!("{} pinned", self.pinned.len()));
        }
        parts.join(", ")
    }

    /// Who ran it: the sudo caller when there was one.
    pub fn who(&self) -> Option<&str> {
        self.sudo_user.as_deref().or(self.user.as_deref())
    }
}

/// One installed subpackage in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub subpkg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub sha256: String,
}

impl Entry {
    fn of(id: &PackageId, b: &Build) -> Self {
        Self {
            name: id.name.clone(),
            subpkg: id.subpkg.clone(),
            variant: id.variant.clone(),
            version: b.version.clone(),
            release: b.release,
            arch: b.arch.clone(),
            sha256: b.sha256.clone(),
        }
    }

    pub fn id(&self) -> PackageId {
        PackageId {
            name: self.name.clone(),
            subpkg: self.subpkg.clone(),
            variant: self.variant.clone(),
        }
    }

    fn canonical_line(&self) -> String {
        format!(
            "{} {} {} {}-{} {} {}",
            self.name,
            self.subpkg,
            self.variant.as_deref().unwrap_or("-"),
            self.version,
            self.release,
            self.arch,
            self.sha256
        )
    }
}

/// The installed set and roots right after a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub seq: u64,
    pub state: String,
    #[serde(default)]
    pub roots: Roots,
    #[serde(default)]
    pub installed: Vec<Entry>,
}

type EntryMap = BTreeMap<PackageId, Entry>;

impl Snapshot {
    fn from_map(seq: u64, map: EntryMap, roots: Roots) -> Self {
        let installed: Vec<Entry> = map.into_values().collect();
        Self {
            schema: SCHEMA,
            seq,
            state: digest(&installed),
            roots,
            installed,
        }
    }

    fn into_map(self) -> EntryMap {
        self.installed.into_iter().map(|e| (e.id(), e)).collect()
    }
}

/// The installed set's digest, as records and snapshots carry it.
pub fn state_digest<'a>(installed: impl IntoIterator<Item = &'a Manifest>) -> String {
    let map: EntryMap = installed
        .into_iter()
        .map(|m| {
            let id = PackageId::from_manifest(m);
            let e = Entry::of(&id, &Build::of(m, &id));
            (id, e)
        })
        .collect();
    digest(map.values())
}

// `entries` sorted by id: the lines joined with `\n`.
fn digest<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> String {
    let mut hasher = Sha256::new();
    for (i, e) in entries.into_iter().enumerate() {
        if i > 0 {
            hasher.update(b"\n");
        }
        hasher.update(e.canonical_line().as_bytes());
    }
    format!("sha256:{:x}", hasher.finalize())
}

/// The record and snapshot a commit would write, or `None` when it changes
/// neither the installed set nor the roots.
pub(crate) fn build(
    seq: u64,
    ctx: &TxnContext,
    before: &BTreeMap<PackageId, Manifest>,
    adds: &BTreeMap<PackageId, Manifest>,
    removes: &BTreeSet<PackageId>,
    roots_before: &Roots,
    roots_after: &Roots,
) -> Option<(Record, Snapshot)> {
    let roots = RootsDelta::between(roots_before, roots_after);
    let mut changes = Vec::new();
    let ids: BTreeSet<&PackageId> = removes.iter().chain(adds.keys()).collect();
    for id in ids {
        let from = before.get(id).map(|m| Build::of(m, id));
        let to = adds.get(id).map(|m| Build::of(m, id));
        let action = match (&from, &to) {
            // The same build again: rewritten, not changed.
            (Some(f), Some(t)) if f == t => continue,
            (Some(_), Some(_)) => Action::Replace,
            (None, Some(_)) => Action::Install,
            (Some(_), None) => Action::Remove,
            (None, None) => continue,
        };
        changes.push(Change {
            action,
            name: id.name.clone(),
            subpkg: id.subpkg.clone(),
            from,
            to,
        });
    }
    if changes.is_empty() && roots.is_empty() {
        return None;
    }

    let mut after: EntryMap = before
        .iter()
        .map(|(id, m)| (id.clone(), Entry::of(id, &Build::of(m, id))))
        .collect();
    let state_before = digest(after.values());
    for id in removes {
        after.remove(id);
    }
    for (id, m) in adds {
        after.insert(id.clone(), Entry::of(id, &Build::of(m, id)));
    }
    let snapshot = Snapshot::from_map(seq, after, roots_after.clone());
    let record = Record {
        schema: SCHEMA,
        seq,
        time: sbom_core::rfc3339(ctx.time),
        kind: ctx.kind.clone(),
        command: ctx.command.clone(),
        user: ctx.user.clone(),
        sudo_user: ctx.sudo_user.clone(),
        rollback_to: ctx.rollback_to,
        pins_file: ctx.pins_file.clone(),
        pinned: ctx.pinned.clone(),
        state_before,
        state_after: snapshot.state.clone(),
        changes,
        roots,
    };
    Some((record, snapshot))
}

pub(crate) fn record_file(seq: u64) -> String {
    format!("{seq:08}{RECORD_SUFFIX}")
}

pub(crate) fn snapshot_file(seq: u64) -> String {
    format!("{seq:08}{SNAPSHOT_SUFFIX}")
}

pub(crate) fn write_staged(dir: &Path, record: &Record, snap: &Snapshot) -> Result<(), Error> {
    let write = |name: String, text: Result<String, toml::ser::Error>| {
        let path = dir.join(name);
        let text = text.map_err(|e| Error::invalid_data(&path, e.to_string()))?;
        repo_layout::atomic_write(&path, text.as_bytes()).map_err(|e| Error::io(&path, e))
    };
    fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    write(record_file(record.seq), toml::to_string(record))?;
    write(snapshot_file(snap.seq), toml::to_string(snap))
}

// Move a settled transaction's staged record and snapshot into history/.
// Idempotent: recovery replays it after a crash part way through.
pub(crate) fn settle(staged: &Path, root: &Path) -> Result<(), Error> {
    crate::transaction::maybe_fail_at("settle")?;
    let entries = match fs::read_dir(staged) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io(staged, e)),
    };
    let dest = root.join(HISTORY_DIR);
    fs::create_dir_all(&dest).map_err(|e| Error::io(&dest, e))?;
    let mut moved = false;
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(staged, e))?;
        let to = dest.join(entry.file_name());
        fs::rename(entry.path(), &to).map_err(|e| Error::io(&to, e))?;
        moved = true;
    }
    if moved {
        fsync_dir(&dest)?;
        fsync_dir(root)?;
    }
    Ok(())
}

enum FileKind {
    Record,
    Snapshot,
}

fn classify_name(name: &str) -> Option<(u64, FileKind)> {
    let (digits, kind) = if let Some(d) = name.strip_suffix(SNAPSHOT_SUFFIX) {
        (d, FileKind::Snapshot)
    } else {
        (name.strip_suffix(RECORD_SUFFIX)?, FileKind::Record)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, kind))
}

struct Listing {
    records: BTreeMap<u64, PathBuf>,
    snapshots: BTreeMap<u64, PathBuf>,
}

fn list_dirs<'a>(dirs: impl IntoIterator<Item = &'a Path>) -> Result<Listing, Error> {
    let mut out = Listing {
        records: BTreeMap::new(),
        snapshots: BTreeMap::new(),
    };
    for dir in dirs {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::io(dir, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| Error::io(dir, e))?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            match classify_name(&name) {
                Some((seq, FileKind::Record)) => out.records.insert(seq, entry.path()),
                Some((seq, FileKind::Snapshot)) => out.snapshots.insert(seq, entry.path()),
                None => None,
            };
        }
    }
    Ok(out)
}

// history/ is listed last: a file settle moves out of a staged dir after
// that dir was listed is then found there.
fn list_sources(history: &Path, staged: &[PathBuf]) -> Result<Listing, Error> {
    list_dirs(staged.iter().map(PathBuf::as_path).chain([history]))
}

/// Records newer than `after`, oldest first, reading only those files.
pub(crate) fn records_since(
    history: &Path,
    staged: &[PathBuf],
    after: u64,
) -> Result<Vec<Record>, Error> {
    let l = list_sources(history, staged)?;
    let mut out = Vec::new();
    for path in l.records.range(after + 1..).map(|(_, p)| p) {
        out.extend(read_listed::<Record>(path, history)?);
    }
    Ok(out)
}

/// The number the next committed transaction records under.
pub(crate) fn next_seq(root: &Path) -> Result<u64, Error> {
    let l = list_dirs([root.join(HISTORY_DIR).as_path()])?;
    let newest = l.records.iter().chain(l.snapshots.iter()).max_by_key(|(n, _)| **n);
    match newest {
        None => Ok(1),
        Some((n, path)) => n
            .checked_add(1)
            .ok_or_else(|| Error::invalid_data(path, "no sequence number follows this one")),
    }
}

// A reader takes no lock, so a listed file can be gone by the time it is
// read: settle moved it from a staged dir into history/ under the same
// name, or prune deleted it from history/. `None` is the pruned case.
fn read_listed<T: serde::de::DeserializeOwned>(
    path: &Path,
    history: &Path,
) -> Result<Option<T>, Error> {
    let read = |p: &Path| match fs::read(p) {
        Ok(bytes) => parse_versioned(p, &bytes).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(p, e)),
    };
    match read(path)? {
        None if path.parent() != Some(history) => {
            read(&history.join(path.file_name().expect("a listed file has a name")))
        }
        found => Ok(found),
    }
}

#[derive(Deserialize)]
struct SchemaOnly {
    schema: u32,
}

// Additive fields do not bump the schema, so a newer one means this pkg
// would misread the rest; say so rather than report a broken chain.
fn parse_versioned<T: serde::de::DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T, Error> {
    let head: SchemaOnly = parse_toml(path, bytes)?;
    if head.schema > SCHEMA {
        return Err(Error::invalid_data(
            path,
            format!(
                "schema {} is newer than this pkg ({SCHEMA})",
                head.schema
            ),
        ));
    }
    parse_toml(path, bytes)
}

pub(crate) fn parse_toml<T: serde::de::DeserializeOwned>(
    path: &Path,
    bytes: &[u8],
) -> Result<T, Error> {
    let text = std::str::from_utf8(bytes).map_err(|e| Error::invalid_data(path, e.to_string()))?;
    toml::from_str(text).map_err(|e| Error::invalid_data(path, e.to_string()))
}

/// The committed transactions this store remembers.
pub struct History {
    history: PathBuf,
    records: BTreeMap<u64, Record>,
    snapshots: BTreeMap<u64, PathBuf>,
}

impl History {
    pub(crate) fn load(history: &Path, staged: &[PathBuf]) -> Result<Self, Error> {
        let l = list_sources(history, staged)?;
        let mut records = BTreeMap::new();
        for (seq, path) in l.records {
            let Some(r) = read_listed::<Record>(&path, history)? else {
                continue;
            };
            if r.seq != seq {
                return Err(Error::invalid_data(&path, format!("record says seq {}", r.seq)));
            }
            records.insert(seq, r);
        }
        Ok(Self {
            history: history.to_path_buf(),
            records,
            snapshots: l.snapshots,
        })
    }

    /// Newest first.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records.values().rev()
    }

    pub fn record(&self, seq: u64) -> Option<&Record> {
        self.records.get(&seq)
    }

    pub fn newest(&self) -> Option<&Record> {
        self.records.values().next_back()
    }

    pub fn has_snapshot(&self, seq: u64) -> bool {
        self.snapshots.contains_key(&seq)
    }

    pub fn snapshot(&self, seq: u64) -> Result<Option<Snapshot>, Error> {
        let Some(path) = self.snapshots.get(&seq) else {
            return Ok(None);
        };
        let Some(s) = read_listed::<Snapshot>(path, &self.history)? else {
            return Ok(None);
        };
        let mut by_id: Vec<&Entry> = s.installed.iter().collect();
        by_id.sort_by_cached_key(|e| e.id());
        if s.seq != seq || s.state != digest(by_id) {
            return Err(Error::invalid_data(path, "snapshot does not match its own digest"));
        }
        Ok(Some(s))
    }

    /// Records whose `state_before` is not the previous record's
    /// `state_after`: something changed the store without recording it.
    pub fn breaks(&self) -> Vec<u64> {
        self.records
            .iter()
            .zip(self.records.iter().skip(1))
            .filter(|((a, ra), (b, rb))| **b == **a + 1 && ra.state_after != rb.state_before)
            .map(|(_, (b, _))| *b)
            .collect()
    }

    /// The installed set and roots right after `seq`. Its own snapshot when
    /// retained; otherwise the nearest later snapshot with each intervening
    /// record undone, digest-checked at every step.
    pub fn state_after(&self, seq: u64) -> Result<Snapshot, Error> {
        let unreachable = |why: String| Error::HistoryUnreachable { seq, reason: why };
        let (&oldest, &newest) = match (self.records.keys().next(), self.records.keys().next_back())
        {
            (Some(o), Some(n)) => (o, n),
            _ => return Err(unreachable("no transaction is recorded".into())),
        };
        if seq > newest {
            return Err(unreachable(format!("the newest record is #{newest}")));
        }
        if seq + 1 < oldest {
            return Err(unreachable(format!(
                "the oldest record is #{oldest}; history before it was pruned"
            )));
        }
        let Some((&from, _)) = self.snapshots.range(seq..).next() else {
            return Err(unreachable("no snapshot at or after it is retained".into()));
        };
        let Some(snap) = self.snapshot(from)? else {
            return Err(unreachable(format!("snapshot #{from} was pruned while reading")));
        };
        if self
            .records
            .get(&from)
            .is_some_and(|r| r.state_after != snap.state)
        {
            return Err(unreachable(format!(
                "snapshot #{from} disagrees with its record"
            )));
        }
        let mut roots = snap.roots.clone();
        let mut map = snap.into_map();
        for k in (seq + 1..=from).rev() {
            let Some(r) = self.records.get(&k) else {
                return Err(unreachable(format!("record #{k} is missing")));
            };
            if digest(map.values()) != r.state_after {
                return Err(unreachable(format!(
                    "record #{k} does not follow from the state after it"
                )));
            }
            undo(r, &mut map);
            r.roots.undo(&mut roots);
            if digest(map.values()) != r.state_before {
                return Err(unreachable(format!("undoing #{k} does not reach its state_before")));
            }
        }
        if self
            .records
            .get(&seq)
            .is_some_and(|r| r.state_after != digest(map.values()))
        {
            return Err(unreachable(format!(
                "the store changed outside pkg between #{seq} and #{}",
                seq + 1
            )));
        }
        Ok(Snapshot::from_map(seq, map, roots))
    }

    /// The state right before `seq`: what undoing it lands on.
    pub fn state_before(&self, seq: u64) -> Result<Snapshot, Error> {
        if seq == 0 || !self.records.contains_key(&seq) {
            return Err(Error::HistoryUnreachable {
                seq,
                reason: "no such record".into(),
            });
        }
        self.state_after(seq - 1)
    }
}

fn undo(r: &Record, map: &mut EntryMap) {
    for c in &r.changes {
        if let Some(to) = &c.to {
            map.remove(&c.id_of(to));
        }
    }
    for c in &r.changes {
        if let Some(from) = &c.from {
            let id = c.id_of(from);
            map.insert(id.clone(), Entry::of(&id, from));
        }
    }
}

/// How much history to keep. Both are clamped to at least one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub keep_records: usize,
    pub keep_snapshots: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            keep_records: 1000,
            keep_snapshots: 50,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub records_removed: usize,
    pub snapshots_removed: usize,
}

pub(crate) fn prune(root: &Path, lock: &Path, keep: Retention) -> Result<PruneReport, Error> {
    let _lock = StoreLock::acquire(lock)?;
    let dir = root.join(HISTORY_DIR);
    let l = list_dirs([dir.as_path()])?;
    let drop_oldest = |m: &BTreeMap<u64, PathBuf>, keep: usize| -> Result<usize, Error> {
        let excess = m.len().saturating_sub(keep.max(1));
        for path in m.values().take(excess) {
            fs::remove_file(path).map_err(|e| Error::io(path, e))?;
        }
        Ok(excess)
    };
    let report = PruneReport {
        snapshots_removed: drop_oldest(&l.snapshots, keep.keep_snapshots)?,
        records_removed: drop_oldest(&l.records, keep.keep_records)?,
    };
    if report.records_removed + report.snapshots_removed > 0 {
        fsync_dir(&dir)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_round_trip_and_reject_strays() {
        assert_eq!(record_file(48), "00000048.toml");
        assert_eq!(snapshot_file(48), "00000048.snap.toml");
        assert!(matches!(classify_name("00000048.toml"), Some((48, FileKind::Record))));
        assert!(matches!(
            classify_name("00000048.snap.toml"),
            Some((48, FileKind::Snapshot))
        ));
        for stray in [
            "x.toml",
            ".toml",
            "48.tmp",
            "-1.toml",
            "+1.toml",
            "+1.snap.toml",
            "4 8.toml",
            ".snap.toml",
        ] {
            assert!(classify_name(stray).is_none(), "{stray}");
        }
    }

    // Records on disk carry these digests: the bytes hashed must not move.
    #[test]
    fn digest_is_the_sha256_of_the_joined_lines() {
        let e = |name: &str| Entry {
            name: name.into(),
            subpkg: "bin".into(),
            variant: None,
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            sha256: "ab".into(),
        };
        let entries = [e("a"), e("b")];
        let joined = "a bin - 1-1 x86_64 ab\nb bin - 1-1 x86_64 ab";
        assert_eq!(
            digest(&entries),
            format!("sha256:{:x}", Sha256::digest(joined.as_bytes()))
        );
        assert_eq!(
            digest([]),
            format!("sha256:{:x}", Sha256::digest(b""))
        );
    }

    #[test]
    fn next_seq_refuses_to_wrap() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(HISTORY_DIR);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("00000007.snap.toml"), "").unwrap();
        assert_eq!(next_seq(tmp.path()).unwrap(), 8, "a snapshot counts too");
        fs::write(dir.join(format!("{}.toml", u64::MAX)), "").unwrap();
        let err = next_seq(tmp.path()).expect_err("u64::MAX has no successor");
        assert!(format!("{err}").contains(&u64::MAX.to_string()), "{err}");
    }

    #[test]
    fn roots_delta_is_exact_and_undoes() {
        let mut before = Roots::default();
        before.add_package("vim");
        before.add_set("console");
        let mut after = before.clone();
        after.add_package("htop");
        after.remove_set("console");
        after.add_set("desktop");
        let d = RootsDelta::between(&before, &after);
        assert_eq!(d.added, ["htop"]);
        assert!(d.removed.is_empty());
        assert_eq!(d.added_sets, ["desktop"]);
        assert_eq!(d.removed_sets, ["console"]);
        let mut back = after.clone();
        d.undo(&mut back);
        assert_eq!(back, before);
    }

    #[test]
    fn roots_edit_replaces_then_edits() {
        let mut r = Roots::default();
        r.add_package("old");
        let mut replace = Roots::default();
        replace.add_package("a");
        let edit = RootsEdit {
            replace: Some(replace),
            add_packages: vec!["b".into()],
            remove_packages: vec!["a".into()],
            add_sets: vec!["s".into()],
            remove_sets: vec![],
        };
        assert!(!edit.is_empty());
        edit.apply(&mut r);
        assert_eq!(r.packages().collect::<Vec<_>>(), ["b"]);
        assert_eq!(r.sets().collect::<Vec<_>>(), ["s"]);
        assert!(RootsEdit::default().is_empty());
        let one = |f: fn(&mut RootsEdit)| {
            let mut e = RootsEdit::default();
            f(&mut e);
            e
        };
        for edit in [
            one(|e| e.replace = Some(Roots::default())),
            one(|e| e.add_packages.push("p".into())),
            one(|e| e.remove_packages.push("p".into())),
            one(|e| e.add_sets.push("s".into())),
            one(|e| e.remove_sets.push("s".into())),
        ] {
            assert!(!edit.is_empty(), "{edit:?}");
        }
    }

    #[test]
    fn a_build_is_labelled_version_dash_release() {
        let b = Build {
            version: "2.25".into(),
            release: 9,
            arch: "x86_64".into(),
            sha256: "ab".into(),
            variant: None,
        };
        assert_eq!(b.label(), "2.25-9");
    }

    fn record(actions: &[Action], roots: RootsDelta, pinned: &[&str]) -> Record {
        let b = Build {
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
            sha256: "ab".into(),
            variant: None,
        };
        Record {
            schema: SCHEMA,
            seq: 1,
            time: String::new(),
            kind: "apply".into(),
            command: None,
            user: None,
            sudo_user: None,
            rollback_to: None,
            pins_file: None,
            pinned: pinned.iter().map(|p| p.to_string()).collect(),
            state_before: String::new(),
            state_after: String::new(),
            changes: actions
                .iter()
                .map(|&action| Change {
                    action,
                    name: "n".into(),
                    subpkg: "bin".into(),
                    from: Some(b.clone()),
                    to: Some(b.clone()),
                })
                .collect(),
            roots,
        }
    }

    #[test]
    fn a_summary_counts_each_kind_and_leaves_zeroes_out() {
        let roots = RootsDelta {
            added: vec!["a".into()],
            removed: vec!["b".into(), "c".into()],
            added_sets: vec!["s".into()],
            removed_sets: vec!["t".into()],
        };
        let r = record(&[Action::Replace, Action::Install, Action::Replace], roots, &["x", "y"]);
        assert_eq!(
            r.summary(),
            "1 installed, 2 replaced, 2 roots added, 3 roots removed, 2 pinned"
        );
        let one = RootsDelta {
            removed_sets: vec!["t".into()],
            ..Default::default()
        };
        assert_eq!(record(&[Action::Remove], one, &[]).summary(), "1 removed, 1 root removed");
        assert_eq!(record(&[], RootsDelta::default(), &[]).summary(), "");
    }

    #[test]
    fn who_is_the_sudo_caller_when_there_was_one() {
        let mut r = record(&[], RootsDelta::default(), &[]);
        assert_eq!(r.who(), None);
        r.user = Some("root".into());
        assert_eq!(r.who(), Some("root"));
        r.sudo_user = Some("sofar".into());
        assert_eq!(r.who(), Some("sofar"));
    }

    #[test]
    fn settle_skips_only_an_absent_staged_dir() {
        let tmp = tempfile::tempdir().unwrap();
        settle(&tmp.path().join("gone"), tmp.path()).expect("nothing staged");
        assert!(!tmp.path().join(HISTORY_DIR).exists());
        let staged = tmp.path().join("staged");
        fs::write(&staged, "").unwrap();
        let err = settle(&staged, tmp.path()).expect_err("ENOTDIR is not an absent dir");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn read_listed_follows_a_settled_file_and_surfaces_other_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let history = tmp.path().join(HISTORY_DIR);
        let staged = tmp.path().join("staged");
        fs::create_dir(&history).unwrap();
        fs::create_dir(&staged).unwrap();
        fs::write(history.join("00000001.toml"), "schema = 1\n").unwrap();
        let moved = read_listed::<SchemaOnly>(&staged.join("00000001.toml"), &history).unwrap();
        assert_eq!(moved.map(|s| s.schema), Some(1), "settle moved it after the listing");
        let pruned = read_listed::<SchemaOnly>(&history.join("00000002.toml"), &history).unwrap();
        assert!(pruned.is_none());
        let dir = history.join("00000003.toml");
        fs::create_dir(&dir).unwrap();
        let err = read_listed::<SchemaOnly>(&dir, &history)
            .err()
            .expect("EISDIR is not a pruned file");
        assert!(matches!(err, Error::Io { .. }), "{err:?}");
    }

    #[test]
    fn context_honours_source_date_epoch_shape() {
        let c = TxnContext::new("install");
        assert_eq!(c.kind, "install");
        assert_eq!(TxnContext::default().kind, "apply");
        assert!(c.time > 0);
        assert!(now() > 1_700_000_000, "{}", now());
    }
}
