//! A parsed index, kept on disk so the next command does not re-parse it.
//!
//! After the head-only parse, building a chain index is still the whole cost
//! of a command: 0.46s of `pkg install --dry-run`'s 0.59s against Common+Base,
//! and it is paid again on every invocation for a manifest set that changes
//! only when a repo rolls. This stores the decoded result under
//! `~/.cache/pkg/index`, addressed by a key that identifies the exact input.
//!
//! **Two keys, and the distinction is the point.** The *lineage* key names
//! the slot: one per repo per facet, so a rolled repo overwrites its entry
//! instead of leaving a 21 MiB orphan behind every publish. The *exact* key
//! rides inside the entry and says what it was built from.
//!
//! Equal exact keys mean the whole entry is still the answer. Different ones
//! do not mean start over: each manifest carries a reuse token, so a build
//! whose input moved keeps every manifest whose token did not and parses only
//! the rest. Publishing one package into a 19,000-manifest repo costs one
//! parse.
//!
//! **The exact key is the safety argument.** It has to change whenever any
//! byte of any input manifest would change. Two kinds of input, two
//! derivations, both exact:
//!
//! - a published local repo keys on its own metadata: the pointer file the
//!   loader resolved through plus `targets.json`, which the publisher
//!   re-rolls on every publish and which enumerates the current set with a
//!   hash per manifest. This has to be answerable WITHOUT walking `pkgs/`,
//!   because that walk is the expensive half once the parse is cached -- so
//!   a repo with no `targets.json` is simply never cached rather than keyed
//!   on something weaker;
//! - a remote current set keys on the signed `targets.json` entries: the key
//!   and sha256 of every pkg-meta the pointer names. That is a content
//!   identity of the whole set, straight out of verified metadata.
//!
//! Neither is a trust boundary. A local hit re-derives what parsing the same
//! bytes would have produced; a remote hit is bounded by metadata the TUF
//! chain already verified this run, and the manifests it describes were
//! themselves hash-checked before they were ever encoded. The body digest is
//! unkeyed, so all of this assumes the cache is owned by the user running
//! pkg, which is why root never takes its cache dir from the environment
//! (`cache::base`).
//!
//! The local key does trust a published repo to move its metadata when its
//! content moves -- which is what `docs/design/repo.md` states, a pkg-meta
//! being immutable once published and every roll rewriting the pointer. A
//! tree somebody edits in place has no `targets.json` to key on and is
//! re-walked every time, which is the right answer for it.

use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use sha2::{Digest, Sha256};

use super::{cache, index_codec, repo::Facet, verbose};

/// Manifest count below which an index is not worth caching. The cache
/// exists because parsing tens of thousands of manifests dominates a
/// command; for a handful the round trip through it costs about what the
/// parse does, and a dev fixture rebuilt in a loop should not accumulate
/// entries.
///
/// It also keeps the layering visible on the remote path. An index entry is
/// keyed on the signed pointer and holds manifests that were hash-verified
/// when they were encoded, so a hit does not consult the target cache at all
/// -- a tampered target-cache entry is bypassed rather than detected. That is
/// correct (nothing unverified reaches the index either way) but it is only
/// true above this threshold, which is where the target cache's own
/// self-repair keeps being the thing that runs.
pub const MIN_MANIFESTS: usize = 256;

/// How long an entry survives without being used. Longer than the target
/// cache's: an index entry is expensive to rebuild and there are only a
/// handful of them (one per repo per pointer state), so the cost of expiring
/// a live one is worse and the cost of keeping a dead one is smaller.
const TTL: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 3600);

/// How often the sweep may walk the directory.
const PRUNE_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

pub fn dir() -> PathBuf {
    cache::base().join("index")
}

/// A rolling sha256 over whatever describes an input set. Used for both keys;
/// see the module docs for the difference between them.
#[derive(Clone)]
pub struct Key(Sha256);

impl Key {
    /// `what` distinguishes derivations so two kinds of key can never
    /// collide, and the facet and codec version are folded in so a build that
    /// retains different fields cannot read another's entry.
    pub fn new(what: &str, facet: Facet) -> Self {
        let mut h = Sha256::new();
        h.update(b"pkg-index-key\0");
        h.update(index_codec::VERSION.to_le_bytes());
        h.update(format!("{facet:?}\0").as_bytes());
        h.update(what.as_bytes());
        h.update(b"\0");
        Self(h)
    }

    pub fn push(&mut self, part: &[u8]) {
        // Length-prefixed so ("ab","c") and ("a","bc") are different keys.
        self.0.update((part.len() as u64).to_le_bytes());
        self.0.update(part);
    }

    pub fn hex(self) -> String {
        hex::encode(self.0.finalize())
    }
}

/// What a caller hands to [`load`]: which slot to look in, and what the
/// current input is, so the entry can report a full hit, a partial one, or
/// nothing.
pub struct Lookup {
    pub lineage: Key,
    pub exact: String,
}

/// What was in the slot, if anything readable was.
pub enum Hit {
    /// The exact key matched: this is the index, whole, less the target
    /// keys the build that wrote it could not read.
    Whole(Vec<Manifest>, Vec<String>),
    /// The input moved. These manifests are still good, by reuse token;
    /// whatever the caller wants that is not in here has to be parsed.
    Reusable(std::collections::HashMap<String, Manifest>),
}

pub fn load(lookup: &Lookup, label: &str) -> Option<Hit> {
    let path = path_for(&lookup.lineage);
    let t = std::time::Instant::now();
    let bytes = std::fs::read(&path).ok()?;
    let Some(entry) = index_codec::decode(&bytes) else {
        // Written by an older codec, or damaged by something outside the
        // rename. Not readable, and not worth leaving for the sweep.
        let _ = std::fs::remove_file(&path);
        return None;
    };
    touch(&path);
    let n = entry.manifests.len();
    let size = super::units::bytes(bytes.len() as u64);
    let took = t.elapsed().as_secs_f64();
    if entry.exact == lookup.exact {
        verbose::log(
            2,
            format!("index cache {label}: hit, {n} manifest(s) from {size} in {took:.3}s"),
        );
        // The build that wrote this could not read these, and the exact key
        // says the input has not moved since, so it still cannot. Saying so
        // again is the whole reason they are in the entry: a cache that
        // dropped them would turn a broken manifest into one nobody mentions.
        for key in &entry.skipped {
            eprintln!(
                "warning: skipping unreadable manifest {key} (recorded when this index was built)"
            );
        }
        return Some(Hit::Whole(entry.manifests, entry.skipped));
    }
    verbose::log(
        2,
        format!("index cache {label}: input moved, {n} manifest(s) offered for reuse from {size} in {took:.3}s"),
    );
    Some(Hit::Reusable(
        entry.tokens.into_iter().zip(entry.manifests).collect(),
    ))
}

fn path_for(lineage: &Key) -> PathBuf {
    dir().join(format!("{}.idx", lineage.clone().hex()))
}

/// Best-effort: a cache that cannot be written is not an error, it is a
/// slower run.
pub fn store<M: std::borrow::Borrow<Manifest>>(
    lookup: &Lookup,
    tokens: &[String],
    skipped: &[String],
    manifests: &[M],
    label: &str,
) {
    let dir = dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = path_for(&lookup.lineage);
    let t = std::time::Instant::now();
    let bytes = index_codec::encode(&lookup.exact, tokens, skipped, manifests);
    let encoded = t.elapsed();
    let t = std::time::Instant::now();
    if write_atomic(&path, &bytes).is_ok() {
        verbose::log(
            2,
            format!(
                "index cache {label}: stored {} manifest(s), {} (encode {:.3}s, write {:.3}s)",
                manifests.len(),
                super::units::bytes(bytes.len() as u64),
                encoded.as_secs_f64(),
                t.elapsed().as_secs_f64(),
            ),
        );
    }
    prune_if_due(&dir);
}

/// Write and rename, deliberately WITHOUT the fsync `repo_layout::atomic_write`
/// does. The rename is what readers need -- nobody ever sees a partial file --
/// and durability across a crash is worth nothing for a derived cache: the
/// entry would simply be rebuilt. fsyncing 22 MiB cost more than the whole
/// index build it was saving (1.87s cold against 0.59s uncached).
///
/// The tmp name carries the pid so two concurrent runs racing to populate the
/// same entry each write their own and the later rename wins, rather than one
/// truncating the other's file mid-write.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let result = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn touch(path: &Path) {
    let now = std::time::SystemTime::now();
    if let Ok(m) = path.metadata().and_then(|m| m.modified()) {
        if now.duration_since(m).unwrap_or_default() < TTL / 2 {
            return;
        }
    }
    if let Ok(f) = std::fs::File::options().write(true).open(path) {
        let _ = f.set_times(std::fs::FileTimes::new().set_modified(now));
    }
}

/// Drop entries untouched for longer than [`TTL`], at most once per
/// [`PRUNE_EVERY`]. Same stamp-file shape as the target cache, and the same
/// reason: whoever runs `pkg` writes this, so whoever runs `pkg` collects it.
fn prune_if_due(dir: &Path) {
    let stamp = dir.join(".last-prune");
    let now = std::time::SystemTime::now();
    if let Ok(m) = stamp.metadata().and_then(|m| m.modified()) {
        if now.duration_since(m).unwrap_or_default() < PRUNE_EVERY {
            return;
        }
    }
    if std::fs::write(&stamp, b"").is_err() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut dropped = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if super::cache::is_stale_tmp(&path, now) {
            if std::fs::remove_file(&path).is_ok() {
                dropped += 1;
            }
            continue;
        }
        if path.extension().and_then(|s| s.to_str()) != Some("idx") {
            continue;
        }
        let stale = path
            .metadata()
            .and_then(|m| m.modified())
            .map(|m| now.duration_since(m).unwrap_or_default() > TTL)
            .unwrap_or(false);
        if stale && std::fs::remove_file(&path).is_ok() {
            dropped += 1;
        }
    }
    if dropped > 0 {
        verbose::log(1, format!("index cache: pruned {dropped} expired entry(s)"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sweep_removes_a_stale_tmp_and_keeps_a_fresh_one() {
        let tmp = tempfile::tempdir().unwrap();
        let (old, fresh) = (tmp.path().join("k.idx.tmp.4242"), tmp.path().join("k.idx.tmp.4343"));
        std::fs::write(&old, b"half an index").unwrap();
        std::fs::write(&fresh, b"being written").unwrap();
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::options().write(true).open(&old).unwrap().set_modified(when).unwrap();
        prune_if_due(tmp.path());
        assert!(!old.exists());
        assert!(fresh.exists());
    }
}
