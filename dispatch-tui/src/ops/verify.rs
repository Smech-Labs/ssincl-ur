//! Verification that opens every file, anchor down, because Repo::validate trusts blob filenames.

use crate::error::Error;
use crate::ops::topology;
use crate::style;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// The operator-installed anchor, and the repo's own root rotation.
    Anchor,
    /// targets / snapshot / timestamp signatures, bindings and expiry.
    Chain,
    /// Each manifest: pinned bytes, and an Ed25519 signature by a key the
    /// root authorizes.
    Manifests,
    /// Each referenced payload blob's bytes hash to its claimed sha256.
    Payloads,
    /// Per-file hashes inside each payload. Opt-in; an order of magnitude
    /// slower than everything above put together.
    Contents,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Stage::Anchor => "anchor",
            Stage::Chain => "chain",
            Stage::Manifests => "manifests",
            Stage::Payloads => "payloads",
            Stage::Contents => "contents",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breadth {
    /// Only what the signed `targets.json` pins -- what a client resolves
    /// against today. Every entry carries a hash pin, so this is the
    /// strongest check as well as the cheapest.
    Current,
    /// Every manifest in `pkgs/`, superseded NVRs included. Those are not
    /// in `targets.json`, so they get a signature check with no pin behind
    /// it -- weaker by necessity, and worth saying so.
    All,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub depth: Stage,
    pub breadth: Breadth,
    pub contents: bool,
}

impl Options {
    /// Chain and signatures over the current pins. Seconds.
    pub fn quick() -> Options {
        Options {
            depth: Stage::Manifests,
            breadth: Breadth::Current,
            contents: false,
        }
    }

    /// Adds payload hashing, still only what is currently pinned.
    pub fn pins() -> Options {
        Options {
            depth: Stage::Payloads,
            breadth: Breadth::Current,
            contents: false,
        }
    }

    /// Everything, every NVR.
    pub fn full() -> Options {
        Options {
            depth: Stage::Payloads,
            breadth: Breadth::All,
            contents: false,
        }
    }

    fn runs(&self, s: Stage) -> bool {
        if s == Stage::Contents {
            return self.contents;
        }
        s <= self.depth
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub repo: String,
    pub stage: Stage,
    /// The file or target the finding is about.
    pub subject: String,
    pub detail: String,
}

impl Finding {
    fn plain(self) -> Finding {
        Finding {
            repo: style::plain(&self.repo),
            subject: style::plain(&self.subject),
            detail: style::plain(&self.detail),
            ..self
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub roots: usize,
    pub manifests: usize,
    /// Of `manifests`, how many `targets.json` carries a hash pin for. The
    /// remainder are superseded NVRs checked by signature alone, which is a
    /// weaker statement and should not be reported as if it were the same.
    pub pinned: usize,
    pub payloads: usize,
    pub payload_bytes: u64,
    pub files: usize,
    /// Superseded manifests signed by a clerk the installed anchor's chain
    /// no longer enrolls: installable only with `pkg --trust-key`.
    pub before_anchor: usize,
    /// Manifests whose build is evicted: kept for history, their payload
    /// not checked.
    pub evicted: usize,
}

impl Counts {
    /// `N hash-pinned`, with the evicted figure when there is one: a sweep of
    /// the current pins only never sees an evicted build, so 0 would mislead.
    pub fn pinned_note(&self) -> String {
        match self.evicted {
            0 => format!("{} hash-pinned", self.pinned),
            n => format!("{} hash-pinned, {n} evicted", self.pinned),
        }
    }

    fn add(&mut self, o: &Counts) {
        self.roots += o.roots;
        self.manifests += o.manifests;
        self.pinned += o.pinned;
        self.payloads += o.payloads;
        self.payload_bytes += o.payload_bytes;
        self.files += o.files;
        self.before_anchor += o.before_anchor;
        self.evicted += o.evicted;
    }
}

#[derive(Debug, Clone)]
pub struct RepoReport {
    pub name: String,
    /// Why this repo was not verified, if it was not.
    pub skipped: Option<String>,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    /// pkg-meta keys the signed metadata names and disk does not have, kept
    /// structured so a retraction acts on exactly these and nothing parsed
    /// back out of a message.
    pub missing: Vec<String>,
    /// One per root newer than the installed anchor, oldest first; empty
    /// without an anchor or before the manifests stage.
    pub advances: Vec<Advance>,
}

/// Whether the installed anchor can move to `version`: the current pkg-meta
/// keys signed by a clerk only roots before it enroll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advance {
    pub version: u64,
    pub stale: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub repos: Vec<RepoReport>,
    pub counts: Counts,
}

impl Report {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.repos.iter().flat_map(|r| r.findings.iter())
    }

    pub fn clean(&self) -> bool {
        self.findings().next().is_none()
    }

    /// `(repo, key)` for every missing pkg-meta, across every repo.
    pub fn missing(&self) -> impl Iterator<Item = (&str, &str)> {
        self.repos
            .iter()
            .flat_map(|r| r.missing.iter().map(move |k| (r.name.as_str(), k.as_str())))
    }
}

/// Streamed so the console can draw a progress bar and an output pane
/// while a 342G sweep runs, rather than freezing for twenty minutes.
pub enum Event {
    Repo {
        name: String,
        index: usize,
        total: usize,
    },
    Stage(Stage),
    /// A line for the output pane.
    Note(String),
    /// Units done out of total within the current stage.
    Progress {
        done: u64,
        total: u64,
    },
    Finding(Finding),
}

pub fn run(
    layout: &deploy_env::Layout,
    opts: &Options,
    on: &mut dyn FnMut(Event),
) -> Result<Report, Error> {
    let topo = topology::read(layout)?;

    let mut report = Report::default();
    let total = topo.stage_repos.len();
    // Subjects and details carry file names from a tree the daemon's user
    // writes; the console mixes them with its own escapes.
    let on = &mut |ev: Event| {
        on(match ev {
            Event::Note(s) => Event::Note(style::plain(&s)),
            Event::Finding(f) => Event::Finding(f.plain()),
            ev => ev,
        })
    };
    for (i, repo) in topo.stage_repos.iter().enumerate() {
        on(Event::Repo {
            name: repo.name.clone(),
            index: i,
            total,
        });
        let mut r = verify_repo(layout, repo, opts, on);
        r.findings = r.findings.into_iter().map(Finding::plain).collect();
        report.counts.add(&r.counts);
        report.repos.push(r);
    }
    Ok(report)
}

// `drained` is written at each stage boundary and the last write lands in
// tail position; the alternative is dropping the final flush, which would
// silently swallow the last stage's findings.
#[allow(unused_assignments)]
fn verify_repo(
    layout: &deploy_env::Layout,
    repo: &topology::Repo,
    opts: &Options,
    on: &mut dyn FnMut(Event),
) -> RepoReport {
    let meta = repo.root.join("metadata");
    if !meta.is_dir() {
        on(Event::Note(format!(
            "{}: no metadata directory, nothing published yet",
            repo.name
        )));
        return RepoReport {
            name: repo.name.clone(),
            skipped: Some("never published".to_string()),
            counts: Counts::default(),
            findings: Vec::new(),
            missing: Vec::new(),
            advances: Vec::new(),
        };
    }

    let mut findings = Vec::new();
    let mut counts = Counts::default();
    let mut missing = Vec::new();
    let note = |on: &mut dyn FnMut(Event), s: String| on(Event::Note(s));
    // Findings reach the caller as they are discovered, not only in the
    // returned report: a twenty-minute sweep that shows nothing until it
    // finishes is one an operator cannot act on early.
    let mut drained = 0usize;
    macro_rules! flush {
        () => {
            for f in &findings[drained..] {
                on(Event::Finding(f.clone()));
            }
            drained = findings.len();
        };
    }

    // --- Stage 0: the root rotation, and the anchor that vouches for it.
    on(Event::Stage(Stage::Anchor));
    let (root, enrolled) = match verify_root_chain(&meta, &repo.name, &mut findings, &mut counts) {
        Some(r) => r,
        None => {
            flush!();
            return RepoReport {
                name: repo.name.clone(),
                skipped: Some("no verifiable root".to_string()),
                counts,
                findings,
                missing,
                advances: Vec::new(),
            };
        }
    };
    note(
        on,
        format!(
            "{}: root v{} verified over {} rotation(s)",
            repo.name, root.version, counts.roots
        ),
    );
    let anchor = check_anchor(layout, repo, &meta, &root, &mut findings);
    if let Some(n) = anchor.note {
        note(on, n);
    }
    let trust = Trust::new(&enrolled, anchor.version);
    flush!();

    if !opts.runs(Stage::Chain) {
        return RepoReport {
            name: repo.name.clone(),
            skipped: None,
            counts,
            findings,
            missing,
            advances: Vec::new(),
        };
    }

    // --- Stage 1: the signed metadata the root vouches for.
    on(Event::Stage(Stage::Chain));
    let Some(verified) = verify_chain(&meta, &root, &repo.name, &mut findings) else {
        flush!();
        return RepoReport {
            name: repo.name.clone(),
            skipped: Some("metadata chain did not verify".to_string()),
            counts,
            findings,
            missing,
            advances: Vec::new(),
        };
    };
    note(
        on,
        format!(
            "{}: targets v{} pins {} target(s)",
            repo.name,
            verified.targets.version,
            verified.targets.targets.len()
        ),
    );

    flush!();

    if !opts.runs(Stage::Manifests) {
        return RepoReport {
            name: repo.name.clone(),
            skipped: None,
            counts,
            findings,
            missing,
            advances: Vec::new(),
        };
    }

    // --- Stage 2: pinned bytes, then signatures by an authorized key.
    on(Event::Stage(Stage::Manifests));
    if trust.chain.is_empty() {
        findings.push(Finding {
            repo: repo.name.clone(),
            stage: Stage::Manifests,
            subject: "root.json".to_string(),
            detail: "no root in the chain enrolls a usable ed25519 targets key, so \
                     no manifest signature here can be trusted"
                .to_string(),
        });
    }
    let (manifests, evicted) = collect_manifests(
        &repo.root,
        &verified.targets,
        opts.breadth,
        &repo.name,
        &trust,
        &mut findings,
        &mut counts,
        &mut missing,
        on,
    );
    if let (Some(a), n @ 1..) = (trust.anchor, counts.before_anchor) {
        note(
            on,
            format!(
                "{}: {n} superseded manifest(s) are signed by a clerk only roots before \
                 the installed anchor v{a} enroll; a rollback to one needs pkg --trust-key",
                repo.name
            ),
        );
    }
    let advances = trust.anchor.map_or_else(Vec::new, |a| readiness(&enrolled, a, &manifests));
    for adv in &advances {
        note(on, describe_advance(&repo.name, adv));
    }

    flush!();

    if !opts.runs(Stage::Payloads) {
        return RepoReport {
            name: repo.name.clone(),
            skipped: None,
            counts,
            findings,
            missing,
            advances,
        };
    }

    // --- Stage 3: the bytes themselves.
    on(Event::Stage(Stage::Payloads));
    verify_payloads(
        &repo.root,
        &manifests,
        evicted.as_ref(),
        &repo.name,
        opts.contents,
        &mut findings,
        &mut counts,
        on,
    );

    flush!();

    RepoReport {
        name: repo.name.clone(),
        skipped: None,
        counts,
        findings,
        missing,
        advances,
    }
}

/// One row per root newer than the installed anchor: the current builds an
/// anchor advanced to `version` would leave signed by a clerk no root from
/// there on enrolls.
fn readiness(enrolled: &[Vec<String>], anchor: u64, manifests: &[Scoped]) -> Vec<Advance> {
    let newest = enrolled.len() as u64;
    ((anchor + 1)..=newest)
        .map(|version| {
            let from = usize::try_from(version - 1).unwrap_or(usize::MAX);
            let keys: BTreeSet<String> = enrolled.iter().skip(from).flatten().cloned().collect();
            let stale = manifests
                .iter()
                .filter(|m| m.pinned)
                .filter(|m| !keys.contains(&m.manifest.signature.public_key.to_ascii_lowercase()))
                .map(|m| m.key.clone())
                .collect();
            Advance { version, stale }
        })
        .collect()
}

const ADVANCE_NAMES: usize = 5;

fn describe_advance(repo: &str, adv: &Advance) -> String {
    if adv.stale.is_empty() {
        return format!(
            "{repo}: advance anchor to v{}: safe, every current build is signed by a clerk it enrolls",
            adv.version
        );
    }
    let names: Vec<&str> = adv
        .stale
        .iter()
        .take(ADVANCE_NAMES)
        .map(|k| k.strip_prefix("pkgs/").unwrap_or(k).strip_suffix("/pkg-meta").unwrap_or(k))
        .collect();
    let more = adv.stale.len().saturating_sub(ADVANCE_NAMES);
    format!(
        "{repo}: advance anchor to v{}: {} current build(s) still signed by clerks before it: {}{}",
        adv.version,
        adv.stale.len(),
        names.join(", "),
        if more > 0 { format!(" and {more} more") } else { String::new() }
    )
}

/// The targets keys each root version enrolled, version 1 first, or what is
/// wrong with the chain.
pub(crate) fn enrolled_targets_keys(meta: &Path, repo: &str) -> Result<Vec<Vec<String>>, Vec<Finding>> {
    let mut findings = Vec::new();
    let chain = verify_root_chain(meta, repo, &mut findings, &mut Counts::default());
    match chain {
        Some((_, keys)) if findings.is_empty() => Ok(keys),
        _ => Err(findings),
    }
}

/// Walk every root hop, returning the newest root and the targets keys each
/// version enrolled, version 1 first (docs/design/trust.md).
fn verify_root_chain(
    meta: &Path,
    repo: &str,
    findings: &mut Vec<Finding>,
    counts: &mut Counts,
) -> Option<(pkg_tuf::Root, Vec<Vec<String>>)> {
    let mut trusted: Option<pkg_tuf::Root> = None;
    let mut keys = Vec::new();
    let mut last = 0u64;
    for n in 1u64.. {
        let path = meta.join(format!("{n}.root.json"));
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Anchor,
                    subject: format!("{n}.root.json"),
                    detail: format!("root is unreadable: {e}"),
                });
                return None;
            }
        };
        last = n;
        match pkg_tuf::verify_root(&bytes, trusted.as_ref()) {
            // verify_root checks succession only from hop 2 on.
            Ok(r) if r.version != n => {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Anchor,
                    subject: format!("{n}.root.json"),
                    detail: format!("root declares version {}", r.version),
                });
                return None;
            }
            Ok(r) => {
                counts.roots += 1;
                keys.push(targets_keys(&r));
                trusted = Some(r);
            }
            Err(e) => {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Anchor,
                    subject: format!("{n}.root.json"),
                    detail: format!("root did not verify: {e}"),
                });
                return None;
            }
        }
    }
    let beyond = std::fs::read_dir(meta)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_suffix(".root.json")?
                .parse::<u64>()
                .ok()
        })
        .filter(|&v| v > last)
        .max();
    if let Some(v) = beyond {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Anchor,
            subject: format!("{}.root.json", last + 1),
            detail: format!(
                "missing while {v}.root.json exists: the root chain has a hole, so \
                 everything here was checked against version {last} at most"
            ),
        });
    }
    if trusted.is_none() {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Anchor,
            subject: "1.root.json".to_string(),
            detail: "no root metadata; this repo cannot be verified at all".to_string(),
        });
    }
    if let Some(r) = &trusted {
        expiry(repo, Stage::Anchor, "root.json", &r.expires, findings);
    }
    trusted.map(|r| (r, keys))
}

/// The external reference point: what this machine's clients were told to
/// trust. A local repo's anchor is `/etc/pkg/<name>.root.json`; a federated
/// mirror's is the operator-pinned file the topology names. A mirror with
/// none is a finding; a native repo with none is said, since nothing outside
/// its own chain then vouches for it.
#[derive(Default)]
struct AnchorCheck {
    note: Option<String>,
    /// The installed anchor's version, when it is this chain's root at that
    /// version: clients here trust targets keys from it forward only.
    version: Option<u64>,
}

fn check_anchor(
    layout: &deploy_env::Layout,
    repo: &topology::Repo,
    meta: &Path,
    newest: &pkg_tuf::Root,
    findings: &mut Vec<Finding>,
) -> AnchorCheck {
    let anchor = if repo.url.is_some() {
        repo.trust_root_path.clone()
    } else {
        Some(layout.pkg_trust_root(&repo.name))
    };
    let Some(anchor) = anchor.clone().filter(|p| p.exists()) else {
        let at = anchor.map_or("(no trust_root_path)".to_string(), |p| p.display().to_string());
        if repo.url.is_some() {
            findings.push(Finding {
                repo: repo.name.clone(),
                stage: Stage::Anchor,
                subject: at,
                detail: "this mirror has no pinned trust anchor, so nothing verifies what it syncs"
                    .to_string(),
            });
            return AnchorCheck::default();
        }
        return AnchorCheck {
            note: Some(format!(
                "{}: no client anchor at {at}; the chain verifies only against itself",
                repo.name
            )),
            version: None,
        };
    };
    let bytes = match std::fs::read(&anchor) {
        Ok(b) => b,
        Err(e) => {
            findings.push(Finding {
                repo: repo.name.clone(),
                stage: Stage::Anchor,
                subject: anchor.display().to_string(),
                detail: format!("the installed trust anchor is unreadable: {e}"),
            });
            return AnchorCheck::default();
        }
    };
    let Ok(pinned) = pkg_tuf::verify_root(&bytes, None) else {
        findings.push(Finding {
            repo: repo.name.clone(),
            stage: Stage::Anchor,
            subject: anchor.display().to_string(),
            detail: "the installed trust anchor is not a valid self-signed root".to_string(),
        });
        return AnchorCheck::default();
    };
    if pinned.version > newest.version {
        findings.push(Finding {
            repo: repo.name.clone(),
            stage: Stage::Anchor,
            subject: anchor.display().to_string(),
            detail: format!(
                "the installed anchor is version {} but the repo only serves up to {}. \
                 Clients here trust a root this repo cannot produce.",
                pinned.version, newest.version
            ),
        });
        return AnchorCheck::default();
    }
    // An older anchor is fine -- that is what the rotation walk is for --
    // but it has to actually be the file this repo would serve at that
    // version, or the client's walk starts from a root off the chain.
    let served = meta.join(format!("{}.root.json", pinned.version));
    // Parsed roots, not bytes: a trailing newline is not a different chain.
    match std::fs::read(&served) {
        Ok(b) if pkg_tuf::verify_root(&b, None).is_ok_and(|r| r == pinned) => {
            return AnchorCheck {
                note: None,
                version: Some(pinned.version),
            };
        }
        Ok(_) => findings.push(Finding {
            repo: repo.name.clone(),
            stage: Stage::Anchor,
            subject: anchor.display().to_string(),
            detail: format!(
                "the installed anchor differs from this repo's {}.root.json. \
                 Clients here are anchored to a different chain.",
                pinned.version
            ),
        }),
        Err(_) => findings.push(Finding {
            repo: repo.name.clone(),
            stage: Stage::Anchor,
            subject: anchor.display().to_string(),
            detail: format!(
                "the installed anchor is version {} and this repo no longer serves \
                 that file. A client at that version can never catch up: the chain \
                 has a hole. metadata/*.root.json must be append-only.",
                pinned.version
            ),
        }),
    }
    AnchorCheck::default()
}

fn verify_chain(
    meta: &Path,
    root: &pkg_tuf::Root,
    repo: &str,
    findings: &mut Vec<Finding>,
) -> Option<pkg_tuf::Verified> {
    let read = |f: &str| std::fs::read(meta.join(f)).ok();
    let (ts, snap, tgt) = match (
        read("timestamp.json"),
        read("snapshot.json"),
        read("targets.json"),
    ) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => {
            findings.push(Finding {
                repo: repo.to_string(),
                stage: Stage::Chain,
                subject: "metadata".to_string(),
                detail: "one of timestamp/snapshot/targets.json is missing".to_string(),
            });
            return None;
        }
    };
    match pkg_tuf::verify_chain(root, &ts, &snap, &tgt) {
        Ok(v) => {
            expiry(
                repo,
                Stage::Chain,
                "timestamp.json",
                &v.timestamp.expires,
                findings,
            );
            expiry(
                repo,
                Stage::Chain,
                "snapshot.json",
                &v.snapshot.expires,
                findings,
            );
            expiry(
                repo,
                Stage::Chain,
                "targets.json",
                &v.targets.expires,
                findings,
            );
            Some(v)
        }
        Err(e) => {
            findings.push(Finding {
                repo: repo.to_string(),
                stage: Stage::Chain,
                subject: "metadata".to_string(),
                detail: format!("chain did not verify: {e}"),
            });
            None
        }
    }
}

fn expiry(repo: &str, stage: Stage, subject: &str, expires: &str, findings: &mut Vec<Finding>) {
    let Ok(role_expiry) = pkg_tuf::parse_expires(expires) else {
        findings.push(Finding {
            repo: repo.to_string(),
            stage,
            subject: subject.to_string(),
            detail: format!("unparseable expiry {expires:?}"),
        });
        return;
    };
    if role_expiry <= std::time::SystemTime::now() {
        findings.push(Finding {
            repo: repo.to_string(),
            stage,
            subject: subject.to_string(),
            detail: format!("expired at {expires}"),
        });
    }
}

/// Ed25519 public keys one root enrolls for the targets role.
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

/// The pkg-meta keys archive.json marks evicted; `None` when it will not read.
type Evicted = Option<BTreeSet<String>>;

struct Scoped {
    /// Repo-relative path of the pkg-meta.
    key: String,
    /// Whether `targets.json` pins it: a current build.
    pinned: bool,
    manifest: pkg_format::Manifest,
}

#[allow(clippy::too_many_arguments)]
fn collect_manifests(
    root_dir: &Path,
    targets: &pkg_tuf::Targets,
    breadth: Breadth,
    repo: &str,
    trust: &Trust,
    findings: &mut Vec<Finding>,
    counts: &mut Counts,
    missing: &mut Vec<String>,
    on: &mut dyn FnMut(Event),
) -> (Vec<Scoped>, Evicted) {
    // The signed targets are the current pins, and every one carries a hash
    // pin, so this half is verified against the metadata rather than against
    // itself.
    let current = current_targets(root_dir, targets);
    let mut keys: BTreeMap<String, Option<&pkg_tuf::TargetFile>> = current
        .iter()
        .map(|(k, tf)| (k.clone(), Some(tf)))
        .collect();

    // Every non-pkgs target too: resolve-index, archive.json, sets. They are
    // pinned and derived, so a producer bug shows up here.
    for (key, tf) in &targets.targets {
        if key.starts_with("pkgs/") {
            continue;
        }
        check_pinned_bytes(root_dir, key, tf, repo, Stage::Chain, findings);
    }

    // A superseded build is named only by archive.json, so a pkg-meta gone
    // from disk there 404s for every explicit-version install and nothing
    // above would see it. A stat per key, so it runs at every breadth.
    for key in archive_keys(root_dir, targets) {
        if targets.targets.contains_key(&key) || root_dir.join(&key).exists() {
            continue;
        }
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Manifests,
            subject: key.clone(),
            detail: "listed by archive.json but not on disk".to_string(),
        });
        missing.push(key);
    }

    if breadth == Breadth::All {
        for path in walk_pkg_metas(root_dir) {
            let Ok(rel) = path.strip_prefix(root_dir) else {
                continue;
            };
            keys.entry(rel.to_string_lossy().into_owned())
                .or_insert(None);
        }
    }

    let evicted = match crate::ops::retract::evicted_keys(root_dir) {
        Ok(e) => Some(e),
        Err(e) => {
            findings.push(Finding {
                repo: repo.to_string(),
                stage: Stage::Manifests,
                subject: ARCHIVE_KEY.to_string(),
                detail: format!("will not read, so no build here is known to be evicted: {e}"),
            });
            None
        }
    };

    let total = keys.len() as u64;
    let mut out = Vec::with_capacity(keys.len());
    for (done, (key, pin)) in keys.into_iter().enumerate() {
        if done % 256 == 0 {
            on(Event::Progress {
                done: done as u64,
                total,
            });
        }
        let path = root_dir.join(&key);
        let Ok(bytes) = std::fs::read(&path) else {
            findings.push(Finding {
                repo: repo.to_string(),
                stage: Stage::Manifests,
                subject: key.clone(),
                detail: "pinned by targets.json but not on disk".to_string(),
            });
            missing.push(key);
            continue;
        };
        if let Some(tf) = pin {
            check_pin(&bytes, tf, &key, repo, Stage::Manifests, findings);
        }
        let manifest = match pkg_format::parse(&bytes) {
            Ok(m) => m,
            Err(e) => {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Manifests,
                    subject: key.clone(),
                    detail: format!("will not parse: {e}"),
                });
                continue;
            }
        };
        counts.manifests += 1;
        if pin.is_some() {
            counts.pinned += 1;
        }
        if check_signature(&manifest, &key, repo, trust, pin.is_some(), findings) {
            counts.before_anchor += 1;
        }
        if evicted.as_ref().is_some_and(|e| e.contains(&key)) {
            counts.evicted += 1;
        }
        out.push(Scoped {
            key,
            pinned: pin.is_some(),
            manifest,
        });
    }
    on(Event::Progress { done: total, total });
    (out, evicted)
}

/// The targets keys a client here trusts, and the wider set the whole chain
/// ever enrolled.
struct Trust {
    chain: BTreeSet<String>,
    client: BTreeSet<String>,
    anchor: Option<u64>,
}

impl Trust {
    fn new(enrolled: &[Vec<String>], anchor: Option<u64>) -> Trust {
        let from = anchor.map_or(0, |a| usize::try_from(a.saturating_sub(1)).unwrap_or(usize::MAX));
        Trust {
            chain: enrolled.iter().flatten().cloned().collect(),
            client: enrolled.iter().skip(from).flatten().cloned().collect(),
            anchor,
        }
    }
}

/// True for a valid signature by a clerk only roots before the installed
/// anchor enroll: a pinned one is a finding, since every client anchored
/// here refuses it, and a superseded one is counted.
fn check_signature(
    m: &pkg_format::Manifest,
    key: &str,
    repo: &str,
    trust: &Trust,
    pinned: bool,
    findings: &mut Vec<Finding>,
) -> bool {
    let claimed = m.signature.public_key.to_ascii_lowercase();
    if !trust.chain.contains(&claimed) {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Manifests,
            subject: key.to_string(),
            detail: format!(
                "signed by {}..., a key no root in the chain enrolled for targets",
                claimed.chars().take(16).collect::<String>()
            ),
        });
        return false;
    }
    let (Ok(pubkey), Ok(sig)) = (
        pkg_sign::decode_pubkey(&m.signature.public_key),
        pkg_sign::Signature::from_hex(&m.signature.value),
    ) else {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Manifests,
            subject: key.to_string(),
            detail: "signature or public key is not decodable".to_string(),
        });
        return false;
    };
    if let Err(e) = pkg_sign::verify(&pubkey, m, &sig) {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Manifests,
            subject: key.to_string(),
            detail: format!("signature does not verify: {e}"),
        });
        return false;
    }
    if trust.client.contains(&claimed) {
        return false;
    }
    if pinned {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Manifests,
            subject: key.to_string(),
            detail: format!(
                "signed by {}..., a clerk only roots before the installed anchor v{} \
                 enroll: every client anchored there refuses this current build",
                claimed.chars().take(16).collect::<String>(),
                trust.anchor.unwrap_or(0)
            ),
        });
        return false;
    }
    true
}

/// The current pkg-meta set from a pin-matching current.json, else targets.json's `pkgs/` keys.
fn current_targets(
    root_dir: &Path,
    targets: &pkg_tuf::Targets,
) -> BTreeMap<String, pkg_tuf::TargetFile> {
    let bytes = targets
        .targets
        .get(pkg_tuf::CURRENT_TARGET_KEY)
        .and_then(|tf| {
            let bytes = std::fs::read(root_dir.join(pkg_tuf::CURRENT_TARGET_KEY)).ok()?;
            (bytes.len() as u64 == tf.length
                && tf.hashes.get("sha256") == Some(&sha256_hex(&bytes)))
            .then_some(bytes)
        });
    pkg_tuf::current_set(targets, bytes.as_deref()).unwrap_or_default()
}

const ARCHIVE_KEY: &str = "metadata/archive.json";

/// The pkg-meta keys `archive.json` lists, only when its bytes match the pin
/// `targets.json` carries for it. A mismatch is already a finding, and an
/// unverified list is not one to act on.
fn archive_keys(root_dir: &Path, targets: &pkg_tuf::Targets) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Archive {
        #[serde(default)]
        targets: BTreeMap<String, serde_json::Value>,
    }
    let Some(tf) = targets.targets.get(ARCHIVE_KEY) else {
        return Vec::new();
    };
    let Ok(bytes) = std::fs::read(root_dir.join(ARCHIVE_KEY)) else {
        return Vec::new();
    };
    if bytes.len() as u64 != tf.length || tf.hashes.get("sha256") != Some(&sha256_hex(&bytes)) {
        return Vec::new();
    }
    serde_json::from_slice::<Archive>(&bytes)
        .map(|a| {
            a.targets
                .into_keys()
                .filter(|k| k.starts_with("pkgs/") && k.ends_with("/pkg-meta"))
                .collect()
        })
        .unwrap_or_default()
}

fn check_pinned_bytes(
    root_dir: &Path,
    key: &str,
    tf: &pkg_tuf::TargetFile,
    repo: &str,
    stage: Stage,
    findings: &mut Vec<Finding>,
) {
    match std::fs::read(root_dir.join(key)) {
        Ok(b) => check_pin(&b, tf, key, repo, stage, findings),
        Err(_) => findings.push(Finding {
            repo: repo.to_string(),
            stage,
            subject: key.to_string(),
            detail: "pinned by targets.json but not on disk".to_string(),
        }),
    }
}

fn check_pin(
    bytes: &[u8],
    tf: &pkg_tuf::TargetFile,
    key: &str,
    repo: &str,
    stage: Stage,
    findings: &mut Vec<Finding>,
) {
    if bytes.len() as u64 != tf.length {
        findings.push(Finding {
            repo: repo.to_string(),
            stage,
            subject: key.to_string(),
            detail: format!("length {}, targets.json pins {}", bytes.len(), tf.length),
        });
    }
    let Some(want) = tf.hashes.get("sha256") else {
        return;
    };
    let got = sha256_hex(bytes);
    if &got != want {
        findings.push(Finding {
            repo: repo.to_string(),
            stage,
            subject: key.to_string(),
            detail: format!("sha256 {got}, targets.json pins {want}"),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_payloads(
    root_dir: &Path,
    manifests: &[Scoped],
    evicted: Option<&BTreeSet<String>>,
    repo: &str,
    contents: bool,
    findings: &mut Vec<Finding>,
    counts: &mut Counts,
    on: &mut dyn FnMut(Event),
) {
    // One blob may back many manifests -- Sandcastle/Base has 20k manifests
    // over 6k blobs -- so hash each once, then hold every owner to it.
    let mut want: BTreeMap<&str, Vec<&Scoped>> = BTreeMap::new();
    for s in manifests {
        if evicted.is_some_and(|e| e.contains(&s.key)) {
            continue;
        }
        want.entry(s.manifest.payload.sha256.as_str()).or_default().push(s);
    }
    let total = want.len() as u64;
    for (done, (sha, owners)) in want.iter().enumerate() {
        on(Event::Progress {
            done: done as u64,
            total,
        });
        let first = owners[0];
        let path = blob_path(root_dir, sha);
        let (got, len) = match hash_file(&path) {
            Ok(h) => h,
            // Any superseded build may be evicted; the archive.json finding names the cause.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && evicted.is_none() && owners.iter().all(|o| !o.pinned) => {
                continue;
            }
            Err(e) => {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Payloads,
                    subject: first.key.clone(),
                    detail: if e.kind() == std::io::ErrorKind::NotFound {
                        format!("payload {sha} is not on disk")
                    } else {
                        format!("payload {sha} is unreadable: {e}")
                    },
                });
                continue;
            }
        };
        counts.payloads += 1;
        counts.payload_bytes += len;
        if &got != sha {
            findings.push(Finding {
                repo: repo.to_string(),
                stage: Stage::Payloads,
                subject: path.display().to_string(),
                detail: format!(
                    "content hashes to {got}, but it is stored as {sha} and \
                     {} claims that. The bytes have changed since they were signed.",
                    first.key
                ),
            });
            continue;
        }
        for owner in owners {
            if owner.manifest.payload.size != len {
                findings.push(Finding {
                    repo: repo.to_string(),
                    stage: Stage::Payloads,
                    subject: owner.key.clone(),
                    detail: format!(
                        "manifest claims payload size {}, blob is {len}",
                        owner.manifest.payload.size
                    ),
                });
            }
        }
        if contents {
            let mut checked: Vec<&Vec<pkg_format::FileEntry>> = Vec::new();
            for owner in owners {
                if checked.contains(&&owner.manifest.files) {
                    continue;
                }
                checked.push(&owner.manifest.files);
                verify_contents(&path, owner, repo, findings, counts);
            }
        }
    }
    on(Event::Progress { done: total, total });
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        len += n as u64;
    }
    Ok((format!("{:x}", h.finalize()), len))
}

fn verify_contents(
    path: &Path,
    owner: &Scoped,
    repo: &str,
    findings: &mut Vec<Finding>,
    counts: &mut Counts,
) {
    counts.files += owner.manifest.files.len();
    let checked = std::fs::File::open(path)
        .map_err(|e| e.to_string())
        .and_then(|f| {
            pkg_payload::open(std::io::BufReader::new(f), &owner.manifest)
                .verify_only()
                .map_err(|e| e.to_string())
        });
    if let Err(e) = checked {
        findings.push(Finding {
            repo: repo.to_string(),
            stage: Stage::Contents,
            subject: owner.key.clone(),
            detail: format!("payload interior does not match the manifest: {e}"),
        });
    }
}

fn blob_path(root: &Path, sha: &str) -> PathBuf {
    root.join("data")
        .join(&sha[0..2])
        .join(&sha[2..4])
        .join(sha)
}

fn walk_pkg_metas(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.join("pkgs")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(t) if t.is_file() && p.file_name().is_some_and(|n| n == "pkg-meta") => {
                    out.push(p)
                }
                _ => {}
            }
        }
    }
    out
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}
