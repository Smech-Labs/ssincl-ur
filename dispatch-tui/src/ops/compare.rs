//! Triple comparison across a generation's buildroot rounds.
//!
//! `bootstrap-rebuild.md` calls a wave converged at the **triple-double**
//! `N.(R-2) == N.(R-1) == N.R`: two consecutive boundaries at a fixed point.
//! One equality only says a round reproduced its predecessor; two say the
//! output no longer depends on which buildroot produced it, which is the
//! property that makes the tip blessable. `buildroot-rollover.md` reduces it
//! to "two `compare` calls over the last two boundaries" and, until the
//! daemon's round driver grows past its two-leg shape (gap G1), leaves it to
//! be run by hand one pair at a time. This is that check, read-only.
//!
//! Nothing here asks the daemon. Rounds come from `topology.toml` and content
//! from the repo trees -- the same rule the verification sweep runs under. A
//! round comparison is a statement about bytes on disk and stays answerable
//! when the daemon that produced them is not.
//!
//! The comparison itself is `fixed_point`: the key is the full coordinate and
//! the content is `payload.sha256` plus the per-file map, never
//! `canonical_bytes`. Every round is signed by its own key and carries its own
//! run-id provenance, so comparing manifest bytes would report every round as
//! different from every other. That crate is the authority for the rule and
//! for the `files_root` a bootstrap attestation records per target; this
//! module owns only the policy on top -- how a drift is classified, what a
//! boundary's verdict means, and what the floor chain has to say before the
//! answer counts. It reads the rule from a crate rather than from `dispatcher`
//! because `dispatcher` would drag tokio, axum and rusqlite into a binary
//! whose point is to be small enough to trust.
//!
//! ## Why the drift classes are separate
//!
//! Round `N.5` mid-convergence holds a fraction of `N.4`'s targets, so a flat
//! "1540 targets diverged" is true and useless: it reads as "run another
//! round" when the answer is "wait". The three classes answer different
//! questions and only one of them survives waiting:
//!
//! - [`Drift::Content`] -- both rounds built it and the bytes differ. The
//!   fixed-point failure. Waiting does not fix it; another round might.
//! - [`Drift::Added`] -- the later round has a target the earlier one does
//!   not. The target set moved under the wave (a recipe bump landed
//!   mid-wave), so the two rounds are no longer the same comparison. The
//!   runbook's "both must report PASSED over the same target count".
//! - [`Drift::Absent`] -- the later round has not built it yet. Ordinary
//!   while a round is filling.

use crate::error::Error;
use crate::ops::topology::Topology;
use crate::style::plain;
use pkg_format::Manifest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The comparison key, from the crate that defines the comparison. Re-exported
/// because it is in `Drift`, which is this module's surface.
pub use fixed_point::Coord;

/// Content drifts localized by the non-interactive verb, which has no
/// selection to localize against.
pub const MAX_LOCALIZED: usize = 200;

/// One target's failure to match across a boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// Built in the earlier round, not present in the later one.
    Absent(Coord),
    /// Present in the later round only.
    Added(Coord),
    /// Both rounds built it; the content differs. `first` and `witness` are
    /// the two `pkg-meta` files, kept so the drift can be localized to
    /// individual files on demand rather than for every target up front.
    Content {
        coord: Coord,
        payload: (String, String),
        files_root: (String, String),
        first: PathBuf,
        witness: PathBuf,
    },
    /// Two `pkg-meta` with differing content share this coordinate in
    /// `round`; keeping either would leave the other uncompared.
    Duplicate { coord: Coord, round: String },
}

impl Drift {
    pub fn coord(&self) -> &Coord {
        match self {
            Drift::Absent(c) | Drift::Added(c) => c,
            Drift::Content { coord, .. } | Drift::Duplicate { coord, .. } => coord,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Drift::Absent(_) => "absent",
            Drift::Added(_) => "added",
            Drift::Content { .. } => "content",
            Drift::Duplicate { .. } => "duplicate",
        }
    }
}

/// What one boundary says about the wave. Ordered by how much attention it
/// wants, worst first, so a triple's verdict is the max of its two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Every target matched. This boundary is at a fixed point.
    Holds,
    /// The later round is still building. Nothing that both rounds have
    /// built differs; the answer is to wait, not to add a round.
    Filling,
    /// The later round has targets the earlier one does not: the target set
    /// moved mid-wave, so the two rounds are not the same comparison.
    Grew,
    /// Targets both rounds built came out different. Another round.
    Diverged,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Holds => "holds",
            Verdict::Filling => "filling",
            Verdict::Grew => "grew",
            Verdict::Diverged => "diverged",
        }
    }
}

/// One `first -> witness` comparison.
#[derive(Debug, Clone)]
pub struct Boundary {
    pub first: String,
    pub witness: String,
    /// Distinct coordinates over the union of both rounds.
    pub total: usize,
    pub matched: usize,
    pub content: usize,
    pub absent: usize,
    pub added: usize,
    pub duplicate: usize,
    /// Every drift, sorted by coordinate. Content drifts are not localized
    /// here; see [`localize`].
    pub drift: Vec<Drift>,
}

impl Boundary {
    /// Content first: it is the only class that survives waiting, so a
    /// boundary that is both filling and diverged is diverged. `Grew` outranks
    /// `Filling` because a target set that moved invalidates the comparison
    /// rather than merely delaying it.
    pub fn verdict(&self) -> Verdict {
        if self.content + self.duplicate > 0 {
            Verdict::Diverged
        } else if self.added > 0 {
            Verdict::Grew
        } else if self.absent > 0 {
            Verdict::Filling
        } else {
            Verdict::Holds
        }
    }

    pub fn summary(&self) -> String {
        match self.verdict() {
            Verdict::Holds => format!(
                "{} == {} over {} targets",
                self.first, self.witness, self.matched
            ),
            Verdict::Filling => format!(
                "{} has {} of {}'s {} targets; nothing built so far differs",
                self.witness,
                self.matched,
                self.first,
                self.matched + self.absent
            ),
            Verdict::Grew => format!(
                "{} carries {} target(s) {} does not: the target set moved mid-wave",
                self.witness, self.added, self.first
            ),
            Verdict::Diverged => format!(
                "{} of {} targets came out different between {} and {}",
                self.content + self.duplicate,
                self.total,
                self.first,
                self.witness
            ),
        }
    }
}

/// Records sampled per round to establish what it was built against.
///
/// Evenly spread across the round's targets rather than taken off the front:
/// a floor repointed part-way through a round shows up in the builds after
/// the repoint, and the first 25 packages alphabetically would all predate it.
const LINEAGE_SAMPLE: usize = 25;

/// What a round's own provenance says it was built against.
///
/// `docs/design/buildroot-attestation.md`: every build writes a signed record
/// whose `[buildroot]` header names the `buildroot_repo` its floor inputs came
/// from. That is the round's actual lineage, and unlike the topology's
/// `buildroot_repo` field it survives the round being detached -- which is
/// what `detach` does to every round of a wave once it has settled, and what
/// the live gen-5 rounds have had done to them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lineage {
    /// Floors named by the sampled records, and how many named each.
    pub floors: BTreeMap<String, usize>,
    pub sampled: usize,
}

impl Lineage {
    /// The floor if the round is unanimous about it.
    pub fn floor(&self) -> Option<&str> {
        match self.floors.len() {
            1 => self.floors.keys().next().map(String::as_str),
            _ => None,
        }
    }
}

/// What the evidence says about one `lower -> upper` link of the chain.
///
/// The distinction that matters is broken versus unknown. A round that names
/// the wrong floor is a real finding -- the comparison is between rounds that
/// are not consecutive, and two rounds built against the same floor agree
/// trivially. A round that says nothing is a round this console cannot vouch
/// for, which is a caveat on the result, not a fault in the wave. Reporting
/// the second as the first would put a red banner over every settled wave in
/// this deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// Every sampled record in the upper round names the lower round.
    Holds,
    /// The upper round published nothing to read provenance from, but the
    /// topology floors it on the lower round.
    Assumed,
    /// Neither provenance nor topology says what the upper round was built
    /// against.
    Unknown,
    Broken(String),
}

impl Link {
    pub fn ok(&self) -> bool {
        !matches!(self, Link::Broken(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Link::Holds => "holds",
            Link::Assumed => "assumed",
            Link::Unknown => "unknown",
            Link::Broken(_) => "broken",
        }
    }
}

/// Judge one link from the upper round's provenance, falling back to the
/// topology when it has none.
fn link(lower: &Round, upper: &Round, seen: &Lineage) -> Link {
    if seen.sampled == 0 {
        return match upper.floor.as_deref() {
            Some(f) if f == lower.name => Link::Assumed,
            Some(f) => Link::Broken(plain(&format!(
                "{} is floored on {f}, not on {}",
                upper.name, lower.name
            ))),
            None => Link::Unknown,
        };
    }
    if seen.floors.len() > 1 {
        let mut named: Vec<&str> = seen.floors.keys().map(String::as_str).collect();
        named.sort_unstable();
        return Link::Broken(plain(&format!(
            "{} was built against more than one floor ({}), so it is not one round",
            upper.name,
            named.join(", ")
        )));
    }
    match seen.floor() {
        Some(f) if f == lower.name => Link::Holds,
        Some(f) => Link::Broken(plain(&format!(
            "{} was built against {f}, not against {}",
            upper.name, lower.name
        ))),
        None => Link::Unknown,
    }
}

/// One round of a wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub name: String,
    pub number: u32,
    pub root: PathBuf,
    /// The repo this round builds against.
    pub floor: Option<String>,
}

/// A generation's rounds, in round order.
#[derive(Debug, Clone)]
pub struct Wave {
    pub generation: u32,
    pub rounds: Vec<Round>,
}

impl Wave {
    /// The last three rounds -- the triple a converged wave holds at. A wave
    /// with fewer than three rounds cannot carry a triple-double at all.
    pub fn tip_triple(&self) -> Option<[Round; 3]> {
        let n = self.rounds.len();
        if n < 3 {
            return None;
        }
        Some([
            self.rounds[n - 3].clone(),
            self.rounds[n - 2].clone(),
            self.rounds[n - 1].clone(),
        ])
    }
}

/// `Buildroot-5.3` -> `(5, 3)`. `buildroot-rollover.md` fixes the spelling:
/// registries are lowercase, repos are `Buildroot-N.M`.
pub fn round_number(name: &str) -> Option<(u32, u32)> {
    let (generation, round) = name.strip_prefix("Buildroot-")?.split_once('.')?;
    Some((generation.parse().ok()?, round.parse().ok()?))
}

/// Every generation present in the topology, newest first, each round in
/// order. Retired generations survive as a single blessed tip, so waves of
/// one round are normal and are kept: naming them is how an operator sees
/// that a generation is retired rather than missing.
pub fn waves(topo: &Topology) -> Vec<Wave> {
    let mut by_gen: BTreeMap<u32, Vec<Round>> = BTreeMap::new();
    for repo in &topo.stage_repos {
        let Some((generation, number)) = round_number(&repo.name) else {
            continue;
        };
        by_gen.entry(generation).or_default().push(Round {
            name: repo.name.clone(),
            number,
            root: repo.root.clone(),
            floor: repo.buildroot_repo.clone(),
        });
    }
    by_gen
        .into_iter()
        .rev()
        .map(|(generation, mut rounds)| {
            rounds.sort_by_key(|r| r.number);
            Wave { generation, rounds }
        })
        .collect()
}

/// Every generation, discovered from the repo tree as well as the topology.
///
/// A wave's intermediates are removed from the topology once it has settled --
/// that is what retiring a wave means -- while their repo trees stay on disk
/// until GC takes them. The topology alone therefore cannot see the very wave
/// a bless is about to be performed on, and the compare screen would report
/// "no generation has three rounds" at exactly the moment the proof matters.
/// A directory named like a round, holding a `pkgs/`, is a round.
///
/// The topology still wins where it has an entry: it names the root, which
/// need not sit under the repos directory at all, and the floor.
pub fn waves_on_disk(layout: &deploy_env::Layout, topo: &Topology) -> Vec<Wave> {
    let mut found: BTreeMap<u32, BTreeMap<u32, Round>> = BTreeMap::new();
    for wave in waves(topo) {
        for round in wave.rounds {
            found
                .entry(wave.generation)
                .or_default()
                .insert(round.number, round);
        }
    }

    if let Ok(entries) = std::fs::read_dir(layout.repos()) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some((generation, number)) = round_number(&name) else {
                continue;
            };
            let root = e.path();
            if !root.join("pkgs").is_dir() {
                continue;
            }
            found
                .entry(generation)
                .or_default()
                .entry(number)
                .or_insert(Round {
                    name,
                    number,
                    root,
                    floor: None,
                });
        }
    }

    found
        .into_iter()
        .rev()
        .map(|(generation, rounds)| Wave {
            generation,
            rounds: rounds.into_values().collect(),
        })
        .collect()
}

/// The newest generation that could hold a triple-double. A retired
/// generation's lone tip is in the topology forever, so "the newest wave" is
/// not the same question as "the newest wave worth opening on".
pub fn default_wave(waves: &[Wave]) -> Option<&Wave> {
    waves.iter().find(|w| w.rounds.len() >= 3)
}

/// The three rounds a comparison runs over, and what the floor chain says
/// about them.
#[derive(Debug, Clone)]
pub struct Selection {
    pub generation: u32,
    pub rounds: [Round; 3],
}

impl Selection {
    pub fn names(&self) -> [&str; 3] {
        [
            self.rounds[0].name.as_str(),
            self.rounds[1].name.as_str(),
            self.rounds[2].name.as_str(),
        ]
    }
}

/// The outcome of one triple comparison.
#[derive(Debug, Clone)]
pub struct Triple {
    pub generation: u32,
    pub rounds: [String; 3],
    /// Targets read from each round.
    pub read: [usize; 3],
    /// `pkg-meta` files that would not parse, per round. Counted rather than
    /// dropped: a manifest the comparison could not read is a target it did
    /// not compare, and reporting a clean triple over a set that quietly
    /// shrank is the wrong way to be wrong here.
    pub unreadable: Vec<String>,
    /// What each round's provenance says it was built against.
    pub lineage: [Lineage; 3],
    /// The two chain links, `a -> b` and `b -> c`. A broken one makes the
    /// comparison meaningless rather than merely unproven.
    pub links: [Link; 2],
    pub ab: Boundary,
    pub bc: Boundary,
}

impl Triple {
    /// Both boundaries at a fixed point over a sound chain. This is the whole
    /// question the screen exists to answer.
    pub fn holds(&self) -> bool {
        self.links.iter().all(Link::ok)
            && self.unreadable.is_empty()
            && self.ab.verdict() == Verdict::Holds
            && self.bc.verdict() == Verdict::Holds
            && self.ab.matched > 0
            && self.bc.matched > 0
    }

    /// Chain links that do not hold, in wave order.
    pub fn broken_links(&self) -> Vec<&str> {
        self.links
            .iter()
            .filter_map(|l| match l {
                Link::Broken(why) => Some(why.as_str()),
                _ => None,
            })
            .collect()
    }

    /// True when the chain is sound but only because nothing contradicted it.
    pub fn chain_unproven(&self) -> bool {
        self.links
            .iter()
            .any(|l| matches!(l, Link::Assumed | Link::Unknown))
    }

    pub fn verdict(&self) -> Verdict {
        self.ab.verdict().max(self.bc.verdict())
    }

    /// The one line an operator reads first, and the one the verb prints.
    pub fn summary(&self) -> String {
        let broken = self.broken_links();
        if !broken.is_empty() {
            return format!(
                "not a wave chain: {} -- rounds that share a floor agree trivially, so \
                 comparing these three proves nothing about self-hosting",
                broken.join("; ")
            );
        }
        if self.holds() {
            return format!(
                "triple-double HOLDS: {} == {} == {} over {} targets",
                self.rounds[0], self.rounds[1], self.rounds[2], self.ab.matched
            );
        }
        let tail = match self.verdict() {
            Verdict::Diverged => "another round",
            Verdict::Grew => "the wave's target set moved; restart it against one registry sha",
            Verdict::Filling => "wait",
            Verdict::Holds if self.unreadable.is_empty() => {
                "a round holds no targets, so nothing was compared"
            }
            Verdict::Holds => "read the unparseable manifests below",
        };
        format!(
            "triple-double does not hold -- {}; {}",
            self.blocking().summary(),
            tail
        )
    }

    /// The boundary responsible for the verdict. Ties go to the later one:
    /// it is the one an added round would move.
    pub fn blocking(&self) -> &Boundary {
        if self.bc.verdict() >= self.ab.verdict() {
            &self.bc
        } else {
            &self.ab
        }
    }
}

/// Progress from a run. Reading three rounds is thousands of manifest parses
/// and the console has to stay drawable through it.
pub enum Event {
    Round {
        name: String,
        index: usize,
        total: usize,
    },
    Progress {
        done: u64,
        total: u64,
    },
}

/// A target reduced to what the comparison actually asks of it. Holding whole
/// manifests for three rounds would be hundreds of thousands of file entries;
/// two hashes and a path answer "did this match" for every target, and the
/// few that did not are re-read to localize.
struct Fingerprint {
    content: fixed_point::Fingerprint,
    path: PathBuf,
}

/// Compare the three rounds and return the two boundaries.
pub fn run(sel: &Selection, on: &mut dyn FnMut(Event)) -> Result<Triple, Error> {
    let mut read = [0usize; 3];
    let mut unreadable = Vec::new();
    let mut lineage: [Lineage; 3] = Default::default();
    let mut rounds: Vec<Fingerprints> = Vec::with_capacity(3);

    for (i, round) in sel.rounds.iter().enumerate() {
        on(Event::Round {
            name: round.name.clone(),
            index: i,
            total: 3,
        });
        let (fps, seen, bad) = read_round(round, on)?;
        read[i] = fps.by_coord.len();
        lineage[i] = seen;
        for b in bad {
            unreadable.push(plain(&format!("{}: {b}", round.name)));
        }
        rounds.push(fps);
    }

    let names = sel.names();
    let bc = boundary(names[1], names[2], &rounds[1], &rounds[2]);
    let ab = boundary(names[0], names[1], &rounds[0], &rounds[1]);
    let links = [
        link(&sel.rounds[0], &sel.rounds[1], &lineage[1]),
        link(&sel.rounds[1], &sel.rounds[2], &lineage[2]),
    ];

    Ok(Triple {
        generation: sel.generation,
        rounds: [names[0].into(), names[1].into(), names[2].into()],
        read,
        unreadable,
        lineage,
        links,
        ab,
        bc,
    })
}

/// Sample the round's provenance for the floor its builds actually used.
///
/// A stub is a pointer with no trust of its own; the record it names carries
/// the signed `[buildroot]` header. Nothing here checks that signature -- the
/// verify tab is where signatures are the subject, and a forged floor name
/// would have to come with a repo tree an attacker already fully controls, at
/// which point the comparison is not the thing that saves you. This reads the
/// header for provenance, not for proof.
fn read_lineage(root: &Path, metas: &[PathBuf]) -> Lineage {
    let mut seen = Lineage::default();
    if metas.is_empty() {
        return seen;
    }
    let stride = (metas.len() / LINEAGE_SAMPLE).max(1);
    for meta in metas.iter().step_by(stride).take(LINEAGE_SAMPLE) {
        let Some(dir) = meta.parent() else { continue };
        let Ok(text) = std::fs::read_to_string(dir.join("provenance.toml")) else {
            continue;
        };
        let Ok(stub) = pkg_format::provenance::parse_stub(&text) else {
            continue;
        };
        let Some(sha) = stub.provenance.record_sha() else {
            continue;
        };
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let blob = root
            .join("provenance")
            .join(&sha[0..2])
            .join(&sha[2..4])
            .join(sha);
        let Ok(text) = std::fs::read_to_string(&blob) else {
            continue;
        };
        let Ok(record) = pkg_format::provenance::parse_record(&text) else {
            continue;
        };
        seen.sampled += 1;
        *seen
            .floors
            .entry(record.buildroot.buildroot_repo)
            .or_insert(0) += 1;
    }
    seen
}

/// A round as the comparison holds it: its targets, what its provenance says
/// it was built against, and what could not be read.
type RoundRead = (Fingerprints, Lineage, Vec<String>);

struct Fingerprints {
    by_coord: BTreeMap<Coord, Fingerprint>,
    duplicates: BTreeSet<Coord>,
}

/// Every `pkg-meta` under a round's `pkgs/`, fingerprinted.
///
/// A round that has published nothing yet reads as empty rather than as an
/// error: that is exactly the state a freshly provisioned round is in, and it
/// is the `Filling` verdict's whole subject.
fn read_round(
    round: &Round,
    on: &mut dyn FnMut(Event),
) -> Result<RoundRead, Error> {
    if !round.root.exists() {
        return Err(Error::refused(format!(
            "{}: no repo tree at {} -- this console reads the repos directly, so it \
             has to run on the machine that holds them",
            round.name,
            round.root.display()
        )));
    }
    let (metas, mut bad) = walk_pkg_metas(&round.root);
    let total = metas.len() as u64;
    let mut out = Fingerprints {
        by_coord: BTreeMap::new(),
        duplicates: BTreeSet::new(),
    };
    for (done, path) in metas.iter().enumerate() {
        if done % 256 == 0 {
            on(Event::Progress {
                done: done as u64,
                total,
            });
        }
        let rel = path
            .strip_prefix(&round.root)
            .unwrap_or(path)
            .display()
            .to_string();
        let Ok(bytes) = std::fs::read(path) else {
            bad.push(format!("{rel}: unreadable"));
            continue;
        };
        match pkg_format::parse(&bytes) {
            Ok(m) => {
                let coord = Coord::of(&m);
                let content = fixed_point::Fingerprint::of(&m);
                if out.by_coord.get(&coord).is_some_and(|prev| prev.content != content) {
                    out.duplicates.insert(coord.clone());
                }
                out.by_coord.insert(
                    coord,
                    Fingerprint {
                        content,
                        path: path.clone(),
                    },
                );
            }
            Err(e) => bad.push(format!("{rel}: will not parse: {e}")),
        }
    }
    on(Event::Progress { done: total, total });
    let lineage = read_lineage(&round.root, &metas);
    Ok((out, lineage, bad))
}

fn boundary(
    first_name: &str,
    witness_name: &str,
    first: &Fingerprints,
    witness: &Fingerprints,
) -> Boundary {
    let keys: BTreeSet<&Coord> = first.by_coord.keys().chain(witness.by_coord.keys()).collect();
    let total = keys.len();
    let mut matched = 0;
    let mut drift = Vec::new();

    for k in keys {
        let held_twice = if first.duplicates.contains(k) {
            Some(first_name)
        } else if witness.duplicates.contains(k) {
            Some(witness_name)
        } else {
            None
        };
        if let Some(round) = held_twice {
            drift.push(Drift::Duplicate {
                coord: k.clone(),
                round: round.to_string(),
            });
            continue;
        }
        match (first.by_coord.get(k), witness.by_coord.get(k)) {
            (Some(_), None) => drift.push(Drift::Absent(k.clone())),
            (None, Some(_)) => drift.push(Drift::Added(k.clone())),
            (Some(a), Some(b)) => {
                if a.content == b.content {
                    matched += 1;
                } else {
                    drift.push(Drift::Content {
                        coord: k.clone(),
                        payload: (a.content.payload.clone(), b.content.payload.clone()),
                        files_root: (a.content.files_root.clone(), b.content.files_root.clone()),
                        first: a.path.clone(),
                        witness: b.path.clone(),
                    });
                }
            }
            (None, None) => unreachable!("the key came from the union of both maps"),
        }
    }

    let content = drift
        .iter()
        .filter(|d| matches!(d, Drift::Content { .. }))
        .count();
    let absent = drift
        .iter()
        .filter(|d| matches!(d, Drift::Absent(_)))
        .count();
    let added = drift.iter().filter(|d| matches!(d, Drift::Added(_))).count();
    let duplicate = drift
        .iter()
        .filter(|d| matches!(d, Drift::Duplicate { .. }))
        .count();

    Boundary {
        first: first_name.to_string(),
        witness: witness_name.to_string(),
        total,
        matched,
        content,
        absent,
        added,
        duplicate,
        drift,
    }
}

/// Localize one content drift to the files that moved.
///
/// Deferred rather than computed during the run: the file maps of every
/// diverged target would be the largest thing in memory, and an operator
/// reads one target at a time. The two manifests are re-read here.
pub fn localize(drift: &Drift) -> Result<Vec<String>, Error> {
    let (first, witness) = match drift {
        Drift::Content { first, witness, .. } => (first, witness),
        Drift::Duplicate { round, .. } => {
            return Ok(vec![plain(&format!(
                "{round} holds two pkg-meta with different content at this coordinate"
            ))]);
        }
        Drift::Absent(_) | Drift::Added(_) => return Ok(Vec::new()),
    };
    Ok(fixed_point::delta(&read_manifest(first)?, &read_manifest(witness)?)
        .iter()
        .map(|l| plain(l))
        .collect())
}

fn read_manifest(path: &Path) -> Result<Manifest, Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    pkg_format::parse(&bytes).map_err(|e| Error::Wire(format!("{}: {e}", path.display())))
}

/// Every `pkg-meta` under `pkgs/`, and every directory that could not be
/// read. An unreadable directory is reported rather than skipped: this runs
/// against a repo tree owned by the daemon's user, and a silently short read
/// would report a round as merely filling when the truth is that the console
/// cannot see it.
///
/// A missing `pkgs/` is not an error -- that is a freshly provisioned round,
/// which is exactly what `Filling` is about.
fn walk_pkg_metas(root: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut out = Vec::new();
    let mut bad = Vec::new();
    let pkgs = root.join("pkgs");
    let mut stack = vec![pkgs.clone()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir == pkgs => continue,
            Err(e) => {
                bad.push(format!("{}: {e}", dir.display()));
                continue;
            }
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
    out.sort();
    (out, bad)
}

/// Resolve a selection from the topology. `pick` names three rounds -- either
/// bare (`5.3`) or in full (`Buildroot-5.3`) -- or is empty for the newest
/// wave's tip triple.
pub fn select(
    layout: &deploy_env::Layout,
    topo: &Topology,
    pick: &[String],
) -> Result<Selection, Error> {
    let waves = waves_on_disk(layout, topo);
    if pick.is_empty() {
        let wave = default_wave(&waves).ok_or_else(|| {
            Error::refused(
                "no generation in the topology has three rounds, so no triple-double \
                 can hold anywhere; provision rounds first",
            )
        })?;
        let rounds = wave.tip_triple().expect("default_wave has three rounds");
        return Ok(Selection {
            generation: wave.generation,
            rounds,
        });
    }
    if pick.len() != 3 {
        return Err(Error::refused(format!(
            "a triple is exactly three rounds, not {}: the fixed point being proved \
             is two consecutive equalities",
            pick.len()
        )));
    }

    let known: BTreeMap<&str, &Round> = waves
        .iter()
        .flat_map(|w| w.rounds.iter())
        .map(|r| (r.name.as_str(), r))
        .collect();

    let mut rounds = Vec::with_capacity(3);
    for want in pick {
        let name = if want.starts_with("Buildroot-") {
            want.clone()
        } else {
            format!("Buildroot-{want}")
        };
        // Named rounds resolve against the on-disk wave, not the topology: a
        // retired round is exactly the one an operator names when checking a
        // wave after the fact, and it is no longer in the topology.
        let round = known.get(name.as_str()).ok_or_else(|| {
            Error::refused(format!(
                "{name} is neither a stage repo nor a repo tree on this machine"
            ))
        })?;
        rounds.push((*round).clone());
    }

    let gens: BTreeSet<u32> = rounds
        .iter()
        .filter_map(|r| round_number(&r.name).map(|(g, _)| g))
        .collect();
    if gens.len() != 1 {
        return Err(Error::refused(
            "a triple-double is three rounds of ONE generation; these span several, \
             and rounds of different generations read different registry shas",
        ));
    }

    if !(rounds[0].number < rounds[1].number && rounds[1].number < rounds[2].number) {
        return Err(Error::refused(
            "name the three rounds once each, in wave order: a round compared with itself \
             or out of order agrees trivially",
        ));
    }

    Ok(Selection {
        generation: *gens.iter().next().expect("exactly one generation"),
        rounds: [rounds[0].clone(), rounds[1].clone(), rounds[2].clone()],
    })
}
