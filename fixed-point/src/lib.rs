//! Manifest content comparison -- the one rule that decides whether two
//! builds of a target came out the same.
//!
//! `bootstrap-rebuild.md` defines self-hosting as stage1 == stage2 over
//! the bootstrap subset, where two builds of a target are equal iff
//! their `payload.sha256` and per-file map match. This is NOT the
//! within-stage reproducibility check (`autobuilder_core::repro_delta`):
//! that one compares `canonical_bytes`, which embeds the `[signature]`
//! block, and two stages are signed by different keys by design (and
//! ship different `run-id` provenance). This comparison is content-only:
//! payload bytes plus the per-file content map, nothing operational.
//!
//! The comparison key is the full package coordinate
//! `(name, subpkg, version, release, arch)`. A target built in the first
//! stage but absent from the witness (or vice versa) is a divergence,
//! same as a content mismatch -- the round is at a fixed point only when
//! every target matches.
//!
//! ## Two shapes of the same rule
//!
//! The callers hold different things, so the rule is offered twice:
//!
//! - [`compare`] takes whole manifests and answers for a target set at
//!   once. The daemon has them in hand when it closes a round, and the
//!   result is what the bootstrap attestation records.
//! - [`Fingerprint`] reduces one manifest to two hashes. A console
//!   comparing three rounds of a wave cannot hold three sets of file
//!   maps -- several hundred thousand entries -- so it fingerprints as
//!   it reads and re-reads only the targets that differ, to [`delta`]
//!   them.
//!
//! The two agree by construction: [`files_root`] digests exactly the map
//! [`compare`] walks, so a fingerprint match is a `compare` match. The
//! `fingerprint_agrees_with_compare` test asserts it directly, because
//! the shortcut is sound only while that holds.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::{FileEntry, Manifest};

/// Per-target report lines are capped so a wholesale divergence (a
/// different compressor, a global non-determinism source) can't dump a
/// package's entire file table into the round record.
const MAX_TARGET_LINES: usize = 50;

/// Targets shown in a [`FixedPoint::report`] before the tail is elided.
const MAX_REPORT_TARGETS: usize = 200;

/// Package coordinate -- the comparison key. A target built in one round
/// and absent from the next is a divergence, not a match, so version and
/// release are part of the key rather than fields to compare.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Coord {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

impl Coord {
    pub fn of(m: &Manifest) -> Self {
        let p = &m.package;
        Coord {
            name: p.name.clone(),
            subpkg: p.subpkg.clone(),
            version: p.version.clone(),
            release: p.release,
            arch: p.arch.clone(),
        }
    }
}

impl std::fmt::Display for Coord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}/{} {}-{} {}",
            self.name, self.subpkg, self.version, self.release, self.arch
        )
    }
}

/// A target reduced to what the comparison actually asks of it.
///
/// Two hashes answer "did this match" for every target; the few that did
/// not are re-read and passed to [`delta`]. Equality here is the same
/// judgement [`compare`] makes over whole manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub payload: String,
    pub files_root: String,
}

impl Fingerprint {
    pub fn of(m: &Manifest) -> Self {
        Fingerprint {
            payload: m.payload.sha256.clone(),
            files_root: files_root(m),
        }
    }

    /// Same content, by the rule [`compare`] applies.
    pub fn matches(&self, other: &Fingerprint) -> bool {
        self == other
    }
}

/// One target's failure to reach the fixed point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    /// Built in the first stage, absent from the witness.
    MissingInWitness(Coord),
    /// Present in the witness, absent from the first stage.
    ExtraInWitness(Coord),
    /// Present in both, but the content (payload and/or per-file map)
    /// differs. `report` localizes the drift.
    Content { coord: Coord, report: String },
    /// Two differing manifests share this coordinate in the first stage.
    DuplicateInFirst(Coord),
    /// Two differing manifests share this coordinate in the witness.
    DuplicateInWitness(Coord),
}

impl Divergence {
    pub fn coord(&self) -> &Coord {
        match self {
            Divergence::MissingInWitness(c)
            | Divergence::ExtraInWitness(c)
            | Divergence::Content { coord: c, .. }
            | Divergence::DuplicateInFirst(c)
            | Divergence::DuplicateInWitness(c) => c,
        }
    }
}

/// The outcome of one fixed-point comparison over a target set.
#[derive(Debug, Clone)]
pub struct FixedPoint {
    /// Distinct targets considered (union of both stages' coordinates).
    pub total: usize,
    /// Targets present in both stages with byte-identical content.
    pub matched: usize,
    /// Every target that failed to match, sorted by coordinate.
    pub diverged: Vec<Divergence>,
}

impl FixedPoint {
    /// A round is at a fixed point only when nothing diverged. There is
    /// no soft-fail threshold (`bootstrap-rebuild.md`): any divergence
    /// fails the round.
    pub fn passed(&self) -> bool {
        self.diverged.is_empty()
    }

    /// Targets that failed to match.
    pub fn fail_count(&self) -> usize {
        self.diverged.len()
    }

    /// Human-readable divergence report for the round record. Empty
    /// string when the round passed.
    pub fn report(&self) -> String {
        if self.diverged.is_empty() {
            return String::new();
        }
        let mut out: Vec<String> = Vec::new();
        out.push(format!(
            "fixed-point check FAILED: {} of {} targets diverged",
            self.diverged.len(),
            self.total
        ));
        for d in self.diverged.iter().take(MAX_REPORT_TARGETS) {
            match d {
                Divergence::MissingInWitness(c) => {
                    out.push(format!("  missing in witness: {c}"));
                }
                Divergence::ExtraInWitness(c) => {
                    out.push(format!("  extra in witness:   {c}"));
                }
                Divergence::Content { coord, report } => {
                    out.push(format!("  content diverged:   {coord}"));
                    for line in report.lines() {
                        out.push(format!("    {line}"));
                    }
                }
                Divergence::DuplicateInFirst(c) => {
                    out.push(format!("  duplicate in first: {c}"));
                }
                Divergence::DuplicateInWitness(c) => {
                    out.push(format!("  duplicate in witness: {c}"));
                }
            }
        }
        let shown = self.diverged.len().min(MAX_REPORT_TARGETS);
        if self.diverged.len() > shown {
            out.push(format!(
                "  ... {} more target(s) elided",
                self.diverged.len() - shown
            ));
        }
        out.join("\n")
    }
}

/// Compare the first stage's manifests against the witness stage's over
/// their union of coordinates. `first` is the earlier stage
/// (`bootstrap-stage1`), `witness` the later (`bootstrap-stage2`).
pub fn compare(first: &[Manifest], witness: &[Manifest]) -> FixedPoint {
    let (a, dup_a) = index(first);
    let (b, dup_b) = index(witness);

    let keys: BTreeSet<&Coord> = a.keys().chain(b.keys()).collect();
    let total = keys.len();
    let mut matched = 0usize;
    let mut diverged: Vec<Divergence> = Vec::new();

    for k in keys {
        if dup_a.contains(k) {
            diverged.push(Divergence::DuplicateInFirst(k.clone()));
            continue;
        }
        if dup_b.contains(k) {
            diverged.push(Divergence::DuplicateInWitness(k.clone()));
            continue;
        }
        match (a.get(k), b.get(k)) {
            (Some(_), None) => diverged.push(Divergence::MissingInWitness(k.clone())),
            (None, Some(_)) => diverged.push(Divergence::ExtraInWitness(k.clone())),
            (Some(m1), Some(m2)) => {
                let lines = delta(m1, m2);
                if lines.is_empty() {
                    matched += 1;
                } else {
                    diverged.push(Divergence::Content {
                        coord: k.clone(),
                        report: lines.join("\n"),
                    });
                }
            }
            (None, None) => unreachable!("key came from the union of both maps"),
        }
    }

    FixedPoint {
        total,
        matched,
        diverged,
    }
}

/// Index a manifest set by coordinate, also returning the coordinates
/// held by content-differing duplicates: keeping either one would leave
/// the other's content unexamined. Identical duplicates collapse.
fn index(manifests: &[Manifest]) -> (BTreeMap<Coord, &Manifest>, BTreeSet<Coord>) {
    let mut map: BTreeMap<Coord, &Manifest> = BTreeMap::new();
    let mut dups: BTreeSet<Coord> = BTreeSet::new();
    for m in manifests {
        let c = Coord::of(m);
        if let Some(prev) = map.get(&c)
            && !delta(prev, m).is_empty()
        {
            dups.insert(c.clone());
        }
        map.insert(c, m);
    }
    (map, dups)
}

/// The drift between two builds of one target, one line per change and
/// capped at [`MAX_TARGET_LINES`]. Empty when the two are content-identical
/// (payload hash and per-file map both match) -- which is exactly when
/// their [`Fingerprint`]s are equal.
pub fn delta(first: &Manifest, witness: &Manifest) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();

    if first.payload.sha256 != witness.payload.sha256 {
        lines.push(format!(
            "payload sha256: {} -> {}",
            first.payload.sha256, witness.payload.sha256
        ));
    }

    let fa = file_map(first);
    let fb = file_map(witness);
    let paths: BTreeSet<&str> = fa.keys().chain(fb.keys()).copied().collect();
    for p in paths {
        match (fa.get(p), fb.get(p)) {
            (Some(_), None) => lines.push(format!("removed: {p}")),
            (None, Some(_)) => lines.push(format!("added:   {p}")),
            (Some(ta), Some(tb)) if ta != tb => {
                lines.push(format!("changed: {p} ({ta} -> {tb})"));
            }
            _ => {}
        }
    }

    if lines.len() > MAX_TARGET_LINES {
        let dropped = lines.len() - MAX_TARGET_LINES;
        lines.truncate(MAX_TARGET_LINES);
        lines.push(format!("... {dropped} more file change(s) elided"));
    }
    lines
}

/// A stable digest over a target's per-file content map -- the
/// `files_root` recorded per target in a bootstrap attestation
/// (`bootstrap-rebuild.md`). Computed as SHA-256 over the sorted
/// `path\0token\n` lines of [`file_map`], so two builds share a
/// `files_root` exactly when [`compare`] finds their file maps equal.
/// Single-sources the content-token definition with the comparator.
pub fn files_root(m: &Manifest) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for (path, token) in file_map(m) {
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update(token.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// The per-file content map: path -> a token identifying the file's
/// installed content. Regular files key on their payload sha256;
/// symlinks on their target; directories carry no content. Mode and
/// ownership drift surface through the payload sha256, which hashes the
/// tar those bits live in -- this map localizes *content* drift.
/// Tokens are unambiguous only because pkg-format validates sha256 as hex.
fn file_map(m: &Manifest) -> BTreeMap<&str, String> {
    m.files
        .iter()
        .map(|e| {
            let token = match e {
                FileEntry::Regular(r) => r.sha256.clone(),
                FileEntry::Symlink(s) => format!("-> {}", s.target),
                FileEntry::Directory(_) => "(dir)".to_string(),
            };
            (e.path(), token)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, DirectoryEntry, Drops, FileEntry, License, Meta, MultiInstallable, PackageHeader,
        PayloadRef, RegularFile, Signature, SymlinkEntry,
    };

    fn manifest(name: &str, payload_sha: &str, files: Vec<FileEntry>) -> Manifest {
        Manifest {
            meta: Meta::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "sha256".into(),
                sha256: payload_sha.into(),
                size: 1,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files,
            // Signing differs across stages by design; the comparison
            // must ignore it. Tests give the two stages *different*
            // signatures to prove that.
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "ab".into(),
                value: "cd".into(),
            },
        }
    }

    fn signed(mut m: Manifest, key: &str) -> Manifest {
        m.signature.public_key = key.into();
        m
    }

    fn regular(path: &str, sha: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            sha256: sha.into(),
            size: 10,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn symlink(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.into(),
            target: target.into(),
            uid: 0,
            gid: 0,
        })
    }

    fn directory(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    #[test]
    fn identical_content_passes_despite_different_signatures() {
        let files = vec![regular("/usr/bin/foo", "aaaa")];
        let s1 = vec![signed(manifest("foo", "pay", files.clone()), "stage1key")];
        let s2 = vec![signed(manifest("foo", "pay", files), "stage2key")];
        let fp = compare(&s1, &s2);
        assert!(fp.passed(), "{}", fp.report());
        assert_eq!(fp.total, 1);
        assert_eq!(fp.matched, 1);
        assert_eq!(fp.fail_count(), 0);
        assert_eq!(fp.report(), "");
    }

    #[test]
    fn payload_drift_is_a_content_divergence() {
        let files = vec![regular("/usr/bin/foo", "aaaa")];
        let s1 = vec![manifest("foo", "pay1", files.clone())];
        let s2 = vec![manifest("foo", "pay2", files)];
        let fp = compare(&s1, &s2);
        assert!(!fp.passed());
        assert_eq!(fp.fail_count(), 1);
        let report = fp.report();
        assert!(report.contains("payload sha256: pay1 -> pay2"), "{report}");
    }

    #[test]
    fn per_file_content_drift_localizes_the_path() {
        let s1 = vec![manifest("foo", "pay", vec![regular("/usr/bin/foo", "aaaa")])];
        // Same payload sha (manifest-generation bug class) but the file
        // table disagrees -- the secondary lens still catches it.
        let s2 = vec![manifest("foo", "pay", vec![regular("/usr/bin/foo", "bbbb")])];
        let fp = compare(&s1, &s2);
        assert!(!fp.passed());
        assert!(
            fp.report().contains("changed: /usr/bin/foo (aaaa -> bbbb)"),
            "{}",
            fp.report()
        );
    }

    #[test]
    fn added_and_removed_files_are_reported() {
        let s1 = vec![manifest("foo", "p1", vec![regular("/a", "x")])];
        let s2 = vec![manifest("foo", "p2", vec![regular("/b", "y")])];
        let fp = compare(&s1, &s2);
        let report = fp.report();
        assert!(report.contains("removed: /a"), "{report}");
        assert!(report.contains("added:   /b"), "{report}");
    }

    #[test]
    fn symlink_target_drift_is_caught() {
        let s1 = vec![manifest("foo", "p", vec![symlink("/usr/lib/libfoo.so", "libfoo.so.1")])];
        let s2 = vec![manifest("foo", "p", vec![symlink("/usr/lib/libfoo.so", "libfoo.so.2")])];
        let fp = compare(&s1, &s2);
        assert!(!fp.passed());
        assert!(fp.report().contains("libfoo.so.1") && fp.report().contains("libfoo.so.2"));
    }

    #[test]
    fn target_missing_in_witness_fails() {
        let s1 = vec![manifest("foo", "p", vec![]), manifest("bar", "q", vec![])];
        let s2 = vec![manifest("foo", "p", vec![])];
        let fp = compare(&s1, &s2);
        assert_eq!(fp.fail_count(), 1);
        assert!(matches!(fp.diverged[0], Divergence::MissingInWitness(_)));
        assert!(fp.report().contains("missing in witness: bar/"), "{}", fp.report());
    }

    #[test]
    fn target_extra_in_witness_fails() {
        let s1 = vec![manifest("foo", "p", vec![])];
        let s2 = vec![manifest("foo", "p", vec![]), manifest("baz", "r", vec![])];
        let fp = compare(&s1, &s2);
        assert_eq!(fp.fail_count(), 1);
        assert!(matches!(fp.diverged[0], Divergence::ExtraInWitness(_)));
        assert!(fp.report().contains("extra in witness:   baz/"), "{}", fp.report());
    }

    #[test]
    fn coordinate_distinguishes_version_and_release() {
        let mut a = manifest("foo", "p", vec![]);
        a.package.release = 1;
        let mut b = manifest("foo", "p", vec![]);
        b.package.release = 2;
        // Different release -> different coordinate -> not the same
        // target. Each is unmatched on the other side.
        let fp = compare(&[a], &[b]);
        assert_eq!(fp.total, 2);
        assert_eq!(fp.fail_count(), 2);
    }

    #[test]
    fn differing_duplicate_coordinate_in_first_fails() {
        let s1 = vec![manifest("foo", "pa", vec![]), manifest("foo", "pb", vec![])];
        let s2 = vec![manifest("foo", "pb", vec![])];
        let fp = compare(&s1, &s2);
        assert!(!fp.passed());
        assert_eq!((fp.total, fp.matched, fp.fail_count()), (1, 0, 1));
        assert!(matches!(fp.diverged[0], Divergence::DuplicateInFirst(_)));
        assert_eq!(fp.diverged[0].coord().name, "foo");
        assert!(fp.report().contains("duplicate in first: foo/ 1.0-1 x86_64"), "{}", fp.report());
    }

    #[test]
    fn differing_duplicate_coordinate_in_witness_fails() {
        let s1 = vec![manifest("foo", "pa", vec![])];
        let s2 = vec![manifest("foo", "pa", vec![]), manifest("foo", "pa", vec![regular("/x", "y")])];
        let fp = compare(&s1, &s2);
        assert!(!fp.passed());
        assert_eq!((fp.total, fp.matched, fp.fail_count()), (1, 0, 1));
        assert!(matches!(fp.diverged[0], Divergence::DuplicateInWitness(_)));
        assert_eq!(fp.diverged[0].coord().name, "foo");
        assert!(fp.report().contains("duplicate in witness: foo/"), "{}", fp.report());
    }

    #[test]
    fn duplicates_on_both_sides_are_one_divergence() {
        let s1 = vec![manifest("foo", "pa", vec![]), manifest("foo", "pb", vec![])];
        let s2 = vec![manifest("foo", "pa", vec![]), manifest("foo", "pc", vec![])];
        let fp = compare(&s1, &s2);
        assert_eq!(fp.diverged, vec![Divergence::DuplicateInFirst(Coord::of(&s1[0]))]);
    }

    #[test]
    fn identical_duplicate_coordinate_is_tolerated() {
        let s1 = vec![signed(manifest("foo", "p", vec![]), "k1"), signed(manifest("foo", "p", vec![]), "k2")];
        let s2 = vec![manifest("foo", "p", vec![])];
        let fp = compare(&s1, &s2);
        assert!(fp.passed(), "{}", fp.report());
        assert_eq!((fp.total, fp.matched), (1, 1));
    }

    #[test]
    fn duplicate_path_in_one_manifest_keeps_the_last_entry() {
        // pkg-format's parser rejects this; a hand-built Manifest is last-wins.
        let dup = manifest("foo", "p", vec![regular("/a", "x"), regular("/a", "y")]);
        let last = manifest("foo", "p", vec![regular("/a", "y")]);
        assert!(delta(&dup, &last).is_empty());
        assert_eq!(files_root(&dup), files_root(&last));
    }

    #[test]
    fn every_coordinate_field_is_part_of_the_key() {
        let tweaks: Vec<fn(&mut PackageHeader)> = vec![
            |p| p.subpkg = "lib".into(),
            |p| p.version = "2.0".into(),
            |p| p.release = 2,
            |p| p.arch = "aarch64".into(),
        ];
        for tweak in tweaks {
            let a = manifest("foo", "p", vec![]);
            let mut b = manifest("foo", "p", vec![]);
            tweak(&mut b.package);
            let fp = compare(&[a], &[b]);
            assert_eq!((fp.total, fp.fail_count()), (2, 2), "{}", fp.report());
        }
    }

    #[test]
    fn same_name_different_subpkg_are_separate_targets() {
        let with_subpkg = |sub: &str, sha: &str| {
            let mut m = manifest("foo", "p", vec![regular("/a", sha)]);
            m.package.subpkg = sub.into();
            m
        };
        let s1 = vec![with_subpkg("lib", "x"), with_subpkg("bin", "x")];
        let s2 = vec![with_subpkg("lib", "y"), with_subpkg("bin", "y")];
        let fp = compare(&s1, &s2);
        assert_eq!((fp.total, fp.fail_count()), (2, 2));
        let subs: Vec<&str> = fp
            .diverged
            .iter()
            .map(|d| match d {
                Divergence::Content { coord, .. } => coord.subpkg.as_str(),
                other => panic!("expected content divergence, got {other:?}"),
            })
            .collect();
        assert_eq!(subs, vec!["bin", "lib"]);
    }

    #[test]
    fn diverged_is_sorted_by_coordinate() {
        let s1 = vec![manifest("zed", "p", vec![]), manifest("mid", "a", vec![])];
        let s2 = vec![manifest("mid", "b", vec![]), manifest("alpha", "p", vec![])];
        let fp = compare(&s1, &s2);
        let names: Vec<&str> = fp.diverged.iter().map(|d| d.coord().name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mid", "zed"]);
    }

    #[test]
    fn empty_round_passes_vacuously() {
        let fp = compare(&[], &[]);
        assert!(fp.passed());
        assert_eq!(fp.total, 0);
    }

    #[test]
    fn per_target_report_is_capped() {
        let many: Vec<FileEntry> = (0..200).map(|i| regular(&format!("/f{i}"), "a")).collect();
        let changed: Vec<FileEntry> = (0..200).map(|i| regular(&format!("/f{i}"), "b")).collect();
        let s1 = vec![manifest("foo", "p", many)];
        let s2 = vec![manifest("foo", "p", changed)];
        let fp = compare(&s1, &s2);
        let report = fp.report();
        assert!(report.contains("more file change(s) elided"), "{report}");
    }

    #[test]
    fn per_target_cap_boundaries() {
        let changed = |n: usize| {
            let a = manifest("foo", "p", (0..n).map(|i| regular(&format!("/f{i:03}"), "a")).collect());
            let b = manifest("foo", "p", (0..n).map(|i| regular(&format!("/f{i:03}"), "b")).collect());
            delta(&a, &b)
        };
        let at = changed(MAX_TARGET_LINES);
        assert_eq!(at.len(), MAX_TARGET_LINES);
        assert!(at.iter().all(|l| l.starts_with("changed: ")), "{at:?}");
        let over = changed(MAX_TARGET_LINES + 1);
        assert_eq!(over.len(), MAX_TARGET_LINES + 1);
        assert_eq!(over.last().unwrap(), "... 1 more file change(s) elided");
        let many = changed(200);
        assert_eq!(many.len(), MAX_TARGET_LINES + 1);
        assert_eq!(many.last().unwrap(), "... 150 more file change(s) elided");
    }

    #[test]
    fn report_target_cap_boundaries() {
        let report = |n: usize| {
            let s1: Vec<Manifest> = (0..n).map(|i| manifest(&format!("p{i:04}"), "a", vec![])).collect();
            let s2: Vec<Manifest> = (0..n).map(|i| manifest(&format!("p{i:04}"), "b", vec![])).collect();
            compare(&s1, &s2).report()
        };
        let at = report(MAX_REPORT_TARGETS);
        assert_eq!(at.matches("content diverged:").count(), MAX_REPORT_TARGETS);
        assert!(!at.contains("elided"), "{at}");
        let over = report(MAX_REPORT_TARGETS + 1);
        assert_eq!(over.matches("content diverged:").count(), MAX_REPORT_TARGETS);
        assert_eq!(over.lines().last().unwrap(), "  ... 1 more target(s) elided");
    }

    #[test]
    fn whole_report_elides_its_tail() {
        let s1: Vec<Manifest> = (0..MAX_REPORT_TARGETS + 5)
            .map(|i| manifest(&format!("p{i:04}"), "a", vec![]))
            .collect();
        let s2: Vec<Manifest> = (0..MAX_REPORT_TARGETS + 5)
            .map(|i| manifest(&format!("p{i:04}"), "b", vec![]))
            .collect();
        let fp = compare(&s1, &s2);
        assert_eq!(fp.fail_count(), MAX_REPORT_TARGETS + 5);
        assert!(fp.report().contains("... 5 more target(s) elided"), "{}", fp.report());
    }

    #[test]
    fn divergence_carries_its_coordinate() {
        let s1 = vec![manifest("foo", "p1", vec![])];
        let s2 = vec![manifest("foo", "p2", vec![]), manifest("bar", "q", vec![])];
        let fp = compare(&s1, &s2);
        let mut named: Vec<String> = fp.diverged.iter().map(|d| d.coord().name.clone()).collect();
        named.sort();
        assert_eq!(named, vec!["bar".to_string(), "foo".to_string()]);
        assert_eq!(
            fp.diverged[1].coord().to_string(),
            "foo/ 1.0-1 x86_64",
            "Display is the coordinate the report prints"
        );
    }

    #[test]
    fn directories_carry_no_content_but_are_still_paths() {
        // A directory appearing on one side only is a file-map change;
        // two directories at the same path never differ by content.
        let s1 = vec![manifest("foo", "p", vec![directory("/usr/share/doc")])];
        let s2 = vec![manifest("foo", "p", vec![directory("/usr/share/doc")])];
        assert!(compare(&s1, &s2).passed());
        let s3 = vec![manifest("foo", "p", vec![])];
        assert!(compare(&s1, &s3).report().contains("removed: /usr/share/doc"));
    }

    #[test]
    fn delta_is_empty_exactly_when_content_matches() {
        let a = manifest("foo", "p", vec![regular("/a", "x")]);
        let b = manifest("foo", "p", vec![regular("/a", "x")]);
        assert!(delta(&a, &b).is_empty());
        let c = manifest("foo", "p", vec![regular("/a", "y")]);
        assert_eq!(delta(&a, &c), vec!["changed: /a (x -> y)".to_string()]);
    }

    #[test]
    fn files_root_ignores_everything_but_path_and_content() {
        let mut a = manifest("foo", "p", vec![regular("/a", "x")]);
        let mut b = manifest("foo", "p", vec![regular("/a", "x")]);
        assert_eq!(files_root(&a), files_root(&b));
        // Mode, ownership and size ride on the payload sha, not here.
        if let FileEntry::Regular(r) = &mut b.files[0] {
            r.mode = 0o755;
            r.uid = 12;
            r.size = 99;
        }
        assert_eq!(files_root(&a), files_root(&b));
        // The path is in the digest.
        if let FileEntry::Regular(r) = &mut a.files[0] {
            r.path = "/b".into();
        }
        assert_ne!(files_root(&a), files_root(&b));
    }

    #[test]
    fn files_root_is_delimited_so_paths_cannot_run_together() {
        // Without the NUL and newline, ("/ab", "c") and ("/a", "bc")
        // would hash the same byte stream.
        let a = manifest("foo", "p", vec![regular("/ab", "c")]);
        let b = manifest("foo", "p", vec![regular("/a", "bc")]);
        assert_ne!(files_root(&a), files_root(&b));
    }

    #[test]
    fn files_root_golden_vectors() {
        // Recorded in signed attestations; computed independently with
        // printf '/a\0x\n/d\0(dir)\n/l\0-> t\n' | sha256sum.
        let m = manifest("foo", "p", vec![symlink("/l", "t"), directory("/d"), regular("/a", "x")]);
        assert_eq!(files_root(&m), "0b6baa6b181c6d968907a2956890b36bdf999f807efffd7a2d08508b64ffcd3e");
        let empty = manifest("foo", "p", vec![]);
        assert_eq!(files_root(&empty), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn non_hex_sha256_collides_with_other_entry_kinds() {
        // Known collisions, kept because files_root is attested; a v2 must fix them.
        let dir = manifest("foo", "p", vec![directory("/d")]);
        let fake_dir = manifest("foo", "p", vec![regular("/d", "(dir)")]);
        assert_eq!(files_root(&dir), files_root(&fake_dir));
        assert!(delta(&dir, &fake_dir).is_empty());
        let link = manifest("foo", "p", vec![symlink("/l", "t")]);
        let fake_link = manifest("foo", "p", vec![regular("/l", "-> t")]);
        assert_eq!(files_root(&link), files_root(&fake_link));
        assert!(delta(&link, &fake_link).is_empty());
    }

    #[test]
    fn files_root_is_hex_sha256() {
        let m = manifest("foo", "p", vec![]);
        let root = files_root(&m);
        assert_eq!(root.len(), 64);
        assert!(root.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    /// The invariant the two-hash shortcut rests on: a [`Fingerprint`]
    /// match and a [`compare`] match are the same judgement. If this
    /// ever parts, a console reporting a fixed point over fingerprints
    /// is reporting something the daemon would not attest.
    #[test]
    fn fingerprint_agrees_with_compare() {
        let cases: Vec<(Manifest, Manifest)> = vec![
            // Identical, including a differently-signed pair.
            (
                signed(manifest("a", "p", vec![regular("/a", "x")]), "k1"),
                signed(manifest("a", "p", vec![regular("/a", "x")]), "k2"),
            ),
            // Payload only.
            (
                manifest("a", "p1", vec![regular("/a", "x")]),
                manifest("a", "p2", vec![regular("/a", "x")]),
            ),
            // File content only.
            (
                manifest("a", "p", vec![regular("/a", "x")]),
                manifest("a", "p", vec![regular("/a", "y")]),
            ),
            // File set only.
            (
                manifest("a", "p", vec![regular("/a", "x")]),
                manifest("a", "p", vec![regular("/a", "x"), regular("/b", "x")]),
            ),
            // Symlink target only.
            (
                manifest("a", "p", vec![symlink("/l", "one")]),
                manifest("a", "p", vec![symlink("/l", "two")]),
            ),
            // Regular file replaced by a symlink at the same path.
            (
                manifest("a", "p", vec![regular("/l", "x")]),
                manifest("a", "p", vec![symlink("/l", "x")]),
            ),
            // Directory replaced by a file at the same path.
            (
                manifest("a", "p", vec![directory("/d")]),
                manifest("a", "p", vec![regular("/d", "x")]),
            ),
            // Both empty.
            (manifest("a", "p", vec![]), manifest("a", "p", vec![])),
            // Ordering in the file list is not content.
            (
                manifest("a", "p", vec![regular("/a", "x"), regular("/b", "y")]),
                manifest("a", "p", vec![regular("/b", "y"), regular("/a", "x")]),
            ),
        ];

        for (first, witness) in cases {
            let by_compare = compare(std::slice::from_ref(&first), std::slice::from_ref(&witness));
            let by_fingerprint = Fingerprint::of(&first).matches(&Fingerprint::of(&witness));
            assert_eq!(
                by_compare.matched == 1,
                by_fingerprint,
                "compare and Fingerprint disagree on {} vs {}: {}",
                first.payload.sha256,
                witness.payload.sha256,
                by_compare.report()
            );
            assert_eq!(by_compare.matched == 1, delta(&first, &witness).is_empty());
        }
    }
}
