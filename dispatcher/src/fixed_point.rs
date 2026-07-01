//! Cross-stage fixed-point comparison for the bootstrap rebuild.
//!
//! `bootstrap-rebuild.md` defines self-hosting as stage1 == stage2 over
//! the bootstrap subset, where two builds of a target are equal iff
//! their `payload.sha256` and per-file map match. This is NOT the
//! within-stage reproducibility check ([`autobuilder_core::repro_delta`]): that one
//! compares `canonical_bytes`, which embeds the `[signature]` block, and
//! stage1 / stage2 are signed by different keys by design (and ship
//! different `run-id` provenance). The fixed-point comparison is
//! content-only: payload bytes plus the per-file content map, nothing
//! operational.
//!
//! The comparison key is the full package coordinate
//! `(name, subpkg, version, release, arch)`. A target built in stage1
//! but absent from stage2 (or vice versa) is a divergence, same as a
//! content mismatch -- the round is at a fixed point only when every
//! target matches.

use std::collections::{BTreeMap, BTreeSet};

use pkg_format::{FileEntry, Manifest};

/// Per-target report lines are capped so a wholesale divergence (a
/// different compressor, a global non-determinism source) can't dump a
/// package's entire file table into the round record.
const MAX_TARGET_LINES: usize = 50;

/// Targets shown in a [`FixedPoint::report`] before the tail is elided.
const MAX_REPORT_TARGETS: usize = 200;

/// Package coordinate -- the fixed-point comparison key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Coord {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

impl Coord {
    fn of(m: &Manifest) -> Self {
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
}

impl Divergence {
    pub fn coord(&self) -> &Coord {
        match self {
            Divergence::MissingInWitness(c)
            | Divergence::ExtraInWitness(c)
            | Divergence::Content { coord: c, .. } => c,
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
    let a = index(first);
    let b = index(witness);

    let keys: BTreeSet<&Coord> = a.keys().chain(b.keys()).collect();
    let total = keys.len();
    let mut matched = 0usize;
    let mut diverged: Vec<Divergence> = Vec::new();

    for k in keys {
        match (a.get(k), b.get(k)) {
            (Some(_), None) => diverged.push(Divergence::MissingInWitness(k.clone())),
            (None, Some(_)) => diverged.push(Divergence::ExtraInWitness(k.clone())),
            (Some(m1), Some(m2)) => match target_delta(m1, m2) {
                None => matched += 1,
                Some(report) => diverged.push(Divergence::Content {
                    coord: k.clone(),
                    report,
                }),
            },
            (None, None) => unreachable!("key came from the union of both maps"),
        }
    }

    FixedPoint {
        total,
        matched,
        diverged,
    }
}

/// Index a manifest set by coordinate. A repo holds at most one manifest
/// per coordinate; a duplicate (two pkg-meta with the same coordinate)
/// keeps the last seen -- a malformed repo, not a fixed-point question.
fn index(manifests: &[Manifest]) -> BTreeMap<Coord, &Manifest> {
    manifests.iter().map(|m| (Coord::of(m), m)).collect()
}

/// `None` when the two builds are byte-identical in content (payload
/// hash and per-file map both match). Otherwise a localized report of
/// the drift, capped at [`MAX_TARGET_LINES`].
fn target_delta(first: &Manifest, witness: &Manifest) -> Option<String> {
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

    if lines.is_empty() {
        return None;
    }
    if lines.len() > MAX_TARGET_LINES {
        let dropped = lines.len() - MAX_TARGET_LINES;
        lines.truncate(MAX_TARGET_LINES);
        lines.push(format!("... {dropped} more file change(s) elided"));
    }
    Some(lines.join("\n"))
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
        hasher.update([b'\n']);
    }
    hex::encode(hasher.finalize())
}

/// The per-file content map: path -> a token identifying the file's
/// installed content. Regular files key on their payload sha256;
/// symlinks on their target; directories carry no content. Mode and
/// ownership drift surface through the payload sha256, which hashes the
/// tar those bits live in -- this map localizes *content* drift.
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
        Deps, Drops, FileEntry, License, Meta, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature, SymlinkEntry,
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
}
