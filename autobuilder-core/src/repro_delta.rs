//! Detailed delta rendering for the reproducibility gate.
//!
//! The gate compares two builds' canonical manifests. On divergence
//! this renders a *structured*, path-keyed report rather than a text
//! diff of the TOML: the manifest is structured data, and for a repo
//! the unit that fails to reproduce is almost always a handful of
//! files inside a package. A unified text diff buries that signal --
//! it shows one contiguous hunk, so two files drifting at different
//! table offsets drag everything between them into the diff, and a
//! global cause (a changed compressor, a leaked timestamp or path)
//! flips every file's sha256 at once and floods the line cap.
//!
//! The report leads each diverging package with a "N/M content
//! changed" headline, then lists only the mismatching paths with the
//! exact field that drifted (sha256 / size / mode / uid / gid /
//! build_id / target) and its old -> new value. The payload hash and
//! the signature change whenever any signed byte changes, so they are
//! reported as consequences of the file drift, never as co-equal
//! noise -- a lone signature divergence (signed content identical) is
//! called out separately because that would mean nondeterministic
//! signing.
//!
//! Output is capped at [`MAX_REPORT_LINES`] so a wholesale divergence
//! can't dump megabytes into a job log; the headline counts carry the
//! whole story even when the per-path list is truncated.

use pkg_format::{FileEntry, Manifest, PayloadRef};
use std::collections::BTreeMap;

/// Hard ceiling on report lines. A truncation notice replaces the tail
/// once this is hit.
pub const MAX_REPORT_LINES: usize = 500;

/// Lines of unchanged context kept on each side of a section line-diff
/// hunk (used only for the rare non-file section fallback).
const DIFF_CONTEXT: usize = 3;

/// Cap on paths listed per category (changed / removed / added) within a
/// single package. The headline count is always exact; only the listing
/// is bounded.
const MAX_PATHS_PER_CATEGORY: usize = 40;

/// sha256 and build-id hashes are abbreviated to this many leading hex
/// chars in the report. That a hash changed is the signal; its full
/// value is not human-actionable and doubles the line width.
const HASH_ABBREV: usize = 16;

/// Compare two pipeline runs' manifests and, on any divergence, return a
/// detailed human-readable report. Returns `None` when the canonical
/// manifest bytes match in order (which, since the manifest embeds each
/// payload's sha256 + size, also proves the payloads reproduced).
pub fn repro_delta(
    first_manifests: &[Manifest],
    second_manifests: &[Manifest],
) -> Option<String> {
    let mut buf = LineBuf::new(MAX_REPORT_LINES);

    if first_manifests.len() != second_manifests.len() {
        buf.push(format!(
            "manifest count diverged: first run emitted {}, second emitted {}",
            first_manifests.len(),
            second_manifests.len()
        ));
        buf.push("  first  manifests:".into());
        for m in first_manifests {
            buf.push(format!("    {}", coord(m)));
        }
        buf.push("  second manifests:".into());
        for m in second_manifests {
            buf.push(format!("    {}", coord(m)));
        }
        return Some(buf.render());
    }

    let total = first_manifests.len();
    for (idx, (m1, m2)) in first_manifests.iter().zip(second_manifests).enumerate() {
        if pkg_format::canonical_bytes(m1) == pkg_format::canonical_bytes(m2) {
            continue;
        }
        buf.push(format!("manifest {}/{} {} -- diverged", idx + 1, total, coord(m1)));
        manifest_delta(m1, m2, &mut buf);
        buf.push(String::new());
    }

    if buf.is_empty() {
        None
    } else {
        Some(buf.render())
    }
}

/// One path whose file entry differs between the gate's two runs. A side
/// is `None` when that run did not ship the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergedFile {
    pub path: String,
    pub first: Option<FileEntry>,
    pub second: Option<FileEntry>,
}

/// Every path whose entry differs between the two runs, over all
/// subpackages and in path order, so the worker can keep both sides'
/// bytes for diagnosis. A path ships in one subpackage, so keying by path
/// alone is exact; a file that only moved between subpackages is not a
/// file divergence and is left to [`repro_delta`]'s report.
pub fn diverged_files(first: &[Manifest], second: &[Manifest]) -> Vec<DivergedFile> {
    fn index(ms: &[Manifest]) -> BTreeMap<&str, &FileEntry> {
        ms.iter().flat_map(|m| &m.files).map(|e| (e.path(), e)).collect()
    }
    let (a, b) = (index(first), index(second));
    let paths: std::collections::BTreeSet<&str> = a.keys().chain(b.keys()).copied().collect();
    paths
        .into_iter()
        .filter_map(|p| {
            let (x, y) = (a.get(p).copied(), b.get(p).copied());
            (x != y).then(|| DivergedFile { path: p.to_string(), first: x.cloned(), second: y.cloned() })
        })
        .collect()
}

fn coord(m: &Manifest) -> String {
    let p = &m.package;
    format!(
        "{}/{} {}-{} {}",
        p.name, p.subpkg, p.version, p.release, p.arch
    )
}

/// Render the structured delta for one diverging manifest pair.
fn manifest_delta(m1: &Manifest, m2: &Manifest, buf: &mut LineBuf) {
    // `content_differs` accumulates over everything the signature signs,
    // so a lone signature divergence can be told apart at the end.
    let mut content_differs = files_delta(&m1.files, &m2.files, buf);

    content_differs |= section_delta("meta", &m1.meta, &m2.meta, buf);
    content_differs |= section_delta("package", &m1.package, &m2.package, buf);
    content_differs |= section_delta("deps", &m1.deps, &m2.deps, buf);
    content_differs |= section_delta(
        "multi_installable",
        &m1.multi_installable,
        &m2.multi_installable,
        buf,
    );
    content_differs |= section_delta("drops", &m1.drops, &m2.drops, buf);
    content_differs |= section_delta("license", &m1.license, &m2.license, buf);

    if m1.payload != m2.payload {
        let tail = if content_differs {
            "  (follows from the content drift above)"
        } else {
            ""
        };
        buf.push(format!(
            "  payload: {}{}",
            join_fields(payload_fields(&m1.payload, &m2.payload)),
            tail
        ));
        content_differs = true;
    }

    if m1.signature != m2.signature && !content_differs {
        buf.push(
            "  signature differs but all signed content is identical -- nondeterministic signing"
                .into(),
        );
    }
}

/// Path-keyed file table comparison. Lists only the mismatching paths
/// with the exact field(s) that drifted, led by exact counts. Returns
/// `true` if anything was reported.
fn files_delta(a: &[FileEntry], b: &[FileEntry], buf: &mut LineBuf) -> bool {
    let am: BTreeMap<&str, &FileEntry> = a.iter().map(|e| (e.path(), e)).collect();
    let bm: BTreeMap<&str, &FileEntry> = b.iter().map(|e| (e.path(), e)).collect();

    let mut changed: Vec<(&str, Vec<String>)> = Vec::new();
    let mut removed: Vec<&str> = Vec::new();
    let mut common = 0usize;

    for (path, ea) in &am {
        match bm.get(path) {
            Some(eb) => {
                common += 1;
                if ea != eb {
                    changed.push((path, entry_fields(ea, eb)));
                }
            }
            None => removed.push(path),
        }
    }
    let added: Vec<&str> = bm.keys().filter(|p| !am.contains_key(*p)).copied().collect();

    if changed.is_empty() && removed.is_empty() && added.is_empty() {
        return false;
    }

    buf.push(format!(
        "  files: {}/{} content changed, {} removed, {} added",
        changed.len(),
        common,
        removed.len(),
        added.len()
    ));

    for (path, fields) in changed.iter().take(MAX_PATHS_PER_CATEGORY) {
        buf.push(format!("    ~ {path}  {}", join_fields(fields.clone())));
    }
    overflow(buf, changed.len());
    for path in removed.iter().take(MAX_PATHS_PER_CATEGORY) {
        buf.push(format!("    - {path}"));
    }
    overflow(buf, removed.len());
    for path in added.iter().take(MAX_PATHS_PER_CATEGORY) {
        buf.push(format!("    + {path}"));
    }
    overflow(buf, added.len());

    true
}

fn overflow(buf: &mut LineBuf, total: usize) {
    if total > MAX_PATHS_PER_CATEGORY {
        buf.push(format!("    ... {} more", total - MAX_PATHS_PER_CATEGORY));
    }
}

/// The per-field `name old -> new` deltas between two entries for the
/// same path. Cross-type changes collapse to a single `type` delta.
fn entry_fields(a: &FileEntry, b: &FileEntry) -> Vec<String> {
    match (a, b) {
        (FileEntry::Regular(x), FileEntry::Regular(y)) => {
            let mut f = Vec::new();
            if x.sha256 != y.sha256 {
                f.push(format!("sha256 {} -> {}", abbrev(&x.sha256), abbrev(&y.sha256)));
            }
            if x.size != y.size {
                f.push(format!("size {} -> {}", x.size, y.size));
            }
            if x.mode != y.mode {
                f.push(format!("mode {:o} -> {:o}", x.mode, y.mode));
            }
            if x.uid != y.uid {
                f.push(format!("uid {} -> {}", x.uid, y.uid));
            }
            if x.gid != y.gid {
                f.push(format!("gid {} -> {}", x.gid, y.gid));
            }
            if x.build_id != y.build_id {
                f.push(format!(
                    "build_id {} -> {}",
                    opt_abbrev(&x.build_id),
                    opt_abbrev(&y.build_id)
                ));
            }
            f
        }
        (FileEntry::Symlink(x), FileEntry::Symlink(y)) => {
            let mut f = Vec::new();
            if x.target != y.target {
                f.push(format!("target {} -> {}", x.target, y.target));
            }
            if x.uid != y.uid {
                f.push(format!("uid {} -> {}", x.uid, y.uid));
            }
            if x.gid != y.gid {
                f.push(format!("gid {} -> {}", x.gid, y.gid));
            }
            f
        }
        (FileEntry::Directory(x), FileEntry::Directory(y)) => {
            let mut f = Vec::new();
            if x.mode != y.mode {
                f.push(format!("mode {:o} -> {:o}", x.mode, y.mode));
            }
            if x.uid != y.uid {
                f.push(format!("uid {} -> {}", x.uid, y.uid));
            }
            if x.gid != y.gid {
                f.push(format!("gid {} -> {}", x.gid, y.gid));
            }
            f
        }
        _ => vec![format!("type {} -> {}", kind(a), kind(b))],
    }
}

fn payload_fields(a: &PayloadRef, b: &PayloadRef) -> Vec<String> {
    let mut f = Vec::new();
    if a.sha256 != b.sha256 {
        f.push(format!("sha256 {} -> {}", abbrev(&a.sha256), abbrev(&b.sha256)));
    }
    if a.size != b.size {
        f.push(format!("size {} -> {}", a.size, b.size));
    }
    if a.algorithm != b.algorithm {
        f.push(format!("algorithm {} -> {}", a.algorithm, b.algorithm));
    }
    f
}

fn join_fields(fields: Vec<String>) -> String {
    fields.join("  ")
}

fn kind(e: &FileEntry) -> &'static str {
    match e {
        FileEntry::Regular(_) => "regular",
        FileEntry::Symlink(_) => "symlink",
        FileEntry::Directory(_) => "directory",
    }
}

fn abbrev(h: &str) -> String {
    match h.get(..HASH_ABBREV) {
        Some(head) if h.len() > HASH_ABBREV => format!("{head}.."),
        _ => h.to_string(),
    }
}

fn opt_abbrev(h: &Option<String>) -> String {
    match h {
        Some(s) => abbrev(s),
        None => "-".into(),
    }
}

/// Fallback comparison for the structured non-file sections. These come
/// from the recipe and are meant to be deterministic, so a divergence is
/// rare and worth showing in full; a pretty-printed line diff keeps the
/// detail without a bespoke per-section renderer. Returns `true` if the
/// section differed.
fn section_delta<T: PartialEq + std::fmt::Debug>(
    name: &str,
    a: &T,
    b: &T,
    buf: &mut LineBuf,
) -> bool {
    if a == b {
        return false;
    }
    buf.push(format!("  section [{name}] differs:"));
    let da = format!("{a:#?}");
    let db = format!("{b:#?}");
    for line in line_diff(&da, &db) {
        buf.push(format!("    {line}"));
    }
    true
}

/// Line-oriented diff that trims the common prefix and suffix and shows
/// the changed middle from both sides, with a few lines of context and
/// 1-based line numbers. O(n) in the input -- no full LCS -- which keeps
/// it cheap and predictable while still pointing straight at the drift.
fn line_diff(a: &str, b: &str) -> Vec<String> {
    let al: Vec<&str> = a.lines().collect();
    let bl: Vec<&str> = b.lines().collect();

    let pre = al.iter().zip(&bl).take_while(|(x, y)| x == y).count();
    let suf = al[pre..]
        .iter()
        .rev()
        .zip(bl[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();

    let ctx_start = pre.saturating_sub(DIFF_CONTEXT);
    let a_end = al.len() - suf;
    let b_end = bl.len() - suf;
    let a_ctx_end = (a_end + DIFF_CONTEXT).min(al.len());

    let mut out = Vec::new();
    for (i, line) in al[ctx_start..pre].iter().enumerate() {
        out.push(format!("  {:>5} {line}", ctx_start + i + 1));
    }
    for (i, line) in al[pre..a_end].iter().enumerate() {
        out.push(format!("- {:>5} {line}", pre + i + 1));
    }
    for (i, line) in bl[pre..b_end].iter().enumerate() {
        out.push(format!("+ {:>5} {line}", pre + i + 1));
    }
    for (i, line) in al[a_end..a_ctx_end].iter().enumerate() {
        out.push(format!("  {:>5} {line}", a_end + i + 1));
    }
    // Trailing context is identical on both sides; show it once from `a`.
    out
}

/// Append-with-ceiling buffer. Once `cap` lines are held, further pushes
/// are dropped and a single truncation notice is emitted at render.
struct LineBuf {
    lines: Vec<String>,
    cap: usize,
    dropped: usize,
}

impl LineBuf {
    fn new(cap: usize) -> Self {
        LineBuf {
            lines: Vec::new(),
            cap,
            dropped: 0,
        }
    }

    fn push(&mut self, line: String) {
        if self.lines.len() < self.cap {
            self.lines.push(line);
        } else {
            self.dropped += 1;
        }
    }

    fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    fn render(mut self) -> String {
        if self.dropped > 0 {
            self.lines.push(format!(
                "... {} more line(s) truncated (cap {})",
                self.dropped, self.cap
            ));
        }
        self.lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef, RegularFile, Signature,
    };
    use pkg_format::FileEntry;

    fn manifest(sha: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "foo".into(),
                subpkg: "".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "sha256".into(),
                sha256: "00".into(),
                size: 1,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files: vec![FileEntry::Regular(RegularFile {
                path: "/usr/bin/foo".into(),
                mode: 0o755,
                sha256: sha.into(),
                size: 10,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "ab".into(),
                value: "cd".into(),
            },
        }
    }

    fn reg(path: &str, sha: &str) -> FileEntry {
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

    /// A worker keeps both sides of exactly the paths that drifted, across
    /// subpackages, and a path present on one side only comes with a `None`.
    #[test]
    fn diverged_files_names_each_drifted_path_once_across_subpackages() {
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        a.files = vec![reg("/keep", "11"), reg("/drift", "22"), reg("/gone", "33")];
        b.files = vec![reg("/keep", "11"), reg("/drift", "XX")];
        let mut a2 = manifest("aa");
        let mut b2 = manifest("aa");
        a2.package.subpkg = "dev".into();
        b2.package.subpkg = "dev".into();
        a2.files = vec![];
        b2.files = vec![reg("/fresh", "44")];
        let got = diverged_files(&[a, a2], &[b, b2]);
        let paths: Vec<&str> = got.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(paths, ["/drift", "/fresh", "/gone"]);
        assert_eq!(got[0].first, Some(reg("/drift", "22")));
        assert_eq!(got[0].second, Some(reg("/drift", "XX")));
        assert_eq!(got[1].first, None);
        assert_eq!(got[2].second, None);
        assert!(diverged_files(&[manifest("aa")], &[manifest("aa")]).is_empty());
    }

    #[test]
    fn identical_runs_return_none() {
        let m = vec![manifest("aa")];
        assert!(repro_delta(&m, &m).is_none());
    }

    #[test]
    fn file_drift_shows_path_and_field() {
        let a = vec![manifest("aaaa")];
        let b = vec![manifest("bbbb")];
        let report = repro_delta(&a, &b).expect("divergence");
        assert!(report.contains("manifest 1/1"), "{report}");
        assert!(report.contains("1/1 content changed, 0 removed, 0 added"), "{report}");
        assert!(report.contains("~ /usr/bin/foo"), "{report}");
        assert!(report.contains("sha256 aaaa -> bbbb"), "{report}");
    }

    #[test]
    fn unchanged_files_are_not_listed() {
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        a.files = vec![reg("/a", "11"), reg("/b", "22"), reg("/c", "33")];
        b.files = vec![reg("/a", "11"), reg("/b", "ZZ"), reg("/c", "33")];
        // payload identical so the only signal is the one changed file.
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("1/3 content changed"), "{report}");
        assert!(report.contains("~ /b"), "{report}");
        assert!(!report.contains("~ /a"), "{report}");
        assert!(!report.contains("~ /c"), "{report}");
    }

    #[test]
    fn added_and_removed_paths_are_reported() {
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        a.files = vec![reg("/keep", "11"), reg("/gone", "22")];
        b.files = vec![reg("/keep", "11"), reg("/fresh", "33")];
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("0/1 content changed, 1 removed, 1 added"), "{report}");
        assert!(report.contains("- /gone"), "{report}");
        assert!(report.contains("+ /fresh"), "{report}");
    }

    #[test]
    fn multiple_fields_join_on_one_line() {
        let a = [reg("/x", "aa")];
        let b = [FileEntry::Regular(RegularFile {
            path: "/x".into(),
            mode: 0o755,
            sha256: "bb".into(),
            size: 20,
            uid: 0,
            gid: 0,
            build_id: Some("deadbeef".into()),
        })];
        let fields = entry_fields(&a[0], &b[0]);
        let line = join_fields(fields);
        assert!(line.contains("sha256 aa -> bb"), "{line}");
        assert!(line.contains("size 10 -> 20"), "{line}");
        assert!(line.contains("mode 644 -> 755"), "{line}");
        assert!(line.contains("build_id - -> deadbeef"), "{line}");
    }

    #[test]
    fn cross_type_change_collapses_to_type_delta() {
        let a = reg("/x", "aa");
        let b = FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: "/x".into(),
            target: "/y".into(),
            uid: 0,
            gid: 0,
        });
        assert_eq!(entry_fields(&a, &b), vec!["type regular -> symlink".to_string()]);
    }

    #[test]
    fn abbrev_never_splits_a_multibyte_char() {
        let straddle = format!("{}\u{e9}{}", "a".repeat(HASH_ABBREV - 1), "b".repeat(8));
        assert_eq!(abbrev(&straddle), straddle);
        assert_eq!(abbrev("short"), "short");
        assert_eq!(abbrev(&"c".repeat(HASH_ABBREV)), "c".repeat(HASH_ABBREV));
        assert_eq!(abbrev(&"d".repeat(64)), format!("{}..", "d".repeat(HASH_ABBREV)));
    }

    #[test]
    fn long_hashes_are_abbreviated() {
        let long_a = "a".repeat(64);
        let long_b = "b".repeat(64);
        let a = [reg("/x", &long_a)];
        let b = [reg("/x", &long_b)];
        let line = join_fields(entry_fields(&a[0], &b[0]));
        assert!(line.contains(&format!("{}..", "a".repeat(HASH_ABBREV))), "{line}");
        assert!(!line.contains(&long_a), "full hash should not appear: {line}");
    }

    #[test]
    fn payload_only_drift_is_flagged_without_follows_note() {
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        // Same files, divergent payload -- archive-level nondeterminism.
        b.payload.sha256 = "ff".into();
        let report = repro_delta(&[a.clone()], &[b.clone()]).expect("divergence");
        assert!(report.contains("payload: sha256 00 -> ff"), "{report}");
        assert!(!report.contains("follows from"), "{report}");
        // And when files also drift, the payload line is marked a consequence.
        a.files = vec![reg("/x", "11")];
        b.files = vec![reg("/x", "22")];
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("follows from the content drift"), "{report}");
    }

    #[test]
    fn lone_signature_divergence_is_called_out() {
        let a = manifest("aa");
        let mut b = manifest("aa");
        b.signature.value = "ee".into();
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("nondeterministic signing"), "{report}");
    }

    #[test]
    fn section_divergence_is_reported() {
        let a = manifest("aa");
        let mut b = manifest("aa");
        b.license.spdx = "Apache-2.0".into();
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("section [license] differs"), "{report}");
        assert!(report.contains("Apache-2.0"), "{report}");
    }

    #[test]
    fn manifest_count_lists_coordinates() {
        let a = vec![manifest("aa")];
        let b: Vec<Manifest> = vec![];
        let report = repro_delta(&a, &b).expect("divergence");
        assert!(report.contains("manifest count diverged"), "{report}");
        assert!(report.contains("foo/"), "{report}");
    }

    #[test]
    fn report_is_capped() {
        let a = vec![manifest("aaaa"); 600];
        let b = vec![manifest("bbbb"); 600];
        let report = repro_delta(&a, &b).expect("divergence");
        assert!(report.lines().count() <= MAX_REPORT_LINES + 1, "{}", report.lines().count());
    }

    #[test]
    fn per_category_listing_is_capped_but_count_is_exact() {
        let mut af = Vec::new();
        let mut bf = Vec::new();
        for i in 0..100 {
            af.push(reg(&format!("/f{i:03}"), "aa"));
            bf.push(reg(&format!("/f{i:03}"), "bb"));
        }
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        a.files = af;
        b.files = bf;
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(report.contains("100/100 content changed"), "{report}");
        assert!(report.contains(&format!("... {} more", 100 - MAX_PATHS_PER_CATEGORY)), "{report}");
    }

    #[test]
    fn line_diff_trims_common_prefix_and_suffix() {
        let a = "h1\nh2\nh3\nh4\nh5\nh6\nMID_A\ns1\ns2\ns3\ns4\ns5\ns6";
        let b = "h1\nh2\nh3\nh4\nh5\nh6\nMID_B\ns1\ns2\ns3\ns4\ns5\ns6";
        let d = line_diff(a, b).join("\n");
        assert!(d.contains("MID_A") && d.contains("MID_B"), "{d}");
        assert!(d.contains("h6") && d.contains("s1"), "near context kept: {d}");
        assert!(!d.contains("h1"), "distant prefix trimmed: {d}");
        assert!(!d.contains("s6"), "distant suffix trimmed: {d}");
    }

    #[test]
    fn line_diff_exact_output_pins_boundaries_and_line_numbers() {
        let a = "a\nb\nc\nd\nOLD\nf\ng\nh";
        let b = "a\nb\nc\nd\nNEW\nf\ng\nh";
        assert_eq!(
            line_diff(a, b),
            vec![
                "      2 b".to_string(),
                "      3 c".to_string(),
                "      4 d".to_string(),
                "-     5 OLD".to_string(),
                "+     5 NEW".to_string(),
                "      6 f".to_string(),
                "      7 g".to_string(),
                "      8 h".to_string(),
            ]
        );
    }

    #[test]
    fn line_diff_handles_pure_insertion_at_the_tail() {
        assert_eq!(
            line_diff("x\ny", "x\ny\nz"),
            vec![
                "      1 x".to_string(),
                "      2 y".to_string(),
                "+     3 z".to_string(),
            ]
        );
    }

    #[test]
    fn line_diff_handles_pure_deletion_at_the_tail() {
        assert_eq!(
            line_diff("x\ny\nz", "x\ny"),
            vec![
                "      1 x".to_string(),
                "      2 y".to_string(),
                "-     3 z".to_string(),
            ]
        );
    }

    #[test]
    fn line_diff_handles_insertion_at_the_head() {
        assert_eq!(
            line_diff("y", "x\ny"),
            vec!["+     1 x".to_string(), "      1 y".to_string()]
        );
    }

    #[test]
    fn line_diff_handles_deletion_at_the_head() {
        assert_eq!(
            line_diff("x\ny", "y"),
            vec!["-     1 x".to_string(), "      2 y".to_string()]
        );
    }

    #[test]
    fn line_diff_suffix_bound_stops_at_a_len_not_beyond() {
        let a = "A\nB\nC";
        let b = "A\nB\nX\nB\nC";
        assert_eq!(
            line_diff(a, b),
            vec![
                "      1 A".to_string(),
                "      2 B".to_string(),
                "+     3 X".to_string(),
                "+     4 B".to_string(),
                "      3 C".to_string(),
            ]
        );
    }

    #[test]
    fn line_diff_suffix_bound_stops_at_b_len_not_beyond() {
        let a = "A\nB\nX\nB\nC";
        let b = "A\nB\nC";
        assert_eq!(
            line_diff(a, b),
            vec![
                "      1 A".to_string(),
                "      2 B".to_string(),
                "-     3 X".to_string(),
                "-     4 B".to_string(),
                "      5 C".to_string(),
            ]
        );
    }

    #[test]
    fn line_buf_renders_without_truncation_under_cap() {
        let mut b = LineBuf::new(3);
        b.push("one".into());
        b.push("two".into());
        assert!(!b.is_empty());
        let out = b.render();
        assert_eq!(out, "one\ntwo");
        assert!(!out.contains("truncated"));
    }

    #[test]
    fn line_buf_counts_and_announces_dropped_lines() {
        let mut b = LineBuf::new(2);
        b.push("one".into());
        b.push("two".into());
        b.push("three".into()); // dropped
        b.push("four".into()); // dropped
        let out = b.render();
        assert_eq!(out, "one\ntwo\n... 2 more line(s) truncated (cap 2)");
    }

    #[test]
    fn content_drift_with_a_new_signature_is_not_nondeterministic_signing() {
        let a = manifest("aa");
        let mut b = manifest("bb");
        b.signature.value = "ee".into();
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(!report.contains("nondeterministic signing"), "{report}");
    }

    #[test]
    fn a_full_category_has_no_overflow_line() {
        let mut a = manifest("aa");
        let mut b = manifest("aa");
        a.files = (0..MAX_PATHS_PER_CATEGORY).map(|i| reg(&format!("/f{i:03}"), "aa")).collect();
        b.files = (0..MAX_PATHS_PER_CATEGORY).map(|i| reg(&format!("/f{i:03}"), "bb")).collect();
        let report = repro_delta(&[a], &[b]).expect("divergence");
        assert!(!report.contains("more"), "{report}");
    }

    #[test]
    fn regular_entry_lists_only_the_drifted_field() {
        let a = reg("/x", "aa");
        let FileEntry::Regular(mut r) = a.clone() else { unreachable!() };
        r.uid = 1;
        assert_eq!(entry_fields(&a, &FileEntry::Regular(r.clone())), vec!["uid 0 -> 1".to_string()]);
        r.uid = 0;
        r.gid = 2;
        assert_eq!(entry_fields(&a, &FileEntry::Regular(r)), vec!["gid 0 -> 2".to_string()]);
    }

    #[test]
    fn symlink_entry_fields() {
        let link = |target: &str, uid: u32, gid: u32| {
            FileEntry::Symlink(pkg_format::SymlinkEntry {
                path: "/l".into(),
                target: target.into(),
                uid,
                gid,
            })
        };
        assert_eq!(entry_fields(&link("/a", 0, 0), &link("/b", 0, 0)), vec!["target /a -> /b".to_string()]);
        assert_eq!(entry_fields(&link("/a", 0, 0), &link("/a", 1, 0)), vec!["uid 0 -> 1".to_string()]);
        assert_eq!(entry_fields(&link("/a", 0, 0), &link("/a", 0, 2)), vec!["gid 0 -> 2".to_string()]);
    }

    #[test]
    fn directory_entry_fields() {
        let dir = |mode: u32, uid: u32, gid: u32| {
            FileEntry::Directory(pkg_format::DirectoryEntry {
                path: "/d".into(),
                mode,
                uid,
                gid,
            })
        };
        assert_eq!(entry_fields(&dir(0o755, 0, 0), &dir(0o700, 0, 0)), vec!["mode 755 -> 700".to_string()]);
        assert_eq!(entry_fields(&dir(0o755, 0, 0), &dir(0o755, 1, 0)), vec!["uid 0 -> 1".to_string()]);
        assert_eq!(entry_fields(&dir(0o755, 0, 0), &dir(0o755, 0, 2)), vec!["gid 0 -> 2".to_string()]);
    }

    #[test]
    fn payload_fields_list_only_the_drifted_field() {
        let a = manifest("aa").payload;
        let mut b = a.clone();
        b.sha256 = "ff".into();
        assert_eq!(payload_fields(&a, &b), vec!["sha256 00 -> ff".to_string()]);
        let mut b = a.clone();
        b.size = 2;
        assert_eq!(payload_fields(&a, &b), vec!["size 1 -> 2".to_string()]);
        let mut b = a.clone();
        b.algorithm = "blake3".into();
        assert_eq!(payload_fields(&a, &b), vec!["algorithm sha256 -> blake3".to_string()]);
    }
}
