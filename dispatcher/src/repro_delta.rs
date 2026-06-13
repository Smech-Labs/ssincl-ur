//! Detailed delta rendering for the reproducibility gate.
//!
//! This module renders a line diff of the canonical manifest text
//! (TOML, so the changed sha256/size/dep row reads directly). The
//! manifest carries each payload's `sha256` and `size`, so a payload
//! that fails to reproduce surfaces as a changed manifest line -- the
//! gate never needs the payload bytes themselves (they stream to disk
//! and can be tens of GB).
//!
//! Output is capped at [`MAX_REPORT_LINES`] so a wholesale divergence
//! (e.g. a different compressor) can't dump megabytes into a job log.

use pkg_format::Manifest;

/// Hard ceiling on report lines. A truncation notice replaces the tail
/// once this is hit.
pub const MAX_REPORT_LINES: usize = 500;

/// Lines of unchanged context kept on each side of a manifest line-diff
/// hunk.
const DIFF_CONTEXT: usize = 3;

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
    } else {
        for (idx, (m1, m2)) in first_manifests.iter().zip(second_manifests).enumerate() {
            let b1 = pkg_format::canonical_bytes(m1);
            let b2 = pkg_format::canonical_bytes(m2);
            if b1 != b2 {
                buf.push(format!("manifest {idx} ({}) diverged:", coord(m1)));
                let a = String::from_utf8_lossy(&b1);
                let b = String::from_utf8_lossy(&b2);
                for line in line_diff(&a, &b) {
                    buf.push(format!("  {line}"));
                }
                buf.push(String::new());
            }
        }
    }

    if buf.is_empty() {
        None
    } else {
        Some(buf.render())
    }
}

fn coord(m: &Manifest) -> String {
    let p = &m.package;
    format!(
        "{}/{} {}-{} {}",
        p.name, p.subpkg, p.version, p.release, p.arch
    )
}

/// Line-oriented diff that trims the common prefix and suffix and shows
/// the changed middle from both sides, with a few lines of context and
/// 1-based line numbers. O(n) in the input -- no full LCS -- which keeps
/// it cheap and predictable on large file tables while still pointing
/// straight at the drift.
fn line_diff(a: &str, b: &str) -> Vec<String> {
    let al: Vec<&str> = a.lines().collect();
    let bl: Vec<&str> = b.lines().collect();

    let mut pre = 0;
    while pre < al.len() && pre < bl.len() && al[pre] == bl[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < al.len() - pre && suf < bl.len() - pre && al[al.len() - 1 - suf] == bl[bl.len() - 1 - suf]
    {
        suf += 1;
    }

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

    #[test]
    fn identical_runs_return_none() {
        let m = vec![manifest("aa")];
        assert!(repro_delta(&m, &m).is_none());
    }

    #[test]
    fn manifest_drift_shows_changed_line() {
        let a = vec![manifest("aaaa")];
        let b = vec![manifest("bbbb")];
        let report = repro_delta(&a, &b).expect("divergence");
        assert!(report.contains("manifest 0"), "{report}");
        assert!(report.contains("- "), "should show removed line: {report}");
        assert!(report.contains("+ "), "should show added line: {report}");
        assert!(report.contains("aaaa") && report.contains("bbbb"), "{report}");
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
        // Many diverging manifests still cap the report.
        let a = vec![manifest("aaaa"); 600];
        let b = vec![manifest("bbbb"); 600];
        let report = repro_delta(&a, &b).expect("divergence");
        assert!(report.lines().count() <= MAX_REPORT_LINES + 1, "{}", report.lines().count());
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
        // `a` is a strict prefix of `b`: the prefix scan consumes all of
        // `a`, so the loop bounds must stop exactly at the shorter length.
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
        // `b` is a strict prefix of `a`: the mirror of the above.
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
        // No common prefix; the whole common part is the suffix, so the
        // suffix-scan bound (al.len() - pre, with pre = 0) is exercised.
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
        // The last prefix line ("B") recurs inside b's tail, so an
        // over-wide suffix bound (al.len()+pre) would keep matching past
        // al.len()-pre and mangle the hunk. The real bound stops at C.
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
        // Mirror of the above with the long side on `a`, exercising the
        // bl.len()-pre bound.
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
}
