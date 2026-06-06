//! Detailed delta rendering for the reproducibility gate.
//!
//! A bare "payload 3 diverged (N bytes vs N bytes)" tells an operator
//! nothing actionable. This module renders the actual deltas: a line
//! diff of the canonical manifest text (TOML, so the changed
//! sha256/size/dep row reads directly) and a side-by-side hexdump
//! window around the first byte that differs in a payload.
//!
//! Output is capped at [`MAX_REPORT_LINES`] so a wholesale divergence
//! (e.g. a different compressor) can't dump megabytes into a job log.

use std::path::PathBuf;

use pkg_format::Manifest;

/// Hard ceiling on report lines. A truncation notice replaces the tail
/// once this is hit.
pub const MAX_REPORT_LINES: usize = 500;

/// Lines of unchanged context kept on each side of a manifest line-diff
/// hunk.
const DIFF_CONTEXT: usize = 3;

/// 16-byte rows of hexdump shown on each side of the first differing
/// payload offset.
const HEX_CONTEXT_ROWS: usize = 8;

/// Compare two pipeline runs and, on any divergence, return a detailed
/// human-readable report. Returns `None` when the runs are byte-identical
/// (manifests by canonical bytes, payloads by raw bytes, in order).
pub fn repro_delta(
    first_manifests: &[Manifest],
    second_manifests: &[Manifest],
    first_payloads: &[(PathBuf, Vec<u8>)],
    second_payloads: &[(PathBuf, Vec<u8>)],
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

    if first_payloads.len() != second_payloads.len() {
        buf.push(format!(
            "payload count diverged: first run emitted {}, second emitted {}",
            first_payloads.len(),
            second_payloads.len()
        ));
    } else {
        for (idx, ((_, p1), (_, p2))) in
            first_payloads.iter().zip(second_payloads).enumerate()
        {
            if p1 != p2 {
                buf.push(format!(
                    "payload {idx} diverged ({} bytes vs {} bytes):",
                    p1.len(),
                    p2.len()
                ));
                for line in hex_diff(p1, p2) {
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

/// Side-by-side hexdump around the first differing byte of two blobs.
fn hex_diff(a: &[u8], b: &[u8]) -> Vec<String> {
    let first = (0..a.len().max(b.len()))
        .find(|&i| a.get(i) != b.get(i))
        .unwrap_or(0);

    let mut out = vec![format!("first difference at offset {first} (0x{first:x})")];

    let row = (first / 16).saturating_sub(HEX_CONTEXT_ROWS / 2);
    let start = row * 16;
    let end = (start + HEX_CONTEXT_ROWS * 16 * 2).min(a.len().max(b.len()).max(start + 16));

    let mut off = start;
    while off < end {
        let ra = hex_row(a, off);
        let rb = hex_row(b, off);
        let mark = if ra == rb { " " } else { "*" };
        out.push(format!("{mark} {off:08x}  A {ra}"));
        out.push(format!("            B {rb}"));
        off += 16;
    }
    out
}

fn hex_row(buf: &[u8], off: usize) -> String {
    let slice = if off < buf.len() {
        &buf[off..(off + 16).min(buf.len())]
    } else {
        &[]
    };
    let mut hex = String::with_capacity(48);
    let mut ascii = String::with_capacity(16);
    for i in 0..16 {
        if i == 8 {
            hex.push(' ');
        }
        match slice.get(i) {
            Some(&byte) => {
                hex.push_str(&format!("{byte:02x} "));
                ascii.push(if byte.is_ascii_graphic() || byte == b' ' {
                    byte as char
                } else {
                    '.'
                });
            }
            None => {
                hex.push_str("   ");
                ascii.push(' ');
            }
        }
    }
    format!("{hex} |{ascii}|")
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
        let p = vec![(PathBuf::from("/p"), vec![1u8, 2, 3])];
        assert!(repro_delta(&m, &m, &p, &p).is_none());
    }

    #[test]
    fn manifest_drift_shows_changed_line() {
        let a = vec![manifest("aaaa")];
        let b = vec![manifest("bbbb")];
        let p: Vec<(PathBuf, Vec<u8>)> = vec![];
        let report = repro_delta(&a, &b, &p, &p).expect("divergence");
        assert!(report.contains("manifest 0"), "{report}");
        assert!(report.contains("- "), "should show removed line: {report}");
        assert!(report.contains("+ "), "should show added line: {report}");
        assert!(report.contains("aaaa") && report.contains("bbbb"), "{report}");
    }

    #[test]
    fn payload_drift_shows_offset_and_hex() {
        let m: Vec<Manifest> = vec![];
        let mut x = vec![0u8; 64];
        let mut y = vec![0u8; 64];
        x[20] = 0xaa;
        y[20] = 0xbb;
        let pa = vec![(PathBuf::from("/p"), x)];
        let pb = vec![(PathBuf::from("/p"), y)];
        let report = repro_delta(&m, &m, &pa, &pb).expect("divergence");
        assert!(report.contains("offset 20"), "{report}");
        assert!(report.contains("aa "), "{report}");
        assert!(report.contains("bb "), "{report}");
        assert!(report.contains('*'), "differing row marked: {report}");
    }

    #[test]
    fn manifest_count_lists_coordinates() {
        let a = vec![manifest("aa")];
        let b: Vec<Manifest> = vec![];
        let p: Vec<(PathBuf, Vec<u8>)> = vec![];
        let report = repro_delta(&a, &b, &p, &p).expect("divergence");
        assert!(report.contains("manifest count diverged"), "{report}");
        assert!(report.contains("foo/"), "{report}");
    }

    #[test]
    fn report_is_capped() {
        // Two payloads that differ across a huge run of bytes still cap.
        let m: Vec<Manifest> = vec![];
        let a = vec![(PathBuf::from("/p"), vec![0u8; 1 << 16])];
        let b = vec![(PathBuf::from("/p"), vec![1u8; 1 << 16])];
        let report = repro_delta(&m, &m, &a, &b).expect("divergence");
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
}
