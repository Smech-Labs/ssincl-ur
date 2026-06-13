//! Tier 1 of the detection ladder: `SPDX-License-Identifier:`
//! tag short-circuit.
//!
//! Per `docs/components/license-mcp.md`: a declared SPDX tag is
//! the authoritative answer for the file. No askalono, no agent,
//! no "verify against the LICENSE file." This module's job is
//! purely to find the tag(s) in a file's bytes, strip the
//! comment-marker noise, validate the extracted expression
//! against the SPDX grammar, and report the result.
//!
//! Scan strategy: scan the entire file, not just the first ~N
//! lines. The cost is trivial (license-mcp caps individual
//! submissions at ~1 MiB) and exhaustive scanning is the project
//! invariant -- no skip-list at the walker layer.
//!
//! Multiple tags within one file: the common case is one tag
//! per file (the kernel convention). Multiple identical tags
//! are silently collapsed to one Found. Multiple inconsistent
//! tags surface as Conflict so the caller can decide how to
//! report it -- license-mcp records the bytes faithfully rather
//! than guessing which one upstream "meant."
//!
//! Invalid expressions (operator typo, false-positive substring
//! match like "see ../LICENSE for SPDX-License-Identifier: ...
//! declaration") are dropped on the floor -- the spdx crate's
//! validator is the backstop. A file with only invalid candidate
//! tags reports None, falling through to tier 2.

/// The marker we scan for. Case-sensitive per the SPDX file
/// format spec.
const TAG: &[u8] = b"SPDX-License-Identifier:";

/// Outcome of an SPDX-tag scan for a single file's bytes.
///
/// Three variants on purpose, no `Result`: a `Conflict` is not
/// an error -- it's a state the caller must handle (record both
/// expressions in the per-file report, surface a warning, etc.).
/// Wrapping it in `Result` would imply "this is an error
/// condition" and push the caller toward `?` propagation that
/// loses the information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpdxTagOutcome {
    /// No valid SPDX tag found in the file. Caller falls through
    /// to tier 2 (askalono builtin store).
    None,
    /// Exactly one canonical SPDX expression declared (possibly
    /// repeated identically). The string is the verbatim
    /// expression after comment-marker stripping; it has passed
    /// `spdx::Expression::parse`.
    Found(String),
    /// Two or more *different* valid SPDX expressions declared
    /// in the same file. Returned in scan order; duplicates
    /// removed. Caller decides how to render this -- usually
    /// "record both, flag for review."
    Conflict(Vec<String>),
}

/// Scan `bytes` for `SPDX-License-Identifier:` tags and
/// classify the outcome.
///
/// See the module docs for the matching rules.
pub fn detect_spdx_tag(bytes: &[u8]) -> SpdxTagOutcome {
    let mut found_in_order: Vec<String> = Vec::new();
    for line in iter_lines(bytes) {
        if let Some(expr) = extract_spdx_expression_from_line(line) {
            if !found_in_order.iter().any(|f| f == &expr) {
                found_in_order.push(expr);
            }
        }
    }
    match found_in_order.len() {
        0 => SpdxTagOutcome::None,
        1 => SpdxTagOutcome::Found(found_in_order.into_iter().next().unwrap()),
        _ => SpdxTagOutcome::Conflict(found_in_order),
    }
}

/// Iterate `bytes` line by line. Handles LF and CRLF; the final
/// line is yielded whether or not it has a trailing newline.
/// Operates on bytes, not UTF-8 -- a file with non-UTF-8 noise
/// between SPDX-tagged comment lines still gets its tags read.
fn iter_lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// If `line` contains a `SPDX-License-Identifier:` marker and
/// the text after it parses as a valid SPDX expression, return
/// the cleaned expression. Otherwise return None.
fn extract_spdx_expression_from_line(line: &[u8]) -> Option<String> {
    let pos = find_subslice(line, TAG)?;
    let after = &line[pos + TAG.len()..];
    // The expression payload must be valid UTF-8 (it's an SPDX
    // identifier; SPDX identifiers are ASCII). A non-UTF-8 line
    // that happened to contain the tag bytes is treated as no
    // match.
    let expr_raw = std::str::from_utf8(after).ok()?;
    let cleaned = strip_comment_terminators(expr_raw.trim());
    if cleaned.is_empty() {
        return None;
    }
    // spdx::Expression::parse_mode with Lax is the backstop
    // against false positives: a substring match like
    //   // see LICENSE for the SPDX-License-Identifier: ...
    // produces a payload that fails parsing and gets dropped.
    //
    // Lax mode (not Strict) is intentional: Linux-kernel-style
    // tags use the deprecated `GPL-2.0` form (no `-only` /
    // `-or-later` suffix). Strict mode rejects deprecated
    // identifiers; that would silently drop kernel-derived
    // headers, which is exactly the case license-mcp must
    // handle. The "trust upstream SPDX" invariant means we
    // accept their declared identifier even when SPDX has since
    // deprecated it in favor of a more precise form.
    spdx::Expression::parse_mode(cleaned, spdx::ParseMode::LAX).ok()?;
    Some(cleaned.to_string())
}

/// Strip the common close-of-comment markers a developer might
/// have left at the end of an SPDX-tag line. Whitespace around
/// the marker is trimmed too. Markers covered:
///   `*/`   -- C / C++ / CSS / Java / Rust block-comment close
///   `-->`  -- HTML / XML comment close
///
/// Per-line `#`, `//`, `--`, `;`, `*` leading markers don't
/// need stripping: they appear *before* the tag, and the tag
/// search already skips over them by virtue of operating on
/// "everything after the tag marker."
fn strip_comment_terminators(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_suffix("*/").unwrap_or(s).trim_end();
    
    (s.strip_suffix("-->").unwrap_or(s).trim_end()) as _
}

/// `slice::windows`-based subslice search. License-mcp caps
/// individual submissions at ~1 MiB and the tag is 24 bytes, so
/// the O(n*m) is irrelevant; avoids pulling `memchr` into the
/// scaffold.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_subslice_boundaries() {
        // present, absent, and the equal-length case the `<` guard admits
        // (a full-length needle must still be found, so `< -> ==`/`<=`
        // that early-return None on equal lengths are killed).
        assert_eq!(find_subslice(b"hello world", b"o w"), Some(4));
        assert_eq!(find_subslice(b"hello", b"zz"), None);
        assert_eq!(find_subslice(b"abc", b"abc"), Some(0));
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        // empty needle short-circuits to None; `|| -> &&` would fall
        // through to windows(0) and panic.
        assert_eq!(find_subslice(b"hello", b""), None);
    }

    #[test]
    fn no_tag_returns_none() {
        assert_eq!(detect_spdx_tag(b""), SpdxTagOutcome::None);
        assert_eq!(
            detect_spdx_tag(b"int main(void) { return 0; }\n"),
            SpdxTagOutcome::None
        );
    }

    #[test]
    fn kernel_style_c_comment_tag() {
        // The Linux-kernel canonical shape.
        let src = b"// SPDX-License-Identifier: GPL-2.0\n\
                    #include <linux/kernel.h>\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("GPL-2.0".into())
        );
    }

    #[test]
    fn c_block_comment_with_trailing_close() {
        let src = b"/* SPDX-License-Identifier: MIT */\n\
                    int x;\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("MIT".into())
        );
    }

    #[test]
    fn python_shell_hash_comment_tag() {
        let src = b"#!/usr/bin/env python3\n\
                    # SPDX-License-Identifier: Apache-2.0\n\
                    import sys\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("Apache-2.0".into())
        );
    }

    #[test]
    fn html_comment_tag_with_trailing_close() {
        let src = b"<!DOCTYPE html>\n\
                    <!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("CC-BY-SA-4.0".into())
        );
    }

    #[test]
    fn lua_sql_double_dash_comment_tag() {
        let src = b"-- SPDX-License-Identifier: MIT\n\
                    -- module: foo\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("MIT".into())
        );
    }

    #[test]
    fn lisp_semicolon_comment_tag() {
        let src = b";; SPDX-License-Identifier: GPL-3.0-or-later\n\
                    (defun foo () nil)\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("GPL-3.0-or-later".into())
        );
    }

    #[test]
    fn multiline_block_comment_continuation_marker() {
        // The classic C `/* ... \n * SPDX... \n */` shape.
        let src = b"/*\n\
                    * SPDX-License-Identifier: LGPL-2.1-or-later\n\
                    *\n\
                    * Copyright (C) 2026 someone\n\
                    */\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("LGPL-2.1-or-later".into())
        );
    }

    #[test]
    fn compound_expression_with_parentheses() {
        let src = b"// SPDX-License-Identifier: (MIT OR Apache-2.0)\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("(MIT OR Apache-2.0)".into())
        );
    }

    #[test]
    fn with_exception_clause() {
        let src = b"// SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("GPL-2.0 WITH Linux-syscall-note".into())
        );
    }

    #[test]
    fn crlf_line_endings_handled() {
        let src = b"// SPDX-License-Identifier: BSD-3-Clause\r\n\
                    int main(void) { return 0; }\r\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("BSD-3-Clause".into())
        );
    }

    #[test]
    fn tag_on_last_line_without_trailing_newline() {
        let src = b"# header\n# SPDX-License-Identifier: ISC";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("ISC".into())
        );
    }

    #[test]
    fn multiple_identical_tags_collapse_to_one_found() {
        // A multi-file concatenation (rare but happens with
        // amalgamated headers) where the same tag appears twice
        // is not a conflict.
        let src = b"// SPDX-License-Identifier: MIT\n\
                    // ...\n\
                    // SPDX-License-Identifier: MIT\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("MIT".into())
        );
    }

    #[test]
    fn multiple_different_tags_surface_as_conflict() {
        let src = b"// SPDX-License-Identifier: MIT\n\
                    /* SPDX-License-Identifier: GPL-3.0-or-later */\n";
        let outcome = detect_spdx_tag(src);
        match outcome {
            SpdxTagOutcome::Conflict(found) => {
                assert_eq!(found.len(), 2, "found = {found:?}");
                assert!(found.contains(&"MIT".to_string()));
                assert!(found.contains(&"GPL-3.0-or-later".to_string()));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn conflict_preserves_scan_order_and_dedupes() {
        // A repeated B between two A's should yield [A, B], not
        // [A, B, A] -- dedupe runs as we go.
        let src = b"// SPDX-License-Identifier: MIT\n\
                    // SPDX-License-Identifier: Apache-2.0\n\
                    // SPDX-License-Identifier: Apache-2.0\n\
                    // SPDX-License-Identifier: MIT\n";
        match detect_spdx_tag(src) {
            SpdxTagOutcome::Conflict(found) => {
                assert_eq!(
                    found,
                    vec!["MIT".to_string(), "Apache-2.0".to_string()]
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn empty_payload_after_marker_is_ignored() {
        // `SPDX-License-Identifier:` with nothing after it isn't
        // a valid declaration; treat as not-found and fall
        // through.
        let src = b"// SPDX-License-Identifier:\n\
                    int x;\n";
        assert_eq!(detect_spdx_tag(src), SpdxTagOutcome::None);
    }

    #[test]
    fn whitespace_only_payload_is_ignored() {
        let src = b"// SPDX-License-Identifier:   \t  \n";
        assert_eq!(detect_spdx_tag(src), SpdxTagOutcome::None);
    }

    #[test]
    fn invalid_spdx_expression_is_dropped_silently() {
        // The spdx crate rejects the payload (a real-license
        // string followed by free-form prose).
        let src = b"// see LICENSE for the SPDX-License-Identifier: GPL-2.0 declaration\n";
        assert_eq!(detect_spdx_tag(src), SpdxTagOutcome::None);
    }

    #[test]
    fn typo_in_spdx_identifier_is_dropped() {
        // GPL-99.0 is not a registered SPDX license; parse
        // fails; tag is treated as not found.
        let src = b"// SPDX-License-Identifier: GPL-99.0\n";
        assert_eq!(detect_spdx_tag(src), SpdxTagOutcome::None);
    }

    #[test]
    fn binary_file_with_no_tag_returns_none() {
        // Random NUL-laden bytes (simulating a small binary
        // asset) should not crash, should report None.
        let mut src = vec![0u8; 256];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i * 7) as u8;
        }
        assert_eq!(detect_spdx_tag(&src), SpdxTagOutcome::None);
    }

    #[test]
    fn binary_file_with_embedded_tag_string_is_still_found() {
        // If a compiled .so or .o file embeds the tag as a
        // string constant (rare but legitimate -- some build
        // systems emit license-tagging strings into the
        // binary), we should still detect it. Determinism +
        // "scan every file" trump heuristic "this looks like
        // a binary, skip it." Aggregation policy can choose to
        // ignore binaries by file extension at a higher layer.
        let mut src: Vec<u8> = vec![0, 1, 2, 3, 0xff, 0xfe];
        src.extend_from_slice(b"SPDX-License-Identifier: MIT\n");
        src.extend(std::iter::repeat_n(0u8, 16));
        assert_eq!(
            detect_spdx_tag(&src),
            SpdxTagOutcome::Found("MIT".into())
        );
    }

    #[test]
    fn tag_surrounded_by_non_utf8_payload_falls_back_to_none() {
        // The payload after the tag marker isn't valid UTF-8 ->
        // we can't parse the expression -> drop it. Sketchy
        // corner case but better defined-and-tested than not.
        let mut src: Vec<u8> = b"// SPDX-License-Identifier: ".to_vec();
        src.extend_from_slice(&[0xc3, 0x28, 0xa0, 0xa1]); // invalid UTF-8
        src.push(b'\n');
        assert_eq!(detect_spdx_tag(&src), SpdxTagOutcome::None);
    }

    #[test]
    fn tag_at_very_start_of_file_no_comment_marker() {
        // Pathological: a plain-text file (e.g. a one-line
        // README the author tagged directly). Still valid -- the
        // marker is the trigger, comment syntax is incidental.
        let src = b"SPDX-License-Identifier: MIT\n";
        assert_eq!(
            detect_spdx_tag(src),
            SpdxTagOutcome::Found("MIT".into())
        );
    }
}
