//! Tier 1.5: deterministic GNU license-notice grammar.
//!
//! The standard GNU header notice is machine-readable -- it names
//! its family, version, and later-clause in fixed phrasing:
//!
//! ```text
//! you can redistribute it and/or modify it under the terms of the
//! GNU Lesser General Public License as published by the Free
//! Software Foundation; either version 3 of the License, or (at
//! your option) any later version.
//! ```
//!
//! That is `LGPL-3.0-or-later`, exactly, every time. Fuzzy matching
//! a 6-line notice against a 600-line license body scores in the
//! low-confidence band and burns reviewer time on text a parser
//! reads in microseconds. This tier extracts the grammar fields;
//! askalono stays for actual similarity work.
//!
//! Conservative by design -- it abstains (`None`, fall through to
//! the askalono tiers) whenever:
//! - exception language is present -- "as a special exception",
//!   "additional permission", "in addition to the permissions",
//!   "unlimited permission to link", "runtime library exception",
//!   "licensed under separate terms", "separately licensed software":
//!   the notice carries a WITH rider this parser does not identify,
//!   and claiming the bare license would erase it. The list is broad
//!   on purpose; a missed rider mis-licenses a file, an over-broad
//!   cue only sends it to review;
//! - the version is missing or unmapped (e.g. the sloppy gnulib
//!   "Lesser ... version 2" -- Lesser v2 does not exist);
//! - more than one grant is found without dual-licensing phrasing.

/// Detect the GNU notice grammar in `bytes`. Returns the SPDX
/// expression (possibly an `A OR B` dual) or None to fall through.
pub fn detect_gnu_notice(bytes: &[u8]) -> Option<String> {
    // Notices live in headers; 16 KiB covers ltmain.sh-class
    // boilerplate front-loads without scanning megabyte blobs.
    let head = &bytes[..bytes.len().min(16 * 1024)];
    let text = match std::str::from_utf8(head) {
        Ok(t) => t,
        Err(e) if e.valid_up_to() > 0 => {
            std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return None,
    };
    let norm = normalize_notice(text);

    // A WITH rider we cannot identify: abstain rather than erase it.
    //
    // Phrased many ways in the wild, and the cue has to catch all of
    // them -- a missed rider means booking the bare license and losing
    // the grant. "additional permission" is singular on purpose: it
    // also matches the plural, and MySQL's "grant you an additional
    // permission to link" is 4895 files on its own. glibc writes "in
    // addition to the permissions in the GNU LGPL ... unlimited
    // permission to link".
    const EXCEPTION_CUES: &[&str] = &[
        "as a special exception",
        "additional permission",
        "in addition to the permissions",
        "unlimited permission to link",
        "runtime library exception",
        "licensed under separate terms",
        "separately licensed software",
    ];
    if EXCEPTION_CUES.iter().any(|cue| norm.contains(cue)) {
        return None;
    }

    // "the terms of the GNU <family>" is the invariant core; the
    // dual-license notices phrase it "under either - the terms of
    // the GNU ...", so anchoring on "under the terms" misses them.
    const ANCHOR: &str = "the terms of the gnu ";
    let mut grants: Vec<String> = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = norm[search_from..].find(ANCHOR) {
        let after = search_from + rel + ANCHOR.len();
        search_from = after;
        let rest = &norm[after..];

        let (family, fam_len) = if let Some(l) = prefix_len(rest, "lesser general public license")
        {
            (Family::Lesser, l)
        } else if let Some(l) = prefix_len(rest, "library general public license") {
            (Family::Library, l)
        } else if let Some(l) = prefix_len(rest, "affero general public license") {
            (Family::Affero, l)
        } else if let Some(l) = prefix_len(rest, "general public license") {
            (Family::Gpl, l)
        } else if let Some(l) = prefix_len(rest, "free documentation license") {
            (Family::Gfdl, l)
        } else {
            continue;
        };

        // The version + later-clause live within a short window
        // after the family name ("as published by the Free Software
        // Foundation; either version 3 of the License, or ...").
        let window_end = rest.len().min(fam_len + 220);
        let window = &rest[fam_len..window_end];
        let Some(version) = find_version(window) else { continue };
        let later = window.contains("any later version");

        let id = match (family, version.as_str()) {
            (Family::Gpl, "1") => "GPL-1.0",
            (Family::Gpl, "2") => "GPL-2.0",
            (Family::Gpl, "3") => "GPL-3.0",
            (Family::Lesser, "2.1") => "LGPL-2.1",
            (Family::Lesser, "3") => "LGPL-3.0",
            // "Lesser ... version 2" does not exist (that is the
            // Library GPL); sloppy upstream text -- abstain on this
            // grant rather than guess.
            (Family::Lesser, _) => continue,
            (Family::Library, "2") => "LGPL-2.0",
            (Family::Affero, "3") => "AGPL-3.0",
            (Family::Affero, "1") => "AGPL-1.0",
            (Family::Gfdl, "1.1") => "GFDL-1.1",
            (Family::Gfdl, "1.2") => "GFDL-1.2",
            (Family::Gfdl, "1.3") => "GFDL-1.3",
            _ => continue,
        };
        let spdx = format!("{id}-{}", if later { "or-later" } else { "only" });
        if !grants.contains(&spdx) {
            grants.push(spdx);
        }
    }

    match grants.len() {
        1 => grants.pop(),
        2 if norm.contains("under either") || norm.contains("dual licensed") => {
            grants.sort();
            Some(format!("{} OR {}", grants[0], grants[1]))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Family {
    Gpl,
    Lesser,
    Library,
    Affero,
    Gfdl,
}

/// Lowercase, and collapse every non-alphanumeric run to one space, so
/// comment markers, line breaks, and punctuation all disappear and
/// `## the terms of the GNU ...` parses the same as prose. Version dots
/// survive via a special case.
///
/// Public so diagnostics can bucket notices this parser declines
/// against the same text the parser saw, rather than a lookalike.
pub fn normalize_notice(text: &str) -> String {
    let mut norm = String::with_capacity(text.len());
    let mut last_space = true;
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let keep_dot = c == '.'
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_digit()
            && chars[i + 1].is_ascii_digit();
        if c.is_ascii_alphanumeric() || keep_dot {
            norm.push(c.to_ascii_lowercase());
            last_space = false;
        } else if !last_space {
            norm.push(' ');
            last_space = true;
        }
    }
    norm
}

/// `Some(len)` when `text` starts with `prefix`.
fn prefix_len(text: &str, prefix: &str) -> Option<usize> {
    text.starts_with(prefix).then_some(prefix.len())
}

/// First `version <digits[.digits]>` in `window`; "either version
/// 3 of the license" and bare "version 2.1" both parse.
///
/// A trailing `.0` is dropped: upstreams write "version 2" and
/// "version 2.0" for the same license, and the id table is keyed on the
/// short form. Only an exact `.0` goes -- GFDL 1.1 / 1.2 / 1.3 and
/// LGPL 2.1 keep their minor, which is the whole identity of those ids.
fn find_version(window: &str) -> Option<String> {
    let idx = window.find("version ")?;
    let digits: String = window[idx + "version ".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let trimmed = digits.trim_end_matches('.');
    let trimmed = trimmed.strip_suffix(".0").unwrap_or(trimmed);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rider is phrased many ways, and a missed one means booking
    /// the bare license and losing the grant. These three shapes are
    /// live-journal cases the original plural-only cue let through:
    /// MySQL 4895 files, glibc 64 already mis-booked before this.
    #[test]
    fn linking_riders_abstain_however_they_are_phrased() {
        let mysql = b"/* This program is free software; you can redistribute it and/or \
modify it under the terms of the GNU General Public License, version 2.0, as \
published by the Free Software Foundation. This program is also distributed with \
certain software that is licensed under separate terms. The authors of MySQL hereby \
grant you an additional permission to link the program. */";
        let glibc = b"/* The GNU C Library is free software; you can redistribute it and/or \
modify it under the terms of the GNU Lesser General Public License as published by \
the Free Software Foundation; either version 2.1 of the License, or (at your \
option) any later version. In addition to the permissions in the GNU Lesser General \
Public License, the Free Software Foundation gives you unlimited permission to link \
the compiled version of this file with other programs. */";
        let libtool = b"/* As a special exception to the GNU General Public License, if you \
distribute this file as part of a program that is built using GNU Libtool, you may \
include this file under the same distribution terms that you use for the rest of \
that program. This program is free software; you can redistribute it and/or modify \
it under the terms of the GNU General Public License as published by the Free \
Software Foundation; either version 2 of the License, or (at your option) any later \
version. */";
        for (name, bytes) in [("mysql", &mysql[..]), ("glibc", &glibc[..]), ("libtool", &libtool[..])] {
            assert_eq!(detect_gnu_notice(bytes), None, "{name} rider was not caught");
        }
    }

    /// Upstreams write "version 2" and "version 2.0" for the same
    /// license. The id table is keyed on the short form, so the long
    /// form used to fall through and land in the review queue -- 4917
    /// rows of it on the live journal.
    #[test]
    fn dotted_zero_version_is_the_same_license() {
        let short = b"/* This program is free software; you can redistribute it and/or \
modify it under the terms of the GNU General Public License as published by the \
Free Software Foundation; either version 2 of the License, or (at your option) \
any later version. */";
        let dotted = b"/* This program is free software; you can redistribute it and/or \
modify it under the terms of the GNU General Public License as published by the \
Free Software Foundation; either version 2.0 of the License, or (at your option) \
any later version. */";
        assert_eq!(detect_gnu_notice(short), Some("GPL-2.0-or-later".into()));
        assert_eq!(detect_gnu_notice(dotted), detect_gnu_notice(short));
    }

    /// Only an exact trailing .0 goes: the minor IS the identity for
    /// GFDL 1.1/1.2/1.3 and LGPL 2.1, and stripping it would book the
    /// wrong license.
    #[test]
    fn a_meaningful_minor_version_is_never_stripped() {
        let lgpl = b"/* This library is free software; you can redistribute it and/or \
modify it under the terms of the GNU Lesser General Public License as published by \
the Free Software Foundation; either version 2.1 of the License, or (at your \
option) any later version. */";
        assert_eq!(detect_gnu_notice(lgpl), Some("LGPL-2.1-or-later".into()));
        let gfdl = b"/* Permission is granted to copy, distribute and/or modify this \
document under the terms of the GNU Free Documentation License, Version 1.3 or any \
later version published by the Free Software Foundation. */";
        assert_eq!(detect_gnu_notice(gfdl), Some("GFDL-1.3-or-later".into()));
    }

    #[test]
    fn lgpl3_or_later_hash_comments() {
        // The exact shape that prompted this tier.
        let text = b"\
## This file is free software; you can redistribute it and/or modify it under
## the terms of the GNU Lesser General Public License as published by the
## Free Software Foundation; either version 3 of the License, or (at your
## option) any later version.
";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("LGPL-3.0-or-later")
        );
    }

    #[test]
    fn gpl2_only_c_comments() {
        let text = b"\
/* This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */
";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-2.0-only"));
    }

    #[test]
    fn gpl3_or_later_plain() {
        let text = b"This program is free software: you can redistribute it and/or modify \
it under the terms of the GNU General Public License as published by \
the Free Software Foundation, either version 3 of the License, or \
(at your option) any later version.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("GPL-3.0-or-later")
        );
    }

    #[test]
    fn library_gpl_v2_maps_to_lgpl_2_0() {
        let text = b"under the terms of the GNU Library General Public License as \
published by the Free Software Foundation; either version 2, or (at your \
option) any later version.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("LGPL-2.0-or-later")
        );
    }

    #[test]
    fn agpl3() {
        let text = b"under the terms of the GNU Affero General Public License as \
published by the Free Software Foundation, either version 3 of the License, \
or (at your option) any later version.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("AGPL-3.0-or-later")
        );
    }

    #[test]
    fn gnulib_dual_or_join() {
        // The gnulib unicode-tables dual notice.
        let text = b"This file is free software. It is dual-licensed under \
\"the GNU LGPLv3+ or the GNU GPLv2+\". You can redistribute it and/or modify \
it under either - the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation, either version 3, or (at your \
option) any later version, or - the terms of the GNU General Public License \
as published by the Free Software Foundation; either version 2, or (at your \
option) any later version.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("GPL-2.0-or-later OR LGPL-3.0-or-later")
        );
    }

    #[test]
    fn exception_language_abstains() {
        // libatomic-class: GPL-3.0+ WITH GCC-exception-3.1 -- claiming
        // the bare license would erase the rider.
        let text = b"under the terms of the GNU General Public License as published \
by the Free Software Foundation; either version 3 of the License, or (at your \
option) any later version. Under Section 7 of GPL version 3, you are granted \
additional permissions described in the GCC Runtime Library Exception, version 3.1.";
        assert_eq!(detect_gnu_notice(text), None);
        let text2 = b"under the terms of the GNU General Public License as published by \
the Free Software Foundation; either version 2 of the License. As a special \
exception to the GNU General Public License, if you distribute this file as part \
of a program that is built using GNU Libtool, you may include it under the same \
distribution terms.";
        assert_eq!(detect_gnu_notice(text2), None);
    }

    #[test]
    fn sloppy_lesser_v2_abstains() {
        // "Lesser ... version 2" does not exist; do not guess.
        let text = b"under the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation; either version 2 of the License, or \
(at your option) any later version.";
        assert_eq!(detect_gnu_notice(text), None);
    }

    #[test]
    fn unrelated_text_and_binaries_abstain() {
        assert_eq!(detect_gnu_notice(b"int main(void) { return 0; }"), None);
        assert_eq!(
            detect_gnu_notice(b"see the GNU General Public License for more details."),
            None
        );
        assert_eq!(detect_gnu_notice(&[0xff, 0xfe, 0x00]), None);
    }

    #[test]
    fn gfdl_13() {
        let text = b"Permission is granted to copy, distribute and/or modify this \
document under the terms of the GNU Free Documentation License, Version 1.3 or \
any later version published by the Free Software Foundation.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("GFDL-1.3-or-later")
        );
    }

    #[test]
    fn two_grants_without_dual_phrasing_abstain() {
        let text = b"under the terms of the GNU General Public License as published by \
the Free Software Foundation; either version 2 of the License. Some other part is \
under the terms of the GNU General Public License as published by the Free Software \
Foundation; either version 3 of the License.";
        assert_eq!(detect_gnu_notice(text), None);
    }

    // Each of these maps a (family, version) arm that no other test
    // exercises; deleting the arm drops to `_ => continue` and yields None.
    #[test]
    fn gpl_version_1_maps_to_gpl_1_0() {
        let text = b"under the terms of the GNU General Public License as published by \
the Free Software Foundation; version 1 of the License.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-1.0-only"));
    }

    #[test]
    fn lesser_version_2_1_maps_to_lgpl_2_1() {
        // Also pins keep_dot: "2.1" must survive normalization as one token.
        let text = b"under the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation; either version 2.1 of the License, or \
(at your option) any later version.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("LGPL-2.1-or-later"));
    }

    #[test]
    fn affero_version_1_maps_to_agpl_1_0() {
        let text = b"under the terms of the GNU Affero General Public License as \
published by the Free Software Foundation; version 1 of the License.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("AGPL-1.0-only"));
    }

    #[test]
    fn gfdl_1_1_and_1_2_map() {
        let t11 = b"under the terms of the GNU Free Documentation License, Version 1.1 \
published by the Free Software Foundation.";
        assert_eq!(detect_gnu_notice(t11).as_deref(), Some("GFDL-1.1-only"));
        let t12 = b"under the terms of the GNU Free Documentation License, Version 1.2 \
published by the Free Software Foundation.";
        assert_eq!(detect_gnu_notice(t12).as_deref(), Some("GFDL-1.2-only"));
    }

    // Dual-grant join keyed on "under either" alone (no "dual licensed"
    // cue): the `||` in the len==2 arm must accept either cue. `|| -> &&`
    // would demand both and fall through to None.
    #[test]
    fn dual_join_on_under_either_cue_alone() {
        let text = b"You can redistribute it and/or modify it under either - the terms \
of the GNU Lesser General Public License as published by the Free Software Foundation, \
either version 3, or (at your option) any later version, or - the terms of the GNU \
General Public License as published by the Free Software Foundation; either version 2, \
or (at your option) any later version.";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("GPL-2.0-or-later OR LGPL-3.0-or-later")
        );
    }

    // Head cap (16 * 1024): a notice that begins past 1 KiB but within
    // 16 KiB must still be found. `* -> +` shrinks the window to 1040
    // bytes and the notice is truncated away.
    #[test]
    fn notice_past_one_kib_but_within_window_is_found() {
        let mut text = vec![b'x'; 1100];
        text.extend_from_slice(
            b"\nit under the terms of the GNU General Public License as published by \
the Free Software Foundation, either version 3 of the License, or (at your option) \
any later version.",
        );
        assert_eq!(detect_gnu_notice(&text).as_deref(), Some("GPL-3.0-or-later"));
    }

    // Valid UTF-8 prefix then an invalid byte: the recovery arm
    // (valid_up_to() > 0) must reparse the good prefix and still detect.
    #[test]
    fn invalid_utf8_tail_recovers_valid_prefix() {
        let mut text = b"it under the terms of the GNU General Public License as published \
by the Free Software Foundation, either version 3 of the License, or (at your option) \
any later version."
            .to_vec();
        text.push(0xff);
        assert_eq!(detect_gnu_notice(&text).as_deref(), Some("GPL-3.0-or-later"));
    }

    // keep_dot index guard (i > 0): a leading '.' must not underflow the
    // i-1 lookup. `i > 0 -> i >= 0` panics on subtract-overflow here.
    #[test]
    fn leading_dot_does_not_underflow() {
        assert_eq!(detect_gnu_notice(b".."), None);
        assert_eq!(detect_gnu_notice(b".0abc"), None);
    }

    // window after the family name is bounded (fam_len + 220): a version
    // that sits far past the family name must NOT be attached to it.
    // `+ -> *` widens the window to the whole tail and wrongly grabs it.
    #[test]
    fn version_far_past_family_name_is_not_attached() {
        let mut text =
            b"it under the terms of the GNU General Public License ".to_vec();
        text.extend_from_slice(&b"padding ".repeat(30));
        text.extend_from_slice(b"version 2 of the License.");
        assert_eq!(detect_gnu_notice(&text), None);
    }
}
