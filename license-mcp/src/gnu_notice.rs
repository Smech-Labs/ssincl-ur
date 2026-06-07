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
//! - exception language is present ("as a special exception",
//!   "additional permissions", "runtime library exception"): the
//!   notice carries a WITH rider this parser does not identify, and
//!   claiming the bare license would erase it;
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
    // Normalize: lowercase, every non-alphanumeric run becomes one
    // space. Comment markers, line breaks, and punctuation all
    // disappear, so `## the terms of the GNU ...` parses the same
    // as prose. Version dots survive via a special case.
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

    // A WITH rider we cannot identify: abstain rather than erase it.
    const EXCEPTION_CUES: &[&str] = &[
        "as a special exception",
        "additional permissions",
        "runtime library exception",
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

/// `Some(len)` when `text` starts with `prefix`.
fn prefix_len(text: &str, prefix: &str) -> Option<usize> {
    text.starts_with(prefix).then_some(prefix.len())
}

/// First `version <digits[.digits]>` in `window`; "either version
/// 3 of the license" and bare "version 2.1" both parse.
fn find_version(window: &str) -> Option<String> {
    let idx = window.find("version ")?;
    let digits: String = window[idx + "version ".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let trimmed = digits.trim_end_matches('.');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
