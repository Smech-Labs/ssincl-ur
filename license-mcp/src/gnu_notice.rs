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
//! A grant is a family mention (`GNU General Public License`, `GNU
//! GPL`, bare `GPL`/`LGPL`/`AGPL`, ...) directly preceded by grant
//! phrasing ("the terms of the", "licensed under", "released
//! under", ...). "See the GNU GPL for more details" and "a copy of
//! the GNU GPL" are mentions, not grants. The version follows the
//! family (`version 2`, `v2`, `2.0`, `GPLv2+`) or precedes it in the
//! kernel's "the terms of version 2 of the GNU General Public
//! License".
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
//!   "Lesser ... version 2" with no later-clause -- Lesser v2 does not
//!   exist; with "or any later version" it reads as LGPL-2.0-or-later);
//! - more than one grant is found without dual-licensing phrasing;
//! - the text names a non-GNU license too ("alternatively ...", "MIT
//!   license", "with the exception of ...", or dual phrasing around a
//!   single GNU grant): booking the GNU half alone would drop it.

/// A WITH rider we cannot identify: abstain rather than erase it.
///
/// Phrased many ways in the wild, and the cue has to catch all of
/// them -- a missed rider means booking the bare license and losing
/// the grant. "additional permission" is singular on purpose: it
/// also matches the plural, and MySQL's "grant you an additional
/// permission to link" is 4895 files on its own. glibc writes "in
/// addition to the permissions in the GNU LGPL ... unlimited
/// permission to link".
pub(crate) const EXCEPTION_CUES: &[&str] = &[
    "as a special exception",
    "additional permission",
    "in addition to the permissions",
    "unlimited permission to link",
    "runtime library exception",
    "licensed under separate terms",
    "separately licensed software",
];

/// Phrasing that makes two grants alternatives rather than a
/// conflict.
const DUAL_CUES: &[&str] = &["under either", "dual licensed", "terms of either"];

/// Detect the GNU notice grammar in `bytes`. Returns the SPDX
/// expression (possibly an `A OR B` dual) or None to fall through.
pub fn detect_gnu_notice(bytes: &[u8]) -> Option<String> {
    detect_normalized(&normalize_notice(&notice_head(bytes)?))
}

/// [`detect_gnu_notice`] over text already run through
/// [`normalize_notice`].
pub(crate) fn detect_normalized(norm: &str) -> Option<String> {
    if EXCEPTION_CUES.iter().any(|cue| norm.contains(cue)) {
        return None;
    }
    decide(norm, &scan_gnu(norm))
}

/// The head a notice parser reads, decoded by [`decode_text`]. Notices
/// live in headers; 16 KiB covers ltmain.sh-class boilerplate
/// front-loads without scanning megabyte blobs.
pub(crate) fn notice_head(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    let text = decode_text(&bytes[..bytes.len().min(16 * 1024)]);
    (!text.is_empty()).then_some(text)
}

/// `bytes` as text. Valid UTF-8 as is; a text file in a legacy 8-bit
/// encoding (an ISO-8859-1 author name) decoded lossily, so the notice
/// around it still reads; a binary file (a NUL in its first 8 KiB) or
/// a head cut mid-character down to its valid prefix.
pub(crate) fn decode_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(e) => {
            let binary = bytes[..bytes.len().min(8 * 1024)].contains(&0);
            if e.error_len().is_some() && !binary {
                String::from_utf8_lossy(bytes)
            } else {
                std::borrow::Cow::Borrowed(
                    std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
                )
            }
        }
    }
}

/// A second, non-GNU license stated beside the GNU grant. The GNU
/// answer alone would drop it, and whether the two are AND or OR is
/// not something this grammar reads.
const FOREIGN_CUES: &[&str] = &[
    "alternatively",
    "with the exception of",
    "mit license",
    "mit style",
    "bsd license",
    "bsd style",
    "apache license",
    "mozilla public license",
    "artistic license",
];

/// The GNU-only verdict over an already-scanned text.
fn decide(norm: &str, scan: &GnuScan) -> Option<String> {
    let dual = DUAL_CUES.iter().any(|c| norm.contains(c));
    if scan.negated || scan.unresolved || FOREIGN_CUES.iter().any(|c| norm.contains(c)) {
        return None;
    }
    let mut grants = scan.grants.clone();
    // A one-line summary ("Licensed under the GNU GPL Version 2") above
    // the full notice ("either version 2 ... or any later version")
    // reads as X-only beside X-or-later. The bare version in the summary
    // is shorthand, not an "only"; the full notice states the terms.
    if let [a, b] = grants.as_slice() {
        let base = |g: &str| g.strip_suffix("-only").or_else(|| g.strip_suffix("-or-later")).map(String::from);
        if a != b && base(a).is_some() && base(a) == base(b) {
            let later = if a.ends_with("-or-later") { a.clone() } else { b.clone() };
            grants = vec![later];
        }
    }
    match grants.len() {
        // A dual cue around one GNU grant means the other half is a
        // license this grammar does not read.
        1 if !dual => grants.pop(),
        2 if dual => {
            grants.sort();
            Some(format!("{} OR {}", grants[0], grants[1]))
        }
        _ => None,
    }
}

/// Every GNU grant found in a normalized text.
#[derive(Debug, Default, Clone)]
pub(crate) struct GnuScan {
    /// Distinct SPDX ids, in first-seen order.
    pub grants: Vec<String>,
    /// A grant-shaped family mention whose version was missing or
    /// unmapped. A caller combining this grammar with another tier
    /// must not treat the text as otherwise license-free.
    pub unresolved: bool,
    /// A grant phrase negated ("this file is NOT licensed under the
    /// GPLv3"): the text is explaining an exception to a license, so
    /// nothing in it is booked.
    pub negated: bool,
}

#[derive(Clone, Copy)]
enum Family {
    Gpl,
    Lesser,
    Library,
    /// Bare `LGPL`: Library for 2.0, Lesser for 2.1 and 3.
    Lgpl,
    Affero,
    Gfdl,
}

/// Family spellings, longest first so `gnu gpl` wins over `gpl`.
/// The abbreviations match at a word boundary only, so `lgpl` never
/// reads as `gpl`.
const FAMILIES: &[(&str, Family)] = &[
    ("gnu lesser general public license", Family::Lesser),
    ("gnu library general public license", Family::Library),
    ("gnu affero general public license", Family::Affero),
    ("gnu general public license", Family::Gpl),
    ("gnu free documentation license", Family::Gfdl),
    ("gnu public license", Family::Gpl),
    ("gnu lgpl", Family::Lgpl),
    ("gnu agpl", Family::Affero),
    ("gnu gpl", Family::Gpl),
    ("gnu fdl", Family::Gfdl),
    ("lgpl", Family::Lgpl),
    ("agpl", Family::Affero),
    ("gfdl", Family::Gfdl),
    ("gpl", Family::Gpl),
];

/// What must immediately precede a family mention for it to be a
/// grant. "or the" and friends continue a list and count only when
/// the text carries dual phrasing.
const GRANT_PREFIXES: &[&str] = &[
    "terms of the ",
    "terms and conditions of the ",
    "terms of either the ",
    "under either the ",
    "licensed under the ",
    "licensed under ",
    "licenced under the ",
    "licenced under ",
    "released under the ",
    "released under ",
    "distributed under the ",
    "distributed under ",
    "available under the ",
    "available under ",
    "provided under the ",
    "modify it under the ",
    "covered by the ",
];
const LIST_PREFIXES: &[&str] = &["or the ", "either the ", "or "];

/// Find every GNU grant in `norm` (output of [`normalize_notice`]).
pub(crate) fn scan_gnu(norm: &str) -> GnuScan {
    let dual = DUAL_CUES.iter().any(|c| norm.contains(c));
    let mut out = GnuScan::default();
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    while i < norm.len() {
        let at_word = i == 0 || bytes[i - 1] == b' ';
        let hit = at_word
            .then(|| {
                FAMILIES
                    .iter()
                    .find(|(p, _)| norm[i..].starts_with(p) && family_ends(&norm[i + p.len()..]))
            })
            .flatten();
        let Some(&(phrase, family)) = hit else {
            i += 1;
            continue;
        };
        let before = &norm[..i];
        let after = &norm[i + phrase.len()..];
        i += phrase.len();

        let version_before = version_before_family(before);
        let prefix = GRANT_PREFIXES.iter().find(|p| before.ends_with(**p));
        let granted = version_before.is_some()
            || prefix.is_some()
            || (dual && LIST_PREFIXES.iter().any(|p| before.ends_with(p)));
        if !granted {
            continue;
        }
        if prefix.is_some_and(|p| before[..before.len() - p.len()].ends_with("not ")) {
            out.negated = true;
            continue;
        }
        match grant_id(family, version_before, after) {
            Some(spdx) => {
                if !out.grants.contains(&spdx) {
                    out.grants.push(spdx);
                }
            }
            None => out.unresolved = true,
        }
    }
    out
}

/// A family word ends at a space, the end of text, or where an
/// attached version starts (`gplv2`, `gpl2+`).
fn family_ends(rest: &str) -> bool {
    match rest.as_bytes().first() {
        None | Some(b' ') => true,
        Some(c) if c.is_ascii_digit() => true,
        Some(b'v') => rest.as_bytes().get(1).is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// "the terms of version 2 of the " -- the kernel's word order.
fn version_before_family(before: &str) -> Option<String> {
    let b = before.strip_suffix(" of the ")?;
    let (head, ver) = b.rsplit_once(' ')?;
    if !(head.ends_with("terms of version") || head.ends_with("under version")) {
        return None;
    }
    version_token(ver).map(|(v, _)| v)
}

/// Map one grant to its SPDX id, or None when the version is missing
/// or does not exist for the family.
fn grant_id(family: Family, version_before: Option<String>, after: &str) -> Option<String> {
    let (version, later, rest) = match version_before {
        Some(v) => (v, later_after_version(after) || any_later(window(after)), after),
        None => {
            let (v, attached_later, rest) = match attached_version(after) {
                Some(found) => found,
                None => find_version(window(after))?,
            };
            (v, attached_later || any_later(window(after)), rest)
        }
    };
    // "version 2 ... or (at your option) version 3" offers a choice the
    // first number alone would erase.
    if !later && names_another_version(window(rest), &version) {
        return None;
    }
    // "version 2 only" beside an unrelated "any later version" is a
    // contradiction, not a later-clause.
    if later && rest.trim_start().starts_with("only") {
        return None;
    }
    // A text that stops inside an "or ..." right after the grant (a
    // stored snippet cut at its cap: "either version 3 of the License,
    // or (at y") may have lost "any later version"; -only is not
    // readable from what is left.
    let end = window(after);
    if !later && after.len() == end.len() && end.len() < 120 && end.contains(" or ") {
        return None;
    }
    let id = match (family, version.as_str()) {
        (Family::Gpl, "1") => "GPL-1.0",
        (Family::Gpl, "2") => "GPL-2.0",
        (Family::Gpl, "3") => "GPL-3.0",
        (Family::Lesser | Family::Lgpl, "2.1") => "LGPL-2.1",
        (Family::Lesser | Family::Lgpl, "3") => "LGPL-3.0",
        // "Lesser ... version 2" does not exist -- version 2 was the
        // Library GPL. With "or any later version" the grant still reads
        // exactly: LGPL-2.0-or-later already covers 2.1 and 3, whichever
        // the author meant (ScanCode and Fedora read it the same way).
        // Without the later-clause it would be a guess; abstain.
        (Family::Lesser, "2") if later => "LGPL-2.0",
        (Family::Lesser, _) => return None,
        (Family::Library | Family::Lgpl, "2") => "LGPL-2.0",
        (Family::Affero, "3") => "AGPL-3.0",
        (Family::Affero, "1") => "AGPL-1.0",
        (Family::Gfdl, "1.1") => "GFDL-1.1",
        (Family::Gfdl, "1.2") => "GFDL-1.2",
        (Family::Gfdl, "1.3") => "GFDL-1.3",
        _ => return None,
    };
    Some(format!("{id}-{}", if later { "or-later" } else { "only" }))
}

/// The version + later-clause live within a short window after the
/// family name ("as published by the Free Software Foundation; either
/// version 3 of the License, or ...").
fn window(after: &str) -> &str {
    let mut end = after.len().min(220);
    while !after.is_char_boundary(end) {
        end -= 1;
    }
    &after[..end]
}

/// A version written right after the family: `gplv2`, `gpl v2+`,
/// `gpl 2.0 or later`, `general public license version 2 or later`.
/// Returns (version, later, the text after the version).
fn attached_version(after: &str) -> Option<(String, bool, &str)> {
    let rest = after.strip_prefix(' ').unwrap_or(after);
    let rest = rest
        .strip_prefix("version ")
        .or_else(|| rest.strip_prefix("v "))
        .or_else(|| rest.strip_prefix('v'))
        .unwrap_or(rest);
    let (v, tail) = version_token(rest)?;
    let plus = tail.starts_with('+');
    Some((v, plus || later_after_version(tail.trim_start_matches('+')), tail))
}

/// A `version <n>` in `text` other than `version` itself.
fn names_another_version(text: &str, version: &str) -> bool {
    text.match_indices("version ")
        .filter_map(|(i, m)| version_token(&text[i + m.len()..]))
        .any(|(v, _)| v != version)
}

/// GNAT wraps the clause mid-word: "any later ver-\n-- sion".
fn any_later(window: &str) -> bool {
    window.contains("any later version") || window.contains("any later ver sion")
}

/// "or later", "or any later", "or newer" right after a version.
fn later_after_version(tail: &str) -> bool {
    let tail = tail.strip_prefix(' ').unwrap_or(tail);
    ["or later", "or any later", "or newer"].iter().any(|p| tail.starts_with(p))
}

/// Leading `<digits[.digits]>` of `s` with an exact trailing `.0`
/// dropped, plus the unconsumed rest.
fn version_token(s: &str) -> Option<(String, &str)> {
    let n = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.'))
        .map_or(s.len(), |(i, _)| i);
    let digits = s[..n].trim_end_matches('.');
    let trimmed = digits.strip_suffix(".0").unwrap_or(digits);
    (!trimmed.is_empty() && trimmed.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| (trimmed.to_string(), &s[n..]))
}

/// Lowercase, and collapse every non-alphanumeric run to one space, so
/// comment markers, line breaks, and punctuation all disappear and
/// `## the terms of the GNU ...` parses the same as prose. Version dots
/// survive via a special case, and so does a `+` glued to a word
/// (`GPLv2+`), which is the later-clause.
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
        let keep_plus = c == '+' && i > 0 && chars[i - 1].is_ascii_alphanumeric();
        if c.is_ascii_alphanumeric() || keep_dot || keep_plus {
            norm.push(c.to_ascii_lowercase());
            last_space = false;
        } else if !last_space {
            norm.push(' ');
            last_space = true;
        }
    }
    norm
}

/// First `version <digits[.digits]>` in `window`; "either version
/// 3 of the license" and bare "version 2.1" both parse.
///
/// A trailing `.0` is dropped: upstreams write "version 2" and
/// "version 2.0" for the same license, and the id table is keyed on the
/// short form. Only an exact `.0` goes -- GFDL 1.1 / 1.2 / 1.3 and
/// LGPL 2.1 keep their minor, which is the whole identity of those ids.
///
/// Returns (version, later, the text after the number) where later is
/// an "or later" right after the number ("either version 2 or later").
fn find_version(window: &str) -> Option<(String, bool, &str)> {
    let idx = window.find("version ")?;
    version_token(&window[idx + "version ".len()..])
        .map(|(v, tail)| (v, later_after_version(tail), tail))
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

    /// Two named versions are a choice; booking the first as -only
    /// would erase the other.
    #[test]
    fn a_choice_between_two_versions_abstains() {
        let long = b"/* This program is free software; you can redistribute it and/or \
modify it under the terms of the GNU General Public License as published by the \
Free Software Foundation; either version 2 of the License, or (at your option) \
version 3 of the License. */";
        let qt = b"/* This file may be used under the terms of the GNU General Public \
License version 2.0 or (at your option) version 3 as published by the Free Software \
Foundation. */";
        let attached = b"/* Licensed under the GPLv2 or (at your option) version 3. */";
        assert_eq!(detect_gnu_notice(long), None);
        assert_eq!(detect_gnu_notice(qt), None);
        assert_eq!(detect_gnu_notice(attached), None);
        let later = b"/* modify it under the terms of the GNU General Public License as \
published by the Free Software Foundation; either version 2 of the License, or (at \
your option) any later version. */";
        assert_eq!(detect_gnu_notice(later), Some("GPL-2.0-or-later".into()));
        let only = b"/* modify it under the terms of the GNU General Public License \
version 2 as published by the Free Software Foundation. */";
        assert_eq!(detect_gnu_notice(only), Some("GPL-2.0-only".into()));
    }

    /// The 16 KiB head cap bounds the parser whatever the file looks like.
    #[test]
    fn pathological_inputs_finish_fast_and_book_nothing() {
        let started = std::time::Instant::now();
        let long_line = vec![b'a'; 5 * 1024 * 1024];
        let repeated = "either version ".repeat(70_000).into_bytes();
        let nuls = vec![0u8; 1024 * 1024];
        let mut grants = Vec::new();
        while grants.len() < 1024 * 1024 {
            grants.extend_from_slice(b"licensed under the GNU GPL ");
        }
        for bytes in [&long_line, &repeated, &nuls, &grants] {
            assert_eq!(detect_gnu_notice(bytes), None);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn near_misses_abstain() {
        for text in [
            "/* Licensed under the GNU General Public License version 2 only. Bug reports for any later version of this tool go upstream. */",
            "/* Licensed under the GNU General Public License version 2. Newer releases may move to version 3 or later. */",
            "/* This program is free software under the GNU GPL. See version 2 of the docs. */",
            "/* This file is NOT licensed under the GNU General Public License version 3. */",
        ] {
            assert_eq!(detect_gnu_notice(text.as_bytes()), None, "{text}");
        }
    }

    #[test]
    fn a_latin1_author_name_does_not_hide_the_notice() {
        let latin1 = b"/*\n * Copyright (C) 1999 Jos\xe9 Garc\xeda\n *\n * This program is free software; \
you can redistribute it and/or modify it under the terms of the GNU General Public License \
as published by the Free Software Foundation; either version 2 of the License, or (at your \
option) any later version.\n */\n";
        assert_eq!(detect_gnu_notice(latin1), Some("GPL-2.0-or-later".into()));
        let mut binary = latin1.to_vec();
        binary[3] = 0;
        assert_eq!(detect_gnu_notice(&binary), None);
        assert_eq!(decode_text(b"ab\xc3"), "ab");
        assert_eq!(decode_text(b"\xff\0abc"), "");
        assert_eq!(decode_text(b"Jos\xe9 G"), "Jos\u{fffd} G");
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
    fn sloppy_lesser_v2_reads_only_with_its_later_clause() {
        // "Lesser ... version 2" does not exist; with "any later version"
        // it is LGPL-2.0-or-later, which covers whatever was meant.
        let later = b"under the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation; either version 2 of the License, or \
(at your option) any later version.";
        assert_eq!(detect_gnu_notice(later).as_deref(), Some("LGPL-2.0-or-later"));
        let dotted = b"under the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation; either version 2.0 of the License, or \
(at your option) any later version.";
        assert_eq!(detect_gnu_notice(dotted).as_deref(), Some("LGPL-2.0-or-later"));
        // Without it, which version was meant is a guess.
        let only = b"under the terms of the GNU Lesser General Public License as \
published by the Free Software Foundation; version 2 of the License.";
        assert_eq!(detect_gnu_notice(only), None);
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

    /// GnuPG's notice: "under the terms of either - the GNU LGPL ...
    /// or - the GNU GPL ...". The second grant is introduced by a bare
    /// "or the", which only counts inside dual phrasing.
    #[test]
    fn gnupg_either_list_is_a_dual() {
        let text = b"/* This file is part of GnuPG.
 *
 * GnuPG is free software; you can redistribute and/or modify this
 * part of GnuPG under the terms of either
 *
 *   - the GNU Lesser General Public License as published by the Free
 *     Software Foundation; either version 3 of the License, or (at
 *     your option) any later version.
 *
 * or
 *
 *   - the GNU General Public License as published by the Free
 *     Software Foundation; either version 2 of the License, or (at
 *     your option) any later version.
 *
 * or both in parallel, as here.
 *
 * GnuPG is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 */";
        assert_eq!(
            detect_gnu_notice(text).as_deref(),
            Some("GPL-2.0-or-later OR LGPL-3.0-or-later")
        );
        // dotlock.c appends a BSD alternative: not a two-way dual.
        let mut alt = text.to_vec();
        alt.extend_from_slice(b"\n * ALTERNATIVELY, this file may be distributed under the terms of the following license");
        assert_eq!(detect_gnu_notice(&alt), None);
    }

    #[test]
    fn short_forms_read_exactly() {
        for (text, want) in [
            (&b"this code is licensed under the gnu public license, either version 2 or later"[..], "GPL-2.0-or-later"),
            (b"Released under the GPLv2+.", "GPL-2.0-or-later"),
            (b"Licensed under the GPL v2.", "GPL-2.0-only"),
            (b"licensed under GPL-3.0-or-later", "GPL-3.0-or-later"),
            (b"This library is licensed under the LGPL version 2.1 or later.", "LGPL-2.1-or-later"),
            (b"distributed under the GNU LGPL v2", "LGPL-2.0-only"),
            (b"Licensed under the GNU General Public License, version 3 or later.", "GPL-3.0-or-later"),
            (b"licensed under the AGPLv3+", "AGPL-3.0-or-later"),
        ] {
            assert_eq!(detect_gnu_notice(text).as_deref(), Some(want), "{}", String::from_utf8_lossy(text));
        }
    }

    /// The kernel puts the version before the family: "under the terms
    /// of version 2 of the GNU General Public License".
    #[test]
    fn version_before_the_family() {
        let text = b"This program is free software; you can redistribute it and/or modify it \
under the terms of version 2 of the GNU General Public License as published by the \
Free Software Foundation.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-2.0-only"));
    }

    #[test]
    fn a_mention_is_not_a_grant() {
        for text in [
            &b"You should have received a copy of the GNU GPL v2 along with this program."[..],
            b"This is not the GPLv3 you are looking for.",
            b"The lgplv3 target builds libfoo.",
        ] {
            assert_eq!(detect_gnu_notice(text), None, "{}", String::from_utf8_lossy(text));
        }
        // A mention next to a grant does not add a second grant.
        let text = b"licensed under the GPLv2+. See the GNU General Public License for details.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-2.0-or-later"));
    }

    #[test]
    fn a_second_non_gnu_license_abstains() {
        for text in [
            &b"made available under the GNU Public License version 2, with the exception of \
the lib/foo library which is made available under an MIT-style license."[..],
            b"dual licensed under the GPLv2 and the MIT license",
            b"This file is dual licensed under the GPL-2.0-only; see COPYING.",
        ] {
            assert_eq!(detect_gnu_notice(text), None, "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn a_grant_with_no_version_is_unresolved() {
        let scan = scan_gnu(&normalize_notice("released under the GNU GPL. See COPYING."));
        assert!(scan.grants.is_empty());
        assert!(scan.unresolved);
        let scan = scan_gnu(&normalize_notice("See the GNU GPL for details."));
        assert!(!scan.unresolved);
    }

    #[test]
    fn a_negated_grant_books_nothing() {
        let text = b"# This file is NOT licensed under the GPLv3, which is the license for the rest\n\
# of Samba.\n# Here's the license text for this file:\n\
# This is free and unencumbered software released into the public domain.";
        assert_eq!(detect_gnu_notice(text), None);
        assert!(scan_gnu(&normalize_notice(std::str::from_utf8(text).unwrap())).negated);
    }

    #[test]
    fn a_cut_off_notice_does_not_read_as_only() {
        let cut = b"GNU Make is free software; you can redistribute it and/or modify it under the \
terms of the GNU General Public License as published by the Free Software \
Foundation; either version 3 of the License, or (at y";
        assert_eq!(detect_gnu_notice(cut), None);
    }

    #[test]
    fn gnat_wraps_the_later_clause() {
        let text = b"\
-- GNAT is free software;  you can  redistribute it  and/or modify it under --
-- terms of the  GNU General Public License as published  by the Free Soft- --
-- ware  Foundation;  either version 3,  or (at your option) any later ver- --
-- sion.  GNAT is distributed in the hope that it will be useful, but WITH- --
-- OUT ANY WARRANTY;  without even the  implied warranty of MERCHANTABILITY --
-- or FITNESS FOR A PARTICULAR PURPOSE.                                     --";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-3.0-or-later"));
    }

    #[test]
    fn an_unreadable_second_grant_abstains() {
        let text = b"This software is licensed under the GNU Lesser General Public License v3. \
Recorder is free software: you can redistribute it and/or modify it under the terms of \
the GNU Lesser General Public License as published by the Free Software Foundation, \
either version 2 of the License, or (at your option) any later version.";
        assert_eq!(detect_gnu_notice(text), None);
    }

    /// gnome-control-center: a one-line summary over the full notice.
    #[test]
    fn a_bare_version_summary_defers_to_the_full_notice() {
        let text = b"/* Licensed under the GNU General Public License Version 2
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("GPL-2.0-or-later"));
        // Different versions are still two grants, not a summary.
        let two = b"Licensed under the GNU GPL Version 3. This program is free software; \
you can redistribute it under the terms of the GNU General Public License as published \
by the Free Software Foundation; either version 2 of the License, or (at your option) \
any later version.";
        assert_eq!(detect_gnu_notice(two), None);
    }

    /// gnome-shell's St: "under the terms and conditions of the GNU ...".
    #[test]
    fn terms_and_conditions_is_grant_phrasing() {
        let text = b"This program is free software; you can redistribute it and/or modify it \
under the terms and conditions of the GNU Lesser General Public License, version 2.1, as \
published by the Free Software Foundation.";
        assert_eq!(detect_gnu_notice(text).as_deref(), Some("LGPL-2.1-only"));
    }

    /// There is no GPL 2.1; which license was meant is a human question.
    #[test]
    fn a_gpl_2_1_notice_abstains() {
        let text = b"it under the terms of the GNU General Public License as published by \
the Free Software Foundation; either version 2.1 of the License, or (at your option) any \
later version.";
        assert_eq!(detect_gnu_notice(text), None);
    }
}
