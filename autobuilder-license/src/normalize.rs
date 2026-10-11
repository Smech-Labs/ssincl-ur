//! Canonical form of a license notice, for grouping equivalent evidence.
//!
//! Distinct from askalono's internal preprocessing: that runs inside the
//! matcher and its output is never surfaced. This one produces a stable
//! *key* two notices share when they differ only in copyright holder,
//! year, comment syntax, or line wrapping -- the axes along which the
//! same boilerplate varies across a source tree.
//!
//! Deliberately conservative. Over-normalizing would merge notices that
//! grant different terms, and a curator resolving the merged group would
//! then mislabel every file behind it. Only attribution lines and
//! formatting scaffolding come out; nothing that carries a grant.

/// Fold `text` to its grouping key. Empty when nothing survives, which
/// callers should treat as "no groupable evidence" rather than as a key
/// (every non-license file would otherwise share one giant group).
pub fn normalize_for_grouping(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for raw in text.lines() {
        let line = strip_comment_scaffold(raw);
        if line.is_empty() || is_attribution_line(line) {
            continue;
        }
        for word in line.split_whitespace() {
            let folded = fold_word(word);
            if folded.is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&folded);
        }
    }
    out
}

/// Grant verbs. A license notice always carries one; a description
/// block, a changelog, or a bare copyright line does not. Kept in sync
/// with license-mcp's triage gate -- same vocabulary, used here to locate
/// the notice inside a header rather than to decide the header has one.
const GRANTS: &[&str] = &[
    "permission",
    "permitted",
    "redistribut",
    "licensed under",
    "license as published",
    "terms of the",
    "public domain",
    "warranty",
    "free software",
    "spdx-license-identifier",
];

/// Longest run of lines a notice is allowed to span. Without a cap, a
/// header whose first line says "warranty" and whose 300th says
/// "permission" would key on everything between them -- which is the
/// whole file, and unique to it.
const MAX_SPAN_LINES: usize = 40;

/// Fold `text` to the grouping key of the *license notice inside it*,
/// discarding the surrounding header prose.
///
/// [`normalize_for_grouping`] keys on the whole block, which barely
/// collapses in practice: the captured evidence is a header block up to
/// 8 KiB, and most of its variation is file-specific description, not
/// the notice. This narrows to the span opening at the first grant verb
/// and closing at the end of the line holding the last one, so every
/// file sharing a notice shares a key however different the prose around
/// it -- including prose on the same line as the grant.
///
/// Empty when the text grants nothing -- callers should read that as "no
/// license evidence here" and not group on it.
pub fn grant_key(text: &str) -> String {
    // Attribution normally comes out whole: holders and years are the
    // main thing that splits an otherwise shared notice. But some files
    // carry their entire grant on one line with the copyright
    // ("Copyright (c) 2020 Foo. Licensed under MIT."), and dropping that
    // line leaves no evidence at all. So: drop attribution first, and
    // only if that erases everything, keep the lines that grant.
    let strict = grant_key_inner(text, true);
    if !strict.is_empty() {
        return strict;
    }
    grant_key_inner(text, false)
}

fn grant_key_inner(text: &str, drop_all_attribution: bool) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(strip_comment_scaffold)
        .filter(|l| {
            !l.is_empty() && !(is_attribution_line(l) && (drop_all_attribution || !line_grants(l)))
        })
        .collect();

    // Fold to one space-separated stream first, then locate signatures
    // in it. Two reasons the search cannot be per-line: upstream wraps a
    // notice wherever its column limit falls, so "This library is free /
    // software; you can redistribute" hides "free software" in the
    // break; and the text preceding the grant on that same line is
    // project identity ("This file is part of the GNU ISO C++ Library"),
    // which would key libstdc++'s GPL apart from everyone else's.
    //
    // So the span opens at the grant verb itself, not at the start of
    // the line holding it. It closes at the end of the line holding the
    // last one, which keeps the sentence intact.
    let mut joined = String::new();
    let mut line_end = Vec::with_capacity(lines.len());
    for line in &lines {
        for word in line.split_whitespace() {
            let folded = fold_word(word);
            if folded.is_empty() {
                continue;
            }
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(&folded);
        }
        line_end.push(joined.len());
    }

    let mut lo = usize::MAX;
    let mut hi = 0usize;
    for sig in GRANTS {
        if let Some(at) = joined.find(sig) {
            lo = lo.min(at);
        }
        if let Some(at) = joined.rfind(sig) {
            hi = hi.max(at + sig.len());
        }
    }
    if lo == usize::MAX {
        return String::new();
    }
    // Line index for a byte offset: the first line whose end is past it.
    // Both offsets fall inside `joined`, whose length is the last entry.
    let line_of = |offset: usize| line_end.partition_point(|&e| e <= offset);
    let (first, last) = (line_of(lo), line_of(hi.saturating_sub(1)));
    let end_line = last.min(first + MAX_SPAN_LINES - 1);
    joined[lo..line_end[end_line].max(lo)].to_string()
}

/// Peel comment syntax off both ends of a line. Handles the block (`/*`,
/// ` *`, `*/`), line (`//`, `#`, `;`, `!`, `dnl`, `rem`), and markup
/// (`<!--`, `-->`) forms that license headers actually ship in, plus the
/// `****` / `====` / `----` rules used to box them.
fn strip_comment_scaffold(line: &str) -> &str {
    const LEADERS: &[&str] = &[
        "/*", "*/", "//", "<!--", "-->", "dnl", "rem", "REM", "*", "#", ";", "!", "%", "'",
    ];
    const TRAILERS: &[&str] = &["*/", "-->"];

    let mut s = line.trim();
    // Repeat: a line may open with several tokens ("/* * ", "# # ").
    // Each pass that changes `s` shortens it, so the bound is never hit.
    for _ in 0..=s.len() {
        let before = s;
        for lead in LEADERS {
            if let Some(rest) = s.strip_prefix(lead) {
                // "dnl"/"rem" are words, not punctuation: only a real
                // token boundary counts, so "remove" keeps its head.
                if lead.len() > 2
                    && !rest.is_empty()
                    && !rest.starts_with(|c: char| c.is_whitespace())
                {
                    continue;
                }
                s = rest.trim_start();
                break;
            }
        }
        for trail in TRAILERS {
            if let Some(rest) = s.strip_suffix(trail) {
                s = rest.trim_end();
            }
        }
        s = s.trim_matches(|c| c == '*' || c == '=' || c == '-' || c == '#' || c == '_');
        s = s.trim();
        if s == before {
            break;
        }
    }
    s
}

fn line_grants(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    GRANTS.iter().any(|sig| lower.contains(sig))
}

/// Whether the line is attribution rather than grant. A `copyright`
/// mention alone is not enough -- BSD's "must retain the above copyright
/// notice" is a term, and dropping it would collapse BSD-2 into BSD-3.
/// It has to look like a *statement*: a year, or an explicit reservation.
fn is_attribution_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();

    const BYLINES: &[&str] = &[
        "written by",
        "authored by",
        "contributed by",
        "modified by",
        "author:",
        "authors:",
        "maintainer:",
        "created by",
    ];
    if BYLINES.iter().any(|b| lower.starts_with(b)) {
        return true;
    }
    if lower.trim() == "all rights reserved" || lower.trim() == "all rights reserved." {
        return true;
    }

    let claims = lower.contains("copyright") || lower.contains("(c)") || lower.contains('\u{a9}');
    if !claims {
        return false;
    }
    lower.contains("all rights reserved") || has_year(&lower)
}

fn has_year(line: &str) -> bool {
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        if !bytes[i].is_ascii_digit() {
            continue;
        }
        // Only a standalone run of exactly four digits counts, so
        // version strings ("1.2.3.4") and hashes do not read as years.
        if i > 0 && bytes[i - 1].is_ascii_digit() {
            continue;
        }
        let end = i + 4;
        if end < bytes.len() && bytes[end].is_ascii_digit() {
            continue;
        }
        if !bytes[i..end].iter().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let year: u32 = line[i..end].parse().unwrap_or(0);
        if (1900..=2099).contains(&year) {
            return true;
        }
    }
    false
}

/// Lowercase and fold the typographic variants that the same notice
/// picks up as it is copied between files: curly quotes, en/em dashes,
/// the copyright sign.
fn fold_word(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for c in word.chars() {
        let mapped = match c {
            '\u{2018}' | '\u{2019}' | '\u{201b}' => '\'',
            '\u{201c}' | '\u{201d}' | '\u{201f}' => '"',
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{00a0}' | '\u{2007}' | '\u{202f}' => ' ',
            '\u{00a9}' => 'c',
            other => other,
        };
        out.extend(mapped.to_lowercase());
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copyright_year_and_holder_do_not_split_a_group() {
        let a = "/*\n * Copyright (c) 2014, 2024, Oracle and/or its affiliates.\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        let b = "/*\n * Copyright 2019 Some Other Corp. All Rights Reserved.\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        assert_eq!(normalize_for_grouping(a), normalize_for_grouping(b));
        assert!(normalize_for_grouping(a).starts_with("licensed under the apache"));
    }

    #[test]
    fn comment_syntax_does_not_split_a_group() {
        let c = "// Licensed under the Apache License, Version 2.0";
        let shell = "# Licensed under the Apache License, Version 2.0";
        let block = "/* Licensed under the Apache License, Version 2.0 */";
        let boxed = "** Licensed under the Apache License, Version 2.0 **";
        let xml = "<!-- Licensed under the Apache License, Version 2.0 -->";
        let want = normalize_for_grouping(c);
        for other in [shell, block, boxed, xml] {
            assert_eq!(want, normalize_for_grouping(other), "{other}");
        }
    }

    #[test]
    fn line_wrapping_does_not_split_a_group() {
        let wide = "# Licensed under the Apache License, Version 2.0 (the \"License\");";
        let narrow = "# Licensed under the Apache\n# License, Version 2.0\n# (the \"License\");";
        assert_eq!(normalize_for_grouping(wide), normalize_for_grouping(narrow));
    }

    #[test]
    fn bsd_retain_clause_survives_so_two_and_three_clause_stay_distinct() {
        let two = "Redistributions must retain the above copyright notice.";
        let three = "Redistributions must retain the above copyright notice.\n\
                    Neither the name of the copyright holder may be used to endorse.";
        assert_ne!(normalize_for_grouping(two), normalize_for_grouping(three));
        assert!(normalize_for_grouping(two).contains("copyright notice"));
    }

    #[test]
    fn distinct_licenses_do_not_collapse() {
        let mpl = "/* This Source Code Form is subject to the terms of the Mozilla \
                   Public License, v. 2.0. */";
        let apache = "/* Licensed under the Apache License, Version 2.0 */";
        assert_ne!(normalize_for_grouping(mpl), normalize_for_grouping(apache));
    }

    #[test]
    fn bylines_are_dropped_but_prose_starting_with_author_is_not() {
        assert_eq!(
            normalize_for_grouping("Written by Jane Doe <jane@example.com>"),
            ""
        );
        assert!(normalize_for_grouping("Authors may not be held liable.").contains("liable"));
    }

    #[test]
    fn version_numbers_are_not_mistaken_for_years() {
        assert!(!has_year("gtk 1.2.3.4 release"));
        assert!(!has_year("build 20260801 stamp"));
        assert!(has_year("copyright 1998 todd c. miller"));
        assert!(has_year("(c) 2024, oracle"));
    }

    #[test]
    fn typographic_variants_fold_to_ascii() {
        let fancy = "\u{201c}AS IS\u{201d} \u{2014} \u{00a9} it\u{2019}s \u{201b}x\u{201f} a\u{2212}b";
        assert_eq!(normalize_for_grouping(fancy), "\"as is\" - c it's 'x\" a-b");
    }

    #[test]
    fn scaffolding_only_input_yields_no_key() {
        assert_eq!(normalize_for_grouping("/*\n *****\n */\n"), "");
        assert_eq!(normalize_for_grouping("#\n# ----\n#"), "");
    }

    #[test]
    fn grant_key_ignores_the_file_specific_prose_above_the_notice() {
        let a = "/*\n * ring_buffer.c -- lock-free ring buffer for the audio path.\n \
                 * Handles wraparound and partial reads.\n *\n \
                 * Copyright (c) 2019 Alice.\n *\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        let b = "/*\n * sha256.c -- hashing.\n *\n \
                 * Copyright 2024 Bob Corp. All Rights Reserved.\n *\n \
                 * Licensed under the Apache License, Version 2.0\n */";
        assert_eq!(grant_key(a), grant_key(b));
        assert_eq!(
            grant_key(a),
            "licensed under the apache license, version 2.0"
        );
        // The whole-block key cannot do this -- the prose differs.
        assert_ne!(normalize_for_grouping(a), normalize_for_grouping(b));
    }

    /// libstdc++ wraps "This library is free / software; you can
    /// redistribute" so that "free software" straddles the break. A
    /// per-line signature search starts the span one line late and keys
    /// the notice differently from the same text wrapped wider.
    #[test]
    fn a_signature_split_across_a_line_break_still_opens_the_span() {
        let wrapped = "// This file is part of the GNU ISO C++ Library. This library is free\n\
                       // software; you can redistribute it under the terms of the GNU General\n\
                       // Public License as published by the Free Software Foundation.";
        let wide = "// This file is part of the GNU ISO C++ Library. This library is free software; \
                    you can redistribute it under the terms of the GNU General Public License as \
                    published by the Free Software Foundation.";
        assert_eq!(grant_key(wrapped), grant_key(wide));
        // Opens at the grant verb, so the project identity ahead of it
        // does not key libstdc++'s GPL apart from anyone else's.
        assert!(
            grant_key(wrapped).starts_with("free software; you can redistribute"),
            "span opened late: {}",
            grant_key(wrapped)
        );
        assert!(!grant_key(wrapped).contains("iso c++"));
    }

    #[test]
    fn project_identity_ahead_of_the_grant_does_not_split_a_group() {
        let cxx = "// This file is part of the GNU ISO C++ Library. This library is free\n\
                   // software; you can redistribute it under the terms of the GNU GPL.";
        let other = "// This file is part of Some Other Project. This library is free\n\
                     // software; you can redistribute it under the terms of the GNU GPL.";
        assert_eq!(grant_key(cxx), grant_key(other));
    }

    #[test]
    fn grant_key_is_empty_when_nothing_grants() {
        assert_eq!(
            grant_key("Summary: hello3\nVersion: 1.0\nGroup: Utilities\n"),
            ""
        );
        assert_eq!(grant_key("int main(void) { return 7; }\n"), "");
    }

    #[test]
    fn single_line_notice_survives_the_attribution_drop() {
        // Dropping attribution would erase the only evidence, so the
        // fallback pass keeps it rather than reporting no grant.
        let one = "# Copyright (c) 2020 Foo Inc. Licensed under the MIT license.";
        let key = grant_key(one);
        assert!(!key.is_empty());
        assert!(key.contains("licensed under the mit license"));
    }

    #[test]
    fn a_separate_notice_block_still_drops_attribution() {
        let with_holder = "/* Copyright (c) 2020 Foo Inc.\n * Licensed under the MIT license. */";
        let other_holder = "/* Copyright (c) 2031 Bar Ltd.\n * Licensed under the MIT license. */";
        assert_eq!(grant_key(with_holder), grant_key(other_holder));
        assert!(!grant_key(with_holder).contains("foo"));
    }

    #[test]
    fn span_is_capped_so_a_stray_grant_word_cannot_key_the_whole_file() {
        let mut text = String::from("This software comes with no warranty.\n");
        for i in 0..200 {
            text.push_str(&format!("line {i} of unrelated implementation notes\n"));
        }
        text.push_str("Permission is hereby granted.\n");
        let key = grant_key(&text);
        assert!(
            key.split_whitespace().count() < 400,
            "span not capped: {}",
            key.len()
        );
        assert!(key.starts_with("warranty"), "{key}");
        assert!(!key.contains("line 199"), "span ran to the far grant word");
    }

    #[test]
    fn distinct_notices_keep_distinct_keys() {
        let mit = "/* Permission is hereby granted, free of charge, to any person */";
        let mpl =
            "/* This Source Code Form is subject to the terms of the Mozilla Public License */";
        let apache = "/* Licensed under the Apache License, Version 2.0 */";
        let keys = [grant_key(mit), grant_key(mpl), grant_key(apache)];
        for (i, a) in keys.iter().enumerate() {
            assert!(!a.is_empty());
            for b in keys.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn attribution_between_two_grants_is_dropped_from_the_span() {
        let text = "Licensed under the MIT license.\nCopyright (c) 2020 Foo Inc.\n\n\
                    Permission is hereby granted.";
        assert_eq!(
            grant_key(text),
            "licensed under the mit license. permission is hereby granted."
        );
    }

    #[test]
    fn strict_pass_drops_attribution_even_when_it_grants() {
        let text = "Copyright (c) 2020 Foo. Redistribution permitted.\n\
                    Licensed under the MIT license.";
        assert_eq!(grant_key(text), "licensed under the mit license.");
    }

    #[test]
    fn fallback_pass_keeps_only_the_attribution_lines_that_grant() {
        let text = "Copyright 2020 A. Licensed under MIT.\nCopyright 2021 B.\n\
                    Copyright 2022 C. Permission granted.";
        assert_eq!(
            grant_key(text),
            "licensed under mit. copyright 2022 c. permission granted."
        );
    }

    #[test]
    fn span_closes_at_the_line_holding_the_last_grant() {
        let text = "Some text here. Permission granted.\nunrelated trailing words.";
        assert_eq!(grant_key(text), "permission granted.");
    }

    #[test]
    fn span_cap_is_exactly_forty_lines() {
        let mut text = String::from("Permission granted.\n");
        for i in 1..=40 {
            text.push_str(&format!("filler {i}\n"));
        }
        text.push_str("Permission granted.\n");
        let key = grant_key(&text);
        assert!(key.ends_with("filler 38 filler 39"), "{key}");
    }

    #[test]
    fn two_char_leader_strips_without_a_space() {
        assert_eq!(
            normalize_for_grouping("/*Licensed under the MIT license*/"),
            "licensed under the mit license"
        );
    }

    #[test]
    fn stacked_leaders_strip_to_a_fixed_point() {
        assert_eq!(normalize_for_grouping("# ; ! Licensed under MIT"), "licensed under mit");
    }

    #[test]
    fn trailing_hash_and_underscore_rules_are_stripped() {
        assert_eq!(normalize_for_grouping("Licensed under MIT ##"), "licensed under mit");
        assert_eq!(normalize_for_grouping("Licensed under MIT __"), "licensed under mit");
    }

    #[test]
    fn bare_rights_reservation_is_attribution() {
        assert_eq!(normalize_for_grouping("All rights reserved"), "");
        assert_eq!(normalize_for_grouping("All rights reserved."), "");
    }

    #[test]
    fn copyright_sign_alone_claims_attribution() {
        assert_eq!(normalize_for_grouping("\u{a9} 2020 Jane Doe"), "");
    }

    #[test]
    fn year_must_stand_alone_and_may_end_the_line() {
        assert!(!has_year("x 12020"));
        assert!(has_year("copyright 2024"));
    }

    #[test]
    fn rem_and_dnl_need_a_token_boundary() {
        assert_eq!(
            normalize_for_grouping("dnl Licensed under the ISC license"),
            normalize_for_grouping("Licensed under the ISC license")
        );
        assert!(normalize_for_grouping("remove this file").starts_with("remove"));
    }
}
