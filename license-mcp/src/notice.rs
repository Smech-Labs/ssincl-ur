//! Tier 1.5: short-form license notices, read exactly.
//!
//! A file that says "This Source Code Form is subject to the terms of
//! the Mozilla Public License, v. 2.0" is MPL-2.0. That sentence is
//! fixed boilerplate the license steward publishes for exactly this
//! purpose, so it is an exact-text question, not a similarity one:
//! askalono scores a three-line header against a whole source file
//! against a 600-line license body and lands in the low-confidence
//! band every time. On the live queue this one MPL header alone was
//! 195k files.
//!
//! Two readers share one normalized text ([`normalize_notice`]):
//! the table below, whose entries are verbatim normalized sentences
//! (fragments matched in order, each within a short gap of the last,
//! so a differing URL between two fixed sentences does not matter),
//! and the GNU grammar in [`crate::gnu_notice`], which has to parse
//! family + version + later-clause because GNU notices are phrased a
//! hundred ways.
//!
//! Abstains (falls through to the askalono tiers) on exception
//! riders, and whenever a table notice is found alongside anything
//! else that grants a license -- a GNU grant, an unresolved GNU
//! mention, or grant phrasing left over once the table's sentences
//! are removed. The AND/OR relation between two statements in one
//! header is a human (or reviewer-suggestion) question.

use crate::gnu_notice::{EXCEPTION_CUES, GnuScan, normalize_notice, notice_head, scan_gnu};

/// Which reader answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// A verbatim steward-published notice from [`STANDARD_NOTICES`].
    Standard,
    /// The GNU family/version grammar.
    Gnu,
}

/// One steward-published notice. `parts` are already normalized and
/// must appear in order, each starting within [`MAX_GAP`] bytes of
/// the end of the previous one. `unless` suppresses the entry when
/// any phrase appears anywhere (a sibling entry covers that shape).
pub struct StandardNotice {
    pub spdx: &'static str,
    pub parts: &'static [&'static str],
    pub unless: &'static [&'static str],
}

/// Gap allowed between two fragments of one notice: room for a URL
/// or an `<LICENSE-APACHE or ...>` pointer, not for another sentence.
const MAX_GAP: usize = 120;

const APACHE_SHALL: &str = "the license you may not use this file except in compliance with the license";

pub const STANDARD_NOTICES: &[StandardNotice] = &[
    // MPL-2.0 Exhibit A, and the Exhibit B variant that removes the
    // secondary-license compatibility.
    StandardNotice {
        spdx: "MPL-2.0",
        parts: &["subject to the terms of the mozilla public license v 2.0 if a copy of the mpl was not distributed with this file"],
        unless: &["incompatible with secondary licenses"],
    },
    StandardNotice {
        spdx: "MPL-2.0",
        parts: &["subject to the terms of the mozilla public license version 2.0 the license"],
        unless: &["incompatible with secondary licenses"],
    },
    StandardNotice {
        spdx: "MPL-2.0-no-copyleft-exception",
        parts: &[
            "subject to the terms of the mozilla public license v 2.0 if a copy of the mpl was not distributed with this file",
            "this source code form is incompatible with secondary licenses as defined by the mozilla public license v 2.0",
        ],
        unless: &[],
    },
    // MPL-1.1, alone and as the Mozilla tri-license.
    StandardNotice {
        spdx: "MPL-1.1",
        parts: &["the contents of this file are subject to the mozilla public license version 1.1 the license you may not use this file except in compliance with the license"],
        unless: &["alternatively"],
    },
    StandardNotice {
        spdx: "MPL-1.1 OR GPL-2.0-or-later OR LGPL-2.1-or-later",
        parts: &[
            "the contents of this file are subject to the mozilla public license version 1.1 the license you may not use this file except in compliance with the license",
            "alternatively the contents of this file may be used under the terms of either the gnu general public license version 2 or later the gpl or the gnu lesser general public license version 2.1 or later the lgpl",
        ],
        unless: &[],
    },
    // Apache-2.0 appendix boilerplate, the ASF form, and OpenSSL 3's.
    StandardNotice {
        spdx: "Apache-2.0",
        parts: &["licensed under the apache license version 2.0", APACHE_SHALL],
        unless: &[],
    },
    StandardNotice {
        spdx: "Apache-2.0",
        parts: &["licensed under the apache license 2.0", APACHE_SHALL],
        unless: &[],
    },
    StandardNotice {
        spdx: "Apache-2.0",
        parts: &["licenses this file to you under the apache license version 2.0", APACHE_SHALL],
        unless: &[],
    },
    StandardNotice {
        spdx: "Apache-2.0 WITH LLVM-exception",
        parts: &["part of the llvm project under the apache license v2.0 with llvm exceptions"],
        unless: &[],
    },
    // The Rust-ecosystem dual and the bytecodealliance triple.
    StandardNotice {
        spdx: "Apache-2.0 OR MIT",
        parts: &[
            "licensed under the apache license version 2.0 license apache or",
            "or the mit license license mit or",
            "at your option",
        ],
        unless: &[],
    },
    StandardNotice {
        spdx: "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
        parts: &[
            "licensed under the apache license version 2.0 with the llvm exception license apache 2.0 with llvm exception or",
            "the apache license version 2.0 license apache or",
            "or the mit license license mit or",
            "at your option",
        ],
        unless: &[],
    },
    StandardNotice {
        spdx: "OpenSSL",
        parts: &["licensed under the openssl license the license you may not use this file except in compliance with the license"],
        unless: &[],
    },
];

/// Grant phrasing that, left over after the table's sentences are cut
/// out, means the header states a second license.
const RESIDUAL_GRANTS: &[&str] = &[
    "licensed under",
    "licenced under",
    "released under",
    "subject to the terms",
    "under the terms of",
    "distributed under the terms",
    "permission is hereby granted",
    "redistribution and use in source and binary forms",
    "permission to use copy modify",
    "alternatively",
];

/// Whether a file's notices describe the file itself. A NEWS or
/// ChangeLog entry "* Licensed under the GPLv3." records a past
/// relicensing of the project, not this file's terms. A history.c or
/// news.py is source, though: those names count only bare or as prose.
pub fn notice_applies(label: &str) -> bool {
    let base = label.rsplit('/').next().unwrap_or(label).to_ascii_lowercase();
    let (stem, ext) = base.split_once('.').unwrap_or((&base, ""));
    let prose = matches!(ext, "" | "md" | "rst" | "txt" | "adoc" | "org" | "markdown");
    !((prose && matches!(stem, "news" | "changes" | "history")) || stem.starts_with("changelog"))
}

/// Read a short-form notice out of `bytes`: the SPDX expression and
/// which reader produced it, or None to fall through.
pub fn detect_notice(bytes: &[u8]) -> Option<(NoticeKind, String)> {
    let norm = normalize_notice(&notice_head(bytes)?);
    if EXCEPTION_CUES.iter().any(|cue| norm.contains(cue)) {
        return None;
    }
    let (hits, rest) = cut_standard(&norm);
    if hits.is_empty() {
        return crate::gnu_notice::detect_normalized(&norm).map(|s| (NoticeKind::Gnu, s));
    }
    let GnuScan { grants, unresolved, negated } = scan_gnu(&rest);
    if !grants.is_empty() || unresolved || negated || RESIDUAL_GRANTS.iter().any(|g| rest.contains(g)) {
        return None;
    }
    match hits.as_slice() {
        [one] => Some((NoticeKind::Standard, one.to_string())),
        _ => None,
    }
}

/// Whether the text states a license either notice reader sees -- a
/// table notice, a GNU grant, or a GNU grant it cannot read -- whether
/// or not [`detect_notice`] could settle on one answer.
pub fn names_a_license(bytes: &[u8]) -> bool {
    let Some(head) = notice_head(bytes) else { return false };
    let norm = normalize_notice(&head);
    let (hits, _) = cut_standard(&norm);
    let g = scan_gnu(&norm);
    !hits.is_empty() || !g.grants.is_empty() || g.unresolved || g.negated
}

/// Every distinct table notice in `norm`, and `norm` with each matched
/// span blanked so the leftovers can be checked for other grants.
fn cut_standard(norm: &str) -> (Vec<&'static str>, String) {
    let mut rest = norm.to_string();
    let mut hits: Vec<&'static str> = Vec::new();
    for n in STANDARD_NOTICES {
        if n.unless.iter().any(|u| norm.contains(u)) {
            continue;
        }
        while let Some((start, end)) = find_parts(&rest, n.parts) {
            rest.replace_range(start..end, &" ".repeat(end - start));
            if !hits.contains(&n.spdx) {
                hits.push(n.spdx);
            }
        }
    }
    (hits, rest)
}

/// Span of `parts` found in order in `text`, each within [`MAX_GAP`]
/// of the previous one's end.
fn find_parts(text: &str, parts: &[&str]) -> Option<(usize, usize)> {
    let (first, tail) = parts.split_first()?;
    let mut from = 0usize;
    'outer: while let Some(rel) = text[from..].find(first) {
        let start = from + rel;
        let mut end = start + first.len();
        for p in tail {
            let limit = (end + MAX_GAP + p.len()).min(text.len());
            match text[end..limit].find(p) {
                Some(r) => end = end + r + p.len(),
                None => {
                    from = start + 1;
                    continue 'outer;
                }
            }
        }
        return Some((start, end));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(text: &str) -> Option<String> {
        detect_notice(text.as_bytes()).map(|(_, s)| s)
    }

    #[test]
    fn every_fragment_is_already_normalized() {
        for n in STANDARD_NOTICES {
            for p in n.parts.iter().chain(n.unless) {
                assert_eq!(normalize_notice(p), *p, "{} fragment not normalized", n.spdx);
            }
            spdx::Expression::parse(n.spdx).unwrap_or_else(|e| panic!("{}: {e}", n.spdx));
        }
    }

    #[test]
    fn mpl2_exhibit_a_in_a_c_header() {
        let text = "/* This Source Code Form is subject to the terms of the Mozilla Public\n \
                    * License, v. 2.0. If a copy of the MPL was not distributed with this\n \
                    * file, You can obtain one at http://mozilla.org/MPL/2.0/. */\n\n\
                    #include \"cert.h\"\n";
        assert_eq!(detect_notice(text.as_bytes()), Some((NoticeKind::Standard, "MPL-2.0".into())));
    }

    #[test]
    fn mpl2_exhibit_b_is_the_no_copyleft_variant() {
        let text = "This Source Code Form is subject to the terms of the Mozilla Public \
                    License, v. 2.0. If a copy of the MPL was not distributed with this file, \
                    You can obtain one at https://mozilla.org/MPL/2.0/.\n\n\
                    This Source Code Form is \"Incompatible With Secondary Licenses\", as \
                    defined by the Mozilla Public License, v. 2.0.";
        assert_eq!(detect(text).as_deref(), Some("MPL-2.0-no-copyleft-exception"));
    }

    #[test]
    fn apache_forms() {
        let appendix = "# Licensed under the Apache License, Version 2.0 (the \"License\");\n\
                        # you may not use this file except in compliance with the License.\n\
                        # You may obtain a copy of the License at\n#\n\
                        #     http://www.apache.org/licenses/LICENSE-2.0\n";
        assert_eq!(detect(appendix).as_deref(), Some("Apache-2.0"));
        let openssl = "/*\n * Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.\n \
                       *\n * Licensed under the Apache License 2.0 (the \"License\").  You may not use\n \
                       * this file except in compliance with the License.  You can obtain a copy\n \
                       * in the file LICENSE in the source distribution or at\n \
                       * https://www.openssl.org/source/license.html\n */";
        assert_eq!(detect(openssl).as_deref(), Some("Apache-2.0"));
        let asf = "Licensed to the Apache Software Foundation (ASF) under one or more contributor \
                   license agreements. The ASF licenses this file to You under the Apache License, \
                   Version 2.0 (the \"License\"); you may not use this file except in compliance \
                   with the License.";
        assert_eq!(detect(asf).as_deref(), Some("Apache-2.0"));
        let old_openssl = "Licensed under the OpenSSL license (the \"License\").  You may not use \
                           this file except in compliance with the License.";
        assert_eq!(detect(old_openssl).as_deref(), Some("OpenSSL"));
    }

    #[test]
    fn llvm_header() {
        let text = "//===----------------------------------------------------------------------===//\n\
                    //\n// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.\n\
                    // See https://llvm.org/LICENSE.txt for license information.\n";
        assert_eq!(detect(text).as_deref(), Some("Apache-2.0 WITH LLVM-exception"));
    }

    #[test]
    fn rust_dual_whatever_the_urls() {
        for url in ["http://www.apache.org/licenses/LICENSE-2.0", "https://apache.org/licenses/LICENSE-2.0"] {
            let text = format!(
                "// Licensed under the Apache License, Version 2.0\n// <LICENSE-APACHE or {url}> or the MIT license\n\
                 // <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your\n\
                 // option. This file may not be copied, modified, or distributed\n\
                 // except according to those terms.\n"
            );
            assert_eq!(detect(&text).as_deref(), Some("Apache-2.0 OR MIT"), "{url}");
        }
    }

    #[test]
    fn bytecodealliance_triple() {
        let text = "rustix is licensed under the Apache License, Version 2.0 with the LLVM \
                    exception <LICENSE-Apache-2.0_WITH_LLVM-exception or \
                    http://llvm.org/foundation/relicensing/LICENSE.txt>, the Apache License, \
                    Version 2.0 <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0>, \
                    or the MIT license <LICENSE-MIT or http://opensource.org/licenses/MIT>, at \
                    your option.";
        assert_eq!(
            detect(text).as_deref(),
            Some("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT")
        );
    }

    #[test]
    fn mozilla_tri_license() {
        let text = " * The contents of this file are subject to the Mozilla Public License Version\n \
                    * 1.1 (the \"License\"); you may not use this file except in compliance with\n \
                    * the License. You may obtain a copy of the License at\n \
                    * http://www.mozilla.org/MPL/\n *\n \
                    * Alternatively, the contents of this file may be used under the terms of\n \
                    * either the GNU General Public License Version 2 or later (the \"GPL\"), or\n \
                    * the GNU Lesser General Public License Version 2.1 or later (the \"LGPL\"),\n \
                    * in which case the provisions of the GPL or the LGPL are applicable instead\n";
        assert_eq!(
            detect(text).as_deref(),
            Some("MPL-1.1 OR GPL-2.0-or-later OR LGPL-2.1-or-later")
        );
        // An MPL-1.1 header with a different alternative is not the
        // tri-license, and the single-MPL entry stands down for it.
        let other = " * The contents of this file are subject to the Mozilla Public License Version\n \
                     * 1.1 (the \"License\"); you may not use this file except in compliance with\n \
                     * the License. Alternatively, you may use this file under the BSD license.";
        assert_eq!(detect(other), None);
    }

    #[test]
    fn a_second_license_beside_a_standard_notice_abstains() {
        let two = "This Source Code Form is subject to the terms of the Mozilla Public License, \
                   v. 2.0. If a copy of the MPL was not distributed with this file, You can obtain \
                   one at http://mozilla.org/MPL/2.0/.\n\nCopyright 2013 Mozilla Contributors\n\
                   Licensed under the Apache License, Version 2.0 (the \"License\"); you may not \
                   use this file except in compliance with the License.";
        assert_eq!(detect(two), None);
        let bsd = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not \
                   use this file except in compliance with the License.\n\
                   Portions: Redistribution and use in source and binary forms, with or without \
                   modification, are permitted provided that ...";
        assert_eq!(detect(bsd), None);
        let gnu = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not \
                   use this file except in compliance with the License.\n\
                   Some parts: you can redistribute it under the terms of the GNU General Public \
                   License.";
        assert_eq!(detect(gnu), None);
    }

    #[test]
    fn exception_riders_abstain_for_the_table_too() {
        let text = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may \
                    not use this file except in compliance with the License. As a special \
                    exception, you may link this file with anything.";
        assert_eq!(detect(text), None);
    }

    #[test]
    fn the_same_notice_twice_is_one_answer() {
        let one = "Licensed under the Apache License, Version 2.0 (the \"License\"); you may \
                   not use this file except in compliance with the License.\n";
        assert_eq!(detect(&one.repeat(2)).as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn a_fragment_too_far_from_the_last_does_not_match() {
        let text = format!(
            "Licensed under the Apache License, Version 2.0 {} (the \"License\"); you may not \
             use this file except in compliance with the License.",
            "filler ".repeat(40)
        );
        assert_eq!(detect(&text), None);
    }

    #[test]
    fn gnu_notices_still_answer_through_the_grammar() {
        let text = "This program is free software; you can redistribute it and/or modify it \
                    under the terms of the GNU General Public License as published by the Free \
                    Software Foundation; either version 2 of the License, or (at your option) any \
                    later version.";
        assert_eq!(
            detect_notice(text.as_bytes()),
            Some((NoticeKind::Gnu, "GPL-2.0-or-later".into()))
        );
        assert_eq!(detect_notice(b"int main(void) { return 0; }"), None);
    }

    #[test]
    fn history_documents_are_not_notices() {
        for label in [
            "cpio-2.15/NEWS",
            "groff/contrib/gperl/ChangeLog",
            "x/ChangeLog-2011",
            "x/ChangeLog.old",
            "CHANGES.md",
            "HISTORY",
            "NEWS.md",
            "doc/history.txt",
        ] {
            assert!(!notice_applies(label), "{label}");
        }
        for label in [
            "src/news_feed.c",
            "COPYING",
            "lib/changes_test.rs",
            "README",
            "readline/history.c",
            "x/news.c",
            "tools/changes.py",
        ] {
            assert!(notice_applies(label), "{label}");
        }
    }
}
