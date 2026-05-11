//! The bundled SPDX license-template corpus.
//!
//! Each entry is `(spdx-id, text)` with the text embedded at compile time from
//! `licenses/<spdx-id>.txt`. The texts are the canonical SPDX license-list
//! data checked in verbatim so updates show up as reviewable diffs.

pub(crate) const CORPUS: &[(&str, &str)] = &[
    ("0BSD", include_str!("../licenses/0BSD.txt")),
    ("Apache-2.0", include_str!("../licenses/Apache-2.0.txt")),
    ("BSD-2-Clause", include_str!("../licenses/BSD-2-Clause.txt")),
    ("BSD-3-Clause", include_str!("../licenses/BSD-3-Clause.txt")),
    ("GPL-2.0-only", include_str!("../licenses/GPL-2.0-only.txt")),
    (
        "GPL-2.0-or-later",
        include_str!("../licenses/GPL-2.0-or-later.txt"),
    ),
    ("GPL-3.0-only", include_str!("../licenses/GPL-3.0-only.txt")),
    (
        "GPL-3.0-or-later",
        include_str!("../licenses/GPL-3.0-or-later.txt"),
    ),
    ("ISC", include_str!("../licenses/ISC.txt")),
    (
        "LGPL-2.1-only",
        include_str!("../licenses/LGPL-2.1-only.txt"),
    ),
    (
        "LGPL-2.1-or-later",
        include_str!("../licenses/LGPL-2.1-or-later.txt"),
    ),
    (
        "LGPL-3.0-only",
        include_str!("../licenses/LGPL-3.0-only.txt"),
    ),
    (
        "LGPL-3.0-or-later",
        include_str!("../licenses/LGPL-3.0-or-later.txt"),
    ),
    ("MIT", include_str!("../licenses/MIT.txt")),
    ("MPL-2.0", include_str!("../licenses/MPL-2.0.txt")),
    ("Unlicense", include_str!("../licenses/Unlicense.txt")),
    ("Zlib", include_str!("../licenses/Zlib.txt")),
];
