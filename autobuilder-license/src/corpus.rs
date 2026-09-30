//! Verbatim SPDX templates from `licenses/`; GPL-family ships `-only` only, since the
//! `-or-later` text is byte-identical and the preamble decides.

/// `(spdx-id, text)` pairs; public so license-mcp builds its store from the same corpus.
pub const CORPUS: &[(&str, &str)] = &[
    ("0BSD", include_str!("../licenses/0BSD.txt")),
    ("Apache-2.0", include_str!("../licenses/Apache-2.0.txt")),
    ("BSD-2-Clause", include_str!("../licenses/BSD-2-Clause.txt")),
    ("BSD-3-Clause", include_str!("../licenses/BSD-3-Clause.txt")),
    (
        "BSD-4-Clause-UC",
        include_str!("../licenses/BSD-4-Clause-UC.txt"),
    ),
    ("GPL-2.0-only", include_str!("../licenses/GPL-2.0-only.txt")),
    ("GPL-3.0-only", include_str!("../licenses/GPL-3.0-only.txt")),
    ("ISC", include_str!("../licenses/ISC.txt")),
    (
        "LGPL-2.1-only",
        include_str!("../licenses/LGPL-2.1-only.txt"),
    ),
    (
        "LGPL-3.0-only",
        include_str!("../licenses/LGPL-3.0-only.txt"),
    ),
    ("MIT", include_str!("../licenses/MIT.txt")),
    ("MPL-2.0", include_str!("../licenses/MPL-2.0.txt")),
    ("Unlicense", include_str!("../licenses/Unlicense.txt")),
    ("Zlib", include_str!("../licenses/Zlib.txt")),
];
