//! The bundled SPDX license-template corpus.
//!
//! Each entry is `(spdx-id, text)` with the text embedded at compile time
//! from `licenses/<spdx-id>.txt`. The texts are the canonical SPDX
//! license-list data checked in verbatim so updates show up as
//! reviewable diffs.
//!
//! Note on `-only` vs `-or-later`: SPDX defines two identifiers per
//! GPL-family license but the underlying canonical text is byte-identical.
//! The upgrade clause ("either version N of the License, or, at your
//! option, any later version") lives in the package's preamble notice,
//! not in the license text itself, so askalono cannot textually
//! distinguish the two. We ship only the `-only` form here; resolving
//! `-only` vs `-or-later` is the autobuilder-core layer's job (it reads
//! the preamble), not this crate's.

/// The bundled `(spdx-id, license-text)` template pairs. Public so a
/// sibling detection engine (license-mcp) can build its own askalono
/// store from the same reviewed corpus without re-bundling the texts.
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
