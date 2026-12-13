#![forbid(unsafe_code)]
//! spk-licenses: record every DEP-5 stanza of `spk/copyright` in `LICENSES.tsv`.
//!
//! The ledger has the columns `path spdx or_later grant copyright`. A stanza becomes one row whose
//! path is `<package>/spk/copyright#<Files globs>`; the other rows of the file are never touched, and
//! the rows of a package are replaced as a block, so running the tool twice changes nothing.

use std::fs;
use std::path::{Path, PathBuf};

pub const HEADER: &str = "path\tspdx\tor_later\tgrant\tcopyright";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub path: String,
    pub spdx: String,
    pub or_later: bool,
    pub grant: String,
    pub copyright: String,
}

impl Row {
    fn line(&self) -> String {
        format!("{}\t{}\t{}\t{}\t{}", self.path, self.spdx, if self.or_later { "yes" } else { "no" }, self.grant, self.copyright)
    }
    /// A stanza that still carries the generator's placeholders.
    pub fn incomplete(&self) -> bool {
        self.copyright.is_empty() || self.copyright.eq_ignore_ascii_case("UNKNOWN") || self.spdx.eq_ignore_ascii_case("NOASSERTION")
    }
}

fn clean(s: &str) -> String {
    s.split(['\t', '\n', '\r']).map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

/// "or later" applies to `X-or-later`, `X+` and expressions made only of those.
fn or_later(spdx: &str) -> bool {
    let alts: Vec<&str> = spdx.split([' ']).filter(|w| !matches!(*w, "and" | "or" | "AND" | "OR" | "WITH")).collect();
    !alts.is_empty() && alts.iter().all(|a| a.ends_with("-or-later") || a.ends_with('+')) 
}

/// The rows for one package directory, labeled `label` (its path relative to the ledger).
pub fn rows_for(pkg: &Path, label: &str) -> Result<Vec<Row>, String> {
    let spk = if pkg.join("spk").is_dir() { pkg.join("spk") } else { pkg.to_path_buf() };
    let text = fs::read_to_string(spk.join("copyright")).map_err(|e| format!("{}: {e}", spk.join("copyright").display()))?;
    let stanzas = spk_dir::copyright_stanzas(&text).map_err(|e| e.to_string())?;
    Ok(stanzas
        .into_iter()
        .map(|s| Row {
            path: format!("{label}/spk/copyright#{}", s.files.join(" ")),
            or_later: or_later(&s.license),
            spdx: clean(&s.license),
            grant: "DEP-5 stanza".to_string(),
            copyright: clean(&s.copyright.join("; ")),
        })
        .collect())
}

/// `ledger` with the rows of `label` replaced by `rows`. Other rows keep their place; a new package's
/// rows go at the end. Returns the new text.
pub fn merge(ledger: &str, label: &str, rows: &[Row]) -> String {
    let prefix = format!("{label}/spk/copyright#");
    let mut out: Vec<String> = Vec::new();
    let mut placed = false;
    let mut lines = ledger.lines().peekable();
    if lines.peek().is_none() {
        out.push(HEADER.to_string());
    }
    for l in lines {
        if l.starts_with(&prefix) {
            if !placed {
                out.extend(rows.iter().map(Row::line));
                placed = true;
            }
            continue;
        }
        out.push(l.to_string());
    }
    if !placed {
        out.extend(rows.iter().map(Row::line));
    }
    out.join("\n") + "\n"
}

/// Packages under `root`: every directory holding `spk/copyright`.
pub fn find(root: &Path) -> Vec<PathBuf> {
    smechlint::find_packages(root).into_iter().filter(|p| p.join("spk/copyright").is_file() || p.join("copyright").is_file()).collect()
}
