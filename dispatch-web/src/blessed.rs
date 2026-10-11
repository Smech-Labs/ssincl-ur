//! Blessed native bases -- the converged tip of each buildroot generation.
//!
//! A wave blesses the round its triple-double holds at, and that round
//! number varies by generation (`docs/design/bootstrap-rebuild.md`, "Where
//! the wave stops"): gens 1 and 2 converged at `.5`, gen 3 at `.4`. So
//! "is this repo blessed" is not derivable from its name, and not
//! derivable from the presence of an attestation either -- a triple-double
//! attests two boundaries, which leaves a passing attestation in the
//! round *before* the tip as well.
//!
//! Bless therefore records the fact, one repo name per line, in
//! `<data-dir>/config/blessed-bases.list`. This module reads that file;
//! the SPA badges the named repos across the topology tabs.

use std::path::{Path, PathBuf};

use serde::Serialize;

/// Read-side handle threaded into the server. `None` when dispatch-web
/// was launched without a data-dir, or the file does not exist yet
/// (no generation blessed against this tree).
#[derive(Clone, Default)]
pub struct LocalBlessed {
    pub path: Option<std::sync::Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct BlessedView {
    /// Every blessed tip, oldest generation first.
    pub blessed: Vec<String>,
    /// The newest tip -- the native base the distro currently floors on.
    /// `None` when nothing is blessed yet.
    pub current: Option<String>,
    pub source: String,
    /// Set when the file exists but cannot be read, so the missing badges
    /// are not mistaken for "nothing blessed yet".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse `Buildroot-<generation>.<round>`; anything else sorts last, in
/// file order, so a hand-added non-wave floor is still honoured.
fn wave_key(name: &str) -> Option<(u32, u32)> {
    let (g, r) = name.strip_prefix("Buildroot-")?.split_once('.')?;
    Some((g.parse().ok()?, r.parse().ok()?))
}

/// (wave key, append position, name) for the blessed sort.
type Keyed = (Option<(u32, u32)>, usize, String);

/// Read the list. A missing file is the normal pre-first-bless state, not
/// an error: the view comes back empty and the SPA badges nothing.
pub fn load_view(path: Option<&Path>) -> BlessedView {
    let Some(path) = path else {
        return BlessedView {
            source: "(no data-dir)".to_string(),
            ..Default::default()
        };
    };
    let source = path.display().to_string();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            let error = (e.kind() != std::io::ErrorKind::NotFound).then(|| e.to_string());
            return BlessedView {
                source,
                error,
                ..Default::default()
            };
        }
    };

    let mut named: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !named.iter().any(|n| n == line) {
            named.push(line.to_string());
        }
    }

    // Sort by (generation, round) rather than trusting append order or
    // lexical order -- "Buildroot-10.2" must not sort before "Buildroot-2.5".
    let mut keyed: Vec<Keyed> = named
        .into_iter()
        .enumerate()
        .map(|(i, n)| (wave_key(&n), i, n))
        .collect();
    keyed.sort_by(|a, b| match (a.0, b.0) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.1.cmp(&b.1),
    });

    let blessed: Vec<String> = keyed.into_iter().map(|(_, _, n)| n).collect();
    BlessedView {
        current: blessed.last().cloned(),
        blessed,
        source,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("blessed-bases.list");
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn missing_file_is_empty_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let v = load_view(Some(&d.path().join("nope.list")));
        assert!(v.blessed.is_empty());
        assert_eq!(v.current, None);
        assert_eq!(v.error, None);
    }

    #[test]
    fn an_unreadable_file_is_reported_not_read_as_empty() {
        let d = tempfile::tempdir().unwrap();
        let v = load_view(Some(d.path()));
        assert!(v.blessed.is_empty());
        assert!(v.error.is_some(), "a directory is not a readable list");
        assert_eq!(v.source, d.path().display().to_string());
    }

    #[test]
    fn no_data_dir_is_empty() {
        let v = load_view(None);
        assert!(v.blessed.is_empty());
        assert_eq!(v.source, "(no data-dir)");
    }

    #[test]
    fn comments_blanks_and_duplicates_are_dropped() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "# header\n\nBuildroot-1.5\nBuildroot-2.5\nBuildroot-1.5\n  \n",
        );
        let v = load_view(Some(&p));
        assert_eq!(v.blessed, vec!["Buildroot-1.5", "Buildroot-2.5"]);
    }

    #[test]
    fn current_is_the_newest_generation_not_the_last_line() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "Buildroot-3.4\nBuildroot-1.5\nBuildroot-2.5\n");
        let v = load_view(Some(&p));
        assert_eq!(
            v.blessed,
            vec!["Buildroot-1.5", "Buildroot-2.5", "Buildroot-3.4"]
        );
        assert_eq!(v.current.as_deref(), Some("Buildroot-3.4"));
    }

    #[test]
    fn double_digit_generations_sort_numerically() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "Buildroot-2.5\nBuildroot-10.3\nBuildroot-9.4\n");
        let v = load_view(Some(&p));
        assert_eq!(v.current.as_deref(), Some("Buildroot-10.3"));
    }

    #[test]
    fn a_tip_that_is_not_a_wave_round_is_kept_last_in_file_order() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "Imported-Base\nBuildroot-2.5\n");
        let v = load_view(Some(&p));
        assert_eq!(v.blessed, vec!["Buildroot-2.5", "Imported-Base"]);
    }
}
