//! Branch-anomaly detector: decide whether a proposed bump crosses a
//! minor-series boundary, and assemble the version-history evidence
//! for a track decision.
//!
//! Default-on watching proposes a bump for every observed version.
//! For a project with a stable/dev split (gnupg stable 2.4.x, dev
//! 2.5.x) that means proposing a stable -> dev jump. The decision
//! "does this recipe follow a stable series" is the maintainer's;
//! this module produces the INFORMATION that makes it informed --
//! latent in the upstream version history plus the recipe's current
//! pin.
//!
//! It is a high-recall heuristic feeding a human decision, not an
//! automated classifier: the version arrays carry no dates, so
//! strings alone cannot prove two series were concurrent vs
//! sequential. The detector raises a hand and shows its work
//! (`series_summary`); the maintainer rules and encodes the
//! resolution as a `track` (which then suppresses future flags).

use std::collections::BTreeMap;

use crate::version::{Series, Version};

/// A series with at least this many releases counts as "deep" -- a
/// line developed over time (a parallel/dev branch), not a fresh
/// linear successor. Tuned against the first real sweep (2026-06-08).
const MIN_DEPTH: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anomaly {
    /// The observed version is in a higher series than the recipe's,
    /// and the project maintains parallel series -- the bump would
    /// jump branches (e.g. gnupg 2.4.9 -> 2.5.20).
    SeriesCross,
    /// The observed version is in a LOWER series than the recipe's
    /// (rollback, a too-loose index regex, or the comparator picking
    /// an old series).
    Downgrade,
}

impl Anomaly {
    pub fn as_str(self) -> &'static str {
        match self {
            Anomaly::SeriesCross => "series-cross",
            Anomaly::Downgrade => "downgrade",
        }
    }
}

impl BranchEvidence {
    /// One-line human summary, for the candidate annotation carried to
    /// the designer (and the poll log).
    pub fn summary_line(&self) -> String {
        format!(
            "{} {} -> {} crosses series {} -> {}; suggested track {}",
            self.anomaly.as_str(),
            self.current,
            self.observed,
            self.current_series,
            self.observed_series,
            self.suggested_track.as_deref().unwrap_or("(decide)"),
        )
    }
}

/// One release series in the project's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeriesStat {
    pub series: Series,
    /// Highest version in the series, original string form.
    pub latest: String,
    pub count: usize,
}

/// The evidence attached to a flagged candidate, surfaced in review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchEvidence {
    pub current: String,
    pub current_series: Series,
    pub observed: String,
    pub observed_series: Series,
    pub anomaly: Anomaly,
    /// Every series in the history, newest first -- the at-a-glance
    /// "this project has parallel lines" picture.
    pub series_summary: Vec<SeriesStat>,
    /// A labeled hint, never auto-applied.
    pub suggested_track: Option<String>,
}

/// Assess a planned `cur -> obs` transition against the upstream
/// `history`. `None` when the bump is routine (in-series), when
/// either version is unorderable, or when a series cross cannot be
/// corroborated as branch maintenance (single-series project /
/// empty history -- never a false alarm).
pub fn assess(cur: &str, obs: &str, history: &[String]) -> Option<BranchEvidence> {
    let cs = Version::parse(cur)?.series();
    let os = Version::parse(obs)?.series();
    let summary = series_summary(history);
    let anomaly = match os.cmp(&cs) {
        std::cmp::Ordering::Equal => return None,
        std::cmp::Ordering::Less => Anomaly::Downgrade,
        std::cmp::Ordering::Greater if is_genuine_cross(cs, os, &summary) => Anomaly::SeriesCross,
        std::cmp::Ordering::Greater => return None,
    };
    Some(BranchEvidence {
        current: cur.to_string(),
        current_series: cs,
        observed: obs.to_string(),
        observed_series: os,
        anomaly,
        suggested_track: suggest_track(cs, os),
        series_summary: summary,
    })
}

/// Group `history` by series, newest series first, keeping each
/// series' highest version (original string) and release count.
fn series_summary(history: &[String]) -> Vec<SeriesStat> {
    // series -> (best Version, its raw string, count)
    let mut by_series: BTreeMap<Series, (Version, String, usize)> = BTreeMap::new();
    for raw in history {
        let Some(v) = Version::parse(raw) else {
            continue;
        };
        let entry = by_series.entry(v.series());
        match entry {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((v, raw.clone(), 1));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let cell = slot.get_mut();
                cell.2 += 1;
                if v > cell.0 {
                    cell.0 = v;
                    cell.1 = raw.clone();
                }
            }
        }
    }
    by_series
        .into_iter()
        .rev()
        .map(|(series, (_, latest, count))| SeriesStat {
            series,
            latest,
            count,
        })
        .collect()
}

/// A forward series advance (`os > cs`) is a genuine branch decision
/// -- not routine linear progress -- when any of:
///   - the MAJOR version jumps (always worth a look: 3.x -> 4.0);
///   - it SKIPS a series present in the history strictly between `cs`
///     and `os` (you are leaving a line that saw further development:
///     openssl 3.0 -> 4.0 skips the live 3.2..3.6);
///   - the OBSERVED series is already DEEP (>= [`MIN_DEPTH`]
///     releases), i.e. developed in parallel as a branch rather than
///     a fresh successor (gnupg 2.4.9 -> the long-running 2.5.x dev
///     line).
///
/// An adjacent minor bump into a FRESH series (glibc 2.42 -> 2.43,
/// binutils 2.45 -> 2.46) is routine and does not flag -- even when
/// the project has a long history of old deep series, which the
/// previous "multi-series project" check mis-flagged on the first
/// real sweep.
fn is_genuine_cross(cs: Series, os: Series, summary: &[SeriesStat]) -> bool {
    if os.major != cs.major {
        return true;
    }
    if summary.iter().any(|s| s.series > cs && s.series < os) {
        return true;
    }
    summary
        .iter()
        .find(|s| s.series == os)
        .map(|s| s.count >= MIN_DEPTH)
        .unwrap_or(false)
}

/// Cheap pre-LLM track suggestion from the two series alone, as a Lua
/// predicate over the `v` table (see `version_line::Track`) -- the same
/// form the operator would paste into `assign --track`.
fn suggest_track(cs: Series, os: Series) -> Option<String> {
    if os.major > cs.major {
        Some(format!("return v.major == {}", cs.major))
    } else if cs.minor % 2 != os.minor % 2 {
        Some(format!("return v.minor % 2 == {}", cs.minor % 2))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggest_track_uses_parity_and_major_gates() {
        // Differing minor parity -> a parity track. `% -> /` would read
        // 4/2 == 5/2 (both 2) and skip this branch.
        assert_eq!(
            suggest_track(Series { major: 2, minor: 4 }, Series { major: 2, minor: 5 }).as_deref(),
            Some("return v.minor % 2 == 0")
        );
        // Same parity, same major -> nothing. `> -> >=` on os.major would
        // wrongly emit a major pin here.
        assert_eq!(
            suggest_track(Series { major: 2, minor: 0 }, Series { major: 2, minor: 2 }),
            None
        );
        // Same parity with a non-zero even minor: isolates `cs.minor % 2`
        // (4.2 -> 4.4). `% -> /` reads 2/2 == 1 != 4 % 2 == 0 and wrongly
        // takes the parity branch.
        assert_eq!(
            suggest_track(Series { major: 4, minor: 2 }, Series { major: 4, minor: 4 }),
            None
        );
        // Same parity, higher major -> pin the major.
        assert_eq!(
            suggest_track(Series { major: 2, minor: 0 }, Series { major: 3, minor: 0 }).as_deref(),
            Some("return v.major == 2")
        );
        // Differing parity across a major jump still pins the major.
        assert_eq!(
            suggest_track(Series { major: 3, minor: 5 }, Series { major: 4, minor: 0 }).as_deref(),
            Some("return v.major == 3")
        );
    }

    #[test]
    fn series_summary_keeps_the_first_of_equal_versions() {
        // "1.2" and "1.2.0" are equal; the `v > cell.0` keep-highest must
        // not replace the first with an equal one (`> -> >=` would, and
        // the recorded raw string would flip to "1.2.0").
        let h = vec!["1.2".to_string(), "1.2.0".to_string()];
        let summary = series_summary(&h);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].latest, "1.2");
        assert_eq!(summary[0].count, 2);
    }

    /// The real gnupg2 stable_versions history (release-monitoring.org
    /// projects endpoint, 2026-06-08), trimmed but structurally
    /// intact: dev 2.5.x, stable 2.4.x at the recipe pin, deep
    /// maintained 2.2.x/2.0.x/1.4.x lines.
    fn gnupg2_history() -> Vec<String> {
        let mut h = Vec::new();
        for p in 0..=20 {
            h.push(format!("2.5.{p}"));
        }
        for p in 0..=9 {
            h.push(format!("2.4.{p}"));
        }
        for p in 0..=8 {
            h.push(format!("2.3.{p}"));
        }
        for p in 0..=45 {
            h.push(format!("2.2.{p}"));
        }
        for p in 0..=23 {
            h.push(format!("1.4.{p}"));
        }
        h
    }

    fn series(major: u64, minor: u64) -> Series {
        Series { major, minor }
    }

    #[test]
    fn gnupg_stable_to_dev_is_flagged_with_a_track_suggestion() {
        let e = assess("2.4.9", "2.5.20", &gnupg2_history()).unwrap();
        assert_eq!(e.anomaly, Anomaly::SeriesCross);
        assert_eq!(e.current_series, series(2, 4));
        assert_eq!(e.observed_series, series(2, 5));
        assert_eq!(e.suggested_track.as_deref(), Some("return v.minor % 2 == 0"));
    }

    #[test]
    fn series_summary_is_newest_first_with_counts_and_latest() {
        let e = assess("2.4.9", "2.5.20", &gnupg2_history()).unwrap();
        let top = &e.series_summary[0];
        assert_eq!(top.series, series(2, 5));
        assert_eq!(top.latest, "2.5.20");
        assert_eq!(top.count, 21);
        // 2.2 is the deepest line.
        let two_two = e
            .series_summary
            .iter()
            .find(|s| s.series == series(2, 2))
            .unwrap();
        assert_eq!(two_two.count, 46);
        assert_eq!(two_two.latest, "2.2.45");
    }

    #[test]
    fn in_series_patch_bump_is_routine() {
        assert!(assess("2.4.8", "2.4.9", &gnupg2_history()).is_none());
    }

    #[test]
    fn downgrade_is_flagged_even_without_corroborating_history() {
        let e = assess("2.5.20", "2.4.9", &[]).unwrap();
        assert_eq!(e.anomaly, Anomaly::Downgrade);
    }

    #[test]
    fn single_series_project_does_not_flag_a_series_cross() {
        // A small linear project: one deep series. Crossing 1.2->1.3
        // is just normal progress, not a branch jump.
        let history: Vec<String> = (0..=5).map(|p| format!("1.2.{p}")).chain(["1.3.0".into()]).collect();
        assert!(assess("1.2.5", "1.3.0", &history).is_none());
    }

    #[test]
    fn empty_history_never_false_alarms_on_a_cross() {
        assert!(assess("2.4.9", "2.5.0", &[]).is_none());
    }

    #[test]
    fn adjacent_minor_into_a_fresh_series_does_not_flag_despite_old_deep_lines() {
        // glibc-style: a long history of old deep series, but the
        // current bump (2.42 -> 2.43) is adjacent and 2.43 is fresh.
        // The first real sweep mis-flagged this; it must now be quiet.
        let mut h: Vec<String> = Vec::new();
        h.extend((0..=5).map(|p| format!("2.10.{p}"))); // old deep line
        h.extend((0..=5).map(|p| format!("2.20.{p}"))); // old deep line
        h.push("2.41".into());
        h.push("2.42".into());
        h.push("2.43".into());
        assert!(assess("2.42", "2.43", &h).is_none());
    }

    #[test]
    fn same_major_skip_of_an_intermediate_series_flags() {
        // 2.42 -> 2.45 leaves 2.43 / 2.44 behind: a genuine skip even
        // though all series are shallow and the major is unchanged.
        let h: Vec<String> = ["2.42", "2.43", "2.44", "2.45"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let e = assess("2.42", "2.45", &h).unwrap();
        assert_eq!(e.anomaly, Anomaly::SeriesCross);
    }

    #[test]
    fn deep_observed_series_flags_an_adjacent_bump() {
        // gnupg-shaped in miniature: 1.4 -> the long-running 1.5.x
        // dev line (deep observed series), adjacent, same major.
        let h: Vec<String> = (0..=20).map(|p| format!("1.5.{p}")).collect();
        let e = assess("1.4.0", "1.5.20", &h).unwrap();
        assert_eq!(e.anomaly, Anomaly::SeriesCross);
    }

    #[test]
    fn major_jump_suggests_pinning_the_major() {
        // Same parity (both minor 0), higher major, multi-series.
        let mut h: Vec<String> = (0..=5).map(|p| format!("2.0.{p}")).collect();
        h.extend((0..=5).map(|p| format!("3.0.{p}")));
        let e = assess("2.0.5", "3.0.0", &h).unwrap();
        assert_eq!(e.suggested_track.as_deref(), Some("return v.major == 2"));
    }

    #[test]
    fn unorderable_versions_yield_no_assessment() {
        assert!(assess("garbage", "2.5.0", &gnupg2_history()).is_none());
        assert!(assess("2.4.9", "rc-junk", &gnupg2_history()).is_none());
    }
}
