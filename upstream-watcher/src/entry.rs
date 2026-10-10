//! The runtime watch entry the scheduler and submit pipeline consume,
//! built from a watch-DB row by [`crate::reconcile::watch_entry`].

use std::collections::BTreeMap;

use crate::config::WatchConfig;
use crate::error::Error;
use version_line::Track;

/// Recipe name -> its published version, or why it has none: what a
/// track's `pkgversion` reads.
pub type Published = BTreeMap<String, Result<String, String>>;

/// One watched upstream: everything a single submit iteration needs.
#[derive(Debug, Clone)]
pub struct WatchEntry {
    /// Recipe name. Keys the state file, names the designer target,
    /// and must equal the recipe dir's terminal directory name.
    pub name: String,
    /// Designer closure the bump candidate is filed into.
    pub closure: String,
    /// Provenance recorded on the designer's target row.
    pub upstream_note: String,
    /// Optional version-track predicate (a Lua snippet): observed
    /// versions the predicate rejects are skipped instead of bumped
    /// (e.g. `return v.minor % 2 == 0` keeps a recipe on a stable
    /// even-minor series).
    pub track: Option<Track>,
    /// The published version of every recipe `track` reads through
    /// `pkgversion`, resolved when the entry was built. Empty for a track
    /// that reads none.
    pub published: Published,
    /// Optional per-recipe version pack Lua snippet: repacks a dotted
    /// version into the form the download url spells it (sqlite `3.53.2`
    /// -> `3530200`) so the bump url deriver can rewrite it. A validated
    /// snippet string; `None` for the dotted-url majority.
    pub pack: Option<String>,
    /// The reverse of [`WatchEntry::pack`]: a Lua snippet turning the
    /// packed form an upstream REPORTS into the dotted form the recipe
    /// carries (7-zip publishes 26.02 as `7z2602`, so the listing yields
    /// `2602`). Applied to the observed version before anything else
    /// sees it -- last-seen, the track predicate and the bump planner
    /// all work in dotted terms. `None` for the dotted majority.
    pub unpack: Option<String>,
    pub config: WatchConfig,
    /// Designer `origin` for filed candidates. "upstream-watcher" for the
    /// watch loop; the on-demand `bump` subcommand overrides it (e.g.
    /// "cve-watcher") to attribute CVE-driven bumps.
    pub origin: String,
    /// The fact behind a non-routine origin, carried to the designer's
    /// promotion rationale (CVE ids for a cve-watcher bump). Always
    /// `None` on the watch loop: a routine version bump is fully
    /// described by its version vector.
    pub cause: Option<String>,
    /// A Rust root application: a new release regenerates the whole crate
    /// closure via rust_plan instead of filing a version-bump candidate.
    pub rust_root: bool,
    /// Which workspace member of the release tarball to plan. The lock is
    /// one per workspace, so naming a member is how you pick what gets
    /// planned; a virtual workspace root cannot be planned at all. `None`
    /// derives it from the recipe name.
    pub rust_member: Option<String>,
}

impl WatchEntry {
    /// Does `raw` pass this entry's track? True when there is none.
    pub fn on_track(&self, raw: &str) -> Result<bool, Error> {
        match &self.track {
            Some(track) => track_matches(track, &self.published, raw),
            None => Ok(true),
        }
    }
}

/// `track` against `raw`, its `pkgversion` reads answered from `published`.
/// A predicate that fails to evaluate is a track error, never a `false`.
pub fn track_matches(track: &Track, published: &Published, raw: &str) -> Result<bool, Error> {
    track
        .matches_with(raw, &|name| {
            published
                .get(name)
                .cloned()
                .unwrap_or_else(|| Err("not resolved for this entry".to_string()))
        })
        .map_err(|message| Error::Track {
            message: format!("{track:?} on {raw}: {message}"),
        })
}
