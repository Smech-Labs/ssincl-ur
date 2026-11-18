//! The repo chain reduced to its pin maps -- no manifests, no index.
//!
//! [`super::chain::RepoChain`] answers "what artifact does the chain name for
//! this package?", which needs every manifest to be parsed. Answering the
//! weaker question "what N-V-R does the chain name?" needs only each repo's
//! pin file: 4 KB for Base, 25 KB for Common, against ~1.2 MB of
//! `targets.json` plus one GET per pkg-meta.
//!
//! Precedence is identical to the full chain, and must stay that way -- the
//! first repo that pins a name answers for it, position deciding rather than
//! version. A cheap answer that ordered repos differently from `pkg upgrade`
//! would be worse than no answer.
//!
//! What this deliberately cannot do is see inside a package. Subpkgs,
//! dependency closures, and payload digests all live in the manifests, so a
//! pin diff is advisory: it reports that a package's pointer moved, not the
//! full set of work converging onto it would imply. `--exact` is the
//! authoritative answer.

use std::collections::{BTreeMap, BTreeSet};

use super::chain::Pins;

/// Where a repo's pin map came from, for `-v` reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinSource {
    /// Read off local disk.
    Local,
    /// Served from the verified metadata cache; the repo had not moved.
    Cache,
    /// Fetched over the network.
    Network,
    /// Served from the verified metadata cache because the repo could not be
    /// reached at all. Distinct from [`PinSource::Cache`]: there the cache was
    /// confirmed current against the repo's timestamp, here it is simply the
    /// last thing that was true. Only ever produced for reads that label
    /// output rather than decide trust.
    Stale,
}

#[derive(Debug, Clone)]
pub struct PinnedRepo {
    pub name: String,
    pub pins: Pins,
    /// False when the repo published no pin file at all. Such a repo answers
    /// for nothing here, which is not the same as pinning nothing -- the
    /// caller warns, because the cheap tier's answer is then incomplete.
    pub pin_backed: bool,
    pub source: PinSource,
    /// Names this repo's pin file says are published above schema 1, with the
    /// schema ([`crate::common::chain::parse_pin_schemas`]).
    pub schemas: BTreeMap<String, u32>,
    /// The repo's `min_pkg`, `None` when it states no floor.
    pub min_pkg: Option<crate::common::min_pkg::PkgVersion>,
}

/// Repos in precedence order, highest first.
#[derive(Debug, Clone, Default)]
pub struct PinChain {
    pub repos: Vec<PinnedRepo>,
}

impl PinChain {
    /// The (repo, version, release) the chain names for `name`, or `None`
    /// when no repo pins it. Position decides: the first repo that pins the
    /// name answers, whether or not a lower repo has something higher.
    pub fn pinned(&self, name: &str) -> Option<(&str, &(String, u32))> {
        self.repos
            .iter()
            .find_map(|r| r.pins.get(name).map(|nvr| (r.name.as_str(), nvr)))
    }

    /// Every name the repo answering for it publishes in a manifest schema
    /// newer than this pkg reads, with that schema. The cheap tier's
    /// counterpart of `RepoChain::needs_newer_pkg`.
    pub fn needs_newer_pkg(&self) -> BTreeMap<String, u32> {
        self.needs_newer_by_repo().into_iter().map(|(name, (schema, _))| (name, schema)).collect()
    }

    /// The repos publishing the names [`Self::needs_newer_pkg`] lists.
    pub fn needs_newer_repos(&self) -> BTreeSet<String> {
        self.needs_newer_by_repo().into_values().map(|(_, repo)| repo).collect()
    }

    fn needs_newer_by_repo(&self) -> BTreeMap<String, (u32, String)> {
        let mut out = BTreeMap::new();
        for r in &self.repos {
            for (name, schema) in &r.schemas {
                let answers = self.repos.iter().find(|w| w.pins.contains_key(name));
                if *schema > pkg_format::SCHEMA && answers.is_some_and(|w| std::ptr::eq(w, r)) {
                    out.insert(name.clone(), (*schema, r.name.clone()));
                }
            }
        }
        out
    }

    /// Repos that published no pin file. Their names cannot be answered
    /// cheaply, so the caller says so rather than reporting them as unpinned.
    pub fn unbacked(&self) -> Vec<&str> {
        self.repos
            .iter()
            .filter(|r| !r.pin_backed)
            .map(|r| r.name.as_str())
            .collect()
    }

    /// The highest `min_pkg` any repo states, with the repos stating it.
    pub fn min_pkg(&self) -> Option<(crate::common::min_pkg::PkgVersion, BTreeSet<String>)> {
        crate::common::chain::floor_of(self.repos.iter().map(|r| (r.name.as_str(), r.min_pkg)))
    }

    pub fn from_repos(repos: Vec<PinnedRepo>) -> Self {
        Self { repos }
    }
}

/// One installed package measured against the chain's pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinVerdict {
    /// Installed N-V-R equals the pinned one.
    Current,
    /// The pin names a different N-V-R than what is installed. Advisory: the
    /// move may be up, down, or sideways, and only a plan says what work it
    /// implies.
    Moved {
        repo: String,
        from: String,
        to: String,
    },
    /// No repo in the chain pins this name. Held, never guessed at.
    Held,
}

/// Every installed `(version, release)` per package name. Usually one, but a
/// name whose subpkgs are at different releases has several.
pub type Installed = BTreeMap<String, BTreeSet<(String, u32)>>;

/// Classify each installed name against the chain. Keyed by package name,
/// since a pin names a name, not a subpkg -- every subpkg of a name rides its
/// one pointer, so any subpkg off the pin makes the name moved.
pub fn classify(chain: &PinChain, installed: &Installed) -> BTreeMap<String, PinVerdict> {
    installed
        .iter()
        .map(|(name, nvrs)| {
            let verdict = match chain.pinned(name) {
                None => PinVerdict::Held,
                Some((repo, (pv, pr))) => match nvrs.iter().find(|(v, r)| v != pv || r != pr) {
                    None => PinVerdict::Current,
                    Some((version, release)) => PinVerdict::Moved {
                        repo: repo.to_string(),
                        from: format!("{version}-{release}"),
                        to: format!("{pv}-{pr}"),
                    },
                },
            };
            (name.clone(), verdict)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(name: &str, pins: &[(&str, &str, u32)]) -> PinnedRepo {
        PinnedRepo {
            name: name.into(),
            pins: pins
                .iter()
                .map(|(n, v, r)| ((*n).to_string(), ((*v).to_string(), *r)))
                .collect(),
            pin_backed: true,
            source: PinSource::Local,
            schemas: BTreeMap::new(),
            min_pkg: None,
        }
    }

    fn installed(items: &[(&str, &str, u32)]) -> Installed {
        let mut out = Installed::new();
        for (n, v, r) in items {
            out.entry((*n).to_string()).or_default().insert(((*v).to_string(), *r));
        }
        out
    }

    // tool/bin lags at release 1 while tool/lib is at the pinned 2: the name
    // has not converged, whichever subpkg the state lists last.
    #[test]
    fn a_subpkg_behind_its_sibling_makes_the_name_moved() {
        let chain = PinChain::from_repos(vec![repo("Base", &[("tool", "1.0", 2)])]);
        let got = classify(&chain, &installed(&[("tool", "1.0", 1), ("tool", "1.0", 2)]));
        assert_eq!(
            got["tool"],
            PinVerdict::Moved { repo: "Base".into(), from: "1.0-1".into(), to: "1.0-2".into() }
        );
    }

    #[test]
    fn position_decides_not_version() {
        // Base pins a HIGHER version, but Common is above it in the chain.
        // The cheap tier must agree with upgrade, which follows position.
        let chain = PinChain::from_repos(vec![
            repo("Common", &[("zlib", "1.3.1", 1)]),
            repo("Base", &[("zlib", "9.9.9", 1)]),
        ]);
        let (r, nvr) = chain.pinned("zlib").unwrap();
        assert_eq!(r, "Common");
        assert_eq!(nvr.0, "1.3.1");
    }

    #[test]
    fn a_name_only_the_lower_repo_pins_still_resolves() {
        let chain = PinChain::from_repos(vec![
            repo("Common", &[("openssh", "10.4p1", 4)]),
            repo("Base", &[("openssl", "3.5.7", 3)]),
        ]);
        assert_eq!(chain.pinned("openssl").unwrap().0, "Base");
    }

    #[test]
    fn at_pin_is_current_and_a_moved_pin_reports_both_sides() {
        let chain = PinChain::from_repos(vec![repo("Base", &[
            ("at-pin", "1.0", 2),
            ("moved", "2.0", 1),
        ])]);
        let got = classify(&chain, &installed(&[("at-pin", "1.0", 2), ("moved", "1.5", 3)]));
        assert_eq!(got["at-pin"], PinVerdict::Current);
        assert_eq!(
            got["moved"],
            PinVerdict::Moved {
                repo: "Base".into(),
                from: "1.5-3".into(),
                to: "2.0-1".into()
            }
        );
    }

    // A release bump alone is a move: two builds of one version are different
    // artifacts, and the release is what tells them apart.
    #[test]
    fn a_release_bump_alone_is_a_move() {
        let chain = PinChain::from_repos(vec![repo("Base", &[("expect", "5.45.4", 8)])]);
        let got = classify(&chain, &installed(&[("expect", "5.45.4", 6)]));
        assert!(matches!(got["expect"], PinVerdict::Moved { .. }));
    }

    // Convergence is symmetric, so a pin BELOW what is installed is a move to
    // report, not something to filter out for sorting lower.
    #[test]
    fn a_pin_below_the_installed_version_is_still_a_move() {
        let chain = PinChain::from_repos(vec![repo("Base", &[("rolled-back", "1.0", 1)])]);
        let got = classify(&chain, &installed(&[("rolled-back", "2.0", 1)]));
        assert_eq!(
            got["rolled-back"],
            PinVerdict::Moved {
                repo: "Base".into(),
                from: "2.0-1".into(),
                to: "1.0-1".into()
            }
        );
    }

    #[test]
    fn an_unpinned_name_is_held_never_guessed_at() {
        let chain = PinChain::from_repos(vec![repo("Base", &[("other", "1.0", 1)])]);
        let got = classify(&chain, &installed(&[("orphan", "1.0", 1)]));
        assert_eq!(got["orphan"], PinVerdict::Held);
    }

    #[test]
    fn unbacked_repos_are_reported() {
        let mut dev = repo("Dev", &[]);
        dev.pin_backed = false;
        let chain = PinChain::from_repos(vec![repo("Base", &[("a", "1.0", 1)]), dev]);
        assert_eq!(chain.unbacked(), vec!["Dev"]);
    }

    #[test]
    fn the_cheap_tier_needs_newer_follows_the_answering_repo() {
        let mut common = repo("Common", &[("foo", "2", 1), ("tar", "2", 1)]);
        common.schemas.insert("foo".into(), pkg_format::SCHEMA + 1);
        let mut base = repo("Base", &[("tar", "1", 1), ("zip", "1", 1)]);
        base.schemas.insert("tar".into(), pkg_format::SCHEMA + 5);
        base.schemas.insert("zip".into(), pkg_format::SCHEMA + 2);
        base.schemas.insert("gone".into(), pkg_format::SCHEMA + 2);
        let chain = PinChain::from_repos(vec![common, base]);
        assert_eq!(
            chain.needs_newer_pkg().into_iter().collect::<Vec<_>>(),
            vec![("foo".to_string(), pkg_format::SCHEMA + 1), ("zip".to_string(), pkg_format::SCHEMA + 2)],
            "Common answers for tar; Base pins no `gone`"
        );
    }

}
