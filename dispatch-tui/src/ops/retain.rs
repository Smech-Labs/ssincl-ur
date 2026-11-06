//! A payload eviction pass: repo-server's retention plan with the guards only
//! the whole topology can supply. docs/design/repo.md "Retention: payload
//! eviction".

use crate::error::Error;
use crate::ops::topology::Topology;
use crate::ops::{bless, retract};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const DEFAULT_KEEP: usize = 2;
pub const DEFAULT_BUDGET_BYTES: u64 = 50 << 30;

/// What the operator asked for, before it is resolved against the repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// Builds signed by a targets key only roots before this version enroll.
    pub signed_before_root: Option<u64>,
    pub before: Option<SystemTime>,
    pub no_provenance: bool,
    pub buildroot_below: Option<u32>,
    pub keep: usize,
    pub budget: Budget,
    /// No selector: every superseded build past `keep`.
    pub superseded: bool,
}

pub use repo_server::Budget;

/// `50G`, `500M`, `1T`, or `200builds`.
pub fn parse_budget(s: &str) -> Result<Budget, Error> {
    repo_server::parse_budget(s).map_err(refusal)
}

/// A repo-server retention refusal is the operator's to read, not a crash.
fn refusal(e: repo_server::Error) -> Error {
    match e {
        repo_server::Error::RetentionRefused { message } => Error::refused(message),
        e => e.into(),
    }
}

/// The UTC date of `t`, as `parse_date` reads it.
pub fn day(t: SystemTime) -> String {
    pkg_tuf::format_expires(t)[..10].to_string()
}

/// `YYYY-MM-DD`, midnight UTC.
pub fn parse_date(s: &str) -> Result<SystemTime, Error> {
    let shaped = s.len() == 10 && s.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
    if !shaped {
        return Err(Error::refused(format!("'{s}' is not a date: use YYYY-MM-DD")));
    }
    pkg_tuf::parse_expires(&format!("{s}T00:00:00Z"))
        .map_err(|e| Error::refused(format!("'{s}' is not a date: {e}")))
}

impl Default for Ask {
    fn default() -> Self {
        Ask {
            signed_before_root: None,
            before: None,
            no_provenance: false,
            buildroot_below: None,
            keep: 0,
            budget: Budget::Bytes(DEFAULT_BUDGET_BYTES),
            superseded: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub repo: String,
    pub root: PathBuf,
    pub ask: Ask,
    /// The keys `signed_before_root` resolved to.
    pub keys: BTreeSet<String>,
    /// Payloads other repos' current builds take as inputs from this one.
    pub protected: BTreeSet<String>,
    /// The topology the guard was read from, read again at apply.
    pub topo: Topology,
    pub plan: repo_server::RetentionPlan,
}

pub fn plan(topo: &Topology, layout: &deploy_env::Layout, repo: &str, ask: &Ask) -> Result<Plan, Error> {
    let Some(t) = topo.get(repo) else {
        let known: Vec<&str> = topo.stage_repos.iter().map(|r| r.name.as_str()).collect();
        return Err(Error::refused(format!(
            "{repo} is not in the topology. Known repos: {}",
            known.join(", ")
        )));
    };
    if t.url.is_some() {
        return Err(Error::refused(format!(
            "{repo} is a federated mirror. Its tree follows the source's; evict at \
             the source and the next mirror push drops the payloads."
        )));
    }
    if bless::read_blessed(&layout.config_file("blessed-bases.list"))?.iter().any(|b| b == repo) {
        return Err(Error::refused(format!(
            "{repo} is in blessed-bases.list: a permanent floor, never evicted from."
        )));
    }
    let selected = ask.signed_before_root.is_some()
        || ask.before.is_some()
        || ask.no_provenance
        || ask.buildroot_below.is_some();
    if !selected && !ask.superseded {
        return Err(Error::refused(
            "name a selector (--signed-before-root, --before, --no-provenance, \
             --buildroot-below), or --superseded for every superseded build past --keep"
                .to_string(),
        ));
    }

    let keys = match ask.signed_before_root {
        Some(n) => retired_keys(&t.root.join("metadata"), n)?,
        None => BTreeSet::new(),
    };
    let protected = protected_inputs(topo, repo)?;
    let plan = repo_server::Repo::open(&t.root)?.retention_plan(&policy(ask, &keys), &protected)?;
    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        ask: ask.clone(),
        keys,
        protected,
        topo: topo.clone(),
        plan,
    })
}

fn policy(ask: &Ask, keys: &BTreeSet<String>) -> repo_server::RetentionPolicy {
    let (budget_bytes, budget_builds) = ask.budget.split();
    repo_server::RetentionPolicy {
        signed_by: ask.signed_before_root.map(|_| keys.clone()),
        published_before: ask.before,
        without_provenance: ask.no_provenance,
        buildroot_below: ask.buildroot_below,
        keep: ask.keep,
        budget_bytes,
        budget_builds,
    }
}

/// The clerks a client anchored at `n` already refuses, with the flag's name
/// in the refusal.
fn retired_keys(meta: &Path, n: u64) -> Result<BTreeSet<String>, Error> {
    repo_server::retired_targets_keys(meta, n).map_err(|e| match refusal(e) {
        Error::Refused { reason } if reason.starts_with("signed before root") => {
            Error::refused(reason.replacen("signed before root", "--signed-before-root", 1))
        }
        e => e,
    })
}

/// Every other local repo's current-build inputs naming `repo`.
fn protected_inputs(topo: &Topology, repo: &str) -> Result<BTreeSet<String>, Error> {
    let others: Vec<&Path> =
        topo.stage_repos.iter().filter(|r| r.name != repo && r.url.is_none()).map(|r| r.root.as_path()).collect();
    repo_server::protected_inputs(repo, &others).map_err(|e| Error::refused(format!("{e}; the inputs other repos take cannot be guarded")))
}

/// Evict the planned builds in one roll. The current-set guard is repo-server's,
/// re-checked under the repo lock; the cross-repo input guard is re-read here,
/// since another repo may have published onto a planned build since the plan.
pub fn apply(plan: &Plan, seed_path: &Path) -> Result<repo_server::EvictOutcome, Error> {
    let signer = retract::signer(seed_path)?;
    retract::enrolled(&plan.root.join("metadata"), &signer)?;
    let repo = repo_server::Repo::open(&plan.root)?;
    let fresh = protected_inputs(&plan.topo, &plan.repo)?;
    if !fresh.is_subset(&plan.protected) {
        let now = repo.retention_plan(&policy(&plan.ask, &plan.keys), &fresh)?;
        let still: BTreeSet<&repo_server::BuildId> = now.builds.iter().map(|b| &b.build).collect();
        let held: Vec<String> =
            plan.plan.builds.iter().filter(|b| !still.contains(&b.build)).map(|b| b.build.to_string()).collect();
        if !held.is_empty() {
            return Err(Error::refused(format!(
                "since the plan, another repo's current build took an input from {}; nothing evicted. Plan again.",
                held.join(", ")
            )));
        }
    }
    let builds: Vec<repo_server::BuildId> = plan.plan.builds.iter().map(|b| b.build.clone()).collect();
    Ok(repo.evict(&signer, &builds)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_refusal_is_the_operators_to_read() {
        assert_eq!(parse_budget("50G").unwrap(), Budget::Bytes(50 << 30));
        assert!(matches!(parse_budget("50"), Err(Error::Refused { .. })));
    }

    #[test]
    fn dates_are_utc_midnight() {
        let t = parse_date("2026-09-01").unwrap();
        assert_eq!(pkg_tuf::format_expires(t), "2026-09-01T00:00:00Z");
        for bad in ["2026-9-1", "2026/09/01", "2026-13-01", "yesterday", "2026-09-\u{e9}", "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"] {
            assert!(parse_date(bad).is_err(), "{bad}");
        }
    }
}
