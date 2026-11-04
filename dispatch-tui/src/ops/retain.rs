//! A payload eviction pass: repo-server's retention plan with the guards only
//! the whole topology can supply. docs/design/repo.md "Retention: payload
//! eviction".

use crate::error::Error;
use crate::ops::topology::Topology;
use crate::ops::{bless, retract, verify};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const DEFAULT_KEEP: usize = 2;
pub const DEFAULT_BUDGET_BYTES: u64 = 50 << 30;

/// What the operator asked for, before it is resolved against the repo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    Bytes(u64),
    Builds(usize),
}

impl Default for Budget {
    fn default() -> Self {
        Budget::Bytes(DEFAULT_BUDGET_BYTES)
    }
}

/// `50G`, `500M`, `1T`, or `200builds`.
pub fn parse_budget(s: &str) -> Result<Budget, Error> {
    let bad = || Error::refused(format!("'{s}' is not a budget: use <N>M, <N>G, <N>T or <N>builds"));
    if let Some(n) = s.strip_suffix("builds") {
        let n: usize = n.parse().map_err(|_| bad())?;
        return if n == 0 { Err(bad()) } else { Ok(Budget::Builds(n)) };
    }
    let (n, shift) = match s.char_indices().last() {
        Some((i, 'M')) => (&s[..i], 20),
        Some((i, 'G')) => (&s[..i], 30),
        Some((i, 'T')) => (&s[..i], 40),
        _ => return Err(bad()),
    };
    let n: u64 = n.parse().map_err(|_| bad())?;
    match n.checked_mul(1 << shift) {
        Some(b) if b > 0 => Ok(Budget::Bytes(b)),
        _ => Err(bad()),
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
        Some(n) => retired_keys(&t.root.join("metadata"), repo, n)?,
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
    let (budget_bytes, budget_builds) = match ask.budget {
        Budget::Bytes(b) => (Some(b), None),
        Budget::Builds(n) => (None, Some(n)),
    };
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

/// Targets keys roots before `n` enroll and no root from `n` on does: the
/// clerks a client anchored at `n` already refuses.
fn retired_keys(meta: &Path, repo: &str, n: u64) -> Result<BTreeSet<String>, Error> {
    let enrolled = verify::enrolled_targets_keys(meta, repo).map_err(|findings| {
        let first = findings.first().map_or_else(String::new, |f| format!(": {} {}", f.subject, f.detail));
        Error::refused(format!("{repo}'s root chain does not verify{first}. Run verify first."))
    })?;
    let cut = usize::try_from(n.saturating_sub(1)).unwrap_or(usize::MAX);
    if n < 2 || cut >= enrolled.len() {
        return Err(Error::refused(format!(
            "--signed-before-root {n}: {repo} has roots 1 to {}, so it must be 2 to {}",
            enrolled.len(),
            enrolled.len()
        )));
    }
    let live: BTreeSet<&String> = enrolled[cut..].iter().flatten().collect();
    let keys: BTreeSet<String> = enrolled[..cut]
        .iter()
        .flatten()
        .filter(|k| !live.contains(k))
        .cloned()
        .collect();
    if keys.is_empty() {
        return Err(Error::refused(format!(
            "every targets key roots before {n} enroll is still enrolled from {n} on; \
             nothing is signed by a retired key"
        )));
    }
    Ok(keys)
}

/// Every other local repo's current-build inputs naming `repo`. A record names
/// the repo by its topology name, or by its pre-stream short name.
fn protected_inputs(topo: &Topology, repo: &str) -> Result<BTreeSet<String>, Error> {
    let mut names = vec![repo];
    if let Some((_, short)) = repo.split_once('-') {
        names.push(short);
    }
    let mut out = BTreeSet::new();
    for other in topo.stage_repos.iter().filter(|r| r.name != repo && r.url.is_none()) {
        if !other.root.exists() {
            continue;
        }
        let inputs = repo_server::Repo::open(&other.root)?
            .current_inputs(&names)
            .map_err(|e| Error::refused(format!("{}: {e}; its inputs cannot be guarded", other.name)))?;
        out.extend(inputs);
    }
    Ok(out)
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
    fn budgets_read_bytes_or_builds() {
        assert_eq!(parse_budget("50G").unwrap(), Budget::Bytes(50 << 30));
        assert_eq!(parse_budget("512M").unwrap(), Budget::Bytes(512 << 20));
        assert_eq!(parse_budget("1T").unwrap(), Budget::Bytes(1 << 40));
        assert_eq!(parse_budget("200builds").unwrap(), Budget::Builds(200));
        assert_eq!(parse_budget("17179869183G").unwrap(), Budget::Bytes(17179869183 << 30));
        for bad in ["", "G", "0G", "50", "50g", "-1G", "0builds", "xbuilds", "17179869184G", "16777216T", "18446744073709551615M", "\u{e9}G"] {
            assert!(parse_budget(bad).is_err(), "{bad}");
        }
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
