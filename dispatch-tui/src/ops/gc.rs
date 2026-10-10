//! Sweeps unreferenced blobs under the publish lock; the plan comes from the same walk gc makes.

use crate::error::Error;
use crate::ops::topology::Topology;
use std::path::PathBuf;
use std::time::Duration;

/// The window a superseded metadata chain stays readable after a roll. A
/// retraction restarts its payload's age, so a client that read the old chain
/// just before it can still fetch the payload; gc never reaps inside this.
pub const MIN_AGE_FLOOR: Duration = repo_server::METADATA_RETENTION;

pub const DEFAULT_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// repo-server's own per-store judgement, so the plan and gc cannot disagree.
pub use repo_server::GcStore as Store;

#[derive(Debug, Clone)]
pub struct Plan {
    pub repo: String,
    pub root: PathBuf,
    pub min_age: Duration,
    pub stores: Vec<Store>,
}

impl Plan {
    pub fn reap(&self) -> usize {
        self.stores.iter().map(|s| s.reap).sum()
    }

    pub fn reap_bytes(&self) -> u64 {
        self.stores.iter().map(|s| s.reap_bytes).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.reap() == 0
    }
}

/// `24h`, `7d`, or a bare number of hours.
pub fn parse_min_age(s: &str) -> Result<Duration, Error> {
    let (n, unit) = match s.strip_suffix('d') {
        Some(n) => (n, 24 * 60 * 60),
        None => (s.strip_suffix('h').unwrap_or(s), 60 * 60),
    };
    let n: u64 = n
        .parse()
        .map_err(|_| Error::refused(format!("'{s}' is not a min-age: use <N>h or <N>d")))?;
    let age = Duration::from_secs(n.saturating_mul(unit));
    if age < MIN_AGE_FLOOR {
        return Err(Error::refused(format!(
            "a min-age under {}h would reap a payload a client reading the \
             previous metadata chain can still be fetching",
            MIN_AGE_FLOOR.as_secs() / 3600
        )));
    }
    Ok(age)
}

pub fn plan(topo: &Topology, repo: &str, min_age: Duration) -> Result<Plan, Error> {
    let Some(t) = topo.get(repo) else {
        let known: Vec<&str> = topo.stage_repos.iter().map(|r| r.name.as_str()).collect();
        return Err(Error::refused(format!(
            "{repo} is not in the topology. Known repos: {}",
            known.join(", ")
        )));
    };
    if t.url.is_some() {
        return Err(Error::refused(format!(
            "{repo} is a federated mirror. Its tree follows the source's, so gc \
             runs at the source and the next mirror push drops what it reaped."
        )));
    }
    let stores = match repo_server::Repo::open(&t.root)?.gc_plan(min_age) {
        Ok(stores) => stores,
        Err(repo_server::Error::GcRefused { malformed }) => {
            let malformed: Vec<String> = malformed.iter().map(|p| p.display().to_string()).collect();
            return Err(Error::refused(format!(
                "{repo} has {} provenance record(s) or stub(s) that do not parse ({}). \
                 What they pin would look unreferenced, so gc refuses until they are \
                 fixed or removed.",
                malformed.len(),
                malformed.join(", ")
            )));
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        min_age,
        stores,
    })
}

pub fn apply(plan: &Plan) -> Result<repo_server::GcStats, Error> {
    Ok(repo_server::Repo::open(&plan.root)?.gc(plan.min_age)?)
}
