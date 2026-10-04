//! Sweeping a repo's unreferenced blobs once retraction has left them behind.
//!
//! The write is `repo_server::Repo::gc`, under the repo lock every publish
//! takes, so the daemon can stay up. The plan is read from `validate()`, the
//! same walk gc makes, so what it lists is what gc would reap now. Nothing is
//! re-signed: gc removes only blobs no signed metadata names.

use crate::error::Error;
use crate::ops::topology::Topology;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// The window a superseded metadata chain stays readable after a roll. A
/// client that read the old chain just before a retraction can still be
/// fetching the payload it named, so gc never reaps inside it.
pub const MIN_AGE_FLOOR: Duration = repo_server::METADATA_RETENTION;

pub const DEFAULT_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Store {
    pub store: String,
    pub reap: usize,
    pub reap_bytes: u64,
    /// Orphans younger than the window: left for a later pass.
    pub young: usize,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub repo: String,
    pub root: PathBuf,
    pub min_age: Duration,
    pub stores: Vec<Store>,
    /// Stub-less provenance records. gc holds each while a source it roots is
    /// inside that source's license window, so how many reap is decided there.
    pub orphan_records: usize,
}

impl Plan {
    pub fn reap(&self) -> usize {
        self.stores.iter().map(|s| s.reap).sum()
    }

    pub fn reap_bytes(&self) -> u64 {
        self.stores.iter().map(|s| s.reap_bytes).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.reap() == 0 && self.orphan_records == 0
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
    let report = repo_server::Repo::open(&t.root)?.validate()?;
    let malformed: Vec<String> = report
        .malformed_records
        .iter()
        .chain(&report.malformed_stubs)
        .map(|p| p.display().to_string())
        .collect();
    if !malformed.is_empty() {
        return Err(Error::refused(format!(
            "{repo} has {} provenance record(s) or stub(s) that do not parse ({}). \
             What they pin would look unreferenced, so gc refuses until they are \
             fixed or removed.",
            malformed.len(),
            malformed.join(", ")
        )));
    }

    let now = SystemTime::now();
    let tally = |store: &str, orphans: &[repo_server::OrphanBlob]| {
        let mut s = Store {
            store: store.to_string(),
            ..Default::default()
        };
        for o in orphans {
            if now.duration_since(o.mtime).unwrap_or_default() < min_age {
                s.young += 1;
            } else {
                s.reap += 1;
                s.reap_bytes = s.reap_bytes.saturating_add(o.size);
            }
        }
        s
    };
    let mut stores = vec![
        tally("data", &report.orphan_blobs),
        tally("sources", &report.orphan_sources),
    ];
    stores.extend(report.aux_stores.iter().map(|a| tally(a.store, &a.orphans)));

    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        min_age,
        stores,
        orphan_records: report.orphan_records.len(),
    })
}

pub fn apply(plan: &Plan) -> Result<repo_server::GcStats, Error> {
    Ok(repo_server::Repo::open(&plan.root)?.gc(plan.min_age)?)
}
