//! Advancing an installed anchor: the root file it becomes, and the current
//! builds it orphans. Writes nothing: the anchors ship in pkg-repo-sandcastle,
//! and only a compromise or a deliberate cut moves them (docs/design/trust.md).

use std::path::PathBuf;

use crate::ops::topology;
use crate::ops::verify::{self, Report};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub repo: String,
    /// The installed anchor's version.
    pub from: u64,
    pub version: u64,
    /// `metadata/<version>.root.json` in the repo tree.
    pub source: PathBuf,
    pub sha256: String,
    /// The anchor's file name, under `/etc/pkg` and in the recipe's source.
    pub file_name: String,
    /// Current pkg-meta keys signed by a clerk only roots before `version`
    /// enroll.
    pub orphans: Vec<String>,
}

/// From the sweep in `report`, which must have reached the manifests stage
/// and found nothing in `repo`.
pub fn plan(
    layout: &deploy_env::Layout,
    report: &Report,
    repo: &str,
    version: u64,
) -> Result<Plan, String> {
    let rr = report
        .repos
        .iter()
        .find(|r| r.name == repo)
        .ok_or_else(|| format!("the sweep has no repo named {repo}"))?;
    if !rr.findings.is_empty() {
        return Err(format!(
            "verify found {} finding(s) in {repo}; an anchor advances only from a clean sweep",
            rr.findings.len()
        ));
    }
    let (Some(first), Some(last)) = (rr.advances.first(), rr.advances.last()) else {
        return Err(format!(
            "{repo} has no installed anchor older than its newest root; nothing to advance"
        ));
    };
    let adv = rr
        .advances
        .iter()
        .find(|a| a.version == version)
        .ok_or_else(|| {
            format!(
                "{repo}'s anchor can advance to v{}..=v{}, not v{version}",
                first.version, last.version
            )
        })?;
    let topo = topology::read(layout).map_err(|e| e.to_string())?;
    let tree = topo
        .stage_repos
        .iter()
        .find(|r| r.name == repo)
        .ok_or_else(|| format!("{repo} is not in the topology"))?;
    let source = tree.root.join(format!("metadata/{version}.root.json"));
    let bytes = std::fs::read(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    // The sweep verified the chain; this is the file the recipe gets, read
    // again, so it has to be that root and nothing else.
    match pkg_tuf::verify_root(&bytes, None) {
        Ok(r) if r.version == version => {}
        Ok(r) => return Err(format!("{} declares version {}", source.display(), r.version)),
        Err(e) => return Err(format!("{} does not verify: {e}", source.display())),
    }
    let anchor = layout.pkg_trust_root(repo);
    let file_name = anchor
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name", anchor.display()))?
        .to_string();
    Ok(Plan {
        repo: repo.to_string(),
        from: first.version - 1,
        version,
        source,
        sha256: verify::sha256_hex(&bytes),
        file_name,
        orphans: adv.stale.clone(),
    })
}

/// Refuses a plan that orphans current builds unless the operator accepted
/// that with `orphan`.
pub fn gate(p: &Plan, orphan: bool) -> Result<(), String> {
    if p.orphans.is_empty() || orphan {
        return Ok(());
    }
    Err(format!(
        "not advancing {} to v{}: it orphans {} current build(s). Rebuild them under the \
         current clerk, or accept that with --orphan",
        p.repo,
        p.version,
        p.orphans.len()
    ))
}

/// What the operator does with it, one line each.
pub fn describe(p: &Plan) -> Vec<String> {
    let mut out = vec![
        format!("advance {}'s anchor from v{} to v{}", p.repo, p.from, p.version),
        format!("  root file  {}", p.source.display()),
        format!("  sha256     {}", p.sha256),
        format!(
            "  becomes    pkg-repo-sandcastle source/{}: copy it there, bump the recipe's \
             version, file it through the designer",
            p.file_name
        ),
        format!(
            "Every system that installs it stops trusting clerks only roots before v{} enroll. \
             Compositions follow once the build host installs it.",
            p.version
        ),
    ];
    if !p.orphans.is_empty() {
        out.push(format!(
            "It orphans {} current build(s); rebuild them under the current clerk first:",
            p.orphans.len()
        ));
        out.extend(p.orphans.iter().map(|k| format!("  {k}")));
    }
    out
}
