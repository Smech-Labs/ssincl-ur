//! Gate layout mutations that change what a build resolves against while an
//! affected stage repo is converging.
//!
//! Repointing a `primary`, a floor, or a consume edge mid-convergence lets
//! in-flight builds resolve against the old topology while new ones resolve
//! against the new, landing mixed-lineage output in one repo. The per-build
//! topology snapshot makes that auditable after the fact, but auditable-mixed
//! is still wrong. So a resolution-affecting mutation is refused (409) while
//! any repo in its blast radius has a Running or Pending job -- unless the
//! caller passes `override=true` (bring-up needs the escape hatch).
//!
//! Watch-flag edits and pure creates (a new node nothing builds into yet)
//! change no resolution and are never gated. See docs/design/topology-store.md.

use std::collections::{BTreeMap, BTreeSet};

use autobuilder_api::{JobState, RunId, StageRepoName};

use crate::Error;
use crate::config::{RegistryConfig, StageRepoConfig, Topology, primary_repo_for};
use crate::state::{JobFilter, StateStore};

/// One in-flight build standing in the way of a mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocker {
    pub repo: String,
    pub recipe: String,
    pub job_id: String,
    pub state: JobState,
}

/// The repos whose in-flight builds could resolve differently after moving
/// from `before` to `after` -- the blast radius the gate checks. Empty means
/// the mutation changes nothing a build resolves against (watch-only edits,
/// pure creates), so it is never gated.
pub fn affected_repos(before: &Topology, after: &Topology) -> BTreeSet<String> {
    let mut affected = BTreeSet::new();

    // 1. A repo whose own resolution-affecting fields changed, or that was
    //    removed. Watch flags are deliberately excluded -- they steer
    //    watchers, not what a build resolves against. A newly-added repo is
    //    NOT affected: nothing is building into it yet.
    let after_repos: BTreeMap<&str, &StageRepoConfig> =
        after.stage_repos.iter().map(|s| (s.name.as_str(), s)).collect();
    for b in &before.stage_repos {
        match after_repos.get(b.name.as_str()) {
            None => {
                affected.insert(b.name.clone());
            }
            Some(a) => {
                if a.realizes != b.realizes
                    || a.primary != b.primary
                    || a.buildroot_repo != b.buildroot_repo
                    || a.kind != b.kind
                {
                    affected.insert(b.name.clone());
                }
            }
        }
    }

    // 2. Registries whose consume-stack-relevant fields changed: `consumes`,
    //    `default_mode`, removal, or a flipped primary. A build in such a
    //    registry -- or in any registry that resolves *through* it -- reads a
    //    different overlay stack after the change.
    let after_regs: BTreeMap<&str, &RegistryConfig> =
        after.registries.iter().map(|r| (r.name.as_str(), r)).collect();
    let mut changed_regs: BTreeSet<String> = BTreeSet::new();
    for b in &before.registries {
        match after_regs.get(b.name.as_str()) {
            None => {
                changed_regs.insert(b.name.clone());
            }
            Some(a) => {
                if a.consumes != b.consumes || a.default_mode != b.default_mode {
                    changed_regs.insert(b.name.clone());
                }
            }
        }
    }
    // A primary flip shows on the two repos in (1), but the *consumers* of the
    // registry resolve its primary as an overlay, so treat the registry as
    // changed and let the consumer expansion below reach them.
    for reg in registry_names(before, after) {
        let pb = primary_repo_for(&before.stage_repos, &reg).map(|s| s.name.as_str());
        let pa = primary_repo_for(&after.stage_repos, &reg).map(|s| s.name.as_str());
        if pb != pa {
            changed_regs.insert(reg);
        }
    }

    // Expand each changed registry to itself plus every registry that
    // transitively consumes it, then to those registries' realizer repos.
    for reg in expand_consumers(before, after, &changed_regs) {
        for s in before
            .stage_repos
            .iter()
            .filter(|s| s.realizes.as_deref() == Some(reg.as_str()))
        {
            affected.insert(s.name.clone());
        }
    }

    // 3. Reads-it: a repo that floors on an affected repo reads it during
    //    sysroot assembly, so its in-flight build is affected too. One hop is
    //    enough -- a floor is a built artifact, so the chain does not compound
    //    the way the consume graph does.
    let seed: Vec<String> = affected.iter().cloned().collect();
    for name in seed {
        for s in before
            .stage_repos
            .iter()
            .filter(|s| s.buildroot_repo.as_deref() == Some(name.as_str()))
        {
            affected.insert(s.name.clone());
        }
    }

    affected
}

fn registry_names(before: &Topology, after: &Topology) -> BTreeSet<String> {
    before
        .registries
        .iter()
        .chain(after.registries.iter())
        .map(|r| r.name.clone())
        .collect()
}

/// `changed` plus every registry that transitively consumes a changed one.
/// Consume edges from both topologies are unioned so a just-added edge counts.
/// Edge `R -> G` means "R consumes G"; a change at G reaches its consumers, so
/// we walk the reverse edge (G to each R that lists G in `consumes`).
fn expand_consumers(
    before: &Topology,
    after: &Topology,
    changed: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut consumers_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in before.registries.iter().chain(after.registries.iter()) {
        for g in &r.consumes {
            let list = consumers_of.entry(g.clone()).or_default();
            if !list.contains(&r.name) {
                list.push(r.name.clone());
            }
        }
    }
    let mut out: BTreeSet<String> = changed.clone();
    let mut stack: Vec<String> = changed.iter().cloned().collect();
    while let Some(g) = stack.pop() {
        if let Some(consumers) = consumers_of.get(&g) {
            for r in consumers {
                if out.insert(r.clone()) {
                    stack.push(r.clone());
                }
            }
        }
    }
    out
}

/// Running or Pending jobs whose target stage repo is in `affected`. Empty
/// when nothing in the blast radius is building. Maps each in-flight job to
/// its stage repo through its run.
pub fn in_flight_blockers(
    store: &dyn StateStore,
    affected: &BTreeSet<String>,
) -> Result<Vec<Blocker>, Error> {
    if affected.is_empty() {
        return Ok(Vec::new());
    }
    let mut jobs = store.list_jobs(&JobFilter {
        state: Some(JobState::Running),
        ..Default::default()
    })?;
    jobs.extend(store.list_jobs(&JobFilter {
        state: Some(JobState::Pending),
        ..Default::default()
    })?);

    // run_id -> stage repo, memoized: a convergence pass shares one run across
    // many jobs, so this collapses to a handful of get_run calls.
    let mut repo_of_run: BTreeMap<RunId, Option<StageRepoName>> = BTreeMap::new();
    let mut blockers = Vec::new();
    for job in jobs {
        let repo = match repo_of_run.get(&job.run_id) {
            Some(r) => r.clone(),
            None => {
                let r = store.get_run(&job.run_id)?.map(|run| run.stage_repo);
                repo_of_run.insert(job.run_id.clone(), r.clone());
                r
            }
        };
        if let Some(repo) = repo {
            if affected.contains(repo.as_str()) {
                blockers.push(Blocker {
                    repo: repo.as_str().to_string(),
                    recipe: job.recipe.as_str().to_string(),
                    job_id: job.id.as_str().to_string(),
                    state: job.state,
                });
            }
        }
    }
    Ok(blockers)
}

/// A human-facing 409 reason listing what is in the way, deduped by repo.
pub fn blocked_message(blockers: &[Blocker]) -> String {
    let mut by_repo: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for b in blockers {
        by_repo.entry(b.repo.as_str()).or_default().push(b.recipe.as_str());
    }
    let parts: Vec<String> = by_repo
        .iter()
        .map(|(repo, recipes)| format!("{repo} ({})", recipes.join(", ")))
        .collect();
    format!(
        "topology change refused: {} still converging: {}. \
         Wait for it to settle, or retry with override=true to force.",
        if blockers.len() == 1 { "a build is" } else { "builds are" },
        parts.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StageRepoKind;
    use autobuilder_api::BuildMode;
    use std::path::PathBuf;

    fn repo(name: &str, realizes: Option<&str>, primary: bool, floor: Option<&str>) -> StageRepoConfig {
        StageRepoConfig {
            name: name.into(),
            root: PathBuf::from(format!("/r/{name}")),
            url: None,
            trust_root_path: PathBuf::from("/t"),
            retention_days: 30,
            kind: StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: realizes.map(Into::into),
            primary,
            buildroot_repo: floor.map(Into::into),
            watch_upstream: true,
            watch_cve: true,
            watch_bump: true,
        }
    }

    fn reg(name: &str, consumes: &[&str]) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            git_url: format!("file:///r/{name}"),
            local_path: PathBuf::from(format!("/r/{name}")),
            default_mode: BuildMode::Release,
            consumes: consumes.iter().map(|s| s.to_string()).collect(),
            closure: None,
        }
    }

    fn topo(regs: Vec<RegistryConfig>, repos: Vec<StageRepoConfig>) -> Topology {
        Topology { registries: regs, stage_repos: repos }
    }

    #[test]
    fn watch_only_edit_affects_nothing() {
        let before = topo(vec![reg("base", &[])], vec![repo("Base", Some("base"), true, None)]);
        let mut after = before.clone();
        after.stage_repos[0].watch_bump = false;
        assert!(affected_repos(&before, &after).is_empty());
    }

    #[test]
    fn a_new_repo_is_not_affected() {
        let before = topo(vec![reg("base", &[])], vec![repo("Base", Some("base"), true, None)]);
        let mut after = before.clone();
        after.stage_repos.push(repo("Scratch", None, false, None));
        assert!(affected_repos(&before, &after).is_empty());
    }

    #[test]
    fn changing_a_repos_floor_affects_that_repo() {
        let before = topo(
            vec![reg("buildroot", &[])],
            vec![repo("BR-2", Some("buildroot"), true, Some("BR-1"))],
        );
        let mut after = before.clone();
        after.stage_repos[0].buildroot_repo = Some("BR-1b".into());
        assert_eq!(affected_repos(&before, &after), BTreeSet::from(["BR-2".to_string()]));
    }

    #[test]
    fn floor_change_reaches_the_repo_that_floors_on_it() {
        // Retargeting BR-1 (kind flip) must also flag BR-2, which floors on it.
        let before = topo(
            vec![reg("buildroot", &[])],
            vec![
                repo("BR-1", Some("buildroot"), true, None),
                repo("BR-2", None, false, Some("BR-1")),
            ],
        );
        let mut after = before.clone();
        after.stage_repos[0].kind = StageRepoKind::Seed;
        let a = affected_repos(&before, &after);
        assert!(a.contains("BR-1"));
        assert!(a.contains("BR-2"), "the repo flooring on BR-1 must be reached");
    }

    #[test]
    fn repointing_a_primary_reaches_transitive_consumers() {
        // common consumes base; a build in Common resolves base's primary, so
        // flipping base's primary must flag Common (and Base).
        let before = topo(
            vec![reg("base", &[]), reg("common", &["base"])],
            vec![
                repo("Base", Some("base"), true, None),
                repo("BaseNext", Some("base"), false, None),
                repo("Common", Some("common"), true, None),
            ],
        );
        let mut after = before.clone();
        after.stage_repos[0].primary = false;
        after.stage_repos[1].primary = true;
        let a = affected_repos(&before, &after);
        assert!(a.contains("Base") && a.contains("BaseNext"), "{a:?}");
        assert!(a.contains("Common"), "consumer of base must be reached: {a:?}");
    }

    #[test]
    fn changing_registry_consumes_affects_its_realizers() {
        let before = topo(
            vec![reg("base", &[]), reg("common", &[])],
            vec![
                repo("Base", Some("base"), true, None),
                repo("Common", Some("common"), true, None),
            ],
        );
        let mut after = before.clone();
        after.registries[1].consumes = vec!["base".into()];
        let a = affected_repos(&before, &after);
        assert!(a.contains("Common"), "{a:?}");
    }

    #[test]
    fn blocked_message_dedupes_by_repo() {
        let blockers = vec![
            Blocker { repo: "Common".into(), recipe: "attr".into(), job_id: "1".into(), state: JobState::Running },
            Blocker { repo: "Common".into(), recipe: "acl".into(), job_id: "2".into(), state: JobState::Pending },
        ];
        let m = blocked_message(&blockers);
        assert!(m.contains("Common (attr, acl)"), "{m}");
        assert!(m.contains("override=true"), "{m}");
    }
}
