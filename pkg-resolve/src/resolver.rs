use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pkg_format::Manifest;

use crate::error::{Conflict, ConflictReason, ResolutionError};
use crate::index::{PackageId, PackageSpec, RepoIndex, StateView};
use crate::version::{VersionConstraint, vercmp};

#[derive(Debug, Clone)]
pub enum Goal {
    Install(PackageSpec),
    Remove(PackageId),
    Upgrade(PackageId),
    Hold(PackageId),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Closure {
    pub install: Vec<PackageId>,
    pub remove: Vec<PackageId>,
    pub upgrade: Vec<(PackageId, PackageId)>,
}

pub struct Resolver<'a> {
    repo: Option<&'a RepoIndex>,
    state: Option<&'a StateView>,
}

impl<'a> Resolver<'a> {
    pub fn from_repo(repo: &'a RepoIndex) -> Self {
        Self { repo: Some(repo), state: None }
    }

    pub fn from_state(state: &'a StateView) -> Self {
        Self { repo: None, state: Some(state) }
    }

    pub fn from_both(repo: &'a RepoIndex, state: &'a StateView) -> Self {
        Self { repo: Some(repo), state: Some(state) }
    }

    pub fn explain_failure(&self, err: &ResolutionError) -> String {
        match err {
            ResolutionError::Conflict(c) => format!("resolution failed: {}", c),
            other => format!("resolution failed: {}", other),
        }
    }

    pub fn resolve(&self, goals: &[Goal]) -> Result<Closure, ResolutionError> {
        let mut session = Session::new(self.repo, self.state);
        session.apply_goals(goals)?;
        session.walk_dependencies()?;
        session.check_global_conflicts()?;
        session.check_dependents()?;
        Ok(session.into_closure())
    }
}

struct Session<'a> {
    repo: Option<&'a RepoIndex>,
    holds: BTreeSet<PackageId>,
    chosen: BTreeMap<PackageId, &'a Manifest>,
    initial_installed: BTreeMap<PackageId, &'a Manifest>,
    explicit_remove: BTreeSet<PackageId>,
    queue: VecDeque<DepWork>,
    upgrades: BTreeMap<PackageId, PackageId>,
}

struct DepWork {
    requirer: PackageId,
    key: String,
    constraint: String,
}

impl<'a> Session<'a> {
    fn new(repo: Option<&'a RepoIndex>, state: Option<&'a StateView>) -> Self {
        let initial_installed: BTreeMap<PackageId, &Manifest> = state
            .map(|s| s.manifests().map(|m| (PackageId::from_manifest(m), m)).collect())
            .unwrap_or_default();
        Self {
            repo,
            holds: BTreeSet::new(),
            chosen: BTreeMap::new(),
            initial_installed,
            explicit_remove: BTreeSet::new(),
            queue: VecDeque::new(),
            upgrades: BTreeMap::new(),
        }
    }

    fn apply_goals(&mut self, goals: &[Goal]) -> Result<(), ResolutionError> {
        for g in goals {
            if let Goal::Hold(id) = g {
                self.holds.insert(id.clone());
            }
        }
        for g in goals {
            match g {
                Goal::Hold(_) => {}
                Goal::Install(spec) => self.install_goal(spec)?,
                Goal::Remove(id) => self.remove_goal(id)?,
                Goal::Upgrade(id) => self.upgrade_goal(id)?,
            }
        }
        Ok(())
    }

    fn install_goal(&mut self, spec: &PackageSpec) -> Result<(), ResolutionError> {
        if let Some(installed) = self.initial_installed.get(&spec.id).copied() {
            if spec.constraint.matches(&installed.package.version) {
                self.chosen.entry(spec.id.clone()).or_insert(installed);
                self.enqueue_requires(installed)?;
                return Ok(());
            }
            if self.holds.contains(&spec.id) {
                return Err(ResolutionError::HoldViolated {
                    id: spec.id.clone(),
                    version: installed.package.version.clone(),
                });
            }
        }
        let candidate = self.pick_candidate(&spec.id, &spec.constraint)?;
        let candidate_id = PackageId::from_manifest(candidate);
        if let Some(prev) = self.initial_installed.get(&candidate_id).copied() {
            if prev.package.version != candidate.package.version
                && !candidate.multi_installable.enabled
            {
                self.upgrades.insert(candidate_id.clone(), candidate_id.clone());
            }
        }
        self.chosen.insert(candidate_id, candidate);
        self.enqueue_requires(candidate)?;
        Ok(())
    }

    fn remove_goal(&mut self, id: &PackageId) -> Result<(), ResolutionError> {
        if self.holds.contains(id) {
            let v = self
                .initial_installed
                .get(id)
                .map(|m| m.package.version.clone())
                .unwrap_or_default();
            return Err(ResolutionError::HoldViolated { id: id.clone(), version: v });
        }
        if !self.initial_installed.contains_key(id) {
            return Err(ResolutionError::NotFound(id.clone()));
        }
        self.explicit_remove.insert(id.clone());
        Ok(())
    }

    fn upgrade_goal(&mut self, id: &PackageId) -> Result<(), ResolutionError> {
        if self.holds.contains(id) {
            let v = self
                .initial_installed
                .get(id)
                .map(|m| m.package.version.clone())
                .unwrap_or_default();
            return Err(ResolutionError::HoldViolated { id: id.clone(), version: v });
        }
        let installed = self
            .initial_installed
            .get(id)
            .copied()
            .ok_or_else(|| ResolutionError::NotFound(id.clone()))?;
        let candidates = self.repo.map(|r| r.candidates(id)).unwrap_or(&[]);
        let mut best: Option<&Manifest> = None;
        for c in candidates {
            if vercmp(&c.package.version, &installed.package.version) == std::cmp::Ordering::Greater
                && best
                    .map(|b| {
                        vercmp(&c.package.version, &b.package.version)
                            == std::cmp::Ordering::Greater
                    })
                    .unwrap_or(true)
            {
                best = Some(c);
            }
        }
        let Some(best) = best else {
            return Err(ResolutionError::NoCandidate {
                name: id.to_string(),
                constraint: format!(">{}", installed.package.version),
            });
        };
        self.chosen.insert(id.clone(), best);
        self.upgrades.insert(id.clone(), id.clone());
        self.enqueue_requires(best)?;
        Ok(())
    }

    fn pick_candidate(
        &self,
        id: &PackageId,
        constraint: &VersionConstraint,
    ) -> Result<&'a Manifest, ResolutionError> {
        let candidates = self.repo.map(|r| r.candidates(id)).unwrap_or(&[]);
        let mut available_versions: Vec<String> = Vec::new();
        let mut best: Option<&Manifest> = None;
        for c in candidates {
            available_versions.push(c.package.version.clone());
            if !constraint.matches(&c.package.version) {
                continue;
            }
            if let Some(b) = best {
                if vercmp(&c.package.version, &b.package.version) == std::cmp::Ordering::Greater {
                    best = Some(c);
                }
            } else {
                best = Some(c);
            }
        }
        best.ok_or_else(|| ResolutionError::Conflict(Conflict {
            requirer: id.clone(),
            requirement: constraint.to_string(),
            conflicting: id.clone(),
            reason: ConflictReason::NoVersionMatches {
                available: available_versions,
                constraint: constraint.to_string(),
            },
        }))
    }

    fn enqueue_requires(&mut self, m: &Manifest) -> Result<(), ResolutionError> {
        let requirer = PackageId::from_manifest(m);
        for (key, constraint) in &m.deps.requires {
            self.queue.push_back(DepWork {
                requirer: requirer.clone(),
                key: key.clone(),
                constraint: constraint.clone(),
            });
        }
        Ok(())
    }

    fn walk_dependencies(&mut self) -> Result<(), ResolutionError> {
        while let Some(w) = self.queue.pop_front() {
            self.satisfy_one(&w)?;
        }
        Ok(())
    }

    fn satisfy_one(&mut self, w: &DepWork) -> Result<(), ResolutionError> {
        let constraint = VersionConstraint::parse(&w.constraint)?;
        if let Some((_, _)) = parse_pkg_id(&w.key) {
            self.satisfy_pkg_id(w, &constraint)
        } else {
            self.satisfy_virtual(w, &constraint)
        }
    }

    fn satisfy_pkg_id(
        &mut self,
        w: &DepWork,
        constraint: &VersionConstraint,
    ) -> Result<(), ResolutionError> {
        let (name, sub) = parse_pkg_id(&w.key).expect("checked above");
        let id = PackageId::new(name, sub);
        if let Some(m) = self.chosen.get(&id).copied() {
            if !constraint.matches(&m.package.version) {
                return Err(ResolutionError::Conflict(Conflict {
                    requirer: w.requirer.clone(),
                    requirement: w.key.clone(),
                    conflicting: id,
                    reason: ConflictReason::NoVersionMatches {
                        available: vec![m.package.version.clone()],
                        constraint: constraint.to_string(),
                    },
                }));
            }
            return Ok(());
        }
        if !self.explicit_remove.contains(&id) {
            if let Some(m) = self.initial_installed.get(&id).copied() {
                if constraint.matches(&m.package.version) {
                    self.chosen.insert(id, m);
                    self.enqueue_requires(m)?;
                    return Ok(());
                }
                if self.holds.contains(&id) {
                    return Err(ResolutionError::HoldViolated {
                        id,
                        version: m.package.version.clone(),
                    });
                }
            }
        }
        let candidate = match self.pick_candidate(&id, constraint) {
            Ok(c) => c,
            Err(e) => return Err(promote_to_requirer(e, &w.requirer, &w.key)),
        };
        self.chosen.insert(id.clone(), candidate);
        self.enqueue_requires(candidate)?;
        Ok(())
    }

    fn satisfy_virtual(
        &mut self,
        w: &DepWork,
        constraint: &VersionConstraint,
    ) -> Result<(), ResolutionError> {
        if any_provides(self.chosen.values().copied(), &w.key, constraint) {
            return Ok(());
        }
        let already_installed = self.initial_installed.iter().filter(|(id, _)| {
            !self.explicit_remove.contains(id) && !self.chosen.contains_key(id)
        });
        for (id, m) in already_installed {
            if provides(m, &w.key, constraint) {
                self.chosen.insert(id.clone(), m);
                self.enqueue_requires(m)?;
                return Ok(());
            }
        }
        if let Some(repo) = self.repo {
            let mut best: Option<&Manifest> = None;
            for m in repo.manifests() {
                if !provides(m, &w.key, constraint) {
                    continue;
                }
                if let Some(b) = best {
                    if vercmp(&m.package.version, &b.package.version)
                        == std::cmp::Ordering::Greater
                    {
                        best = Some(m);
                    }
                } else {
                    best = Some(m);
                }
            }
            if let Some(m) = best {
                let id = PackageId::from_manifest(m);
                self.chosen.insert(id, m);
                self.enqueue_requires(m)?;
                return Ok(());
            }
        }
        Err(ResolutionError::Conflict(Conflict {
            requirer: w.requirer.clone(),
            requirement: format!("{} {}", w.key, constraint),
            conflicting: w.requirer.clone(),
            reason: ConflictReason::MissingProvider { missing: w.key.clone() },
        }))
    }

    fn final_set(&self) -> BTreeMap<&PackageId, &Manifest> {
        self.initial_installed
            .iter()
            .filter(|(id, _)| !self.explicit_remove.contains(id) && !self.chosen.contains_key(id))
            .map(|(id, m)| (id, *m))
            .chain(self.chosen.iter().map(|(id, m)| (id, *m)))
            .collect()
    }

    fn check_global_conflicts(&self) -> Result<(), ResolutionError> {
        let final_set = self.final_set();

        for (_, m) in final_set.iter() {
            for (key, constraint) in &m.deps.conflicts {
                let constraint_obj = VersionConstraint::parse(constraint)?;
                if let Some((name, sub)) = parse_pkg_id(key) {
                    let other_id = PackageId::new(name, sub);
                    if let Some(other) = final_set.get(&other_id) {
                        if constraint_obj.matches(&other.package.version) {
                            return Err(ResolutionError::Conflict(Conflict {
                                requirer: PackageId::from_manifest(m),
                                requirement: format!("conflicts {} {}", key, constraint),
                                conflicting: other_id,
                                reason: ConflictReason::ExplicitConflict {
                                    conflict_expr: format!("{} {}", key, constraint),
                                },
                            }));
                        }
                    }
                } else {
                    for (other_id, other) in final_set.iter() {
                        if PackageId::from_manifest(m) == **other_id {
                            continue;
                        }
                        if provides(other, key, &constraint_obj) {
                            return Err(ResolutionError::Conflict(Conflict {
                                requirer: PackageId::from_manifest(m),
                                requirement: format!("conflicts {} {}", key, constraint),
                                conflicting: (*other_id).clone(),
                                reason: ConflictReason::ExplicitConflict {
                                    conflict_expr: format!("{} {}", key, constraint),
                                },
                            }));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn check_dependents(&self) -> Result<(), ResolutionError> {
        if self.explicit_remove.is_empty() {
            return Ok(());
        }
        let initial_set: BTreeMap<&PackageId, &Manifest> = self
            .initial_installed
            .iter()
            .map(|(id, m)| (id, *m))
            .collect();
        let final_set = self.final_set();
        for (_, m) in final_set.iter() {
            let dependent = PackageId::from_manifest(m);
            for (key, constraint_str) in &m.deps.requires {
                let constraint = VersionConstraint::parse(constraint_str)?;
                if requirement_satisfied(&final_set, key, &constraint) {
                    continue;
                }
                // Pre-existing inconsistency: the requirement was already
                // unsatisfied before any goal applied. Not this remove's
                // fault; the input state is broken and the user has bigger
                // problems than a refused remove.
                if !requirement_satisfied(&initial_set, key, &constraint) {
                    continue;
                }
                let Some(being_removed) = self.find_blame_in_removed(key, &constraint) else {
                    continue;
                };
                return Err(ResolutionError::DependentBlocksRemoval {
                    being_removed,
                    dependent,
                    requirement: format!("{} {}", key, constraint_str),
                });
            }
        }
        Ok(())
    }

    fn find_blame_in_removed(
        &self,
        key: &str,
        constraint: &VersionConstraint,
    ) -> Option<PackageId> {
        for id in &self.explicit_remove {
            let Some(m) = self.initial_installed.get(id).copied() else { continue };
            if let Some((name, sub)) = parse_pkg_id(key) {
                if id.name == name && id.subpkg == sub && constraint.matches(&m.package.version) {
                    return Some(id.clone());
                }
            } else if provides(m, key, constraint) {
                return Some(id.clone());
            }
        }
        None
    }

    fn into_closure(self) -> Closure {
        let mut install: Vec<PackageId> = Vec::new();
        let mut upgrade: Vec<(PackageId, PackageId)> = Vec::new();
        let mut remove: Vec<PackageId> = self.explicit_remove.iter().cloned().collect();

        for (id, m) in &self.chosen {
            match self.initial_installed.get(id) {
                Some(prev) if prev.package.version == m.package.version => {}
                Some(_) => upgrade.push((id.clone(), id.clone())),
                None => install.push(id.clone()),
            }
            let _ = m;
        }
        install.sort();
        upgrade.sort();
        remove.sort();
        Closure { install, remove, upgrade }
    }
}

fn parse_pkg_id(key: &str) -> Option<(&str, &str)> {
    let (name, sub) = key.split_once('/')?;
    if name.is_empty() || sub.is_empty() {
        return None;
    }
    Some((name, sub))
}

fn any_provides<'a, I: Iterator<Item = &'a Manifest>>(
    iter: I,
    key: &str,
    constraint: &VersionConstraint,
) -> bool {
    for m in iter {
        if provides(m, key, constraint) {
            return true;
        }
    }
    false
}

fn provides(m: &Manifest, key: &str, constraint: &VersionConstraint) -> bool {
    if !m.deps.provides.contains_key(key) {
        return false;
    }
    constraint.matches(&m.package.version)
}

fn requirement_satisfied(
    final_set: &BTreeMap<&PackageId, &Manifest>,
    key: &str,
    constraint: &VersionConstraint,
) -> bool {
    if let Some((name, sub)) = parse_pkg_id(key) {
        let needle = PackageId::new(name, sub);
        if let Some(m) = final_set.get(&needle) {
            return constraint.matches(&m.package.version);
        }
        return false;
    }
    final_set.values().any(|m| provides(m, key, constraint))
}

fn promote_to_requirer(
    err: ResolutionError,
    requirer: &PackageId,
    requirement: &str,
) -> ResolutionError {
    match err {
        ResolutionError::Conflict(c) => ResolutionError::Conflict(Conflict {
            requirer: requirer.clone(),
            requirement: requirement.to_string(),
            ..c
        }),
        other => other,
    }
}
