use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pkg_format::{Capability, FileEntry, Manifest};

use crate::error::{Conflict, ConflictReason, ResolutionError};
use crate::index::{PackageId, PackageSpec, RepoIndex, Selected, StateView};
use crate::version::{VersionConstraint, cmp_nvr};

/// Newest build first: version, then release, which can carry an ABI
/// change at a fixed version (libxcrypt 4.5.2, libcrypt.so.1 -> .so.2).
fn nvr_cmp(a: &Manifest, b: &Manifest) -> std::cmp::Ordering {
    cmp_nvr(
        &a.package.version,
        a.package.release.into(),
        &b.package.version,
        b.package.release.into(),
    )
}

/// Id, then N-V-R, then digest: an order no input list can perturb, for
/// walks whose first hit names a refusal. State keeps a multi-installable
/// id's instances in insert order.
fn canonical_order(ms: &mut [&Manifest]) {
    ms.sort_by(|a, b| {
        (&a.package.name, &a.package.subpkg)
            .cmp(&(&b.package.name, &b.package.subpkg))
            .then_with(|| nvr_cmp(a, b))
            .then_with(|| a.payload.sha256.cmp(&b.payload.sha256))
    });
}

/// Highest by [`nvr_cmp`], earliest-seen winning an exact tie (one N-V-R
/// published by several repos in a consume stack).
fn highest<'m>(it: impl Iterator<Item = &'m Manifest>) -> Option<&'m Manifest> {
    it.reduce(|best, m| if nvr_cmp(m, best).is_gt() { m } else { best })
}

#[derive(Debug, Clone)]
pub enum Goal {
    Install(PackageSpec),
    /// Remove every installed instance of this id. For single-installable
    /// packages this is at most one; for multi-installable it is all
    /// of them. See `RemoveOne` to target a single instance.
    Remove(PackageId),
    /// Remove exactly the installed instance whose payload digest is
    /// `sel.digest`; `NotFound` if none carries it.
    RemoveOne(Selected),
    Hold(PackageId),
    /// Make `sel.id` be exactly the artifact `sel.digest` names, whatever is
    /// installed now, label included. See the component doc.
    Converge(Selected),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Closure {
    pub install: Vec<Selected>,
    pub remove: Vec<Selected>,
    pub upgrade: Vec<(Selected, Selected)>,
}

/// Which build-provenance requires a closure walks:
///
/// | mode       | context                            | rustlib | pkgconfig | perlapi |
/// |------------|------------------------------------|---------|-----------|---------|
/// | `Install`  | install/runtime transaction        | skip    | skip      | skip    |
/// | `Build`    | buildroot runtime-requires closure | honor   | skip      | skip    |
/// | `SysBuild` | `-sys` crate build-sysroot pass    | honor   | honor     | skip    |
///
/// See docs/design/rustlib-capability.md.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// Install/runtime transaction: skip all build-provenance requires.
    #[default]
    Install,
    /// Buildroot runtime-requires closure: honor `rustlib`, skip `pkgconfig`.
    Build,
    /// Dedicated `-sys` crate build-sysroot pass: honor both `rustlib` and
    /// `pkgconfig`, staging the transitive `.pc` chain a `-sys` build.rs
    /// pkg-config-queries plus any crate `.rlib`s it links.
    SysBuild,
}

impl ResolveMode {
    fn honors_build_provenance(self, ns: &str) -> bool {
        // perlapi is read by the drift reconciler, never walked; keep it off
        // SysBuild's blanket true.
        if ns == "perlapi" {
            return false;
        }
        match self {
            ResolveMode::Install => false,
            ResolveMode::Build => ns == "rustlib",
            ResolveMode::SysBuild => true,
        }
    }
}

/// A namespace whose requires drive a compile sysroot, never the shipped
/// result; which mode walks each is in [`ResolveMode`].
fn is_build_provenance_ns(ns: &str) -> bool {
    matches!(ns, "rustlib" | "pkgconfig" | "perlapi")
}

/// A crate library a consumer links. A Rust binary's own `rustlib:` requires
/// were compiled in; staging them would pin its build-time crate hashes into
/// an unrelated buildroot.
fn provides_rustlib(m: &Manifest) -> bool {
    m.deps
        .provides
        .keys()
        .any(|c| c.namespace.as_str() == "rustlib")
}

pub struct Resolver<'a> {
    repo: Option<&'a RepoIndex>,
    state: Option<&'a StateView>,
    mode: ResolveMode,
}

impl<'a> Resolver<'a> {
    pub fn from_repo(repo: &'a RepoIndex) -> Self {
        Self { repo: Some(repo), state: None, mode: ResolveMode::Install }
    }

    pub fn from_state(state: &'a StateView) -> Self {
        Self { repo: None, state: Some(state), mode: ResolveMode::Install }
    }

    pub fn from_both(repo: &'a RepoIndex, state: &'a StateView) -> Self {
        Self { repo: Some(repo), state: Some(state), mode: ResolveMode::Install }
    }

    /// Select the resolution mode (default [`ResolveMode::Install`]). Build
    /// closures assembling a compile sysroot use [`ResolveMode::Build`] so
    /// `rustlib:` requires stage the crate `.rlib`s the compile links.
    pub fn with_mode(mut self, mode: ResolveMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn explain_failure(&self, err: &ResolutionError) -> String {
        match err {
            // Render the Conflict itself, not the enum: the variant's Display
            // prefixes "constraint conflict:", which reads as a second header
            // after "resolution failed:".
            ResolutionError::Conflict(c) => {
                let hint = match &c.reason {
                    ConflictReason::MissingProvider { missing } => self.abi_mismatch_hint(missing),
                    _ => String::new(),
                };
                format!("resolution failed: {}{}", c, hint)
            }
            other => format!("resolution failed: {}", other),
        }
    }

    /// What `missing` is offered at, when something provides the capability
    /// but not at the required interface.
    ///
    /// `provides` rejects an interface mismatch, so such a manifest is
    /// filtered out before the refusal is raised and "no installed or
    /// candidate package provides 'rustlib:adler'" reads as if the crate
    /// were gone. For `rustlib` -- an exact metadata-hash match with no
    /// compatible fallback -- that is the common case, and it is the
    /// opposite repair: rebuild the requirer, not file the provider.
    fn abi_mismatch_hint(&self, missing: &str) -> String {
        let Some((ns, name)) = missing.split_once(':') else {
            return String::new();
        };
        let Ok(namespace) = pkg_format::Namespace::new(ns) else {
            return String::new();
        };
        let cap = Capability::new(namespace, name);
        let mut offered: BTreeSet<String> = BTreeSet::new();
        let installed = self.state.into_iter().flat_map(StateView::manifests);
        let in_repo = self.repo.into_iter().flat_map(RepoIndex::manifests);
        for m in installed.chain(in_repo) {
            let Some(attrs) = m.deps.provides.get(&cap) else {
                continue;
            };
            let token = attrs
                .abi
                .clone()
                .or_else(|| pkg_format::provided_abi_token(m, name))
                .unwrap_or_else(|| m.package.version.clone());
            offered.insert(format!("{}/{} at {}", m.package.name, m.package.subpkg, token));
        }
        if offered.is_empty() {
            return String::new();
        }
        format!(
            " -- but '{}' IS provided, at an interface this require does not match: {}. \
             Rebuild the requirer against that provider rather than filing a missing one.",
            missing,
            offered.into_iter().collect::<Vec<_>>().join(", ")
        )
    }

    pub fn resolve(&self, goals: &[Goal]) -> Result<Closure, ResolutionError> {
        let (closure, _) = self.run(goals, false)?;
        Ok(closure)
    }

    /// `resolve` with edge refusals overridden and returned in walk order;
    /// goals stay strict. See the component doc's "Forced resolution".
    pub fn resolve_forced(
        &self,
        goals: &[Goal],
    ) -> Result<(Closure, Vec<ResolutionError>), ResolutionError> {
        self.run(goals, true)
    }

    fn run(
        &self,
        goals: &[Goal],
        relax: bool,
    ) -> Result<(Closure, Vec<ResolutionError>), ResolutionError> {
        let mut session = Session::new(self.repo, self.state, self.mode, relax);
        session.apply_goals(goals)?;
        session.walk_dependencies()?;
        session.check_global_conflicts()?;
        session.check_dependents()?;
        let relaxed = std::mem::take(&mut session.relaxed);
        Ok((session.into_closure(), relaxed))
    }

    /// Every installed instance the mode's walk cannot reach from an
    /// installed instance of `keep_names` (set expansion is the caller's).
    /// An unsatisfied require in the installed set is an error, not an orphan.
    pub fn orphans(
        &self,
        keep_names: &BTreeSet<String>,
    ) -> Result<Vec<Selected>, ResolutionError> {
        let Some(state) = self.state else {
            return Ok(Vec::new());
        };

        // Resolved as a fresh install from the installed manifests, so
        // `install` is the whole reachable set, every anchored instance included.
        let repo = RepoIndex::from_manifests(state.manifests().cloned());
        let anchors: Vec<Goal> = state
            .manifests()
            .filter(|m| keep_names.contains(&m.package.name))
            .map(|m| Goal::Converge(Selected::from_manifest(m)))
            .collect();

        let reachable: BTreeSet<Selected> = if anchors.is_empty() {
            BTreeSet::new()
        } else {
            Resolver::from_repo(&repo)
                .with_mode(self.mode)
                .resolve(&anchors)?
                .install
                .into_iter()
                .collect()
        };

        let mut orphans: Vec<Selected> = state
            .manifests()
            .map(Selected::from_manifest)
            .filter(|sel| !reachable.contains(sel))
            .collect();
        orphans.sort();
        Ok(orphans)
    }
}

struct Session<'a> {
    repo: Option<&'a RepoIndex>,
    holds: BTreeSet<PackageId>,
    /// id -> payload digest -> manifest. Keyed on digest so two builds of one
    /// N-V-R from different repos stay distinct.
    chosen: BTreeMap<PackageId, BTreeMap<String, &'a Manifest>>,
    state: Option<&'a StateView>,
    /// Installed instances slated for removal.
    explicit_remove: BTreeSet<Selected>,
    queue: VecDeque<DepWork>,
    mode: ResolveMode,
    /// See [`Resolver::resolve_forced`].
    relax: bool,
    /// What `relax` overrode, in the order the walk hit them.
    relaxed: Vec<ResolutionError>,
}

struct DepWork {
    requirer: PackageId,
    key: Capability,
    constraint: String,
}

impl<'a> Session<'a> {
    fn new(
        repo: Option<&'a RepoIndex>,
        state: Option<&'a StateView>,
        mode: ResolveMode,
        relax: bool,
    ) -> Self {
        Self {
            repo,
            holds: BTreeSet::new(),
            chosen: BTreeMap::new(),
            state,
            explicit_remove: BTreeSet::new(),
            queue: VecDeque::new(),
            mode,
            relax,
            relaxed: Vec::new(),
        }
    }

    // Never called from apply_goals: that is what keeps a goal strict.
    fn relax_or_fail(&mut self, err: ResolutionError) -> Result<(), ResolutionError> {
        if self.relax && err.is_relaxable() {
            // The walk and check_dependents can both refuse the same removal.
            if !self.relaxed.contains(&err) {
                self.relaxed.push(err);
            }
            return Ok(());
        }
        Err(err)
    }

    fn installed_versions(&self, id: &PackageId) -> &'a [Manifest] {
        self.state.map(|s| s.versions(id)).unwrap_or(&[])
    }

    fn initial_manifests(&self) -> impl Iterator<Item = &'a Manifest> {
        self.state.into_iter().flat_map(StateView::manifests)
    }

    fn chosen_for_id(&self, id: &PackageId) -> impl Iterator<Item = &'a Manifest> + '_ {
        self.chosen.get(id).into_iter().flat_map(|inner| inner.values().copied())
    }

    fn chosen_contains(&self, sel: &Selected) -> bool {
        self.chosen
            .get(&sel.id)
            .is_some_and(|inner| inner.contains_key(&sel.digest))
    }

    fn chosen_insert(&mut self, sel: Selected, m: &'a Manifest) {
        self.chosen
            .entry(sel.id)
            .or_default()
            .insert(sel.digest, m);
    }

    // Two goals may not place two builds of one single-installable id.
    fn choose_goal(&mut self, sel: Selected, m: &'a Manifest) -> Result<(), ResolutionError> {
        if !m.multi_installable.enabled
            && self
                .chosen_for_id(&sel.id)
                .any(|c| !c.multi_installable.enabled && c.payload.sha256 != sel.digest)
        {
            return Err(ResolutionError::MultiVersionDisallowed(sel.id.to_string()));
        }
        self.chosen_insert(sel, m);
        Ok(())
    }

    fn hold_violated(&self, id: &PackageId) -> ResolutionError {
        ResolutionError::HoldViolated {
            id: id.clone(),
            version: self
                .installed_versions(id)
                .first()
                .map(|m| m.package.version.clone())
                .unwrap_or_default(),
        }
    }

    fn is_removed(&self, m: &Manifest) -> bool {
        self.explicit_remove.contains(&Selected::from_manifest(m))
    }

    fn removal_blocks(&self, id: PackageId, w: &DepWork) -> ResolutionError {
        ResolutionError::DependentBlocksRemoval {
            being_removed: id,
            dependent: w.requirer.clone(),
            requirement: format!("{} {}", w.key, w.constraint),
        }
    }

    fn id_fully_removed(&self, id: &PackageId) -> bool {
        let installed = self.installed_versions(id);
        if installed.is_empty() {
            return false;
        }
        installed.iter().all(|m| self.is_removed(m))
    }

    fn apply_goals(&mut self, goals: &[Goal]) -> Result<(), ResolutionError> {
        for g in goals {
            if let Goal::Hold(id) = g {
                if self.installed_versions(id).is_empty() {
                    return Err(ResolutionError::HoldOnNonInstalled(id.clone()));
                }
                self.holds.insert(id.clone());
            }
        }
        let placed: BTreeSet<&PackageId> = goals
            .iter()
            .filter_map(|g| match g {
                Goal::Install(spec) => Some(&spec.id),
                Goal::Converge(sel) => Some(&sel.id),
                _ => None,
            })
            .collect();
        for g in goals {
            // Dropping one multi-installable instance while adding another is
            // coherent; anything else asks for two final states.
            let removed = match g {
                Goal::Remove(id) => id,
                Goal::RemoveOne(sel)
                    if !self.installed_versions(&sel.id).iter().any(|m| m.multi_installable.enabled) =>
                {
                    &sel.id
                }
                _ => continue,
            };
            if placed.contains(removed) {
                return Err(ResolutionError::ContradictoryGoals(removed.clone()));
            }
        }
        for g in goals {
            match g {
                Goal::Hold(_) => {}
                Goal::Install(spec) => self.install_goal(spec)?,
                Goal::Remove(id) => self.remove_goal(id)?,
                Goal::RemoveOne(sel) => self.remove_one_goal(sel)?,
                Goal::Converge(sel) => self.converge_goal(sel)?,
            }
        }
        Ok(())
    }

    fn install_goal(&mut self, spec: &PackageSpec) -> Result<(), ResolutionError> {
        // highest, not first: state order is insert order
        let best_installed = self
            .installed_versions(&spec.id)
            .iter()
            .filter(|m| spec.constraint.matches(&m.package.version))
            .max_by(|a, b| nvr_cmp(a, b));
        if let Some(m) = best_installed {
            let sel = Selected::from_manifest(m);
            if !self.chosen_contains(&sel) {
                self.choose_goal(sel, m)?;
                self.enqueue_requires(m);
            }
            return Ok(());
        }
        let candidate = self.pick_candidate(&spec.id, &spec.constraint)?;
        let installed = self.installed_versions(&spec.id);
        if !candidate.multi_installable.enabled
            && !installed.is_empty()
            && self.holds.contains(&spec.id)
        {
            return Err(self.hold_violated(&spec.id));
        }
        let sel = Selected::from_manifest(candidate);
        self.choose_goal(sel, candidate)?;
        self.enqueue_requires(candidate);
        Ok(())
    }

    fn remove_goal(&mut self, id: &PackageId) -> Result<(), ResolutionError> {
        if self.holds.contains(id) {
            return Err(self.hold_violated(id));
        }
        let installed = self.installed_versions(id);
        if installed.is_empty() {
            return Err(ResolutionError::NotFound(id.clone()));
        }
        for m in installed {
            self.explicit_remove.insert(Selected::from_manifest(m));
        }
        Ok(())
    }

    fn remove_one_goal(&mut self, sel: &Selected) -> Result<(), ResolutionError> {
        if self.holds.contains(&sel.id) {
            return Err(ResolutionError::HoldViolated {
                id: sel.id.clone(),
                version: sel.version.clone(),
            });
        }
        let found = self
            .installed_versions(&sel.id)
            .iter()
            .find(|m| m.payload.sha256 == sel.digest)
            .ok_or_else(|| ResolutionError::NotFound(sel.id.clone()))?;
        self.explicit_remove.insert(Selected::from_manifest(found));
        Ok(())
    }

    fn converge_goal(&mut self, sel: &Selected) -> Result<(), ResolutionError> {
        let installed = self.installed_versions(&sel.id);
        let already = installed.iter().any(|m| m.payload.sha256 == sel.digest);
        if self.holds.contains(&sel.id) && !already {
            return Err(self.hold_violated(&sel.id));
        }
        // Exact first: a same-bytes release bump leaves two candidates with
        // this digest. by_digest serves a hand-built label no candidate has.
        let Some(m) = self
            .repo
            .and_then(|r| r.exact(sel).or_else(|| r.by_digest(&sel.id, &sel.digest)))
        else {
            return Err(ResolutionError::NotFound(sel.id.clone()));
        };
        self.choose_goal(Selected::from_manifest(m), m)?;
        self.enqueue_requires(m);
        Ok(())
    }

    fn pick_candidate(
        &self,
        id: &PackageId,
        constraint: &VersionConstraint,
    ) -> Result<&'a Manifest, ResolutionError> {
        let candidates = self.repo.map(|r| r.candidates(id)).unwrap_or(&[]);
        if candidates.is_empty() {
            return Err(ResolutionError::NoCandidate {
                name: id.to_string(),
                constraint: constraint.to_string(),
            });
        }
        let best = highest(
            candidates
                .iter()
                .filter(|c| constraint.matches(&c.package.version)),
        );
        best.ok_or_else(|| ResolutionError::Conflict(Box::new(Conflict {
            requirer: id.clone(),
            requirement: constraint.to_string(),
            conflicting: id.clone(),
            reason: ConflictReason::NoVersionMatches {
                available: {
                    let mut by_nvr: Vec<&Manifest> = candidates.iter().collect();
                    by_nvr.sort_by(|a, b| nvr_cmp(a, b));
                    by_nvr.iter().map(|c| c.package.version.clone()).collect()
                },
                constraint: constraint.to_string(),
            },
        })))
    }

    /// Whether this mode follows `key` out of `m` at all. A `rustlib:`
    /// require on a manifest that provides no `rustlib:` is build
    /// provenance on a statically linked tool; see [`provides_rustlib`].
    fn walks_require(&self, m: &Manifest, key: &Capability) -> bool {
        let ns = key.namespace.as_str();
        if is_build_provenance_ns(ns) && !self.mode.honors_build_provenance(ns) {
            return false;
        }
        ns != "rustlib" || provides_rustlib(m)
    }

    fn enqueue_requires(&mut self, m: &Manifest) {
        let requirer = PackageId::from_manifest(m);
        for (key, constraint) in &m.deps.requires {
            if !self.walks_require(m, key) {
                continue;
            }
            self.queue.push_back(DepWork {
                requirer: requirer.clone(),
                key: key.clone(),
                constraint: constraint.clone(),
            });
        }
    }

    fn walk_dependencies(&mut self) -> Result<(), ResolutionError> {
        while let Some(w) = self.queue.pop_front() {
            if let Err(e) = self.satisfy_one(&w) {
                self.relax_or_fail(e)?;
            }
        }
        Ok(())
    }

    fn satisfy_one(&mut self, w: &DepWork) -> Result<(), ResolutionError> {
        let constraint = manifest_constraint(&w.requirer, &w.key.to_string(), &w.constraint)?;
        match parse_pkg_id(&w.key) {
            Some((name, sub)) => self.satisfy_pkg_id(w, PackageId::new(name, sub), &constraint),
            None => self.satisfy_virtual(w, &constraint),
        }
    }

    fn satisfy_pkg_id(
        &mut self,
        w: &DepWork,
        id: PackageId,
        constraint: &VersionConstraint,
    ) -> Result<(), ResolutionError> {
        if self
            .chosen_for_id(&id)
            .any(|m| constraint.matches(&m.package.version))
        {
            return Ok(());
        }
        if let Some(blocker) = self
            .chosen_for_id(&id)
            .find(|m| !m.multi_installable.enabled)
        {
            return Err(ResolutionError::Conflict(Box::new(Conflict {
                requirer: w.requirer.clone(),
                requirement: w.key.to_string(),
                conflicting: id,
                reason: ConflictReason::NoVersionMatches {
                    available: vec![blocker.package.version.clone()],
                    constraint: constraint.to_string(),
                },
            })));
        }
        if self.id_fully_removed(&id) {
            return Err(self.removal_blocks(id, w));
        }
        let installed = self.installed_versions(&id);
        // highest, not first: state order is insert order
        let best_installed = installed
            .iter()
            .filter(|m| !self.is_removed(m) && constraint.matches(&m.package.version))
            .max_by(|a, b| nvr_cmp(a, b));
        if let Some(m) = best_installed {
            let sel = Selected::from_manifest(m);
            if !self.chosen_contains(&sel) {
                self.chosen_insert(sel, m);
                self.enqueue_requires(m);
            }
            return Ok(());
        }
        if installed.first().is_some_and(|m| !m.multi_installable.enabled)
            && self.holds.contains(&id)
        {
            return Err(self.hold_violated(&id));
        }
        let candidate = match self.pick_candidate(&id, constraint) {
            Ok(c) => c,
            Err(e) => return Err(promote_to_requirer(e, &w.requirer, &w.key.to_string())),
        };
        if self.is_removed(candidate) {
            return Err(self.removal_blocks(id, w));
        }
        let sel = Selected::from_manifest(candidate);
        self.chosen_insert(sel, candidate);
        self.enqueue_requires(candidate);
        Ok(())
    }

    fn satisfy_virtual(
        &mut self,
        w: &DepWork,
        constraint: &VersionConstraint,
    ) -> Result<(), ResolutionError> {
        let already_provided = self
            .chosen
            .values()
            .flat_map(|inner| inner.values().copied())
            .any(|m| provides(m, &w.key, constraint));
        if already_provided {
            return Ok(());
        }
        let requirement = format!("{} {}", w.key, constraint);
        let mut refusal: Option<ResolutionError> = None;
        let mut usable = |m: &&'a Manifest| match self.refusal(w, &requirement, constraint, m) {
            None => true,
            Some(e) => {
                if refusal.as_ref().is_none_or(|r| refusal_rank(&e) < refusal_rank(r)) {
                    refusal = Some(e);
                }
                false
            }
        };
        let installed: Vec<&'a Manifest> = self
            .initial_manifests()
            .filter(|m| provides(m, &w.key, constraint))
            .filter(&mut usable)
            .collect();
        // highest, not first: state order is insert order
        let chosen = match self.best_provider_id(&installed) {
            Some(id) => of_id(&installed, &id).max_by(|a, b| nvr_cmp(a, b)),
            None => {
                let in_repo: Vec<&'a Manifest> = self
                    .repo
                    .into_iter()
                    .flat_map(RepoIndex::manifests)
                    .filter(|m| provides(m, &w.key, constraint))
                    .filter(&mut usable)
                    .collect();
                self.best_provider_id(&in_repo)
                    .and_then(|id| highest(of_id(&in_repo, &id)))
            }
        };
        if let Some(m) = chosen {
            self.chosen_insert(Selected::from_manifest(m), m);
            self.enqueue_requires(m);
            return Ok(());
        }
        Err(refusal.unwrap_or_else(|| {
            ResolutionError::Conflict(Box::new(Conflict {
                requirer: w.requirer.clone(),
                requirement,
                conflicting: w.requirer.clone(),
                reason: ConflictReason::MissingProvider { missing: w.key.to_string() },
            }))
        }))
    }

    /// Providers are ranked by id before version, so a bigger version under
    /// another name never takes a capability over.
    fn best_provider_id(&self, providers: &[&Manifest]) -> Option<PackageId> {
        providers
            .iter()
            .map(|m| {
                let id = PackageId::from_manifest(m);
                (self.repo.and_then(|r| r.rank(&id)).unwrap_or(usize::MAX), id)
            })
            .min()
            .map(|(_, id)| id)
    }

    /// Why a provider the walk found may not join the closure: it is being
    /// removed, it would be a second build of a single-installable id
    /// already chosen, or it would replace a held instance.
    fn refusal(
        &self,
        w: &DepWork,
        requirement: &str,
        constraint: &VersionConstraint,
        m: &Manifest,
    ) -> Option<ResolutionError> {
        let id = PackageId::from_manifest(m);
        if self.is_removed(m) || self.id_fully_removed(&id) {
            return Some(self.removal_blocks(id, w));
        }
        if m.multi_installable.enabled {
            return None;
        }
        let installed = self.installed_versions(&id);
        if self.holds.contains(&id)
            && !installed.is_empty()
            && !installed.iter().any(|i| i.payload.sha256 == m.payload.sha256)
        {
            return Some(self.hold_violated(&id));
        }
        let blocker = self
            .chosen_for_id(&id)
            .find(|c| !c.multi_installable.enabled && c.payload.sha256 != m.payload.sha256)?;
        Some(ResolutionError::Conflict(Box::new(Conflict {
            requirer: w.requirer.clone(),
            requirement: requirement.to_string(),
            conflicting: id,
            reason: ConflictReason::NoVersionMatches {
                available: vec![blocker.package.version.clone()],
                constraint: constraint.to_string(),
            },
        })))
    }

    /// Every manifest installed once the closure is applied.
    fn final_manifests(&self) -> Vec<&'a Manifest> {
        let mut out: Vec<&'a Manifest> = Vec::new();
        for (id, installed) in self.state.into_iter().flat_map(StateView::buckets) {
            for m in installed {
                if self.departs(id, m) || self.chosen_contains(&Selected::from_manifest(m)) {
                    continue;
                }
                out.push(m);
            }
        }
        for inner in self.chosen.values() {
            for m in inner.values() {
                out.push(m);
            }
        }
        canonical_order(&mut out);
        out
    }

    /// An installed instance leaves the final set when it is removed, or
    /// when a different chosen build of its single-installable id replaces
    /// it. A chosen build with the same payload digest under a new label is
    /// a relabel, and does not count.
    fn departs(&self, id: &PackageId, m: &Manifest) -> bool {
        if self.is_removed(m) {
            return true;
        }
        !m.multi_installable.enabled
            && self
                .chosen_for_id(id)
                .any(|c| !c.multi_installable.enabled && c.payload.sha256 != m.payload.sha256)
    }

    fn check_global_conflicts(&mut self) -> Result<(), ResolutionError> {
        let final_set = self.final_manifests();
        // relax_or_fail per pair, so a forced run reports every one.
        for m in &final_set {
            for (key, constraint) in &m.deps.conflicts {
                let constraint_obj = manifest_constraint(
                    &PackageId::from_manifest(m),
                    &format!("conflicts {key}"),
                    constraint,
                )?;
                // A package conflict names its target; a virtual one must
                // not fire on the declarer's own provide.
                let is_pkg = parse_pkg_id(key).is_some();
                let Some(conflicting) = final_set
                    .iter()
                    .find(|o| {
                        (is_pkg || (&o.package.name, &o.package.subpkg) != (&m.package.name, &m.package.subpkg))
                            && satisfies(o, key, &constraint_obj)
                    })
                    .map(|o| PackageId::from_manifest(o))
                else {
                    continue;
                };
                self.relax_or_fail(ResolutionError::Conflict(Box::new(Conflict {
                    requirer: PackageId::from_manifest(m),
                    requirement: format!("conflicts {} {}", key, constraint),
                    conflicting,
                    reason: ConflictReason::ExplicitConflict {
                        conflict_expr: format!("{} {}", key, constraint),
                    },
                })))?;
            }
        }
        Ok(())
    }

    /// Refuse a closure that takes away what a surviving installed package
    /// requires, whether by removing its provider or by replacing it with
    /// a build that no longer satisfies the require. A same-digest relabel
    /// is not a replacement (see `departs`): the bytes stay, so a version
    /// bound that misses only the new label is not refused.
    fn check_dependents(&mut self) -> Result<(), ResolutionError> {
        let this = &*self;
        let mut departing: Vec<&'a Manifest> = this
            .state
            .into_iter()
            .flat_map(StateView::buckets)
            .flat_map(|(id, installed)| installed.iter().filter(move |m| this.departs(id, m)))
            .collect();
        canonical_order(&mut departing);
        if departing.is_empty() {
            return Ok(());
        }
        let final_set = self.final_manifests();
        let interp_keys: BTreeSet<&str> = final_set
            .iter()
            .flat_map(|m| m.deps.requires.keys())
            .filter(|k| k.namespace.as_str() == "interp")
            .map(|k| k.name.as_str())
            .collect();
        let departing = ProviderIndex::new(&departing, &interp_keys);
        let remaining = ProviderIndex::new(&final_set, &interp_keys);
        for m in &final_set {
            for (key, constraint_str) in &m.deps.requires {
                if !self.walks_require(m, key) {
                    continue;
                }
                let constraint = manifest_constraint(
                    &PackageId::from_manifest(m),
                    &key.to_string(),
                    constraint_str,
                )?;
                // A require nothing departing satisfied was either never
                // satisfied or still is; neither is this closure's doing.
                let Some(gone) = departing.find(key, &constraint) else {
                    continue;
                };
                if remaining.find(key, &constraint).is_some() {
                    continue;
                }
                let (departing_id, dependent, requirement) = (
                    PackageId::from_manifest(gone),
                    PackageId::from_manifest(m),
                    format!("{} {}", key, constraint_str),
                );
                self.relax_or_fail(if self.is_removed(gone) {
                    ResolutionError::DependentBlocksRemoval { being_removed: departing_id, dependent, requirement }
                } else {
                    ResolutionError::DependentBlocksReplacement { being_replaced: departing_id, dependent, requirement }
                })?;
            }
        }
        Ok(())
    }

    fn into_closure(self) -> Closure {
        let mut install: Vec<Selected> = Vec::new();
        let mut upgrade: Vec<(Selected, Selected)> = Vec::new();

        for (id, inner) in &self.chosen {
            let installed = self.installed_versions(id);
            for m in inner.values() {
                let sel = Selected::from_manifest(m);
                // Same bytes under a different label is still work: a label-only
                // upgrade pair, which pkg-install applies as a manifest rewrite.
                // Multi-installable keeps the digest-only test.
                let same_bytes = installed.iter().any(|im| im.payload.sha256 == sel.digest);
                let same_artifact_and_label = installed.iter().any(|im| {
                    im.payload.sha256 == sel.digest
                        && im.package.version == sel.version
                        && im.package.release == sel.release
                });
                if same_artifact_and_label || (same_bytes && m.multi_installable.enabled) {
                    continue;
                }
                if m.multi_installable.enabled || installed.is_empty() {
                    install.push(sel);
                    continue;
                }
                let from = Selected::from_manifest(&installed[0]);
                upgrade.push((from, sel));
            }
        }
        install.sort();
        upgrade.sort();
        Closure { install, remove: self.explicit_remove.into_iter().collect(), upgrade }
    }
}

/// A `package:name/subpkg` coordinate; anything else is virtual.
fn parse_pkg_id(cap: &Capability) -> Option<(&str, &str)> {
    if cap.namespace.as_str() != "package" {
        return None;
    }
    let (name, sub) = cap.name.split_once('/')?;
    if name.is_empty() || sub.is_empty() {
        return None;
    }
    Some((name, sub))
}

fn provides(m: &Manifest, cap: &Capability, constraint: &VersionConstraint) -> bool {
    // interp is requires-only: shipping the file is the provide, unversioned.
    if cap.namespace.as_str() == "interp" {
        return provides_interp(m, &cap.name);
    }
    if !m.deps.provides.contains_key(cap) {
        return false;
    }
    match cap.namespace.as_str() {
        // Interface floor against the provider's token, not its version; a
        // bare soname (libssl.so.3) is the whole contract and satisfies any floor.
        "soname" => match pkg_format::provided_abi_token(m, &cap.name) {
            Some(abi) => constraint.matches(&abi),
            None => true,
        },
        // Exact rustc metadata hash; a hashless provide meets only `*`.
        "rustlib" => match m.deps.provides.get(cap).and_then(|a| a.abi.as_deref()) {
            Some(abi) => constraint.matches(abi),
            None => matches!(constraint, VersionConstraint::Any),
        },
        // Shipping the module is the whole contract; no version relates.
        "pkgconfig" | "perl" => true,
        // A provide that states its own version is matched on it: ruby ships
        // gem:json at json's version, not ruby's.
        _ => match m.deps.provides.get(cap).and_then(|a| a.abi.as_deref()) {
            Some(abi) => constraint.matches(abi),
            None => constraint.matches(&m.package.version),
        },
    }
}

/// An absolute key matches a shipped path; a bare one (`#!/usr/bin/env`)
/// a basename under the canonical PATH dirs, as env would find it.
fn provides_interp(m: &Manifest, key: &str) -> bool {
    let files = m
        .files
        .iter()
        .filter(|f| !matches!(f, FileEntry::Directory(_)));
    if key.starts_with('/') {
        files.map(FileEntry::path).any(|p| p == key)
    } else {
        files
            .map(FileEntry::path)
            .any(|p| interp_bindir(p) && interp_basename(p) == key)
    }
}

fn interp_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Directly under /usr/bin or /usr/sbin; the emit side canonicalizes /bin.
fn interp_bindir(path: &str) -> bool {
    matches!(
        path.rsplit_once('/').map(|(dir, _)| dir),
        Some("/usr/bin") | Some("/usr/sbin")
    )
}

/// Parse a constraint read off a manifest, naming where it came from:
/// pkg-format stores them unvalidated, and one bad entry fails every
/// resolution that reaches it.
fn manifest_constraint(
    requirer: &PackageId,
    what: &str,
    raw: &str,
) -> Result<VersionConstraint, ResolutionError> {
    VersionConstraint::parse(raw)
        .map_err(|_| ResolutionError::BadConstraint(format!("{requirer}: {what} {raw}")))
}

fn of_id<'m, 'i>(
    ms: &'i [&'m Manifest],
    id: &'i PackageId,
) -> impl Iterator<Item = &'m Manifest> + 'i {
    ms.iter()
        .copied()
        .filter(move |m| m.package.name == id.name && m.package.subpkg == id.subpkg)
}

fn satisfies(m: &Manifest, key: &Capability, constraint: &VersionConstraint) -> bool {
    match parse_pkg_id(key) {
        Some((name, sub)) => {
            m.package.name == name && m.package.subpkg == sub && constraint.matches(&m.package.version)
        }
        None => provides(m, key, constraint),
    }
}

/// The manifests of one set grouped by what they could satisfy, so the
/// dependent check does not rescan the whole set for every require.
struct ProviderIndex<'m> {
    by_id: BTreeMap<(&'m str, &'m str), Vec<&'m Manifest>>,
    by_cap: BTreeMap<&'m Capability, Vec<&'m Manifest>>,
    by_interp: BTreeMap<&'m str, Vec<&'m Manifest>>,
}

impl<'m> ProviderIndex<'m> {
    /// Only files named by `interp_keys` are indexed: every other shipped
    /// path is irrelevant, and a system carries far more of them.
    fn new(set: &[&'m Manifest], interp_keys: &BTreeSet<&str>) -> Self {
        let mut idx = ProviderIndex {
            by_id: BTreeMap::new(),
            by_cap: BTreeMap::new(),
            by_interp: BTreeMap::new(),
        };
        for &m in set {
            idx.by_id
                .entry((m.package.name.as_str(), m.package.subpkg.as_str()))
                .or_default()
                .push(m);
            for cap in m.deps.provides.keys() {
                idx.by_cap.entry(cap).or_default().push(m);
            }
            if interp_keys.is_empty() {
                continue;
            }
            for f in &m.files {
                if matches!(f, FileEntry::Directory(_)) {
                    continue;
                }
                let path = f.path();
                if interp_keys.contains(path) {
                    idx.by_interp.entry(path).or_default().push(m);
                }
                let base = interp_basename(path);
                if interp_bindir(path) && interp_keys.contains(base) {
                    idx.by_interp.entry(base).or_default().push(m);
                }
            }
        }
        idx
    }

    fn find(&self, key: &Capability, constraint: &VersionConstraint) -> Option<&'m Manifest> {
        let candidates = match parse_pkg_id(key) {
            Some(id) => self.by_id.get(&id),
            None if key.namespace.as_str() == "interp" => self.by_interp.get(key.name.as_str()),
            None => self.by_cap.get(key),
        };
        candidates
            .into_iter()
            .flatten()
            .copied()
            .find(|m| satisfies(m, key, constraint))
    }
}

/// Which refusal explains an unplaceable provider best: a hold is a
/// standing operator instruction, and an explicit removal outranks a
/// version clash.
fn refusal_rank(e: &ResolutionError) -> u8 {
    match e {
        ResolutionError::HoldViolated { .. } => 0,
        ResolutionError::DependentBlocksRemoval { .. } => 1,
        _ => 2,
    }
}

fn promote_to_requirer(
    err: ResolutionError,
    requirer: &PackageId,
    requirement: &str,
) -> ResolutionError {
    match err {
        ResolutionError::Conflict(c) => ResolutionError::Conflict(Box::new(Conflict {
            requirer: requirer.clone(),
            requirement: requirement.to_string(),
            ..*c
        })),
        ResolutionError::NoCandidate { name, .. } => ResolutionError::Conflict(Box::new(Conflict {
            requirer: requirer.clone(),
            requirement: requirement.to_string(),
            conflicting: requirer.clone(),
            reason: ConflictReason::MissingProvider { missing: name },
        })),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::nvr_cmp;
    use std::cmp::Ordering;

    use pkg_format::{
        Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef, Signature,
    };

    fn m(version: &str, release: u32) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "libxcrypt".into(),
                subpkg: "lib".into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    #[test]
    fn release_breaks_version_ties() {
        // The libxcrypt case: same upstream version 4.5.2, soname moved
        // libcrypt.so.1 (rel <=10) -> so.2 (rel 11) across a release bump.
        // Selection must prefer the higher release; a version-only compare
        // (the old bug) saw these as equal and fell to load order.
        assert_eq!(nvr_cmp(&m("4.5.2", 11), &m("4.5.2", 9)), Ordering::Greater);
        assert_eq!(nvr_cmp(&m("4.5.2", 9), &m("4.5.2", 11)), Ordering::Less);
        assert_eq!(nvr_cmp(&m("4.5.2", 9), &m("4.5.2", 9)), Ordering::Equal);
    }

    #[test]
    fn version_still_dominates_release() {
        // A newer version wins even with a much lower release -- release is
        // only the tiebreaker, never an override of the version order.
        assert_eq!(nvr_cmp(&m("4.6.0", 1), &m("4.5.2", 99)), Ordering::Greater);
        assert_eq!(nvr_cmp(&m("4.5.2", 99), &m("4.6.0", 1)), Ordering::Less);
    }

    fn soname_provider(soname: &str, abi: Option<&str>) -> Manifest {
        let mut man = m("1.61", 1);
        man.deps.provides.insert(
            pkg_format::Capability::soname(soname),
            pkg_format::ProvideAttrs {
                abi: abi.map(str::to_string),
            },
        );
        man
    }

    /// A provider whose token is carried only by its on-disk realname
    /// (no `abi` attribute) -- a manifest emitted before the attr existed.
    fn soname_provider_via_realname(soname: &str, realname: &str) -> Manifest {
        use pkg_format::{FileEntry, RegularFile};
        let mut man = m("1.61", 1);
        man.deps
            .provides
            .insert(pkg_format::Capability::soname(soname), Default::default());
        man.files.push(FileEntry::Regular(RegularFile {
            path: format!("/usr/lib64/{realname}"),
            ..Default::default()
        }));
        man
    }

    fn floor_satisfied(provider: &Manifest, soname: &str, constraint: &str) -> bool {
        super::provides(
            provider,
            &pkg_format::Capability::soname(soname),
            &super::VersionConstraint::parse(constraint).unwrap(),
        )
    }

    #[test]
    fn satisfies_matches_a_package_id_by_name_subpkg_and_version_or_a_provide() {
        use pkg_format::Capability;
        let c = |s: &str| super::VersionConstraint::parse(s).unwrap();
        let libx = soname_provider("libxcrypt.so.2", None);
        let pkg = Capability::package("libxcrypt/lib");
        assert!(super::satisfies(&libx, &pkg, &c(">=1.6")));
        assert!(!super::satisfies(&libx, &pkg, &c(">=1.62")));
        assert!(!super::satisfies(&libx, &Capability::package("libxcrypt/bin"), &c("*")));
        assert!(!super::satisfies(&libx, &Capability::package("other/lib"), &c("*")));
        assert!(super::satisfies(&libx, &Capability::soname("libxcrypt.so.2"), &c("*")));
        assert!(!super::satisfies(&libx, &Capability::soname("libxcrypt.so.1"), &c("*")));
    }

    #[test]
    fn soname_abi_floor_matches_provider_abi_not_package_version() {
        let prov = soname_provider("libgpg-error.so.0", Some("42.1"));
        // Floor compares against the abi token (42.1), never the package
        // version (1.61) -- a package-version compare would wrongly reject.
        assert!(floor_satisfied(&prov, "libgpg-error.so.0", ">=42.1"));
        assert!(floor_satisfied(&prov, "libgpg-error.so.0", ">=40"));
        assert!(!floor_satisfied(&prov, "libgpg-error.so.0", ">=43"));
        assert!(!floor_satisfied(&prov, "libgpg-error.so.0", ">=42.2"));
    }

    #[test]
    fn bare_soname_provider_satisfies_any_floor() {
        // OpenSSL ships a bare `libssl.so.3` (realname == soname, no token).
        // The soname is the whole ABI contract, so it satisfies any floor --
        // including one derived from a foreign lineage's versioned realname
        // (the Fedora-seed `libssl.so.3.5.4` -> `>=5.4` artifact). Without
        // this, a bare from-source build could never satisfy that floor.
        let bare = soname_provider("libssl.so.3", None);
        assert!(floor_satisfied(&bare, "libssl.so.3", ""));
        assert!(floor_satisfied(&bare, "libssl.so.3", "*"));
        assert!(floor_satisfied(&bare, "libssl.so.3", ">=5.4"));
    }

    #[test]
    fn realname_token_is_recovered_when_abi_attr_absent() {
        // A libtool lib built before the abi attr existed still exposes its
        // interface via the realname, so a real floor is enforced: an old
        // libgpg-error (so.0.38.0) does NOT satisfy gnupg's >=42.1.
        let old = soname_provider_via_realname("libgpg-error.so.0", "libgpg-error.so.0.38.0");
        assert!(floor_satisfied(&old, "libgpg-error.so.0", ">=38.0"));
        assert!(floor_satisfied(&old, "libgpg-error.so.0", ""));
        assert!(!floor_satisfied(&old, "libgpg-error.so.0", ">=42.1"));
    }

    #[test]
    fn soname_abi_provide_still_satisfies_unfloored_require() {
        // A new (abi-carrying) provider satisfies a legacy empty-constraint
        // require -- no regression for un-versioned soname edges.
        let prov = soname_provider("libgpg-error.so.0", Some("42.1"));
        assert!(floor_satisfied(&prov, "libgpg-error.so.0", ""));
    }

    #[test]
    fn soname_require_unmatched_when_provider_lacks_the_soname() {
        let prov = soname_provider("libgpg-error.so.0", Some("42.1"));
        assert!(!floor_satisfied(&prov, "libother.so.0", ">=1"));
    }

    #[test]
    fn build_provenance_namespaces() {
        // rustlib and pkgconfig are both build-provenance (skipped at install).
        // WHICH build context honors each is ResolveMode::honors_build_provenance;
        // this classifier is mode-independent.
        assert!(super::is_build_provenance_ns("rustlib"));
        assert!(super::is_build_provenance_ns("pkgconfig"));
        assert!(super::is_build_provenance_ns("perlapi"));
        assert!(!super::is_build_provenance_ns("soname"));
        assert!(!super::is_build_provenance_ns(""));
    }

    #[test]
    fn honors_build_provenance_per_mode() {
        use crate::ResolveMode::{Build, Install, SysBuild};
        // Install honors no build-provenance ns.
        assert!(!Install.honors_build_provenance("rustlib"));
        assert!(!Install.honors_build_provenance("pkgconfig"));
        // Build (buildroot closure) honors rustlib but NOT pkgconfig.
        assert!(Build.honors_build_provenance("rustlib"));
        assert!(!Build.honors_build_provenance("pkgconfig"));
        // SysBuild (-sys sysroot pass) honors both.
        assert!(SysBuild.honors_build_provenance("rustlib"));
        assert!(SysBuild.honors_build_provenance("pkgconfig"));
        // perlapi is honored by no mode -- including SysBuild, whose blanket
        // true it must not ride. It is read off manifests, never walked.
        assert!(!Install.honors_build_provenance("perlapi"));
        assert!(!Build.honors_build_provenance("perlapi"));
        assert!(!SysBuild.honors_build_provenance("perlapi"));
    }

    #[test]
    fn pkgconfig_require_honored_only_in_sysbuild() {
        // pkgconfig is build-provenance honored solely in the `-sys` SysBuild
        // pass. In Install and Build (the buildroot runtime-requires closure)
        // an unprovided `pkgconfig:` require must be SKIPPED, never wedge
        // resolution -- regression for `elfutils/dev` requiring
        // `pkgconfig:liblzma` in every build. In SysBuild the same require is
        // honored, so with no provider it fails.
        use pkg_format::Capability;
        let mut consumer = m("1.0", 1);
        consumer
            .deps
            .requires
            .insert(Capability::pkgconfig("liblzma"), String::new());
        let mut repo = crate::RepoIndex::new();
        repo.insert(consumer);
        let goal = || {
            [crate::Goal::Install(crate::PackageSpec::any(
                crate::PackageId::new("libxcrypt", "lib"),
            ))]
        };
        for mode in [crate::ResolveMode::Install, crate::ResolveMode::Build] {
            let got = crate::Resolver::from_repo(&repo).with_mode(mode).resolve(&goal());
            assert!(got.is_ok(), "unprovided pkgconfig require must be skipped in {mode:?}: {got:?}");
        }
        let got = crate::Resolver::from_repo(&repo)
            .with_mode(crate::ResolveMode::SysBuild)
            .resolve(&goal());
        assert!(got.is_err(), "SysBuild honors pkgconfig: an unprovided module must fail");
    }

    #[test]
    fn perlapi_require_is_skipped_in_every_mode() {
        // A perl module stranded by an interpreter bump requires a perlapi
        // version nothing provides any more. That must never wedge a closure
        // in ANY mode -- the whole point of the capability is to be reported
        // by the drift reconciler, which reads manifests instead of resolving.
        // SysBuild included: its blanket honor-everything must not catch this.
        use pkg_format::Capability;
        let mut stale = m("1.21", 2);
        stale.package.name = "perl-Parse-Yapp".into();
        stale.package.subpkg = "data".into();
        stale
            .deps
            .requires
            .insert(Capability::perlapi("5.42.2"), String::new());
        let mut repo = crate::RepoIndex::new();
        repo.insert(stale);
        let goal = || {
            [crate::Goal::Install(crate::PackageSpec::any(
                crate::PackageId::new("perl-Parse-Yapp", "data"),
            ))]
        };
        for mode in [
            crate::ResolveMode::Install,
            crate::ResolveMode::Build,
            crate::ResolveMode::SysBuild,
        ] {
            let got = crate::Resolver::from_repo(&repo).with_mode(mode).resolve(&goal());
            assert!(got.is_ok(), "perlapi must be skipped in {mode:?}: {got:?}");
        }
    }

    /// `perl:` is NOT build-provenance: a pure-perl module's dependency is a
    /// real runtime edge (`use File::ShareDir` fails at load, not at build),
    /// so unlike perlapi it must resolve -- and fail when unprovided -- in
    /// every mode. It is also unversioned: whoever ships the .pm satisfies
    /// it, whatever their package version.
    #[test]
    fn a_perl_module_require_resolves_against_whoever_ships_the_module() {
        use pkg_format::{Capability, ProvideAttrs};
        let mut consumer = m("1.118", 2);
        consumer.package.name = "perl-File-ShareDir".into();
        consumer.package.subpkg = "data".into();
        consumer
            .deps
            .requires
            .insert(Capability::perl("Class::Inspector"), String::new());
        let goal = || {
            [crate::Goal::Install(crate::PackageSpec::any(
                crate::PackageId::new("perl-File-ShareDir", "data"),
            ))]
        };

        // No provider: a hard failure, in every mode.
        let mut bare = crate::RepoIndex::new();
        bare.insert(consumer.clone());
        for mode in [
            crate::ResolveMode::Install,
            crate::ResolveMode::Build,
            crate::ResolveMode::SysBuild,
        ] {
            let got = crate::Resolver::from_repo(&bare).with_mode(mode).resolve(&goal());
            assert!(got.is_err(), "an unprovided perl module must fail in {mode:?}");
        }

        // The provider's own version is unrelated to the module name.
        let mut provider = m("1.36", 2);
        provider.package.name = "perl-Class-Inspector".into();
        provider.package.subpkg = "data".into();
        provider
            .deps
            .provides
            .insert(Capability::perl("Class::Inspector"), ProvideAttrs { abi: None });
        let mut repo = crate::RepoIndex::new();
        repo.insert(consumer);
        repo.insert(provider);
        let got = crate::Resolver::from_repo(&repo)
            .with_mode(crate::ResolveMode::Install)
            .resolve(&goal());
        assert!(got.is_ok(), "provided perl module must resolve: {got:?}");
    }

    #[test]
    fn build_skips_a_binary_rustlib_require_but_honors_a_crate_lib() {
        use pkg_format::{Capability, ProvideAttrs};
        // A Rust *binary* tool provides no rustlib capability but carries a
        // build-provenance rustlib require. Build mode must SKIP it -- staging
        // the tool to run never needs its statically-linked crate rlibs, and
        // honoring the abi-exact require wedges the moment a consumer's overlay
        // carries a different crate version (the cbindgen/indexmap regression).
        let mut bin = m("0.29.0", 1);
        bin.package.name = "cbindgen".into();
        bin.package.subpkg = "bin".into();
        bin.deps
            .requires
            .insert(Capability::rustlib("indexmap"), "deadbeefdeadbeef".into());
        let mut repo = crate::RepoIndex::new();
        repo.insert(bin);
        let got = crate::Resolver::from_repo(&repo)
            .with_mode(crate::ResolveMode::Build)
            .resolve(&[crate::Goal::Install(crate::PackageSpec::any(
                crate::PackageId::new("cbindgen", "bin"),
            ))]);
        assert!(
            got.is_ok(),
            "a binary's provenance rustlib require must be skipped in Build: {got:?}"
        );

        // A crate library (provides a rustlib capability) still has its rustlib
        // requires honored in Build -- the transitive .rlib link closure a Rust
        // consumer compiles against. An unprovided one must still fail.
        let mut lib = m("3.27.0", 1);
        lib.package.name = "rust-tempfile".into();
        lib.package.subpkg = "rustlib".into();
        lib.deps
            .provides
            .insert(Capability::rustlib("tempfile"), ProvideAttrs { abi: Some("1fe7".into()) });
        lib.deps
            .requires
            .insert(Capability::rustlib("once_cell"), "a0a7".into());
        let mut repo2 = crate::RepoIndex::new();
        repo2.insert(lib);
        let got2 = crate::Resolver::from_repo(&repo2)
            .with_mode(crate::ResolveMode::Build)
            .resolve(&[crate::Goal::Install(crate::PackageSpec::any(
                crate::PackageId::new("rust-tempfile", "rustlib"),
            ))]);
        assert!(
            got2.is_err(),
            "a crate-lib's rustlib require must still be honored in Build: {got2:?}"
        );
    }
}
