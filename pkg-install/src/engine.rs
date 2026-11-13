use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use pkg_format::{FileEntry, Manifest};
use pkg_resolve::{Closure, Goal, RepoIndex, ResolutionError, Resolver, Selected, StateView};
use pkg_state::State;
use triggers_runner::TriggerResult;

use crate::error::Error;
use crate::manifests::ManifestSource;
use crate::options::ApplyOptions;
use crate::plan::{FetchSpec, Plan, PlanOptions, RemoveBlocker};
use crate::result::{NeedsReboot, TxResult};
use crate::store::PayloadStore;

/// Transaction engine over the live `State`, a borrowed `RepoIndex` (`'r`)
/// and `PayloadStore` (`'s`), and the rootfs and proc paths the GC scanner
/// and triggers runner use. Open it for one transaction and drop it.
pub struct Engine<'r, 's> {
    state: State,
    repo: &'r RepoIndex,
    /// Where complete manifests come from. Defaults to `repo`, which is
    /// right whenever the index was built with file lists; a caller that
    /// resolved against head-only manifests passes something that can go
    /// back for the rest. See [`ManifestSource`].
    manifests: &'r dyn ManifestSource,
    store: &'s dyn PayloadStore,
    rootfs: PathBuf,
    proc_dir: PathBuf,
}

/// Open an engine rooted at `state_root` (the parent of `installed/`,
/// `installed.staging/`, `index/`) against the given `repo` and
/// `store`. Online install mode -- triggers and GC scans target `/`
/// and `/proc`.
pub fn open<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<Engine<'r, 's>, Error> {
    open_with_manifests(state_root, repo, store, repo)
}

/// [`open`], with complete manifests coming from somewhere other than the
/// resolution index. Use when `repo` was built at a reduced facet (no file
/// lists) -- see [`ManifestSource`] for what the engine needs them for.
pub fn open_with_manifests<'r, 's>(
    state_root: &Path,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
    manifests: &'r dyn ManifestSource,
) -> Result<Engine<'r, 's>, Error> {
    Engine::open_full(
        state_root,
        repo,
        manifests,
        store,
        PathBuf::from("/"),
        PathBuf::from("/proc"),
    )
}

impl<'r, 's> Engine<'r, 's> {
    /// Open with explicit rootfs and proc-dir paths. Test harnesses
    /// pass tmpdirs; production calls go through `pkg_install::open`,
    /// which fills in `/` and `/proc`.
    pub fn open_with(
        state_root: &Path,
        repo: &'r RepoIndex,
        store: &'s dyn PayloadStore,
        rootfs: PathBuf,
        proc_dir: PathBuf,
    ) -> Result<Self, Error> {
        Self::open_full(state_root, repo, repo, store, rootfs, proc_dir)
    }

    /// [`Engine::open_with`] with an explicit [`ManifestSource`].
    pub fn open_full(
        state_root: &Path,
        repo: &'r RepoIndex,
        manifests: &'r dyn ManifestSource,
        store: &'s dyn PayloadStore,
        rootfs: PathBuf,
        proc_dir: PathBuf,
    ) -> Result<Self, Error> {
        let state = pkg_state::open(state_root).map_err(|e| Error::state(state_root, e))?;
        Ok(Self {
            state,
            repo,
            manifests,
            store,
            rootfs,
            proc_dir,
        })
    }

    /// Compute a `Plan` for the given goals. Pure: nothing on disk
    /// changes. The returned plan is reviewable and can be passed to
    /// `apply` (or discarded).
    pub fn plan(&self, goals: &[Goal]) -> Result<Plan, Error> {
        self.plan_with(goals, PlanOptions::default())
    }

    /// `plan` with resolution knobs. Under `PlanOptions { force: true }`
    /// a dependency edge nothing can satisfy is dropped rather than
    /// refusing the whole plan, and what was dropped lands on
    /// `Plan.relaxed` for the caller to show the operator.
    ///
    /// `--force` is one flag spanning both phases (`docs/design/install.md`,
    /// "The one override"), so a caller that passes `ApplyOptions { force }`
    /// must pass the same value here. Honoring it at apply time alone
    /// leaves resolution as a refusal the operator's flag cannot reach.
    pub fn plan_with(&self, goals: &[Goal], opts: PlanOptions) -> Result<Plan, Error> {
        let view = state_view_from(&self.state);
        let resolver = Resolver::from_both(self.repo, &view);
        let (closure, relaxed) = if opts.force {
            resolver.resolve_forced(goals)?
        } else {
            (resolver.resolve(goals)?, Vec::new())
        };
        self.build_plan(closure, relaxed)
    }

    /// Build a Plan from a pre-resolved `Closure`, running the same
    /// pre-flight GC scan that `Engine::plan` does. Use this when the
    /// closure has been computed elsewhere (typically by compose-core
    /// at recipe-build time) but the install still goes through a live
    /// `State` -- the system-install composition path routes through
    /// here so the GC safety net (`RunningProcessHolds`,
    /// `KernelModuleHolds`, upgrade-old scan) stays in play.
    ///
    /// `Plan::from_closure` remains the pure no-GC constructor for
    /// callers that don't have a live `Engine` -- buildroot
    /// materialization, slice / OCI / disk-image composition where
    /// there is no `/proc` to scan and no installed-state to check
    /// against.
    pub fn plan_from_closure(&self, closure: Closure) -> Result<Plan, Error> {
        // No goals were resolved here, so nothing could have been
        // relaxed: whoever produced the closure owns that story.
        self.build_plan(closure, Vec::new())
    }

    fn build_plan(&self, closure: Closure, relaxed: Vec<ResolutionError>) -> Result<Plan, Error> {
        let incoming: Vec<&Selected> =
            closure.install.iter().chain(closure.upgrade.iter().map(|(_, new)| new)).collect();
        self.manifests.prefetch(&incoming);
        let fetches = derive_fetches(self.manifests, &closure)?;
        let estimated_disk = sum_fetch_bytes(&fetches);
        let gc_checks = self.scan_remove_blockers(&closure).blockers;
        Ok(Plan {
            closure,
            fetches,
            gc_checks,
            estimated_disk,
            relaxed,
        })
    }

    /// Apply a plan strictly: any GC blockers in `plan.gc_checks`
    /// abort with `Error::Blocked`. Shorthand for
    /// `apply_with(plan, ApplyOptions::default())`.
    pub fn apply(&mut self, plan: Plan) -> Result<TxResult, Error> {
        self.apply_with(plan, ApplyOptions::default())
    }

    /// Apply a plan with explicit override knobs.
    ///
    /// An upgrade is not its own path: the new side joins the install set and
    /// the old side the remove set, so both travel the machinery below.
    /// pkg-state's commit applies removes before adds, which is what lets a
    /// single-installable upgrade reuse one PackageId for both sides. A
    /// relabel pair (same payload digest, a new label) travels it too, minus
    /// the bytes.
    ///
    /// `plan.gc_checks` is the reviewable preview and deliberately not what
    /// the blocker check below reads: every mutating pkg-cli command puts an
    /// interactive confirm between `plan()` and here, an unbounded pause in
    /// which a process can map an outgoing library or a module can be loaded.
    /// Plan previews; apply verifies.
    pub fn apply_with(&mut self, plan: Plan, mut opts: ApplyOptions) -> Result<TxResult, Error> {
        let _lock = lock_rootfs(&self.rootfs)?;
        // Decide on what is true now, not on what the operator reviewed
        // however long ago. The /proc side (mapped libraries, loaded
        // modules) and the on-disk ELF side are both re-read here; the
        // installed-package set is still this Engine's `State` snapshot,
        // so a package another process installed since `open()` is not
        // visible either way (see pkg-state's missing open() lock).
        let live = self.scan_remove_blockers(&plan.closure);
        let needs_reboot = live.needs_reboot;
        let overridden_blockers = if live.blockers.is_empty() {
            Vec::new()
        } else if opts.force {
            // Report what was actually overridden at apply time, which
            // may differ from what plan() showed in either direction.
            live.blockers
        } else {
            return Err(Error::Blocked(live.blockers));
        };

        let mut to_remove: Vec<(pkg_state::PackageId, Manifest)> =
            Vec::with_capacity(plan.closure.remove.len() + plan.closure.upgrade.len());
        for sel in plan
            .closure
            .remove
            .iter()
            .chain(plan.closure.upgrade.iter().map(|(old, _)| old))
        {
            let (id, manifest) = state_entry_for(&self.state, sel)
                .ok_or_else(|| Error::NotInstalled(sel.clone()))?;
            to_remove.push((id.clone(), manifest.clone()));
        }

        // Each is a fresh read and parse under a remote ManifestSource, so
        // fetched once here for both extraction and the commit below.
        let manifests = self.manifests;
        let incoming = plan
            .closure
            .install
            .iter()
            .chain(plan.closure.upgrade.iter().map(|(_, new)| new))
            .map(|sel| Ok((sel, full_manifest(manifests, sel)?)))
            .collect::<Result<Vec<_>, Error>>()?;

        let owners = Owners::new(&self.state, &to_remove);
        // A relabel moves no bytes, so it cannot collide with anything.
        let relabels: HashSet<&Selected> = plan
            .closure
            .upgrade
            .iter()
            .filter(|(old, new)| is_relabel(old, new))
            .map(|(_, new)| new)
            .collect();
        let conflicts = self.file_conflicts(
            incoming
                .iter()
                .filter(|(sel, _)| !relabels.contains(sel))
                .map(|(_, m)| &**m),
            &owners,
            &to_remove,
        );
        let overridden_conflicts = if conflicts.is_empty() || opts.force {
            conflicts
        } else {
            return Err(Error::FileConflicts(conflicts));
        };

        // Every payload extracts into scratch first and promotes only once
        // the whole closure has been hashed and accepted, so a mismatch on
        // payload N leaves payloads 1..N-1 in the scratch tree rather than
        // visible on rootfs. Scratch sits directly under rootfs to keep the
        // promote renames same-filesystem, and so atomic per file. Atomicity
        // ACROSS the closure is not promised: a crash mid-promote leaves
        // rootfs partially updated, the same multi-rename gap pkg-state and
        // pkg-tar carry.
        let staging = self.rootfs.join(".pkg-install-staging");
        let _staging_guard = StagingGuard(staging.clone());
        // Whatever a previously-crashed apply left behind is not ours to
        // promote, and promote walks the whole tree: a wipe that failed
        // partway must stop here.
        match std::fs::remove_dir_all(&staging) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::Staging {
                    path: staging.clone(),
                    source: e,
                });
            }
            _ => {}
        }
        std::fs::create_dir_all(&staging).map_err(|source| Error::Staging {
            path: staging.clone(),
            source,
        })?;

        for fetch in &plan.fetches {
            let manifest = match incoming.iter().find(|(sel, _)| **sel == fetch.selected) {
                Some((_, m)) => std::borrow::Cow::Borrowed(&**m),
                None => full_manifest(manifests, &fetch.selected)?,
            };
            let reader = self
                .store
                .open(&fetch.data_sha256)
                .map_err(|source| Error::Store {
                    sha256: fetch.data_sha256.clone(),
                    source,
                })?;
            let mut payload = pkg_payload::open(reader, &manifest);
            payload
                .extract_to_with(&staging, pkg_payload::Fsync::Skip)
                .map_err(|source| Error::Payload {
                    selected: fetch.selected.clone(),
                    source,
                })?;
        }

        // The promote renames over live paths; every staged byte has to be
        // on disk first, or a crash can leave a replaced library empty.
        if opts.sync == crate::SyncPolicy::Barrier {
            sync_filesystem(&staging)?;
        }

        // A refusal here leaves rootfs as it was: nothing has moved yet.
        let displaced = plan_displacements(&staging, &self.rootfs, &owners)?;

        // All payloads extracted and hashed against their manifests.
        // Before anything lands, pull aside the staged /etc files whose
        // rootfs copy no longer matches what the outgoing version
        // shipped, so an edited config survives the promote.
        let pkg_new = divert_edited_config(&staging, &self.rootfs, &to_remove, &displaced)?;

        let listed_dirs: HashMap<&str, u32> = incoming
            .iter()
            .flat_map(|(_, m)| m.files.iter())
            .filter_map(|f| match f {
                FileEntry::Directory(d) => Some((d.path.as_str(), d.mode)),
                _ => None,
            })
            .collect();
        let crossed = promote_staging_to_rootfs(&staging, &self.rootfs, &displaced, &listed_dirs)?;

        // Covers every rename above, so it must precede the metadata commit
        // that declares them installed.
        sync_promoted(&self.rootfs, &crossed)?;

        maybe_crash_at("after-extract-before-commit");

        let state_root = self.state.root().to_path_buf();
        let mut txn = self
            .state
            .begin_transaction()
            .map_err(|e| Error::state(&state_root, e))?;
        txn.set_context(std::mem::take(&mut opts.context));
        txn.edit_roots(&opts.roots);

        let mut removed = Vec::with_capacity(to_remove.len());
        for (id, _) in &to_remove {
            txn.remove(id).map_err(|e| Error::state(&state_root, e))?;
            removed.push(id.clone());
        }

        let mut installed = Vec::with_capacity(incoming.len());
        for (_, manifest) in incoming {
            installed.push(pkg_state::PackageId::from_manifest(&manifest));
            txn.add(manifest.into_owned())
                .map_err(|e| Error::state(&state_root, e))?;
        }

        // needs_restart is the pre-commit /proc/<pid>/maps scan: which
        // running processes have files mapped that this transaction
        // touched (added or removed)? pkg-gc walks the staged adds +
        // removes off the live transaction, so this must run before
        // commit consumes it.
        let (needs_restart, restart_scan_unavailable) =
            match pkg_gc::Scanner::new(self.rootfs.clone(), self.proc_dir.clone()).needs_restart(&txn) {
                Ok(n) => (n, None),
                Err(e) => (Vec::new(), Some(e.what)),
            };

        if let Some(hook) = opts.before_commit.take() {
            let seq = txn.seq();
            (hook.0)(seq, txn.context_mut()).map_err(Error::BeforeCommit)?;
        }

        let seq = txn.commit().map_err(|e| Error::state(&state_root, e))?;

        // Under the rootfs lock, so two applies cannot interleave lines.
        let log_failure = seq.and_then(|n| crate::log::append(&self.rootfs, &self.state, n).err());

        maybe_crash_at("after-commit-before-unlink");

        let mut unlinked = Unlinked::default();
        if !to_remove.is_empty() {
            let mut physical = Physical::new(&self.rootfs);
            let aliased = self.aliased_paths(&mut physical);
            for (_, manifest) in &to_remove {
                self.unlink_files_for(manifest, &displaced, &aliased, &mut physical, &mut unlinked);
            }
        }

        maybe_crash_at("after-unlink-before-triggers");

        let triggers_run = if opts.skip_triggers {
            Vec::new()
        } else {
            self.dispatch_triggers(&to_remove, &installed)
        };

        Ok(TxResult {
            seq,
            log_failure,
            installed,
            removed,
            triggers_run,
            needs_restart,
            restart_scan_unavailable,
            needs_reboot,
            overridden_blockers,
            overridden_conflicts,
            pkg_new,
            config_kept: unlinked.config_kept,
            unlink_failures: unlinked.failures,
        })
    }

    /// Compute the set of changed paths for this transaction (union
    /// of removed-side files and post-commit installed-side files),
    /// look up the default trigger ruleset's affected rules via
    /// `triggers_core::affected_rules`, and dispatch them through
    /// `triggers_runner::Runner` against `self.rootfs`.
    ///
    /// Trigger failures are warnings, not transaction failures --
    /// the metadata commit is already durable. Each `TriggerResult`
    /// carries its own status so the caller (pkg-cli) can surface
    /// them. An empty return means no rule matched any changed
    /// path; `apply` does not have to spawn a sandbox in that case.
    fn dispatch_triggers(
        &self,
        removed: &[(pkg_state::PackageId, Manifest)],
        installed_ids: &[pkg_state::PackageId],
    ) -> Vec<TriggerResult> {
        // A set, not a list: an upgrade names each of its paths on both the
        // removed and the installed side, and for a relabel the two lists are
        // identical. A duplicate costs `one_per_file` rules (semodule,
        // install-info) a redundant invocation and buys nothing -- a rule
        // fires once per transaction, not once per matched file.
        let changed_paths: Vec<PathBuf> = removed
            .iter()
            .map(|(_, manifest)| manifest)
            .chain(installed_ids.iter().filter_map(|id| self.state.get(id)))
            .flat_map(|manifest| manifest.files.iter().map(|fe| PathBuf::from(fe.path())))
            .collect::<BTreeSet<PathBuf>>()
            .into_iter()
            .collect();
        if changed_paths.is_empty() {
            return Vec::new();
        }

        let ruleset = triggers_core::default_ruleset();
        let affected = triggers_core::affected_rules(&ruleset, &changed_paths);
        if affected.is_empty() {
            return Vec::new();
        }

        // pkg-install IS the online install path (compose-fhs handles
        // prebake against staging trees). Mode is no longer just a
        // label: Online means the trigger runs directly on the live
        // system rather than in a sandbox (docs/design/triggers.md).
        // The exemption is keyed on the root, though, so `self.rootfs`
        // still decides -- production passes `/` and runs direct, while
        // an alternate root (tests, `--root`) is treated as a staged
        // tree and stays sandboxed.
        let mut runner = triggers_runner::open(triggers_runner::RunMode::Online, &self.rootfs);
        // run_with_changes, not run: parameterized rules take an argument
        // derived from the matched paths, and the `run` shorthand passes
        // none, so they would fire zero times.
        runner.run_with_changes(&affected, &changed_paths)
    }

    /// Walk `manifest.files` deepest-first and unlink each path on
    /// the rootfs. Skip paths that another installed package owns
    /// after the commit, under this spelling or through a directory
    /// alias (install-vs-remove collisions, or shared directories like
    /// `/usr/bin`). An `/etc` file that no longer hashes to what the
    /// package shipped was edited and stays. We are post-commit, so a
    /// failed unlink is an orphan to report, not a transaction failure; a
    /// directory that will not go is usually still shared and says nothing.
    fn unlink_files_for(
        &self,
        manifest: &Manifest,
        displaced: &BTreeSet<PathBuf>,
        aliased: &HashSet<PathBuf>,
        physical: &mut Physical,
        report: &mut Unlinked,
    ) {
        let mut entries: Vec<&FileEntry> = manifest.files.iter().collect();
        // Reverse path sort = deepest-first, so directories empty
        // out before we attempt rmdir on them.
        entries.sort_by(|a, b| b.path().cmp(a.path()));

        for fe in entries {
            let manifest_path = Path::new(fe.path());
            if self.state.owner_of(manifest_path).is_some() {
                continue;
            }
            // pkg-payload's extract path rejects `..`/RootDir/CurDir
            // before a manifest entry ever lands in state, but the
            // unlink walk must not trust that: validate independently so
            // a path that escaped rootfs can never reach remove_file /
            // remove_dir. Skip (do not unlink) on rejection.
            let Some(rel) = confined_rel(fe.path()) else {
                continue;
            };
            // The same file under another spelling (`/usr/lib64 -> lib`) is
            // still installed if the post-state ships either spelling.
            let Some(phys) = physical.of(&rel) else {
                continue;
            };
            if aliased.contains(&phys) || self.state.owner_of(&Path::new("/").join(&phys)).is_some()
            {
                continue;
            }
            // Below a path that changed type the old entries went with it,
            // and a symlink there now would carry the unlink onto its target.
            if below_displaced(&self.rootfs, &rel, displaced) {
                continue;
            }
            let abs = self.rootfs.join(phys);
            if let FileEntry::Regular(r) = fe
                && r.path.starts_with("/etc/")
                && std::fs::symlink_metadata(&abs).is_ok_and(|m| m.is_file())
                && sha256_file(&abs).ok().as_deref() != Some(r.sha256.as_str())
            {
                report.config_kept.push(abs);
                continue;
            }
            match fe {
                FileEntry::Regular(_) | FileEntry::Symlink(_) => match std::fs::remove_file(&abs) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        report.failures.push(crate::UnlinkFailure {
                            path: abs,
                            source: e,
                        });
                    }
                    _ => {}
                },
                FileEntry::Directory(_) => {
                    let _ = std::fs::remove_dir(&abs);
                }
            }
        }
    }

    /// Every incoming file or symlink another package ships: a package that
    /// stays installed, under either spelling of a directory alias, or
    /// another incoming package. A leaving owner is no collision -- that is
    /// an upgrade, or a file moving between subpackages.
    fn file_conflicts<'m>(
        &self,
        incoming: impl Iterator<Item = &'m Manifest>,
        owners: &Owners,
        leaving: &[(pkg_state::PackageId, Manifest)],
    ) -> Vec<crate::FileConflict> {
        let mut physical = Physical::new(&self.rootfs);
        let leaving: HashSet<&pkg_state::PackageId> = leaving.iter().map(|(id, _)| id).collect();
        fn non_dirs(m: &Manifest) -> impl Iterator<Item = (&str, PathBuf)> {
            m.files
                .iter()
                .filter(|f| !matches!(f, FileEntry::Directory(_)))
                .filter_map(|f| Some((f.path(), confined_rel(f.path())?)))
        }
        let mut staying_aliased: HashMap<PathBuf, &pkg_state::PackageId> = HashMap::new();
        for (id, m) in self.state.list().filter(|(id, _)| !leaving.contains(id)) {
            for (_, rel) in non_dirs(m) {
                if let Some(phys) = physical.of(&rel)
                    && phys != rel
                {
                    staying_aliased.insert(phys, id);
                }
            }
        }

        let mut seen: HashMap<PathBuf, pkg_state::PackageId> = HashMap::new();
        let mut out = Vec::new();
        for m in incoming {
            let id = pkg_state::PackageId::from_manifest(m);
            for (path, rel) in non_dirs(m) {
                let Some(phys) = physical.of(&rel) else {
                    continue;
                };
                let spelled = format!("/{}", phys.display());
                let staying = [path, spelled.as_str()]
                    .into_iter()
                    .find_map(|p| match owners.claim(p) {
                        Claim::Staying(owner) => Some(owner),
                        _ => None,
                    })
                    .or_else(|| staying_aliased.get(&phys).copied());
                let owner = match staying {
                    Some(owner) => Some(owner.clone()),
                    None => seen.insert(phys, id.clone()),
                };
                if let Some(owner) = owner.filter(|owner| *owner != id) {
                    out.push(crate::FileConflict {
                        path: path.to_string(),
                        incoming: id.clone(),
                        owner,
                    });
                }
            }
        }
        out
    }

    /// The physical spelling of every installed path that reaches the disk
    /// through a directory symlink. A leaving package's file at one of these
    /// is the file another package now ships under the alias.
    fn aliased_paths(&self, physical: &mut Physical) -> HashSet<PathBuf> {
        let mut out = HashSet::new();
        for (_, m) in self.state.list() {
            for fe in &m.files {
                let Some(rel) = confined_rel(fe.path()) else {
                    continue;
                };
                if let Some(phys) = physical.of(&rel)
                    && phys != rel
                {
                    out.insert(phys);
                }
            }
        }
        out
    }

    fn scan_remove_blockers(&self, closure: &Closure) -> RemovalScan {
        // Everything leaving installed/ in this transaction: explicit removes
        // plus the old side of every upgrade. A relabel's old side is not
        // leaving -- same digest, same files, only the label moves.
        let upgrade_old_candidates: BTreeSet<pkg_state::PackageId> = closure
            .upgrade
            .iter()
            .filter(|(old, new)| !is_relabel(old, new))
            .filter_map(|(old, _)| state_entry_for(&self.state, old))
            .map(|(id, _)| id.clone())
            .collect();
        let mut all_candidates: BTreeSet<pkg_state::PackageId> = closure
            .remove
            .iter()
            .filter_map(|sel| state_entry_for(&self.state, sel))
            .map(|(id, _)| id.clone())
            .collect();
        all_candidates.extend(upgrade_old_candidates.iter().cloned());

        if all_candidates.is_empty() {
            return RemovalScan::default();
        }

        // The POST-STATE: what is present once this transaction lands --
        // everything installed that is not being removed, plus everything
        // coming in. pkg-gc scans state as it is NOW, so a package whose job
        // another package has taken over looks like a package being taken
        // away: util-linux dropping its lib subpkg while a split-out
        // util-linux-lib picks up the very same /usr/lib/libblkid.so.1. A
        // blocker whose subject the post-state still supplies is not a
        // blocker.
        //
        // Incoming manifests come from `manifests`, not `repo`: file lists are
        // what `still_supplied` matches mapped paths and .ko paths against,
        // and a resolution index is entitled to carry none (`ManifestSource`).
        let incoming = closure
            .install
            .iter()
            .chain(closure.upgrade.iter().map(|(_, new)| new))
            .filter_map(|sel| self.manifests.full(sel));
        let retained = self
            .state
            .list()
            .filter(|(id, _)| !all_candidates.contains(id))
            .map(|(_, m)| std::borrow::Cow::Borrowed(m));
        let post_state: Vec<std::borrow::Cow<'_, pkg_format::Manifest>> =
            incoming.chain(retained).collect();
        let post_provides: BTreeSet<&pkg_format::Capability> = post_state
            .iter()
            .flat_map(|m| m.deps.provides.keys())
            .collect();
        let post_paths: BTreeSet<&str> = post_state
            .iter()
            .flat_map(|m| m.files.iter().map(|f| f.path()))
            .collect();
        // Whether `soname` is still supplied once `package` is gone. Two
        // evidence bases, because pkg-gc reads DT_SONAME out of the
        // candidate's files on disk: a declared `soname` provide is a
        // manifest's word for the same fact and is not always there -- the
        // autobuilder's soname autodep skips /usr/lib/rustlib/ by design,
        // and nothing obliges a manifest to carry provides at all -- so a
        // package that ships the library and says nothing about it would
        // leave this permanently false. The path term is the file evidence
        // the other arms below already use.
        //
        // pkg-gc is given it up front rather than only having its verdicts
        // filtered by it: a soname that survives needs no DT_NEEDED walk over
        // every retained ELF, and the old side of an upgrade nearly always
        // ships only sonames its new side ships too.
        let soname_survives = |package: &pkg_state::PackageId, soname: &str| {
            post_provides.contains(&pkg_format::Capability::soname(soname.to_string()))
                || soname_named_paths_survive(&self.state, package, soname, &post_paths)
        };
        let scanner = pkg_gc::Scanner::new(self.rootfs.clone(), self.proc_dir.clone());
        let raw =
            scanner.check_removable_set_keeping(&self.state, &all_candidates, &soname_survives);
        if raw.is_empty() {
            return RemovalScan::default();
        }

        let still_supplied = |package: &pkg_state::PackageId,
                              reason: &pkg_gc::RemoveBlocker| match reason {
            // pkg-gc raises none for a soname that survives; kept so this
            // filter stands on its own whatever the scanner was told.
            pkg_gc::RemoveBlocker::InstalledBinaryNeeds { soname, .. } => {
                soname_survives(package, soname)
            }
            pkg_gc::RemoveBlocker::RunningProcessHolds { mapped_path, .. } => mapped_path
                .to_str()
                .is_some_and(|p| post_paths.contains(p)),
            // A .ko the post-state still ships at the same path is
            // overwritten under a module that goes on executing from memory:
            // needs_reboot, not a refusal. A kernel *version* bump moves
            // /usr/lib/modules/<ver>/ wholesale, so the path is gone and that
            // really is a removal under a running kernel.
            pkg_gc::RemoveBlocker::KernelModuleHolds { path, .. } => {
                path.to_str().is_some_and(|p| post_paths.contains(p))
            }
            // An unavailable scan is not evidence of anything.
            pkg_gc::RemoveBlocker::ScanUnavailable { .. } => false,
        };

        // A process mapping a file the old side of an upgrade ships is
        // needs-restart whatever the post-state says: /proc maps names the
        // versioned file, which nearly every library release renames, and the
        // process keeps its inode. A dropped soname a retained binary needs is
        // not exempt (docs/design/install.md, "Replacement is not removal").
        // Every reason is judged on its own: forgiving one (a module whose
        // .ko survives) must not let another (a dropped soname) through.
        let mut scan = RemovalScan::default();
        for (package, reasons) in raw {
            for reason in reasons {
                let replaced_not_removed = upgrade_old_candidates.contains(&package)
                    && matches!(reason, pkg_gc::RemoveBlocker::RunningProcessHolds { .. });
                if replaced_not_removed || still_supplied(&package, &reason) {
                    if let pkg_gc::RemoveBlocker::KernelModuleHolds { module, path } = reason {
                        scan.needs_reboot.push(NeedsReboot { module, path });
                    }
                    continue;
                }
                scan.blockers.push(RemoveBlocker { package: package.clone(), reason });
            }
        }
        scan
    }
}

/// What the post-commit unlink walk could not, or would not, delete.
#[derive(Default)]
struct Unlinked {
    config_kept: Vec<PathBuf>,
    failures: Vec<crate::UnlinkFailure>,
}

/// What one pre-flight removal scan concluded: the removals that are
/// genuinely unsafe, and the loaded kernel modules this transaction
/// overwrites in place. The two are complements -- a module that lands in
/// `needs_reboot` is one that did *not* block -- so they are produced
/// together rather than by two walks that could disagree.
#[derive(Debug, Default)]
struct RemovalScan {
    blockers: Vec<RemoveBlocker>,
    needs_reboot: Vec<NeedsReboot>,
}

/// Whether every file the outgoing `package` shipped under the soname's own
/// name is still shipped, at that same path, by the post-state. The
/// dynamic linker resolves `DT_NEEDED libfoo.so.1` by that basename, so the
/// entry named for the soname -- the versioned symlink, or the object itself
/// when there is no libtool interface suffix -- is the one a replacement has
/// to keep. Requiring *all* of them, and refusing when the candidate shipped
/// none, keeps this from widening past the replacement case it exists for.
///
/// Two things it cannot see: a post-state file at the right path whose
/// DT_SONAME is something else, and a replacement that moves the library to
/// a different directory. The first is forgiven where it should refuse, the
/// second refused where it could forgive; both match how the mapped-path and
/// .ko arms already read the post-state.
fn soname_named_paths_survive(
    state: &State,
    package: &pkg_state::PackageId,
    soname: &str,
    post_paths: &BTreeSet<&str>,
) -> bool {
    let Some(manifest) = state.get(package) else {
        return false;
    };
    let mut named = manifest
        .files
        .iter()
        .map(|f| f.path())
        .filter(|p| p.rsplit('/').next() == Some(soname))
        .peekable();
    named.peek().is_some() && named.all(|p| post_paths.contains(p))
}

fn state_view_from(state: &State) -> StateView {
    let manifests = state.list().map(|(_, m)| m.clone());
    StateView::from_manifests(manifests)
}

/// An upgrade pair whose two sides are the same bytes under different labels:
/// a pin moved the package to an N-V-R whose payload reproduced byte-for-byte.
/// Nothing to fetch, extract or unlink -- the transaction only rewrites the
/// label in installed state so later resolutions read back what the resolver
/// chose. Treating it as an ordinary upgrade would re-download a full payload
/// to change two lines of TOML, and would put the old side through the GC
/// blocker scan as though its files were going away.
pub(crate) fn is_relabel(old: &Selected, new: &Selected) -> bool {
    old.digest == new.digest
}

/// One `FetchSpec` per Selected that needs bytes (installs and the new side of
/// non-relabel upgrades). A Selected with no manifest is
/// `Error::ManifestMissing` rather than a silent skip, so a plan-only caller
/// (dry-run, audit) sees the same failure `apply` would hit.
pub(crate) fn derive_fetches(
    manifests: &dyn ManifestSource,
    closure: &Closure,
) -> Result<Vec<FetchSpec>, Error> {
    let mut fetches = Vec::with_capacity(closure.install.len() + closure.upgrade.len());
    for sel in &closure.install {
        fetches.push(fetch_for(manifests, sel)?);
    }
    for (old, new) in &closure.upgrade {
        if is_relabel(old, new) {
            continue;
        }
        fetches.push(fetch_for(manifests, new)?);
    }
    Ok(fetches)
}

/// `meta_sha256` is the canonical-bytes hash, so this is one of the two
/// places a head-only manifest would produce a wrong answer rather than no
/// answer -- hence the [`ManifestSource`] rather than the index.
fn fetch_for(manifests: &dyn ManifestSource, selected: &Selected) -> Result<FetchSpec, Error> {
    let manifest = full_manifest(manifests, selected)?;
    Ok(FetchSpec {
        selected: selected.clone(),
        meta_sha256: canonical_sha256_hex(&manifest),
        data_sha256: manifest.payload.sha256.clone(),
        data_size: manifest.payload.size,
    })
}

/// The complete manifest for `selected`, or the same loud failure a package
/// missing from the index gets. The digest re-check, failing as
/// `ManifestDigestMismatch`, is the guard against a source that answers with
/// the wrong artifact: `Selected` identifies a
/// package by payload content, so a manifest carrying another payload is not
/// the thing the resolver picked, whatever its name says.
fn full_manifest<'m>(
    manifests: &'m dyn ManifestSource,
    selected: &Selected,
) -> Result<std::borrow::Cow<'m, Manifest>, Error> {
    let m = manifests
        .full(selected)
        .ok_or_else(|| Error::ManifestMissing(selected.clone()))?;
    if m.payload.sha256 != selected.digest {
        return Err(Error::ManifestDigestMismatch {
            selected: selected.clone(),
            got: m.payload.sha256.clone(),
        });
    }
    // The payload digest alone lets a signed manifest for another name carry
    // the same bytes in, with its own modes, deps and state record.
    let named = pkg_resolve::PackageId::from_manifest(&m);
    if named != selected.id {
        return Err(Error::ManifestIdentityMismatch {
            selected: selected.clone(),
            got: named.to_string(),
        });
    }
    Ok(m)
}

/// Every byte a fetch will move. `derive_fetches` already resolved each
/// manifest and mirrored its `payload.size`, so re-walking the closure here
/// would only re-derive the same number off a second lookup -- one that read
/// `repo` where the fetches read `manifests`, and so could disagree with the
/// fetch list it is supposed to describe.
pub(crate) fn sum_fetch_bytes(fetches: &[FetchSpec]) -> u64 {
    fetches
        .iter()
        .fold(0u64, |total, f| total.saturating_add(f.data_size))
}

fn state_entry_for<'a>(
    state: &'a State,
    sel: &Selected,
) -> Option<(&'a pkg_state::PackageId, &'a Manifest)> {
    state.list().find(|(_, m)| {
        m.package.name == sel.id.name
            && m.package.subpkg == sel.id.subpkg
            && m.payload.sha256 == sel.digest
    })
}

fn canonical_sha256_hex(manifest: &pkg_format::Manifest) -> String {
    use sha2::Digest;
    let bytes = pkg_format::canonical_bytes(manifest);
    let digest = sha2::Sha256::digest(&bytes);
    hex::encode(digest)
}

fn sorted_entries(dir: &Path) -> std::io::Result<Vec<std::fs::DirEntry>> {
    let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

enum Claim<'a> {
    Staying(&'a pkg_state::PackageId),
    Leaving,
    Unowned,
}

/// Who holds a path while a transaction is in flight: a package that stays
/// installed, only the packages leaving, or nobody. The path maps are built
/// on first use, since only a path that changes type asks.
struct Owners<'a> {
    state: &'a State,
    leaving: &'a [(pkg_state::PackageId, Manifest)],
    paths: std::cell::OnceCell<(HashSet<&'a str>, HashMap<&'a str, &'a pkg_state::PackageId>)>,
}

impl<'a> Owners<'a> {
    fn new(state: &'a State, leaving: &'a [(pkg_state::PackageId, Manifest)]) -> Self {
        Self {
            state,
            leaving,
            paths: std::cell::OnceCell::new(),
        }
    }

    fn claim(&self, path: &str) -> Claim<'a> {
        let state: &'a State = self.state;
        let leaving: &'a [(pkg_state::PackageId, Manifest)] = self.leaving;
        let (leaving_paths, staying) = self.paths.get_or_init(|| {
            let ids: HashSet<&pkg_state::PackageId> = leaving.iter().map(|(id, _)| id).collect();
            let leaving_paths = leaving
                .iter()
                .flat_map(|(_, m)| m.files.iter().map(FileEntry::path))
                .collect();
            let staying = state
                .list()
                .filter(|(id, _)| !ids.contains(id))
                .flat_map(|(id, m)| m.files.iter().map(move |f| (f.path(), id)))
                .collect();
            (leaving_paths, staying)
        });
        if let Some(id) = staying.get(path) {
            Claim::Staying(id)
        } else if leaving_paths.contains(path) {
            Claim::Leaving
        } else {
            Claim::Unowned
        }
    }
}

/// Every rootfs path whose type the promote changes: a staged non-directory
/// over a real directory, or a staged directory over a non-directory the
/// leaving packages shipped. A staged directory over a symlink to a
/// directory that is not leaving (a `/usr/lib64 -> lib`) is no change; the
/// promote merges through it as it always has.
///
/// A change deletes what it displaces before the metadata commit, so this
/// runs before the first rename and refuses the transaction if anything in
/// the way is not the leaving packages' to give up. Unlisted directories are
/// scaffolding and give way; unlisted files do not.
fn plan_displacements(
    staging: &Path,
    rootfs: &Path,
    owners: &Owners,
) -> Result<BTreeSet<PathBuf>, Error> {
    let mut out = BTreeSet::new();
    walk(staging, rootfs, staging, owners, &mut out)?;
    return Ok(out);

    fn walk(
        staging_root: &Path,
        rootfs_root: &Path,
        current: &Path,
        owners: &Owners,
        out: &mut BTreeSet<PathBuf>,
    ) -> Result<(), Error> {
        let entries = sorted_entries(current).map_err(|source| Error::Staging {
            path: current.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let staged = entry.path();
            let Ok(rel) = staged.strip_prefix(staging_root) else {
                continue;
            };
            let Some(physical) = resolve_in_root(rootfs_root, rel, false) else {
                continue;
            };
            let target = rootfs_root.join(&physical);
            let Ok(on_disk) = std::fs::symlink_metadata(&target) else {
                continue;
            };
            let staged_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
            match (staged_dir, on_disk.is_dir()) {
                (true, true) => walk(staging_root, rootfs_root, &staged, owners, out)?,
                (false, false) => {}
                (false, true) => {
                    give_way(rootfs_root, &target, &target, owners)?;
                    out.insert(target);
                }
                (true, false) => {
                    let leaving = [
                        format!("/{}", rel.display()),
                        manifest_path(rootfs_root, &target),
                    ]
                    .iter()
                    .any(|p| matches!(owners.claim(p), Claim::Leaving));
                    let into_dir = on_disk.is_symlink()
                        && resolve_in_root(rootfs_root, &physical, true).is_some_and(|p| {
                            std::fs::symlink_metadata(rootfs_root.join(p)).is_ok_and(|m| m.is_dir())
                        });
                    if into_dir && !leaving {
                        walk(staging_root, rootfs_root, &staged, owners, out)?;
                    } else {
                        give_way(rootfs_root, &target, &target, owners)?;
                        out.insert(target);
                    }
                }
            }
        }
        Ok(())
    }

    fn give_way(
        rootfs_root: &Path,
        promoting: &Path,
        victim: &Path,
        owners: &Owners,
    ) -> Result<(), Error> {
        let at = |source| Error::Promote {
            path: victim.to_path_buf(),
            source,
        };
        let is_dir = std::fs::symlink_metadata(victim).map_err(at)?.is_dir();
        let reason = match owners.claim(&manifest_path(rootfs_root, victim)) {
            Claim::Staying(id) => Some(format!("{id} still ships")),
            Claim::Unowned if !is_dir => {
                Some("no package owns; move it aside and retry".to_string())
            }
            _ => None,
        };
        if let Some(reason) = reason {
            return Err(Error::Obstructed {
                path: promoting.to_path_buf(),
                obstruction: victim.to_path_buf(),
                reason,
            });
        }
        if is_dir {
            for entry in sorted_entries(victim).map_err(at)? {
                give_way(rootfs_root, promoting, &entry.path(), owners)?;
            }
        }
        Ok(())
    }

    fn manifest_path(rootfs_root: &Path, path: &Path) -> String {
        format!(
            "/{}",
            path.strip_prefix(rootfs_root).unwrap_or(path).display()
        )
    }
}

/// Serializes applies against one rootfs, which share its staging directory.
/// The flock is on the rootfs directory itself, so nothing is left in `/`.
/// Not pkg-state's store lock: `begin_transaction` takes that on its own fd,
/// and a second flock from this process would wait on itself.
fn lock_rootfs(rootfs: &Path) -> Result<std::fs::File, Error> {
    let at = |source| Error::Lock {
        path: rootfs.to_path_buf(),
        source,
    };
    let dir = std::fs::File::open(rootfs).map_err(at)?;
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::LockExclusive).map_err(|e| at(e.into()))?;
    Ok(dir)
}

/// `syncfs(2)` on the filesystem holding `path`: every dirty page, inode and
/// rename on it reaches the disk in one flush.
fn sync_filesystem(path: &Path) -> Result<(), Error> {
    let sync = |source| Error::Sync {
        path: path.to_path_buf(),
        source,
    };
    let fs = std::fs::File::open(path).map_err(sync)?;
    #[cfg(test)]
    SYNCED.with(|s| s.borrow_mut().push(path.to_path_buf()));
    rustix::fs::syncfs(&fs).map_err(|e| sync(e.into()))
}

// Paths `sync_filesystem` was handed on this thread, so a test can see
// which filesystems a step flushed: a sync is otherwise unobservable.
#[cfg(test)]
thread_local! {
    static SYNCED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Make the promote durable: rootfs, then once per other filesystem a
/// cross-device promote renamed into. `syncfs` on rootfs does not reach the
/// ESP on `/boot`, where `promote_across_devices` synced the copied bytes
/// but not the rename that put them at their final path.
fn sync_promoted(rootfs: &Path, crossed: &BTreeSet<PathBuf>) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let dev = |path: &Path| {
        std::fs::metadata(path).map(|m| m.dev()).map_err(|source| Error::Sync {
            path: path.to_path_buf(),
            source,
        })
    };
    sync_filesystem(rootfs)?;
    let mut synced = BTreeSet::from([dev(rootfs)?]);
    for dir in crossed {
        if synced.insert(dev(dir)?) {
            sync_filesystem(dir)?;
        }
    }
    Ok(())
}

/// Wipes the staging directory on Drop, so an early return from the extract
/// or promote phases leaves rootfs in its pre-apply shape rather than
/// littered with half-extracted files. A successful promote has already
/// drained and removed the directory, which makes the drop a no-op -- except
/// where the walk's own final `remove_dir` failed, and there the wipe is what
/// we wanted anyway.
struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A manifest entry path relative to the root, rejecting any path that
/// would not stay confined under it. Manifest paths are absolute; after
/// stripping leading slashes every component must be `Normal` -- a `..`
/// (`ParentDir`), a `.` (`CurDir`), a residual `RootDir`, or an empty
/// path returns `None`. Deliberately independent of pkg-payload's own
/// `manifest_to_relative` -- that one is private, and the point is that the
/// unlink walk cannot dereference an out-of-rootfs path on the strength of a
/// check some other crate is believed to have made. The two are not identical:
/// an interior `.` normalizes away here and is a hard error there.
fn confined_rel(manifest_path: &str) -> Option<PathBuf> {
    let rel = Path::new(manifest_path.trim_start_matches('/'));
    let mut any = false;
    for c in rel.components() {
        match c {
            Component::Normal(_) => any = true,
            _ => return None,
        }
    }
    any.then(|| rel.components().collect())
}

/// Whether some proper ancestor of `rel` is a path whose type the promote
/// changed. Each ancestor is located without following it, since the one
/// that changed may be a symlink either side of the transaction.
fn below_displaced(rootfs: &Path, rel: &Path, displaced: &BTreeSet<PathBuf>) -> bool {
    !displaced.is_empty()
        && rel.ancestors().skip(1).any(|a| {
            !a.as_os_str().is_empty()
                && resolve_in_root(rootfs, a, false)
                    .is_some_and(|p| displaced.contains(&rootfs.join(p)))
        })
}

/// [`resolve_in_root`] for manifest paths, memoized by parent directory:
/// the unlink walk asks for every installed path, and they share few
/// directories.
struct Physical<'a> {
    rootfs: &'a Path,
    dirs: HashMap<PathBuf, Option<PathBuf>>,
}

impl<'a> Physical<'a> {
    fn new(rootfs: &'a Path) -> Self {
        Self {
            rootfs,
            dirs: HashMap::new(),
        }
    }

    fn of(&mut self, rel: &Path) -> Option<PathBuf> {
        let (parent, name) = (rel.parent()?, rel.file_name()?);
        let rootfs = self.rootfs;
        self.dirs
            .entry(parent.to_path_buf())
            .or_insert_with(|| resolve_in_root(rootfs, parent, true))
            .as_ref()
            .map(|dir| dir.join(name))
    }
}

/// Where `rel` lands under `rootfs` once every symlink along it is followed
/// as the kernel would inside a chroot there: an absolute target restarts at
/// `rootfs` and `..` stops at it, so the answer never leaves the root. The
/// last component is followed only with `follow_last`. A component that does
/// not exist yet is taken as the directory promote will create. `None` for a
/// symlink loop, a non-directory in the middle, or an unreadable component.
fn resolve_in_root(rootfs: &Path, rel: &Path, follow_last: bool) -> Option<PathBuf> {
    let mut pending: Vec<std::ffi::OsString> = rel
        .components()
        .rev()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut out = PathBuf::new();
    let mut links_left: u32 = 40;
    while let Some(name) = pending.pop() {
        match Path::new(&name).components().next() {
            Some(Component::ParentDir) => {
                out.pop();
                continue;
            }
            Some(Component::Normal(_)) => {}
            _ => continue,
        }
        let candidate = out.join(&name);
        if pending.is_empty() && !follow_last {
            return Some(candidate);
        }
        match std::fs::symlink_metadata(rootfs.join(&candidate)) {
            Ok(m) if m.is_symlink() => {
                links_left = links_left.checked_sub(1)?;
                let target = std::fs::read_link(rootfs.join(&candidate)).ok()?;
                if target.is_absolute() {
                    out = PathBuf::new();
                }
                pending.extend(
                    target
                        .components()
                        .rev()
                        .map(|c| c.as_os_str().to_os_string()),
                );
            }
            Ok(m) if m.is_dir() || pending.is_empty() => out = candidate,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => out = candidate,
            _ => return None,
        }
    }
    Some(out)
}

/// Divert every staged `/etc` regular file whose rootfs copy does not hash
/// to what the outgoing manifest recorded, by renaming it to `<name>.pkgnew`
/// inside staging so promote lands the default beside the edit. pkg-format
/// has no config-file flag, so the `/etc` prefix is the whole rule. A rootfs
/// file no outgoing manifest claims counts as edited: it has no shipped
/// version to have diverged from.
fn divert_edited_config(
    staging: &Path,
    rootfs: &Path,
    outgoing: &[(pkg_state::PackageId, Manifest)],
    displaced: &BTreeSet<PathBuf>,
) -> Result<Vec<crate::PkgNew>, Error> {
    let etc = staging.join("etc");
    if !etc.is_dir() {
        return Ok(Vec::new());
    }
    let mut shipped: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::new();
    for (_, manifest) in outgoing {
        for entry in &manifest.files {
            if let pkg_format::FileEntry::Regular(r) = entry {
                if r.path.starts_with("/etc/") {
                    shipped.insert(r.path.as_str(), r.sha256.as_str());
                }
            }
        }
    }
    let mut out = Vec::new();
    visit(&etc, staging, rootfs, &shipped, displaced, &mut out)?;
    return Ok(out);

    fn visit(
        dir: &Path,
        staging: &Path,
        rootfs: &Path,
        shipped: &std::collections::HashMap<&str, &str>,
        displaced: &BTreeSet<PathBuf>,
        out: &mut Vec<crate::PkgNew>,
    ) -> Result<(), Error> {
        let at = |path: &Path| {
            let path = path.to_path_buf();
            move |source| Error::Staging { path, source }
        };
        // Collected up front: the loop renames entries out from under
        // the directory iterator otherwise.
        let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir)
            .and_then(|d| d.collect::<std::io::Result<Vec<_>>>())
            .map_err(at(dir))?;
        for entry in entries {
            let staged = entry.path();
            let ft = entry.file_type().map_err(at(&staged))?;
            if ft.is_dir() {
                visit(&staged, staging, rootfs, shipped, displaced, out)?;
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Ok(rel) = staged.strip_prefix(staging) else {
                continue;
            };
            if below_displaced(rootfs, rel, displaced) {
                continue; // a parent changes type -- nothing on disk below it survives
            }
            let Some(physical) = resolve_in_root(rootfs, rel, false) else {
                continue;
            };
            let rootfs_path = rootfs.join(physical);
            // symlink_metadata: a dangling symlink on rootfs still
            // counts as something we did not put there.
            let Ok(meta) = std::fs::symlink_metadata(&rootfs_path) else {
                continue; // nothing on rootfs -- plain install
            };
            if !meta.is_file() {
                continue; // a dir or symlink is promote's problem, not ours
            }
            let on_disk = sha256_file(&rootfs_path).map_err(|source| Error::Promote {
                path: rootfs_path.clone(),
                source,
            })?;
            let manifest_path = format!("/{}", rel.to_string_lossy());
            if shipped.get(manifest_path.as_str()) == Some(&on_disk.as_str()) {
                continue; // untouched since install
            }
            if sha256_file(&staged).map_err(at(&staged))? == on_disk {
                continue; // incoming default already on disk
            }
            let mut name = match staged.file_name() {
                Some(n) => n.to_os_string(),
                None => continue,
            };
            name.push(".pkgnew");
            let staged_pkgnew = staged.with_file_name(name);
            std::fs::rename(&staged, &staged_pkgnew).map_err(at(&staged))?;
            let mut promoted = rootfs_path.clone().into_os_string();
            promoted.push(".pkgnew");
            out.push(crate::PkgNew {
                path: rootfs_path,
                pkgnew: PathBuf::from(promoted),
            });
        }
        Ok(())
    }
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::Digest;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// A filesystem that could not take `requested` may still hand back
/// `got`, provided it grants nothing `requested` withheld.
fn mode_acceptable(requested: u32, got: u32) -> bool {
    got & !requested == 0
}

/// After a refused chmod to `mode`: `Ok` only if what `path` reports instead
/// is no wider.
fn accept_refused_mode(path: &Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let promote = |source| Error::Promote {
        path: path.to_path_buf(),
        source,
    };
    let got = std::fs::metadata(path)
        .map_err(promote)?
        .permissions()
        .mode()
        & 0o7777;
    if !mode_acceptable(mode, got) {
        return Err(promote(std::io::Error::other(format!(
            "filesystem refuses mode {mode:04o} and reports the wider {got:04o}"
        ))));
    }
    Ok(())
}

/// Rename every staged file and symlink onto rootfs, top-down, creating
/// missing directories. An existing directory takes a new mode only from an
/// incoming manifest that lists it, so shared dirs (`/usr/bin`) don't bounce.
/// Each rename is atomic; the walk is not, and a crash leaves a promoted
/// prefix. A path on a mount below rootfs (the ESP on `/boot`) goes through
/// `promote_across_devices`. A path in `displaced` changes type and is
/// swapped in with RENAME_EXCHANGE; where the filesystem cannot exchange, the
/// old entry is cleared first and the path is briefly absent. Returns the
/// destination directories a cross-device promote renamed into, for
/// `sync_promoted`.
fn promote_staging_to_rootfs(
    staging: &Path,
    rootfs: &Path,
    displaced: &BTreeSet<PathBuf>,
    listed_dirs: &HashMap<&str, u32>,
) -> Result<BTreeSet<PathBuf>, Error> {
    let mut crossed = BTreeSet::new();
    promote_dir(staging, rootfs, staging, displaced, listed_dirs, &mut crossed)?;
    // The walk removes every staging directory after draining it; a
    // final remove_dir on the now-empty root catches the top.
    let _ = std::fs::remove_dir(staging);
    return Ok(crossed);

    fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |source| Error::Promote {
            path: path.to_path_buf(),
            source,
        }
    }

    /// Set `mode` on a just-created rootfs path.
    ///
    /// Failure is tolerated only when the destination filesystem cannot
    /// represent the mode and gave us something no wider: a FAT ESP -- the one
    /// non-rootfs mount an Ur Project image carries -- synthesizes every mode from
    /// its mount options and rejects `chmod` outright, and failing the
    /// transaction over that would make `/boot` unwritable to pkg entirely. A
    /// filesystem that answers with *more* permission than asked for is a
    /// different matter and still fails.
    fn apply_mode(path: &Path, mode: u32) -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        let mode = mode & 0o7777;
        if std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).is_ok() {
            return Ok(());
        }
        accept_refused_mode(path, mode)
    }

    /// Promote one file or symlink whose destination is on a different
    /// filesystem than staging.
    ///
    /// `rename(2)` cannot cross a mount boundary, and a rootfs is not
    /// necessarily one filesystem: a cloud image mounts the ESP on `/boot`, so
    /// a payload file destined there is a cross-device move even though
    /// staging lives under rootfs. Copy into the destination *directory* under
    /// a temporary name and rename within that directory -- same-filesystem
    /// again, so the file still appears at its final path atomically, which is
    /// the property the promote step exists to provide.
    fn promote_across_devices(src: &Path, dst: &Path, ft: &std::fs::FileType) -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        let (Some(dir), Some(name)) = (dst.parent(), dst.file_name()) else {
            return Err(Error::Promote {
                path: dst.to_path_buf(),
                source: std::io::Error::other("no parent directory to promote into"),
            });
        };
        let tmp = dir.join(format!(".pkg-install.{}.tmp", name.to_string_lossy()));
        let _ = std::fs::remove_file(&tmp);

        if ft.is_symlink() {
            let target = std::fs::read_link(src).map_err(at(src))?;
            std::os::unix::fs::symlink(&target, &tmp).map_err(at(&tmp))?;
        } else {
            use std::os::unix::fs::MetadataExt;
            let md = std::fs::symlink_metadata(src).map_err(at(src))?;
            let mut mode = md.permissions().mode();
            let mut from = std::fs::File::open(src).map_err(at(src))?;
            // create_new is O_EXCL: a symlink planted at the tmp name after the
            // remove above is refused, not written through.
            let mut to = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(at(&tmp))?;
            let copied = std::io::copy(&mut from, &mut to)
                .and_then(|_| to.sync_all())
                .map_err(at(&tmp));
            // The copy is owned by whoever runs the install, not by the
            // staged file's owner; carry it, and never keep a set-id bit on
            // an owner it was not meant for. chown first: it clears them.
            let carried = to.metadata().is_ok_and(|m| (m.uid(), m.gid()) == (md.uid(), md.gid()))
                || std::os::unix::fs::fchown(&to, Some(md.uid()), Some(md.gid())).is_ok();
            if !carried {
                mode &= !0o6000;
            }
            if let Err(e) = copied.and_then(|()| apply_mode(&tmp, mode)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        }

        if let Err(source) = std::fs::rename(&tmp, dst) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Promote {
                path: dst.to_path_buf(),
                source,
            });
        }
        std::fs::remove_file(src).map_err(at(src))
    }

    /// Swap `staged` and `dst` in one step, so `dst` never goes missing while
    /// its type changes. `false` where the filesystem cannot: EXDEV across a
    /// mount, EINVAL where RENAME_EXCHANGE is unsupported.
    fn exchange(staged: &Path, dst: &Path) -> Result<bool, Error> {
        use rustix::io::Errno;
        let flags = rustix::fs::RenameFlags::EXCHANGE;
        match rustix::fs::renameat_with(rustix::fs::CWD, staged, rustix::fs::CWD, dst, flags) {
            Ok(()) => Ok(true),
            Err(Errno::XDEV | Errno::INVAL | Errno::NOSYS) => Ok(false),
            Err(e) => Err(Error::Promote {
                path: dst.to_path_buf(),
                source: e.into(),
            }),
        }
    }

    fn promote_dir(
        staging_root: &Path,
        rootfs_root: &Path,
        current: &Path,
        displaced: &BTreeSet<PathBuf>,
        listed_dirs: &HashMap<&str, u32>,
        crossed: &mut BTreeSet<PathBuf>,
    ) -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        // Sorted for a deterministic promote order: parents-before-children
        // is already enforced by the recursion shape.
        for entry in sorted_entries(current).map_err(at(current))? {
            let staging_path = entry.path();
            let rel = staging_path
                .strip_prefix(staging_root)
                .map_err(|_| Error::Promote {
                    path: staging_path.clone(),
                    source: std::io::Error::other("entry escaped staging root"),
                })?;
            let rootfs_path = resolve_in_root(rootfs_root, rel, false)
                .map(|p| rootfs_root.join(p))
                .ok_or_else(|| Error::Promote {
                    path: rootfs_root.join(rel),
                    source: std::io::Error::other(
                        "does not resolve to a directory inside the root",
                    ),
                })?;
            let ft = entry.file_type().map_err(at(&staging_path))?;
            let replacing = displaced.contains(&rootfs_path);
            if ft.is_dir() {
                if replacing {
                    if exchange(&staging_path, &rootfs_path)? {
                        std::fs::remove_file(&staging_path).map_err(at(&staging_path))?;
                        continue;
                    }
                    std::fs::remove_file(&rootfs_path).map_err(at(&rootfs_path))?;
                }
                match std::fs::symlink_metadata(&rootfs_path) {
                    Err(_) => {
                        std::fs::create_dir(&rootfs_path).map_err(at(&rootfs_path))?;
                        let mode = entry
                            .metadata()
                            .map_err(at(&staging_path))?
                            .permissions()
                            .mode();
                        apply_mode(&rootfs_path, mode)?;
                    }
                    Ok(m) if m.is_dir() => {
                        let listed = listed_dirs.get(format!("/{}", rel.display()).as_str());
                        if let Some(&mode) = listed
                            && m.permissions().mode() & 0o7777 != mode & 0o7777
                        {
                            apply_mode(&rootfs_path, mode)?;
                        }
                    }
                    Ok(_) => {}
                }
                promote_dir(
                    staging_root,
                    rootfs_root,
                    &staging_path,
                    displaced,
                    listed_dirs,
                    crossed,
                )?;
                // Drained: remove the staging dir so the final cleanup
                // doesn't have to walk again.
                let _ = std::fs::remove_dir(&staging_path);
            } else {
                if let Some(parent) = rootfs_path.parent() {
                    std::fs::create_dir_all(parent).map_err(at(parent))?;
                }
                if replacing {
                    if exchange(&staging_path, &rootfs_path)? {
                        std::fs::remove_dir_all(&staging_path).map_err(at(&staging_path))?;
                        continue;
                    }
                    std::fs::remove_dir_all(&rootfs_path).map_err(at(&rootfs_path))?;
                }
                match std::fs::rename(&staging_path, &rootfs_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                        promote_across_devices(&staging_path, &rootfs_path, &ft)?;
                        if let Some(parent) = rootfs_path.parent() {
                            crossed.insert(parent.to_path_buf());
                        }
                    }
                    Err(source) => {
                        return Err(Error::Promote {
                            path: rootfs_path,
                            source,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

// Test-only fail-point hook. At the matching PKG_INSTALL_CRASH_AT, writes
// the PKG_INSTALL_CRASH_READY marker and parks so the parent can SIGKILL a
// known point. Same shape as pkg-state's.
#[cfg(not(feature = "crash-points"))]
fn maybe_crash_at(_: &str) {}

#[cfg(feature = "crash-points")]
fn maybe_crash_at(point: &str) {
    let Ok(target) = std::env::var("PKG_INSTALL_CRASH_AT") else {
        return;
    };
    if target != point {
        return;
    }
    if let Ok(marker) = std::env::var("PKG_INSTALL_CRASH_READY") {
        let _ = std::fs::write(marker, b"ready");
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn maybe_crash_at_no_env_returns_quietly() {
        // Default test-process state has neither PKG_INSTALL_CRASH_AT
        // nor PKG_INSTALL_CRASH_READY set; the hook should be a
        // single env::var call and return. The marker-write + park
        // path is exercised only via the crash_helper subprocess
        // (see tests/crash_recovery.rs); coverage of those lines is
        // measured by-design only out-of-process.
        super::maybe_crash_at("any-arbitrary-point");
    }

    #[test]
    fn a_mode_the_filesystem_narrows_is_accepted_and_one_it_widens_is_not() {
        use super::mode_acceptable;
        assert!(mode_acceptable(0o644, 0o644));
        assert!(mode_acceptable(0o755, 0o700));
        assert!(mode_acceptable(0o600, 0o000));
        assert!(!mode_acceptable(0o600, 0o644));
        assert!(!mode_acceptable(0o755, 0o4755));
        assert!(!mode_acceptable(0o755, 0o1755));
        assert!(mode_acceptable(0o4755, 0o755));
    }

    #[test]
    fn resolve_in_root_keeps_dotdot_and_absolute_targets_inside_the_root() {
        use super::resolve_in_root;
        use std::os::unix::fs::symlink;
        use std::path::{Path, PathBuf};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("usr/lib64")).unwrap();
        symlink("../lib64", root.join("usr/lib")).unwrap();
        symlink("/usr/lib64", root.join("lib")).unwrap();
        symlink("../../../../etc", root.join("usr/up")).unwrap();
        let r = |rel: &str, follow| resolve_in_root(root, Path::new(rel), follow);

        assert_eq!(r("usr/../etc/x", false), Some(PathBuf::from("etc/x")));
        assert_eq!(r("../../etc", true), Some(PathBuf::from("etc")));
        assert_eq!(r("usr/lib/x", false), Some(PathBuf::from("lib64/x")));
        assert_eq!(r("lib/x", false), Some(PathBuf::from("usr/lib64/x")));
        assert_eq!(r("usr/up/x", false), Some(PathBuf::from("etc/x")));
        assert_eq!(r("usr/lib", false), Some(PathBuf::from("usr/lib")));
        assert_eq!(r("usr/lib", true), Some(PathBuf::from("lib64")));
    }

    #[test]
    fn resolve_in_root_follows_forty_links_and_refuses_the_forty_first() {
        use super::resolve_in_root;
        use std::os::unix::fs::symlink;
        use std::path::{Path, PathBuf};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("d")).unwrap();
        for i in 0..41 {
            let next = if i == 40 {
                "d".to_string()
            } else {
                format!("l{}", i + 1)
            };
            symlink(next, root.join(format!("l{i}"))).unwrap();
        }
        symlink("b", root.join("a")).unwrap();
        symlink("a", root.join("b")).unwrap();

        assert_eq!(
            resolve_in_root(root, Path::new("l1/x"), false),
            Some(PathBuf::from("d/x"))
        );
        assert_eq!(resolve_in_root(root, Path::new("l0/x"), false), None);
        assert_eq!(resolve_in_root(root, Path::new("a/x"), false), None);
    }

    #[test]
    fn resolve_in_root_refuses_a_file_or_an_unreadable_component_midway() {
        use super::resolve_in_root;
        use std::path::{Path, PathBuf};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("f"), b"").unwrap();
        let long = "n".repeat(300);

        assert_eq!(resolve_in_root(root, Path::new("f/x"), false), None);
        assert_eq!(
            resolve_in_root(root, Path::new("f"), true),
            Some(PathBuf::from("f"))
        );
        assert_eq!(
            resolve_in_root(root, Path::new("new/x"), true),
            Some(PathBuf::from("new/x"))
        );
        assert_eq!(
            resolve_in_root(root, Path::new(&format!("{long}/x")), false),
            None
        );
    }

    fn promote(
        staging: &std::path::Path,
        rootfs: &std::path::Path,
        displaced: &[&str],
        listed: &[(&str, u32)],
    ) -> Result<(), super::Error> {
        let displaced = displaced.iter().map(|p| rootfs.join(p)).collect();
        let listed = listed.iter().copied().collect();
        super::promote_staging_to_rootfs(staging, rootfs, &displaced, &listed).map(drop)
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn chmod(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_new_directory_takes_exactly_its_staged_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let (staging, rootfs) = (tmp.path().join("s"), tmp.path().join("r"));
        std::fs::create_dir_all(staging.join("d")).unwrap();
        std::fs::create_dir(&rootfs).unwrap();
        chmod(&staging.join("d"), 0o750);

        promote(&staging, &rootfs, &[], &[]).unwrap();
        assert_eq!(mode_of(&rootfs.join("d")), 0o750);
    }

    #[test]
    fn a_refused_chmod_is_accepted_only_if_the_mode_left_is_no_wider() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("f");
        std::fs::write(&f, b"").unwrap();
        chmod(&f, 0o640);

        super::accept_refused_mode(&f, 0o644).unwrap();
        super::accept_refused_mode(&f, 0o4640).unwrap();
        let err = super::accept_refused_mode(&f, 0o600).unwrap_err();
        assert!(
            matches!(err, super::Error::Promote { ref path, .. } if *path == f),
            "{err:?}"
        );
        assert!(super::accept_refused_mode(&tmp.path().join("gone"), 0o644).is_err());
    }

    #[test]
    fn a_file_turned_directory_is_exchanged_in_whole() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let (staging, rootfs) = (tmp.path().join("s"), tmp.path().join("r"));
        std::fs::create_dir_all(staging.join("p")).unwrap();
        std::fs::write(staging.join("p/c"), b"new").unwrap();
        std::fs::create_dir(&rootfs).unwrap();
        std::fs::write(rootfs.join("p"), b"old").unwrap();
        let staged = std::fs::metadata(staging.join("p")).unwrap().ino();

        promote(&staging, &rootfs, &["p"], &[]).unwrap();
        assert_eq!(std::fs::metadata(rootfs.join("p")).unwrap().ino(), staged);
        assert_eq!(std::fs::read(rootfs.join("p/c")).unwrap(), b"new");
        assert!(!staging.exists());
    }

    #[test]
    fn a_listed_directory_mode_never_lands_on_a_non_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let (staging, rootfs) = (tmp.path().join("s"), tmp.path().join("r"));
        std::fs::create_dir_all(staging.join("f")).unwrap();
        std::fs::create_dir(&rootfs).unwrap();
        std::fs::write(rootfs.join("f"), b"").unwrap();
        chmod(&rootfs.join("f"), 0o644);

        promote(&staging, &rootfs, &[], &[("/f", 0o755)]).unwrap();
        assert_eq!(mode_of(&rootfs.join("f")), 0o644);
    }

    #[test]
    fn a_listed_directory_already_at_its_mode_is_not_chmodded() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let (staging, rootfs) = (tmp.path().join("s"), tmp.path().join("r"));
        std::fs::create_dir_all(staging.join("d")).unwrap();
        std::fs::create_dir_all(rootfs.join("d")).unwrap();
        chmod(&rootfs.join("d"), 0o755);
        let ctime = |m: std::fs::Metadata| (m.ctime(), m.ctime_nsec());
        let before = ctime(std::fs::metadata(rootfs.join("d")).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(50));

        promote(&staging, &rootfs, &[], &[("/d", 0o755)]).unwrap();
        assert_eq!(ctime(std::fs::metadata(rootfs.join("d")).unwrap()), before);
    }

    #[test]
    fn a_rename_refused_for_permission_fails_at_the_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let (staging, rootfs) = (tmp.path().join("s"), tmp.path().join("r"));
        std::fs::create_dir_all(staging.join("ro")).unwrap();
        std::fs::write(staging.join("ro/f"), b"x").unwrap();
        std::fs::create_dir_all(rootfs.join("ro")).unwrap();
        let sealed = rootfs.join("ro");
        chmod(&sealed, 0o555);
        if std::fs::write(sealed.join("probe"), b"").is_ok() {
            eprintln!("skipping: running with DAC override, a 0555 dir does not seal");
            chmod(&sealed, 0o755);
            return;
        }

        let err = promote(&staging, &rootfs, &[], &[]);
        chmod(&sealed, 0o755);
        match err {
            Err(super::Error::Promote { path, source }) => {
                assert_eq!(path, sealed.join("f"));
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
            }
            other => panic!("{other:?}"),
        }
        assert!(!sealed.join(".pkg-install.f.tmp").exists());
    }

    #[test]
    fn confined_rel_confines_and_rejects_traversal() {
        use std::path::PathBuf;

        // Normal absolute manifest paths come back relative.
        assert_eq!(
            super::confined_rel("/usr/bin/foo"),
            Some(PathBuf::from("usr/bin/foo"))
        );
        assert_eq!(
            super::confined_rel("/usr/lib64"),
            Some(PathBuf::from("usr/lib64"))
        );
        // An interior `.` is normalized away by Path::components, so the
        // path is still confined and joins cleanly.
        assert_eq!(
            super::confined_rel("/usr/./bin"),
            Some(PathBuf::from("usr/bin"))
        );

        // Anything that would escape rootfs is rejected (-> no unlink).
        for bad in [
            "/../../etc/cron.d/x",
            "/usr/../../etc/passwd",
            "/./etc/passwd", // a leading CurDir survives and is rejected
            "/.",
            "/",
            "",
            "//", // strips to empty
        ] {
            assert_eq!(
                super::confined_rel(bad),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }

    fn synced_by(step: impl FnOnce()) -> Vec<std::path::PathBuf> {
        super::SYNCED.with(|s| s.borrow_mut().clear());
        step();
        super::SYNCED.with(|s| s.take())
    }

    #[test]
    fn a_promote_that_stayed_on_rootfs_syncs_rootfs_once() {
        let rootfs = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(rootfs.path().join("usr/bin")).unwrap();
        // A crossed dir on rootfs's own filesystem adds nothing.
        let crossed = [rootfs.path().join("usr/bin")].into();
        let synced = synced_by(|| super::sync_promoted(rootfs.path(), &crossed).unwrap());
        assert_eq!(synced, [rootfs.path()]);
    }

    #[test]
    fn each_other_filesystem_a_promote_crossed_into_is_synced_once() {
        // /proc stands in for the ESP: always mounted, never the tempdir's
        // filesystem, and syncfs on it succeeds.
        let rootfs = tempfile::tempdir().unwrap();
        let other = std::path::PathBuf::from("/proc");
        let crossed = [other.clone(), other.join("self")].into();
        let synced = synced_by(|| super::sync_promoted(rootfs.path(), &crossed).unwrap());
        assert_eq!(synced, [rootfs.path().to_path_buf(), other]);
    }

    #[test]
    fn online_installs_default_to_a_barrier_before_the_promote() {
        assert_eq!(crate::SyncPolicy::default(), crate::SyncPolicy::Barrier);
    }
}
