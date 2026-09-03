use std::collections::BTreeSet;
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

/// Transaction engine. Holds the live `pkg-state::State`, a borrowed
/// `RepoIndex`, a borrowed `PayloadStore`, and the rootfs / proc-dir
/// paths used by the pkg-gc scanner and (eventually) the triggers
/// runner.
///
/// Lifetime `'r` is the borrow of the repo index; `'s` is the borrow
/// of the payload store. The engine is meant to be opened, used for
/// one transaction, and dropped.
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
        let fetches = derive_fetches(self.manifests, &closure)?;
        let estimated_disk = sum_install_bytes(self.repo, &closure);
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

    /// Apply a plan with explicit override knobs. Install, remove,
    /// and upgrade are all wired up.
    ///
    /// Upgrades are folded into the install / remove machinery: the
    /// new side joins the install set (fetched + extracted via the
    /// store, txn.add at commit) and the old side joins the remove
    /// set (manifest snapshot pre-commit, txn.remove at commit,
    /// post-commit unlink walk). A pair whose two sides share a digest
    /// (see [`is_relabel`]) still travels that path, minus the bytes:
    /// no fetch was derived for it, so nothing extracts, and the
    /// unlink walk skips every file because the manifest committed a
    /// moment earlier still owns it. What lands is the new label. pkg-state's commit applies removes
    /// before adds, so the rename target is free by the time the
    /// new manifest moves into place even when single-installable
    /// upgrades reuse the same PackageId for both sides.
    ///
    /// 1. Re-run the GC scan against live state and reject if it
    ///    reports blockers, or record them as overridden under
    ///    `opts.force`. `plan.gc_checks` is the *reviewable preview*;
    ///    it is deliberately not the thing this step reads. The
    ///    canonical flow (all four mutating pkg-cli commands) puts an
    ///    interactive confirm prompt between `plan()` and here, an
    ///    unbounded human pause during which a process can start
    ///    mapping an outgoing library or a module can be loaded. Plan
    ///    previews; apply verifies.
    /// 2. Pre-flight removals + upgrade-olds: snapshot each
    ///    removed-package's manifest from the live state.
    /// 3. For each install `FetchSpec` (covers fresh installs and
    ///    upgrade-news), ask the store for a streaming `Read` and
    ///    drive `pkg_payload::PayloadReader` to extract onto the
    ///    rootfs.
    /// 4. Open a `pkg-state` `Transaction`, stage adds + removes
    ///    (both sides for upgrades), commit.
    /// 5. Walk the snapshotted removed manifests, deepest-path
    ///    first, and unlink files / try `rmdir` on directories.
    ///    Skip paths now owned by a still-installed package -- the
    ///    upgrade-new bytes are owned by the new manifest after
    ///    commit, so this is what keeps an upgrade from wiping
    ///    its own shipped files.
    /// 6. Triggers and needs-restart are wired; `TxResult` carries
    ///    install + remove ids (upgrade-new ends up under
    ///    `installed`, upgrade-old under `removed`),
    ///    `triggers_run`, `needs_restart`, `needs_reboot`, and --
    ///    when `opts.force` bypassed pre-flight blockers --
    ///    `overridden_blockers`.
    pub fn apply_with(&mut self, plan: Plan, opts: ApplyOptions) -> Result<TxResult, Error> {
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
            let id = state_id_for(&self.state, sel)
                .ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
            let manifest = self
                .state
                .get(&id)
                .cloned()
                .ok_or_else(|| Error::ManifestMissing(sel.clone()))?;
            to_remove.push((id, manifest));
        }

        // Stage every payload extract into a per-rootfs scratch tree
        // FIRST, then promote to rootfs after every extract has been
        // hashed and accepted. The CLAUDE.md invariant ("payload bytes
        // land in a staging area; the metadata commit only fires once
        // every file in the closure is hashed and accepted") is now
        // honored across the whole closure: a hash mismatch on payload
        // N leaves payloads 1..N-1 inside the scratch tree (which we
        // wipe on error) rather than visible on rootfs. The scratch
        // tree lives directly under rootfs so the per-file renames in
        // the promote step are guaranteed same-filesystem -- and
        // therefore POSIX-atomic per file.
        //
        // Cross-closure atomicity (the multi-rename torn window
        // between the first and last promote rename) is still
        // best-effort: a crash mid-promote can leave rootfs partially
        // updated. That's the same multi-rename problem pkg-state and
        // pkg-tar carry; resolving it needs OS-specific tricks
        // (overlayfs / btrfs subvolume swap) that don't belong here.
        let staging = self.rootfs.join(".pkg-install-staging");
        let _staging_guard = StagingGuard::arm(&staging);
        // Wipe any leftover from a previously-crashed apply: pre-fix
        // there might be partial state from a failed extract that
        // shipped real files onto rootfs; we cannot recover those, but
        // we can at least start clean.
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging).map_err(|source| Error::Staging {
            path: staging.clone(),
            source,
        })?;

        for fetch in &plan.fetches {
            let manifest = full_manifest(self.manifests, &fetch.selected)?;
            let reader = self
                .store
                .open(&fetch.data_sha256)
                .map_err(|source| Error::Store {
                    sha256: fetch.data_sha256.clone(),
                    source,
                })?;
            let mut payload = pkg_payload::open(reader, &manifest);
            payload
                .extract_to(&staging)
                .map_err(|source| Error::Payload {
                    selected: fetch.selected.clone(),
                    source,
                })?;
        }

        // All payloads extracted and hashed against their manifests.
        // Promote staged files into rootfs.
        promote_staging_to_rootfs(&staging, &self.rootfs)?;
        // Successful promote: disarm the guard so we don't wipe the
        // (now-empty) staging dir during normal return -- the dir is
        // gone anyway because the walk removed it.
        _staging_guard.disarm();

        maybe_crash_at("after-extract-before-commit");

        let state_root = self.state.root().to_path_buf();
        let mut txn = self
            .state
            .begin_transaction()
            .map_err(|e| Error::state(&state_root, e))?;

        let mut removed = Vec::with_capacity(to_remove.len());
        for (id, _) in &to_remove {
            txn.remove(id).map_err(|e| Error::state(&state_root, e))?;
            removed.push(id.clone());
        }

        let mut installed =
            Vec::with_capacity(plan.closure.install.len() + plan.closure.upgrade.len());
        for sel in plan
            .closure
            .install
            .iter()
            .chain(plan.closure.upgrade.iter().map(|(_, new)| new))
        {
            let manifest = full_manifest(self.manifests, sel)?;
            installed.push(pkg_state::PackageId::from_manifest(&manifest));
            txn.add(manifest.into_owned())
                .map_err(|e| Error::state(&state_root, e))?;
        }

        // needs_restart is the pre-commit /proc/<pid>/maps scan: which
        // running processes have files mapped that this transaction
        // touched (added or removed)? pkg-gc walks the staged adds +
        // removes off the live transaction, so this must run before
        // commit consumes it.
        let needs_restart =
            pkg_gc::Scanner::new(self.rootfs.clone(), self.proc_dir.clone())
                .needs_restart(&txn);

        txn.commit().map_err(|e| Error::state(&state_root, e))?;

        maybe_crash_at("after-commit-before-unlink");

        for (_, manifest) in &to_remove {
            self.unlink_files_for(manifest);
        }

        maybe_crash_at("after-unlink-before-triggers");

        let triggers_run = if opts.skip_triggers {
            Vec::new()
        } else {
            self.dispatch_triggers(&to_remove, &installed)
        };

        Ok(TxResult {
            installed,
            removed,
            triggers_run,
            needs_restart,
            needs_reboot,
            overridden_blockers,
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
        let mut changed_paths: Vec<PathBuf> = Vec::new();
        for (_, manifest) in removed {
            for fe in &manifest.files {
                changed_paths.push(PathBuf::from(fe.path()));
            }
        }
        for id in installed_ids {
            let Some(manifest) = self.state.get(id) else {
                continue;
            };
            for fe in &manifest.files {
                changed_paths.push(PathBuf::from(fe.path()));
            }
        }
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
        // run_with_changes, not run: the parameterized rules take an argument
        // derived from the matched paths, and the `run` shorthand passes none,
        // so they fire zero times. That silently cost every install its vendor
        // preset enablement (systemctl-preset), icon and info caches
        // (gtk-update-icon-cache, install-info) and SELinux module installs
        // (semodule). We already have the exact path set here.
        runner.run_with_changes(&affected, &changed_paths)
    }

    /// Walk `manifest.files` deepest-first and unlink each path on
    /// the rootfs. Skip paths that another installed package owns
    /// after the commit (install-vs-remove collisions, or shared
    /// directories like `/usr/bin`). Errors are swallowed -- we are
    /// post-commit, the package is gone from the state, and a
    /// failed unlink leaves an orphan file but does not break the
    /// transaction's invariants.
    fn unlink_files_for(&self, manifest: &Manifest) {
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
            let abs = match safe_rootfs_join(&self.rootfs, fe.path()) {
                Some(abs) => abs,
                None => continue,
            };
            match fe {
                FileEntry::Regular(_) | FileEntry::Symlink(_) => {
                    let _ = std::fs::remove_file(&abs);
                }
                FileEntry::Directory(_) => {
                    let _ = std::fs::remove_dir(&abs);
                }
            }
        }
    }

    fn scan_remove_blockers(&self, closure: &Closure) -> RemovalScan {
        // The candidate set is everything leaving installed/ in this
        // transaction: explicit removes plus the old side of every
        // upgrade. Pre-fix, upgrade-old was excluded entirely -- so a
        // running process pinned to a library that was about to be
        // replaced went un-flagged, and the --force machinery (the
        // entire reason GC integration exists in the install path) was
        // unreachable for the upgrade case.
        let remove_candidates: BTreeSet<pkg_state::PackageId> = closure
            .remove
            .iter()
            .filter_map(|sel| state_id_for(&self.state, sel))
            .collect();
        let upgrade_old_candidates: BTreeSet<pkg_state::PackageId> = closure
            .upgrade
            .iter()
            .filter(|(old, new)| !is_relabel(old, new))
            .filter_map(|(old, _)| state_id_for(&self.state, old))
            .collect();

        let mut all_candidates = remove_candidates.clone();
        all_candidates.extend(upgrade_old_candidates.iter().cloned());

        if all_candidates.is_empty() {
            return RemovalScan::default();
        }

        let scanner = pkg_gc::Scanner::new(self.rootfs.clone(), self.proc_dir.clone());
        let raw = scanner.check_removable_set(&self.state, &all_candidates);

        // The POST-STATE: what is present once this transaction lands, i.e.
        // everything installed that is not being removed, plus everything
        // coming in. pkg-gc scans the state as it is NOW, so a package whose
        // job another package has taken over looks like a package being taken
        // away. Closing the documented post-state gap: a blocker whose subject
        // the post-state still supplies is not a blocker.
        //
        // The live shape: util-linux 2.42.2-8 dropped its lib subpkg and
        // libblkid.so.1 moved to a split-out util-linux-lib shipping the very
        // same /usr/lib/libblkid.so.1. Removing util-linux/lib looked like it
        // broke util-linux/bin and yanked a mapped file, whether the
        // replacement arrived in this transaction or was already installed.
        let incoming: Vec<&pkg_format::Manifest> = closure
            .install
            .iter()
            .chain(closure.upgrade.iter().map(|(_, new)| new))
            .filter_map(|sel| {
                self.repo
                    .exact(sel)
                    .or_else(|| self.repo.by_digest(&sel.id, &sel.digest))
            })
            .collect();
        let retained = self
            .state
            .list()
            .filter(|(id, _)| !all_candidates.contains(id))
            .map(|(_, m)| m);
        let post_state: Vec<&pkg_format::Manifest> =
            incoming.into_iter().chain(retained).collect();
        let post_provides: BTreeSet<&pkg_format::Capability> = post_state
            .iter()
            .flat_map(|m| m.deps.provides.keys())
            .collect();
        let post_paths: BTreeSet<&str> = post_state
            .iter()
            .flat_map(|m| m.files.iter().map(|f| f.path()))
            .collect();
        let still_supplied = |reason: &pkg_gc::RemoveBlocker| match reason {
            pkg_gc::RemoveBlocker::InstalledBinaryNeeds { soname, .. } => {
                post_provides.contains(&pkg_format::Capability::soname(soname.clone()))
            }
            pkg_gc::RemoveBlocker::RunningProcessHolds { mapped_path, .. } => mapped_path
                .to_str()
                .is_some_and(|p| post_paths.contains(p)),
            // A loaded module whose .ko the post-state still owns at the same
            // path is being overwritten, not taken away -- see the
            // `needs_reboot` note below. One whose path is gone (a kernel
            // *version* bump moves /usr/lib/modules/<ver>/) really is a
            // removal under a running kernel, and stands.
            pkg_gc::RemoveBlocker::KernelModuleHolds { path, .. } => {
                path.to_str().is_some_and(|p| post_paths.contains(p))
            }
            // An unavailable scan is not evidence of anything.
            pkg_gc::RemoveBlocker::ScanUnavailable { .. } => false,
        };

        // Upgrade-old candidates drop two of the three blocker kinds, because
        // an upgrade REPLACES the files rather than taking them away:
        //
        // - `InstalledBinaryNeeds`: those soname references are almost always
        //   still satisfied by the new-side manifest (in-place upgrade
        //   preserves sonames). A real soname-breaking upgrade should produce
        //   a blocker via a different mechanism (cf. the post-state-model TODO
        //   on the spec).
        // - `RunningProcessHolds`: the process keeps the inode it already
        //   mapped, and the path is rename-replaced rather than unlinked
        //   (`unlink_files_for` skips paths the new manifest now owns), so
        //   nothing is pulled out from under it -- it just runs stale code
        //   until restarted. That is a needs-restart, which `apply_with`
        //   already reports on `TxResult.needs_restart`, and is what
        //   docs/design/install.md specifies: "The same scan answers
        //   needs-restart after upgrade". Keeping it a blocker made every
        //   upgrade of an in-use package refuse -- glibc/lib is mapped by
        //   every process on the system, and pkg cannot even replace itself --
        //   which trains operators to pass --force habitually and so bypass
        //   the removal blockers that are the point of the mechanism.
        //
        // `KernelModuleHolds` is not on that list, because a loaded module is
        // NOT fixed by a userspace restart -- but it is not automatically a
        // removal either. It is decided by path, in `still_supplied` above:
        // linux-kernel-stable 7.1.5-4 -> 7.1.5-5 ships kvm-intel.ko at the
        // same /usr/lib/modules/7.1.5-stable/... path, so the file is
        // overwritten while the module goes on executing from memory. Nothing
        // is pulled out from under the running kernel; it just runs the old
        // code until reboot, which is `needs_reboot` -- the module-level
        // analogue of `needs_restart`. Blocking it made every kernel rebuild
        // refuse while its sibling linux-kernel-stable/boot, the very image
        // those modules belong to, was replaced in the same transaction
        // unblocked.
        let mut scan = RemovalScan::default();
        for (package, reason) in raw {
            let replaced_not_removed = upgrade_old_candidates.contains(&package)
                && matches!(
                    reason,
                    pkg_gc::RemoveBlocker::InstalledBinaryNeeds { .. }
                        | pkg_gc::RemoveBlocker::RunningProcessHolds { .. }
                );
            // ... and any candidate whose subject the post-state still
            // supplies: the thing the blocker protects has not gone away,
            // it has changed owner.
            if replaced_not_removed || still_supplied(&reason) {
                if let pkg_gc::RemoveBlocker::KernelModuleHolds { module, path } = reason {
                    scan.needs_reboot.push(NeedsReboot { module, path });
                }
                continue;
            }
            scan.blockers.push(RemoveBlocker { package, reason });
        }
        scan
    }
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

fn state_view_from(state: &State) -> StateView {
    let manifests = state.list().map(|(_, m)| m.clone());
    StateView::from_manifests(manifests)
}

/// Walk the closure and emit one `FetchSpec` per Selected that needs
/// bytes (installs and the new side of upgrades). Removals don't fetch.
///
/// Errors with `Error::ManifestMissing(sel)` if the resolver picked a
/// Selected that has no corresponding manifest in `repo`. Pre-fix this
/// was a silent `None` skip, so `Plan.fetches` could under-report what
/// a dry-run would actually need to fetch -- apply_with's own
/// repo_manifest call still surfaced the same condition, so apply
/// caught it, but plan-only callers (dry-run, audit) saw "no bytes
/// needed" when the truth was "this package cannot be fetched at all."
/// Two stories for one condition. Now plan and apply agree.
/// An upgrade pair whose two sides are the same bytes under different labels.
///
/// The resolver emits one when a pin moved a package to an N-V-R whose payload
/// reproduced byte-for-byte -- routine for a small `data` subpkg. There is
/// nothing to fetch, nothing to extract and nothing to unlink; the whole
/// transaction is rewriting the manifest in installed state so the label the
/// resolver chose is the label later resolutions read back. Treating it as an
/// ordinary upgrade would re-download and re-extract a full payload (glibc,
/// gcc) to change two lines of TOML, and would put the old side through the
/// GC blocker scan as though its files were going away.
pub(crate) fn is_relabel(old: &Selected, new: &Selected) -> bool {
    old.digest == new.digest
}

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
/// missing from the index gets. The digest re-check is the guard against a
/// source that answers with the wrong artifact: `Selected` identifies a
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
        return Err(Error::ManifestMissing(selected.clone()));
    }
    Ok(m)
}

pub(crate) fn sum_install_bytes(repo: &RepoIndex, closure: &Closure) -> u64 {
    let mut total: u64 = 0;
    for sel in &closure.install {
        if let Some(m) = repo_manifest(repo, sel) {
            total = total.saturating_add(m.payload.size);
        }
    }
    for (old, new) in &closure.upgrade {
        if is_relabel(old, new) {
            continue;
        }
        if let Some(m) = repo_manifest(repo, new) {
            total = total.saturating_add(m.payload.size);
        }
    }
    total
}

fn repo_manifest<'a>(repo: &'a RepoIndex, selected: &Selected) -> Option<&'a pkg_format::Manifest> {
    repo.by_digest(&selected.id, &selected.digest)
}

fn state_id_for(state: &State, sel: &Selected) -> Option<pkg_state::PackageId> {
    state
        .list()
        .find(|(_, m)| {
            m.package.name == sel.id.name
                && m.package.subpkg == sel.id.subpkg
                && m.payload.sha256 == sel.digest
        })
        .map(|(id, _)| id.clone())
}

fn canonical_sha256_hex(manifest: &pkg_format::Manifest) -> String {
    use sha2::Digest;
    let bytes = pkg_format::canonical_bytes(manifest);
    let digest = sha2::Sha256::digest(&bytes);
    hex::encode(digest)
}

/// RAII guard that wipes the staging directory on Drop unless
/// `disarm` is called first. Used during `apply_with` so that any
/// early return from the extract or promote phases leaves rootfs in
/// its pre-apply shape and not littered with half-extracted files.
struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn arm(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Join a manifest entry path onto `rootfs`, rejecting any path that
/// would not stay confined under it. Manifest paths are absolute; after
/// stripping leading slashes every component must be `Normal` -- a `..`
/// (`ParentDir`), a `.` (`CurDir`), a residual `RootDir`, or an empty
/// path returns `None`. This mirrors pkg-payload's `manifest_to_relative`
/// traversal rejection so the unlink walk cannot dereference an
/// out-of-rootfs path independently of the extract path that produced it.
fn safe_rootfs_join(rootfs: &Path, manifest_path: &str) -> Option<PathBuf> {
    let rel = Path::new(manifest_path.trim_start_matches('/'));
    let mut any = false;
    for c in rel.components() {
        match c {
            Component::Normal(_) => any = true,
            _ => return None,
        }
    }
    any.then(|| rootfs.join(rel))
}

/// Walk `staging` top-down, recreate any missing parent directories
/// on `rootfs`, and rename every file/symlink from staging onto its
/// final rootfs path. Directories in staging are mirrored as
/// `create_dir` + mode-copy on rootfs when missing; an existing
/// rootfs directory is left untouched so co-owned shared dirs
/// (`/usr/bin`, `/usr/lib`) don't bounce on every install.
///
/// `rename(2)` is POSIX-atomic per file when source and destination
/// share a filesystem. Staging lives under rootfs, which makes that
/// true for every path on the rootfs filesystem -- but not for one on
/// a mount *below* rootfs, and a real image has those: the ESP on
/// `/boot`. Such a path takes `promote_across_devices`, which keeps
/// the per-file atomicity by copying into the destination directory
/// and renaming there. Cross-file atomicity is not promised either
/// way -- a crash partway through the walk leaves rootfs with the
/// prefix of files already promoted; the remaining staging is cleaned
/// up by the next apply_with (which wipes the staging dir up front).
fn promote_staging_to_rootfs(staging: &Path, rootfs: &Path) -> Result<(), Error> {
    promote_dir(staging, rootfs, staging)?;
    // The walk removes every staging directory after draining it; a
    // final remove_dir on the now-empty root catches the top.
    let _ = std::fs::remove_dir(staging);
    return Ok(());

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
        let got = std::fs::metadata(path)
            .map_err(at(path))?
            .permissions()
            .mode()
            & 0o7777;
        if got & !mode != 0 {
            return Err(Error::Promote {
                path: path.to_path_buf(),
                source: std::io::Error::other(format!(
                    "filesystem refuses mode {mode:04o} and reports the wider {got:04o}"
                )),
            });
        }
        Ok(())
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
        let (dir, name) = match (dst.parent(), dst.file_name()) {
            (Some(d), Some(n)) => (d, n),
            _ => {
                return Err(Error::Promote {
                    path: dst.to_path_buf(),
                    source: std::io::Error::other("no parent directory to promote into"),
                });
            }
        };
        let tmp = dir.join(format!(".pkg-install.{}.tmp", name.to_string_lossy()));
        let _ = std::fs::remove_file(&tmp);

        if ft.is_symlink() {
            let target = std::fs::read_link(src).map_err(at(src))?;
            std::os::unix::fs::symlink(&target, &tmp).map_err(at(&tmp))?;
        } else {
            let mode = std::fs::symlink_metadata(src)
                .map_err(at(src))?
                .permissions()
                .mode();
            let mut from = std::fs::File::open(src).map_err(at(src))?;
            let mut to = std::fs::File::create(&tmp).map_err(at(&tmp))?;
            let copied = std::io::copy(&mut from, &mut to)
                .and_then(|_| to.sync_all())
                .map_err(at(&tmp));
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

    fn promote_dir(staging_root: &Path, rootfs_root: &Path, current: &Path) -> Result<(), Error> {
        use std::os::unix::fs::PermissionsExt;
        // Collect entries up front so the directory iterator doesn't
        // race against our own remove_dir at the end.
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current)
            .and_then(|d| d.collect::<std::io::Result<Vec<_>>>())
            .map_err(at(current))?;
        // Sort for deterministic promote order: parents-before-
        // children is already enforced by the recursion shape, so we
        // only need a stable order within a single dir.
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let staging_path = entry.path();
            let rel = staging_path
                .strip_prefix(staging_root)
                .map_err(|_| Error::Promote {
                    path: staging_path.clone(),
                    source: std::io::Error::other("entry escaped staging root"),
                })?;
            let rootfs_path = rootfs_root.join(rel);
            let ft = entry.file_type().map_err(at(&staging_path))?;
            if ft.is_dir() {
                if !rootfs_path.exists() {
                    std::fs::create_dir(&rootfs_path).map_err(at(&rootfs_path))?;
                    let mode = entry
                        .metadata()
                        .map_err(at(&staging_path))?
                        .permissions()
                        .mode();
                    apply_mode(&rootfs_path, mode)?;
                }
                promote_dir(staging_root, rootfs_root, &staging_path)?;
                // Drained: remove the staging dir so the final cleanup
                // doesn't have to walk again.
                let _ = std::fs::remove_dir(&staging_path);
            } else {
                // File or symlink: atomic rename. Auto-replaces if a
                // file is already at the dest path (upgrade case).
                if let Some(parent) = rootfs_path.parent() {
                    if !parent.exists() {
                        std::fs::create_dir_all(parent).map_err(at(parent))?;
                    }
                }
                match std::fs::rename(&staging_path, &rootfs_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                        promote_across_devices(&staging_path, &rootfs_path, &ft)?;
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

// Test-only fail-point hook. With PKG_INSTALL_CRASH_AT == `point`,
// writes a "ready" marker (path from PKG_INSTALL_CRASH_READY) and
// parks indefinitely; the parent process sends SIGKILL to simulate a
// crash. With neither env var set, this is a single env::var call --
// nanoseconds -- and a no-op. Same shape as pkg-state's hook so the
// crash-recovery harness reads the same way.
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
    fn safe_rootfs_join_confines_and_rejects_traversal() {
        use std::path::{Path, PathBuf};
        let root = Path::new("/var/lib/pkg/rootfs");

        // Normal absolute manifest paths re-root under rootfs.
        assert_eq!(
            super::safe_rootfs_join(root, "/usr/bin/foo"),
            Some(PathBuf::from("/var/lib/pkg/rootfs/usr/bin/foo"))
        );
        assert_eq!(
            super::safe_rootfs_join(root, "/usr/lib64"),
            Some(PathBuf::from("/var/lib/pkg/rootfs/usr/lib64"))
        );
        // An interior `.` is normalized away by Path::components, so the
        // path is still confined and joins cleanly.
        assert_eq!(
            super::safe_rootfs_join(root, "/usr/./bin"),
            Some(PathBuf::from("/var/lib/pkg/rootfs/usr/bin"))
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
                super::safe_rootfs_join(root, bad),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }
}
