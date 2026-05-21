# FIXME

Issues found during code review. Not yet triaged into per-component STATUS or
issues tracking; this is a holding area.

## Priority by blast radius

Ordering principle: a bug's priority = (how silently it fails) x (how broadly
it propagates) x (how unrecoverable the result is). Security and data-loss
weigh heavier than reproducibility or diagnostic accuracy. Each line links to
the full entry below.

### P0 -- catastrophic, silent, broad

1. ~~**pkg-state: Transaction Drop deletes txn_dir on commit-error.**~~ Fixed:
   `self.finished = true` is now set immediately after plan.toml is durable,
   so any subsequent error leaves the txn_dir intact for recovery to roll
   back from. Regression test:
   `pkg-state/tests/edge_cases.rs::commit_error_mid_rename_preserves_backups_for_recovery`.
2. ~~**pkg-tuf: JSON duplicate-key attack on role maps.**~~ Fixed:
   `unique_btreemap` / `unique_btreemap_opt` deserialize helpers reject
   duplicate keys on every role-body BTreeMap field (Root.keys,
   Root.roles, Targets.targets, TargetFile.hashes, MetaFile.hashes,
   Snapshot.meta, Timestamp.meta). Regression tests:
   `pkg-tuf/tests/duplicate_keys.rs` (7 attack vectors + 1 negative).
3. ~~**pkg-tuf: verify_target passes when target.hashes is empty.**~~ Fixed:
   `verify_target` now returns `Error::TargetHashesEmpty` up front when
   the hashes map is empty. The previous test that pinned the
   accept-empty behavior was inverted into a regression test.
   Tests: `pkg-tuf/tests/target.rs::empty_hashes_map_is_rejected` and
   `empty_hashes_rejected_before_length_check`.
4. ~~**pkg-sign: PrivateKey::to_bytes strips Zeroize protection.**~~ Fixed:
   `to_bytes` now returns `Zeroizing<[u8; 32]>` so the protection
   survives the API boundary. Callers who need a raw array must deref
   explicitly (`*priv_key.to_bytes()`), making the opt-out visible at
   the call site. Added `as_bytes(&self) -> &[u8; 32]` for symmetry
   with PublicKey/Signature. Updated the three known callers (pkg-sign
   sign_verify test, pkg-cli e2e tests). Regression test:
   `pkg-sign/tests/sign_verify.rs::private_key_to_bytes_returns_zeroizing_wrapper`.
5. ~~**pkg-install: payload extraction writes to rootfs directly.**~~ Fixed:
   `apply_with` now stages every payload extract under
   `<rootfs>/.pkg-install-staging` (same-FS by construction, so the
   per-file rename in the promote step is POSIX-atomic) and promotes
   onto rootfs only after every payload has been hashed and accepted.
   A hash mismatch mid-closure wipes the staging dir via a
   StagingGuard RAII drop and rootfs stays clean. Regression test:
   `pkg-install/tests/install_apply.rs::closure_with_one_bad_payload_leaves_rootfs_clean`.

### P1 -- high, security/safety-relevant, silent

6. ~~**pkg-tar: read_bundle has no size/count/zstd-ratio limits.**~~ Fixed:
   new `ReadOptions` struct + `read_bundle_with` API caps per-entry
   size (`MAX_ENTRY_BYTES` = 8 GiB), total declared bytes
   (`MAX_TOTAL_BYTES` = 64 GiB), entry count (`MAX_ENTRIES` =
   1 048 576), and zstd window log (`MAX_ZSTD_WINDOW_LOG` = 27).
   Pre-flight checks fire before any entry body is read, so a
   hostile header claiming 1 TiB cannot OOM the receiver. Constants
   are `pub` and module-doc-described so CLI tooling
   (`pkg-cli bundle --help`) can surface the active limits without
   re-declaring the numbers. Regression tests:
   `pkg-tar/tests/read.rs::entry_larger_than_max_entry_bytes_is_rejected`,
   `total_declared_bytes_exceeding_cap_is_rejected`,
   `entry_count_exceeding_cap_is_rejected`,
   `default_cap_constants_are_advertised_for_cli_surfacing`.
7. ~~**pkg-install: upgrade-old side gets no GC checks.**~~ Fixed:
   `scan_remove_blockers` now includes `closure.upgrade.iter().map(|(old, _)| old)`
   in the candidate set. For upgrade-old candidates, `InstalledBinaryNeeds`
   blockers are dropped (the new-side manifest almost always provides the
   same soname so the binary's DT_NEEDED stays satisfied -- the
   "post-state model" simplification). `RunningProcessHolds` and
   `KernelModuleHolds` still surface and the operator must `--force`.
   Regression test:
   `pkg-install/tests/install_apply.rs::upgrade_blocks_strict_when_old_lib_held_by_running_process`.
   The pre-existing `upgrade_surfaces_needs_restart_for_pinned_processes`
   was updated to `apply_with(force: true)` -- pre-fix it inadvertently
   pinned the buggy "silent upgrade" behavior.
8. ~~**pkg-gc: /proc/<pid>/maps "(deleted)" suffix invisible.**~~ Fixed:
   `parse_line` now strips a trailing `" (deleted)"` from each
   mapped-path before returning it, so both `process_blocker` and
   `needs_restart_for_paths` match the canonical upgrade-pinned-
   process case against clean manifest paths. Regression tests:
   `pkg-gc/tests/proc_maps.rs::deleted_suffix_is_stripped_from_mapped_paths`,
   `pkg-gc/tests/check_removable.rs::refuses_when_running_process_holds_a_deleted_inode`,
   `pkg-gc/tests/needs_restart.rs::flags_pid_holding_deleted_inode_of_updated_path`.
9. ~~**compose-fhs: GC pre-flight bypassed for online installs.**~~ Fixed:
   `pkg-install` gained `Engine::plan_from_closure` (the closure-side
   constructor with the same GC scan as `Engine::plan`); compose-fhs's
   `finalize` now routes through it when `target_root == "/"`. Buildroot
   composition (`target_root != "/"`) keeps using the no-GC
   `Plan::from_closure` -- a buildroot has no live `/proc` to scan and
   no installed-state to check against. Regression test:
   `pkg-install/tests/install_apply.rs::plan_from_closure_runs_gc_scan`.
10. ~~**pkg-tuf: SPEC_VERSION never validated.**~~ Fixed: every
    `Role::check_type` impl now also calls `check_spec_version`, which
    compares the role's `spec_version` to the build's `SPEC_VERSION`
    constant. `Signed::parse` already invoked `check_type` for the
    type-discriminator, so the spec version is enforced at the
    earliest possible point with no caller changes. The pre-existing
    `Error::UnsupportedSpecVersion(String)` variant finally has a call
    site. Regression test:
    `pkg-tuf/tests/duplicate_keys.rs::unsupported_spec_version_is_rejected_at_parse`.
11. ~~**pkg-tuf: canonical-JSON key order depends on a serde_json cargo
    feature.**~~ Fixed: `write_value`'s Object arm now sorts keys
    explicitly at encode time instead of relying on
    `serde_json::Map`'s underlying type. The encoding is robust against
    any future workspace dep that flips `serde_json/preserve_order` on
    (which would have silently turned `Map` into `IndexMap`). Module
    doc updated to describe the new contract. Regression tests:
    `pkg-tuf/tests/canonical_json.rs::key_order_does_not_depend_on_input_iteration_order`,
    `nested_objects_also_sort_their_keys`.
12. ~~**pkg-payload: outer SHA-256 authenticates only a prefix.**~~ Fixed:
    after the zstd decoder finishes, the reader drains any remaining
    bytes through `OuterHasher` so trailing bytes feed into both the
    count and the digest. `OuterHasher`'s existing overflow signal
    (which can fire at either the iteration or drain stage depending on
    BufReader fill alignment) is translated to `OuterSizeMismatch` at
    one place. A producer or attacker emitting
    `zstd(tar) || trailer` now fails verification regardless of
    whether they match the declared size. Regression test:
    `pkg-payload/tests/tampering.rs::trailing_bytes_past_zstd_frame_are_rejected`.
    Per the design discussion, this is the "whole-file integrity"
    semantic; an appendable-trailer use case would need a separate
    field with its own integrity check, not silent acceptance.
13. ~~**pkg-sign: generate() leaks raw key bytes on the stack.**~~ Fixed:
    the local seed buffer is now `Zeroizing<[u8; 32]>` from the start,
    and the wrapper is *moved* intact into the `PrivateKey` struct
    field rather than passed by value through
    `PrivateKey::from_bytes` (which would have deref'd through an
    unprotected `[u8; 32]` temporary). The seed never exists outside
    a Zeroizing wrapper for the lifetime of `generate()`. Regression
    test:
    `pkg-sign/tests/sign_verify.rs::generate_returns_consistent_keypair_without_unprotected_seed_copy`
    pins the functional contract; the protection itself is verified
    by code review (stack contents aren't observable from safe Rust).

### P2 -- medium, correctness / reproducibility

14. ~~**pkg-tar: write_bundle accepts uppercase hex.**~~ Fixed:
    `decode_payload_sha256` now tightens the per-byte predicate from
    `is_ascii_hexdigit()` to "ascii digit or lowercase a-f". The
    bundle's two representations of the same hash (lowercase
    `blob_path` and verbatim manifest hex) now agree byte-for-byte.
    Regression test:
    `pkg-tar/tests/write.rs::uppercase_hex_payload_sha256_rejected`.
15. ~~**pkg-tar: extract_to_repo atomicity claim is false.**~~ Fixed
    by relaxing the doc to honestly describe the two regimes
    (pre-commit failure is rolled back via Drop; mid-commit failure
    is best-effort and surfaces a typed error with the rename
    target and committed count) and adding the
    `Error::ExtractCommitFailed { target, committed_count, source }`
    variant so operators know exactly how far the commit got. The
    underlying multi-rename torn window is shared with pkg-state's
    commit and pkg-install's promote step; solving it across files
    requires OS-specific mechanisms (overlayfs / btrfs subvolume
    swap) that don't belong in a bundle extractor. Regression test:
    `pkg-tar/src/read.rs::cleanup_guard_tests::commit_all_mid_failure_surfaces_extract_commit_failed_with_count`.
16. ~~**pkg-tar: write_bundle silently includes orphan blobs.**~~ Fixed:
    `validate_closure` now tracks which blob keys are referenced by
    some manifest in the closure and refuses any `data_blobs` entry
    that isn't in that set. New `Error::OrphanBlob { sha256_hex }`
    variant. The orphan check fires before the existing hash check,
    so a loosely-constructed closure that ships extras gets a
    structural error rather than a downstream "smuggled into a
    self-verifying bundle" outcome. Regression test:
    `pkg-tar/tests/write.rs::orphan_blob_in_data_blobs_rejected`.
17. ~~**pkg-payload: manifest CurDir vs normalized tar path mismatch.**~~ Fixed:
    `manifest_to_relative` now rebuilds the canonical form from
    `Path::components` and rejects any input that differs (mid-path
    `./`, `//`, leading `./`, trailing `/`, etc.) with
    `Error::InvalidManifestPath`. `Path::components` silently
    swallows mid-path `.` segments, so a direct `Component::CurDir`
    arm match wouldn't have caught the case the FIXME described;
    the rebuild-and-compare pattern catches all non-canonical
    forms structurally. The reader runs the same check upfront
    before opening the zstd decoder so manifests with bad paths
    fail fast. Regression tests:
    `pkg-payload/tests/path_safety.rs::curdir_segment_in_manifest_rejected`,
    `curdir_segment_rejected_on_reader_upfront`.
18. ~~**pkg-payload: extract_regular fails on stale tmp; symlink/hardlink
    silently overwrites.**~~ Fixed: extract_symlink and extract_hardlink
    no longer pre-unlink the staging tmp; all three extract paths now
    use `create_new`-equivalent semantics and translate
    `ErrorKind::AlreadyExists` into the new
    `Error::StalePayloadTmp { path }` so operators see a unified,
    actionable error instead of a generic Io wrap or silent overwrite.
    The variant's docstring spells out the recovery path
    (list `*.pkg-payload-tmp.*` in dest, decide, retry). Regression
    tests:
    `pkg-payload/tests/round_trip.rs::stale_tmp_blocks_regular_extract_with_typed_error`,
    `stale_tmp_blocks_symlink_extract_with_typed_error`.
19. ~~**pkg-resolve: state-first-fit vs repo-highest asymmetry.**~~ Fixed:
    `satisfy_pkg_id` and `satisfy_virtual` now pick the highest
    matching state version via `vercmp`, mirroring the policy
    `pick_candidate` uses on repo-side candidates. Two runs with
    the same goals + the same final state but different
    state-insert orderings now produce byte-identical closures.
    Regression test:
    `pkg-resolve/tests/multi_installable.rs::dep_satisfaction_from_state_picks_highest_regardless_of_insert_order`.
20. ~~**autobuilder-license: per_file HashMap contradicts determinism
    invariant.**~~ Fixed: `LicenseReport.per_file` is now
    `BTreeMap<PathBuf, SpdxExpression>` instead of `HashMap`. The
    earlier `BTreeMap -> .into_iter().collect()` shim is gone; the
    field IS the BTreeMap end to end. autobuilder-core's
    `license_install` test fixture updated to match (two
    `HashMap::new()` -> `BTreeMap::new()` swaps, the rest of the
    module's internal remap type stays as HashMap because it's not
    a downstream-visible container). Regression test:
    `autobuilder-license/tests/detect.rs::per_file_iteration_order_is_byte_stable`.

### P3 -- localized, diagnostic, or narrow scope

21. ~~**compose-fhs: hardcoded /proc poisons buildroot output.** Composition~~
    ~~output carries unrelated host-process needs-restart noise.~~ (FIXED:
    extracted `proc_dir_for(target_root)` helper. Online installs get
    /proc; non-online get `target_root/.compose-fhs-no-proc-scan-sentinel`
    which is never created. pkg-gc's NotFound short-circuit (already
    covered by its own tests) turns that into zero scan entries
    without enlarging pkg-install or pkg-gc public APIs. Three unit
    tests in src/lib.rs pin the choice and the on-disk absence.)
22. ~~**triggers-core: depmod watch glob is too shallow.**~~ Fixed:
    `/usr/lib/modules/*` -> `/usr/lib/modules/**` in `default.rs`.
    Single `*` doesn't cross `/`, so the old pattern only matched
    the version-dir layer and never the actual module files at
    depth >= 2. Regression test:
    `triggers-core/tests/affected.rs::kernel_module_install_selects_depmod`.
23. ~~**catalog: duplicate tuf_root_path with mismatched sha silently
    collapses.** Misconfigured catalog validates cleanly.~~ (FIXED:
    replaced the chain+collect-into-BTreeMap with an explicit loop
    consulting BTreeMap::insert's return value. New
    `Error::DuplicateTrustRootPath { path, sha_a, sha_b }`. Same-path
    identical-sha accepted as legitimate dedup. Two regression tests in
    tests/trust.rs cover both paths.)
24. ~~**pkg-install: fetch_for silently drops missing-repo-manifest entries.**
    Dry-run under-reports vs apply errors; story split.~~ (FIXED:
    fetch_for/derive_fetches now Result-returning; build_plan,
    plan_from_closure, Plan::from_closure cascade. ManifestMissing fires
    at plan time, matching what apply_with already surfaced. compose-fhs
    updated to `?` on both online and buildroot branches. Regression
    test rewrote the old "silently_skipped" test as a positive
    ManifestMissing assertion.)
25. ~~**pkg-build: plan.sysroot is dropped on the floor.**~~ Fixed:
    `phase_spec` now takes a `sysroot: Option<PathBuf>` parameter
    and `run` passes `plan.sysroot.clone()` through. The
    `BuildPlan.sysroot` field is no longer dead code. Regression
    tests:
    `pkg-build/src/run.rs::tests::phase_spec_threads_plan_sysroot_into_sandbox_spec`
    and `phase_spec_none_sysroot_means_no_sysroot`.
26. ~~**pkg-resolve: Hold for non-installed id is a silent no-op.** Operator~~
    ~~intent unmet, no error.~~ (FIXED: new
    `ResolutionError::HoldOnNonInstalled(PackageId)` variant.
    apply_goals checks `installed_versions(id).is_empty()` before
    inserting into the holds set. Option (a) chosen -- matches the
    spec's "pins every installed instance" wording and the existing
    Remove-of-non-installed precedent. Two regression tests in
    tests/goals.rs.)
27. ~~**autobuilder-patch: reverse-apply failure during rollback silently
    swallowed.** Tree may be in undefined state after a documented
    "fully restored" rollback.~~ (FIXED: new
    `Error::RollbackIncomplete { original, rollback_failures }` variant.
    apply_stage collects every reverse-apply failure into the Vec and
    surfaces them with the original failure boxed inside. Regression
    test in tests/rollback_incomplete.rs installs a shim `patch` on
    PATH that refuses --reverse, asserts the new variant fires.)
28. ~~**autobuilder-deps: find_cycle returns non-cyclic chain.** Cycle error
    fires correctly but the diagnostic chain is wrong / misleading.~~
    (FIXED: find_cycle now derives a reverse-adjacency (deps_of) inside
    the function and walks dependency edges instead of dependent
    edges. Every remaining node has indegree > 0, so dep-walks can't
    dead-end inside `remaining` and must revisit within |remaining|
    hops. Regression test pins the "leaf consumer alphabetically
    earlier than the cycle" layout that previously returned chain
    "a".)
29. ~~**catalog: MixedRegistryShape error variant has no call site.** Either
    dead code or a documented validation that doesn't exist.~~ (FIXED:
    removed the dead variant in catalog/src/error.rs. The implied
    cross-check (catalog.toml shape vs registry.toml shape) requires
    reading the registry tree, which the crate's "no I/O beyond root"
    invariant forbids; the validation belongs to autobuilder-deps. Doc
    sketch in docs/components/catalog.md and CLAUDE.md test categories
    still mention it -- flagged for maintainer cleanup as shared/spec
    edits.)

### Notes on triage

- **P0 should not ship to MVP-as-released.** Each one violates a guarantee
  the crate's CLAUDE.md actively makes; each is silent; each undermines
  trust in the rest of the system.
- **P1 should be addressed before the trust chain is exercised end-to-end.**
  Several P1s are signature-surface issues that only matter once pkg-tuf
  consumers run against real metadata; once they do, undetected breakage is
  the worst outcome.
- **P2 is implementation correctness.** None block MVP shipping, but each
  one is a "this used to work" regression waiting to happen.
- **P3 is mostly diagnostic accuracy and dead doc-API.** Fix at leisure;
  none affect runtime correctness.

The P0/P1 set clusters on three architectural seams: the metadata atomicity
boundary (pkg-state Drop, pkg-install staging), the trust chain (pkg-sign
zeroize, pkg-tuf duplicate-key + empty hashes + spec_version + canonical
ordering, pkg-payload outer hash), and the safety scanner (pkg-gc deleted,
compose-fhs GC bypass, pkg-install upgrade-old). Fixing them is a matter of
landing one targeted PR per seam.

## Enhancements

### ~~dispatch-web: target_id cells should link to a target detail view~~ (DONE)

- **Files:** `dispatch-web/src/designer.rs` (ProposalView, BlockView,
  AttemptView), `dispatch-web/static/bundle.js` (renderProposalsTable,
  renderBlocksTable, renderAttemptsTable).
- **Today:** `run_id` cells in the attempts table link to `#/builds/<run_id>`;
  `target_id` cells across proposals / blocks / attempts render as sha-styled
  text with the full ULID in a `title` tooltip but no navigation.
- **Gap:** there's no per-target detail view in dispatch-web. An operator
  inspecting "what is target 01KRYVV...?" has to `journal_query` by hand.
- **Resolution:** delivered in three commits (backend + tests; SPA view +
  clickable IDs; cross-target navigation polish):
  - `GET /local/designer/targets/{id}` returns a `TargetDetailView`
    projection (target row + parent closure + every attempt + open
    blocks + pending proposal + decision history) in one HTTP call;
    six unit tests cover the projection paths.
  - New `#/designer/targets/<id>` SPA route + `viewDesignerTarget` /
    `renderTargetDetail` / `targetHref` / `targetCellLink` helpers.
    Every target_id cell across the designer tables, the
    targets-by-closure expandable section, AND the activity feed (both
    the ID column and the entity NVR label) navigates to the detail
    page. The long-standing "Target ULID has no detail page yet" code
    comment in bundle.js's activity-feed builder is gone.
  - AttemptView gains `parent_id: Option<String>`; the attempts table
    grows a `parent` column rendering a "↑ <short>" chip whose onclick
    scrolls to and flashes the parent row via `data-attempt-id`. The
    target detail meta dl recognises the conventional
    `<...>/recipes/<reg>/recipes/<name>/` path shape and surfaces
    `recipe_path` with a "(<reg>/<name>)" follow-link into the
    existing `#/registries/<reg>/recipes/<name>` view.
- **Severity:** UX gap, not a bug. Worth doing once an operator has
  navigated past a couple of pending proposals / open blocks by hand and
  wished for a "show me this target" shortcut.

## Bugs

### ~~triggers-core: depmod watch glob is too shallow~~ (FIXED)

Resolved by changing the depmod rule's watch from
`/usr/lib/modules/*` to `/usr/lib/modules/**` in
`triggers-core/src/default.rs`. Single `*` doesn't cross `/`
(per the matcher in `glob.rs`); the old pattern only matched
the version-dir layer at depth 1 and never the actual module
files at depth >= 2. depmod -a silently never ran on real
module installs. Regression test:
`triggers-core/tests/affected.rs::kernel_module_install_selects_depmod`.

### ~~dispatcher: job timestamps (started_at / finished_at / duration_s) are never written~~ (FIXED)

- **Files:** `dispatcher/src/state_sqlite.rs` (`update_job_state`),
  `dispatcher/src/executor.rs` (`update_job_state` call site),
  `dispatcher/src/scheduler_local.rs` (initial Job construction at
  lines 128-130 and 223-225).
- **Today:** `Job.started_at`, `Job.finished_at`, `Job.duration_s` are
  defined in the wire shape (`autobuilder-api/src/types.rs:173-178`,
  all `Option`, `skip_serializing_if = Option::is_none`) and the
  matching columns exist in the SQLite schema (`state_sqlite.rs:78-80`).
  Jobs are inserted with all three set to `None` and the only post-
  insert mutator is `update_job_state`, which writes the `state`
  column and nothing else. The wire fields therefore never appear on
  any job, fresh or historical, in either `/api/v1/jobs` (the list
  endpoint) or `/api/v1/jobs/{id}` (the detail endpoint).
  Verified against a running dispatcher with succeeded jobs: every
  payload is `{id, run_id, recipe, layer, state, artifacts}` -- no
  timestamp keys.
- **Downstream effect:** dispatch-web's #/builds list duration column,
  the job-detail "started / finished / duration" meta rows, and any
  other consumer that wants per-job timing all render `--`
  permanently. `Run.started_at` *is* populated, so wall-clock per
  invocation is recoverable from `/api/v1/runs`, but per-job timing is
  unavailable.
- **Fix:** went with the `update_job_state` extension. The fn now
  branches on the target state: Running stamps `started_at =
  COALESCE(started_at, now)` so a re-entry can't overwrite the
  original; Succeeded/Failed/Cancelled/Skipped stamp `finished_at =
  now` and `duration_s = strftime('%s', now) - strftime('%s',
  started_at)` (NULL if started_at is NULL, covering the
  aborted-pending->skipped path). Pending is unchanged. Same
  wall-clock sample feeds both finished_at and duration_s in one
  call. SQL is additive; no schema or wire change. Four regression
  tests in tests/state_sqlite.rs cover the four interesting paths
  (running stamp, terminal stamp+duration, re-entry COALESCE,
  skipped-from-pending NULL duration).
- **Severity:** bug -- the wire shape advertises these fields as
  optional, so a consumer can't distinguish "dispatcher hasn't
  populated it yet" from "in-flight, not started yet". Every consumer
  silently degrades to `--`.

### ~~pkg-tar: write_bundle accepts uppercase hex in manifest payload.sha256~~ (FIXED)

Resolved by tightening the per-byte predicate in
`decode_payload_sha256` from `is_ascii_hexdigit()` to "ASCII digit
or lowercase a..f". The bundle's two representations of the same
hash (lowercase `data/<sha>/<sha>/<sha>` blob_path and the manifest
hex preserved verbatim via `pkg_format::canonical_bytes`) now
agree byte-for-byte. Caught locally in pkg-tar; a broader
"pkg-format manifests are lowercase-hex by invariant" enforcement
would belong upstream in pkg-format and is left as a separate
follow-up if it ever becomes a multi-crate concern. Regression
test: `pkg-tar/tests/write.rs::uppercase_hex_payload_sha256_rejected`.

### ~~pkg-tar: write_bundle silently includes orphan blobs~~ (FIXED)

Resolved by adding an orphan-blob check inside `validate_closure`:
the first pass collects the set of blob keys referenced by some
manifest's `payload.sha256`, and the second pass refuses any
`data_blobs` entry not in that set. New
`Error::OrphanBlob { sha256_hex }` variant. Structural ("blob
doesn't belong here") check runs before content ("blob doesn't
hash to its key") check so a loosely-constructed closure gets the
more fundamental error first. The writer's contract is now: a
bundle contains exactly the blobs referenced by its manifests --
no smuggling channel through over-included data_blobs entries.
Regression test:
`pkg-tar/tests/write.rs::orphan_blob_in_data_blobs_rejected`.

### ~~pkg-tar: read_bundle has no size, count, or zstd-ratio limits~~ (FIXED)

Resolved by introducing `ReadOptions` (per-entry, total, entry-count,
zstd-window-log caps) and a new `read_bundle_with(reader, &options)`
API. `read_bundle(reader)` now delegates through it with
`ReadOptions::default()`.

Defaults sized for real bundles (whole-distro snapshots inclusive)
without exposing receivers to the obvious DoS shapes:

- `MAX_ENTRY_BYTES` = 8 GiB (any plausible single blob; kernel-rpms
  are ~100 MiB, LLVM toolchains ~2 GiB, leaves 4x headroom).
- `MAX_TOTAL_BYTES` = 64 GiB (whole-distro snapshot scale; current
  full distros sit under 32 GiB).
- `MAX_ENTRIES` = 1 048 576 (typical closure is ~3 entries/package;
  a 5 000-package distro is ~15 000 entries; 1M is ~70x headroom).
- `MAX_ZSTD_WINDOW_LOG` = 27 (matches zstd `--long=27`, the
  largest standard tooling produces).

All four constants are `pub` and module-doc-described so CLI tools
(e.g. `pkg-cli bundle extract --help`) can surface the active
limits in their usage output without restating the numbers.
Pre-flight checks fire before any entry body is read, so a header
claiming 1 TiB cannot OOM the receiver. Belt-and-suspenders post-
read check catches malformed archives where actual bytes exceed
the declared header size. Regression tests:
`pkg-tar/tests/read.rs::entry_larger_than_max_entry_bytes_is_rejected`,
`total_declared_bytes_exceeding_cap_is_rejected`,
`entry_count_exceeding_cap_is_rejected`,
`default_caps_pass_a_good_bundle_unchanged`,
`default_cap_constants_are_advertised_for_cli_surfacing`.

### ~~pkg-tar: extract_to_repo is not atomic across mid-commit failures~~ (FIXED)

Resolved as option (b) -- the doc is now honest about the two
regimes:

  - pre-commit (write_all to one of the tmps fails): the
    CleanupGuard's Drop unlinks every staged tmp and dest retains
    only files that were already there before the call. This is
    the "all-or-nothing" regime the original doc claimed for
    everything.
  - mid-commit (every tmp wrote, but rename N of M failed): the
    first N-1 renames are in dest with no rollback path
    (rename(2) is one-way, no backup recorded). The remaining
    tmps are unlinked by the guard, but the committed finals
    stay. Surfaces as the new
    `Error::ExtractCommitFailed { target, committed_count, source }`
    so the operator knows exactly how far the commit got and
    what's in dest.

Solving the multi-rename torn window across files would need
OS-specific mechanisms (overlayfs / btrfs subvolume swap) that
don't belong in a bundle extractor; pkg-state's commit and
pkg-install's promote step carry the same limitation. The
honest doc + typed error is the right contract surface here.
Regression test:
`pkg-tar/src/read.rs::cleanup_guard_tests::commit_all_mid_failure_surfaces_extract_commit_failed_with_count`.

### ~~pkg-payload: manifest CurDir components vs normalized tar paths mismatch~~ (FIXED)

Resolved by making `manifest_to_relative` validate that the input
is already in canonical form: it rebuilds the path from
`Path::components()` (Normal segments joined by '/') and rejects
any input that differs as `Error::InvalidManifestPath`. This
catches `/foo/./bar`, `/foo//bar`, leading `./`, trailing `/`,
and any other normalize-equivalent input -- structurally, in one
place. The earlier attempt to match `Component::CurDir` directly
wouldn't have caught the FIXME case because `Path::components`
silently swallows mid-path `.` segments before the iterator
yields anything; the rebuild-and-compare pattern is the
language-level workaround.

The reader runs the same validation upfront before opening the
OuterHasher or zstd decoder, so manifests with non-canonical
paths fail fast with the right error type rather than surfacing
as a downstream `MissingTarEntry` / `ExtraTarEntry` confusion.

The "no silent reconciliation" mandate in pkg-payload's CLAUDE.md
is the rationale -- two byte-distinct representations of the
same install location are an ambiguity the writer should refuse.

Regression tests:
`pkg-payload/tests/path_safety.rs::curdir_segment_in_manifest_rejected`
covers the writer path;
`curdir_segment_rejected_on_reader_upfront` covers the reader.

### ~~pkg-payload: outer-payload SHA-256 authenticates only a prefix~~ (FIXED)

Resolved by draining bytes past the zstd frame end through
`OuterHasher` after `decoder.finish()`. The trailer now feeds the
count + digest; `OuterSizeMismatch` surfaces any trailing bytes.

The implementation also had to translate `OuterHasher`'s
"refused-to-count-past-max" io::Error signal -- which can fire at
either the iteration phase (when BufReader pre-fills past the
frame end) or the drain phase (when the iteration consumed
exactly the frame) -- into the typed `OuterSizeMismatch` at one
post-stage check, so callers see a real semantic error rather
than a generic `Io` wrap.

Design discussion at the time landed on "whole-file integrity"
semantics: `payload.sha256` and `payload.size` cover the entire
wire payload, full stop. If urlinux later wants appendable
trailer space (signed attestations, supply-chain metadata),
that needs a separate field with its own integrity check rather
than silent prefix-hashing under a misleading name.

Regression test:
`pkg-payload/tests/tampering.rs::trailing_bytes_past_zstd_frame_are_rejected`.

### ~~pkg-payload: extract_regular fails on leftover tmp; symlink/hardlink silently overwrites~~ (FIXED)

Resolved by unifying all three extract paths on
`create_new`-equivalent semantics. `extract_symlink` and
`extract_hardlink` no longer call
`let _ = std::fs::remove_file(&tmp);` before their respective
link operations; if the tmp already exists, `symlink(2)` /
`link(2)` returns `EEXIST` and a small `translate_stale_tmp`
helper maps the io::Error into the new typed
`Error::StalePayloadTmp { path }`. The same helper wraps
`extract_regular`'s `create_new(true)` open as well, so all
three paths produce the same actionable error type for the same
underlying condition.

`Error::StalePayloadTmp`'s docstring states the recovery path:
list `*.pkg-payload-tmp.*` under `dest`, decide whether to keep
or unlink them, and retry. Sweeping stale tmps automatically at
the start of `extract_to` was considered but left to a follow-up
-- the operator-visible refusal is the safer default and matches
the "no silent reconciliation" mandate in the crate's CLAUDE.md.

Regression tests:
`pkg-payload/tests/round_trip.rs::stale_tmp_blocks_regular_extract_with_typed_error`,
`stale_tmp_blocks_symlink_extract_with_typed_error`.

### ~~pkg-sign: PrivateKey::to_bytes strips Zeroize protection~~ (FIXED)

Resolved by changing the return type to `Zeroizing<[u8; 32]>`.
Callers who write to disk (`std::fs::write(&path, priv_key.to_bytes().as_slice())`)
keep the protection until the very last point the bytes exist in
memory; callers who need a raw array must deref explicitly
(`*priv_key.to_bytes()`), opting out at the call site rather than
having the API strip protection silently. Added `as_bytes(&self) ->
&[u8; 32]` for symmetry with PublicKey / Signature, so callers who
just want to peek don't need to consume. Three known call sites
updated (pkg-sign sign_verify test, pkg-cli e2e tests). Regression
tests: `pkg-sign/tests/sign_verify.rs::private_key_to_bytes_returns_zeroizing_wrapper`
anchors the return type by name so any future revert breaks at
compile time; `private_key_as_bytes_borrows_without_consuming`
covers the new accessor.

### ~~autobuilder-patch: reverse-apply failure during rollback is silently swallowed~~ (FIXED)

- **File:** `autobuilder-patch/src/apply.rs`, fn `apply_stage` (line 22).
- **Issue:** On a patch-N failure, the rollback loop does
  `let _ = run_patch(back, source_tree, true);` for each previously
  applied patch. The CLAUDE.md acknowledges this failure mode exists
  ("patches that add then delete files in a way `patch -R` can't undo")
  but the code emits no signal when reverse-apply itself fails. The
  caller sees the original `Err(PatchFailed)` and assumes the tree was
  restored, per the documented invariant ("fully succeeds or leaves the
  tree as it was on entry"). In practice, the tree may be in any state
  between "fully applied N-1 patches" and "fully restored," with no way
  to tell.
- **Fix:** added `Error::RollbackIncomplete { original: Box<Error>,
  rollback_failures: Vec<Error> }`. apply_stage collects every
  reverse-apply error and surfaces them all together with the original
  failure boxed inside. When every rollback step succeeds, behavior is
  unchanged (return the original PatchFailed directly). Only downstream
  consumer is autobuilder-core's `#[from] autobuilder_patch::Error`
  which transparently wraps -- no exhaustive-match call sites needed
  updating. Regression test in tests/rollback_incomplete.rs is an
  isolated test binary (like spawn_error.rs) that installs a shim
  `patch` on PATH refusing --reverse, asserts the new variant fires
  with the original and rollback_failures both populated.
- **Severity:** bug -- silently violates a documented invariant that
  downstream automation depends on.

### ~~autobuilder-license: per_file HashMap contradicts the determinism invariant~~ (FIXED)

Resolved by changing `LicenseReport.per_file` from
`HashMap<PathBuf, SpdxExpression>` to
`BTreeMap<PathBuf, SpdxExpression>`. The internal build had
always been a BTreeMap; only the final collect-into-HashMap was
losing determinism. The field IS the BTreeMap end to end now.

autobuilder-core's `license_install` test fixture was the only
downstream consumer affected (two `HashMap::new()` calls
constructing fixture reports); both swapped to `BTreeMap::new()`.
The crate's internal remap type
(`HashMap<PathBuf, String>`, a different domain) stays as HashMap
because it isn't a downstream-visible container.

Regression test:
`autobuilder-license/tests/detect.rs::per_file_iteration_order_is_byte_stable`
detects a tree, asserts two `detect()` calls produce identical
key-iteration order, and asserts that order is lexicographic
(the BTreeMap contract).

### ~~autobuilder-deps: find_cycle can return a non-cyclic chain in the Cycle error~~ (FIXED)

- **File:** `autobuilder-deps/src/registry.rs`, fn `find_cycle` (lines
  488-516).
- **Issue:** `find_cycle` starts at the smallest remaining node and follows
  `adj[cur]` (dependents-of-cur). A node may be in `remaining` (indegree > 0,
  it depends on something) while having an empty `adj[cur]` (no one depends
  on it). Traversal from such a "leaf consumer" hits None on the first hop
  and returns the chain as just `[A]`. The `Error::Cycle { chain }` fires
  correctly (the frontier is empty so a cycle exists somewhere), but the
  chain string reported to the operator is `A` -- not a cycle.
- **Fix:** (a) chosen. Derive `deps_of` (reverse of adj) inside
  find_cycle and walk that. Every remaining node has indegree > 0, so
  dependency-walks cannot dead-end inside `remaining` and must revisit a
  node within |remaining| hops. Single function-local mutation; no API
  change. Regression test in tests/order.rs covers the leaf-consumer
  layout that previously misreported.
- **Severity:** bug (in diagnostic accuracy, not cycle detection itself).
  An operator debugging a registry sees `Cycle: "A"` and can't act on it.

### ~~compose-fhs: hardcoded /proc poisons buildroot composition output with host state~~ (FIXED)

- **File:** `compose-fhs/src/lib.rs`, fn `finalize` (line 186).
- **Issue:** `proc_dir` is hardcoded to `/proc` regardless of whether
  `target_root` is `/` or a buildroot tmpdir. pkg-install's
  `apply_with` runs `pkg_gc::Scanner::new(rootfs, proc_dir).needs_restart(&txn)`
  against this `/proc`. The scan intersects manifest paths (which look
  like `/usr/bin/foo` even for buildroots) with mapped paths from the
  host's running processes -- routinely overlapping. Buildroots
  consequently emit `needs_restart` entries for unrelated host processes,
  contaminating `CompositionOutput.triggers` and any caller that
  surfaces it. (Note: post-investigation, CompositionOutput.triggers
  comes from tx.triggers_run, not tx.needs_restart, and skip_triggers
  is true for non-online -- so the immediate observable damage is
  zero. The contamination is realized in the TxResult that finalize
  discards. Still structurally wrong, still worth fixing.)
- **Fix:** chose the "sentinel path" variant. Extracted
  `proc_dir_for(target_root) -> PathBuf` helper. Online installs
  (target_root == "/") get /proc; non-online get
  `target_root/.compose-fhs-no-proc-scan-sentinel` which is never
  created. pkg-gc tolerates NotFound on proc_dir
  (proc_maps::scan returns Ok(empty); proc_modules::loaded is
  .unwrap_or_default()), so the scan short-circuits to zero entries
  without enlarging pkg-install or pkg-gc public APIs. Tied to
  target_root so it's deterministic and scoped. Three unit tests in
  the cfg(test) module of compose-fhs/src/lib.rs pin the choice and
  verify the sentinel is absent on disk.
- **Severity:** bug -- buildroot composition output describes host state.

### ~~compose-fhs: GC pre-flight check is silently bypassed for online installs~~ (FIXED)

Resolved by adding `Engine::plan_from_closure` to pkg-install -- the
closure-side constructor that runs the same pre-flight GC scan as
`Engine::plan` -- and routing `compose-fhs::finalize` through it
when `is_online()`. Buildroot composition still uses the original
`Plan::from_closure` (no GC) because there is no live `/proc` to
scan against a buildroot tmpdir. The other compose-* backends
(slice, OCI, disk-image) likewise stay on the no-GC path: they
materialize closures into staged trees that no running process is
referencing. Regression test:
`pkg-install/tests/install_apply.rs::plan_from_closure_runs_gc_scan`
pins the GC-on-closure-side behavior directly; a compose-fhs
integration test against a controlled /proc waits on the
companion proc-dir-control fix (FIXME P3 #21).

### ~~pkg-gc: /proc/<pid>/maps "(deleted)" suffix breaks the exact case GC exists to catch~~ (FIXED)

Resolved by stripping a trailing `" (deleted)"` from each mapped
path inside `parse_line` before constructing the PathBuf. Both
`check_removable`'s `process_blocker` and
`needs_restart_for_paths` now match the upgrade-pinned-process
case against clean manifest paths and surface the right blocker.
The fix is a single suffix strip; the optional "track deleted as
a separate field on ProcEntry" refinement is deferred -- no
in-tree consumer cares about deleted-vs-live for blocker
classification today. Regression tests:
`pkg-gc/tests/proc_maps.rs::deleted_suffix_is_stripped_from_mapped_paths`,
`pkg-gc/tests/check_removable.rs::refuses_when_running_process_holds_a_deleted_inode`,
`pkg-gc/tests/needs_restart.rs::flags_pid_holding_deleted_inode_of_updated_path`.

### ~~pkg-build: plan.sysroot is silently dropped on the floor~~ (FIXED)

Resolved by adding a `sysroot: Option<PathBuf>` parameter to
`phase_spec` and passing `plan.sysroot.clone()` through from
`run`. The hardcoded `sysroot: None` is gone; the documented
threading from `BuildPlan.sysroot` to `SandboxSpec.sysroot` now
actually happens. Two regression tests cover both shapes (Some
threads through, None stays None):
`pkg-build/src/run.rs::tests::phase_spec_threads_plan_sysroot_into_sandbox_spec`
and `phase_spec_none_sysroot_means_no_sysroot`.

### ~~pkg-install: payload extraction writes to rootfs directly~~ (FIXED)

Resolved by staging every payload extract under
`<rootfs>/.pkg-install-staging` and promoting onto rootfs only after
every payload has been hashed and accepted. The staging dir lives
under rootfs so the per-file rename in the promote step is guaranteed
same-filesystem (POSIX-atomic). A new `StagingGuard` RAII type wipes
the staging dir on any early return from apply_with -- a hash mismatch
mid-closure now leaves rootfs untouched. A new
`promote_staging_to_rootfs` helper walks the staging tree top-down,
recreates missing parent dirs with the staged mode, and renames each
file/symlink into place; existing rootfs dirs are left alone so
co-owned shared paths (`/usr/bin`, `/usr/lib`) aren't bounced per
install. Cross-closure atomicity (the multi-rename torn window across
promote calls within one closure) is still best-effort; resolving
that needs overlayfs / btrfs subvolume swap that doesn't belong in
this crate. Regression test:
`pkg-install/tests/install_apply.rs::closure_with_one_bad_payload_leaves_rootfs_clean`
sets up a two-manifest closure where the second payload has a
tampered outer hash, applies, and asserts both manifests' files are
absent from rootfs after the failure.

### ~~pkg-install: upgrade-old side gets no GC checks~~ (FIXED)

Resolved by including `closure.upgrade.iter().map(|(old, _)| old)`
in the candidate set passed to `pkg_gc::Scanner::check_removable_set`.
For upgrade-old candidates only, `InstalledBinaryNeeds` blockers are
filtered out: in-place upgrades preserve the soname surface, so a
binary that DT_NEEDED the old library will still find a satisfying
soname on the new-side. `RunningProcessHolds` and `KernelModuleHolds`
remain hard blockers -- a process pinning the old inode keeps
running the old code, a loaded kernel module is still operating
against the old image; the operator must `--force` to acknowledge.
The full "scan new-side manifests at plan time to detect real
soname breaks" refinement is left for the post-state model.
Regression test:
`pkg-install/tests/install_apply.rs::upgrade_blocks_strict_when_old_lib_held_by_running_process`.
The existing `upgrade_surfaces_needs_restart_for_pinned_processes`
was migrated to `apply_with(force: true)` -- pre-fix it
inadvertently pinned the buggy "silent upgrade" behavior.

### ~~pkg-install: fetch_for silently drops fetches for missing repo manifests~~ (FIXED)

- **File:** `pkg-install/src/engine.rs`, fn `fetch_for` (returns `Option`
  consumed by `derive_fetches`, which silently skips `None`).
- **Issue:** If the resolver picks a Selected that has no corresponding
  manifest in `repo` (race with repo refresh, or a stale Plan reused
  against a new repo index), `fetch_for` returns `None` and
  `derive_fetches` quietly omits the entry. `Plan.fetches` is short by
  one. `apply_with`'s own `repo_manifest` call (line 165-166) DOES error
  with `ManifestMissing` -- so apply catches it -- but a caller
  inspecting the Plan without applying (the documented dry-run use case)
  sees "no bytes needed for this package" when actually "this package is
  un-fetchable." Two different stories for the same condition.
- **Fix:** went with making `derive_fetches` return Result. Cascades to
  `Engine::build_plan` / `Engine::plan_from_closure` / `Plan::from_closure`,
  all of which now return `Result<Plan, Error>`. compose-fhs's
  finalize() routes `?` on both online and buildroot branches. Plan and
  apply now tell the same story for the same condition. Regression
  test in tests/plan_from_closure.rs replaces the old
  "silently_skipped" assertion with a positive ManifestMissing pin.
- **Severity:** bug -- silent under-reporting in the dry-run path.

### ~~pkg-state: Transaction Drop deletes txn_dir on commit-error~~ (FIXED)

Resolved by setting `self.finished = true` immediately after plan.toml is
durable, so any subsequent error in `commit` leaves the txn_dir intact for
`State::open`'s `recover_orphan_txns` to roll back from `backup/`. Pre-plan
errors do not reach that point, so the trivial "added staged, never
committed" path still cleans up via Drop. Regression test:
`pkg-state/tests/edge_cases.rs::commit_error_mid_rename_preserves_backups_for_recovery`.

### ~~pkg-resolve: state-picks-first-fit, repo-picks-highest -- non-deterministic closures~~ (FIXED)

Resolved by replacing the `for ... if ... return` first-fit
walks in `satisfy_pkg_id` and `satisfy_virtual` with
`.filter(...).max_by(|a, b| vercmp(...))`. Both state and repo
sides now pick the highest matching version, mirroring what
`pick_candidate` did on the repo side. Two callers with the same
goals and same final state but different state-insert orderings
now produce byte-identical closures. The "prefer highest
already-satisfying installed over a fresh repo install" sub-rule
is implicitly preserved: the state-side selection still runs
before falling through to `pick_candidate`. Regression test:
`pkg-resolve/tests/multi_installable.rs::dep_satisfaction_from_state_picks_highest_regardless_of_insert_order`
builds two StateView orderings of the same set + a dependent
package and asserts the produced closures compare equal.

### ~~pkg-resolve: Hold for non-installed id is a silent no-op~~ (FIXED)

- **File:** `pkg-resolve/src/resolver.rs`, fn `apply_goals` /
  `install_goal`.
- **Issue:** `Goal::Hold(id)` for an id not present in state is accepted
  without error. The hold takes effect only when the id is installed
  (`install_goal` line 187: `holds.contains(&spec.id) && !installed.is_empty()`).
  So holding a not-yet-installed package fails to prevent a subsequent
  `Install` of any version. Two reasonable semantics: (a) reject Hold on a
  non-installed id, or (b) interpret Hold as "this id cannot be installed."
  Currently the resolver does neither -- silent no-op.
- **Fix:** option (a) chosen. Added
  `ResolutionError::HoldOnNonInstalled(PackageId)`. apply_goals checks
  `installed_versions(id).is_empty()` before inserting into the holds
  set; if empty, fail fast before any other goal handler runs. Matches
  the spec's "pins every installed instance" wording (the goal is
  meaningless when there's nothing to pin) and the existing
  Remove-of-non-installed precedent in remove_goal. Note: apt/dnf
  actually do (b) -- "mark hold" on uninstalled names blacklists future
  installs -- but extending Hold that way would require a spec update
  and a separate decision on how Hold interacts with transitive
  dependency resolution; out of scope for a P3 fix. Two regression
  tests in tests/goals.rs cover both forms of the bug (Hold+Install
  and standalone Hold).
- **Severity:** bug -- silent disagreement between operator intent and
  resolver behavior.

### ~~catalog: MixedRegistryShape error variant has no call site~~ (FIXED)

- **Files:** `catalog/src/error.rs` (variant at line 74-75),
  `catalog/src/raw.rs` (no raise site).
- **Issue:** The `Error::MixedRegistryShape(RegistryName)` variant claims
  the catalog rejects "mixed local and federated entries" in a registry. No
  code in `convert` (or anywhere else) tests this. The schema gives each
  `RawRecipeRegistry` / `RawImageRegistry` exactly one `shape` field, so a
  "mixed entries" check has no obvious structural home in the current schema
  either. The variant is dead.
- **Fix:** (a) chosen. The design rule docs/design/catalog.md describes
  ("shape in catalog.toml must match the registry's own registry.toml
  shape") cannot be enforced here because the catalog crate is
  architecturally forbidden from reading the registry tree -- its
  "no I/O beyond root" invariant defers that to autobuilder-deps. Deleted
  the variant. Doc reference in docs/components/catalog.md (Error enum +
  load() docstring) and catalog/CLAUDE.md test-categories list still say
  "mixed-shape"; both are shared/spec edits flagged for a maintainer
  cleanup pass.
- **Severity:** bug -- the CLAUDE.md acceptance criterion is "every
  documented error mode reachable from at least one test"; this variant
  fails that. Either the documentation lies or the validation is missing.

### ~~catalog: duplicate tuf_root_path with mismatched sha silently collapses~~ (FIXED)

- **File:** `catalog/src/lib.rs`, fn `load` (lines 76-92).
- **Issue:** `trust_root_shas` is built by collecting a `chain` of two
  iterators into a `BTreeMap<String, String>`. For any duplicate path (same
  `tuf_root_path` declared in two different stage/release repos), the
  `BTreeMap::collect` silently keeps the *last* (path, sha) pair, dropping
  any others. If the duplicate declarations have *different* `tuf_root_sha256`
  values, the catalog loads cleanly; the on-disk file is checked against one
  of the two shas, the other is silently ignored. A misaligned trust root
  goes unnoticed.
- **Fix:** replaced the .collect()-into-BTreeMap with an explicit loop that
  consults `BTreeMap::insert`'s return value. Same-path identical-sha is
  accepted as legitimate dedup (two repos sharing one trust anchor).
  Same-path different-sha returns the new
  `Error::DuplicateTrustRootPath { path, sha_a, sha_b }` naming both
  conflicting shas. Regression coverage in tests/trust.rs for both the
  reject and the accept paths.
- **Severity:** bug -- validates a catalog that the schema implicitly
  forbids; downstream consumers receive only one trust root for what may be
  two intended different ones.

### ~~pkg-tuf: SPEC_VERSION is never validated~~ (FIXED)

Resolved by adding a `check_spec_version` helper in `role.rs` that
compares the role's `spec_version` to the build's `SPEC_VERSION`
constant. Every `Role::check_type` impl now calls it after the
existing type-discriminator check, so `Signed::parse` (which
already invoked `check_type`) catches mismatched spec versions at
the earliest possible point. The pre-existing
`Error::UnsupportedSpecVersion(String)` variant finally has a
call site. Regression test:
`pkg-tuf/tests/duplicate_keys.rs::unsupported_spec_version_is_rejected_at_parse`.
The `timestamp_signature_failure_stops_the_chain` chain test was
re-targeted to corrupt a byte in the signatures section rather
than in the spec_version literal -- the test name asserts a
signature-layer failure, not a parse-layer one, so the corruption
now lands where the assertion expects.

### ~~pkg-tuf: verify_target passes when target.hashes is empty~~ (FIXED)

Resolved by adding `Error::TargetHashesEmpty` and rejecting empty
`hashes` up front inside `verify_target`, before the length check.
Length alone is not enough to defeat blob substitution at the final
metadata-to-bytes boundary; the previous-test rationale ("forward
compatibility with future length-only TargetFile shapes") is moved
out of this API entirely: a length-only primitive must be a separate
function with a separate name. Inverted the previous
`empty_hashes_map_passes_when_length_matches` test into
`empty_hashes_map_is_rejected`, plus a second case for
`empty_hashes_rejected_before_length_check`.

### ~~pkg-tuf: JSON duplicate-key attack on role maps~~ (FIXED)

Resolved by adding `unique_btreemap` and `unique_btreemap_opt` custom
deserializers in `pkg-tuf/src/de.rs`. Applied via `#[serde(deserialize_with
= ...)]` to every role-body BTreeMap field: `Root.keys`, `Root.roles`,
`Targets.targets`, `TargetFile.hashes`, `MetaFile.hashes` (the
`Option<BTreeMap>` variant), `Snapshot.meta`, `Timestamp.meta`. The
visitor walks the JSON map via `MapAccess` and refuses to insert a key
twice, surfacing a `"duplicate key: <name>"` message through the
existing `Error::Json` channel. Regression tests:
`pkg-tuf/tests/duplicate_keys.rs` (7 attack vectors + 1 negative test
ensuring the canonical no-duplicate shape still parses).

### ~~pkg-tuf: canonical-JSON key order depends on a serde_json cargo feature~~ (FIXED)

Resolved by sorting keys explicitly inside `write_value`'s Object
arm at encode time. The encoder no longer relies on
`serde_json::Map`'s underlying type being `BTreeMap`. Any future
crate in the workspace graph that turns on
`serde_json/preserve_order` (flipping `Map` to `IndexMap`) cannot
break the canonical-encoding output, because the sort is at this
layer. Module doc updated to describe the new contract. Regression
tests:
`pkg-tuf/tests/canonical_json.rs::key_order_does_not_depend_on_input_iteration_order`,
`nested_objects_also_sort_their_keys`.

### ~~pkg-sign: generate() leaks raw key bytes on the stack~~ (FIXED)

Resolved by wrapping the local seed buffer in
`Zeroizing<[u8; 32]>` from the start AND moving the wrapper
intact into the `PrivateKey` struct's field via tuple-struct
construction (`PrivateKey(secret)`) instead of routing through
`PrivateKey::from_bytes(*secret)`. The latter, even with the
local already Zeroizing-wrapped, would still produce an
unprotected `[u8; 32]` temporary at the deref site -- the
function arg would live on the stack without protection until
the call frame tears down. Bypassing from_bytes keeps the wrapper
alive end to end. Regression test:
`pkg-sign/tests/sign_verify.rs::generate_returns_consistent_keypair_without_unprotected_seed_copy`
pins the functional contract (the returned keypair is
self-consistent and the sk verifies a sig under pk); the
zeroization itself isn't directly observable from safe Rust and
is verified by code review.
