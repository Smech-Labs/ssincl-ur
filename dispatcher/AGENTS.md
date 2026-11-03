# AGENTS.md -- dispatcher

Adds to the root [`AGENTS.md`](../AGENTS.md); read that first.

The orchestrator daemon for both halves of the pipeline. One binary,
`dispatch` (crate `dispatcher`): `serve` runs the daemon (HTTP+SSE API
on a unix socket, build and compose scheduling, stage-repo publish,
TUF, the trust heartbeat, GC); `worker` is the per-job subprocess
(the `autobuilder-core` pipeline twice behind the reproducibility gate,
or `pkg compose`); `init`, `subids`, `token-mint`, `stage-repo retract`,
`base-sync`, `federation-gc`, `gc`, `reconcile-pins` and `check-config`
are admin commands. The contract is
[`docs/components/dispatcher.md`](../docs/components/dispatcher.md), with
[`stage-repo.md`](../docs/design/stage-repo.md),
[`deployment-layout.md`](../docs/design/deployment-layout.md),
[`topology-store.md`](../docs/design/topology-store.md) and
[`trust.md`](../docs/design/trust.md). The policy file is documented in
[`docs/man/dispatcher/dispatch.toml.5.md`](../docs/man/dispatcher/dispatch.toml.5.md).
The spec is the contract: change it first.

## Build and test

```
cargo test -p dispatcher
```

Tests run against tempdirs through the hidden `--root` re-root; keep a
test prefix short, the daemon's socket path must fit in about 108
bytes. `tests/worker_pipeline.rs` builds a real cc+make recipe only
when `DISPATCHER_E2E_BUILDROOT` names a buildroot and otherwise skips
loudly; `DISPATCHER_REQUIRE_TOOLCHAIN=1` turns the skip into a failure.
Compose tests use stub `pkg` shell scripts in tempdirs: a stub must
write only under its tempdir, never the working directory. Never point
a test at `/var/lib/dispatcher`, `/etc/dispatcher` or `/run/dispatcher`.

## Invariants

- **Roles** (`require_role` in `src/api.rs`; scope checked inline by
  `require_scope`). Viewer reads. Operator submits and cancels jobs,
  converges, runs a round, refreshes a registry, composes now. Admin
  mutates the layout: registries, repos, trust-root pin, root install.
  Tester (orthogonal, `sub` a host name) only ingests image, repro and
  package test results and reads its queues. Every request but `version`
  needs a valid token; a new privileged route calls `audit_action`.
- **Wire types are `autobuilder-api`'s.** No in-crate DTO copies;
  removing or renaming a field is an `API_VERSION` major bump.
- **Subprocess work only.** Builds and compositions never run in the
  daemon's process.
- **Reproducibility divergence is a failure**, never a warning, with no
  allow-list.
- **Publish is atomic**: manifests and data on disk first, the
  `timestamp.json` swap is the commit point. A published
  `<name>/<sub>/<v>/<r>/<arch>/pkg-meta` is never rewritten with other
  bytes; only `stage-repo retract` removes one.
- **Scratch publishes never touch a canonical stage repo.**
- **The scheduler never sees key bytes**; signing stays behind
  `SigningService`. Stage and release trust roots stay separate.
- **Fixed paths.** Paths come from `deploy-env`'s `Layout`, not from
  flags; `--root` is a hidden test-only re-root that no unit file or
  operator doc mentions.
- **State store migrations** append to `MIGRATIONS` in
  `src/state_sqlite.rs` (`PRAGMA user_version`); existing entries are
  frozen.
- **No model calls** anywhere in the daemon.

## Where things are

- `src/main.rs` -- the `dispatch` CLI and flag checks
- `src/daemon.rs` -- `Daemon`: wires store, scheduler, verifier,
  executor and harness; background loops
- `src/api.rs`, `src/api/` -- routes, `require_role`, audit, SSE logs,
  image- and repro-test endpoints
- `src/config.rs`, `src/layout.rs`, `src/first_run.rs` -- policy file,
  live topology mutation, what `init` seeds
- `src/scheduler_local.rs`, `src/executor.rs`, `src/round.rs`,
  `src/convergence.rs`, `src/compose_converge.rs` -- what runs when
- `src/worker_subprocess.rs`, `src/worker_pipeline.rs`,
  `src/worker_compose.rs` -- the per-job subprocess
- `src/publisher_fs.rs`, `src/publisher_images.rs`,
  `src/signing_hot.rs`, `src/heartbeat.rs` -- publish, sign, TUF
- `src/state_sqlite.rs` -- jobs, runs, events, audit
- `src/gc.rs`, `src/base_sync.rs`, `src/federation_gc.rs` -- upkeep
- `contrib/` -- systemd units, sysusers, tmpfiles, factory defaults

To use the live system rather than edit it, see
[`designer/contrib/agents/AGENTS.md`](../designer/contrib/agents/AGENTS.md).
