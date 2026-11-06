# dispatch-tui

**Layer:** Autobuilder (operator console)
**Status:** Implementing, `api_stable = false`. See [`STATUS.toml`](../../dispatch-tui/STATUS.toml).

## Purpose

The terminal console for the operator ceremonies the dispatcher's HTTP
API deliberately cannot perform, or that must stay answerable when the
daemon is the thing in doubt: signing-key provisioning into the gated
trust key directory, cryptographic verification of the repo trees, the
bootstrap triple-double comparison, blessing a converged generation,
retracting and garbage-collecting builds, rolling a package back to an
earlier build, emergency repo maintenance past the converge gate, unit
and socket status, and minting API tokens. Every ceremony but rollback is
reachable both from the interactive console and as a non-interactive
verb. Rollback is console-only on purpose: it is chosen from what the
repo and the registry history actually hold, and a typed
`<v>-<r> <arch>` is exactly how half a build got retracted and a
package left with no pin.

Nothing names a path: `deploy_env::Layout` (with `--root PATH` to
re-root it) resolves the deployment, and the daemon's layout API names
the gated files. The look is shared with the other urlinux consoles; see
[`docs/design/tui-style.md`](../design/tui-style.md).

## Position in architecture

- **Depends on:** `deploy-env`, `uds-http`, `dispatch-token`,
  `autobuilder-api`, `pkg-sign` (seed generation), `pkg-tuf` and
  `pkg-format` (reading repo metadata and manifests), `fixed-point` (the
  comparison rule), `pkg-payload` (`verify_only` for per-file hashes),
  `repo-server` (retract and gc under the repo lock), `registry-git`
  (the rollback commit), `version-stamp`;
  `rustix` for termios, poll, window size and process-group kill, and
  `libc` only for getpwnam/getgrnam. No terminal toolkit: the binary runs as
  root against key material, so its dependency graph stays inside the
  workspace.
- **Depended on by:** nothing; it is a leaf binary. `style.rs` is the
  master copy of the console look that live-install and ur-test-tui copy.

## Commands

`dispatch-tui --help` is the reference. With no command it opens the
console; otherwise:

| Verb | Does |
|---|---|
| `status` | every repo's trust posture |
| `provision <repo>` | mint a signing seed, install it in the gated key dir, reload trust |
| `reload` | `reload-trust` only, for a seed already on disk |
| `seal <repo>` | shred a finished repo's seed and reload trust, so nothing can sign for it again |
| `install-root <repo> <file>` | send a ceremony-signed `N.root.json` to `install-root`, after checking it extends the repo's chain by one version |
| `services` | every unit's state and every socket's reachability |
| `maint` | every repo's routing and what is building into it |
| `detach`, `delete-repo`, `cancel`, `quiesce`, `resume` `<repo>` | emergency maintenance (below) |
| `bless <generation> [--tip R]` | finalize a converged generation |
| `compare [<a> <b> <c>]` | triple-double check; default is the newest wave's tip triple |
| `verify [quick\|pins\|full] [--contents]` | verify the deployment cryptographically |
| `anchor-advance <repo> <version> [--orphan]` | quick verify, then the root file and sha256 that moving the installed anchor to `<version>` ships in `pkg-repo-sandcastle`; refused while the repo has findings, and while current builds would be orphaned unless `--orphan`. Writes nothing |
| `retract <repo> <name> [<v>-<r> <arch>]` | list a package's builds, or retract one |
| `retract-missing` | retract every build whose pkg-meta are all gone from disk |
| `gc <repo> [--min-age <N>h\|<N>d] [-v]` | delete unreferenced blobs older than min-age (default 24h, floor 1h; a retraction or eviction restarts its payload's age); `-v` lists each blob and what still names it |
| `retain <repo> [--signed-before-root N] [--before YYYY-MM-DD] [--no-provenance] [--buildroot-below G] [--keep K] [--budget <N>G\|<N>builds] [--superseded] [-v]` | plan, or with `--yes` apply, a payload eviction pass; at least one selector, or `--superseded` for "everything past `--keep`" |
| `version` | |

Every write verb prints its plan and stops; `--yes` runs it. `--force`
sets the daemon's `?override=true` to push a routing change past the
converge gate. A verb refuses any flag it does not take rather than
dropping it, and a valued flag reads `--tip 5` or `--tip=5`. A verb that
fails or whose check does not hold exits non-zero (`compare` unless the
triple-double holds).

The console has nine tabs, `1`-`9` or Tab to switch: Services, Maint,
Signing, Verify, Compare, Bless, Tokens, Rollback, Retention. Long work
(verify, compare, bless planning, a retention plan and its eviction) runs on
a worker thread so the keyboard stays live.

## Ceremonies

- **Signing (`ops/key.rs`).** Provisioning is refused unless the repo is
  in the topology, is not a federated mirror, has no loaded key, the
  deployment gates a trust key dir, and no seed file is already there
  (that case is "reload instead"). The process must be root or the
  directory's owner. The seed is generated in a `Zeroizing` buffer,
  written to a `create_new` 0600 temp file chowned to the directory's
  owner, and hard-linked into place, so a seed that appeared since
  preflight is refused rather than overwritten. It never reaches argv, a
  pipe or the output. Then `reload-trust`, and success only when the
  daemon reports the key.
  Sealing (`s`, or `seal`) is the freeze of
  [trust.md](../design/trust.md#frozen-repos). It is refused unless the
  repo realizes no registry, has published a root, is internal (a public repo's heartbeat needs its clerk), and has
  its seed on disk. The seed is overwritten with zeros, synced and
  unlinked, then `reload-trust`; success only when the daemon reads the
  repo as sealed. After that nothing can publish, retract or roll back in
  it.
- **Verify (`ops/verify.rs`).** Reads `topology.toml` and the repo trees
  directly, never the daemon. Authority flows downward: anchor and root
  rotation, then targets/snapshot/timestamp, then each manifest's pin
  and Ed25519 signature by a root-authorized key, then payload hashes,
  then (opt-in `--contents`) per-file hashes inside each payload.
  `quick` stops at manifests over the current pins, `pins` adds
  payloads, `full` covers every NVR in `pkgs/` (superseded ones get a
  signature check with no pin behind it, and an evicted one no payload
  check). With an installed anchor, a
  current manifest signed by a clerk that only roots before it enroll
  is a finding, since every client anchored there refuses it; a
  superseded one is counted, since a rollback to it takes `pkg
  --trust-key` ([`trust.md`](../design/trust.md)). Each root newer than
  the installed anchor gets a readiness row (`RepoReport.advances`):
  safe, or the current builds still signed by a clerk only roots before
  it enroll, which an advance to it would orphan. In the console, `a`
  after such a sweep plans each repo's advance to its newest root, as
  `anchor-advance` does: a safe one prints at once, one that orphans
  current builds lists them and waits on y/n first. Nothing is written.
- **Compare (`ops/compare.rs`).** A wave is converged at
  `N.(R-2) == N.(R-1) == N.R`. Rounds come from `topology.toml`, content
  from disk, keyed and compared by `fixed_point`. Drift is classed
  `Content` (bytes differ), `Added` (target set moved under the wave) and
  `Absent` (round still filling), and the floor chain between the rounds
  must check out before the answer counts.
- **Bless (`ops/bless.rs`).** In order: the signed fixed-point
  attestation into the tip (via the daemon's `round`, restoring a
  retired round into the topology for its length), the tip appended to
  `blessed-bases.list`, floors still naming the outgoing tip repointed
  over the layout API, `scratch_buildroot_repo` in `dispatch.toml` (after
  the repoints, which regenerate that file), and the bump-watcher floor.
  A step already done is left out of the plan, so a re-run resumes.
  Applying runs with the terminal's signal keys off.
- **Retract and gc (`ops/retract.rs`, `ops/gc.rs`).** The writes are
  `repo_server::Repo::retract_package_nvra` and `Repo::gc`, under the
  same repo lock the daemon publishes under, so the daemon can stay up.
  Retract preflights that the repo's gated seed is a key its root
  enrolls; `retract-missing` refuses a build with any subpackage still on
  disk. gc's plan comes from `validate()`, the walk gc itself makes.
- **Retain (`ops/retain.rs`).** A payload eviction pass
  ([repo.md](../design/repo.md#retention-payload-eviction)). The plan is
  `repo_server::Repo::retention_plan`: `--signed-before-root N` becomes
  the targets keys only roots before `N` enroll, read from the repo's
  verified root chain as `verify` reads it, and the cross-repo guard is
  every other topology repo's `current_inputs` naming this one. The plan
  prints the builds oldest first with what each frees, the guard hits,
  and the total the next gc reclaims; `--yes` runs `Repo::evict` under the
  repo lock with the gated seed (preflighted as for retract) and then
  stops: the reclaim is the next `gc`. Refused for a repo in
  `blessed-bases.list`. `--keep` defaults to 2, and the budget to 50G, so
  an unbounded pass has to be asked for by size.
  Tab 9 is the same pass as a work screen: `r` picks the repo, `k`, `d`,
  `v`, `f` and `s` step the selectors (retired key by root, publish age,
  no provenance, Buildroot floor, everything superseded), `+`/`-` the
  keep count and `b` the budget; `p` plans, `e` arms the eviction and `y`
  runs it. Any settings key drops the plan on screen. A plan made here
  is one-shot. Below it, the tab shows the dispatcher's standing
  policy for the selected repo and its most recent passes, read from
  `retention.json` in the state directory: when each pass ran, how
  many builds it evicted, what gc reaped, and any refusal. It also
  shows whether the timer is on, off, or in dry run, and when the next
  pass is due.
- **Rollback (`ops/rollback.rs`, tab 8).** Takes a package in a
  registry's primary repo back to an earlier build, as one action: pick
  the repo, the package, then the build to return to from the builds the
  repo still archives with their payloads (an evicted build is not
  offered). The build being dropped is the one the repo pins,
  or the registry's when the pin is already gone. The plan is refused
  unless the target is complete -- every subpackage archived and on disk,
  on every arch the dropped build was published for -- and the registry's
  history holds a commit whose `recipes/<name>/recipe.toml` reads the
  target's `<version>-<release>`. The plan names the client impact: the
  subpackages an upgrade will remove (the dropped build has them, the
  target does not) and add. Applying runs three steps in this order, each
  skipped when already done so a re-run resumes:
  1. the [rollback commit](../design/registry-git.md#rollback-commits)
     restoring `recipes/<name>` from that commit;
  2. `dispatch reconcile-pins`, run as the repo's metadata owner, then
     `provisional_pins.json` read back: the name must now pin the target,
     or the rollback stops there;
  3. the dropped build retracted on every arch, noarch included, by the
     same `retract_package_nvra` as `retract` (`x` keeps it archived).
  The pin moves before anything is retracted, so no client ever reads a
  pin naming a half-retracted build. Designer's journal is not touched:
  the dropped build's acceptance stands until the recipe is bumped again.
- **Maintenance (`ops/maint.rs`).** `detach` clears `realizes`,
  `primary` and the floor in one patch; `delete-repo` removes the repo;
  `cancel` cancels every run building into it; `quiesce` / `resume` turn
  every watch flag off or on. In the console, override is a separate
  armed gesture that disarms after every committed action.
- **Services (`ops/services.rs`).** Units are discovered by the
  `Description=` prefix `Ur Project`, not a list; for each, systemd state
  and a real connect to its socket are reported separately, and a
  version is read only from a fixed list of workspace binaries known to
  answer `--version`. Start, stop and restart go through `systemctl`;
  restart-all takes only running services no timer triggers, so it never
  starts an idle unit or fires a job. The
  shipped polkit rule (`contrib/polkit-1/rules.d/50-dispatch-tui.rules`)
  lets the `dispatch` user do exactly that for the stack's own units.
- **Tokens (`ops/tokens.rs`).** Mints a long-lived API token (default
  100 days, at most 3650) for any of the seven roles from the keys dir's
  signing seed, as `dispatch token-mint` would. A `tester` token's `sub`
  must be a host name.

## Key invariants

- **Daemon calls carry a two-minute token** minted per call from
  `auth.seed` with the least role the endpoint needs. A non-2xx is
  `Error::Api` with the status, so a converge-gate 409 is told apart from
  a 404.
- **Nothing untrusted drives the terminal.** Every CLI line passes
  through `style::plain` (control characters become `?`), and the
  console's `take_visible` passes only SGR sequences.
- **Disk over daemon** for verify and compare: `ops/topology.rs` mirrors
  only the `topology.toml` fields it needs rather than depending on
  `dispatcher`.

## Testing

Integration tests per ceremony in `tests/` (`key_ops`, `verify_ops`,
`compare_ops`, `bless_ops`, `retract_ops`, `rollback_ops`, `gc_ops`,
`maint_ops`, `services_ops`) run against temporary repo trees and fake `LayoutApi` /
`MaintApi` implementations; `client_uds` drives `Uds` over a real socket;
`services_systemctl` runs the shell-outs against a stub `systemctl`, and
`services_ops` fails when the polkit unit list drifts from the units the
workspace ships; `cli` runs the binary.
