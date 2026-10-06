# systemd units -- the producer stack's package payload

Each crate ships its own payload in a `contrib/` directory. `make
install-aux` globs them for a checkout install; each crate's recipe stages
that same crate's payload from its own `[build] post_install`, so a package
carries its own units and no one else's, and what you read here is what an Ur
Project machine gets either way. The layout contract is
[`deployment-layout.md`](deployment-layout.md); `make install-manifest`
prints the payload without staging it.

```
<crate>/contrib/
+-- systemd/system/         /usr/lib/systemd/system/*.service
+-- systemd/system-preset/  /usr/lib/systemd/system-preset/*.preset
+-- sysusers.d/             /usr/lib/sysusers.d/*.conf
+-- tmpfiles.d/             /usr/lib/tmpfiles.d/*.conf
+-- factory/                /usr/share/factory/etc/dispatcher/*.toml
+-- *.toml *.json           /usr/share/dispatcher/
+-- *.md                    /usr/share/doc/dispatcher/
```

A crate owns its own unit and its own preset fragment: adding a service
touches one crate, never a shared tree. systemd reads every file in
`sysusers.d/`, `tmpfiles.d/` and `system-preset/`, which is what makes
that split possible. Only the `dispatch` account and the `/var` tree are
genuinely shared, and those live in `dispatcher/contrib/` because the
namespace is named for it.

Anything a crate both compiles in and ships -- `probes.toml`,
`recipe-schema.json` -- lives in `contrib/` once and is `include_str!`'d
from there, rather than kept in two places that drift.

These are **system** units running as the non-root `dispatch` user. They
were user units invoking `cargo run --release` out of a hardcoded
checkout path until 2026-08-29; nothing runs from a git tree any more.

## Why systemd

- One supervisor we already have. No reinventing restart logic, log
  capture, or dependency ordering.
- `journalctl -u <name> -f` replaces ad-hoc `tail -F` on pidfiles.
- `StateDirectory=` / `CacheDirectory=` / `LogsDirectory=` /
  `RuntimeDirectory=` create the `/var` and `/run` trees with the right
  owner, so the package never has to (and could not: `pkg-sandbox`
  stages every packaged file `0:0`).
- Crash-loop, restart, and dependency relationships stay declarative and
  inspectable.

## Unit inventory

| Unit | Function | Depends on | Socket |
|------|----------|------------|--------|
| `dispatcher-init.service` | First-run provisioning: mints keys, seeds the topology, trust pins and the `dev` registry. `Type=oneshot`, guarded by `ConditionPathExists=!`. | -- | -- |
| `dispatcher.service` | Build orchestrator. Owns the UDS API. | dispatcher-init | `/run/dispatcher/api.sock`; `/run/dispatch-api/dispatch-api.sock` via `dispatcher.socket` |
| `designer-run.service` | Autonomous recipe-crafting runner loop. Creates the journal (`designer init`) before it starts. | dispatcher (soft) | -- |
| `designer-api.service` | RBAC-gated HTTP approval surface over the journal. | designer-run (soft) | `/run/designer-api/designer-api.sock` via `designer-api.socket` |
| `license-api.service` | RBAC-gated review surface over the license corpus. | -- | `/run/license-api/license-api.sock` via `license-api.socket` |
| `malware-api.service` | RBAC-gated review surface over the malware journal. | -- | `/run/malware-api/malware-api.sock` via `malware-api.socket` |
| `cve-api.service` | RBAC-gated review surface over the CVE journal. | -- | `/run/cve-api/cve-api.sock` via `cve-api.socket` |
| `upstream-resolver-api.service` | RBAC-gated tool surface for resolving upstream URLs. | -- | `/run/dispatcher/upstream-resolver-api.sock` |
| `dispatch-web.service` | Read-only web UI over the dispatcher + designer journals. | dispatcher, designer-api, license-api, malware-api (soft) | `127.0.0.1:8081`; `[web]` in `dispatch.toml` widens it |
| `upstream-watcher.service` | Polls upstream release feeds, files bumped candidates. | -- | -- |
| `cve-watcher.service` | Refreshes the OSV/EPSS/KEV index; publishes the advisory feed. | -- | -- |
| `bump-watcher.service` | Level-triggered ABI-drift reconciler. | -- | -- |

A `.socket` unit binds its socket with `SocketGroup=<name>-client` and
mode 0660 in a directory of its own, so adding an account to that group
(`dispatch-client`, `designer-client`, `license-client`, `cve-client`,
`malware-client`) grants `connect(2)` to that one service and nothing else;
the caller's token decides what it may do. `/run/dispatcher/` stays 0750
`dispatch` and holds the sockets the daemons use among themselves.

"Soft" dependency = `Wants=` + `After=`: order is enforced at start, but
restarting a producer does not cascade and tear down its consumers.

The "Depends on" column tracks which sockets a unit *consumes*.
`upstream-watcher` spawns its own `designer-mcp` subprocess rather than
consuming a peer's socket, so it carries no ordering edge. Caveat:
`After=` orders process *launch*, not socket *readiness*, so a consumer
can still come up before the producer is listening. dispatch-web's proxy
tolerates this (lazy per-request connect; a missing socket is a clean
per-route error, not a crash). An enforced barrier needs `Type=notify` +
`sd_notify` or socket activation -- deferred.

## What is enabled

The preset fragments decide, not the package: installing a unit and
turning it on are different acts (`enable-via-preset`). Each crate's
fragment states its own policy. Every unit here, the three watchers
included, is `enable`d: a watcher decides its own scope from the topology
(`watch_cve` per stage repo, a `watch_upstream`-enabled registry,
`dispatch.toml`'s release-mode registries) and does nothing on a node that
names nothing for it, so running it costs nothing and not running it loses
work. Turn one off the same way, deliberately:

```
systemctl disable --now cve-watcher
```

## Hardening

Every unit runs `User=dispatch Group=dispatch` with `NoNewPrivileges=`,
`ProtectSystem=strict`, `ProtectHome=`, `PrivateTmp=`, and an explicit
`ReadWritePaths=`.

`dispatcher.service` is the one exception and says so in the file: its
build worker drives `pkg-sandbox` (user namespaces, seccomp, bind
mounts), which `ProtectSystem=strict` and `NoNewPrivileges=` break. Its
blast radius is bounded by `User=dispatch` instead. If you tighten it,
verify a real build still runs -- not just that the daemon starts.

## First run

`dispatcher-init.service` runs `dispatch init` before
`dispatcher.service`, minting the per-machine signing seed and auth key
into `/var/lib/dispatcher/keys/` (0700), seeding the topology from
`/etc/pkg/repos.d/` and laying down the `dev` registry; see
[`deployment-layout.md`](deployment-layout.md), "First-run provisioning".
It is idempotent and `ConditionPathExists=!`-guarded, so a re-run never
rotates a live key. Rotation and revocation are both a deliberate `rm`
plus a restart. The designer units run `designer init` as `ExecStartPre=`,
which creates the journal on first start and does nothing after.

No secret ever reaches a TOML. `/etc/dispatcher/dispatch.toml` carries
operator policy only; the topology lives at
`/var/lib/dispatcher/topology.toml` because the layout API rewrites it at
runtime and `/etc` stays read-only to the daemon.

## Operating

On a packaged node, [`deployment-layout.md`](deployment-layout.md),
"Bringing one up", is the whole procedure. From a source checkout:

```
make release && sudo make install   # install to /
sudo systemctl daemon-reload
sudo systemctl preset dispatcher.service   # or: make enable
journalctl -u dispatcher -f
```

`make enable`, `make restart` and `make shutdown` wrap `systemctl` over
the preset-enabled set.

To inspect the payload without touching the host:

```
make install DESTDIR=/tmp/stage
systemd-analyze verify */contrib/systemd/system/*.service
systemd-tmpfiles --dry-run --create --root=/tmp/stage
```

## Known limitations

- No readiness barrier between daemons (see the ordering caveat above).
  The client sockets are systemd-bound, but the daemon-to-daemon ones in
  `/run/dispatcher/` are not.
- Per-daemon service accounts (a `designer` user, a watcher user) are
  shaped for but not taken: each unit names its identity in two lines and
  its writable set in one, so adding them is additive. Worth doing once
  the single-account version is proven.
