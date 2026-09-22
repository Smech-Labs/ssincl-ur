# Deployment layout -- where the producer stack installs

The producer-side stack (the `dispatch` daemon, the designer, dispatch-web, the
license/CVE/malware services, the upstream/CVE/bump watchers) installs at fixed
FHS paths. There is no configurable data root, no environment variable that
relocates the tree, and no positional `<data-dir>` argument on any binary. Every
path below is a compiled-in constant.

It ships as **one package per binary crate** -- 13 of them -- because Model R
compiles each crate once and no package can span two workspace roots (see
[`rust-packaging.md`](rust-packaging.md)). A root declaring several `[[bin]]`
targets carries all of them, which is how 19 executables fit in 13 packages.
`dispatch` is the entry point: it requires every other producer executable and
`pkg`, so installing it brings the whole floor rather than a daemon with no
tools to hand work to.

This doc is the contract and `make install` implements it. Each recipe stages
its binary, and then, in `[build] post_install`, its crate's `contrib/`
payload -- units, presets, sysusers and tmpfiles drops, the `/usr/share/factory`
seeds enumerated below, package data and docs -- mirroring `make install-aux`
line for line, so installing the packages and `make install` place the same
files. `dispatch` also carries the two files that live outside its crate:
`probes.toml` from `autobuilder-core` and this document.

## Why fixed paths

The stack grew up running out of a git checkout as the invoking human, with
every path derived from a single `UR_DATA_ROOT` variable read from
`~/.config/urlinux/deploy.env`. That worked for one developer and failed at
everything else: the units carried an absolute checkout path that broke the
moment the clone was named differently, unit files diverged from the repo copy
after hand-edits, `ExecStart=cargo run` recompiled the workspace on every service
start, and nothing ran as a service account.

A distribution cannot ship that. A distribution ships binaries in `/usr/bin`,
config in `/etc`, state in `/var`, units in `/usr/lib/systemd/system`, and runs
its daemons as a dedicated non-root user. The relocatable data root was the
single obstacle to all of it, so it is gone.

## The layout

```
/usr/bin/                        dispatch, dispatch-cli, dispatch-tui, dispatch-web,
                                 designer, designer-api, designer-mcp,
                                 license-api, license-mcp,
                                 cve-api, cve-mcp, malware-api, malware-mcp,
                                 upstream-resolver-api, upstream-resolver-mcp,
                                 cve-watcher, bump-watcher, upstream-watcher, repo-search,
                                 dispatch-repo-mirror
/usr/lib/systemd/system/         one unit per daemon, plus dispatcher-init.service and
                                 dispatch-repo-mirror.{service,timer}
/usr/lib/systemd/system-preset/  one 50-<name>.preset per crate that ships a unit
/usr/lib/sysusers.d/             dispatcher.conf
/usr/lib/tmpfiles.d/             dispatcher.conf
/usr/share/factory/etc/dispatcher/dispatch.toml
/usr/share/dispatcher/           probes.toml, recipe-schema.json,
                                 dispatch-repo-mirror.example.toml

/etc/dispatcher/
  dispatch.toml                  root:dispatch 0640   operator-owned, daemon reads only
  repo-mirror.toml               root:dispatch 0640   operator-written; which repos go public

/var/lib/dispatcher/             dispatch:dispatch 0750
  topology.toml                  0600   machine-written
  keys/                          0700   signing seeds, verify keys, tokens
  catalog/ recipes/ repos/ state/
                                 repos/                 0755, the published package tree
                                 repos/<stream>/<name>  a repo in a stream
                                 repos/<name>           a repo in none
  designer/ cve/ license/ malware/
  compositions/                  0750   composition.toml descriptors, hand-curated
  images/                        0755   the published image tree
  bootstrap/

/var/cache/dispatcher/           dispatch:dispatch 0750   regenerable
  work/<job-id>/                 per-job build trees
  scratch-repos/<job-id>/        per-job scratch publishes, never under repos/
  sources/                       content-addressed fetch cache
  upstream/                      federated base blob cache

/var/log/dispatcher/jobs/        dispatch:dispatch 0750   per-job build logs

/run/dispatcher/                 dispatch:dispatch 0750   api.sock and friends
```

## The four boundaries

Everything above follows from four splits. Each exists for a reason that shows
up as a concrete failure when it is ignored.

### /etc vs /var/lib -- who may write

`/etc/dispatcher/dispatch.toml` is operator-owned. The `dispatch` user reads it
and never writes it. It carries the machine's *policy*: worker mode, GC tuning,
parallelism, where the license reference corpus lives.

The topology -- `[[registries]]` and `[[stage_repos]]` -- is not policy. It is
live state the daemon rewrites whenever the layout API mutates it, and
[`topology-store.md`](topology-store.md) already specifies it as a hot-applied,
GUI-editable store. So it lives at `/var/lib/dispatcher/topology.toml`, which the
daemon owns outright, and it is the only file the daemon persists.

Without this split the daemon would have to hold a write handle on `/etc`, and
every topology mutation would rewrite an operator's hand-edited file -- comments
and all -- as machine-generated TOML.

### /var/lib vs /var/cache -- what survives a wipe

`var-regenerable` in
[`distribution-principles.md`](distribution-principles.md) treats `/var` as
rebuildable. The dispatcher's GC already draws the real line, so the layout
matches it: per-job work trees (250 MB to 1 GB each) and the content-addressed
source cache are regenerable and live in `/var/cache`; the repo, catalog,
recipes, keys, and SQLite journals are not, and live in `/var/lib`.

The practical test: `rm -rf /var/cache/dispatcher` must cost only rebuild time.
`rm -rf /var/lib/dispatcher` loses published artifacts and signing material.
Anything that fails that test is in the wrong directory. Per `var-regenerable`,
the durable half is called out explicitly rather than assumed.

`images/` is durable by that test even though every image in it could in
principle be recomposed: the descriptor that produced one is not enough on
its own, because the repos it resolved against move. Losing the store loses
the record of what was actually shipped, which is the thing
[`image-store.md`](image-store.md) exists to keep.

`compositions/` is durable and is also the one tree here the daemon does not
own. It holds hand-written `composition.toml` descriptors, archived in git
outside this layout; the daemon scans it and never writes it. That is the
same relationship `recipes/` has to a registry checkout, and the reason
neither is `0755`: only the outputs are published, not the inputs.

### /run vs /var -- what dies at reboot

Sockets are ephemeral. `run-ephemeral` says so, and `RuntimeDirectory=dispatcher`
in each unit creates and tears down `/run/dispatcher` with correct ownership on
every start. Sockets previously sat under the state dir, where a stale socket
file outlived the process that bound it.

`/run/dispatcher` therefore does *not* appear in the tmpfiles drop. systemd owns
it.

### /usr/share/factory vs /etc -- how defaults arrive

`etc-overlay-from-factory` is blunt: never install directly to `/etc`. The
default config ships at `/usr/share/factory/etc/dispatcher/dispatch.toml`, and a
`C` line in the tmpfiles drop copies it into place only when absent. A fresh
deploy needs no seed step, `rm -rf /etc/dispatcher` is recoverable, and an
operator's edits are never clobbered by a package upgrade.

## The service account

One system user and group, `dispatch`, created by `/usr/lib/sysusers.d/dispatcher.conf`.
Every daemon runs as it. Every directory under `/var` that the stack writes is
owned by it.

Ownership comes from the tmpfiles drop, never from the package payload. This is
not a style preference: `pkg-sandbox` stages every file in a built package as
`0:0` (see [`format.md`](format.md)), so a package physically cannot ship a
`dispatch`-owned file. Declaring the directories in `tmpfiles.d` is the only
mechanism available, and it is also the correct one -- it works identically for
an online install and an offline composition.

Per-daemon accounts (a `designer` user, a watcher user) are a deliberate future
step, not a rejected one. The layout is shaped so that adding them is additive:
each unit names its identity in exactly two lines (`User=`, `Group=`) and its
writable set in one (`ReadWritePaths=`), so the change is new `u` lines plus
`m <user> dispatch` memberships in `sysusers.d`, a flipped identity per unit, and
group-writable shared directories. No path moves and no code changes.

## Install-time effects

All of them are dropped files. No scriptlets, per [`install.md`](install.md).

| Effect | Mechanism |
|---|---|
| create the `dispatch` user and group | `/usr/lib/sysusers.d/dispatcher.conf` |
| create `/etc/dispatcher` and the `/var` tree with correct ownership | `/usr/lib/tmpfiles.d/dispatcher.conf` |
| seed `/etc/dispatcher/dispatch.toml` when absent | tmpfiles `C` line from `/usr/share/factory/` |
| decide which units are on by default | `/usr/lib/systemd/system-preset/50-dispatcher.preset` |
| reload systemd, run sysusers and tmpfiles, apply the preset | the OS trigger ruleset, unchanged |

The trigger ruleset in `triggers-core` already watches every one of these paths.
This package needs no new trigger.

The three watchers (`upstream-watcher`, `cve-watcher`, `bump-watcher`) are
`enable`d in the preset, because each now decides its own scope from the
topology rather than from whether the unit is running. `cve-watcher` reads
`watch_cve` per stage repo and exits at startup when no repo asks for it, so
the hundreds of megabytes of OSV dumps are fetched only once a repo opts in;
`bump-watcher` derives its layers from `dispatch.toml`, where release-mode
registries become layers and floor-only ones are skipped; `upstream-watcher`
keys off a `watch_upstream`-enabled registry. A node whose topology names
nothing for them to do runs them to no effect, which is why a default-off
preset now only means the node does not do what it was installed to do.

`dispatch-repo-mirror.timer` is `disable`d for the same reason, and more so: it
publishes. It pushes the repos `/etc/dispatcher/repo-mirror.toml` lists to the
public repo server over rsync (see [`repo.md`](repo.md), "Mirroring"), so which
repos go public is an edit to that file, never a side effect of a repo existing.
Its ssh key and the server's host key live in `/var/lib/dispatcher/keys/`, and
its ledger under `state/dispatch-repo-mirror/`.

## First-run provisioning

Signing seeds, the auth verification key, and the initial topology cannot ship in
a package: they are per-machine secrets. [`install.md`](install.md) routes this
case to "systemd / service first-run", and that is what happens.

`dispatcher-init.service` is a `Type=oneshot` unit, ordered before
`dispatcher.service` and guarded by `ConditionPathExists=!`, that runs
`dispatch init` as the `dispatch` user. It generates Ed25519 keys into
`/var/lib/dispatcher/keys/` at 0700, writes a starting `topology.toml`, and mints
the operator token. Re-running it is a no-op; the condition sees the key and
skips.

Before `dispatch init`, the same unit runs `dispatch subids` as root
(`ExecStartPre=+`). The build sandbox maps a multi-range user namespace for
the `dispatch` account, which needs a range in `/etc/subuid` and
`/etc/subgid`; sysusers.d creates accounts but cannot grant ranges, so no
package can either. The step appends a range above every one already granted,
and leaves an existing entry alone.

**No secret ever appears in a TOML file.** `dispatch.toml` and `topology.toml`
reference key material by path only. The `trust_key_dir` mechanism already
implements this -- it resolves each repo's signing seed from
`<dir>/<repo>.seed` and strips it back out before any write, "so neither the
topology store nor the generated worker-facing config file ends up holding a
second copy of the key" -- and it is now mandatory rather than optional. Installing
or revoking a key is a filesystem act, never an API call.

## Bringing one up

The default deployment builds its **own** recipes into a `Dev` repo and
consumes everything beneath it as signed bytes federated from a peer.
Nothing is bootstrapped locally.

```
make release
sudo make install
sudo make init FEDERATION_URL=https://<peer>
# drop the peer's 1.root.json at each federated trust_root_path
sudo -u dispatch dispatch base-sync
sudo make enable
```

`make init` seeds a three-repo topology:

| Repo | Kind | Role |
|---|---|---|
| `Dev` | native | Realizes the `dev` registry. Your recipes build here. The only repo this node signs. |
| `Common` | federated | Mirrored from `<peer>/Common/`. Floors `Dev`. Never built here. |
| `Base` | federated | Mirrored from `<peer>/Base/`. Floors `Common`. The floorless foundation. |

A federated repo is a `[[stage_repos]]` entry carrying a `url`.
`normalize_federated_repos` coerces it to its floors-only shape -- read
only, realizing nothing, never a primary, carrying no signing key -- and
`dispatch base-sync` mirrors it into `root` after TUF-verifying the
upstream against the `1.root.json` pinned at `trust_root_path`. The build
path never distinguishes the two: it reads `root` as a local repo either
way.

A federated repo also says how much of the peer it copies, with `payloads`:

| `payloads` | What `base-sync` brings over | When a payload arrives |
|---|---|---|
| `mirror` (default) | every build-relevant `pkg-meta` and its payload | at sync |
| `on-demand` | every build-relevant `pkg-meta`, and no payloads | when a build installs that package |

`on-demand` is the remote floor. The manifests stay local, because the
resolver reads them to choose a floor and to close a build's dependencies,
and they are small: Sandcastle's Base and Common carry about 65 MB of
build-relevant `pkg-meta`. Before each sysroot pass installs a set of
packages, the worker fetches whatever payloads that set needs and the view
lacks, into the same content-addressed `upstream/` cache a mirror uses,
checked against the sha256 the signed manifest names, and hardlinks them
into the view. The trust chain is a mirror's; only the moment the bytes
arrive differs. `base-sync`'s `Repo::validate` gate accordingly accepts an
`on-demand` view with payloads missing, and still refuses one with a blob no
manifest names.

The cache is why payloads land in the view instead of streaming into one
sysroot. A payload fetched once serves every later build, until the upstream
stops publishing that version: `base-sync` then prunes it from the view and
the federation GC reaps the cache blob after its retention grace, as it does
for a mirror. A node that builds a handful of recipes holds the floor and
those recipes' build dependencies, and nothing else of the peer.

That pinned root is the one thing `init` cannot supply, because it is the
peer's key and trust does not travel with a URL. Until you install it,
`base-sync` fails naming the exact file it wanted, which is the intended
failure: a federated floor you have not chosen to trust must not sync.

The floor requirement is why the topology is three repos and not one: a
repo that `realizes` a registry must declare a `buildroot_repo`
(`Config::validate`), so a `Dev`-only topology does not validate. Only a
foundation repo -- realizing nothing, so nothing is ever built into it --
may be floorless.

### Bootstrapping locally instead

Converting Fedora RPMs into a `stage0` seed is a separate, optional path
taken **after** init, not a prerequisite of it:

```
make -jN seed              # heavy, network
sudo make import-stage0
# repoint Dev's buildroot_repo to "stage0" in topology.toml
make seed-recipes          # the stage1 floor recipes + closure
```

`init` registers an already-populated `stage0` repo if it finds one, but
nothing floors on it by default -- repointing is deliberate.

## Testing and staging

Two consumers need the tree somewhere other than `/`:

- **`make install DESTDIR=...`** stages the payload for packaging. This is pure
  file placement at install time and needs no runtime support.
- **The integration test suites** spawn real binaries and must not touch the
  host's `/etc` or `/var`.

Both are served by one mechanism: `deploy-env`'s `Layout` takes an optional
prefix. `Layout::system()` is the installed system and is what every daemon uses.
`Layout::under(p)` re-roots every path under `p`.

Keep a test prefix short. The daemon's socket lands at
`<prefix>/run/dispatcher/api.sock`, and a Unix socket path is capped around
108 bytes -- a deep prefix fails at bind with `path must be shorter than
SUN_LEN`.

Each binary carries a single `--root` argument, `hide = true`, that constructs
the second form. It exists for the test harness. It does not appear in `--help`,
in any unit file, or in any documentation aimed at operators, and nothing in a
deployed system passes it.

## What this replaces

- `UR_DATA_ROOT` -- deleted.
- `~/.config/urlinux/deploy.env` and its `EnvironmentFile` parser -- deleted.
- The positional `<data-dir>` on every daemon, and `dispatch --config` -- deleted.
- The eleven systemd *user* units running `cargo run --release` out of a
  hardcoded checkout path -- replaced by system units running `/usr/bin/*`.
- `make init`'s `openssl` key generation and `dispatch.toml` synthesis -- moved
  into `dispatch init`.
- `make install-units` -- deleted.
