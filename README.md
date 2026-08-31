# Ur Linux

A Linux distribution from first principles: RPM-shaped artifacts,
FHS-respecting layout, Rust-native tooling, and an autobuilder that
consumes upstream tarballs and emits signed manifests directly. Humans
write nudges, not specs.

This repository is the **producer** side -- the build and composition
stack that makes a distribution. The `pkg` client that installs one is
here too, but everything below is about standing up a build node.

GPL-3.0-or-later. Single-maintainer project, early phase.

## Quick start

```
make release                # cargo build --release --workspace
sudo make install           # binaries to /usr/bin, units, tmpfiles, factory config
sudo make init              # account, /var tree, daemon-reload + preset, then keys,
                            #   catalog, dev registry, Dev repo
sudo make enable            # start the services

sudo -u dispatch dispatch token-mint --role admin --sub "$USER"
```

That gets you a running stack: the dispatcher on
`/run/dispatcher/api.sock` and the web UI on `:8081`. Order matters for
two reasons -- `init` provisions through `systemd-sysusers` and
`systemd-tmpfiles`, which read the drops `install` puts in `/usr/lib`,
and it drives the binaries `install` put in `/usr/bin`. Nothing run
under `sudo` invokes cargo; `make release` is the only build step.

Paste that token into the box in the web UI header. It is the first
thing you need after provisioning: the UI reads freely without one, but
every action -- approving a proposal, dispatching a build, deciding a
CVE group -- is role-gated and 403s until a token is set.

| `--role` | Also satisfies | Gates |
|---|---|---|
| `admin` | curator, operator, viewer | everything below; what one dashboard needs |
| `curator` | viewer | designer: proposals, CVE and license decisions |
| `operator` | viewer | dispatcher: builds, jobs, retries |
| `viewer` | -- | read-only |
| `signer` | *nothing, and nothing satisfies it* | detached signing; no surface requires it |

`admin` is the one to mint first, and it is not laxness. `curator` and
`operator` are siblings rather than rungs: a curator cannot dispatch a
build and an operator cannot approve a proposal, so anyone driving both
the designer and the build farm from one browser tab needs `admin`.
Mint narrower tokens per person or per script once you know which half
they touch. `signer` sits outside the lattice entirely -- even `admin`
does not satisfy it.

The default is `admin` for 100 days; `--exp-secs` changes the lifetime.
It has to be minted as the service account, because the signing seed
lives in `/var/lib/dispatcher/keys` at 0700 and nothing widens that.

`make install` alone is the packaging step: it produces exactly what the
`dispatch` package installs, and `DESTDIR=<dir>` stages it without
touching the system. `make install-manifest` lists what it would place.

## Give it a floor

Your recipes live in the `dev` registry and build into the `Dev` repo --
the only repo this node signs. But a build needs a *floor* to resolve
its dependencies against, so `Dev` stands on `Common`, which stands on
`Base`. Until one of those has content, the stack runs but cannot build.

Two ways to get one. Neither is required to bring the stack up.

**Federate** (the cheap path -- consume signed bytes from a peer):

```
sudo make init FEDERATION_URL=http://<peer>:8082
sudo -u dispatch dispatch base-sync
```

`FEDERATION_URL` is the peer's **repo file server** -- the one whose index
lists `Base/` and `Common/`. It is not the peer's web UI: dispatch-web serves
HTML on `:8081` and has no `Base/` under it, so pointing federation there
gets you a 404 from every fetch.

`base-sync` TUF-verifies each upstream against its pinned root before
mirroring, and `init` pins those roots for you -- it copies each federated
repo's anchor out of `/etc/pkg/<name>.root.json`, where the `pkg` client
already keeps it. That is the right source precisely because it is not the
peer: fetching a root from the server it authenticates pins trust over the
channel the pin exists to protect. `/etc/pkg` got its copy the same way the
OS got onto the disk.

An anchor already in place is never overwritten -- replacing one is the move
an attacker wants, and an operator who pinned something else meant it. A
federated repo with no matching file under `/etc/pkg` is named at init and
left unpinned; `base-sync` then fails on it rather than syncing unverified.

**Bootstrap locally** (convert Fedora RPMs into a `stage0` seed):

```
make -jN seed               # heavy, network
sudo make import-stage0
# repoint Dev's buildroot_repo to "stage0" in /var/lib/dispatcher/topology.toml
make seed-recipes           # the stage1 floor recipes + closure
```

## Where things live

Paths are compiled into the binaries, not configurable. No daemon takes
a data-directory argument.

| Path | Holds |
|---|---|
| `/etc/dispatcher/` | operator config, seeded from `/usr/share/factory` |
| `/var/lib/dispatcher/` | durable state: repo, catalog, recipes, keys, journals |
| `/var/cache/dispatcher/` | regenerable: build trees, source cache |
| `/var/log/dispatcher/jobs/` | per-job build logs |
| `/run/dispatcher/` | sockets |

Every daemon runs as the non-root `dispatch` user. The full contract,
including why `/etc` and the topology are separate files, is
[`docs/design/deployment-layout.md`](docs/design/deployment-layout.md).

To try any of this against a throwaway tree instead of your system,
`ROOT=<dir>` re-roots all of it and the whole flow runs unprivileged.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) -- architectural summary; start here.
- [`docs/design/`](docs/design/) -- established design choices, in topical chunks.
- [`docs/components/`](docs/components/) -- per-component specs.
- [`docs/glossary.md`](docs/glossary.md) -- terminology.

## Building and testing

```
cargo build --workspace
cargo test  --workspace
```

`make help` lists every target.
