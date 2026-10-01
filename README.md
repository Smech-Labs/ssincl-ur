# The Ur Project

This project creates both a build system that builds a full Linux distribution,
images, packages, and the tools to manage the product of the build system. That
means it's a package management system, and an image build system. These are
the producer and consumer sides. Everything is implemented in Rust and shared
between producer and consumer. 

## Important details

This project is licensed under the GPL-3.0-or-later license. Parts may be
licensed under different licenses. Maintainership is currently just me, Auke
Kok (aka sofar). Future governance is TBD, ideally community managed from my
perspective.

The official project website is: https://ur.foo-projects.org/

Contact info: E-mail me at sofar@ at the domain name listed.

## Quick start for the build system

```
make release                # cargo build --release --workspace
sudo make install           # binaries to /usr/bin, units, tmpfiles, factory config
sudo make init              # account, /var tree, daemon-reload + preset, then keys,
                            #   catalog, dev registry, Dev repo
sudo make enable            # start the services

sudo -u dispatch dispatch token-mint --role admin --sub "$NAME" --name "Your Full Name" --email "user@domain.com"
```

This should provision the system ready for use from git. If you've installed
dispatcher from repo's instead, you can skip the first 2 steps, but you'll
need the Makefile for the rest for now.

Available roles for the tokens:

| `--role` | Also satisfies | Gates |
|---|---|---|
| `admin` | curator, operator, viewer | everything below; what one dashboard needs |
| `curator` | viewer | designer: proposals, CVE and license decisions |
| `operator` | viewer | dispatcher: builds, jobs, retries |
| `viewer` | -- | read-only |
| `signer` | *nothing, and nothing satisfies it* | detached signing; no surface requires it |

Tokens have an expiry of 100 days by default, which can be changed.

## Give it a floor

`make init` should provision your instance of the build system with a bare dev/Dev
registry and repository. But you can't build unless you have a full development base
stack. You'll generally want to setup federation and borrow Base and Common from
the official repos. You can do this with this:

```
sudo make init FEDERATION_URL=http://<repo_url>/
sudo -u dispatch dispatch base-sync
```

The `repo_url` here needs to be the hosted repo's. The project has no HTTP server
code right now and it is suggested to run an nginx or apache for this. You should
see the Common/ and Base/ directories if you visit the `repo_url`. Not to be
confused with the dispatch web interface.

## Boot strapping

There's some scripting in place to convert a fedora-like thing into a Seed:

```
make -jN seed               # heavy, network
sudo make import-stage0
# repoint Dev's buildroot_repo to "stage0" in /var/lib/dispatcher/topology.toml
make seed-recipes           # the stage1 floor recipes + closure
```

## Where things live

| Path | Holds |
|---|---|
| `/etc/dispatcher/` | operator config, seeded from `/usr/share/factory` |
| `/var/lib/dispatcher/` | durable state: repo, catalog, recipes, keys, journals |
| `/var/cache/dispatcher/` | regenerable: build trees, source cache |
| `/var/log/dispatcher/jobs/` | per-job build logs |
| `/run/dispatcher/` | sockets |
| `/run/<name>-api/` | one client-reachable API socket, group-readable by `<name>-client` |

Every daemon runs as the non-root `dispatch` user. The full contract,
including why `/etc` and the topology are separate files, is
[`docs/design/deployment-layout.md`](docs/design/deployment-layout.md).

To try any of this against a throwaway tree instead of your system,
`ROOT=<dir>` re-roots all of it and the whole flow runs unprivileged.

## MCP sessions

Each `*-mcp` server talks to its `*-api` over a socket and never opens a
journal, so a session needs no access to `/var/lib/dispatcher`. It needs
the service's client group and a token. Per service, so an account can
be given one without the others:

| Server | Group | Token file |
|---|---|---|
| `designer-mcp` | `designer-client` | `~/.config/dispatch/designer-token` |
| `license-mcp` | `license-client` | `~/.config/dispatch/license-token` |
| `cve-mcp` | `cve-client` | `~/.config/dispatch/cve-token` |
| `malware-mcp` | `malware-client` | `~/.config/dispatch/malware-token` |

For each one you want, with `X` the service name:

```
sudo systemctl enable X-api.socket
sudo systemctl stop X-api.service        # a socket unit will not attach
sudo systemctl start X-api.service       #   to an already-running service
sudo usermod -aG X-client "$NAME"        # log out and back in
mkdir -p ~/.config/dispatch
sudo -u dispatch dispatch token-mint --role curator --sub "$NAME" \
  > ~/.config/dispatch/X-token
chmod 600 ~/.config/dispatch/X-token      # it is a bearer credential
```

A token still under `~/.config/ur/` or `~/.config/urlinux/` is used with a
warning naming its new place; `mv` it into `~/.config/dispatch/` (keep mode
600). A client refuses a token file group or others can read.

The group buys `connect(2)` on that one socket and nothing else. What
the session may do is its token's role from the table above, checked
server-side. A missing or rejected token fails at startup, not at the
first tool call.

`license-mcp`'s `scan` is the one tool gated at `operator`, which a
`curator` token does not satisfy; mint `admin` if a session needs it.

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
