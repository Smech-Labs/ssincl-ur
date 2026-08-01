# SYSTEMD.md -- urlinux dev-loop user units

Background processes for the urlinux dev loop run as systemd **user** units, not as ad-hoc shell scripts. The unit files live alongside this document in `systemd/` and are symlinked into `~/.local/share/systemd/user/` so `systemctl --user` finds them.

## Why systemd

- One supervisor we already have. No reinventing restart logic, log capture, dependency ordering.
- `journalctl --user -u <name> -f` replaces ad-hoc `tail -F` on pidfiles.
- Crash-loop, restart, and dependency relationships are declarative and inspectable.
- Cheap to swap to a custom supervisor (`urlinuxd`) later; the unit files document the topology we'd need to re-implement.

## Unit inventory

| Unit                   | Function                                              | Depends on        | Listen / socket                                 |
|------------------------|-------------------------------------------------------|-------------------|-------------------------------------------------|
| `dispatcher.service`   | Scratch build orchestrator. Owns the UDS API.         | --                | UDS from `data/config/dispatch.toml`            |
| `dispatch-web.service` | Read-only web UI over dispatcher + designer journals. | dispatcher, designer-api, license-api (soft) | `192.168.1.200:8081`             |
| `designer-run.service` | Autonomous recipe-crafting runner loop.               | dispatcher (soft) | --                                              |
| `designer-api.service` | RBAC-gated HTTP approval surface over the journal.    | designer-run (soft) | UDS `data/state/designer-api.sock`            |
| `license-api.service`  | RBAC-gated HTTP review surface over the license corpus. | --              | UDS `data/state/license-api.sock`             |
| `malware-api.service`  | RBAC-gated HTTP review surface over the malware journal. | --             | UDS `data/state/malware-api.sock`             |

"Soft" dependency = `Wants=` + `After=` -- order is enforced at start, but restarting a producer does not cascade and tear down its consumers.

The "Depends on" column tracks which sockets a unit *consumes*: `dispatch-web` proxies to all three (dispatcher `api.sock`, `designer-api.sock`, `license-api.sock`), `designer-run` calls the dispatcher API, and the rest only *expose* a socket. `upstream-watcher` spawns its own `designer-mcp` subprocess rather than consuming a peer's socket, so it carries no ordering edge. Caveat: `After=` orders process *launch*, not socket *readiness* -- under `cargo run` (compile-then-bind, `Type=simple`) a consumer can still come up before the producer's socket is listening. dispatch-web's proxy tolerates this (lazy per-request connect; a missing socket is a clean per-route error, not a crash). An enforced barrier needs `Type=notify` + `sd_notify` or socket activation -- deferred (see Known limitations).

`designer-api` reads the journal it serves and verifies bearer tokens with the public key at `data/keys/auth.pub.hex` (prod) or `data/keys/auth-dev.pub.hex` (dev) -- the counterpart of the seed dispatch-web mints from. dispatch-web proxies `/designer/v1/*` to this socket. See [`../docs/design/rbac.md`](../docs/design/rbac.md).

## How they're wired

All units share:

- `WorkingDirectory=%h/git/urlinux`
- `ExecStart=%h/.cargo/bin/cargo run -p <crate> --bin <bin> -- <args>` -- intentional. We're still iterating on these crates, so each unit start re-compiles. Once a crate is stable, flip to a release binary path.
- `Restart=on-failure`, `RestartSec=2`
- `Environment=RUST_BACKTRACE=1`
- `KillSignal=SIGTERM`, `TimeoutStopSec=10`

## Data tree selection

Every path a unit touches derives from one variable, `URLINUX_DATA_ROOT`:

- Each unit carries `Environment=URLINUX_DATA_ROOT=%h/git/urlinux/data` -- the in-repo default.
- Each unit also reads `EnvironmentFile=-%h/.config/urlinux/deploy.env`; settings from the file override the `Environment=` default, and the leading `-` makes a missing file a no-op.
- `make install-units` (re)writes `deploy.env` from the Makefile's `DATA_ROOT`, so `make init install-units enable DATA_ROOT=/srv/foo` deploys against a custom tree end to end. Plain `make install-units` pins the default.
- The contract is bidirectional: the Makefile reads `deploy.env` back as `DATA_ROOT`'s default, and CLI binaries resolve an omitted `<data-dir>` from it (deploy-env crate; precedence: explicit argument > `URLINUX_DATA_ROOT` env > `deploy.env`). One file, one root, units / make targets / CLIs all agree.

The active root is always inspectable: `make help` (first line names the root and its source), `systemctl --user show -p Environment dispatcher`, plus `cat ~/.config/urlinux/deploy.env`.

## Daily usage

```
systemctl --user start dispatcher.service
systemctl --user start dispatch-web.service designer-run.service
systemctl --user status dispatcher.service
systemctl --user restart dispatcher.service
systemctl --user stop designer-run.service

journalctl --user -u dispatcher.service -f
journalctl --user -u dispatch-web.service --since "10 min ago"
```

To bring up the whole dev stack in one go:

```
systemctl --user start dispatch-web.service designer-run.service designer-api.service
```

(dispatcher.service is pulled in by the `Wants=` lines.)

To auto-start on login:

```
systemctl --user enable dispatcher.service dispatch-web.service designer-run.service designer-api.service
loginctl enable-linger sofar    # only if you want them up before login (optional)
```

## Editing a unit

Unit files are committed in this repo under `systemd/`. The user-units directory `~/.local/share/systemd/user/` only holds symlinks back to them. Workflow:

1. Edit the file under `/home/sofar/git/urlinux/systemd/<name>.service`.
2. `systemctl --user daemon-reload`.
3. `systemctl --user restart <name>.service`.

Never edit the symlink target via `systemctl --user edit` -- that creates a drop-in override under `~/.config/systemd/user/<name>.service.d/` that masks the repo file silently.

## Adding a new unit

1. Drop `<name>.service` in `/home/sofar/git/urlinux/systemd/`.
2. `ln -s /home/sofar/git/urlinux/systemd/<name>.service ~/.local/share/systemd/user/`.
3. `systemctl --user daemon-reload`.
4. Add a row to the inventory table above.

If the new unit needs the dispatcher, copy the `Wants=` + `After=` block from `dispatch-web.service`.

## One-off scripts (not under systemd)

These are foreground / interactive helpers, not background daemons. They keep their shell-script form:

- `designer-review.sh` -- interactive TUI; runs in foreground in your terminal.
- `designer-run.sh` -- the original ad-hoc runner script. Superseded by `designer-run.service` but kept for one-off "run designer in this terminal so I can watch stdout directly" use. Don't run both at once.
- `designer-run.sh` and `designer-review.sh` will eventually be retired once the systemd units cover the workflows entirely.

## Known limitations

- `cargo run` keeps cargo as PID 1 of the cgroup; the actual binary is a child. Stop time is bounded by `TimeoutStopSec=10`. For release-mode runs, switch `ExecStart` to a direct path under `target/release/` and drop the cargo layer.
- No health checks beyond "the process is running". Adding `Type=notify` + `sd_notify` from each daemon would tighten this -- deferred until we feel the pain.
- dispatch-web binds to `192.168.1.200:8081` (LAN-visible). If your dev host's address changes, edit `dispatch-web.service` and restart.
