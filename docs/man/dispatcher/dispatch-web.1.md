% DISPATCH-WEB(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

dispatch-web - web UI and HTTP proxy for the dispatcher build host

# SYNOPSIS

`dispatch-web serve` [`--root` *DIR*] [`--listen` *ADDR:PORT*] [`--allow-host` *NAME*]... [`--designer-dir` *DIR*] [`--stage-repo` *DIR*] [`--scratch-root` *DIR*] [`--auth-verify-key-file` *PATH*]

`dispatch-web serve` [`--config` *PATH*] [`--socket` *PATH*] [`--listen` *ADDR:PORT*] [`--allow-host` *NAME*]...

`dispatch-web check-config` *PATH*

`dispatch-web version`

# DESCRIPTION

`dispatch-web` serves the build host's web dashboard and proxies the browser
to the dispatcher, designer-api, license-api, cve-api and malware-api, which
listen on Unix sockets only. The dashboard is read-only by default: proxied
reads carry a Viewer-role token that `dispatch-web` holds, and every write
needs the caller's own token.

It runs as `dispatch-web.service` under the `dispatch` user.

# LISTENER

The listener is `127.0.0.1:8081` unless the operator widens it. On a deployed
host, widen it in the `[web]` table of dispatch.toml(5), not in a unit
drop-in:

    [web]
    listen = "0.0.0.0:8081"
    allowed_hosts = ["ur-build.lan"]

then run `systemctl restart dispatch-web`. `--listen` overrides `listen`, and
`--allow-host` adds to `allowed_hosts`.

A request whose `Host` header names anything but localhost, this machine's
hostname or its first label, an IP literal, or an allowed host is refused with
421 Misdirected Request. That stops a web page in a LAN browser from reading
the dashboard by DNS rebinding. A browser that reaches the UI by a DNS name the
machine does not call itself needs that name in `allowed_hosts`.

Anyone who can reach a widened listener reads the dashboard. Widen it only on
a trusted network.

# COMMANDS

## serve (layout mode)

The default. Every path comes from the deployment layout: the dispatcher
socket under `/run/dispatcher/`, keys, journals and repos under
`/var/lib/dispatcher/`, caches under `/var/cache/dispatcher/`, and the `[web]`
table of `/etc/dispatcher/dispatch.toml`. A missing `dispatch.toml` or `[web]`
table means the defaults. An unreadable or malformed file, an unknown key in
`[web]`, or an address that does not parse fails startup.

The Viewer token is read from `/var/lib/dispatcher/keys/viewer.token`; failing
that, one is minted in-process from the auth seed and renewed at half its
24-hour life. With neither, the server starts and dispatcher reads return 401.

`--root` *DIR*
:   Re-root the whole layout under *DIR*, for a test tree.

`--listen` *ADDR:PORT*
:   Bind address, overriding `[web] listen`.

`--allow-host` *NAME*
:   Accept *NAME* as a `Host` header, in addition to `[web] allowed_hosts`.
    Repeatable.

`--designer-dir` *DIR*
:   Read the designer journal from *DIR*`/journal.sqlite`.

`--stage-repo` *DIR*
:   Pin the trust and packages views to the repo at *DIR*.

`--scratch-root` *DIR*
:   Read scratch build output from *DIR*.

`--auth-verify-key-file` *PATH*
:   The token verify key, in place of the layout's.

## serve (explicit-config mode)

Selected by `--config` or `--socket`. Reads a standalone TOML config, by
default `/etc/dispatch/web.toml` (missing means defaults), and proxies only the
dispatcher socket. For development; a deployed host uses layout mode.

`--config` *PATH*
:   The config file.

`--socket` *PATH*
:   The dispatcher socket.

`--listen`, `--allow-host`
:   As in layout mode.

## check-config

Parse and validate an explicit-mode config file without starting the server.
Prints `ok` and exits 0, or prints the error.

## version

Print the version.

# EXIT STATUS

`0`
:   Success.

`1`
:   A runtime or configuration error.

`2`
:   A usage error: a missing or unknown subcommand or flag.

# FILES

`/etc/dispatcher/dispatch.toml`
:   The `[web]` table.

`/var/lib/dispatcher/keys/viewer.token`
:   A pre-minted Viewer token, used in preference to minting.

`/var/lib/dispatcher/keys/auth.seed`
:   The auth seed a Viewer token is minted from.

`/run/dispatcher/api.sock`
:   The dispatcher socket.

# EXAMPLES

Reach the UI from a laptop without widening the listener:

    ssh -L 8081:127.0.0.1:8081 build-host

then open `http://localhost:8081/`.

Try a wider bind once, without editing `dispatch.toml`:

    sudo -u dispatch dispatch-web serve --listen 0.0.0.0:8082 \
        --allow-host build-host.example.org

# SEE ALSO

dispatch.toml(5)

`docs/components/dispatch-web.md`, `docs/design/deployment-layout.md`
