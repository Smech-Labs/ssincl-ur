% PKG-HISTORY(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-history - list the transactions this machine committed, or show one

# SYNOPSIS

`pkg history` [`--package` *NAME*] [`-n` *N*]

`pkg history info` *N*

`pkg history export` *N* [`--output` *PATH*]

# DESCRIPTION

Every transaction that changes the installed set or the selection roots gets a
number, a record of what it changed, and a snapshot of what was installed
afterwards, under `/var/lib/pkg/history/`. The same number starts its line in
`/var/log/pkg.log`. `pkg history` reads those records. It needs no privilege.

A transaction that changes nothing takes no number. Reinstalling the build that
is already installed is not a change.

## pkg history

Lists transactions, newest first: number, time (UTC), kind, user, a summary of
what changed, and the command as it was typed. The kind is the subcommand that
made the transaction: `install`, `remove`, `autoremove`, `upgrade`,
`upgrade-to`, `rollback`, `bundle-install`, `offline-apply`, `roots` (a
selection-root change with no package change), `compose` (the transactions a
composed image was built from) or `apply` (a caller that named none). The user
is the `sudo` caller when there was one.

A number marked `!` follows a change made outside `pkg`: the installed set it
started from is not the one the previous transaction left. A warning says so
when the installed set is not what the newest transaction left.

## pkg history info N

One transaction in full: the command, the user, both state digests, every
subpackage it installed (`+`), replaced (`~`) or removed (`-`) with the label
and payload digest on each side, the roots it added and dropped, and, for a
rollback, its target and the pins it wrote. It also says when the snapshot
after it has been pruned; a rollback onto it is then derived from a later
snapshot.

## pkg history export N

Writes the installed set right after transaction *N* as a pins file, the format
`pkg offline export-pins` writes. It feeds `pkg upgrade --to` or
`pkg offline bundle-create`.

# OPTIONS

`--package` *NAME*
:   Only transactions that installed, replaced or removed a subpackage of
    *NAME*, or added or dropped it as a root.

`-n`, `--limit` *N*
:   At most *N* transactions.

`--output` *PATH*
:   (`export`) Where to write. A directory, or a path ending in `/`, gets
    *\<hostname>.history-N.pins.toml*; anything else is used as given. Defaults
    to the current directory.

All global options apply; see pkg(1).

# RETENTION

pkg.toml(5) `[history]` sets how many records and snapshots are kept, 1000 and
50 by default. What is pruned can no longer be rolled back to. The newest is
always kept.

# JSON

    { "ok": true, "kind": "history", "records": [ ... ],
      "breaks": [ <N>, ... ], "drift_since": <N> | null }

`info` prints `history-record` with the record as stored; `export` prints
`history-export`. See *pkg-cli/JSON.md*.

# EXAMPLES

    pkg history -n 10
    pkg history --package openssl
    pkg history info 48
    grep ' #48 ' /var/log/pkg.log
    pkg history export 47 --output /root/

# SEE ALSO

pkg(1), pkg-rollback(1), pkg-pin(1), pkg-state(5), pkg.toml(5)

*docs/design/history.md*
