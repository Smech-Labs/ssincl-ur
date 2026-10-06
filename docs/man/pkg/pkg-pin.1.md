% PKG-PIN(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-pin, pkg-unpin - hold packages at a build, or release them

# SYNOPSIS

`pkg pin` [*NAME*...]

`pkg unpin` *NAME*...

`pkg unpin --all`

# DESCRIPTION

`pkg pin` *NAME* holds each named package at the build installed now. It writes
`/etc/pkg/pins.d/local.toml`: the version and release, and the payload digest
of every installed subpackage. There is no separate hold: a hold is a pin at
the installed build. See pkg-pins.d(5).

A pin sits above every repository, so `pkg upgrade` leaves the name where it
is. A package that is not installed, a multi-installable one, and one whose
subpackages sit at different builds are refused. A name already pinned by
another file, such as a rollback's, is refused until that pin is released.

`pkg pin` with no names lists every local pin: the name, the pinned build, how
it compares with what the repositories name, its origin and its file.

`pkg unpin` removes the pins of the named packages, from whichever file holds
them, and deletes a file it leaves empty. `--all` removes every pin.

Both also delete a rollback's pins file whose rollback never committed.

# STAYING VISIBLE

A pin is how a machine stops receiving fixes for a package while every command
succeeds, so it is reported: pkg-upgrade(1) and pkg-check-update(1) list each
pinned package the repositories would move, as held by a pin (which
`check-update` does not count as an available update), and pkg-list(1) shows
`pins.d` as its repository.

# NOTHING WALKS PAST A PIN

`pkg install` name`=`version, `pkg upgrade --to`, an offline or bundle upgrade,
and a rollback all refuse to move a pinned package off its pin, naming the
file. `--force` does not override it: release the pin first.

# OPTIONS

`--all`
:   (`unpin`) Release every local pin.

All global options apply, including `--pins-dir`; see pkg(1).

# EXAMPLES

    pkg pin openssl
    pkg pin
    pkg upgrade            # openssl is reported as held by a pin
    pkg unpin openssl

# SEE ALSO

pkg-rollback(1), pkg-upgrade(1), pkg-pins.d(5), pkg-chain(7)
