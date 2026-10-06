% PKG-PINS.D(5)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-pins.d - local pins: packages this machine resolves to an exact build

# SYNOPSIS

`/etc/pkg/pins.d/*.toml`

# DESCRIPTION

Each file holds pins. pkg-pin(1) writes *local.toml*; pkg-rollback(1) writes
*rollback-\<seq>.toml*, *\<seq>* being the rollback's own transaction number.
An operator may write others by hand. Files are read in name order; the
directory is overridable with `pkg --pins-dir`.

The pins sit above every configured repository in the chain, so the first
answer for a pinned name is the pin. See pkg-chain(7).

# FORMAT

    # written by pkg rollback --to 47 (transaction #50)
    [[pin]]
    name = "openssl"
    version = "3.5.1"
    release = 2
    sha256 = { lib = "...", bin = "..." }
    origin = "rollback #50"

`name`
:   The package name. A pin covers every subpackage of the name, as a
    repository's pin does.

`version`, `release`
:   The build's label.

`sha256`
:   Subpackage to payload digest, for every subpackage known when the pin was
    taken. Two repositories can publish one version and release with different
    bytes; the digests decide which. A subpackage without a digest here
    resolves at the pinned label from the repository serving the others.

`origin`
:   Free text for people.

Unknown keys are an error. One name pinned twice, in one file or across two, is
an error naming both.

# RULES

**A pin is not a root**
:   It decides which build of an installed name. It neither installs the name
    nor keeps it from removal or pkg-autoremove(1).

**A pin outlives the repositories**
:   A name every repository dropped still resolves to its pinned build while
    some repository serves it, out of history if need be. When none does, the
    name is held and a warning says why; the pin is not dropped.

**A rollback's pins need their rollback**
:   *rollback-\<seq>.toml* is ignored, with a warning, when transaction
    *\<seq>* never committed: it is newer than the newest record, or the record
    of that number is not the rollback that names the file. The next `pkg pin`
    or `pkg unpin` deletes it. A record pruned from history does not unpin
    anything.

# SEE ALSO

pkg-pin(1), pkg-rollback(1), pkg-history(1), pkg-chain(7)
