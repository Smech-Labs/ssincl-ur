% PKG-STATE(5)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-state - on-disk client state of an Ur Project system

# SYNOPSIS

`/var/lib/pkg/`

# DESCRIPTION

`pkg` records everything it knows about the local system under a single *state
root*, `/var/lib/pkg` by default, overridable with `pkg --state-root`.

The state root is not a database in the usual sense. It is a directory of
manifests plus a small amount of bookkeeping, so it can be read with ordinary
tools and survives a crash without a repair pass.

Everything under it is root-owned. Read-only commands that touch installed
state degrade gracefully when it is unreadable -- pkg-search(1) and pkg-set(1)
warn and continue with repository data only.

# LAYOUT

*installed/*
:   The installed set. One directory per installed subpackage:

    *installed/\<name>/\<subpkg>/manifest.toml*

    For a multi-installable package the version-release is a further component,
    which is what lets several kernels coexist:

    *installed/\<name>/\<subpkg>/\<version>-\<release>/manifest.toml*

    The manifest is the full package manifest as published: file list with
    modes, sizes, checksums and symlink targets; capabilities; payload digest.
    It is the authority for pkg-verify(1), pkg-repair(1) and pkg-query(1).

    A subpackage whose logical name contains a character a path cannot carry is
    escaped, for example *lang/en@boldquot* as *lang/en\\x40boldquot*.

*installed.staging/*
:   Transaction staging. Each in-flight transaction gets its own directory
    named *txn-\<pid>-\<n>*, containing:

    - *plan.toml*: What the transaction intends to add and remove.

    - *add/*: Manifests staged for the installed set, in the same
      *\<name>/\<subpkg>*[`/<variant>`] shape.

    - *backup/*: Manifests displaced by the transaction, in the same shape.

    - *applied*: A marker written once the transaction has committed, which is
      what tells recovery whether to roll forward or roll back.

    *installed.staging/* must be on the same filesystem as *installed/*; this
    is checked when the state root is opened, because the commit is a rename.

*index/*
:   Reserved for the path index. Created when the state root is opened, but
    currently empty: the "which subpackage owns which absolute path" map that
    backs `pkg search --file` and the transaction's ownership checks is built
    in memory from the installed manifests on each open. Do not put anything
    here.

*roots.toml*
:   The selection roots. Two arrays:

        packages = ["vim", "htop"]
        sets = ["console"]

    Package roots are recorded as typed, with no version: a bare name (*vim*)
    or a *name*`/`*subpkg* coordinate (*vim/enhanced*). Converge follows the
    pin. Set roots are bare set names, with no `+` sigil -- the sigil is worn
    only where a set is referenced. Written by the same transaction that
    changes the installed set, so a history record shows the roots that
    transaction left. See pkg-sets(7).

*history/*
:   One record per committed transaction, *\<seq>.toml*, and the installed set
    and roots right after it, *\<seq>.snap.toml*, *\<seq>* zero-padded to eight
    digits. The numbers are the ones pkg-history(1) lists and
    `/var/log/pkg.log` lines start with. Written by the commit itself, so a
    transaction is in history exactly when it is in *installed/*. Pruned to
    pkg.toml(5) `[history]`.

*.lock*
:   The store-wide advisory lock, held with flock(2). Two things must never run
    concurrently against one state root: orphan recovery and a live
    transaction. Opening the state root for writing takes the lock for the
    length of the recovery scan only; a transaction holds it from begin to
    commit or rollback. The kernel releases it when the holding process dies,
    which is exactly the case recovery exists for.

    Read-only commands never take it. Asking what is installed is not a
    privileged question, and a writer killed mid-commit holds no lock to wait
    on anyway; see **READING A TORN STATE** below.

*repo/*
:   The default single local repository, when the state root is also the
    repository root. Only used when nothing is configured in pkg-repos.d(5) and
    no `--repo-url` is given. Structure is described in
    pkg-repository-layout(7).

# CRASH RECOVERY

Opening the state root for writing scans *installed.staging/* for orphaned
*txn-\** directories left by a process that died mid-commit, and resolves each
to a coherent outcome from the presence or absence of the *applied* marker.
This runs unattended, under the store lock, on every such open. A read-only
open never repairs anything; see **READING A TORN STATE** below.

A transaction's roots, record and snapshot are staged beside its manifests and
land with them: recovery that rolls a transaction forward finishes moving them
into place, and one that rolls back restores the old *roots.toml* and drops the
record.

# READING A TORN STATE

A commit renames every removed subpackage out of *installed/* before it renames
any added one in, so for the length of that window the directory tree holds
neither side. It stays that way if the writer is killed, until some command
that writes runs recovery.

Read-only commands do not read the tree naively and do not wait for a lock.
When *installed.staging/* holds a *txn-\** directory with a *plan.toml* and no
*applied* marker, they reconstruct the state that transaction started from --
dropping its planned adds and reading its *backup/* manifests -- entirely in
memory. Nothing is written and no directory is created. So pkg-list(1),
pkg-query(1), pkg-verify(1) and the rest report the last coherent committed
state both while a transaction is in flight and after one was interrupted, and
they leave the repair to the next command that writes.

Two consequences worth knowing. A read-only command run against a store whose
staging area is unreadable, or whose *plan.toml* is corrupt, fails rather than
quietly reporting the torn tree. And a commit that lands while a read is in
progress may be reported as the state just before it -- stale, but coherent.

# COMPOSED ARTIFACTS

`pkg compose` puts a composed artifact's own state database inside the
artifact, at *\<output>/var/lib/pkg* by default, so the result is
self-contained: chroot it, tar it or boot it and it carries its own package
database. Override with `--state-dir`.

The path is the same one a live system uses, and that is the point: a composed
tree becomes a live system the moment someone boots it, and its `pkg` must not
have to be told where its own records are.

Every backend that materializes files records them, not only the FHS one. A
disk image composed with `pkg compose --composition` carries the same database
an install would have written; the two use the same transaction, so an image's
first `pkg upgrade` diffs against records in the shape it expects. An image
whose files are present and whose records are missing is not a lighter image,
it is a system that believes nothing is installed.

Selection roots are the exception: they are not recorded at compose time. By
the time a resolved closure reaches a composer, "asked for" and "pulled in" are
the same set, so nothing distinguishes them. The consequence is bounded --
pkg-autoremove(1) declines to act on an empty roots file rather than treating
every package as an orphan.

# EXAMPLES

## What is installed, straight from the filesystem

    ls /var/lib/pkg/installed/
    ls /var/lib/pkg/installed/gzip/

The supported way to ask the same question:

    pkg list
    pkg list --collapse=main

## Reading one installed manifest

    pkg query gzip --files --provides --requires

Or directly:

    head -40 /var/lib/pkg/installed/gzip/bin/manifest.toml

## Which selection roots this machine has

    cat /var/lib/pkg/roots.toml
    pkg list-sets

## Confirming no transaction is stuck

    ls /var/lib/pkg/installed.staging/

An empty directory is the healthy state. A leftover *txn-\** directory is read
over harmlessly by every read-only command and cleared by the next command that
writes, which recovers it under the lock:

    pkg autoremove --dry-run

## Operating on a state root that is not the live one

Useful against a mounted image, a staged tree, or a test fixture:

    pkg --state-root /mnt/image/var/lib/pkg list
    pkg --state-root /mnt/image/var/lib/pkg verify coreutils \
        --root /mnt/image

Note that `--state-root` selects which database to read and `--root` selects
which filesystem to check against; verifying an image needs both.

## Backing the state up before a risky change

    tar -C /var/lib/pkg -caf /root/pkgstate.tar.zst \
        installed roots.toml

## Composing a self-contained root and inspecting its database

    pkg compose root --output /srv/roots/minimal \
        --closure +console --trust-key "$PUBKEY"
    pkg --state-root /srv/roots/minimal/var/lib/pkg list

# SEE ALSO

pkg(1), pkg-install(1), pkg-verify(1), pkg-repair(1), pkg-query(1),
pkg-autoremove(1), pkg-compose(1), pkg.toml(5), pkg-repos.d(5), pkg-sets(7),
pkg-repository-layout(7)

*docs/components/pkg-state.md*, *docs/design/install.md*
