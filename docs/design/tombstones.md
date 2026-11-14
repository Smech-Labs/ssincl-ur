# Tombstones

A package the distribution drops on purpose has to leave the systems that
have it installed. Today it doesn't: `pkg upgrade` prints "held (no repo in
the chain pins these)" and keeps it forever, as it did for `repo-mirror`.
This document adds a tombstone, a signed statement that a name is gone, and
the client behaviour that acts on it.

## Why absence is not enough

The hold is deliberate and stays. A name with no pin is ambiguous: it may
have been dropped, or it may have moved to a repo this client does not
carry. Guessing "dropped" is how a system silently loses a package that only
moved. Of Base's 136 archived names, 42 are no longer pinned there because
they moved to Common. So a tombstone is never inferred from a missing pin. It
is stated, by the repo that published the package, inside the same signed
file as its pins.

## The statement

`provisional_pins.json` (and the blessed `pins.json`, when one is published)
gains a top-level `tombstones` object:

```json
"tombstones": {
  "upstream-watcher": {
    "since": "2026-11-20",
    "last": "0.4.2-3",
    "reason": "unused; no replacement"
  }
}
```

- `since`: the date the tombstone was first published, for display.
- `last`: the last version-release this repo published. A client removes
  only installed builds at or below it, so a newer local or third-party
  build of the same name is never touched.
- `reason`: one line shown to the user. Optional.

A name is never both pinned and tombstoned in one file; the producer refuses
to write that. The file is already a hash-pinned TUF target, so the
statement is signed with no new role.

The key is additive. Every client since at least 0.0.90 reads the pins file
as a JSON value and looks only at `pins`, so older clients ignore `tombstones`
and keep holding the package as they do today. The producer side can
therefore ship before the fleet has the client side. This is a pins-file
addition, not a manifest schema feature (see
[manifest-schema-register.md](manifest-schema-register.md)).

## Producer: the registry says it

A tombstone is written in the registry, in the same commit that removes the
recipe:

```toml
[[tombstone]]
name   = "upstream-watcher"
last   = "0.4.2-3"
reason = "unused; no replacement"
```

`last` is required: the version-release the package had when it was last
published, as written on the stone. It is stated, not derived, because the
derivation fails exactly when it matters. Once a name's builds are evicted
from `archive.json` (as `repo-mirror`'s are), the dispatcher has nothing to
derive it from. Stated, it is also what a reviewer sees in the commit.

The dispatcher's pin reconcile publishes each `[[tombstone]]` entry into the
primary repo's pins file, with `last` and `reason` copied as written and
`since` set by the first roll that carried it, then carried forward from the
observed file.

Rules the reconcile enforces:

- A tombstoned name must not also be a `[[recipe]]` in any registry the
  dispatcher carries. Re-adding the recipe is how a tombstone is undone; the
  entry has to be removed in the same commit, or the registry fails to load.
- A name tombstoned by one repo must not be pinned by another repo in the
  dispatcher's topology (it moved, so it is not gone).
- No pinned build anywhere in the topology may still need the tombstoned name.
  The closed check does not catch that, because it resolves against every
  build on disk, the tombstoned one included. So the reconcile refuses the
  tombstone and names the dependents.
- `last` must not be older than any build of the name the repo still holds:
  when `archive.json` has a newer one, the tombstone is refused, naming that
  build. Otherwise clients would keep the newer build as "not the
  tombstoning repo's". When the archive holds no build of the name, `last` is
  taken as written.
- An entry stays until the registry removes it. There is no expiry: a machine
  that skips upgrades for a year still learns of it.

The reconcile also reports names that left the registry without a
`[[tombstone]]` entry: on disk in `archive.json` or in the outgoing pointer,
pinned nowhere. Those are held on clients, and the report is what keeps that
from being forgotten. It starts with `repo-server` and `rust-loupe` (in
Common's archive and pinned nowhere today), and `repo-mirror` needs an entry
by hand: its builds are already evicted.

## Client: upgrade removes it

In `pkg upgrade`, an installed name that no repo in the chain pins, and that
a repo in the chain tombstones, is planned for removal instead of being held:

- **Every subpkg of the name goes**, but only installed builds at or below
  `last`. A newer build is held, with a note that it isn't the
  tombstoning repo's.
- **A local pin wins.** A name pinned in pkg-pins.d(5) is the operator's
  explicit choice and stays, with a note that it is tombstoned upstream.
- **Dependents block it.** If anything that stays installed needs the
  tombstoned name, it is held, naming the dependents. The reconcile refuses a
  tombstone that a pinned build still needs, so this only happens with
  local or third-party packages.
- **Roots go with it.** A tombstoned name that is a selection root is dropped
  from the roots in the same transaction, or every later upgrade would report
  it as a root it cannot install.
- **Its dependencies are left alone.** Anything installed only for the
  tombstoned package becomes an autoremove candidate, as after any removal;
  upgrade does not chase it.

The plan lists tombstoned packages apart from ordinary changes:

```
tombstoned upstream (will be removed):
  upstream-watcher 0.4.2-3   Sandcastle-Common, since 2026-11-20: unused; no replacement
```

Removing a tombstoned package never asks. It is the one removal `pkg` makes
without confirmation, at every `confirm` level and with or without a
terminal. A repository tombstones a package because the systems that have it
need it gone to work normally: it is in the way of what replaced it, or its
replacement arrives through the dependencies of the same upgrade. An upgrade
that stopped to ask -- and an unattended one cannot be answered -- would leave
the system in exactly the state the tombstone exists to end. The plan still
lists it, `--dry-run` shows it, and the history records it like any removal,
so `pkg rollback` can bring it back. Under `--json` the plan document carries
a `tombstoned` array.

An operator who wants to keep a tombstoned package pins it (pkg-pin(1)); the
pin is the explicit choice, and the upgrade then holds it with a note.
pkg-upgrade(1) says all of this to users in its own section: why the removal
does not ask, and how to keep the package if they must.

`stage-update` and `offline` apply the same rules. A scoped
`pkg upgrade <names>` acts only on tombstoned packages among the names it was
given.

## Other commands

- `pkg install <name>` of a tombstoned name fails, saying which repo
  tombstoned it, when, and why, instead of "no package named".
- `pkg info` and `pkg list --installed` mark an installed tombstoned package.
  `pkg check-update` counts a tombstoned package as a pending change.
- A package-set member that is tombstoned resolves as `tombstoned`, not
  `held (no pin in chain)`.
- `pkg rollback` to a state that had the package reinstalls it if the repo
  still holds the build. The next upgrade removes it again.

## Not covered

- **Installing a replacement.** A tombstone only removes. A replacement
  normally needs nothing more: the packages that used the old name now
  require the new one, so the same upgrade installs it through dependencies.
  A replacement nothing depends on (a renamed leaf application) would need a
  separate statement (`replaces`), not part of this design.
- **A package moving to a repo outside the dispatcher's topology.** The
  registry must not tombstone it. Its users add the new repo, and until they
  do it is held as today.
