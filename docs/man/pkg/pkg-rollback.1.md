% PKG-ROLLBACK(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-rollback - return the installed set to a recorded transaction

# SYNOPSIS

`pkg rollback` [`--to` *N*] [`--transient`] [`--dry-run`] [`--force`]

# DESCRIPTION

Without `--to`, undoes the newest transaction in pkg-history(1). With `--to`
*N*, returns to the state right after transaction *N*; `--to 0` on a machine
whose history starts at #1 returns to the state before it.

One transaction, which:

- installs every subpackage the target names at exactly its payload digest,
  whichever way that moves it;

- removes every installed subpackage the target does not name;

- sets the selection roots to the target's.

Builds are found as `pkg upgrade --to` finds them: the current sets of the
configured repositories first, then their superseded history. If any target
build is no longer served, the rollback is refused before anything changes,
naming each one.

The rollback is itself a numbered transaction. Undoing it is another rollback.

# PINS

Without pins, the next `pkg upgrade` would move everything back. So a rollback
writes `/etc/pkg/pins.d/rollback-<seq>.toml`, *\<seq>* being its own number.
The file pins every name whose target build differs from what the repositories
name, and the next upgrade reports those names as held by a pin. Release them
with `pkg unpin` (see pkg-pin(1)).

A rollback to a point before an earlier rollback removes that rollback's pins.
Any other pin that conflicts with the target refuses the rollback.

# REFUSALS

**The store changed outside pkg**
:   When the installed set is not what the newest transaction left, no recorded
    state describes where the machine is, and nothing is done.

**Beyond the history**
:   A number newer than or equal to the newest, or older than what retention
    kept; see pkg.toml(5) `[history]`.

**A build no repository serves**
:   Named, before anything changes.

# WHAT IS NOT ROLLED BACK

Files are rolled back; system state is not. Triggers have already run, and data
a newer version migrated stays migrated. Edited files under `/etc` follow the
usual rules: your edits stay, and a changed default lands as *.pkgnew*. An
atomic rollback is what slice and image deployments are for.

# OPTIONS

`--to` *N*
:   Return to the state right after transaction *N*.

`--transient`
:   Pin nothing. The output says how many packages the next `pkg upgrade` moves
    forward again. For trying whether an older build helps.

`--dry-run`
:   Print the plan; change nothing.

`--force`
:   Proceed past removal blockers: a running process maps an outgoing file, a
    kernel module is loaded. Never past a pin.

All global options apply; see pkg(1).

# CONFIRMATION

A rollback can remove packages, so it prompts at the default `confirm` level of
`destructive`.

# JSON

The plan document of pkg-upgrade(1), plus `rollback_to`, `pin` (names to pin)
and `unpin_files` (earlier rollbacks' pins it removes).

# EXAMPLES

    pkg history -n 5
    pkg rollback --dry-run
    pkg rollback
    pkg rollback --to 41
    pkg unpin --all

# SEE ALSO

pkg-history(1), pkg-pin(1), pkg-upgrade(1), pkg-pins.d(5)

*docs/design/history.md*
