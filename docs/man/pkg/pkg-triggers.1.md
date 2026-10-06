% PKG-TRIGGERS(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-triggers - run or list the system trigger ruleset

# SYNOPSIS

`pkg triggers list`

`pkg triggers run` [`--changed` *PATH*]...

# DESCRIPTION

Triggers are the system-wide regeneration rules: the derived caches and
generated state that must be rebuilt when the files they summarize change.
ldconfig(8), depmod(8), systemd presets, the icon cache, the mime database, the
man database, the font cache.

Every rule has *watch* globs and a command. A package transaction fires the
rules whose globs match the paths it touched; this command is the manual entry
point to the same ruleset.

Triggers run after a transaction has already committed. A failure therefore
cannot roll anything back, which is why failures always surface as a warning
even with no `-v` at all -- an operator who never learns that a cache
regeneration failed is worse off than one who sees the warning.

A *skipped* rule is not a failure and gets no warning. The ruleset is
system-wide but no installation carries every tool it names; warning about an
absent *dconf* on a minimal image would bury the real failures. Skips appear in
the counts and from `-v` upwards.

# SUBCOMMANDS

## pkg triggers list

Prints the ruleset: rule name, watch globs, and the command it runs.

    ldconfig
      watch: /usr/lib*/lib*.so*
      run:   /usr/sbin/ldconfig
    depmod
      watch: /usr/lib/modules/**
      run:   /usr/sbin/depmod -a
    systemd-sysusers
      watch: /usr/lib/sysusers.d/**
      run:   /usr/bin/systemd-sysusers

## pkg triggers run

Runs rules now against the live system.

With no `--changed`, the *whole* ruleset runs, and the changed-path set offered
to it is every path owned by an installed package. That matters: several rules
take the changed paths as arguments, and with none given they would resolve to
zero arguments and silently do nothing.

With `--changed`, only rules whose watch globs match those paths run, exactly
as a package transaction touching them would.

`--changed` *PATH*
:   Restrict to rules matching this path. Repeatable.

A system with no state database yet -- a rescue shell, a half-built image --
degrades to an empty changed set rather than failing, so the unparameterized
rules, which is all such a system has, still run.

# OUTPUT

Quiet by default except failures:

    warning: trigger mandb failed: exit 1
        mandb: can't write to /var/cache/man: Read-only file system
    Triggers: 11 ran, 1 failed, 3 skipped

At `-v`, a line per rule with its verdict and duration; at `-vv`, the command
that ran; at `-vvv`, each rule's captured stdout and stderr.

# JSON

    {
      "ok": true,
      "kind": "triggers-run",
      "ran": 11, "failed": 0, "skipped": 3,
      "results": [ { "rule": "ldconfig", "status": "ok",
                     "ok": true, "ms": 412 } ]
    }

**triggers list** emits **kind: triggers-list**.

# EXAMPLES

## What rules exist

    pkg triggers list
    pkg --json triggers list | jq -r '.rules[].name'

## Regenerate everything

    pkg triggers run

The blunt instrument. Useful after a manual file drop, after restoring from a
backup, or on first boot of an image whose prebaked caches are stale.

## Regenerate only what one change affects

    pkg triggers run --changed /usr/lib64/libfoo.so.1
    pkg triggers run --changed /usr/share/applications/foo.desktop

## Several paths at once

    pkg triggers run \
        --changed /usr/lib64/libfoo.so.1 \
        --changed /usr/lib/modules/6.12.4/extra/foo.ko

## Which rules would a path fire

    pkg -v triggers run --changed /usr/share/icons/hicolor/index.theme

## Seeing what each rule actually ran

    pkg -vv triggers run 2>&1 | grep '\$'

## Seeing a failing rule's output

    pkg -vvv triggers run --changed /usr/share/man/man1/foo.1

## After a manual library install

    cp libfoo.so.1 /usr/lib64/
    pkg triggers run --changed /usr/lib64/libfoo.so.1

## Checking that a system's caches are consistent

    pkg --json triggers run \
      | jq -r '.results[] | select(.ok | not) | .rule'

## In a script

    if ! pkg --json triggers run > /tmp/triggers.json; then
      jq -r '.results[] | select(.ok | not) | .rule' /tmp/triggers.json
      exit 1
    fi

## Triggers fired by an ordinary transaction

No separate invocation is needed; transactions fire their own:

    pkg -v install fontconfig

The `triggers` lines at the end of the run are the same reporting.

# EXIT STATUS

0 when every rule that ran succeeded. 1 when any failed. Skipped rules do not
affect the exit status.

# SEE ALSO

pkg(1), pkg-install(1), pkg-upgrade(1), pkg-compose(1), ldconfig(8), depmod(8)

*docs/design/triggers.md*, *docs/components/triggers-core.md*,
*docs/components/triggers-runner.md*
