# System trigger ruleset

The trigger ruleset replaces RPM scriptlets that historically did "regenerate this cache when X changes." Ruleset is fixed, system-owned, RFC-managed. Packages don't author triggers -- they just drop files where triggers watch.

## Shape

A trigger is `(watch-glob, command)`. After every package transaction (install, upgrade, remove), the trigger runner:

1. Computes which watched globs were affected by the transaction.
2. Runs the corresponding commands, each in a sandbox.
3. Records success/failure; failures are surfaced but don't roll back the transaction.

## Default ruleset (initial)

```
/usr/lib*/lib*.so*                       -> ldconfig
/usr/lib/modules/*                        -> depmod -a
/usr/share/icons/**                       -> gtk-update-icon-cache <theme>
/usr/share/applications/**                -> update-desktop-database
/usr/share/mime/**                        -> update-mime-database /usr/share/mime
/usr/share/glib-2.0/schemas/**            -> glib-compile-schemas /usr/share/glib-2.0/schemas
/usr/share/man/**                         -> mandb -q
/usr/share/fonts/**                       -> fc-cache -f
/etc/pki/ca-trust/source/**               -> update-ca-trust
/usr/lib/dconf/db/**                      -> dconf update
/usr/share/selinux/packages/*.pp          -> semodule -i
/usr/lib/systemd/system/**                -> systemctl daemon-reload
/usr/share/info/**                        -> install-info / dir
/var/lib/texmf/**                         -> texhash
```

Additional triggers added by RFC: written proposal, design rationale, security review, then maintainer-team merge.

## Online vs prebaked execution

- **FHS install (online):** triggers run on the running system after the transaction commits. Failures are surfaced as warnings; the transaction itself is already committed.
- **Slice / OCI / disk image (offline):** triggers run *during composition*, in a sandbox against the staged tree. Generated cache files become part of the composed artifact. This is what makes offline composition reproducible -- the output is fully self-contained, with no first-boot trigger storm needed.

## Sandbox

Every trigger runs in a userns + landlock + seccomp sandbox with declared filesystem access (read `/usr`, write only its own cache target) and syscall allowlist. Triggers are trusted code (they ship with the OS) but sandboxed defensively.

## What's deliberately not in the ruleset

- Anything package-specific. If only one package needs an action, it doesn't belong here.
- Anything stateful that crosses transactions (DB schema migrations, config file format upgrades). Those belong in service first-run logic, not the trigger ruleset.
- Anything that requires user interaction. Triggers are headless.

## Governance

- Default ruleset is part of the OS (versioned, signed by TUF root).
- New triggers via RFC, reviewed by maintainer team.
- Forks may add triggers downstream, but contributing them upstream is preferred.
- Removing a trigger requires deprecation period + migration plan for downstream consumers.
