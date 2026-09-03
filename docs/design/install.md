# Install model

**Pure declarative. No scriptlets, ever.**

This is the most contentious of the Ur Project's design choices, and the most load-bearing. Per-package install-time code (scriptlets in RPM, maintainer scripts in deb) is rejected entirely. All install-time effects must be expressible through one of the mechanisms below.

## Mechanisms

### 1. File placement at FHS paths

Drop files where they belong. The package manager extracts the payload directly to `/usr/...`, `/etc/...`, etc.

### 2. systemd primitives

- **`sysusers.d`** -- packages drop `/usr/lib/sysusers.d/<name>.conf`; systemd creates users at first activation. No `useradd` from scriptlet.
- **`tmpfiles.d`** -- packages drop `/usr/lib/tmpfiles.d/<name>.conf`; systemd-tmpfiles creates `/etc`, `/var`, runtime directories on first use.
- **`systemd-preset`** -- packages drop `/usr/lib/systemd/system-preset/<name>.preset`; systemd decides enabled-by-default state.
- **`/usr/share/factory/`** -- default `/etc` content; systemd-tmpfiles populates from factory on first boot.

### 3. System-level trigger ruleset

A fixed set of triggers, owned by the OS, runs after any package transaction. Each trigger watches a path and runs a known command:

| Watch | Command |
|---|---|
| `/usr/lib*/lib*.so*` change | `ldconfig` |
| `/usr/lib/modules/*` change | `depmod` |
| `/usr/share/icons/**` change | `gtk-update-icon-cache` per theme |
| `/usr/share/applications/**` change | `update-desktop-database` |
| `/usr/share/mime/**` change | `update-mime-database` |
| `/usr/share/glib-2.0/schemas/**` change | `glib-compile-schemas` |
| `/usr/share/man/**` change | `mandb` |
| `/usr/share/fonts/**` change | `fc-cache` |
| `/usr/share/ca-certs/**` change | `ca-trust generate` |
| `/usr/lib/dconf/db/**` change | `dconf update /usr/lib/dconf/db` |
| `/usr/share/selinux/packages/*.pp` change | `semodule -i` |
| `/usr/lib/systemd/system/**` change | `systemctl daemon-reload` |

The ruleset is governed by RFC; new triggers go through written review. Packages do not reach into this list -- they just drop files at the watched paths.

## Trigger timing

- **FHS install (online):** triggers run on the live system after the transaction commits.
- **Slice / OCI / disk-image (offline):** triggers run during composition, in a sandbox against the staged tree. Generated caches bake into the output. The target system never runs them.

This makes offline composition reproducible: same inputs -> same outputs, including cache contents.

## What scriptlets used to do, and where it went

| Old scriptlet purpose | New mechanism |
|---|---|
| `useradd`, `groupadd` | `sysusers.d` |
| Create `/var/lib/foo` | `tmpfiles.d` |
| `systemctl enable foo` | `systemd-preset` (decides default) + drop unit file |
| Default config in `/etc` | `/usr/share/factory/` + tmpfiles |
| Run `ldconfig` | system-level trigger |
| Run `update-mime-database` | system-level trigger |
| Database engine major upgrade | **NOT the package manager's job** -- admin runs explicit migration tooling, with downtime. |
| First-run bootstrap (machine-id, host keys) | systemd / service first-run |

## Multi-version support

**Kernel-style opt-in.** Most packages are single-instance (path collisions resolve to one version). Packages tagged `multi-installable = true` in their manifest get versioned install paths and can coexist. Common cases: kernels, gcc, python interpreters, jdk. Default is single-instance.

## Atomicity

Minimal guarantees on FHS install:

- Metadata DB stays transactional (per-package directory rename atomically into `/var/lib/pkg/installed/`).
- File-level install into `/usr` is best-effort with backup of replaced files.
- For real atomic rollback, the answer is **"use slices."** Compose to a slice and stack it.

This is honest positioning: FHS install mode trades atomicity for compatibility. If you want bulletproof rollback, the slice composition target gives it.

## Removal: GC-style safety

Refuse to remove a package whose libraries are still referenced. Three classes of "roots":

1. **Installed binaries** -- DT_NEEDED across all installed ELFs.
2. **Currently running processes** -- files mapped via `/proc/<pid>/maps`.
3. **Loaded kernel modules** -- via `lsmod` for kernel-side deps.

Override with `--force` (see "The one override" below). "No guarantees" caveat: `dlopen`, plugin paths, language module systems (Python imports, Ruby gems, Node modules) escape DT_NEEDED. Mitigation lives in language-ecosystem-specific tooling, not the core GC.

The same scan answers `needs-restart` after upgrade -- if a process maps an old library that's been replaced, the process needs a restart to pick up the new one.

**Replacement is not removal.** All three roots are asked about a *removal*, and the old side of an upgrade only looks like one. A blocker whose subject the post-state still supplies has lost nothing: the soname is still provided, the mapped path is still owned, the loaded module's `.ko` is still shipped at the same path. Those turn into the needs-restart class of signal rather than a refusal -- `needs-restart` for a process on a replaced library, `needs-reboot` for a loaded kernel module whose file was overwritten under it. A kernel *version* bump is the case that still blocks: it moves `/usr/lib/modules/<ver>/` wholesale, so the running kernel's modules really are being taken away.

The line is drawn by path, not by "is this an upgrade". Keeping every in-use upgrade a refusal is what trains an operator to type `--force` by reflex, and that costs the mechanism the removals it exists to catch.

## The one override

There is exactly one override flag, `--force`, and it means **"I know, do it anyway."** It is `--yes` with teeth: not "skip the prompt" but "proceed past the refusal."

This is a deliberate stand against the RPM surface, where the same intent is spread across `--nodeps`, `--force`, `--replacefiles`, `--replacepkgs`, `--oldpackage`, `--justdb` and more. Every one of those is the operator saying the same thing, and every one of them is a separate thing to learn, to remember, and to get wrong. An operator who has decided to proceed should not then have to diagnose *which kind* of proceeding they need -- the diagnosis is the machine's job, and the machine already did it, which is why it refused. So: one flag, every refusal, no matter which layer raised it.

What `--force` overrides, across every mutating verb:

- **Resolution.** A dependency nothing provides, a dependency no candidate version satisfies, an explicit `Conflicts` between two members of the closure, a removal an installed dependent still needs. The unsatisfiable edge is dropped and the rest of the closure installs.
- **Pre-flight GC.** The three reference roots above.

What it does not override, because these are not safety refusals and forcing them yields nothing coherent: a package the repo does not have, a package the operator named that cannot be placed at all, a `Hold` (release it instead -- a standing operator instruction is not something a later flag should quietly outrank), and malformed metadata.

Two invariants make the flag safe to hand to an operator:

- **Overrides are reported, never silenced.** Everything bypassed is named -- resolution overrides in the plan, before the confirm prompt, so the operator approves the damage instead of discovering it; GC blockers on `TxResult.overridden_blockers`, live at apply time.
- **`--force` never implies `--yes`.** It is the one input that makes an otherwise-quiet command prompt: at `confirm = "dangerous"` and the default `"destructive"`, passing it is itself what triggers the confirmation. Only an explicit `--yes` or `confirm = "none"` waves it through. The flag says you already know; the prompt is where you say so.

## State store

Plain transactional file layout under `/var/lib/pkg/installed/<name>/`:

- The stripped `.pkg-meta` for each installed package.
- A small derived path-->-package index in `/var/lib/pkg/index/` (treated as cache; nuke and rebuild on suspicion).

No DB engine. Greppable, auditable, recoverable by walking the directory.

### One state root, everywhere

`/var/lib/pkg` is the state root for a live system **and** for anything composed:
`pkg --state-root` defaults to it, `pkg install` writes it, and every compose
backend records into `<root>/var/lib/pkg` inside the artifact it produces.

The single path is the rule, not a coincidence, because a composed artifact
becomes a live system the moment someone boots it. If the two differed, an image
would carry a database its own `pkg` does not look at, and the failure mode is
quiet: the system boots, serves, and reports that nothing is installed. That is
not hypothetical -- the client defaulted to `/var/lib/urlinux` while composed
roots used `/var/lib/pkg` until 2026-08-11, and disk images recorded nothing at
all. Both are fixed; the invariant that prevents a recurrence is that there is
one path and no backend chooses its own.

Recording is part of materializing, not a step a backend may skip. A backend
that lays down files without committing them has produced a system that believes
it is empty: `pkg list` answers nothing, and `pkg upgrade` has no baseline to
diff against, so the artifact cannot update itself. Backends record through the
same transaction `pkg-install` uses, so a composed database and an installed one
are the same thing.

Selection roots (`pkg-sets.7`) are the documented exception: a resolved closure
has flattened "asked for" and "pulled in" into one set, so compose backends
record no roots. `pkg autoremove` declines to act on an empty roots file rather
than treating every package as an orphan -- see "Never act on absence of
information."
