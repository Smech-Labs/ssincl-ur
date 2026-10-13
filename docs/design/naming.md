# Naming and versioning

## Path-component naming

Package identity *is* a tuple of path components. No `-` as a structural separator anywhere. Parsing is `split('/')`, never ambiguous.

```
gcc/bin/13.2.0/1/x86_64/pkg-meta
gcc/lib/13.2.0/1/x86_64/pkg-meta
gcc/dev/13.2.0/1/x86_64/pkg-meta
python3-requests/data/2.31.0/1/noarch/pkg-meta
```

Schema: `<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.

Why path-component:

- The CDN URL *is* the package coordinate. No string parsing layer.
- The `name` itself can freely contain `-` (since `-` isn't a separator).
- Repository layout = identifier scheme. No translation step.
- Subpackage convention generalizes naturally to nested subpackages (`lang/de_DE`, `tests/integration`).

## The subpkg slot is never elided

Every coordinate carries an explicit subpkg component. No optional subpkg level, no shorthand form.

Why: parser uniformity. `gcc/13.2.0` vs `gcc/lib/13.2.0` -- the parser would have to disambiguate "is `13.2.0` a version or a subpkg?" using regex heuristics. With the slot always filled, the path is unambiguous: position 1 is always subpkg.

There is no `main` subpackage and no other role-word: every subpkg name describes its contents (`bin`, `lib`, `data`, ...). Empty subpackages are dropped at build time, so which subpackages a package emits follows mechanically from which files it installs.

## Versioning: RPM EVR shape, epoch dropped

`<version>-<release>` per the RPM tradition, but **no epoch**. Epoch is rarely used correctly anyway, and its handling is a frequent source of bugs.

- **`version`** -- upstream's version string. Use as-is where parseable.
- **`release`** -- monotonic integer. Bumped when the same upstream tarball is repackaged (patch updates, autobuilder template fixes, classify rule changes that affect file lists).

Comparison via `rpmvercmp` semantics. Well-understood, robust against weird upstream versioning (date-stamped, hash-suffixed, alpha/beta/rc).

Handling a version that sorts *lower* than what we already shipped, without an epoch, is covered in [`downgrades.md`](downgrades.md).

## Subpackage naming convention

Default subpackages emitted by the autobuilder:

| Subpkg | Contents |
|---|---|
| `bin` | `/usr/bin/**`, `/usr/sbin/**`, `/usr/libexec/**` (executable programs) |
| `lib` | `/usr/lib*/lib*.so.*` (versioned shared library files) |
| `dev` | `/usr/include/**`, `/usr/lib*/pkgconfig/**`, `/usr/share/pkgconfig/**`, unversioned `.so` symlinks |
| `staticdev` | `/usr/lib*/lib*.a` |
| `doc` | `/usr/share/doc/**` |
| `man` | `/usr/share/man/**` |
| `info` | `/usr/share/info/**` |
| `lang/<L>` | `/usr/share/locale/<L>/**` per-locale translations |
| `locale/<name>` | optional, by classify override: one compiled locale, `/usr/lib/locale/<name>.utf8/**` (glibc) |
| `debug` | `/usr/lib/debug/**` (separated debug data, see [`debuginfo.md`](debuginfo.md)) |
| `debugsrc` | `/usr/src/debug/**` (DWARF-referenced sources, see [`debuginfo.md`](debuginfo.md)) |
| `data` | The default: anything not classified elsewhere |
| `server` | optional, by classify override: the listening daemons and their units, config and accounts |
| `tests` | optional, when a probe declares them separable |

When a package emits `data`, the autobuilder adds an implicit same-version `Requires` from `bin` and from `lib` to `data`: a program's or library's non-code payload (`/usr/share`, `/etc`, ...) always installs with it, while data-only consumers can still take `data` alone. The package's license texts (`/usr/share/pkg-licenses/<name>/`) always ship in `data`, which is created license-only when the build produced no other `data` content, so every runtime install carries the texts its manifests name. A crate package whose only subpackage is `rustlib` keeps its texts in `rustlib` instead.

Per-package classify overrides can introduce new subpackages or reassign files.

### Server daemons in a package that also ships a client

A package whose tarball builds both ends of a protocol splits the listening
side into `server`: the daemons, their units, their config, and the accounts
they need. samba (`smbd`, `nmbd`, `winbindd`), krb5 (the KDC), openssh
(`sshd`), and nfs-utils (`rpc.nfsd` and the exporter) all do this.

```toml
[[classify.prepend]]
pattern = "usr/bin/sshd"
target = "server"
```

`server` is a content class a **bare name never installs** -- unlike
`bin`/`lib`/`data`, which are the package's runtime content
([`pkg-cli.md`](../components/pkg-cli.md), "Subpackage expansion"). A daemon
changes what the machine *is*, so it is asked for by name (`openssh/server`)
or opted into wholesale via `[install] include_subpkgs`. Without that rule the
split bought nothing: `pkg install samba` for `smbclient` took `smbd` straight
back, and so did every set naming samba.

Split by *what listens*, not by what an administrator uses: `smbstatus` and
`smbcontrol` are server-side management and belong with the daemon, while
`exportfs` administers a running NFS server and goes with `rpc.nfsd`. A tool
that talks to a remote service over the network is a client and stays in `bin`.

### Interpreter-requiring scripts in an otherwise-compiled package

A compiled package that also ships a stray Python helper hands its whole `bin`
a runtime `interp:/usr/bin/python3` requirement, so installing the C program
drags in an interpreter. Split the script out, naming the subpackage after the
interpreter it pulls in:

```toml
[[classify.prepend]]
pattern = "/usr/bin/lsusb.py"
target = "python"
```

The interp dependency follows the script, `bin` stays interpreter-free, and
whoever wants the script installs `<name>/python` and accepts python3 with it.
That holds only because a **bare name never installs these classes either**,
for the same reason as `server`: otherwise the split is undone the moment
anyone names the package. It was, until the rule covered them -- gnome-shell,
mutter and power-profiles-daemon each split one script out, a bare name took
it straight back, and a GNOME image carried all of CPython (98 MB compressed,
live-usb, 2026-09-21) for three helper scripts totalling 74 KB.

| Subpkg | Split out when `bin` would otherwise require |
|---|---|
| `python` | `/usr/bin/python3` |
| `perl` | `/usr/bin/perl` |
| `bash` | `/usr/bin/bash` |
| `lua` | `/usr/bin/lua` |

Plain `#!/bin/sh` scripts are the exception and do not warrant a split: `sh` is
present on any usable system. Note that `bash` is what currently *provides*
`/usr/bin/sh`, so splitting a bash-specific script buys nothing today -- it
matters for a minimal composition that would rather satisfy `sh` from a
lighter shell and not carry bash at all.

`data` is *not* the place for any of these, even though unclassified script
content otherwise lands there: `bin` implicitly Requires `data` (above), so the
interpreter dependency would come straight back transitively.

### Compiled locales

glibc compiles each UTF-8 locale into its own `locale/<name>` subpackage
(`glibc/locale/de_DE`, `glibc/locale/sr_RS-latin` for `sr_RS.utf8@latin`),
about 3 MB each and 930 MB for all of them. A bare name never installs
`locale`: every set and composition names bare `glibc`, so without the rule
each one would carry every locale. An image asks for the ones it wants
(`glibc/locale/en_US`), and the `+locale-*` sets group them by region.

Each subpackage's `arch` is detected from its file contents, not inherited from the package-level arch. A subpackage with no arch-specific binary content (`doc`, `man`, `lang/<L>`, pure data) is emitted as `noarch`. See [`arch.md`](arch.md) for the detection rule.

## Filenames inside repos

The `pkg-meta` file is always literally named `pkg-meta`. Likewise `pkg-data`. The full package coordinate is the directory path containing them.

Examples of what filenames look like in the repo:

```
pkgs/gcc/bin/13.2.0/1/x86_64/pkg-meta
pkgs/gcc/bin/13.2.0/1/x86_64/pkg-data
pkgs/gcc/lib/13.2.0/1/x86_64/pkg-meta
pkgs/gcc/lib/13.2.0/1/x86_64/pkg-data
```

## Offline bundles

`.pkgtar` for offline bundles. `.pkgtar.zst` if zstd-compressed (recommended).
