# Naming and versioning

## Path-component naming

Package identity *is* a tuple of path components. No `-` as a structural separator anywhere. Parsing is `split('/')`, never ambiguous.

```
gcc/main/13.2.0/1/x86_64/pkg-meta
gcc/libs/13.2.0/1/x86_64/pkg-meta
gcc/devel/13.2.0/1/x86_64/pkg-meta
python3-requests/main/2.31.0/1/noarch/pkg-meta
```

Schema: `<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.

Why path-component:

- The CDN URL *is* the package coordinate. No string parsing layer.
- The `name` itself can freely contain `-` (since `-` isn't a separator).
- Repository layout = identifier scheme. No translation step.
- Subpackage convention generalizes naturally to nested subpackages (`lang/de_DE`, `tests/integration`).

## `main` always present

Every package has a `<name>/main/...` form. No optional subpkg level.

Why: parser uniformity. `gcc/13.2.0` vs `gcc/libs/13.2.0` -- the parser would have to disambiguate "is `13.2.0` a version or a subpkg?" using regex heuristics. With `main` always present, the path slot is unambiguous: position 1 is always subpkg.

## Versioning: RPM EVR shape, epoch dropped

`<version>-<release>` per the RPM tradition, but **no epoch**. Epoch is rarely used correctly anyway, and its handling is a frequent source of bugs.

- **`version`** -- upstream's version string. Use as-is where parseable.
- **`release`** -- monotonic integer. Bumped when the same upstream tarball is repackaged (patch updates, autobuilder template fixes, classify rule changes that affect file lists).

Comparison via `rpmvercmp` semantics. Well-understood, robust against weird upstream versioning (date-stamped, hash-suffixed, alpha/beta/rc).

## Subpackage naming convention

Default subpackages emitted by the autobuilder:

| Subpkg | Contents |
|---|---|
| `main` | The default, including `/usr/bin/`, `/usr/sbin/`, anything not classified elsewhere |
| `libs` | `/usr/lib*/lib*.so.*` (versioned shared library files) |
| `devel` | `/usr/include/**`, `/usr/lib*/pkgconfig/**`, unversioned `.so` symlinks |
| `static` | `/usr/lib*/lib*.a` |
| `doc` | `/usr/share/man/**`, `/usr/share/doc/**` |
| `lang/<L>` | `/usr/share/locale/<L>/**` per-locale translations |
| `tests` | optional, when a probe declares them separable |

Per-package classify overrides can introduce new subpackages or reassign files.

Each subpackage's `arch` is detected from its file contents, not inherited from the package-level arch. A subpackage with no arch-specific binary content (`doc`, `lang/<L>`, pure data) is emitted as `noarch`. See [`arch.md`](arch.md) for the detection rule.

## Filenames inside repos

The `pkg-meta` file is always literally named `pkg-meta`. Likewise `pkg-data`. The full package coordinate is the directory path containing them.

Examples of what filenames look like in the repo:

```
pkgs/gcc/main/13.2.0/1/x86_64/pkg-meta
pkgs/gcc/main/13.2.0/1/x86_64/pkg-data
pkgs/gcc/libs/13.2.0/1/x86_64/pkg-meta
pkgs/gcc/libs/13.2.0/1/x86_64/pkg-data
```

## Offline bundles

`.pkgtar` for offline bundles. `.pkgtar.zst` if zstd-compressed (recommended).
