# autobuilder-classify

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Path-glob -> subpackage classification. Default ruleset (debug/lib/dev/staticdev/doc/man/info/lang/bin/data) plus per-package override support. Emits the file-set per subpackage that the autobuilder turns into manifests. The separated debug tree under `/usr/lib/debug` (written by the strip pass, see `docs/design/debuginfo.md`) routes to a single `debug` subpackage. When a package emits both `bin` and `data`, an implicit same-version Requires from `bin` to `data` keeps a program's non-code payload installed with it.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
pub struct Classifier { /* compiled rules */ }

pub fn default_classifier() -> Classifier;
pub fn from_overrides(default: &Classifier, overrides: &ClassifyOverrides) -> Classifier;

impl Classifier {
    pub fn classify(&self, files: &[FileEntry]) -> HashMap<SubpkgName, Vec<FileEntry>>;
}
```

Default ruleset (initial):

```
/usr/lib/debug/**                 -> debug
/usr/lib*/lib*-gdb.py             -> debug
/usr/lib*/lib*.so.*               -> lib
/usr/include/**                   -> dev
/usr/lib*/lib*.a                  -> staticdev
/usr/lib*/lib*.so      [symlink] -> dev
/usr/lib*/*.so         [regular] -> lib
/usr/lib*/lib*.la                 -> dev
/usr/lib*/pkgconfig/**            -> dev
/usr/lib*/cmake/**                -> dev
/usr/lib*/*.o                     -> dev
/usr/share/aclocal/**             -> dev
/usr/share/man/**                 -> man
/usr/share/info/**                -> info
/usr/share/doc/**                 -> doc
/usr/share/locale/<L>/**          -> lang/<L>
/usr/bin/**, /usr/sbin/**, /usr/libexec/** -> bin
default                           -> data
```

## Key invariants

- Every file ends up in exactly one subpackage.
- Rules evaluated in declared order; first match wins.
- A rule may be restricted to one entry kind (`[symlink]`/`[regular]`
  above); unrestricted rules match any kind. Needed where a path
  shape is ambiguous by name alone: an unversioned `lib*.so` is the
  linker alias when it is a symlink, but a libtool `-release` runtime
  object (gettext's `libgettextlib-0.26.so`) or dlopen plugin when it
  is a regular file. The regular-file arm deliberately drops the
  `lib` prefix requirement: any regular `.so` at the libdir top level
  is a runtime object (gettext's `preloadable_libintl.so` carries a
  DT_SONAME), and a soname provider must never ship from `data`.
- `<L>` placeholder in locale rule is captured and used in subpackage name.
- Empty subpackages (no files matched) are not emitted.

## Test requirements

- **Unit:** every default rule path; placeholder capture; multi-language locale; override application.
- **Property-based:** random file sets, verify total file count matches sum of subpackage file counts.
- **Real-world:** classify staging trees from >=10 real packages; verify intuitive subpackage splits.

## Acceptance criteria for MVP

- [ ] Default ruleset produces sensible splits for autotools, cmake, meson, cargo packages.
- [ ] Override mechanism works (per-package).
- [ ] Coverage >=95%.
