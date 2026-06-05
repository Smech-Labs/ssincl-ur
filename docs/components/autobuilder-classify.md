# autobuilder-classify

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Path-glob -> subpackage classification. Default ruleset (debuginfo/libs/devel/static/doc/lang/main) plus per-package override support. Emits the file-set per subpackage that the autobuilder turns into manifests. The separated debug tree under `/usr/lib/debug` (written by the strip pass, see `docs/design/debuginfo.md`) routes to a single `debuginfo` subpackage.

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
/usr/lib/debug/**                 -> debuginfo
/usr/lib*/lib*.so.*               -> libs
/usr/include/**                   -> devel
/usr/lib*/lib*.a                  -> static
/usr/lib*/lib*.so                 -> devel
/usr/lib*/lib*.la                 -> devel
/usr/lib*/pkgconfig/**            -> devel
/usr/lib*/cmake/**                -> devel
/usr/share/aclocal/**             -> devel
/usr/share/man/**                 -> doc
/usr/share/doc/**                 -> doc
/usr/share/info/**                -> doc
/usr/share/locale/<L>/**          -> lang/<L>
/usr/bin/**, /usr/sbin/**         -> main
default                           -> main
```

## Key invariants

- Every file ends up in exactly one subpackage.
- Rules evaluated in declared order; first match wins.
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
