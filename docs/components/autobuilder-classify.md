# autobuilder-classify

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Path-glob -> subpackage classification. Default ruleset (debug/lib/dev/staticdev/doc/man/info/lang/bin/data) plus per-package override support. Emits the file-set per subpackage that the autobuilder turns into manifests. The separated debug tree under `/usr/lib/debug` (written by the strip pass, see `docs/design/debuginfo.md`) routes to a single `debug` subpackage. The `lib` subpackage also collects dlopen modules in libdir subtrees and any otherwise-unclassified ELF, so an arch object never reaches the `data` catch-all (which is meant to be noarch). When a package emits both `bin` and `data`, an implicit same-version Requires from `bin` to `data` keeps a program's non-code payload installed with it.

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
/usr/lib*/**           [elf]      -> lib
/usr/bin/**, /usr/sbin/**, /usr/libexec/** -> bin
**                     [elf]      -> lib
default                           -> data
```

The two `[elf]` rules keep arch objects out of the noarch `data`
catch-all. The first claims dlopen modules in libdir subtrees (PAM
`security/`, glibc `gconv/`, p11-kit `pkcs11/`, perl/python extension
dirs) and extensionless ELF helpers (bash builtins, `e2initrd_helper`)
that the shallow, name-keyed `.so` rules miss. It is ordered AFTER every
`/usr/lib*` dev rule (`.so` symlink, `.la`, `pkgconfig`, `cmake`, `.o`),
which carry no build-id, so the link-time surface still routes to `dev`.
The trailing `[elf]` net is ordered AFTER the `bin` rules (so real
executables still route to `bin`) and catches any remaining ELF a prior
rule did not claim, e.g. binutils cross-tools under `/usr/<triple>/bin/`.

## Key invariants

- Every file ends up in exactly one subpackage.
- Rules evaluated in declared order; first match wins.
- A rule may be restricted to one entry kind (`[symlink]`/`[regular]`/`[elf]`
  above); unrestricted rules match any kind. Needed where a path
  shape is ambiguous by name alone: an unversioned `lib*.so` is the
  linker alias when it is a symlink, but a libtool `-release` runtime
  object (gettext's `libgettextlib-0.26.so`) or dlopen plugin when it
  is a regular file. The regular-file arm deliberately drops the
  `lib` prefix requirement: any regular `.so` at the libdir top level
  is a runtime object (gettext's `preloadable_libintl.so` carries a
  DT_SONAME), and a soname provider must never ship from `data`.
- No ELF object reaches the `data` catch-all. The `[elf]` predicate
  matches a regular file carrying a GNU build-id. This depends on the
  strip pass having stamped build-ids onto the file set before classify
  runs (see `docs/design/debuginfo.md`); the toolchain guarantees a
  build-id on every built ELF via `-Wl,--build-id=sha1`. A build done
  with stripping disabled, or a seed/imported ELF lacking the note,
  would not carry one -- the airtight alternative (an `is_elf` flag
  read from ELF magic at staging scan, independent of strip) is a
  pkg-format schema change deferred until strip-off splitting is a need.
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
