# autobuilder-classify

**Layer:** Autobuilder
**Sizing:** S (~2 weeks)
**Status:** Not started

## Purpose

Path-glob -> subpackage classification. Default ruleset (debug/debugsrc/rustlib/lib/dev/staticdev/doc/man/info/lang/bin/data) plus per-package override support. Emits the file-set per subpackage that the autobuilder turns into manifests. The separated debug tree under `/usr/lib/debug` (written by the strip pass, see `docs/design/debuginfo.md`) routes to a single `debug` subpackage, and the DWARF-referenced sources under `/usr/src/debug` (written by the same pass via `debugedit`) route to a `debugsrc` subpackage. The `lib` subpackage also collects dlopen modules in libdir subtrees and any otherwise-unclassified ELF, so an arch object never reaches the `data` catch-all (which is meant to be noarch). When a package emits both `bin` and `data`, an implicit same-version Requires from `bin` to `data` keeps a program's non-code payload installed with it.

## Position in architecture

- **Depends on:** pkg-format.
- **Depended on by:** autobuilder-core.

## Public API surface (planned)

```rust
pub struct Classifier { /* compiled rules */ }

pub fn default_classifier() -> Classifier;
pub fn from_overrides(default: &Classifier, overrides: &ClassifyOverrides) -> Classifier;

pub struct ArchNeutral { /* compiled globs */ }

pub fn default_arch_neutral() -> ArchNeutral;
pub fn arch_neutral_from_overrides(
    default: &ArchNeutral,
    overrides: &ClassifyOverrides,
) -> ArchNeutral;

pub struct ArchSpecific { /* compiled globs */ }

pub fn arch_specific_from_overrides(overrides: &ClassifyOverrides) -> ArchSpecific;

impl Classifier {
    pub fn classify(&self, files: &[FileEntry]) -> HashMap<SubpkgName, Vec<FileEntry>>;
}
```

Default ruleset (initial):

```
/usr/lib/debug/**                 -> debug
/usr/lib*/lib*-gdb.py             -> debug
/usr/src/debug/**                 -> debugsrc
/usr/lib/rustlib/**               -> rustlib
/usr/lib*/lib*.so.*               -> lib
/usr/include/**                   -> dev
/usr/lib*/*/include/**            -> dev
/usr/lib*/**/lib*.a               -> staticdev
/usr/lib*/lib*.so      [symlink] -> dev
/usr/lib*/*.so         [regular] -> lib
/usr/lib*/girepository-1.0/*.typelib -> lib
/usr/lib*/lib*.la                 -> dev
/usr/lib*/pkgconfig/**            -> dev
/usr/lib*/cmake/**                -> dev
/usr/lib*/**/*.o                  -> dev
/usr/share/aclocal/**             -> dev
/usr/share/man/**                 -> man
/usr/share/info/**                -> info
/usr/share/doc/**                 -> doc
/usr/share/locale/<L>/**          -> lang/<L>
/usr/bin/**, /usr/sbin/**, /usr/libexec/** -> bin
/usr/lib*/qt6/qml/**              -> lib
/usr/lib*/**           [elf]      -> lib
**                     [elf]      -> lib
default                           -> data
```

The `rustlib` rule routes the compiled Rust crate tree under
`/usr/lib/rustlib/<target>/lib/` (`.rlib`/`.rmeta`, and any proc-macro
`.so` a crate build stages there) to the `rustlib` subpackage. It is
ordered high, before the general `/usr/lib*` rules (which would otherwise
claim it, since `lib*` matches `lib`), and it captures artifacts that carry
no distinguishing extension rule of their own -- a `.rlib` is an `ar`
archive, not ELF, so it would otherwise fall to the `data` catch-all. The
subpackage is build-time only: crate libraries are link inputs for other
builds, never runtime payload, so `rustlib` stages into a build sysroot but
is dropped from runtime images (see `docs/design/rust-packaging.md`). NOTE:
`rust-std-static` also installs under `/usr/lib/rustlib/`, so this rule
routes std's own `.rlib`/`.rmeta` to a `rustlib` subpackage too -- the
intended, consistent outcome.

The `.a` and `.o` rules are depth-aware (`**`): a libdir subtree, not
just its top level, holds link-time inputs. glibc ships `crt1.o` and
`libc.a` at the libdir top, but gcc nests its entire private toolchain
tree (`crtbegin.o`, `libgcc.a`, plugin sonames, ...) under
`/usr/lib*/gcc/<triple>/<ver>/`, where shallow rules never reach. `**`
matches zero segments too, so one depth-aware rule claims both shapes.

The `/usr/lib*/*/include/**` rule catches the arch-dependent config header
a package installs beside its libdir and points at from its `.pc` with
`-I${libdir}/<pkg>/include`: `glibconfig.h`, `dbus-arch-deps.h`,
`graphene-config.h`, the `*mmconfig.h` family. They are headers, so `dev`,
but they carry no ELF and do not live under `/usr/include`, so without this
rule they fell to the noarch `data` catch-all -- where a recipe that
build-deps `pkgconfig:glib-2.0` never sees them, since that token pulls
`glib/dev`. The failure mode is quiet and misleading: `AM_PATH_GLIB_2_0`
compiles a test program, fails on the missing header, and blanks
`GLIB_CFLAGS`/`GLIB_GENMARSHAL`/`GLIB_MKENUMS`, while the
`PKG_CHECK_MODULES` check immediately after still passes. Exactly one
directory level before `include` is deliberate -- `/usr/lib/clang/21/include`
and python site-packages headers are a different question and stay put.

The `girepository-1.0` rule routes GObject-introspection typelibs to
`lib`. A typelib is the runtime blob `libgirepository` resolves a
namespace against, and it is architecture-specific, but it carries no ELF
header, so both `[elf]` nets below miss it and it would fall to the
noarch `data` catch-all. That placement is not merely untidy: consumers
reach a library through its soname, which pulls only that package's `lib`
subpackage, and nothing pulls `data` unless the package also emits `bin`.
A typelib in `data` is therefore absent on exactly the systems that need
it -- gnome-shell's greeter died with "Typelib file for namespace
'PangoCairo', version '1.0' not found" while `pango/lib` was installed
and `pango/data` was not. Fedora ships typelibs in the main arch package
alongside the library; Debian splits them into arch-dependent `gir1.2-*`
packages with explicit dependencies. This rule takes Fedora's placement,
which needs no per-recipe dependency edge.

The `qt6/qml` rule routes the whole Qt QML module tree to `lib`. A QML
module is a directory (`/usr/lib/qt6/qml/org/kde/plasma/core/`) holding the
plugin shared object together with its `qmldir`, `*.qmltypes`, and often
`*.qml`/`*.js` files, and the QML engine can only load it whole: without the
`qmldir` the import fails with `module "org.kde.plasma.core" is not
installed` even though the plugin `.so` is on disk. Before this rule the
`[elf]` backstop put the plugin in `lib` and the rest fell to `data`, so a
package reached only by soname autodep -- which pulls `lib` alone, since the
implicit `data` edge is `bin`-only -- shipped half a module. On a Plasma
system 45 module directories across 28 packages were stranded that way, and
plasmashell aborted at login. `.qmltypes` goes with the module rather than to
`dev`: it is read by tooling (`qmllint`, `qmlls`), but it lives in the module
directory and Fedora and Arch ship it with the runtime module. The rule sits
after the `bin` rules, because `lib*` matches `libexec`, and after the
`staticdev` and `.o` rules, so a static plugin archive or a leaked build
object inside the tree still routes by kind. Only the Qt 6 tree is covered.
No package in the live repos ships `/usr/lib*/qt5/qml` or `/usr/lib*/qml`, so
those paths are left unclaimed. A module with no plugin lands in `lib` too.
That `lib` is `noarch` when it holds no arch object. A bare-name install
takes `lib`, but a pull of `name/bin` alone does not: the implicit edge from
`bin` covers `data` only.

The two `[elf]` rules keep arch objects out of the noarch `data`
catch-all. The first claims dlopen modules in libdir subtrees (PAM
`security/`, glibc `gconv/`, p11-kit `pkcs11/`, perl/python extension
dirs), extensionless ELF helpers (bash builtins, `e2initrd_helper`), and
arch objects too deeply nested for the targeted rules (gcc's
build-id-less plugin sonames) that the shallow, name-keyed `.so` rules
miss. It is ordered AFTER every `/usr/lib*` dev rule (`.so` symlink,
`.la`, `pkgconfig`, `cmake`, `.o`), so the link-time surface still routes
to `dev` even though `.o` relocatables are themselves arch objects. Both
`[elf]` nets are ordered AFTER the `bin` rules so real executables still
route to `bin`: this matters for the first net too, because `lib*` matches
`libexec`, so `/usr/lib*/** [elf]` would otherwise claim the ELF helpers
under `/usr/libexec/` that belong in `bin`. The trailing net catches any
remaining arch object a prior rule did not claim, e.g. binutils cross-tools
under `/usr/<triple>/bin/`.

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
- No arch object reaches the `data` catch-all. The `[elf]` predicate
  matches a regular file whose contents are an architecture-specific
  binary object: ELF of any `e_type` (executables, shared objects, and
  `ET_REL` relocatables alike) or classic a.out. Membership is decided
  by a content scan of the staging tree (4-byte magic, in
  `autobuilder-core`), supplied to the classifier as an arch-object path
  set; it is NOT inferred from a GNU build-id. This is deliberate:
  relocatable `crt*.o` and unstamped plugin `.so`s carry no build-id, and
  a build done with stripping disabled or a seed/imported ELF would also
  lack the note. The content scan is independent of the strip pass, so
  the predicate holds regardless. It needs no pkg-format schema change --
  the set lives only in memory at classify time, never on the wire.
- An `ArchNeutral` glob subtracts from that set before the classifier
  sees it. A file it matches is an arch object by content but not by
  intent -- device firmware, a prebuilt sample or test binary shipped
  verbatim from the tarball -- so the `[elf]` rules skip it and it
  routes by path like any other payload. The same subtraction drives
  per-subpackage arch detection in `autobuilder-core`, so routing and
  the `noarch` stamp cannot disagree. `/usr/lib/firmware/**` is in the
  default set; recipes add to it via `[classify].arch_neutral`. See
  [`docs/design/arch.md`](../design/arch.md#override-path).
- `ArchSpecific` is the converse declaration and is consumed by
  `autobuilder-core`'s arch detection *only* -- the classifier itself
  never consults it. A file it matches carries none of the magic
  detection keys on but is built for one machine: a kernel inside an
  erofs image, a bare `bzImage`. It has no default set, and it does not
  belong in the `[elf]` path because a file with no arch magic was never
  in the arch-object set. It lives here so both halves of the
  arch question compile from one `ClassifyOverrides`. See
  [`docs/design/arch.md`](../design/arch.md#declaring-a-file-arch-binding).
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
