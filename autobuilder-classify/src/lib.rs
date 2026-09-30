//! Path-glob -> subpackage classifier for the Ur Project autobuilder.
//!
//! Given a slice of `pkg_format::FileEntry`, produces a deterministic map from
//! subpackage name to file lists. Rules are matched in declared order with the
//! first match winning; empty buckets are not emitted.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};

use pkg_format::FileEntry;

mod glob;

pub use glob::Pattern;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A fixed subpackage name, e.g. `"lib"` or `"dev"`.
    Fixed(String),
    /// A subpackage name built from the captured `<L>` segment, e.g. the
    /// `lang` prefix yields `lang/<L>` per the spec.
    Locale(String),
}

/// Entry kinds a rule can be restricted to. Some path shapes are
/// ambiguous by name alone: an unversioned `lib*.so` is a linker
/// symlink when it IS a symlink, but a libtool `-release` runtime
/// object (`libgettextlib-0.26.so`) or dlopen plugin when it is a
/// regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Symlink,
    Directory,
    /// A regular file whose contents are an architecture-specific binary
    /// object: ELF (any `e_type`, including `ET_REL` relocatables and
    /// shared objects with no build-id) or classic a.out. Used by the
    /// default ruleset to keep dlopen modules in libdir subtrees,
    /// extensionless ELF helpers, and build-id-less objects out of the
    /// noarch `data` catch-all. Membership is a *content* decision the
    /// caller supplies via [`Classifier::with_arch_objects`]; it is NOT
    /// inferred from the path or from a GNU build-id (relocatable
    /// `crt*.o` and unstamped plugin `.so`s have neither). Paths an
    /// [`ArchNeutral`] glob covers are subtracted from that set upstream,
    /// so firmware and prebuilt sample binaries never match here.
    ElfRegular,
}

/// One classification rule: a compiled path pattern plus its target,
/// optionally restricted to one entry kind (`None` = any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub pattern: Pattern,
    pub target: Target,
    pub entry: Option<EntryKind>,
}

impl Rule {
    pub fn fixed(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: None,
        }
    }

    pub fn fixed_symlink(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: Some(EntryKind::Symlink),
        }
    }

    /// Like [`Rule::fixed`], but matching only paths in the classifier's
    /// arch-object set (see [`EntryKind::ElfRegular`]).
    pub fn fixed_elf(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: Some(EntryKind::ElfRegular),
        }
    }

    pub fn locale(pattern: &str, prefix: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Locale(prefix.to_string()),
            entry: None,
        }
    }
}

/// A compiled classifier: an ordered list of rules plus the set of
/// install paths whose contents are architecture-specific binary objects
/// (see [`EntryKind::ElfRegular`]). The set drives the `fixed_elf` rules;
/// it is empty by default and populated by the caller via
/// [`Classifier::with_arch_objects`] from a content scan of the staging
/// tree. Empty means no path classifies as an arch object -- the safe
/// default for callers that only route by path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classifier {
    pub rules: Vec<Rule>,
    pub arch_objects: HashSet<String>,
}

/// Compiled globs naming install paths whose contents are an
/// architecture-specific binary object by magic, but payload by intent:
/// device firmware images, prebuilt sample or test binaries a tarball
/// ships verbatim. A match subtracts the path from the arch-object set,
/// so the `[elf]` rules skip it and it routes by path like any other
/// data. `autobuilder-core` applies the same subtraction to
/// per-subpackage arch detection, so routing and the `noarch` stamp
/// cannot disagree. See `docs/design/arch.md`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArchNeutral {
    pub patterns: Vec<Pattern>,
}

impl ArchNeutral {
    pub fn matches(&self, path: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(path).is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

/// Compiled globs naming install paths that carry none of the magic
/// arch detection keys on, yet are built for one machine and nothing
/// else: a kernel packed inside an erofs, squashfs or cpio image, a bare
/// bzImage whose header is a boot sector. A match makes the path count
/// as arch-binding, so its subpackage takes the target arch instead of
/// being stamped `noarch`.
///
/// Consumed by `autobuilder-core`'s arch detection ONLY. This is not the
/// mirror of [`ArchNeutral`], which also subtracts from the arch-object
/// set: a file with no arch magic was never in that set, so adding it
/// would only put the image in front of the `[elf]` routing rules and
/// pull a kernel into `lib`. Routing stays `[classify] prepend`'s job.
/// See `docs/design/arch.md`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArchSpecific {
    pub patterns: Vec<Pattern>,
}

impl ArchSpecific {
    pub fn matches(&self, path: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(path).is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

/// Per-package overrides. Rules in `prepend` are evaluated before the defaults,
/// so they win on first-match-wins. `arch_neutral` globs are added to the
/// default set, never replacing it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClassifyOverrides {
    pub prepend: Vec<Rule>,
    pub arch_neutral: Vec<Pattern>,
    pub arch_specific: Vec<Pattern>,
}

/// Firmware images are loaded by a device, not run by the host: ELF
/// among them is Hexagon, ARM, RISC-V, Xtensa and friends, never the
/// build target. Universal across distributions, so it is a default
/// rather than a per-recipe declaration.
pub fn default_arch_neutral() -> ArchNeutral {
    ArchNeutral {
        patterns: vec![Pattern::compile("/usr/lib/firmware/**")],
    }
}

/// Compose the arch-neutral set from a baseline plus per-package overrides.
pub fn arch_neutral_from_overrides(
    default: &ArchNeutral,
    overrides: &ClassifyOverrides,
) -> ArchNeutral {
    let mut patterns = default.patterns.clone();
    patterns.extend(overrides.arch_neutral.iter().cloned());
    ArchNeutral { patterns }
}

/// Compile the arch-specific set. No baseline argument, because there is
/// no default set: the paths that need this are consumer contracts (the
/// boot-manager kernel layout), and baking one into the classifier makes
/// the classifier wrong the day the contract moves.
pub fn arch_specific_from_overrides(overrides: &ClassifyOverrides) -> ArchSpecific {
    ArchSpecific {
        patterns: overrides.arch_specific.clone(),
    }
}

pub fn default_classifier() -> Classifier {
    Classifier {
        arch_objects: HashSet::new(),
        rules: vec![
            // Separated debug tree (strip pass; see docs/design/debuginfo.md).
            // First so a library's .debug never falls into the lib rule below.
            Rule::fixed("/usr/lib/debug/**", "debug"),
            // gdb auto-load pretty-printers (libisl.so.23.4.0-gdb.py,
            // libstdc++.so.6-gdb.py) sit next to the shared object;
            // debugger support belongs with the debug payload, and the
            // lib glob below would otherwise match them as sonames.
            Rule::fixed("/usr/lib*/lib*-gdb.py", "debug"),
            // DWARF-referenced sources copied out by debugedit (debugsrc
            // pass; see docs/design/debuginfo.md), symmetric to the
            // /usr/lib/debug rule above. Opt-in subpackage like debug.
            Rule::fixed("/usr/src/debug/**", "debugsrc"),
            // Compiled Rust crate tree (.rlib/.rmeta, proc-macro .so) under
            // the rustlib sysroot. Build-time only (link inputs for other
            // builds, never runtime), so a dedicated rustlib subpackage.
            // Ordered before the /usr/lib* rules, which would otherwise claim
            // it (lib* matches lib); a .rlib is an ar archive, not ELF, so it
            // would otherwise fall to the data catch-all. See
            // docs/design/rust-packaging.md. rust-std-static's own std .rlibs
            // route here too -- intended and consistent.
            Rule::fixed("/usr/lib/rustlib/**", "rustlib"),
            Rule::fixed("/usr/lib*/lib*.so.*", "lib"),
            Rule::fixed("/usr/include/**", "dev"),
            // The arch-dependent config header a package installs beside its
            // libdir, which its .pc file points at with
            // -I${libdir}/<pkg>/include: glibconfig.h, dbus-arch-deps.h,
            // graphene-config.h, the *mmconfig.h family. Headers, so dev --
            // but they carry no ELF and do not live under /usr/include, so
            // without this they fall to the noarch data catch-all. A recipe
            // that build-deps `pkgconfig:glib-2.0` then gets the .pc from
            // glib/dev and no glibconfig.h from anywhere, and every
            // AM_PATH_GLIB_2_0 in the tree silently blanks GLIB_CFLAGS and
            // GLIB_GENMARSHAL. One directory level before `include` on
            // purpose: /usr/lib/clang/21/include and python site-packages
            // headers are a different question and stay where they are.
            Rule::fixed("/usr/lib*/*/include/**", "dev"),
            // Static archives anywhere in a libdir subtree (top-level
            // libfoo.a, gcc's nested libgcc.a/libgcc_eh.a/libgcov.a) are
            // link-time inputs; staticdev, not data. `**` matches zero
            // segments too, so this still claims the top-level case.
            Rule::fixed("/usr/lib*/**/lib*.a", "staticdev"),
            // Unversioned `.so` SYMLINK (linker-consumed dev target) and
            // libtool `.la` archives are build-time artefacts; ship in
            // dev, not bin/data. Symlink-only: a REGULAR `.so` at the
            // libdir top level is a runtime object -- a libtool
            // `-release` library (libgettextlib-0.26.so), an LD_PRELOAD
            // object (preloadable_libintl.so, which carries a
            // DT_SONAME), or a dlopen plugin -- and routes to lib via
            // the rule below. No `lib` prefix on the regular arm: a
            // soname provider must never ship from data.
            Rule::fixed_symlink("/usr/lib*/lib*.so", "dev"),
            Rule::fixed("/usr/lib*/*.so", "lib"),
            // GObject-introspection typelibs: the runtime blobs
            // libgirepository resolves a namespace against, and arch-specific
            // (offsets and pointer widths are baked in). They carry no ELF
            // header, so both `[elf]` nets below miss them and they would fall
            // to the noarch data catch-all -- where nothing pulls them, since
            // a consumer reaches a library by soname and that drags only
            // `lib`. gnome-shell's greeter died on a missing PangoCairo-1.0
            // typelib with pango/lib installed and pango/data absent.
            Rule::fixed("/usr/lib*/girepository-1.0/*.typelib", "lib"),
            Rule::fixed("/usr/lib*/lib*.la", "dev"),
            Rule::fixed("/usr/lib*/pkgconfig/**", "dev"),
            // Arch-independent .pc files (xorgproto, wayland-protocols,
            // ...) install to the datadir pkgconfig tree. Same build-time
            // consumers as the libdir ones; dev, not data.
            Rule::fixed("/usr/share/pkgconfig/**", "dev"),
            // CMake package-config exports are build-time consumers
            // (find_package); needed to compile against the lib, never at
            // runtime. dev, not bin/data.
            Rule::fixed("/usr/lib*/cmake/**", "dev"),
            // Relocatable objects anywhere in a libdir subtree (glibc's
            // top-level crt1.o/crti.o/Scrt1.o, gcc's nested
            // crtbegin.o/crtend.o/crtprec*.o) are link-time inputs for
            // every gcc invocation; dev, not data. Depth-aware so gcc's
            // private tree is covered, and ordered before the ELF backstop
            // so crt objects land in dev rather than lib.
            Rule::fixed("/usr/lib*/**/*.o", "dev"),
            // aclocal m4 macros are consumed by *other* packages'
            // autoreconf at build time; dev, not bin/data.
            Rule::fixed("/usr/share/aclocal/**", "dev"),
            Rule::fixed("/usr/share/man/**", "man"),
            Rule::fixed("/usr/share/info/**", "info"),
            Rule::fixed("/usr/share/doc/**", "doc"),
            Rule::locale("/usr/share/locale/<L>/**", "lang"),
            // Ordered before the /usr/lib*/** ELF backstop below: lib*
            // matches libexec, so that backstop would otherwise claim ELF
            // helpers under /usr/libexec/ (which belong in bin) before this
            // rule ran. /usr/bin and /usr/sbin do not intersect lib*.
            Rule::fixed("/usr/bin/**", "bin"),
            Rule::fixed("/usr/sbin/**", "bin"),
            Rule::fixed("/usr/libexec/**", "bin"),
            // A QML module loads only as a whole directory: plugin .so,
            // qmldir, .qmltypes, .qml. Split across lib and data, a
            // soname-only pull left it "not installed". .qmltypes stays
            // with the module (Fedora and Arch do the same) even though
            // qmllint also reads it. After the bin rules (lib* matches
            // libexec) and the staticdev/.o rules, which still route by
            // kind inside the tree.
            Rule::fixed("/usr/lib*/qt6/qml/**", "lib"),
            // dlopen modules in libdir subtrees (PAM security/, glibc
            // gconv/, p11-kit pkcs11/, perl/python extension dirs),
            // extensionless ELF helpers (bash builtins, e2initrd_helper),
            // and arch objects too deep for the targeted rules above
            // (gcc's nested plugin sonames). The dev rules above already
            // claimed the link-time surface (.so symlink, .la, pkgconfig,
            // cmake, .o); this catches the runtime ELF they miss, which
            // would otherwise fall to the data catch-all. Detection is by
            // content (see EntryKind::ElfRegular), so build-id-less objects
            // are caught too.
            Rule::fixed_elf("/usr/lib*/**", "lib"),
            // Safety net: any ELF no earlier rule claimed (e.g. binutils
            // cross-tools under /usr/<triple>/bin/) routes to lib, never
            // data. An arch object must never ship from a noarch subpkg.
            Rule::fixed_elf("**", "lib"),
            Rule::fixed("**", "data"),
        ],
    }
}

/// Compose a classifier from a baseline plus per-package overrides.
///
/// Override rules are prepended, so they preempt defaults on first-match-wins.
pub fn from_overrides(default: &Classifier, overrides: &ClassifyOverrides) -> Classifier {
    let mut rules = Vec::with_capacity(overrides.prepend.len() + default.rules.len());
    rules.extend(overrides.prepend.iter().cloned());
    rules.extend(default.rules.iter().cloned());
    Classifier {
        rules,
        arch_objects: default.arch_objects.clone(),
    }
}

impl Classifier {
    /// Attach the set of install paths whose contents are arch-specific
    /// binary objects (ELF or a.out). Consumed by `fixed_elf` rules; see
    /// [`EntryKind::ElfRegular`]. Takes the receiver by value so it composes
    /// after [`from_overrides`]/[`default_classifier`].
    pub fn with_arch_objects(mut self, arch_objects: HashSet<String>) -> Self {
        self.arch_objects = arch_objects;
        self
    }

    fn entry_matches(&self, kind: EntryKind, entry: &FileEntry) -> bool {
        match kind {
            EntryKind::Regular => matches!(entry, FileEntry::Regular(_)),
            EntryKind::Symlink => matches!(entry, FileEntry::Symlink(_)),
            EntryKind::Directory => matches!(entry, FileEntry::Directory(_)),
            EntryKind::ElfRegular => {
                matches!(entry, FileEntry::Regular(r) if self.arch_objects.contains(&r.path))
            }
        }
    }

    /// Classify each `FileEntry` into a subpackage bucket.
    ///
    /// Iteration over the result is deterministic (`BTreeMap`). Subpackages
    /// with no matching files are not present in the result.
    pub fn classify(&self, files: &[FileEntry]) -> BTreeMap<String, Vec<FileEntry>> {
        let mut out: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        for f in files {
            if let Some(name) = self.assign(f) {
                out.entry(name).or_default().push(f.clone());
            }
        }
        out
    }

    fn assign(&self, entry: &FileEntry) -> Option<String> {
        let path = entry.path();
        for r in &self.rules {
            if let Some(kind) = r.entry {
                if !self.entry_matches(kind, entry) {
                    continue;
                }
            }
            if let Some(capture) = r.pattern.matches(path) {
                return Some(match &r.target {
                    Target::Fixed(name) => name.clone(),
                    Target::Locale(prefix) => match capture {
                        Some(l) => format!("{prefix}/{l}"),
                        None => prefix.clone(),
                    },
                });
            }
        }
        None
    }
}
