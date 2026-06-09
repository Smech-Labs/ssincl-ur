//! Path-glob -> subpackage classifier for the urlinux autobuilder.
//!
//! Given a slice of `pkg_format::FileEntry`, produces a deterministic map from
//! subpackage name to file lists. Rules are matched in declared order with the
//! first match winning; empty buckets are not emitted.

use std::collections::BTreeMap;

use pkg_format::FileEntry;

mod glob;

pub use glob::Pattern;

/// What a matching rule produces.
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
    /// A regular file carrying a GNU build-id, i.e. ELF. Used by the
    /// default ruleset to keep dlopen modules in libdir subtrees and
    /// extensionless ELF helpers out of the `data` catch-all. Depends
    /// on the strip pass having stamped build-ids before classify (see
    /// docs/design/debuginfo.md); the toolchain guarantees one on every
    /// built ELF via `-Wl,--build-id=sha1`.
    ElfRegular,
}

fn entry_matches(kind: EntryKind, entry: &FileEntry) -> bool {
    match kind {
        EntryKind::Regular => matches!(entry, FileEntry::Regular(_)),
        EntryKind::Symlink => matches!(entry, FileEntry::Symlink(_)),
        EntryKind::Directory => matches!(entry, FileEntry::Directory(_)),
        EntryKind::ElfRegular => matches!(entry, FileEntry::Regular(r) if r.build_id.is_some()),
    }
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
    /// Build a rule from a glob string and a fixed subpackage name.
    pub fn fixed(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: None,
        }
    }

    /// Like [`Rule::fixed`], but matching symlink entries only.
    pub fn fixed_symlink(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: Some(EntryKind::Symlink),
        }
    }

    /// Like [`Rule::fixed`], but matching ELF regular files only (a
    /// regular file carrying a GNU build-id).
    pub fn fixed_elf(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
            entry: Some(EntryKind::ElfRegular),
        }
    }

    /// Build a rule from a glob string that captures `<L>` and a locale prefix.
    pub fn locale(pattern: &str, prefix: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Locale(prefix.to_string()),
            entry: None,
        }
    }
}

/// A compiled classifier: an ordered list of rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classifier {
    pub rules: Vec<Rule>,
}

/// Per-package overrides. Rules in `prepend` are evaluated before the defaults,
/// so they win on first-match-wins.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClassifyOverrides {
    pub prepend: Vec<Rule>,
}

/// The built-in ruleset from the component spec.
pub fn default_classifier() -> Classifier {
    Classifier {
        rules: vec![
            // Separated debug tree (strip pass; see docs/design/debuginfo.md).
            // First so a library's .debug never falls into the lib rule below.
            Rule::fixed("/usr/lib/debug/**", "debug"),
            // gdb auto-load pretty-printers (libisl.so.23.4.0-gdb.py,
            // libstdc++.so.6-gdb.py) sit next to the shared object;
            // debugger support belongs with the debug payload, and the
            // lib glob below would otherwise match them as sonames.
            Rule::fixed("/usr/lib*/lib*-gdb.py", "debug"),
            Rule::fixed("/usr/lib*/lib*.so.*", "lib"),
            Rule::fixed("/usr/include/**", "dev"),
            Rule::fixed("/usr/lib*/lib*.a", "staticdev"),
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
            Rule::fixed("/usr/lib*/lib*.la", "dev"),
            Rule::fixed("/usr/lib*/pkgconfig/**", "dev"),
            // CMake package-config exports are build-time consumers
            // (find_package); needed to compile against the lib, never at
            // runtime. dev, not bin/data.
            Rule::fixed("/usr/lib*/cmake/**", "dev"),
            // Top-level relocatable objects in a libdir (glibc's crt1.o,
            // crti.o, Scrt1.o, ...) are link-time inputs for every gcc
            // invocation; dev, not data.
            Rule::fixed("/usr/lib*/*.o", "dev"),
            // aclocal m4 macros are consumed by *other* packages'
            // autoreconf at build time; dev, not bin/data.
            Rule::fixed("/usr/share/aclocal/**", "dev"),
            Rule::fixed("/usr/share/man/**", "man"),
            Rule::fixed("/usr/share/info/**", "info"),
            Rule::fixed("/usr/share/doc/**", "doc"),
            Rule::locale("/usr/share/locale/<L>/**", "lang"),
            // dlopen modules in libdir subtrees (PAM security/, glibc
            // gconv/, p11-kit pkcs11/, perl/python extension dirs) and
            // extensionless ELF helpers (bash builtins, e2initrd_helper).
            // The /usr/lib* dev rules above already claimed the link-time
            // surface (.so symlink, .la, pkgconfig, cmake, .o -- none of
            // which carry a build-id); this catches the runtime ELF they
            // miss, which would otherwise fall to the data catch-all.
            Rule::fixed_elf("/usr/lib*/**", "lib"),
            Rule::fixed("/usr/bin/**", "bin"),
            Rule::fixed("/usr/sbin/**", "bin"),
            Rule::fixed("/usr/libexec/**", "bin"),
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
    Classifier { rules }
}

impl Classifier {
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
                if !entry_matches(kind, entry) {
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
