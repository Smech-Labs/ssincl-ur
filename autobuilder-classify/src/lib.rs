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
    /// A prefix plus the captured `<L>` segment: `lang` -> `lang/<L>`.
    Locale(String),
}

/// Entry kinds a rule can be restricted to, for paths ambiguous by name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Regular,
    Symlink,
    Directory,
    /// A regular file in the content-scanned [`Classifier::with_arch_objects`] set.
    ElfRegular,
}

/// A compiled path pattern plus its target, optionally restricted to one entry kind.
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

    /// Like [`Rule::fixed`], restricted to [`EntryKind::ElfRegular`].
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

/// Ordered rules plus the arch-object path set driving `fixed_elf` rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classifier {
    pub rules: Vec<Rule>,
    pub arch_objects: HashSet<String>,
}

/// Globs for arch objects by magic but payload by intent (firmware); see `docs/design/arch.md`.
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

/// Globs for arch-bound paths with no arch magic; arch detection only, never routing.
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

/// Per-package overrides; `prepend` rules preempt the defaults.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClassifyOverrides {
    pub prepend: Vec<Rule>,
    pub arch_neutral: Vec<Pattern>,
    pub arch_specific: Vec<Pattern>,
}

/// Firmware ELF targets the device, never the build host.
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

/// No default set: the paths are consumer contracts (boot-manager kernel layout).
pub fn arch_specific_from_overrides(overrides: &ClassifyOverrides) -> ArchSpecific {
    ArchSpecific {
        patterns: overrides.arch_specific.clone(),
    }
}

pub fn default_classifier() -> Classifier {
    Classifier {
        arch_objects: HashSet::new(),
        rules: vec![
            // First so a library's .debug never falls into the lib rule below.
            Rule::fixed("/usr/lib/debug/**", "debug"),
            // gdb pretty-printers beside a soname would otherwise match the lib glob.
            Rule::fixed("/usr/lib*/lib*-gdb.py", "debug"),
            Rule::fixed("/usr/src/debug/**", "debugsrc"),
            // Before the /usr/lib* rules, which would claim it (docs/design/rust-packaging.md).
            Rule::fixed("/usr/lib/rustlib/**", "rustlib"),
            Rule::fixed("/usr/lib*/lib*.so.*", "lib"),
            Rule::fixed("/usr/include/**", "dev"),
            // Arch config headers a .pc points at (glibconfig.h); one level deep skips clang's.
            Rule::fixed("/usr/lib*/*/include/**", "dev"),
            Rule::fixed("/usr/lib*/**/lib*.a", "staticdev"),
            // Symlink-only: a regular unversioned .so is a runtime object (-release lib, plugin).
            Rule::fixed_symlink("/usr/lib*/lib*.so", "dev"),
            Rule::fixed("/usr/lib*/*.so", "lib"),
            // Typelibs are arch-specific but not ELF, and a soname pull drags only lib.
            Rule::fixed("/usr/lib*/girepository-1.0/*.typelib", "lib"),
            Rule::fixed("/usr/lib*/lib*.la", "dev"),
            Rule::fixed("/usr/lib*/pkgconfig/**", "dev"),
            Rule::fixed("/usr/share/pkgconfig/**", "dev"),
            Rule::fixed("/usr/lib*/cmake/**", "dev"),
            // Before the ELF backstop so crt objects land in dev rather than lib.
            Rule::fixed("/usr/lib*/**/*.o", "dev"),
            Rule::fixed("/usr/share/aclocal/**", "dev"),
            Rule::fixed("/usr/share/man/**", "man"),
            Rule::fixed("/usr/share/info/**", "info"),
            Rule::fixed("/usr/share/doc/**", "doc"),
            Rule::locale("/usr/share/locale/<L>/**", "lang"),
            // lib* also matches libexec, so bin rules precede the ELF backstop.
            Rule::fixed("/usr/bin/**", "bin"),
            Rule::fixed("/usr/sbin/**", "bin"),
            Rule::fixed("/usr/libexec/**", "bin"),
            // A QML module loads only as a whole directory, so it stays together in lib.
            Rule::fixed("/usr/lib*/qt6/qml/**", "lib"),
            // Runtime ELF the targeted rules miss (dlopen modules, helpers) never ships from data.
            Rule::fixed_elf("/usr/lib*/**", "lib"),
            // An arch object must never ship from a noarch subpkg.
            Rule::fixed_elf("**", "lib"),
            Rule::fixed("**", "data"),
        ],
    }
}

/// Compose a classifier from a baseline plus per-package overrides.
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
    /// Attach the install paths whose contents are ELF or a.out objects.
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

    /// Classify each `FileEntry` into a subpackage bucket; empty buckets are omitted.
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
