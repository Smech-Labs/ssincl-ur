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

/// One classification rule: a compiled path pattern plus its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub pattern: Pattern,
    pub target: Target,
}

impl Rule {
    /// Build a rule from a glob string and a fixed subpackage name.
    pub fn fixed(pattern: &str, name: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Fixed(name.to_string()),
        }
    }

    /// Build a rule from a glob string that captures `<L>` and a locale prefix.
    pub fn locale(pattern: &str, prefix: &str) -> Self {
        Self {
            pattern: Pattern::compile(pattern),
            target: Target::Locale(prefix.to_string()),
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
            // Unversioned `.so` symlink (linker-consumed dev target) and
            // libtool `.la` archives are build-time artefacts; ship in
            // dev, not bin/data.
            Rule::fixed("/usr/lib*/lib*.so", "dev"),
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
            Rule::fixed("/usr/bin/**", "bin"),
            Rule::fixed("/usr/sbin/**", "bin"),
            Rule::fixed("/usr/libexec/**", "bin"),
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
            let path = f.path();
            if let Some(name) = self.assign(path) {
                out.entry(name).or_default().push(f.clone());
            }
        }
        out
    }

    fn assign(&self, path: &str) -> Option<String> {
        for r in &self.rules {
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
