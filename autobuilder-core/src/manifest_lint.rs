//! Post-build manifest policy gate.
//!
//! Runs after classify/merge, before manifests emit. Walks every
//! shipped path across all subpackages and matches it against a
//! built-in table of glob rules. A `Deny` match hard-fails the build
//! (`Error::ManifestPolicy`); a `Warn` match surfaces as a `Warning`.
//!
//! This is the FHS / install-turd gate the loader and probe layers
//! cannot do. Probes set `--prefix=/usr`, but a recipe `[env]` /
//! `[probe_args]` override or a prefix-ignoring upstream Makefile can
//! still land files in `/usr/local` or `/opt`, or leave registration
//! turds (`.la`, `perllocal.pod`, `.packlist`) and the generated info
//! `dir` index in the staging tree. The classifier sorts those into a
//! subpackage rather than rejecting them, so without this pass they
//! ship silently.
//!
//! The [`SPECS`] table is the one place to extend: add a row with a
//! stable `code` (for grep / future suppression), a glob, a severity,
//! and an operator-facing hint. The glob alphabet is `autobuilder-
//! classify`'s `Pattern` (`*`, `**`, leading `/` normalized away);
//! `/usr/local/**` also matches the bare `/usr/local` directory entry.

use std::collections::BTreeMap;

use autobuilder_classify::Pattern;
use pkg_format::FileEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Hard-fail the build.
    Deny,
    /// Surface a warning; the build proceeds.
    Warn,
}

/// One row of the policy: a glob with a severity, a stable code, and a
/// hint. Severities are deliberately split so the truly-never-correct
/// patterns gate while the "usually wrong, sometimes legitimate" ones
/// advise until a recipe-level opt-in lands.
struct Spec {
    code: &'static str,
    glob: &'static str,
    severity: Severity,
    hint: &'static str,
}

const SPECS: &[Spec] = &[
    Spec {
        code: "usr-local",
        glob: "/usr/local/**",
        severity: Severity::Deny,
        hint: "urlinux is /usr-native; install under /usr (force --prefix=/usr), never /usr/local",
    },
    Spec {
        code: "info-dir",
        glob: "/usr/share/info/dir",
        severity: Severity::Deny,
        hint: "the info `dir` index is generated per-system and conflicts across every texinfo package; do not ship it",
    },
    Spec {
        code: "perllocal",
        glob: "**/perllocal.pod",
        severity: Severity::Deny,
        hint: "perllocal.pod is a per-install registration turd; strip it from the install tree",
    },
    Spec {
        code: "packlist",
        glob: "**/.packlist",
        severity: Severity::Deny,
        hint: ".packlist is a per-install registration turd; strip it from the install tree",
    },
    Spec {
        code: "opt-dir",
        glob: "/opt/**",
        severity: Severity::Warn,
        hint: "/opt is outside the managed FHS tree; confirm this is an intentional bundled layout",
    },
    Spec {
        code: "libtool-archive",
        glob: "**/*.la",
        severity: Severity::Warn,
        hint: ".la libtool archives leak build paths and RPATHs; strip them (modern linking uses .pc/.so)",
    },
];

/// A single policy hit against a shipped path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub severity: Severity,
    pub path: String,
    pub hint: &'static str,
}

struct Rule {
    code: &'static str,
    pattern: Pattern,
    severity: Severity,
    hint: &'static str,
}

fn rules() -> Vec<Rule> {
    SPECS
        .iter()
        .map(|s| Rule {
            code: s.code,
            pattern: Pattern::compile(s.glob),
            severity: s.severity,
            hint: s.hint,
        })
        .collect()
}

/// Match every shipped path across all subpackages against the policy.
/// First matching rule wins per path (so a path never produces two
/// violations). Output is sorted by `(path, code)` for deterministic
/// reporting.
pub fn lint(subpackages: &BTreeMap<String, Vec<FileEntry>>) -> Vec<Violation> {
    let rules = rules();
    let mut out = Vec::new();
    for files in subpackages.values() {
        for fe in files {
            let path = fe.path();
            if let Some(rule) = rules.iter().find(|r| r.pattern.matches(path).is_some()) {
                out.push(Violation {
                    code: rule.code,
                    severity: rule.severity,
                    path: path.to_string(),
                    hint: rule.hint,
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.code.cmp(b.code)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn pkg(files: Vec<FileEntry>) -> BTreeMap<String, Vec<FileEntry>> {
        BTreeMap::from([("main".to_string(), files)])
    }

    fn codes(v: &[Violation]) -> Vec<&str> {
        v.iter().map(|x| x.code).collect()
    }

    #[test]
    fn clean_tree_has_no_violations() {
        let v = lint(&pkg(vec![reg("/usr/bin/foo"), reg("/usr/lib64/libfoo.so.1")]));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn usr_local_file_is_denied() {
        let v = lint(&pkg(vec![reg("/usr/local/bin/foo")]));
        assert_eq!(codes(&v), vec!["usr-local"]);
        assert_eq!(v[0].severity, Severity::Deny);
    }

    #[test]
    fn bare_usr_local_dir_is_denied() {
        let v = lint(&pkg(vec![dir("/usr/local")]));
        assert_eq!(codes(&v), vec!["usr-local"]);
    }

    #[test]
    fn info_dir_index_is_denied_but_other_info_is_clean() {
        let v = lint(&pkg(vec![reg("/usr/share/info/dir")]));
        assert_eq!(codes(&v), vec!["info-dir"]);
        let ok = lint(&pkg(vec![reg("/usr/share/info/gawk.info")]));
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn perllocal_and_packlist_denied_at_any_depth() {
        let v = lint(&pkg(vec![
            reg("/usr/lib64/perl5/perllocal.pod"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
        ]));
        assert_eq!(codes(&v), vec!["packlist", "perllocal"]);
        assert!(v.iter().all(|x| x.severity == Severity::Deny));
    }

    #[test]
    fn opt_and_la_are_warnings() {
        let v = lint(&pkg(vec![reg("/opt/foo/bin/x"), reg("/usr/lib64/libfoo.la")]));
        assert_eq!(codes(&v), vec!["opt-dir", "libtool-archive"]);
        assert!(v.iter().all(|x| x.severity == Severity::Warn));
    }

    #[test]
    fn symlink_paths_are_checked() {
        let v = lint(&pkg(vec![FileEntry::Symlink(SymlinkEntry {
            path: "/usr/local/lib/libfoo.so".to_string(),
            target: "libfoo.so.1".to_string(),
            ..Default::default()
        })]));
        assert_eq!(codes(&v), vec!["usr-local"]);
    }

    #[test]
    fn first_rule_wins_no_double_report() {
        // A .la under /usr/local matches both usr-local (deny) and
        // libtool-archive (warn); only the first table row reports.
        let v = lint(&pkg(vec![reg("/usr/local/lib/libfoo.la")]));
        assert_eq!(codes(&v), vec!["usr-local"]);
    }

    #[test]
    fn output_is_sorted_by_path() {
        let v = lint(&pkg(vec![
            reg("/usr/local/z"),
            reg("/usr/local/a"),
            reg("/opt/m"),
        ]));
        let paths: Vec<&str> = v.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(paths, vec!["/opt/m", "/usr/local/a", "/usr/local/z"]);
    }
}
