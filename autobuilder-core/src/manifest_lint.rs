//! Post-build manifest hygiene: prune + policy gate.
//!
//! Runs after classify/merge, before manifests emit. Two passes over
//! the shipped file set, in order:
//!
//!   1. [`prune`] drops entries that should simply not ship -- the
//!      built-in [`DEFAULT_PRUNE`] turds (`.packlist`, `perllocal.pod`,
//!      the generated info `dir` index) plus the recipe's own
//!      `[package] exclude` globs. A dropped entry leaves both the
//!      manifest file table and the payload (the payload is built from
//!      the entry list). This is the `%exclude` analogue: "don't ship
//!      it", no source patch.
//!
//!   2. [`lint`] matches what remains against the [`SPECS`] policy
//!      table. A `Deny` hit hard-fails the build (`Error::Manifest-
//!      Policy`); a `Warn` hit surfaces as a `Warning`.
//!
//! The split is deliberate. Prune is for *noise* -- files that are
//! never wanted and whose correct fix is deletion. The gate is for
//! *bugs* -- misplacement (`/usr/local`, `/opt`) where dropping the
//! files would silently ship a package missing its real content; the
//! correct fix there is the build prefix, so the gate refuses rather
//! than papering over it.
//!
//! The glob alphabet is `autobuilder-classify`'s `Pattern` (`*`, `**`,
//! leading `/` normalized away); `/usr/local/**` also matches the bare
//! `/usr/local` directory entry. Both [`SPECS`] and [`DEFAULT_PRUNE`]
//! are the extension points.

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

/// Built-in always-prune globs: universal install turds that are never
/// wanted in any package, dropped before the gate runs. No recipe
/// action required. Mirrors what every distro strips.
pub const DEFAULT_PRUNE: &[&str] = &[
    "**/.packlist",        // ExtUtils per-install file registry
    "**/perllocal.pod",    // ExtUtils per-install registration pod
    "/usr/share/info/dir", // generated info index; conflicts across texinfo packages
];

/// One row of the policy gate: a glob with a severity, a stable code,
/// and an operator hint. Reserved for genuine bugs -- patterns whose
/// correct fix is the recipe/build, not silent deletion.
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
        code: "opt-dir",
        glob: "/opt/**",
        severity: Severity::Deny,
        hint: "/opt is outside the managed FHS tree; fix the install prefix to land under /usr",
    },
    Spec {
        code: "usr-man",
        glob: "/usr/man/**",
        severity: Severity::Deny,
        hint: "man pages belong under /usr/share/man, not /usr/man; fix the install prefix/mandir",
    },
    Spec {
        code: "usr-info",
        glob: "/usr/info/**",
        severity: Severity::Deny,
        hint: "info pages belong under /usr/share/info, not /usr/info; fix the install prefix/infodir",
    },
    Spec {
        code: "root-man",
        glob: "/man/**",
        severity: Severity::Deny,
        hint: "man pages belong under /usr/share/man, not the root /man; fix the install prefix/mandir",
    },
    Spec {
        code: "root-info",
        glob: "/info/**",
        severity: Severity::Deny,
        hint: "info pages belong under /usr/share/info, not the root /info; fix the install prefix/infodir",
    },
    Spec {
        code: "root-share",
        glob: "/share/**",
        severity: Severity::Deny,
        hint: "architecture-independent data belongs under /usr/share, not the root /share; force --prefix=/usr (a bare ${exec_prefix}/share leak)",
    },
    Spec {
        code: "libtool-archive",
        glob: "**/*.la",
        severity: Severity::Warn,
        hint: ".la libtool archives leak build paths and RPATHs; strip them (modern linking uses .pc/.so) or add them to [package] exclude",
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

/// Drop every entry matching a built-in prune glob or a recipe
/// `exclude` glob from all subpackages, then collapse any directory
/// entry the prune left empty (bounded to ancestors of pruned paths,
/// so a deliberately-empty owned directory elsewhere is never
/// touched). Returns the dropped paths -- files and collapsed dirs
/// alike -- sorted and deduped, for logging. Mutates in place.
pub fn prune(subpackages: &mut BTreeMap<String, Vec<FileEntry>>, excludes: &[String]) -> Vec<String> {
    let patterns: Vec<Pattern> = DEFAULT_PRUNE
        .iter()
        .map(|g| Pattern::compile(g))
        .chain(excludes.iter().map(|g| Pattern::compile(g)))
        .collect();
    if patterns.is_empty() {
        return Vec::new();
    }
    let mut dropped = Vec::new();
    for files in subpackages.values_mut() {
        files.retain(|fe| {
            let hit = patterns.iter().any(|p| p.matches(fe.path()).is_some());
            if hit {
                dropped.push(fe.path().to_string());
            }
            !hit
        });
    }
    if !dropped.is_empty() {
        dropped.extend(collapse_emptied_dirs(subpackages, &dropped));
    }
    dropped.sort();
    dropped.dedup();
    dropped
}

/// Remove directory entries emptied by the prune. A directory is
/// collapsed only if it is an ancestor of some pruned path AND no
/// surviving entry remains under it -- so intentionally-empty owned
/// directories (those nothing was pruned from) survive. Processes
/// deepest-first so a freshly-emptied child lets its parent collapse
/// too. Returns the collapsed directory paths.
fn collapse_emptied_dirs(
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    pruned: &[String],
) -> Vec<String> {
    let mut remaining: std::collections::BTreeSet<String> = subpackages
        .values()
        .flatten()
        .map(|fe| fe.path().to_string())
        .collect();

    let mut candidates: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for p in pruned {
        let mut cur = p.as_str();
        while let Some(idx) = cur.rfind('/') {
            cur = &cur[..idx];
            if cur.is_empty() {
                break;
            }
            candidates.insert(cur.to_string());
        }
    }

    let mut cand: Vec<String> = candidates.into_iter().collect();
    cand.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));

    let mut collapsed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for d in cand {
        if !remaining.contains(&d) {
            continue;
        }
        let prefix = format!("{d}/");
        if !remaining.iter().any(|p| p.starts_with(&prefix)) {
            collapsed.insert(d.clone());
            remaining.remove(&d);
        }
    }

    if collapsed.is_empty() {
        return Vec::new();
    }
    for files in subpackages.values_mut() {
        files.retain(|fe| !(matches!(fe, FileEntry::Directory(_)) && collapsed.contains(fe.path())));
    }
    collapsed.into_iter().collect()
}

/// Match every shipped path across all subpackages against the policy
/// gate. First matching rule wins per path (so a path never produces
/// two violations). Output is sorted by `(path, code)` for
/// deterministic reporting.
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

    fn paths(m: &BTreeMap<String, Vec<FileEntry>>) -> Vec<String> {
        m.values().flatten().map(|f| f.path().to_string()).collect()
    }

    // --- gate (lint) ---

    #[test]
    fn clean_tree_has_no_violations() {
        let v = lint(&pkg(vec![reg("/usr/bin/foo"), reg("/usr/lib64/libfoo.so.1")]));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn usr_local_and_opt_are_denied() {
        let v = lint(&pkg(vec![reg("/usr/local/bin/foo"), reg("/opt/bar/x")]));
        assert_eq!(codes(&v), vec!["opt-dir", "usr-local"]);
        assert!(v.iter().all(|x| x.severity == Severity::Deny));
    }

    #[test]
    fn bare_usr_local_dir_is_denied() {
        let v = lint(&pkg(vec![dir("/usr/local")]));
        assert_eq!(codes(&v), vec!["usr-local"]);
    }

    #[test]
    fn misplaced_doc_dirs_are_denied() {
        let v = lint(&pkg(vec![
            reg("/usr/man/man1/foo.1"),
            reg("/usr/info/foo.info"),
            reg("/man/man1/foo.1"),
            reg("/info/foo.info"),
            reg("/share/foo/data"),
        ]));
        assert_eq!(
            codes(&v),
            vec!["root-info", "root-man", "root-share", "usr-info", "usr-man"]
        );
        assert!(v.iter().all(|x| x.severity == Severity::Deny));
    }

    #[test]
    fn bare_misplaced_dirs_are_denied() {
        let v = lint(&pkg(vec![dir("/usr/man"), dir("/info"), dir("/share")]));
        assert_eq!(codes(&v), vec!["root-info", "root-share", "usr-man"]);
    }

    #[test]
    fn correct_share_tree_is_clean() {
        // The canonical /usr/share/{man,info} layout must not trip the
        // root-anchored misplacement gates.
        let v = lint(&pkg(vec![
            reg("/usr/share/man/man1/foo.1"),
            reg("/usr/share/info/foo.info"),
            reg("/usr/share/foo/data"),
        ]));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn la_is_a_warning() {
        let v = lint(&pkg(vec![reg("/usr/lib64/libfoo.la")]));
        assert_eq!(codes(&v), vec!["libtool-archive"]);
        assert_eq!(v[0].severity, Severity::Warn);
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

    // --- prune ---

    #[test]
    fn default_prune_drops_turds_keeps_real_files() {
        let mut m = pkg(vec![
            reg("/usr/bin/perl"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
            reg("/usr/lib64/perl5/perllocal.pod"),
            reg("/usr/share/info/dir"),
            reg("/usr/share/info/gawk.info"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(
            dropped,
            vec![
                "/usr/lib64/perl5/auto/Foo/.packlist".to_string(),
                "/usr/lib64/perl5/perllocal.pod".to_string(),
                "/usr/share/info/dir".to_string(),
            ]
        );
        assert_eq!(paths(&m), vec!["/usr/bin/perl", "/usr/share/info/gawk.info"]);
    }

    #[test]
    fn recipe_exclude_drops_extra_globs() {
        let mut m = pkg(vec![reg("/usr/bin/foo"), reg("/usr/share/foo/test.bin")]);
        let dropped = prune(&mut m, &["/usr/share/foo/*.bin".to_string()]);
        assert_eq!(dropped, vec!["/usr/share/foo/test.bin".to_string()]);
        assert_eq!(paths(&m), vec!["/usr/bin/foo"]);
    }

    #[test]
    fn prune_then_gate_is_clean_for_perl() {
        // perl ships a .packlist; prune removes it, so the gate (which
        // no longer denies .packlist) sees a clean tree.
        let mut m = pkg(vec![
            reg("/usr/bin/perl"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
        ]);
        prune(&mut m, &[]);
        assert!(lint(&m).is_empty());
    }

    #[test]
    fn prune_reports_nothing_when_nothing_matches() {
        let mut m = pkg(vec![reg("/usr/bin/foo")]);
        assert!(prune(&mut m, &[]).is_empty());
        assert_eq!(paths(&m), vec!["/usr/bin/foo"]);
    }

    #[test]
    fn collapses_directory_emptied_by_prune() {
        // /usr/lib64/perl5/auto/Foo holds only a .packlist; once it's
        // pruned the dir is empty and gets collapsed too.
        let mut m = pkg(vec![
            reg("/usr/bin/perl"),
            dir("/usr/lib64/perl5/auto/Foo"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(
            dropped,
            vec![
                "/usr/lib64/perl5/auto/Foo".to_string(),
                "/usr/lib64/perl5/auto/Foo/.packlist".to_string(),
            ]
        );
        assert_eq!(paths(&m), vec!["/usr/bin/perl"]);
    }

    #[test]
    fn keeps_directory_that_still_has_content() {
        // The dir holds a real .so alongside the pruned .packlist, so it
        // stays.
        let mut m = pkg(vec![
            dir("/usr/lib64/perl5/auto/Foo"),
            reg("/usr/lib64/perl5/auto/Foo/Foo.so"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(dropped, vec!["/usr/lib64/perl5/auto/Foo/.packlist".to_string()]);
        assert_eq!(
            paths(&m),
            vec![
                "/usr/lib64/perl5/auto/Foo",
                "/usr/lib64/perl5/auto/Foo/Foo.so"
            ]
        );
    }

    #[test]
    fn preserves_intentionally_empty_dir_nothing_pruned_from_it() {
        // /var/log/foo is empty and owned on purpose; the prune touches a
        // turd elsewhere and must not collapse the unrelated empty dir.
        let mut m = pkg(vec![
            dir("/var/log/foo"),
            reg("/usr/lib64/perl5/perllocal.pod"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(dropped, vec!["/usr/lib64/perl5/perllocal.pod".to_string()]);
        assert_eq!(paths(&m), vec!["/var/log/foo"]);
    }

    #[test]
    fn cascades_collapse_up_empty_parents() {
        // a/b/c holds only the turd; a/b and a/b/c both become empty and
        // collapse, but a/x keeps /a alive.
        let mut m = pkg(vec![
            dir("/opt/p/a"),
            dir("/opt/p/a/b"),
            dir("/opt/p/a/b/c"),
            reg("/opt/p/a/b/c/.packlist"),
            reg("/opt/p/a/x"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(
            dropped,
            vec![
                "/opt/p/a/b".to_string(),
                "/opt/p/a/b/c".to_string(),
                "/opt/p/a/b/c/.packlist".to_string(),
            ]
        );
        assert_eq!(paths(&m), vec!["/opt/p/a", "/opt/p/a/x"]);
    }
}
