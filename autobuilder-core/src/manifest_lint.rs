//! Post-build manifest hygiene: prune + symlink-target fix + policy
//! gate.
//!
//! Runs after classify/merge, before manifests emit. Three passes over
//! the shipped file set, in order:
//!
//!   1. [`prune`] drops entries that should simply not ship -- the
//!      built-in [`DEFAULT_PRUNE`] turds (`.packlist`, `perllocal.pod`,
//!      libtool `.la` archives, the generated info `dir` index) plus
//!      the recipe's own `[package] exclude` globs. A dropped entry
//!      leaves both the manifest file table and the payload (the
//!      payload is built from the entry list). This is the `%exclude`
//!      analogue: "don't ship it", no source patch.
//!
//!   2. [`fix_symlink_targets`] repairs DESTDIR-leak symlink targets
//!      (`/build/staging/<probe>/X` -> `/X`) and denies any other
//!      target under the sandbox build root.
//!
//!   3. [`lint`] matches what remains against the [`SPECS`] policy
//!      table. Every hit hard-fails the build (`Error::Manifest-
//!      Policy`).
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

/// Built-in always-prune globs: universal install turds that are never
/// wanted in any package, dropped before the gate runs. No recipe
/// action required. Mirrors what every distro strips.
pub const DEFAULT_PRUNE: &[&str] = &[
    "**/.packlist",        // ExtUtils per-install file registry
    "**/perllocal.pod",    // ExtUtils per-install registration pod
    "**/*.la",             // libtool archives: leak build paths/RPATHs; modern linking uses .pc/.so
    "/usr/share/info/dir", // generated info index; conflicts across texinfo packages
];

/// One row of the policy gate: a glob with a stable code and an
/// operator hint. Reserved for genuine bugs -- patterns whose correct
/// fix is the recipe/build, not silent deletion -- so every hit
/// hard-fails the build.
struct Spec {
    code: &'static str,
    glob: &'static str,
    hint: &'static str,
}

const SPECS: &[Spec] = &[
    Spec {
        code: "usr-local",
        glob: "/usr/local/**",
        hint: "urlinux is /usr-native; install under /usr (force --prefix=/usr), never /usr/local",
    },
    Spec {
        code: "opt-dir",
        glob: "/opt/**",
        hint: "/opt is outside the managed FHS tree; fix the install prefix to land under /usr",
    },
    Spec {
        code: "usr-man",
        glob: "/usr/man/**",
        hint: "man pages belong under /usr/share/man, not /usr/man; fix the install prefix/mandir",
    },
    Spec {
        code: "usr-info",
        glob: "/usr/info/**",
        hint: "info pages belong under /usr/share/info, not /usr/info; fix the install prefix/infodir",
    },
    Spec {
        code: "usr-doc",
        glob: "/usr/doc/**",
        hint: "docs belong under /usr/share/doc, not /usr/doc; fix the install prefix/docdir",
    },
    Spec {
        code: "root-man",
        glob: "/man/**",
        hint: "man pages belong under /usr/share/man, not the root /man; fix the install prefix/mandir",
    },
    Spec {
        code: "root-info",
        glob: "/info/**",
        hint: "info pages belong under /usr/share/info, not the root /info; fix the install prefix/infodir",
    },
    Spec {
        code: "root-doc",
        glob: "/doc/**",
        hint: "docs belong under /usr/share/doc, not the root /doc; fix the install prefix/docdir",
    },
    Spec {
        code: "root-share",
        glob: "/share/**",
        hint: "architecture-independent data belongs under /usr/share, not the root /share; force --prefix=/usr (a bare ${exec_prefix}/share leak)",
    },
];

/// A single policy hit against a shipped path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub path: String,
    pub hint: &'static str,
}

/// A symlink whose target was repaired by [`fix_symlink_targets`]:
/// `path` keeps `from` on disk in the merged tree until the caller
/// re-points it to `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymlinkRewrite {
    pub path: String,
    pub from: String,
    pub to: String,
}

const BUILD_ROOT_LEAK_HINT: &str = "symlink target points into the sandbox build root (/build), \
     which never exists on an installed system; fix the install rule to link the final \
     installed path, not $PWD or the source tree";

/// Repair or deny symlink targets that leak the sandbox build root.
///
/// Inside the sandbox the source tree is `/build` and each probe stages
/// into `/build/staging/<probe>`; neither exists on an installed
/// system, so a link target under `/build` is unconditionally a bug.
/// Targets (relative ones resolved against the link's own directory,
/// `.`/`..` collapsed lexically) split into two classes:
///
///   - `/build/staging/<probe>/<rest>`: the endemic upstream
///     `ln -s $(DESTDIR)$(libdir)/...` bug. The correct target is
///     provably `/<rest>` -- the build really installed that file
///     there -- so the entry is rewritten in place and reported as a
///     [`SymlinkRewrite`] for the caller to mirror onto the merged
///     tree (downstream soname scans follow links on disk).
///   - anything else under `/build` (a `$PWD` link into the source
///     tree, or the bare staging root): no mechanically correct
///     rewrite exists, so it is a `build-root-leak` [`Violation`] and
///     the build hard-fails.
///
/// A relative target whose `..` chain escapes `/` is not this gate's
/// concern and passes through untouched.
pub fn fix_symlink_targets(
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
) -> (Vec<SymlinkRewrite>, Vec<Violation>) {
    let mut rewrites = Vec::new();
    let mut violations = Vec::new();
    for files in subpackages.values_mut() {
        for fe in files.iter_mut() {
            let FileEntry::Symlink(s) = fe else { continue };
            let Some(comps) = normalize_target(&s.path, &s.target) else {
                continue;
            };
            if comps.first().map(String::as_str) != Some("build") {
                continue;
            }
            if comps.len() > 3 && comps[1] == "staging" {
                let to = format!("/{}", comps[3..].join("/"));
                rewrites.push(SymlinkRewrite {
                    path: s.path.clone(),
                    from: s.target.clone(),
                    to: to.clone(),
                });
                s.target = to;
            } else {
                violations.push(Violation {
                    code: "build-root-leak",
                    path: format!("{} -> {}", s.path, s.target),
                    hint: BUILD_ROOT_LEAK_HINT,
                });
            }
        }
    }
    rewrites.sort_by(|a, b| a.path.cmp(&b.path));
    violations.sort_by(|a, b| a.path.cmp(&b.path));
    (rewrites, violations)
}

/// Lexically resolve a symlink target to root-relative components. An
/// absolute target stands alone; a relative one is joined under the
/// link's own directory. `.`/`..` collapse without touching any
/// filesystem; `None` when `..` pops above `/`.
fn normalize_target(link_path: &str, target: &str) -> Option<Vec<String>> {
    let mut acc: Vec<String> = Vec::new();
    if !target.starts_with('/') {
        acc = link_path.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
        acc.pop();
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                acc.pop()?;
            }
            s => acc.push(s.to_string()),
        }
    }
    Some(acc)
}

struct Rule {
    code: &'static str,
    pattern: Pattern,
    hint: &'static str,
}

fn rules() -> Vec<Rule> {
    SPECS
        .iter()
        .map(|s| Rule {
            code: s.code,
            pattern: Pattern::compile(s.glob),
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
        BTreeMap::from([("data".to_string(), files)])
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
            reg("/usr/doc/foo/README"),
            reg("/man/man1/foo.1"),
            reg("/info/foo.info"),
            reg("/doc/foo/README"),
            reg("/share/foo/data"),
        ]));
        assert_eq!(
            codes(&v),
            vec![
                "root-doc", "root-info", "root-man", "root-share", "usr-doc", "usr-info",
                "usr-man"
            ]
        );
    }

    #[test]
    fn bare_misplaced_dirs_are_denied() {
        let v = lint(&pkg(vec![dir("/usr/man"), dir("/usr/doc"), dir("/info"), dir("/share")]));
        assert_eq!(codes(&v), vec!["root-info", "root-share", "usr-doc", "usr-man"]);
    }

    #[test]
    fn correct_share_tree_is_clean() {
        // The canonical /usr/share/{man,info} layout must not trip the
        // root-anchored misplacement gates.
        let v = lint(&pkg(vec![
            reg("/usr/share/man/man1/foo.1"),
            reg("/usr/share/info/foo.info"),
            reg("/usr/share/doc/foo/README"),
            reg("/usr/share/foo/data"),
        ]));
        assert!(v.is_empty(), "{v:?}");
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

    // --- prune ---

    #[test]
    fn default_prune_drops_turds_keeps_real_files() {
        let mut m = pkg(vec![
            reg("/usr/bin/perl"),
            reg("/usr/lib64/libfoo.la"),
            reg("/usr/lib64/libfoo.so.1"),
            reg("/usr/lib64/perl5/auto/Foo/.packlist"),
            reg("/usr/lib64/perl5/perllocal.pod"),
            reg("/usr/share/info/dir"),
            reg("/usr/share/info/gawk.info"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(
            dropped,
            vec![
                "/usr/lib64/libfoo.la".to_string(),
                "/usr/lib64/perl5/auto/Foo/.packlist".to_string(),
                "/usr/lib64/perl5/perllocal.pod".to_string(),
                "/usr/share/info/dir".to_string(),
            ]
        );
        assert_eq!(
            paths(&m),
            vec![
                "/usr/bin/perl",
                "/usr/lib64/libfoo.so.1",
                "/usr/share/info/gawk.info"
            ]
        );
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

    // --- symlink target fix/gate ---

    fn link(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.to_string(),
            target: target.to_string(),
            ..Default::default()
        })
    }

    fn target_of(m: &BTreeMap<String, Vec<FileEntry>>, path: &str) -> String {
        m.values()
            .flatten()
            .find_map(|fe| match fe {
                FileEntry::Symlink(s) if s.path == path => Some(s.target.clone()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn staging_prefix_target_is_rewritten() {
        let mut m = pkg(vec![link(
            "/usr/lib64/libfoo.so",
            "/build/staging/auto/usr/lib64/libfoo.so.1.2.3",
        )]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(
            rewrites,
            vec![SymlinkRewrite {
                path: "/usr/lib64/libfoo.so".to_string(),
                from: "/build/staging/auto/usr/lib64/libfoo.so.1.2.3".to_string(),
                to: "/usr/lib64/libfoo.so.1.2.3".to_string(),
            }]
        );
        assert_eq!(target_of(&m, "/usr/lib64/libfoo.so"), "/usr/lib64/libfoo.so.1.2.3");
    }

    #[test]
    fn relative_climb_into_staging_is_rewritten() {
        let mut m = pkg(vec![link(
            "/usr/lib64/libbar.so",
            "../../build/staging/auto/usr/lib64/libbar.so.2",
        )]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(rewrites.len(), 1);
        assert_eq!(target_of(&m, "/usr/lib64/libbar.so"), "/usr/lib64/libbar.so.2");
    }

    #[test]
    fn source_tree_target_is_denied() {
        let mut m = pkg(vec![link("/usr/bin/foo", "/build/foo-1.0/scripts/foo.sh")]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(rewrites.is_empty());
        assert_eq!(codes(&violations), vec!["build-root-leak"]);
        assert_eq!(
            violations[0].path,
            "/usr/bin/foo -> /build/foo-1.0/scripts/foo.sh"
        );
    }

    #[test]
    fn bare_staging_root_target_is_denied() {
        // /build/staging/<probe> with no suffix has no correct rewrite.
        let mut m = pkg(vec![
            link("/usr/share/a", "/build/staging/auto"),
            link("/usr/share/b", "/build/staging"),
            link("/usr/share/c", "/build"),
        ]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(rewrites.is_empty());
        assert_eq!(
            codes(&violations),
            vec!["build-root-leak", "build-root-leak", "build-root-leak"]
        );
    }

    #[test]
    fn relative_climb_into_source_tree_is_denied() {
        let mut m = pkg(vec![link("/usr/bin/foo", "../../build/foo-1.0/foo")]);
        let (_, violations) = fix_symlink_targets(&mut m);
        assert_eq!(codes(&violations), vec!["build-root-leak"]);
    }

    #[test]
    fn clean_targets_pass_untouched() {
        let mut m = pkg(vec![
            link("/usr/lib64/libfoo.so", "libfoo.so.1"),
            link("/usr/bin/sh", "../lib64/wrapper"),
            link("/bin", "usr/bin"),
            link("/etc/mtab", "/proc/self/mounts"),
            // a path merely *containing* "build" must not trip the gate
            link("/usr/bin/b", "/usr/share/build-tools/b"),
        ]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(rewrites.is_empty(), "{rewrites:?}");
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(target_of(&m, "/usr/lib64/libfoo.so"), "libfoo.so.1");
    }

    #[test]
    fn target_escaping_root_is_not_this_gates_concern() {
        let mut m = pkg(vec![link("/usr/x", "../../../../build/y")]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(rewrites.is_empty());
        assert!(violations.is_empty());
    }

    #[test]
    fn regular_files_and_dirs_are_ignored() {
        let mut m = pkg(vec![reg("/build/x"), dir("/build")]);
        let (rewrites, violations) = fix_symlink_targets(&mut m);
        assert!(rewrites.is_empty());
        assert!(violations.is_empty());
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
