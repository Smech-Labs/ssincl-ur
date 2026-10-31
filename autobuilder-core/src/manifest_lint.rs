//! Post-build manifest hygiene: prune + symlink-target fix + man-page
//! compression + policy gate.
//!
//! Runs after classify/merge, before manifests emit. Four passes over
//! the shipped file set, in order:
//!
//!   1. [`prune`] drops entries that should simply not ship -- the
//!      built-in [`DEFAULT_PRUNE`] turds (`.packlist`, `perllocal.pod`,
//!      libtool `.la` archives, the generated info `dir` index, rubygems'
//!      extension build logs) plus
//!      the recipe's own `[package] exclude` globs. A dropped entry
//!      leaves both the manifest file table and the payload (the
//!      payload is built from the entry list). This is the `%exclude`
//!      analogue: "don't ship it", no source patch.
//!
//!   2. [`fix_symlink_targets`] repairs DESTDIR-leak symlink targets
//!      (`/build/staging/<probe>/X` -> `/X`) and denies any other
//!      target under the sandbox build root.
//!
//!   3. [`compress_docs`] gzips every man and info page in the merged
//!      tree in place (the `brp-compress` analogue), rewriting the
//!      manifest entry path/sha256/size and re-pointing doc symlinks at
//!      the `.gz` name. Done here, in-process and outside the sandbox,
//!      on our own trusted output -- never by adding `gzip` to a
//!      recipe's build (that would trip configure `auto`-branches and
//!      let each package self-compress non-deterministically).
//!
//!   4. [`lint`] matches what remains against the [`SPECS`] policy
//!      table, then holds whatever no spec claimed against the
//!      [`FHS_ROOTS`] allow-list. Every hit hard-fails the build
//!      (`Error::ManifestPolicy`).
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
//! `/usr/local` directory entry. [`SPECS`], [`FHS_ROOTS`] and
//! [`DEFAULT_PRUNE`] are the extension points.
//!
//! A glob deny-list only catches misplacements someone already named.
//! [`FHS_ROOTS`] closes that off from the other side: a path whose
//! first component is not a real root directory is a leak whatever it
//! is called.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use autobuilder_classify::Pattern;
use flate2::{Compression, GzBuilder};
use pkg_format::FileEntry;
use sha2::{Digest, Sha256};

/// Built-in always-prune globs: universal install turds that are never
/// wanted in any package, dropped before the gate runs. No recipe
/// action required. Mirrors what every distro strips.
pub const DEFAULT_PRUNE: &[&str] = &[
    "**/.packlist",        // ExtUtils per-install file registry
    "**/perllocal.pod",    // ExtUtils per-install registration pod
    "**/*.la",             // libtool archives: leak build paths/RPATHs; modern linking uses .pc/.so
    "/usr/share/info/dir", // generated info index; conflicts across texinfo packages
    "**/extensions/**/gem_make.out", // rubygems extension build log; names a per-run temp dir
    "**/extensions/**/mkmf.log",     // mkmf configure log beside it, same leak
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
        hint: "The Ur Project is /usr-native; install under /usr (force --prefix=/usr), never /usr/local",
    },
    Spec {
        code: "opt-dir",
        glob: "/opt/**",
        hint: "/opt is outside the managed FHS tree; fix the install prefix to land under /usr",
    },
    Spec {
        code: "usr-etc",
        glob: "/usr/etc/**",
        hint: "configuration belongs under /etc, which nothing reads as /usr/etc; set sysconfdir (--sysconfdir=/etc, -DSYSCONF_INSTALL_DIR=/etc, or meson's sysconfdir) rather than letting it default to $prefix/etc",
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
    Spec {
        code: "run-dir",
        glob: "/run/*/**",
        hint: VOLATILE_HINT,
    },
    Spec {
        code: "tmp-dir",
        glob: "/tmp/*/**",
        hint: VOLATILE_HINT,
    },
    Spec {
        code: "var-tmp",
        glob: "/var/tmp/*/**",
        hint: VOLATILE_HINT,
    },
    Spec {
        code: "dev-dir",
        glob: "/dev/*/**",
        hint: KERNEL_FS_HINT,
    },
    Spec {
        code: "proc-dir",
        glob: "/proc/*/**",
        hint: KERNEL_FS_HINT,
    },
    Spec {
        code: "sys-dir",
        glob: "/sys/*/**",
        hint: KERNEL_FS_HINT,
    },
];

// The bare mount points belong to the skeleton package; only content
// under them is denied, so the globs need a segment past the root.
const VOLATILE_HINT: &str = "/run, /tmp and /var/tmp are emptied at boot, so a packaged path there \
     is gone after the first reboot; drop it with [package] exclude and create it at boot with a \
     /usr/lib/tmpfiles.d drop or the unit's RuntimeDirectory=";

const KERNEL_FS_HINT: &str = "/dev, /proc and /sys are kernel-populated mounts that hide anything \
     packaged beneath them; drop it with [package] exclude (device nodes come from udev rules)";

/// Top-level directories a package may ship into. Everything else at
/// the filesystem root is a build whose install prefix resolved to the
/// empty string: `$(DESTDIR)$(INSTALLVENDORLIB)` with `INSTALLVENDORLIB`
/// unset drops `URI.pm` at `/URI.pm`, which no [`SPECS`] glob can name
/// in advance. `/opt` is absent deliberately -- `opt-dir` already denies
/// it with a better hint.
const FHS_ROOTS: &[&str] = &[
    "bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "proc", "root", "run",
    "sbin", "srv", "sys", "tmp", "usr", "var",
];

const ROOT_LEAK_HINT: &str = "path sits at the filesystem root, outside every FHS top-level \
     directory; an install prefix resolved to the empty string (the perl case: INSTALLDIRS=vendor \
     against a perl built with usevendorprefix='undef'). Fix the build so the files land under /usr";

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

/// First path component, or `None` for the bare root itself (`/`, or an
/// empty path) -- nothing to hold against the allow-list there.
fn root_component(path: &str) -> Option<&str> {
    let head = path.strip_prefix('/').unwrap_or(path).split('/').next()?;
    (!head.is_empty()).then_some(head)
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
/// gate: the [`SPECS`] globs first, then the [`FHS_ROOTS`] allow-list
/// for whatever no glob claimed. First matching rule wins per path (so
/// a path never produces two violations, and a named misplacement keeps
/// its specific hint instead of the generic root-leak one). Output is
/// sorted by `(path, code)` for deterministic reporting.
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
            } else if root_component(path).is_some_and(|head| !FHS_ROOTS.contains(&head)) {
                out.push(Violation {
                    code: "root-leak",
                    path: path.to_string(),
                    hint: ROOT_LEAK_HINT,
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.code.cmp(b.code)));
    out
}

/// Tree prefixes under which regular files are compressible doc pages.
/// Localized man subtrees (`/usr/share/man/<locale>/manN/`) and split
/// info files (`foo.info-1`) sit under these too, so a plain prefix test
/// covers them. The generated info `dir` index is pruned upstream by
/// [`DEFAULT_PRUNE`], so it never reaches this pass.
const DOC_PREFIXES: &[&str] = &["/usr/share/man/", "/usr/share/info/"];

/// Gzip every man and info page in the merged tree, in place. The
/// `brp-compress` analogue: each regular doc page is replaced on disk by
/// its `.gz` (original removed), and its manifest [`FileEntry`] gets the
/// `.gz` path with a recomputed `sha256`/`size` so emit and payload
/// agree. Doc symlinks gain the same `.gz` suffix on both link name and
/// target (the page they point at is compressed too), so `man`/`info`
/// resolve `foo.1.gz -> bar.1.gz`.
///
/// The compressor is pinned deterministic (zeroed mtime, fixed OS byte,
/// default level over the `miniz_oxide` backend): same input -> same
/// bytes, so the reproducibility gate holds. Already-`.gz` entries and
/// directory entries are left untouched. Returns the new `.gz` paths,
/// sorted, for logging. Mutates `subpackages` and the on-disk
/// `merged_root` together.
pub fn compress_docs(
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    merged_root: &Path,
) -> std::io::Result<Vec<String>> {
    let mut compressed = Vec::new();
    let dirs: std::collections::BTreeSet<String> = subpackages
        .values()
        .flatten()
        .filter_map(|fe| match fe {
            FileEntry::Directory(d) => Some(d.path.clone()),
            _ => None,
        })
        .collect();
    for files in subpackages.values_mut() {
        for fe in files.iter_mut() {
            match fe {
                FileEntry::Regular(r) if is_doc_page(&r.path) => {
                    let Some((on_disk, gz_disk)) = doc_page_on_disk(merged_root, &r.path)
                        .filter(|(p, _)| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
                    else {
                        continue;
                    };
                    let gz = gzip_deterministic(&fs::read(&on_disk)?)?;
                    let _ = fs::remove_file(&gz_disk);
                    fs::write(&gz_disk, &gz)?;
                    fs::remove_file(&on_disk)?;
                    r.path.push_str(".gz");
                    r.sha256 = format!("{:x}", Sha256::digest(&gz));
                    r.size = gz.len() as u64;
                    r.build_id = None;
                    compressed.push(r.path.clone());
                }
                FileEntry::Symlink(s) if is_doc_page(&s.path) && points_at_a_page(s, &dirs, merged_root) => {
                    let Some((on_disk, gz_disk)) = doc_page_on_disk(merged_root, &s.path)
                        .filter(|(p, _)| fs::symlink_metadata(p).is_ok_and(|m| m.is_symlink()))
                    else {
                        continue;
                    };
                    let new_target = with_gz(&s.target);
                    let _ = fs::remove_file(&gz_disk);
                    std::os::unix::fs::symlink(&new_target, &gz_disk)?;
                    fs::remove_file(&on_disk)?;
                    s.path.push_str(".gz");
                    s.target = new_target;
                    compressed.push(s.path.clone());
                }
                _ => {}
            }
        }
    }
    compressed.sort();
    Ok(compressed)
}

/// `path` and its `.gz` sibling on disk, with the parent directory resolved
/// inside `merged_root` so neither is reached through a symlink out of it.
fn doc_page_on_disk(merged_root: &Path, path: &str) -> Option<(PathBuf, PathBuf)> {
    let (parent, name) = path.rsplit_once('/')?;
    if matches!(name, "" | "." | "..") {
        return None;
    }
    let dir = crate::pipeline::resolve_in_root(merged_root, parent)?;
    Some((dir.join(name), dir.join(format!("{name}.gz"))))
}

/// A shipped path that is a doc page eligible for compression: under one
/// of [`DOC_PREFIXES`] and not already gzipped. Directory entries never
/// reach here (the caller matches only `Regular`/`Symlink`).
fn is_doc_page(path: &str) -> bool {
    !path.ends_with(".gz") && DOC_PREFIXES.iter().any(|p| path.starts_with(p))
}

// Only a link into the doc tree that is not a directory names a page that gets (or has) a .gz.
fn points_at_a_page(
    s: &pkg_format::SymlinkEntry,
    dirs: &std::collections::BTreeSet<String>,
    merged_root: &Path,
) -> bool {
    let joined = if s.target.starts_with('/') {
        s.target.clone()
    } else {
        let parent = s.path.rsplit_once('/').map_or("", |(p, _)| p);
        format!("{parent}/{}", s.target)
    };
    let mut parts: Vec<&str> = Vec::new();
    for comp in joined.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let resolved = format!("/{}", parts.join("/"));
    DOC_PREFIXES.iter().any(|p| resolved.starts_with(p))
        && !dirs.contains(&resolved)
        && !crate::pipeline::resolve_in_root(merged_root, &resolved).is_some_and(|p| p.is_dir())
}

fn with_gz(target: &str) -> String {
    if target.ends_with(".gz") {
        target.to_string()
    } else {
        format!("{target}.gz")
    }
}

/// Gzip `raw` with a reproducibility-pinned header: mtime zeroed and OS
/// byte fixed to 255 (unknown) so the 10-byte gzip header carries no
/// build-varying state. The `miniz_oxide` backend makes the deflate
/// stream itself deterministic.
fn gzip_deterministic(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::default());
    enc.write_all(raw)?;
    enc.finish()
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

    // evolution-data-server's cmake defaulted SYSCONF_INSTALL_DIR to
    // $prefix/etc, and its alarm notifier's autostart entry sat in
    // /usr/etc/xdg/autostart, where no session looks.
    #[test]
    fn usr_etc_is_denied() {
        let v = lint(&pkg(vec![
            dir("/usr/etc"),
            reg("/usr/etc/xdg/autostart/org.gnome.Evolution-alarm-notify.desktop"),
            reg("/etc/xdg/autostart/fine.desktop"),
        ]));
        assert_eq!(codes(&v), vec!["usr-etc", "usr-etc"]);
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
    fn empty_install_prefix_lands_at_root_and_is_denied() {
        // perl-URI built with INSTALLDIRS=vendor against a perl whose
        // usevendorprefix is undef: $(DESTDIR)$(INSTALLVENDORLIB) with an
        // empty INSTALLVENDORLIB puts the whole module at /.
        let v = lint(&pkg(vec![
            reg("/URI.pm"),
            dir("/URI"),
            reg("/URI/Escape.pm"),
            reg("/usr/share/doc/perl-URI/README"),
        ]));
        assert_eq!(codes(&v), vec!["root-leak", "root-leak", "root-leak"]);
        assert_eq!(
            v.iter().map(|x| x.path.as_str()).collect::<Vec<_>>(),
            vec!["/URI", "/URI.pm", "/URI/Escape.pm"]
        );
    }

    #[test]
    fn every_fhs_root_is_clean() {
        let mut files: Vec<FileEntry> = FHS_ROOTS.iter().map(|r| dir(&format!("/{r}"))).collect();
        files.push(reg("/usr/bin/foo"));
        files.push(reg("/etc/foo.conf"));
        files.push(reg("/var/lib/foo/state"));
        let v = lint(&pkg(files));
        assert!(v.is_empty(), "{v:?}");
    }

    // samba's waf INSTALL_DIRS shipped its --with-sockets-dir, /run/samba.
    #[test]
    fn volatile_and_kernel_trees_are_denied() {
        let v = lint(&pkg(vec![
            dir("/run/samba"),
            dir("/run/libvirt/qemu"),
            reg("/tmp/foo/x"),
            dir("/var/tmp/foo"),
            reg("/dev/foo"),
            reg("/proc/foo"),
            reg("/sys/foo"),
        ]));
        assert_eq!(
            codes(&v),
            vec!["dev-dir", "proc-dir", "run-dir", "run-dir", "sys-dir", "tmp-dir", "var-tmp"]
        );
    }

    #[test]
    fn bare_volatile_mount_points_are_clean() {
        let v = lint(&pkg(vec![dir("/run"), dir("/tmp"), dir("/var/tmp"), dir("/dev")]));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn named_misplacement_beats_the_generic_root_leak() {
        // /share and /man are root-level too; their specific specs must
        // win so the operator gets the prefix hint, not "root leak".
        let v = lint(&pkg(vec![reg("/share/foo/data"), reg("/man/man1/foo.1")]));
        assert_eq!(codes(&v), vec!["root-man", "root-share"]);
    }

    #[test]
    fn root_component_handles_degenerate_paths() {
        assert_eq!(root_component("/usr/bin/foo"), Some("usr"));
        assert_eq!(root_component("/URI.pm"), Some("URI.pm"));
        assert_eq!(root_component("/"), None);
        assert_eq!(root_component(""), None);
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
    fn default_prune_drops_gem_extension_build_logs_only() {
        let ext = "/usr/lib/ruby/gems/4.0.0/extensions/x86_64-linux/4.0.0/json-2.15.2";
        let mut m = pkg(vec![
            reg(&format!("{ext}/gem.build_complete")),
            reg(&format!("{ext}/gem_make.out")),
            reg(&format!("{ext}/json/ext/parser.so")),
            reg(&format!("{ext}/mkmf.log")),
            reg("/usr/lib/ruby/gems/4.0.0/gems/json-2.15.2/ext/json/ext/parser/extconf.rb"),
        ]);
        let dropped = prune(&mut m, &[]);
        assert_eq!(dropped, vec![format!("{ext}/gem_make.out"), format!("{ext}/mkmf.log")]);
        assert_eq!(
            paths(&m),
            vec![
                format!("{ext}/gem.build_complete"),
                format!("{ext}/json/ext/parser.so"),
                "/usr/lib/ruby/gems/4.0.0/gems/json-2.15.2/ext/json/ext/parser/extconf.rb".to_string(),
            ]
        );
    }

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

    use std::io::Read;

    fn write_file(root: &Path, rel: &str, body: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn compresses_regular_man_page_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let body = b"\\fBfoo\\fR \\- a thing\n".repeat(50);
        write_file(root, "usr/share/man/man1/foo.1", &body);

        let mut m = pkg(vec![FileEntry::Regular(RegularFile {
            path: "/usr/share/man/man1/foo.1".to_string(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: body.len() as u64,
            ..Default::default()
        })]);
        let done = compress_docs(&mut m, root).unwrap();

        assert_eq!(done, vec!["/usr/share/man/man1/foo.1.gz"]);
        assert!(!root.join("usr/share/man/man1/foo.1").exists());
        let gz = std::fs::read(root.join("usr/share/man/man1/foo.1.gz")).unwrap();
        assert_eq!(gunzip(&gz), body, "round-trips to original");

        let FileEntry::Regular(r) = &m["data"][0] else { panic!() };
        assert_eq!(r.path, "/usr/share/man/man1/foo.1.gz");
        assert_eq!(r.size, gz.len() as u64);
        assert_eq!(r.sha256, format!("{:x}", Sha256::digest(&gz)));
        assert_ne!(r.size, body.len() as u64);
    }

    #[test]
    fn doc_page_behind_a_symlink_to_a_host_dir_is_never_touched() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let host = tempfile::tempdir().unwrap();
        write_file(host.path(), "man1/foo.1", b"host page\n");
        std::fs::create_dir_all(root.join("usr/share")).unwrap();
        std::os::unix::fs::symlink(host.path(), root.join("usr/share/man")).unwrap();

        let mut m = pkg(vec![reg("/usr/share/man/man1/foo.1")]);
        let done = compress_docs(&mut m, root).unwrap();

        assert!(done.is_empty());
        assert_eq!(std::fs::read(host.path().join("man1/foo.1")).unwrap(), b"host page\n");
        assert!(!host.path().join("man1/foo.1.gz").exists());
        assert_eq!(m["data"][0].path(), "/usr/share/man/man1/foo.1");
    }

    #[test]
    fn page_link_is_not_judged_a_directory_through_a_host_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let host = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host.path().join("y")).unwrap();
        std::fs::create_dir_all(root.join("usr/share/man/man1")).unwrap();
        std::os::unix::fs::symlink(host.path(), root.join("usr/share/man/man1/hl")).unwrap();
        std::os::unix::fs::symlink("hl/y", root.join("usr/share/man/man1/x.1")).unwrap();

        let mut m = pkg(vec![link("/usr/share/man/man1/x.1", "hl/y")]);
        let done = compress_docs(&mut m, root).unwrap();

        assert_eq!(done, vec!["/usr/share/man/man1/x.1.gz"]);
        assert!(!host.path().join("y.gz").exists());
    }

    #[test]
    fn man_page_symlink_gains_gz_on_name_and_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("usr/share/man/man1")).unwrap();
        std::os::unix::fs::symlink("foo.1", root.join("usr/share/man/man1/bar.1")).unwrap();

        let mut m = pkg(vec![link("/usr/share/man/man1/bar.1", "foo.1")]);
        let done = compress_docs(&mut m, root).unwrap();

        assert_eq!(done, vec!["/usr/share/man/man1/bar.1.gz"]);
        assert!(!root.join("usr/share/man/man1/bar.1").exists());
        let tgt = std::fs::read_link(root.join("usr/share/man/man1/bar.1.gz")).unwrap();
        assert_eq!(tgt.to_str().unwrap(), "foo.1.gz");
        assert_eq!(target_of(&m, "/usr/share/man/man1/bar.1.gz"), "foo.1.gz");
    }

    #[test]
    fn doc_symlinks_to_directories_or_outside_the_doc_tree_are_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_file(root, "usr/share/man/de/man1/x.1", b"x\n");
        std::fs::create_dir_all(root.join("usr/share/man/man1")).unwrap();
        std::fs::create_dir_all(root.join("usr/share/info")).unwrap();
        std::os::unix::fs::symlink("de", root.join("usr/share/man/en")).unwrap();
        std::os::unix::fs::symlink("../../../doc/foo/README", root.join("usr/share/man/man1/readme.1"))
            .unwrap();
        std::os::unix::fs::symlink("/usr/share/doc/foo/x.info", root.join("usr/share/info/x.info"))
            .unwrap();
        std::os::unix::fs::symlink("foo.1", root.join("usr/share/man/man1/bar.1")).unwrap();
        let mut m = pkg(vec![
            dir("/usr/share/man/de"),
            link("/usr/share/man/en", "de"),
            link("/usr/share/man/en2", "/usr/share/man/de"),
            link("/usr/share/man/man1/readme.1", "../../../doc/foo/README"),
            link("/usr/share/info/x.info", "/usr/share/doc/foo/x.info"),
            link("/usr/share/man/man1/bar.1", "foo.1"),
        ]);
        let done = compress_docs(&mut m, root).unwrap();
        assert_eq!(done, vec!["/usr/share/man/man1/bar.1.gz"]);
        assert_eq!(target_of(&m, "/usr/share/man/en"), "de");
        assert_eq!(target_of(&m, "/usr/share/man/en2"), "/usr/share/man/de");
        assert_eq!(target_of(&m, "/usr/share/man/man1/readme.1"), "../../../doc/foo/README");
        assert_eq!(target_of(&m, "/usr/share/info/x.info"), "/usr/share/doc/foo/x.info");
        assert_eq!(std::fs::read_link(root.join("usr/share/man/en")).unwrap(), Path::new("de"));
    }

    #[test]
    fn a_manifest_directory_target_is_not_a_page_even_when_absent_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("usr/share/man")).unwrap();
        std::os::unix::fs::symlink("de", root.join("usr/share/man/en")).unwrap();
        let mut m = pkg(vec![dir("/usr/share/man/de"), link("/usr/share/man/en", "de")]);
        assert!(compress_docs(&mut m, root).unwrap().is_empty());
        assert_eq!(target_of(&m, "/usr/share/man/en"), "de");
    }

    #[test]
    fn compression_is_deterministic() {
        let body = b"reproducible man page body, gzipped twice\n".repeat(40);
        assert_eq!(
            gzip_deterministic(&body).unwrap(),
            gzip_deterministic(&body).unwrap()
        );
    }

    #[test]
    fn leaves_non_man_and_already_gz_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_file(root, "usr/bin/foo", b"#!/bin/sh\n");
        write_file(root, "usr/share/man/man8/done.8.gz", b"already gz");

        let mut m = pkg(vec![
            reg("/usr/bin/foo"),
            reg("/usr/share/man/man8/done.8.gz"),
        ]);
        let done = compress_docs(&mut m, root).unwrap();

        assert!(done.is_empty());
        assert_eq!(
            paths(&m),
            vec!["/usr/bin/foo", "/usr/share/man/man8/done.8.gz"]
        );
        assert!(root.join("usr/bin/foo").exists());
    }

    #[test]
    fn leaves_non_doc_symlink_untouched() {
        // The Symlink compression arm is gated on is_doc_page; a symlink
        // outside the doc prefixes (e.g. a shared-library soname link)
        // must be left exactly as-is.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("libfoo.so.1", root.join("usr/lib/libfoo.so")).unwrap();

        let mut m = pkg(vec![link("/usr/lib/libfoo.so", "libfoo.so.1")]);
        let done = compress_docs(&mut m, root).unwrap();

        assert!(done.is_empty(), "a non-doc symlink is not a compression target");
        assert_eq!(paths(&m), vec!["/usr/lib/libfoo.so"]);
        assert!(root.join("usr/lib/libfoo.so").symlink_metadata().is_ok());
        assert!(root.join("usr/lib/libfoo.so.gz").symlink_metadata().is_err());
    }

    #[test]
    fn compresses_localized_man_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_file(root, "usr/share/man/fr/man1/foo.1", b"page francaise\n");

        let mut m = pkg(vec![reg("/usr/share/man/fr/man1/foo.1")]);
        let done = compress_docs(&mut m, root).unwrap();

        assert_eq!(done, vec!["/usr/share/man/fr/man1/foo.1.gz"]);
        assert!(root.join("usr/share/man/fr/man1/foo.1.gz").exists());
    }

    #[test]
    fn compresses_info_pages_including_split_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_file(root, "usr/share/info/gawk.info", b"INFO main\n");
        write_file(root, "usr/share/info/gawk.info-1", b"INFO split one\n");

        let mut m = pkg(vec![
            reg("/usr/share/info/gawk.info"),
            reg("/usr/share/info/gawk.info-1"),
        ]);
        let done = compress_docs(&mut m, root).unwrap();

        assert_eq!(
            done,
            vec![
                "/usr/share/info/gawk.info-1.gz".to_string(),
                "/usr/share/info/gawk.info.gz".to_string(),
            ]
        );
        assert!(root.join("usr/share/info/gawk.info.gz").exists());
        assert!(root.join("usr/share/info/gawk.info-1.gz").exists());
        assert!(!root.join("usr/share/info/gawk.info").exists());
    }
}
