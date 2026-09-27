//! Plain-text `[[files]]` listings of a target's staged pkg-meta, for
//! operator review in dispatch-web and designer.

use std::path::{Path, PathBuf};

use crate::{FileEntry, Manifest};

/// Render the listing for `target_name` as `(title, body)`. `filter =
/// Some((version, release))` shows only that coordinate, so earlier
/// rebuilds on disk stay out of one proposal's review. Filesystem and parse
/// failures surface inline so the operator can still read past them.
pub fn build_contents_view_filtered(
    stage_root: &Path,
    target_name: &str,
    filter: Option<(&str, u32)>,
) -> (String, String) {
    let title = match filter {
        Some((v, r)) => format!("contents view -- {target_name}-{v}-{r}"),
        None => format!("contents view -- {target_name}"),
    };
    let pkgs_root = stage_root.join("pkgs").join(target_name);
    if !pkgs_root.is_dir() {
        return (
            title,
            format!(
                "(no pkg-meta found -- {} does not exist or is not a directory)",
                pkgs_root.display()
            ),
        );
    }

    let mut errors: Vec<String> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    match filter {
        Some((version, release)) => collect_filtered_meta_paths(
            &pkgs_root,
            version,
            &release.to_string(),
            MAX_SUBPKG_SEGMENTS,
            &mut paths,
            &mut errors,
        ),
        None => collect_pkg_meta_paths(&pkgs_root, &mut paths, &mut errors),
    }
    let mut manifests = load(&mut paths, &mut errors);
    if manifests.is_empty() {
        return (title, placeholder(&pkgs_root, &errors));
    }

    manifests.sort_by(|a, b| {
        (&a.package.subpkg, &a.package.version, a.package.release).cmp(&(
            &b.package.subpkg,
            &b.package.version,
            b.package.release,
        ))
    });

    let subpkg_width = manifests
        .iter()
        .map(|m| m.package.subpkg.len())
        .max()
        .unwrap_or(4)
        .max(4);

    let mut body = String::new();
    let mut total_files = 0usize;
    let mut total_bytes: u64 = 0;
    for m in &manifests {
        body.push_str(&header_line(m, subpkg_width));
        for entry in &m.files {
            body.push_str(&render_entry(&m.package.subpkg, entry, subpkg_width));
            body.push('\n');
            if let FileEntry::Regular(r) = entry {
                total_bytes = total_bytes.saturating_add(r.size);
            }
            total_files += 1;
        }
        body.push('\n');
    }
    body.push_str(&format!(
        "-- {} subpackage{}, {} entries, {} bytes total --\n",
        manifests.len(),
        if manifests.len() == 1 { "" } else { "s" },
        total_files,
        total_bytes,
    ));
    if !errors.is_empty() {
        body.push('\n');
        body.push_str(&errors_block(&errors));
    }
    (title, body)
}

/// Subpkg directory depth bound for the filtered walk. Logical
/// subpkg names are one or two `/`-separated segments today
/// (`bin`, `lang/en`); the cap leaves headroom without letting a
/// degenerate tree recurse unbounded.
const MAX_SUBPKG_SEGMENTS: usize = 4;

pub fn build_subpkg_contents_view(
    stage_root: &Path,
    target_name: &str,
    subpkg: &str,
    version: &str,
    release: u32,
) -> String {
    let sub_dir = stage_root
        .join("pkgs")
        .join(target_name)
        .join(repo_layout::encode_subpkg_path(subpkg))
        .join(version)
        .join(release.to_string());
    if !sub_dir.is_dir() {
        return format!(
            "(no pkg-meta found -- {} does not exist or is not a directory)\n",
            sub_dir.display()
        );
    }
    let mut errors: Vec<String> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_pkg_meta_paths(&sub_dir, &mut paths, &mut errors);
    let mut manifests = load(&mut paths, &mut errors);
    if manifests.is_empty() {
        return placeholder(&sub_dir, &errors);
    }
    manifests.sort_by(|a, b| a.package.arch.cmp(&b.package.arch));
    let sub_width = subpkg.len().max(4);
    let mut body = String::new();
    for m in &manifests {
        body.push_str(&header_line(m, sub_width));
        body.push_str(&render_meta_block(m));
        for entry in &m.files {
            body.push_str(&render_entry(&m.package.subpkg, entry, sub_width));
            body.push('\n');
        }
        body.push('\n');
    }
    body.push_str(&errors_block(&errors));
    body
}

fn load(paths: &mut [PathBuf], errors: &mut Vec<String>) -> Vec<Manifest> {
    paths.sort();
    let mut manifests = Vec::new();
    for p in paths.iter() {
        match std::fs::read(p) {
            Ok(bytes) => match crate::parse(&bytes) {
                Ok(m) => manifests.push(m),
                Err(e) => errors.push(format!("parse {}: {e}", p.display())),
            },
            Err(e) => errors.push(format!("read {}: {e}", p.display())),
        }
    }
    manifests
}

fn placeholder(root: &Path, errors: &[String]) -> String {
    let mut body = format!("(no parseable pkg-meta found under {})\n", root.display());
    for e in errors {
        body.push_str(&format!("  {e}\n"));
    }
    body
}

fn header_line(m: &Manifest, width: usize) -> String {
    format!(
        "[{:width$}]  {} {}-{}.{}  ({} files, {} payload bytes)\n",
        m.package.subpkg,
        m.package.name,
        m.package.version,
        m.package.release,
        m.package.arch,
        m.files.len(),
        m.payload.size,
    )
}

fn errors_block(errors: &[String]) -> String {
    if errors.is_empty() {
        return String::new();
    }
    let mut out = "errors:\n".to_string();
    for e in errors {
        out.push_str(&format!("  {e}\n"));
    }
    out
}

fn render_meta_block(m: &Manifest) -> String {
    let spdx = if m.license.spdx.is_empty() {
        "(unset)".to_string()
    } else {
        shown(&m.license.spdx)
    };
    let requires = join_constraints(&m.deps.requires);
    let provides = if m.deps.provides.is_empty() {
        "(none)".to_string()
    } else {
        m.deps
            .provides
            .iter()
            .map(|(cap, attrs)| match &attrs.abi {
                Some(abi) => shown(&format!("{cap} (abi {abi})")),
                None => shown(&cap.to_string()),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let conflicts = join_constraints(&m.deps.conflicts);
    format!(
        "  license:   {spdx}\n  requires:  {requires}\n  provides:  {provides}\n  conflicts: {conflicts}\n"
    )
}

fn join_constraints(m: &std::collections::BTreeMap<crate::Capability, String>) -> String {
    if m.is_empty() {
        return "(none)".to_string();
    }
    m.iter()
        .map(|(cap, c)| {
            if c.is_empty() {
                shown(&cap.to_string())
            } else {
                shown(&format!("{cap} {c}"))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Render one `FileEntry` as a single contents-overlay line:
/// `[<subpkg>]  <mode>  <uid>:<gid>  <size>  <path>[ -> <target>]`,
/// the subpkg column padded to `subpkg_width`. This is the single
/// file-entry renderer for both the review TUI and the web contents
/// views; consumers must not carry their own copy.
pub fn render_entry(subpkg: &str, e: &FileEntry, subpkg_width: usize) -> String {
    // Show `uid:gid` (numeric, `ls -ln` form) from the FileEntry.
    // The captured values reflect the staging tree's actual inode
    // ownership; today the install-phase userns is single-range so
    // every entry is "0:0", but the renderer reads what's in
    // pkg-meta rather than hardcoding any assumption.
    let subpkg = shown(subpkg);
    match e {
        FileEntry::Regular(r) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(r.mode, '-'),
            r.uid,
            r.gid,
            r.size,
            shown(&r.path),
            width = subpkg_width,
        ),
        FileEntry::Directory(d) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(d.mode, 'd'),
            d.uid,
            d.gid,
            "-",
            shown(&d.path),
            width = subpkg_width,
        ),
        FileEntry::Symlink(s) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {} -> {}",
            subpkg,
            "lrwxrwxrwx",
            s.uid,
            s.gid,
            "-",
            shown(&s.path),
            shown(&s.target),
            width = subpkg_width,
        ),
    }
}

// A newline or escape sequence in a name would forge or hide rows in the
// listing a reviewer signs off on, so each one is shown as its escape.
fn shown(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                c.escape_debug().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// `drwxrwxrwx` form, `kind` first; setuid, setgid and sticky take the
/// `x` slots as `s`/`S`/`t`/`T`.
fn format_mode(mode: u32, kind: char) -> String {
    let mut s = String::with_capacity(10);
    s.push(kind);
    let setuid = mode & 0o4000 != 0;
    let setgid = mode & 0o2000 != 0;
    let sticky = mode & 0o1000 != 0;
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o100 != 0, setuid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o010 != 0, setgid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o001 != 0, sticky) {
        (true, true) => 't',
        (false, true) => 'T',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s
}

/// Find every `pkgs/<name>/<sub...>/<version>/<release>` directory
/// under `root` and collect its pkg-meta files. A directory is a
/// subpkg leaf when it carries the `<version>/<release>` coordinate;
/// otherwise it is an intermediate subpkg namespace segment (e.g.
/// `lang/` above `lang/en`) and the walk descends, bounded by
/// `depth` segments. Symlinked directories are not followed.
fn collect_filtered_meta_paths(
    root: &Path,
    version: &str,
    release: &str,
    depth: usize,
    out: &mut Vec<PathBuf>,
    errors: &mut Vec<String>,
) {
    if depth == 0 {
        return;
    }
    let rd = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) => return errors.push(format!("read_dir {}: {e}", root.display())),
    };
    for entry in rd {
        let sub_dir = match entry.and_then(|e| Ok((e.file_type()?, e.path()))) {
            Ok((t, p)) if t.is_dir() => p,
            Ok(_) => continue,
            Err(e) => {
                errors.push(format!("read_dir {}: {e}", root.display()));
                continue;
            }
        };
        let ver_dir = sub_dir.join(version).join(release);
        if ver_dir.is_dir() {
            collect_pkg_meta_paths(&ver_dir, out, errors);
        } else {
            collect_filtered_meta_paths(&sub_dir, version, release, depth - 1, out, errors);
        }
    }
}

fn collect_pkg_meta_paths(root: &Path, out: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    for p in repo_layout::pkg_meta_paths(root) {
        match p {
            Ok(p) => out.push(p),
            Err(e) => errors.push(format!("read_dir under {}: {e}", root.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_meta(dir: &Path, subpkg: &str, version: &str, body: &str) {
        let p = dir
            .join("pkgs")
            .join("hello")
            .join(subpkg)
            .join(version)
            .join("1")
            .join("x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), body).unwrap();
    }

    fn minimal_meta(subpkg: &str, version: &str) -> String {
        format!(
            r#"[package]
name    = "hello"
subpkg  = "{subpkg}"
version = "{version}"
release = 1
arch    = "x86_64"

[payload]
algorithm = "tar.zst"
sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
size      = 2907

[deps.requires]
[deps.provides]
[deps.conflicts]

[multi-installable]
enabled = false

[drops.sysusers]
[drops.tmpfiles]
[drops.preset]

[license]
spdx  = "NOASSERTION"
files = []

[[files]]
mode = "0755"
path = "/usr"
type = "directory"

[[files]]
type = "regular"
mode = "0755"
path = "/usr/bin/hello"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 12345

[[files]]
type = "symlink"
path = "/usr/bin/h"
target = "/usr/bin/hello"

[signature]
algorithm  = "ed25519"
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
value      = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
"#
        )
    }

    #[test]
    fn build_contents_view_returns_placeholder_when_no_pkgs_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let (title, body) =
            build_contents_view_filtered(tmp.path(), "nonexistent", Some(("1.0.0", 1)));
        assert!(title.contains("contents view -- nonexistent"));
        assert!(
            body.contains("does not exist or is not a directory"),
            "{body}"
        );
    }

    #[test]
    fn render_entry_threads_uid_gid_from_entry_not_hardcoded() {
        // FileEntry whose uid/gid are non-zero should render as those
        // numbers, not the hardcoded 0:0 the previous renderer used.
        let r = FileEntry::Regular(crate::RegularFile {
            path: "/var/spool/mail/marker".into(),
            mode: 0o600,
            sha256: "11".repeat(32),
            size: 42,
            uid: 8,
            gid: 8,
            build_id: None,
        });
        let d = FileEntry::Directory(crate::DirectoryEntry {
            path: "/var/spool/mail".into(),
            mode: 0o775,
            uid: 8,
            gid: 8,
        });
        let s = FileEntry::Symlink(crate::SymlinkEntry {
            path: "/var/spool/mail-link".into(),
            target: "/var/spool/mail".into(),
            uid: 8,
            gid: 8,
        });
        assert!(super::render_entry("mail", &r, 4).contains("8:8"));
        assert!(super::render_entry("mail", &d, 4).contains("8:8"));
        assert!(super::render_entry("mail", &s, 4).contains("8:8"));
    }

    #[test]
    fn build_contents_view_lists_regular_directory_and_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        let (title, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(title.contains("hello"));
        // Header line with subpkg, version, file count.
        assert!(body.contains("[bin ]"), "{body}");
        assert!(body.contains("hello 1.0.0-1.x86_64"), "{body}");
        assert!(body.contains("3 files"), "{body}");
        // Directory entry.
        assert!(body.contains("drwxr-xr-x 0:0"), "{body}");
        // Regular file with size.
        assert!(body.contains("-rwxr-xr-x 0:0"), "{body}");
        assert!(body.contains("12345"), "{body}");
        // Symlink.
        assert!(body.contains("lrwxrwxrwx 0:0"), "{body}");
        assert!(body.contains("/usr/bin/h -> /usr/bin/hello"), "{body}");
        // Footer.
        assert!(body.contains("1 subpackage"), "{body}");
    }

    /// Helper to write a pkg-meta at an arbitrary release (the
    /// existing write_meta hardcodes release=1). Uses minimal_meta
    /// as the body template with a one-line release substitution
    /// so the schema stays in sync.
    fn write_meta_release(dir: &Path, subpkg: &str, version: &str, release: u32) {
        let body =
            minimal_meta(subpkg, version).replace("release = 1", &format!("release = {release}"));
        let p = dir
            .join("pkgs")
            .join("hello")
            .join(subpkg)
            .join(version)
            .join(release.to_string())
            .join("x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), body).unwrap();
    }

    #[test]
    fn filtered_view_isolates_one_release_when_many_exist_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        for r in [1u32, 2, 3] {
            write_meta_release(tmp.path(), "bin", "4.5.2", r);
            write_meta_release(tmp.path(), "dev", "4.5.2", r);
        }
        // Unfiltered: all 6 (3 releases x 2 subpkgs) subpackages.
        let (_, all_body) = build_contents_view_filtered(tmp.path(), "hello", None);
        assert!(all_body.contains("6 subpackages"), "got: {all_body}");

        // Filtered to release=2: exactly 2 subpackages, both at -2.
        let (title, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("4.5.2", 2)));
        assert!(title.contains("4.5.2-2"), "title: {title}");
        assert!(body.contains("2 subpackages"), "got: {body}");
        assert!(body.contains("4.5.2-2.x86_64"), "got: {body}");
        assert!(!body.contains("4.5.2-1.x86_64"), "release-1 leaked: {body}");
        assert!(!body.contains("4.5.2-3.x86_64"), "release-3 leaked: {body}");
    }

    #[test]
    fn filtered_view_returns_empty_when_filter_misses() {
        // Filter on a release that doesn't exist -- the listing
        // collapses to the "no parseable pkg-meta" placeholder.
        let tmp = tempfile::tempdir().unwrap();
        write_meta_release(tmp.path(), "bin", "4.5.2", 1);
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("4.5.2", 99)));
        assert!(body.contains("no parseable pkg-meta"), "got: {body}");
    }

    #[test]
    fn build_contents_view_footer_counts_every_entry() {
        // minimal_meta carries exactly three file entries (a dir, a
        // regular, a symlink). The footer's running total must reflect
        // that; a frozen counter (e.g. `*= 1`, stuck at 0) would print
        // "0 entries".
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("3 entries"), "{body}");
    }

    #[test]
    fn build_contents_view_appends_errors_section_only_when_errors_exist() {
        // One parseable subpkg plus one unparseable pkg-meta in a
        // sibling subpkg: the good manifest renders AND a trailing
        // errors section is appended because errors is non-empty. A
        // mutant dropping the `!` would skip the section here (and emit
        // a bogus empty one on clean views).
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        write_meta(tmp.path(), "broken", "1.0.0", "not valid TOML !!");
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("[bin "), "{body}");
        assert!(body.contains("errors:"), "{body}");
        assert!(body.contains("parse "), "{body}");

        // A fully clean view carries no errors section at all.
        let clean = tempfile::tempdir().unwrap();
        write_meta(clean.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        let (_, clean_body) =
            build_contents_view_filtered(clean.path(), "hello", Some(("1.0.0", 1)));
        assert!(!clean_body.contains("errors:"), "{clean_body}");
    }

    #[test]
    fn subpkg_view_appends_errors_section_when_some_meta_fails() {
        // Two arch dirs under one subpkg coordinate: one parses, one
        // does not. The good manifest renders and the parse failure is
        // surfaced in a trailing errors section (errors non-empty).
        let tmp = tempfile::tempdir().unwrap();
        let good = tmp.path().join("pkgs/hello/bin/1.0.0/1/x86_64");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(good.join("pkg-meta"), minimal_meta("bin", "1.0.0")).unwrap();
        let bad = tmp.path().join("pkgs/hello/bin/1.0.0/1/badarch");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(bad.join("pkg-meta"), "not valid TOML !!").unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "bin", "1.0.0", 1);
        assert!(body.contains("hello 1.0.0-1.x86_64"), "{body}");
        assert!(body.contains("errors:"), "{body}");
        assert!(body.contains("parse "), "{body}");
    }

    #[test]
    fn filtered_view_does_not_descend_past_the_subpkg_segment_cap() {
        // MAX_SUBPKG_SEGMENTS bounds the filtered walk; a coordinate
        // buried far deeper than the cap is intentionally not found.
        // This only holds if the depth counter decrements on each
        // descent -- a mutant freezing (`/ 1`) or growing (`+ 1`) it
        // would walk arbitrarily deep and surface the buried meta.
        let tmp = tempfile::tempdir().unwrap();
        write_meta_encoded(tmp.path(), "a/b/c/d/e/f", "a/b/c/d/e/f", "1.0.0", 1);
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(
            body.contains("no parseable pkg-meta"),
            "a subpkg past the segment cap must not be found: {body}"
        );
    }

    #[test]
    fn build_contents_view_merges_multiple_subpackages_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        write_meta(tmp.path(), "doc", "1.0.0", &minimal_meta("doc", "1.0.0"));
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        // Both subpackages appear.
        assert!(body.contains("[bin "), "{body}");
        assert!(body.contains("[doc "), "{body}");
        // Bin sorts before doc lexicographically.
        let bin = body.find("[bin ").unwrap();
        let doc = body.find("[doc ").unwrap();
        assert!(bin < doc, "expected bin subpkg listed before doc: {body}");
        assert!(body.contains("2 subpackages"), "{body}");
    }

    #[test]
    fn build_contents_view_handles_slash_in_subpkg_name() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(
            tmp.path(),
            "lang/ca",
            "1.0.0",
            &minimal_meta("lang/ca", "1.0.0"),
        );
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("[lang/ca"), "{body}");
        assert!(body.contains("1 subpackage"), "{body}");
    }

    #[test]
    fn build_contents_view_surfaces_parse_errors_inline() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", "this is not valid TOML !!");
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("no parseable pkg-meta"), "{body}");
        assert!(body.contains("parse "), "{body}");
    }

    /// Write a pkg-meta whose on-disk subpkg directory (`disk_sub`,
    /// possibly the repo-layout encoded form, possibly multi-segment)
    /// differs from the logical subpkg name recorded in the manifest.
    fn write_meta_encoded(
        dir: &Path,
        disk_sub: &str,
        logical_sub: &str,
        version: &str,
        release: u32,
    ) {
        let body = minimal_meta(logical_sub, version)
            .replace("release = 1", &format!("release = {release}"));
        let mut p = dir.join("pkgs").join("hello");
        for seg in disk_sub.split('/') {
            p = p.join(seg);
        }
        let p = p.join(version).join(release.to_string()).join("x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), body).unwrap();
    }

    #[test]
    fn format_mode_renders_plain_modes() {
        assert_eq!(format_mode(0o644, '-'), "-rw-r--r--");
        assert_eq!(format_mode(0o755, '-'), "-rwxr-xr-x");
        assert_eq!(format_mode(0o755, 'd'), "drwxr-xr-x");
        assert_eq!(format_mode(0o000, '-'), "----------");
        assert_eq!(format_mode(0o777, 'd'), "drwxrwxrwx");
    }

    #[test]
    fn render_entry_exact_line_shapes() {
        let r = FileEntry::Regular(crate::RegularFile {
            path: "/usr/share/x".into(),
            mode: 0o644,
            sha256: "00".repeat(32),
            size: 42,
            uid: 0,
            gid: 0,
            build_id: None,
        });
        let d = FileEntry::Directory(crate::DirectoryEntry {
            path: "/usr/share".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        });
        let s = FileEntry::Symlink(crate::SymlinkEntry {
            path: "/usr/bin/h".into(),
            target: "/usr/bin/hello".into(),
            uid: 0,
            gid: 0,
        });
        assert_eq!(
            render_entry("bin", &r, 4),
            "[bin ]  -rw-r--r-- 0:0         42  /usr/share/x"
        );
        assert_eq!(
            render_entry("bin", &d, 4),
            "[bin ]  drwxr-xr-x 0:0          -  /usr/share"
        );
        assert_eq!(
            render_entry("bin", &s, 4),
            "[bin ]  lrwxrwxrwx 0:0          -  /usr/bin/h -> /usr/bin/hello"
        );
    }

    #[test]
    fn filtered_view_finds_multi_segment_subpkg() {
        // lang/en lives two directory segments deep
        // (pkgs/hello/lang/en/<v>/<r>/<arch>/pkg-meta); the filtered
        // walk must descend past the namespace segment instead of
        // expecting <sub>/<version> at depth one.
        let tmp = tempfile::tempdir().unwrap();
        write_meta_encoded(tmp.path(), "bin", "bin", "1.0.0", 1);
        write_meta_encoded(tmp.path(), "lang/en", "lang/en", "1.0.0", 1);
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("[bin"), "{body}");
        assert!(body.contains("[lang/en"), "{body}");
        assert!(body.contains("2 subpackages"), "{body}");
    }

    #[test]
    fn filtered_view_isolates_release_for_multi_segment_subpkg() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta_encoded(tmp.path(), "lang/en", "lang/en", "1.0.0", 1);
        write_meta_encoded(tmp.path(), "lang/en", "lang/en", "1.0.0", 2);
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 2)));
        assert!(body.contains("1 subpackage,"), "{body}");
        assert!(body.contains("1.0.0-2.x86_64"), "{body}");
        assert!(!body.contains("1.0.0-1.x86_64"), "release-1 leaked: {body}");
    }

    #[test]
    fn filtered_view_finds_encoded_subpkg_dir() {
        // lang/en@boldquot is stored under the repo-layout encoded
        // directory lang/en\x40boldquot.
        let tmp = tempfile::tempdir().unwrap();
        let disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        assert_eq!(disk, "lang/en\\x40boldquot");
        write_meta_encoded(tmp.path(), &disk, "lang/en@boldquot", "1.0.0", 1);
        let (_, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert!(body.contains("[lang/en@boldquot"), "{body}");
        assert!(body.contains("1 subpackage,"), "{body}");
    }

    #[test]
    fn subpkg_view_resolves_encoded_multi_segment_name() {
        let tmp = tempfile::tempdir().unwrap();
        let disk = repo_layout::encode_subpkg_path("lang/en@boldquot");
        write_meta_encoded(tmp.path(), &disk, "lang/en@boldquot", "1.0.0", 1);
        let body = build_subpkg_contents_view(tmp.path(), "hello", "lang/en@boldquot", "1.0.0", 1);
        assert!(body.contains("[lang/en@boldquot]"), "{body}");
        assert!(body.contains("hello 1.0.0-1.x86_64"), "{body}");
        assert!(body.contains("3 files"), "{body}");
        assert!(body.contains("/usr/bin/h -> /usr/bin/hello"), "{body}");
    }

    #[test]
    fn subpkg_view_renders_license_and_deps_block() {
        let tmp = tempfile::tempdir().unwrap();
        let body_toml = minimal_meta("bin", "1.0.0")
            .replace(
                "[deps.requires]",
                "[deps.requires.soname]\n\"libc.so.6\" = \"\"",
            )
            .replace(
                "[deps.provides]",
                "[deps.provides.package]\n\"hello/bin\" = {}",
            );
        let p = tmp.path().join("pkgs/hello/bin/1.0.0/1/x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), body_toml).unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "bin", "1.0.0", 1);
        assert!(body.contains("license:   NOASSERTION"), "{body}");
        assert!(body.contains("requires:  soname:libc.so.6"), "{body}");
        assert!(body.contains("provides:  package:hello/bin"), "{body}");
        assert!(body.contains("conflicts: (none)"), "{body}");
    }

    #[test]
    fn subpkg_view_renders_provides_abi_token() {
        let tmp = tempfile::tempdir().unwrap();
        let body_toml = minimal_meta("lib", "1.0.0").replace(
            "[deps.provides]",
            "[deps.provides.soname]\n\"libcap-ng.so.0\" = { abi = \"0.0\" }",
        );
        let p = tmp.path().join("pkgs/hello/lib/1.0.0/1/x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), body_toml).unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "lib", "1.0.0", 1);
        assert!(
            body.contains("provides:  soname:libcap-ng.so.0 (abi 0.0)"),
            "{body}"
        );
    }

    #[test]
    fn subpkg_view_returns_placeholder_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "bin", "1.0.0", 1);
        assert!(
            body.contains("does not exist or is not a directory"),
            "{body}"
        );
    }

    #[test]
    fn subpkg_view_surfaces_parse_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("pkgs/hello/bin/1.0.0/1/x86_64");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("pkg-meta"), "not valid TOML !!").unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "bin", "1.0.0", 1);
        assert!(body.contains("no parseable pkg-meta"), "{body}");
        assert!(body.contains("parse "), "{body}");
    }

    #[test]
    fn a_control_character_in_a_name_cannot_forge_a_row() {
        let forged = "/usr/share/doc/x\n[bin]  -rw-r--r-- 0:0         12  /usr/share/doc/README";
        let r = FileEntry::Regular(crate::RegularFile {
            path: forged.into(),
            mode: 0o644,
            sha256: "00".repeat(32),
            size: 1,
            uid: 0,
            gid: 0,
            build_id: None,
        });
        let s = FileEntry::Symlink(crate::SymlinkEntry {
            path: "/usr/bin/a\u{1b}[2K\rb".into(),
            target: "t\u{2028}".into(),
            uid: 0,
            gid: 0,
        });
        let line = render_entry("b\tin", &r, 4);
        assert!(!line.contains('\n'), "{line}");
        assert!(line.starts_with("[b\\tin]"), "{line}");
        assert!(line.ends_with(&forged.replace('\n', "\\n")), "{line}");
        let line = render_entry("bin", &s, 4);
        assert!(line.ends_with("/usr/bin/a\\u{1b}[2K\\rb -> t\\u{2028}"), "{line}");
        assert!(!line.chars().any(char::is_control), "{line}");
    }

    #[test]
    fn a_control_character_in_a_capability_is_escaped_in_the_meta_block() {
        let mut m = crate::parse(minimal_meta("bin", "1.0.0").as_bytes()).unwrap();
        let cap = crate::Capability::soname("libx.so\n  forged: yes");
        m.deps.requires.insert(cap, ">=1\x1b".into());
        let block = render_meta_block(&m);
        assert_eq!(block.lines().count(), 4, "{block}");
        assert!(block.contains("soname:libx.so\\n  forged: yes >=1\\u{1b}"), "{block}");
    }

    #[test]
    fn both_views_render_byte_for_byte() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        write_meta(tmp.path(), "doc", "1.0.0", &minimal_meta("doc", "1.0.0"));
        write_meta(tmp.path(), "zz", "1.0.0", "not valid TOML !!");
        let root = tmp.path().display();
        let (title, body) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        assert_eq!(title, "contents view -- hello-1.0.0-1");
        let bad = format!("{root}/pkgs/hello/zz/1.0.0/1/x86_64/pkg-meta");
        let err = crate::parse(b"not valid TOML !!").unwrap_err();
        let listing = |sub: &str| {
            format!(
                "[{sub:4}]  hello 1.0.0-1.x86_64  (3 files, 2907 payload bytes)\n\
                 [{sub:4}]  drwxr-xr-x 0:0          -  /usr\n\
                 [{sub:4}]  lrwxrwxrwx 0:0          -  /usr/bin/h -> /usr/bin/hello\n\
                 [{sub:4}]  -rwxr-xr-x 0:0      12345  /usr/bin/hello\n\n"
            )
        };
        assert_eq!(
            body,
            format!(
                "{}{}-- 2 subpackages, 6 entries, 24690 bytes total --\n\n\
                 errors:\n  parse {bad}: {err}\n",
                listing("bin"),
                listing("doc")
            )
        );

        let good = tmp.path().join("pkgs/hello/bin/1.0.0/1/badarch");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(good.join("pkg-meta"), "not valid TOML !!").unwrap();
        let body = build_subpkg_contents_view(tmp.path(), "hello", "bin", "1.0.0", 1);
        let bad = format!("{root}/pkgs/hello/bin/1.0.0/1/badarch/pkg-meta");
        let listing = listing("bin");
        let (head, files) = listing.split_once('\n').unwrap();
        assert_eq!(
            body,
            format!(
                "{head}\n  license:   NOASSERTION\n  requires:  (none)\n  provides:  (none)\n  \
                 conflicts: (none)\n{files}errors:\n  parse {bad}: {err}\n"
            )
        );
    }

    #[test]
    fn an_unreadable_subpkg_directory_is_reported_not_dropped() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        write_meta(tmp.path(), "doc", "1.0.0", &minimal_meta("doc", "1.0.0"));
        let locked = tmp.path().join("pkgs/hello/doc");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&locked).is_ok() {
            // root reads through a 000 mode; nothing to test.
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let (_, filtered) = build_contents_view_filtered(tmp.path(), "hello", Some(("1.0.0", 1)));
        let (_, all) = build_contents_view_filtered(tmp.path(), "hello", None);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        for body in [filtered, all] {
            assert!(body.contains("[bin ]"), "{body}");
            assert!(body.contains("errors:\n  read_dir"), "{body}");
        }
    }

    #[test]
    fn a_symlink_loop_in_the_stage_tree_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "bin", "1.0.0", &minimal_meta("bin", "1.0.0"));
        std::os::unix::fs::symlink("..", tmp.path().join("pkgs/hello/bin/loop")).unwrap();
        std::os::unix::fs::symlink("..", tmp.path().join("pkgs/hello/loop")).unwrap();
        for filter in [Some(("1.0.0", 1)), None] {
            let (_, body) = build_contents_view_filtered(tmp.path(), "hello", filter);
            assert!(body.contains("1 subpackage,"), "{body}");
            assert!(!body.contains("errors:"), "{body}");
        }
    }

    #[test]
    fn format_mode_renders_setuid_setgid_sticky_specials() {
        // 4755 -- rwsr-xr-x; 2755 -- rwxr-sr-x; 1777 -- rwxrwxrwt
        assert_eq!(format_mode(0o4755, '-'), "-rwsr-xr-x");
        assert_eq!(format_mode(0o2755, '-'), "-rwxr-sr-x");
        assert_eq!(format_mode(0o1777, 'd'), "drwxrwxrwt");
        // Without execute bit: capital letter form
        assert_eq!(format_mode(0o4644, '-'), "-rwSr--r--");
        assert_eq!(format_mode(0o2644, '-'), "-rw-r-Sr--");
        assert_eq!(format_mode(0o1666, 'd'), "drw-rw-rwT");
    }
}
