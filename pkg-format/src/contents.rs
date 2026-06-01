//! Resolve a target's published artifact file tables for operator
//! review. Walks `<stage_root>/pkgs/<target_name>/` for `pkg-meta`
//! files, parses each, and renders a unified listing the review
//! TUI's contents overlay displays:
//!
//! ```text
//! [<subpkg>]  <mode>  <size>  <path>[ -> <target>]
//! ```
//!
//! When the caller passes `filter = Some((version, release))` the
//! walk only collects pkg-meta files under
//! `pkgs/<name>/<sub>/<version>/<release>/` -- this pins the
//! listing to the proposal's winning attempt so iterative
//! rebuilds (release=1, 2, 3, ...) on disk don't pollute one
//! proposal's review. `filter = None` keeps the legacy behaviour
//! (every version + release of the target shows up); callers
//! without a proposal context use that form.

use std::path::{Path, PathBuf};

use crate::{FileEntry, Manifest};

/// Render the contents overlay body for `target_name`. Returns
/// `(title, body)`. Never panics; filesystem and parse failures
/// surface as inline placeholders so the operator can still read
/// past them.
pub fn build_contents_view(stage_root: &Path, target_name: &str) -> (String, String) {
    build_contents_view_filtered(stage_root, target_name, None)
}

/// Filtered variant. `filter = Some((version, release))` shows only
/// the pkg-meta files matching exactly that coordinate.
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

    let mut manifests: Vec<Manifest> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    match filter {
        Some((version, release)) => {
            // Only collect pkg-meta at
            // pkgs/<name>/<sub>/<version>/<release>/<arch>/pkg-meta.
            // Walking the whole pkgs/<name>/ subtree would pull in
            // stale releases the operator isn't reviewing.
            let Ok(rd) = std::fs::read_dir(&pkgs_root) else {
                return (
                    title,
                    format!("(read_dir {} failed)", pkgs_root.display()),
                );
            };
            for sub_entry in rd.flatten() {
                let sub_dir = sub_entry.path();
                if !sub_dir.is_dir() {
                    continue;
                }
                let ver_dir = sub_dir.join(version).join(release.to_string());
                if !ver_dir.is_dir() {
                    continue;
                }
                collect_pkg_meta_paths(&ver_dir, &mut paths);
            }
        }
        None => {
            collect_pkg_meta_paths(&pkgs_root, &mut paths);
        }
    }
    paths.sort();
    for p in &paths {
        match std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display())) {
            Ok(bytes) => match crate::parse(&bytes) {
                Ok(m) => manifests.push(m),
                Err(e) => errors.push(format!("parse {}: {e}", p.display())),
            },
            Err(e) => errors.push(e),
        }
    }

    if manifests.is_empty() {
        let mut body = format!(
            "(no parseable pkg-meta found under {})\n",
            pkgs_root.display()
        );
        for e in &errors {
            body.push_str(&format!("  {e}\n"));
        }
        return (title, body);
    }

    // Sort subpackages by name, then by file path within each.
    manifests.sort_by(|a, b| {
        (
            &a.package.subpkg,
            &a.package.version,
            a.package.release,
        )
            .cmp(&(&b.package.subpkg, &b.package.version, b.package.release))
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
        let header = format!(
            "[{:width$}]  {} {}-{}.{}  ({} files, {} payload bytes)\n",
            m.package.subpkg,
            m.package.name,
            m.package.version,
            m.package.release,
            m.package.arch,
            m.files.len(),
            m.payload.size,
            width = subpkg_width,
        );
        body.push_str(&header);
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
        body.push_str("\nerrors:\n");
        for e in &errors {
            body.push_str(&format!("  {e}\n"));
        }
    }
    (title, body)
}

/// Render one `FileEntry` as a single contents-overlay line:
/// `[<subpkg>]  <mode>  <uid>:<gid>  <size>  <path>[ -> <target>]`,
/// the subpkg column padded to `subpkg_width`. Public so the review
/// TUI and the dispatch-web contents view share one renderer.
pub fn render_entry(subpkg: &str, e: &FileEntry, subpkg_width: usize) -> String {
    // Show `uid:gid` (numeric, `ls -ln` form) from the FileEntry.
    // The captured values reflect the staging tree's actual inode
    // ownership; today the install-phase userns is single-range so
    // every entry is "0:0", but the renderer reads what's in
    // pkg-meta rather than hardcoding any assumption.
    match e {
        FileEntry::Regular(r) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(r.mode, '-'),
            r.uid,
            r.gid,
            r.size,
            r.path,
            width = subpkg_width,
        ),
        FileEntry::Directory(d) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {}",
            subpkg,
            format_mode(d.mode, 'd'),
            d.uid,
            d.gid,
            "-",
            d.path,
            width = subpkg_width,
        ),
        FileEntry::Symlink(s) => format!(
            "[{:width$}]  {} {}:{} {:>10}  {} -> {}",
            subpkg,
            "lrwxrwxrwx",
            s.uid,
            s.gid,
            "-",
            s.path,
            s.target,
            width = subpkg_width,
        ),
    }
}

/// Render a Unix mode word in `drwxrwxrwx` form. The first char
/// is the type indicator the caller supplies (`-` for regular,
/// `d` for directory). Setuid / setgid / sticky bits replace
/// the relevant `x` slots with their conventional letters.
pub fn format_mode(mode: u32, kind: char) -> String {
    let mut s = String::with_capacity(10);
    s.push(kind);
    let setuid = mode & 0o4000 != 0;
    let setgid = mode & 0o2000 != 0;
    let sticky = mode & 0o1000 != 0;
    // Owner
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o100 != 0, setuid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    // Group
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o010 != 0, setgid) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    // Other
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

fn collect_pkg_meta_paths(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_pkg_meta_paths(&p, out);
        } else if p.file_name().and_then(|n| n.to_str()) == Some("pkg-meta") {
            out.push(p);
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
        let (title, body) = build_contents_view(tmp.path(), "nonexistent");
        assert!(title.contains("contents view -- nonexistent"));
        assert!(body.contains("does not exist or is not a directory"), "{body}");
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
        write_meta(tmp.path(), "main", "1.0.0", &minimal_meta("main", "1.0.0"));
        let (title, body) = build_contents_view(tmp.path(), "hello");
        assert!(title.contains("hello"));
        // Header line with subpkg, version, file count.
        assert!(body.contains("[main]"), "{body}");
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
    fn write_meta_release(
        dir: &Path,
        subpkg: &str,
        version: &str,
        release: u32,
    ) {
        let body = minimal_meta(subpkg, version)
            .replace("release = 1", &format!("release = {release}"));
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
        // Simulates the libxcrypt scenario: same target with three
        // releases on disk. Unfiltered shows all three; filtered to
        // release=2 shows only release 2.
        let tmp = tempfile::tempdir().unwrap();
        for r in [1u32, 2, 3] {
            write_meta_release(tmp.path(), "main", "4.5.2", r);
            write_meta_release(tmp.path(), "devel", "4.5.2", r);
        }
        // Unfiltered: all 6 (3 releases x 2 subpkgs) subpackages.
        let (_, all_body) = build_contents_view(tmp.path(), "hello");
        assert!(all_body.contains("6 subpackages"), "got: {all_body}");

        // Filtered to release=2: exactly 2 subpackages, both at -2.
        let (title, body) = build_contents_view_filtered(
            tmp.path(),
            "hello",
            Some(("4.5.2", 2)),
        );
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
        write_meta_release(tmp.path(), "main", "4.5.2", 1);
        let (_, body) = build_contents_view_filtered(
            tmp.path(),
            "hello",
            Some(("4.5.2", 99)),
        );
        assert!(body.contains("no parseable pkg-meta"), "got: {body}");
    }

    #[test]
    fn build_contents_view_merges_multiple_subpackages_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "main", "1.0.0", &minimal_meta("main", "1.0.0"));
        write_meta(tmp.path(), "doc", "1.0.0", &minimal_meta("doc", "1.0.0"));
        let (_, body) = build_contents_view(tmp.path(), "hello");
        // Both subpackages appear.
        assert!(body.contains("[main"), "{body}");
        assert!(body.contains("[doc "), "{body}");
        // Doc sorts before main lexicographically.
        let doc = body.find("[doc ").unwrap();
        let main = body.find("[main").unwrap();
        assert!(doc < main, "expected doc subpkg listed before main: {body}");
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
        let (_, body) = build_contents_view(tmp.path(), "hello");
        assert!(body.contains("[lang/ca"), "{body}");
        assert!(body.contains("1 subpackage"), "{body}");
    }

    #[test]
    fn build_contents_view_surfaces_parse_errors_inline() {
        let tmp = tempfile::tempdir().unwrap();
        write_meta(tmp.path(), "main", "1.0.0", "this is not valid TOML !!");
        let (_, body) = build_contents_view(tmp.path(), "hello");
        assert!(body.contains("no parseable pkg-meta"), "{body}");
        assert!(body.contains("parse "), "{body}");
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
