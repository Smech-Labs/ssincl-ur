use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pkg_format::FileEntry;
use pkg_resolve::PackageId;
use sha2::{Digest, Sha256};

use crate::cli::VerifyArgs;
use crate::cmd::{Ctx, Error};
use crate::common::sets::{expand_set_specs, installed_members};
use crate::common::{subpkg::expand_installed, verbose};

/// One per-file verdict line. `ok` files are suppressed under `--quiet`.
/// `path` is the manifest path so callers (e.g. `repair`) can act on failures.
pub(crate) struct Line {
    pub(crate) ok: bool,
    /// The file could not be read, which says nothing about drift.
    pub(crate) io: bool,
    /// An `/etc` file whose content was edited: not `ok`, but not a failure
    /// either, since install, upgrade, remove and repair all keep it.
    pub(crate) kept: bool,
    pub(crate) text: String,
    pub(crate) path: String,
}

pub fn run(ctx: &Ctx, args: VerifyArgs) -> Result<(), Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(Error::from)?;
    let installed = crate::common::subpkg::installed_ids(&state);
    let (wanted, skipped) = if args.all {
        (installed.clone(), Vec::new())
    } else {
        select(ctx, &installed, &args.names)?
    };
    for s in &skipped {
        eprintln!("note: {s}");
    }

    let mut records = Vec::new();
    let mut total = 0usize;
    let mut failed = 0usize;
    let mut unreadable = 0usize;
    let mut kept: Vec<String> = Vec::new();
    let mut to_repair: Vec<String> = Vec::new();
    let p = verbose::phase(format!("verify {} subpkg(s)", wanted.len()));
    for (id, m, checked) in scan(&state, &wanted, &args.root) {
        verbose::log(2, format!("verify {}/{}: {} file(s)", id.name, id.subpkg, m.files.len()));
        let mut lines = Vec::new();
        for line in checked {
            total += 1;
            if line.kept {
                kept.push(line.path.clone());
            } else if !line.ok {
                failed += 1;
                if !line.io && !to_repair.contains(&id.name) {
                    to_repair.push(id.name.clone());
                }
            }
            if line.io {
                unreadable += 1;
            }
            verbose::log(3, line.text.clone());
            lines.push(line);
        }
        records.push((format!("{}/{}", id.name, id.subpkg), lines));
    }
    p.done_with(format!("{total} file(s) checked, {failed} failed"));

    if ctx.json {
        let v = serde_json::json!({
            "ok": failed == 0,
            "checked": total,
            "failed": failed,
            "kept": kept,
            "skipped": skipped,
            "packages": records.iter().map(|(name, lines)| serde_json::json!({
                "package": name,
                "problems": lines.iter().filter(|l| !l.ok && !l.kept)
                    .map(|l| l.text.clone()).collect::<Vec<_>>(),
                "kept": lines.iter().filter(|l| l.kept)
                    .map(|l| l.path.clone()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        for (name, lines) in &records {
            // A clean package under --quiet is not worth a header line: under
            // --all that would be a list of everything installed.
            if args.quiet && lines.iter().all(|l| l.ok) {
                continue;
            }
            println!("{name}");
            for l in lines {
                if args.quiet && l.ok {
                    continue;
                }
                println!("  {}", l.text);
            }
        }
    }
    warn_kept(&kept);

    if failed == 0 {
        Ok(())
    } else if failed == unreadable {
        Err(Error::Verify(format!(
            "{failed} of {total} files could not be read (permission?); re-run as root"
        )))
    } else {
        Err(Error::Verify(format!(
            "{failed} of {total} files failed verification; {}",
            repair_hint(&to_repair)
        )))
    }
}

/// The installed subpkgs `names` select, plus a note per set member that
/// selects nothing. A plain name that is not installed is an error, as is a
/// set none of whose members is installed.
fn select(
    ctx: &Ctx,
    installed: &BTreeSet<PackageId>,
    names: &[String],
) -> Result<(BTreeSet<PackageId>, Vec<String>), Error> {
    let mut wanted = BTreeSet::new();
    let mut skipped = Vec::new();
    for name in names {
        let Some(set) = crate::common::sets::set_ref(name)? else {
            wanted.extend(expand_installed(installed, name).map_err(Error::Verify)?);
            continue;
        };
        let exp = expand_set_specs(ctx, std::slice::from_ref(name))?;
        let (ids, notes) = installed_members(installed, set, &exp).map_err(Error::Verify)?;
        wanted.extend(ids);
        skipped.extend(notes);
    }
    Ok((wanted, skipped))
}

fn repair_hint(names: &[String]) -> String {
    match names {
        [one] => format!("run 'pkg repair {one}' to restore them from the package"),
        many => format!(
            "run 'pkg repair <name>' to restore them from the package, for each of: {}",
            many.join(" ")
        ),
    }
}

/// Verify one manifest file entry against the on-disk copy under `root`.
/// The tag is `ok` when clean, `KEPT config` for an edited `/etc` file,
/// else a short code: `missing`, `type` (not the expected kind), `mode`,
/// `size`, `sha256`, `target` (wrong symlink), or `io` (unreadable).
/// Absolute manifest paths are re-rooted under `root`.
pub(crate) fn check(root: &Path, f: &FileEntry) -> Line {
    let path = f.path();
    let disk = rooted(root, path);
    let meta = match std::fs::symlink_metadata(&disk) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fail("missing", path),
        Err(_) => return fail("io", path),
    };
    let ft = meta.file_type();
    match f {
        FileEntry::Directory(_) => {
            if ft.is_dir() {
                ok("d", path)
            } else {
                fail("type", path)
            }
        }
        FileEntry::Symlink(s) => {
            if !ft.is_symlink() {
                return fail("type", path);
            }
            match std::fs::read_link(&disk) {
                Ok(t) if t.as_path() == Path::new(&s.target) => ok("l", path),
                Ok(_) => fail("target", path),
                Err(_) => fail("io", path),
            }
        }
        FileEntry::Regular(r) => {
            if !ft.is_file() {
                return fail("type", path);
            }
            // An edit to an /etc file is the admin's config, which
            // pkg-install's divert_edited_config keeps, whatever its mode.
            // Its shipped content with another mode is still drift.
            if r.path.starts_with("/etc/") {
                match sha256_file(&disk) {
                    Ok(h) if h != r.sha256 => return kept(path),
                    Ok(_) => {}
                    Err(_) => return fail("io", path),
                }
            }
            if meta.len() != r.size {
                return fail("size", path);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o7777 != r.mode & 0o7777 {
                    return fail("mode", path);
                }
            }
            match sha256_file(&disk) {
                Ok(h) if h == r.sha256 => ok("f", path),
                Ok(_) => fail("sha256", path),
                Err(_) => fail("io", path),
            }
        }
    }
}

/// Every file of each installed subpkg in `wanted`, checked against `root`.
pub(crate) fn scan<'s>(
    state: &'s pkg_state::State,
    wanted: &BTreeSet<PackageId>,
    root: &Path,
) -> Vec<(&'s pkg_state::PackageId, &'s pkg_format::Manifest, Vec<Line>)> {
    state
        .list()
        .filter(|(id, _)| wanted.contains(&PackageId::new(&id.name, &id.subpkg)))
        .map(|(id, m)| (id, m, m.files.iter().map(|f| check(root, f)).collect()))
        .collect()
}

/// On stderr, so it is seen even when stdout goes to a pipe or under --json.
pub(crate) fn warn_kept(paths: &[String]) {
    for p in paths {
        eprintln!("warning: {p} is edited and differs from the package; it is kept");
    }
}

pub(crate) fn rooted(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.strip_prefix('/').unwrap_or(abs))
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn ok(kind: &str, path: &str) -> Line {
    Line { ok: true, io: false, kept: false, text: format!("ok    {kind} {path}"), path: path.to_string() }
}

fn fail(code: &str, path: &str) -> Line {
    Line {
        ok: false,
        io: code == "io",
        kept: false,
        text: format!("FAIL  {code} {path}"),
        path: path.to_string(),
    }
}

fn kept(path: &str) -> Line {
    Line { ok: false, io: false, kept: true, text: format!("KEPT  config {path}"), path: path.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn regular(path: &str, content: &[u8], mode: u32) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode,
            sha256: hex::encode(Sha256::digest(content)),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn write(root: &Path, rel: &str, content: &[u8], mode: u32) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn verdict(root: &Path, f: &FileEntry) -> String {
        check(root, f).text.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn a_same_size_substitution_fails_on_sha256() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "usr/bin/foo", b"abcd", 0o755);
        assert_eq!(verdict(t.path(), &regular("/usr/bin/foo", b"abcd", 0o755)), "ok f");
        assert_eq!(verdict(t.path(), &regular("/usr/bin/foo", b"abce", 0o755)), "FAIL sha256");
    }

    #[test]
    fn an_edited_etc_file_is_kept_not_failed() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "etc/foo.conf", b"edited, longer", 0o600);
        let line = check(t.path(), &regular("/etc/foo.conf", b"shipped", 0o644));
        assert!(line.kept && !line.ok, "{}", line.text);
        assert_eq!(verdict(t.path(), &regular("/etc/foo.conf", b"shipped", 0o644)), "KEPT config");
        // Outside /etc the same edit is drift.
        write(t.path(), "usr/foo.conf", b"edited, longer", 0o644);
        assert_eq!(verdict(t.path(), &regular("/usr/foo.conf", b"shipped", 0o644)), "FAIL size");
        // The shipped content with another mode is drift in /etc too.
        write(t.path(), "etc/foo.conf", b"shipped", 0o600);
        assert_eq!(verdict(t.path(), &regular("/etc/foo.conf", b"shipped", 0o644)), "FAIL mode");
    }

    #[test]
    fn a_mode_change_fails_on_mode() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "usr/bin/foo", b"abcd", 0o4755);
        assert_eq!(verdict(t.path(), &regular("/usr/bin/foo", b"abcd", 0o755)), "FAIL mode");
    }

    #[test]
    fn the_wrong_kind_of_entry_fails_on_type() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "f", b"x", 0o644);
        std::os::unix::fs::symlink("f", t.path().join("l")).unwrap();
        let dir = |p: &str| FileEntry::Directory(DirectoryEntry { path: p.into(), mode: 0o755, uid: 0, gid: 0 });
        let link = |p: &str, target: &str| {
            FileEntry::Symlink(SymlinkEntry { path: p.into(), target: target.into(), uid: 0, gid: 0 })
        };
        assert_eq!(verdict(t.path(), &dir("/f")), "FAIL type");
        assert_eq!(verdict(t.path(), &link("/f", "x")), "FAIL type");
        assert_eq!(verdict(t.path(), &regular("/l", b"x", 0o644)), "FAIL type");
        assert_eq!(verdict(t.path(), &link("/l", "f")), "ok l");
        assert_eq!(verdict(t.path(), &link("/l", "g")), "FAIL target");
        assert_eq!(verdict(t.path(), &dir("/")), "ok d");
    }

    #[test]
    fn an_unreadable_parent_is_io_not_missing() {
        if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "etc/secret/a.conf", b"x", 0o644);
        let parent = t.path().join("etc/secret");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
        let line = check(t.path(), &regular("/etc/secret/a.conf", b"x", 0o644));
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(line.io && line.text.starts_with("FAIL  io"), "{}", line.text);
        assert_eq!(verdict(t.path(), &regular("/etc/nothere", b"x", 0o644)), "FAIL missing");
    }
}
