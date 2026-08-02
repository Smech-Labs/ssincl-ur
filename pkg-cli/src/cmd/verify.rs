use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pkg_format::FileEntry;
use pkg_resolve::PackageId;
use sha2::{Digest, Sha256};

use crate::cli::VerifyArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{subpkg::expand_installed, verbose};

/// One per-file verdict line. `ok` files are suppressed under `--quiet`.
/// `path` is the manifest path so callers (e.g. `repair`) can act on failures.
pub(crate) struct Line {
    pub(crate) ok: bool,
    pub(crate) text: String,
    pub(crate) path: String,
}

pub fn run(ctx: &Ctx, args: VerifyArgs) -> Result<(), Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    let wanted = expand_installed(&installed, &args.name).map_err(Error::Verify)?;

    let mut records = Vec::new();
    let mut total = 0usize;
    let mut failed = 0usize;
    let p = verbose::phase(format!("verify {} subpkg(s)", wanted.len()));
    for (id, m) in state.list() {
        if !wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            continue;
        }
        verbose::log(2, format!("verify {}/{}: {} file(s)", id.name, id.subpkg, m.files.len()));
        let mut lines = Vec::new();
        for f in &m.files {
            total += 1;
            let line = check(&args.root, f);
            if !line.ok {
                failed += 1;
            }
            verbose::log(3, format!("{} {}", if line.ok { "ok  " } else { "FAIL" }, line.path));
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
            "packages": records.iter().map(|(name, lines)| serde_json::json!({
                "package": name,
                "problems": lines.iter().filter(|l| !l.ok)
                    .map(|l| l.text.clone()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        for (name, lines) in &records {
            println!("{name}");
            for l in lines {
                if args.quiet && l.ok {
                    continue;
                }
                println!("  {}", l.text);
            }
        }
    }

    if failed == 0 {
        Ok(())
    } else {
        Err(Error::Verify(format!(
            "{failed} of {total} files failed verification; run 'pkg repair {}' to restore them from the package",
            args.name
        )))
    }
}

/// Verify one manifest file entry against the on-disk copy under `root`.
/// The tag is `ok` when clean, else a short code: `missing`, `type`
/// (not the expected kind), `mode`, `size`, `sha256`, `target` (wrong
/// symlink), or `io` (unreadable). Absolute manifest paths are re-rooted
/// under `root`.
pub(crate) fn check(root: &Path, f: &FileEntry) -> Line {
    let path = f.path();
    let disk = rooted(root, path);
    let meta = match std::fs::symlink_metadata(&disk) {
        Ok(m) => m,
        Err(_) => return fail("missing", path),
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
                Ok(t) if t == PathBuf::from(&s.target) => ok("l", path),
                Ok(_) => fail("target", path),
                Err(_) => fail("io", path),
            }
        }
        FileEntry::Regular(r) => {
            if !ft.is_file() {
                return fail("type", path);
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

fn rooted(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.strip_prefix('/').unwrap_or(abs))
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn ok(kind: &str, path: &str) -> Line {
    Line { ok: true, text: format!("ok    {kind} {path}"), path: path.to_string() }
}

fn fail(code: &str, path: &str) -> Line {
    Line { ok: false, text: format!("FAIL  {code} {path}"), path: path.to_string() }
}
