#![forbid(unsafe_code)]
//! spk-sbuild: build an `spk/` package from a clean scratch copy.
//!
//! ```text
//! spk-sbuild [--frozen --maintainer 'Name <email>'] [--keep] PACKAGE_DIR --out REPO [options...]
//! ```
//! 1. Copies `PACKAGE_DIR` into a fresh scratch directory, so the build never sees anything that is
//!    not in the package directory (and the package directory is never modified).
//! 2. With `--frozen`, runs `smech-freeze` on the copy, pinning every rolling source to today's
//!    upstream release (a stable-suite build of a rolling package, without touching the tree). The
//!    pins are printed. Without it, rolling sources stay rolling.
//! 3. Runs `spkg-buildpackage` on the copy (`--stable` when frozen), passing the rest through.
//! 4. Removes the scratch copy, unless `--keep` or the build failed.
//!
//! Binaries: `$SMECH_FREEZE` and `$SPKG_BUILDPACKAGE`, else the ones next to this executable, else
//! `PATH`. Exit code: the failing step's.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let dst = to.join(e.file_name());
        let t = e.file_type()?;
        if t.is_dir() {
            copy_tree(&e.path(), &dst)?;
        } else if t.is_symlink() {
            // keep symlinks as links; never follow one out of the package directory
            #[cfg(unix)]
            std::os::unix::fs::symlink(fs::read_link(e.path())?, &dst)?;
        } else {
            fs::copy(e.path(), &dst)?;
        }
    }
    Ok(())
}

fn tool(env: &str, name: &str) -> PathBuf {
    if let Some(p) = std::env::var_os(env) {
        return p.into();
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        let p = dir.join(name);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(name)
}

fn scratch_base() -> PathBuf {
    std::env::var_os("SPK_SBUILD_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CACHE_HOME").map(|c| PathBuf::from(c).join("spk-sbuild")))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/spk-sbuild")))
        .unwrap_or_else(|| PathBuf::from(".spk-sbuild"))
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("spk-sbuild: {msg}\nusage: spk-sbuild [--frozen --maintainer 'Name <email>'] [--keep] PACKAGE_DIR --out REPO [options...]");
    ExitCode::from(64)
}

fn main() -> ExitCode {
    let (mut frozen, mut keep, mut who, mut dir, mut rest) = (false, false, std::env::var("SPK_MAINTAINER").ok(), None::<PathBuf>, Vec::<String>::new());
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if dir.is_some() {
            rest.push(a);
            continue;
        }
        match a.as_str() {
            "--frozen" => frozen = true,
            "--keep" => keep = true,
            "--maintainer" => who = args.next(),
            "-h" | "--help" => {
                println!("usage: spk-sbuild [--frozen --maintainer 'Name <email>'] [--keep] PACKAGE_DIR --out REPO [options...]");
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => return usage(&format!("unknown option `{s}` before PACKAGE_DIR")),
            _ => dir = Some(PathBuf::from(a)),
        }
    }
    let Some(dir) = dir else { return usage("PACKAGE_DIR is required") };
    if !rest.iter().any(|a| a == "--out") {
        return usage("--out REPO is required");
    }
    if !dir.join("spk").is_dir() {
        return usage(&format!("{} has no spk/ directory (convert it with spk-migrate)", dir.display()));
    }
    if frozen && who.is_none() {
        return usage("--frozen adds a changelog entry and needs --maintainer or $SPK_MAINTAINER");
    }

    let name = dir.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| "package".into());
    let work = scratch_base().join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    // the copy sits in a one-package registry so smech-freeze can find it
    let pkg = work.join("registry").join(&name);
    if let Err(e) = copy_tree(&dir, &pkg) {
        eprintln!("spk-sbuild: copy to {}: {e}", pkg.display());
        return ExitCode::from(1);
    }

    let code = (|| -> u8 {
        if frozen {
            let st = Command::new(tool("SMECH_FREEZE", "smech-freeze"))
                .arg("--registry").arg(work.join("registry"))
                .arg("--cache").arg(work.join("cache"))
                .arg("--maintainer").arg(who.as_deref().unwrap_or_default())
                .status();
            match st {
                Ok(s) if s.success() => {}
                Ok(s) => return s.code().unwrap_or(1).clamp(1, 255) as u8,
                Err(e) => {
                    eprintln!("spk-sbuild: cannot run smech-freeze: {e}");
                    return 127;
                }
            }
        }
        let mut cmd = Command::new(tool("SPKG_BUILDPACKAGE", "spkg-buildpackage"));
        if frozen {
            cmd.arg("--stable");
        }
        match cmd.arg(&pkg).args(&rest).status() {
            Ok(s) => s.code().unwrap_or(1).clamp(0, 255) as u8,
            Err(e) => {
                eprintln!("spk-sbuild: cannot run spkg-buildpackage: {e}");
                127
            }
        }
    })();

    if code == 0 && !keep {
        let _ = fs::remove_dir_all(&work);
    } else {
        eprintln!("spk-sbuild: scratch tree kept at {}", work.display());
    }
    ExitCode::from(code)
}
