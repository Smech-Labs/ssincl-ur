#![forbid(unsafe_code)]
//! spkg-buildpackage: the `dpkg-buildpackage` of SSINCL.
//!
//! ```text
//! spkg-buildpackage [--no-lint] [--strict] [--stable] PACKAGE_DIR --out REPO [smech-pkg build options...]
//! ```
//! 1. Runs `smechlint` on `PACKAGE_DIR`; any error stops the build (`--strict`: warnings too; `--stable`: unpinned rolling sources too;
//!    `--no-lint` skips the step and says so).
//! 2. Runs `smech-pkg build PACKAGE_DIR --out REPO ...`, which resolves the sysroot, builds in the
//!    sandbox and publishes the signed `.spkg` files into REPO. The binary is `$SMECH_PKG` or
//!    `smech-pkg` from `PATH`. Everything after `PACKAGE_DIR` is passed through unchanged.
//!
//! Exit code: the build's own, 1 when the lint gate fails, 64 on bad usage.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use smechlint::{Options, Severity, lint_with};

fn main() -> ExitCode {
    let mut strict = false;
    let mut no_lint = false;
    let mut lint_opts = Options::default();
    let mut dir: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--strict" if dir.is_none() => strict = true,
            "--no-lint" if dir.is_none() => no_lint = true,
            "--stable" if dir.is_none() => lint_opts.stable = true,
            "-h" | "--help" if dir.is_none() => {
                println!("usage: spkg-buildpackage [--no-lint] [--strict] [--stable] PACKAGE_DIR --out REPO [smech-pkg build options...]");
                return ExitCode::SUCCESS;
            }
            _ if dir.is_none() && !a.starts_with('-') => dir = Some(PathBuf::from(a)),
            _ if dir.is_none() => {
                eprintln!("spkg-buildpackage: unknown option `{a}` before PACKAGE_DIR");
                return ExitCode::from(64);
            }
            _ => rest.push(a),
        }
    }
    let Some(dir) = dir else {
        eprintln!("spkg-buildpackage: PACKAGE_DIR is required");
        return ExitCode::from(64);
    };
    if !rest.iter().any(|a| a == "--out") {
        eprintln!("spkg-buildpackage: --out REPO is required");
        return ExitCode::from(64);
    }

    if no_lint {
        eprintln!("spkg-buildpackage: lint skipped (--no-lint)");
    } else {
        let (mut errors, mut warnings) = (0, 0);
        for fd in lint_with(&dir, &lint_opts) {
            match fd.severity {
                Severity::Error => errors += 1,
                Severity::Warning => warnings += 1,
                Severity::Info => continue,
            }
            let file = if fd.file.is_empty() { "spk".to_string() } else { format!("spk/{}", fd.file) };
            eprintln!("{}: {}: {}: {}", dir.join(file).display(), fd.severity.letter(), fd.code, fd.message);
        }
        if errors > 0 || (strict && warnings > 0) {
            eprintln!("spkg-buildpackage: lint failed ({errors} error(s), {warnings} warning(s)); nothing was built");
            return ExitCode::from(1);
        }
    }

    let pkg = std::env::var_os("SMECH_PKG").unwrap_or_else(|| "smech-pkg".into());
    match Command::new(&pkg).arg("build").arg(&dir).args(&rest).status() {
        Ok(s) => ExitCode::from(s.code().unwrap_or(1).clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("spkg-buildpackage: cannot run {}: {e}", std::path::Path::new(&pkg).display());
            ExitCode::from(127)
        }
    }
}
