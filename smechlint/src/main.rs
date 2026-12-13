#![forbid(unsafe_code)]
//! smechlint: lint SSINCL package directories.
//!
//! ```text
//! smechlint [--strict] [--stable] [--quiet] [PATH]...
//! ```
//! A PATH is a package (holding `spk/`), an `spk/` directory, or a tree of packages. Default `.`.
//! Exit 0 clean, 1 on errors (or on warnings with `--strict`), 64 on bad usage.

use std::path::PathBuf;
use std::process::ExitCode;

use smechlint::{Options, Severity, find_packages, lint_with};

fn main() -> ExitCode {
    let (mut strict, mut quiet, mut paths) = (false, false, Vec::<PathBuf>::new());
    let mut opts = Options::default();
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--strict" => strict = true,
            "--quiet" | "-q" => quiet = true,
            "--stable" => opts.stable = true,
            "-h" | "--help" => {
                println!("usage: smechlint [--strict] [--stable] [--quiet] [PATH]...");
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => {
                eprintln!("smechlint: unknown option `{s}`");
                return ExitCode::from(64);
            }
            _ => paths.push(PathBuf::from(a)),
        }
    }
    if paths.is_empty() {
        paths.push(PathBuf::from("."));
    }
    let (mut errors, mut warnings, mut packages) = (0, 0, 0);
    for root in &paths {
        for pkg in find_packages(root) {
            packages += 1;
            for fd in lint_with(&pkg, &opts) {
                match fd.severity {
                    Severity::Error => errors += 1,
                    Severity::Warning => warnings += 1,
                    Severity::Info if quiet => continue,
                    Severity::Info => {}
                }
                let file = if fd.file.is_empty() { "spk".to_string() } else { format!("spk/{}", fd.file) };
                println!("{}: {}: {}: {}", pkg.join(file).display(), fd.severity.letter(), fd.code, fd.message);
            }
        }
    }
    println!("smechlint: {packages} package(s), {errors} error(s), {warnings} warning(s)");
    if errors > 0 || (strict && warnings > 0) { ExitCode::from(1) } else { ExitCode::SUCCESS }
}
