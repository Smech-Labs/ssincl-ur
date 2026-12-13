#![forbid(unsafe_code)]
//! spk-put: upload a repo built by `smech-pkg build --out REPO`.
//!
//! ```text
//! spk-put [--dry-run] [--stable --source PACKAGE_DIR...] REPO DEST
//! ```
//! DEST is a directory, or `host:path` (uses `rsync`; `$SPK_RSYNC` names another binary). Files go
//! first and `metadata/timestamp.json` last. `--stable` says DEST is a stable suite: every `--source`
//! package must pass `smechlint --stable` (no unpinned rolling source), and at least one is required,
//! so something rolling cannot be put into a stable suite by accident.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use smechlint::{Options, Severity, lint_with};
use spk_put::{Dest, parse_dest, put_local, rsync_commands};

fn main() -> ExitCode {
    let (mut dry, mut stable, mut sources, mut pos) = (false, false, Vec::<PathBuf>::new(), Vec::<String>::new());
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--dry-run" | "-n" => dry = true,
            "--stable" => stable = true,
            "--source" => match args.next() {
                Some(s) => sources.push(PathBuf::from(s)),
                None => return usage("--source needs a directory"),
            },
            "-h" | "--help" => {
                println!("usage: spk-put [--dry-run] [--stable --source PACKAGE_DIR...] REPO DEST");
                return ExitCode::SUCCESS;
            }
            s if s.starts_with('-') => return usage(&format!("unknown option `{s}`")),
            _ => pos.push(a),
        }
    }
    let [repo, dest] = pos.as_slice() else { return usage("REPO and DEST are required") };
    let repo = PathBuf::from(repo);

    if stable {
        if sources.is_empty() {
            return usage("--stable needs at least one --source PACKAGE_DIR to check");
        }
        let mut bad = 0;
        for s in &sources {
            for fd in lint_with(s, &Options { stable: true }) {
                if fd.severity == Severity::Error {
                    bad += 1;
                    eprintln!("{}: E: {}: {}", s.display(), fd.code, fd.message);
                }
            }
        }
        if bad > 0 {
            eprintln!("spk-put: {bad} error(s) in the sources; nothing was uploaded to a stable suite");
            return ExitCode::from(1);
        }
    }

    match parse_dest(dest) {
        Dest::Local(d) => match put_local(&repo, &d, dry) {
            Ok((copied, skipped)) => {
                println!("spk-put: {} {copied} file(s), {skipped} already there", if dry { "would copy" } else { "copied" });
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("spk-put: {e}");
                ExitCode::from(1)
            }
        },
        Dest::Remote(d) => {
            if let Err(e) = spk_put::plan(&repo) {
                eprintln!("spk-put: {e}");
                return ExitCode::from(1);
            }
            let rsync = std::env::var("SPK_RSYNC").unwrap_or_else(|_| "rsync".into());
            for mut cmd in rsync_commands(&repo, &d, dry) {
                cmd[0] = rsync.clone();
                match Command::new(&cmd[0]).args(&cmd[1..]).status() {
                    Ok(s) if s.success() => {}
                    Ok(s) => {
                        eprintln!("spk-put: `{}` failed ({s}); the remote repo may be incomplete, metadata was not advanced", cmd.join(" "));
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("spk-put: cannot run {}: {e}", cmd[0]);
                        return ExitCode::from(127);
                    }
                }
            }
            println!("spk-put: uploaded to {d}");
            ExitCode::SUCCESS
        }
    }
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("spk-put: {msg}\nusage: spk-put [--dry-run] [--stable --source PACKAGE_DIR...] REPO DEST");
    ExitCode::from(64)
}
