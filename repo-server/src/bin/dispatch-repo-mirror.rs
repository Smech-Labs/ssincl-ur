//! Push repos to a plain static-files server over rsync, in the order
//! docs/design/repo.md "Mirroring" requires. See `repo_server::mirror`.
//!
//!   dispatch-repo-mirror [--dry-run] [--rsh CMD] [--state-dir DIR] [--retention SECS]
//!               <dest-base> <repo-root>=<dest-rel> ...
//!
//! Repos are pushed in the order given, and a repo may not come before one it
//! consumes. The destination needs sshd and rsync only.
//!
//! Example:
//!   dispatch-repo-mirror repo@repo.example.org:/srv/repo \
//!     /var/lib/dispatcher/repo/Sandcastle/Base=Sandcastle/Base \
//!     /var/lib/dispatcher/repo/Sandcastle/Common=Sandcastle/Common
//!
//! --dry-run freezes each repo and reports what the content step would send
//! and what the delete step would remove, without writing anything remote or
//! touching the deletion ledger.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use repo_server::mirror::{check_push_order, repo_identity, Mirror};

const USAGE: &str = "usage: dispatch-repo-mirror [--dry-run] [--rsh CMD] [--state-dir DIR] \
                     [--retention SECS] <dest-base> <repo-root>=<dest-rel> ...";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dispatch-repo-mirror: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut dry_run = false;
    let mut rsh = Some("ssh -o BatchMode=yes".to_string());
    let mut state_dir: Option<PathBuf> = None;
    let mut retention = repo_server::METADATA_RETENTION;
    let mut positional = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |flag: &str| args.next().ok_or(format!("{flag} needs a value\n{USAGE}"));
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--rsh" => rsh = Some(value("--rsh")?),
            "--state-dir" => state_dir = Some(PathBuf::from(value("--state-dir")?)),
            "--retention" => {
                let secs = value("--retention")?;
                let secs: u64 = secs.parse().map_err(|_| format!("bad --retention {secs:?}"))?;
                retention = Duration::from_secs(secs);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            s if s.starts_with('-') => return Err(format!("unknown flag {s}\n{USAGE}")),
            _ => positional.push(a),
        }
    }
    let (base, repos) = positional.split_first().ok_or(USAGE)?;
    if repos.is_empty() {
        return Err(USAGE.to_string());
    }
    let state_dir = match state_dir {
        Some(d) => d,
        None => default_state_dir()?,
    };

    let mut mirrors = Vec::new();
    for spec in repos {
        let (src, rel) = spec
            .split_once('=')
            .ok_or(format!("{spec:?} is not <repo-root>=<dest-rel>"))?;
        mirrors.push(Mirror {
            src: PathBuf::from(src),
            dst: format!("{}/{}", base.trim_end_matches('/'), rel.trim_matches('/')),
            rsh: rsh.clone(),
            state_dir: state_dir.clone(),
            retention,
        });
    }
    let identities: Vec<_> = mirrors.iter().map(|m| repo_identity(&m.src)).collect();
    check_push_order(&identities).map_err(|e| e.to_string())?;

    for m in &mirrors {
        let label = m.src.display();
        if dry_run {
            let chain = m.freeze().map_err(|e| format!("{label}: {e}"))?;
            let sent = m.push_content(&chain, true).map_err(|e| format!("{label}: {e}"))?;
            let del = m
                .delete(&chain, SystemTime::now(), true)
                .map_err(|e| format!("{label}: {e}"))?;
            println!(
                "{label} -> {}: timestamp v{}, would send {sent} files, would delete {}, {} pending",
                m.dst,
                chain.timestamp_version,
                del.deleted.len(),
                del.pending
            );
            continue;
        }
        let (chain, del) = m.run().map_err(|e| format!("{label}: {e}"))?;
        println!(
            "{label} -> {}: now serving timestamp v{}, deleted {}, {} pending deletion",
            m.dst,
            chain.timestamp_version,
            del.deleted.len(),
            del.pending
        );
    }
    Ok(())
}

fn default_state_dir() -> Result<PathBuf, String> {
    if let Some(d) = std::env::var_os("XDG_STATE_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d).join("dispatch-repo-mirror"));
    }
    let home = std::env::var_os("HOME").ok_or("neither XDG_STATE_HOME nor HOME is set")?;
    Ok(PathBuf::from(home).join(".local/state/dispatch-repo-mirror"))
}
