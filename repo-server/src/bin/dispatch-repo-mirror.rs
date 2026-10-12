//! Push repos to a plain static-files server over rsync, in the order
//! docs/design/repo.md "Mirroring" requires. See `repo_server::mirror`.
//!
//! ```text
//! dispatch-repo-mirror --config FILE [--force] [--dry-run]
//! dispatch-repo-mirror [--force] [--dry-run] [--rsh CMD] [--retention SECS] [--streams N]
//!                      <dest-base> <repo-root>=<dest-rel> ...
//! ```
//!
//! The first form is what the timer runs: the config names the remote and
//! the repos to push, in order. The second pushes whatever is named on the
//! command line, for a one-off sync of a repo the config leaves out. Either
//! way repos are pushed in the order given, a repo may not come before one it
//! consumes, and a repo whose timestamp has not moved since its last push is
//! skipped unless --force. The destination needs sshd and rsync only.
//!
//! --dry-run freezes each repo and reports what the content step would send
//! and what the delete step would remove, without writing anything remote or
//! touching the ledger.
//!
//! Each step, each chunk and each retry is reported as it happens, which is
//! what the journal shows for a push that runs for hours. --quiet leaves only
//! the per-repo summary.
//!
//! Debug payloads are deferred until every repo has flipped, and content
//! transfers stop once --max-runtime (default three hours, 0 for none) has
//! passed; the next run resumes them from their partial files.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use repo_server::mirror::{check_push_order, repo_identity, Mirror, MirrorConfig, MirrorError, Pushed};

const USAGE: &str = "usage: dispatch-repo-mirror --config FILE [--force] [--dry-run]\n       \
                     dispatch-repo-mirror [--force] [--dry-run] [--rsh CMD] [--retention SECS] \
                     [--streams N] [--max-runtime SECS] [--state-dir DIR] [--quiet] \
                     <dest-base> <repo-root>=<dest-rel> ...\n       \
                     dispatch-repo-mirror --version";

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
    let mut force = false;
    let mut config: Option<PathBuf> = None;
    let mut rsh: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut retention: Option<Duration> = None;
    let mut streams: Option<usize> = None;
    let mut max_runtime: Option<Duration> = None;
    let mut quiet = false;
    let mut positional = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |flag: &str| args.next().ok_or(format!("{flag} needs a value\n{USAGE}"));
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--quiet" => quiet = true,
            "--force" => force = true,
            "--config" => config = Some(PathBuf::from(value("--config")?)),
            "--rsh" => rsh = Some(value("--rsh")?),
            "--state-dir" => state_dir = Some(PathBuf::from(value("--state-dir")?)),
            "--streams" => {
                let s = value("--streams")?;
                let n: usize = s.parse().map_err(|_| format!("bad --streams {s:?}"))?;
                if n == 0 {
                    return Err("--streams must be at least 1".into());
                }
                streams = Some(n);
            }
            "--max-runtime" => {
                let secs = value("--max-runtime")?;
                let secs: u64 = secs.parse().map_err(|_| format!("bad --max-runtime {secs:?}"))?;
                max_runtime = Some(Duration::from_secs(secs));
            }
            "--retention" => {
                let secs = value("--retention")?;
                let secs: u64 = secs.parse().map_err(|_| format!("bad --retention {secs:?}"))?;
                retention = Some(Duration::from_secs(secs));
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("dispatch-repo-mirror {}", version_stamp::VERSION);
                return Ok(());
            }
            s if s.starts_with('-') => return Err(format!("unknown flag {s}\n{USAGE}")),
            _ => positional.push(a),
        }
    }

    let (base, repos) = match (&config, positional.split_first()) {
        (Some(path), None) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let c = MirrorConfig::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            rsh = rsh.or(c.rsh);
            retention = retention.or(c.retention);
            streams = streams.or(c.streams);
            max_runtime = max_runtime.or(c.max_runtime);
            (c.remote, c.repos)
        }
        (None, Some((base, specs))) if !specs.is_empty() => {
            let mut repos = Vec::new();
            for spec in specs {
                let (src, rel) = spec
                    .split_once('=')
                    .ok_or(format!("{spec:?} is not <repo-root>=<dest-rel>"))?;
                repos.push((PathBuf::from(src), rel.to_string()));
            }
            (base.clone(), repos)
        }
        (Some(_), Some(_)) => return Err(format!("--config takes no repo arguments\n{USAGE}")),
        _ => return Err(USAGE.to_string()),
    };
    // Keepalives notice a dead link in two minutes; ConnectTimeout stops a
    // black-holed AAAA costing ~2 min per ssh before the v4 fallback.
    let rsh = rsh.or_else(|| {
        Some(
            "ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=4"
                .to_string(),
        )
    });
    let retention = retention.unwrap_or(repo_server::METADATA_RETENTION);
    let streams = streams.unwrap_or(repo_server::mirror::DEFAULT_STREAMS);
    let deadline = match max_runtime.unwrap_or(repo_server::mirror::DEFAULT_MAX_RUNTIME) {
        d if d.is_zero() => None,
        d => Some(Instant::now() + d),
    };
    let state_dir = match state_dir {
        Some(d) => d,
        None => default_state_dir()?,
    };

    let mirrors: Vec<Mirror> = repos
        .into_iter()
        .map(|(src, rel)| Mirror {
            src,
            dst: format!("{}/{}", base.trim_end_matches('/'), rel.trim_matches('/')),
            rsh: rsh.clone(),
            state_dir: state_dir.clone(),
            retention,
            streams,
            deadline,
            log: !quiet,
        })
        .collect();
    let identities: Vec<_> = mirrors.iter().map(|m| repo_identity(&m.src)).collect();
    check_push_order(&identities).map_err(|e| e.to_string())?;

    for m in &mirrors {
        let label = m.src.display();
        if dry_run {
            // Waits out a running push: freeze restages what that push reads.
            let lock = m.lock().map_err(|e| format!("{label}: {e}"))?;
            let chain = m.freeze(&lock).map_err(|e| format!("{label}: {e}"))?;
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
        match m.run(force) {
            Err(MirrorError::OutOfTime) => {
                // The repos after this one wait too: none may flip ahead of
                // one it consumes, and the budget is spent either way.
                println!("{label} -> {}: out of time before the flip, resuming next run", m.dst);
                return Ok(());
            }
            Err(e) => return Err(format!("{label}: {e}")),
            Ok(Pushed::Unchanged) => println!("{label} -> {}: unchanged since the last push", m.dst),
            Ok(Pushed::Flipped { chain, report }) => println!(
                "{label} -> {}: now serving timestamp v{}, deleted {}, {} pending deletion",
                m.dst,
                chain.timestamp_version,
                report.deleted.len(),
                report.pending
            ),
        }
    }
    if dry_run {
        return Ok(());
    }
    for m in &mirrors {
        let label = m.src.display();
        let r = m.send_deferred().map_err(|e| format!("{label}: {e}"))?;
        if r.sent > 0 || r.owed > 0 {
            println!(
                "{label} -> {}: sent {} deferred payload(s), {} still owed",
                m.dst, r.sent, r.owed
            );
        }
        if r.out_of_time {
            break;
        }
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
