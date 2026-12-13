#![forbid(unsafe_code)]
//! smech-changelog: add an entry to `spk/changelog`. Bumping a version means adding an entry, so every
//! bump leaves a history (SPK-DIR.md).
//!
//! ```text
//! smech-changelog [-C DIR] -v VERSION [-m MSG]...   new upstream version, release 1
//! smech-changelog [-C DIR] -i [-m MSG]...           same version, release + 1
//! smech-changelog [-C DIR] --show                   print the newest version-release
//! options: -D DIST  -u URGENCY  --maintainer "Name <email>"  --date UNIX_TIME
//! ```
//! `DIR` is the package root (holding `spk/`) or the `spk/` directory itself, default `.`.
//! The maintainer is `--maintainer`, else `$SPK_MAINTAINER`; there is no default identity.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use spk_dir::{NewEntry, add_entry, top_of};

const USAGE: &str = "usage: smech-changelog [-C DIR] (-v VERSION | -i | --show) [-m MSG]... [-D DIST] [-u URGENCY] [--maintainer 'Name <email>'] [--date UNIX_TIME]";

fn changelog_path(dir: &Path) -> PathBuf {
    if dir.join("spk").is_dir() { dir.join("spk/changelog") } else { dir.join("changelog") }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn run() -> Result<(), String> {
    let (mut dir, mut version, mut incr, mut show) = (PathBuf::from("."), None::<String>, false, false);
    let (mut msgs, mut dist, mut urgency) = (Vec::<String>::new(), None::<String>, "medium".to_string());
    let (mut who, mut date) = (std::env::var("SPK_MAINTAINER").ok(), None::<i64>);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut next = |opt: &str| args.next().ok_or_else(|| format!("{opt} needs a value\n{USAGE}"));
        match a.as_str() {
            "-C" => dir = PathBuf::from(next("-C")?),
            "-v" => version = Some(next("-v")?),
            "-i" => incr = true,
            "--show" => show = true,
            "-m" => msgs.push(next("-m")?),
            "-D" => dist = Some(next("-D")?),
            "-u" => urgency = next("-u")?,
            "--maintainer" => who = Some(next("--maintainer")?),
            "--date" => date = Some(next("--date")?.parse().map_err(|_| "--date takes UNIX seconds".to_string())?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    let path = changelog_path(&dir);
    let old = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (name, top_version, top_release, top_dist) = top_of(&old).map_err(|e| e.to_string())?;
    if show {
        println!("{name} {top_version}-{top_release}");
        return Ok(());
    }
    if version.is_some() == incr {
        return Err(format!("give exactly one of -v VERSION or -i\n{USAGE}"));
    }
    let (v, r) = match version {
        Some(v) => (v, 1),
        None => (top_version, top_release + 1),
    };
    if msgs.is_empty() {
        msgs.push(if incr { "Rebuild.".into() } else { format!("New upstream release {v}.") });
    }
    let who = who.ok_or("no maintainer: pass --maintainer or set SPK_MAINTAINER (a real person's `Name <email>`)")?;
    let dist = dist.unwrap_or(top_dist);
    let entry = NewEntry { version: &v, release: r, distribution: &dist, urgency: &urgency, messages: &msgs, maintainer: &who, timestamp: date.unwrap_or_else(now) };
    let new = add_entry(&old, &entry).map_err(|e| e.to_string())?;
    std::fs::write(&path, new).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("{name} {v}-{r}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("smech-changelog: {e}");
            ExitCode::from(1)
        }
    }
}
