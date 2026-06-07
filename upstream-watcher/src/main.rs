//! One-shot CLI mode of the upstream watcher.
//!
//! `upstream-watcher poll --github OWNER/REPO --tree DIR` runs a
//! single read-only poll: load the tree's last-seen state, ask the
//! backend what is upstream right now, and -- when the tree holds a
//! recipe.toml and a new version was observed -- print the bump that
//! would be applied. Nothing is written: no state advance, no recipe
//! rewrite, no designer submission. The long-running service mode
//! arrives with `watch()`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use upstream_watcher::{SourceKind, WatchConfig, bump, load_state, poll_once};

const USAGE: &str = "usage: upstream-watcher poll (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR [--state-root DIR] [--api-base URL]

Runs one read-only poll of an upstream and reports what it observed.
Prints the recipe.toml bump that a new version would produce, without
applying it. State is read from --state-root (default:
$XDG_STATE_HOME/upstream-watcher or ~/.local/state/upstream-watcher),
keyed by the --tree directory's name; never from inside the tree.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(msg)) => {
            eprintln!("upstream-watcher: {msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(msg)) => {
            eprintln!("upstream-watcher: {msg}");
            ExitCode::FAILURE
        }
    }
}

enum Failure {
    Usage(String),
    Runtime(String),
}

fn run(args: &[String]) -> Result<(), Failure> {
    let (cmd, rest) = args
        .split_first()
        .ok_or_else(|| Failure::Usage("no subcommand".into()))?;
    if cmd != "poll" {
        return Err(Failure::Usage(format!("unknown subcommand {cmd:?}")));
    }
    let opts = PollOpts::parse(rest)?;
    poll(&opts)
}

struct PollOpts {
    source: Source,
    tree: PathBuf,
    state_root: PathBuf,
    api_base: Option<String>,
}

fn default_state_root() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("upstream-watcher"));
        }
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local/state/upstream-watcher"))
}

enum Source {
    Github(String),
    Anitya { distro: String, package: String },
}

impl PollOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut repo = None;
        let mut package = None;
        let mut distro = "Fedora".to_string();
        let mut tree = None;
        let mut state_root = None;
        let mut api_base = None;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut value = |what: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{what} needs a value")))
            };
            match flag.as_str() {
                "--github" => repo = Some(value("--github")?),
                "--anitya" => package = Some(value("--anitya")?),
                "--distro" => distro = value("--distro")?,
                "--tree" => tree = Some(PathBuf::from(value("--tree")?)),
                "--state-root" => state_root = Some(PathBuf::from(value("--state-root")?)),
                "--api-base" => api_base = Some(value("--api-base")?),
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        let source = match (repo, package) {
            (Some(r), None) => {
                if r.split('/').filter(|p| !p.is_empty()).count() != 2 {
                    return Err(Failure::Usage(format!(
                        "--github wants OWNER/REPO, got {r:?}"
                    )));
                }
                Source::Github(r)
            }
            (None, Some(p)) => Source::Anitya { distro, package: p },
            _ => {
                return Err(Failure::Usage(
                    "exactly one of --github / --anitya is required".into(),
                ));
            }
        };
        let tree = tree.ok_or_else(|| Failure::Usage("--tree DIR is required".into()))?;
        let state_root = state_root.or_else(default_state_root).ok_or_else(|| {
            Failure::Usage("--state-root DIR is required (no XDG_STATE_HOME or HOME set)".into())
        })?;
        Ok(Self {
            source,
            tree,
            state_root,
            api_base,
        })
    }
}

fn poll(opts: &PollOpts) -> Result<(), Failure> {
    let runtime = |e: upstream_watcher::Error| Failure::Runtime(e.to_string());
    let name = opts
        .tree
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            Failure::Usage(format!(
                "--tree {} has no terminal name to key state by",
                opts.tree.display()
            ))
        })?;
    match load_state(&opts.state_root, name).map_err(runtime)? {
        Some(state) => println!("state:    last_seen {}", state.last_seen),
        None => println!("state:    none (never polled)"),
    }
    let (source_kind, default_base) = match &opts.source {
        Source::Github(repo) => (
            SourceKind::GithubReleases { repo: repo.clone() },
            "https://api.github.com",
        ),
        Source::Anitya { distro, package } => (
            SourceKind::ReleaseMonitoringOrg {
                distro: distro.clone(),
                package: package.clone(),
            },
            "https://release-monitoring.org",
        ),
    };
    let config = WatchConfig {
        source_kind,
        upstream_url: opts
            .api_base
            .clone()
            .unwrap_or_else(|| default_base.to_string()),
        recipe_dir: opts.tree.clone(),
        state_root: opts.state_root.clone(),
        poll_interval: Duration::from_secs(0),
    };
    let Some(observed) = poll_once(&config).map_err(runtime)? else {
        println!(
            "verdict:  no new version (unchanged since last_seen, or upstream has no releases)"
        );
        return Ok(());
    };
    println!("observed: {} ({})", observed.raw, observed.artifact_url);
    let recipe = bump::recipe_path(&opts.tree);
    let Ok(text) = std::fs::read_to_string(&recipe) else {
        println!(
            "verdict:  new version; no readable {} -- bump plan skipped",
            recipe.display()
        );
        return Ok(());
    };
    match bump::plan(&text, &recipe, &observed.raw).map_err(runtime)? {
        Some(p) => {
            println!("verdict:  new version");
            println!(
                "bump:     {} -> {} (release {} -> 1)",
                p.old_version, p.new_version, p.old_release
            );
            println!("          url {}", p.new_url);
            println!("          (dry run: nothing written)");
        }
        None => println!("verdict:  recipe.toml is already at the observed version"),
    }
    Ok(())
}
