//! One-shot CLI modes of the upstream watcher.
//!
//! `upstream-watcher poll --github OWNER/REPO --tree DIR` runs a
//! single read-only poll: load the tree's last-seen state, ask the
//! backend what is upstream right now, and -- when the tree holds a
//! recipe.toml and a new version was observed -- print the bump that
//! would be applied. Nothing is written: no state advance, no recipe
//! rewrite, no designer submission.
//!
//! `upstream-watcher submit ... --closure NAME --designer-mcp CMD`
//! runs the full single-iteration pipeline: poll, fetch + hash the
//! new artifact, stage a bumped working copy under the state root,
//! hand the candidate to the designer via designer-mcp, and advance
//! last_seen on success. The long-running service mode arrives with
//! `watch()`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use upstream_watcher::handoff::{CandidateSubmission, DesignerHandoff, McpHandoff};
use upstream_watcher::{
    SourceKind, TreeState, WatchConfig, artifact, bump, handoff, load_state, poll_once, store_state,
};

const USAGE: &str = "usage: upstream-watcher poll   (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR [--state-root DIR] [--api-base URL]
       upstream-watcher submit (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR --closure NAME --designer-mcp 'CMD [ARGS...]' [--state-root DIR] [--api-base URL]

poll runs one read-only poll of an upstream and reports what it
observed, printing the recipe.toml bump a new version would produce
without applying it. submit performs the bump for real: fetch + hash
the new artifact, stage a bumped working copy under the state root,
submit it to the designer via designer-mcp (e.g. --designer-mcp
'designer-mcp serve /data/designer'), and advance last_seen. State
lives in --state-root (default: $XDG_STATE_HOME/upstream-watcher or
~/.local/state/upstream-watcher), keyed by the --tree directory's
name; never inside the tree.";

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
    match cmd.as_str() {
        "poll" => {
            let opts = PollOpts::parse(rest, false)?;
            poll(&opts)
        }
        "submit" => {
            let opts = PollOpts::parse(rest, true)?;
            submit(&opts)
        }
        other => Err(Failure::Usage(format!("unknown subcommand {other:?}"))),
    }
}

struct PollOpts {
    source: Source,
    tree: PathBuf,
    state_root: PathBuf,
    api_base: Option<String>,
    /// submit only: designer closure to file the candidate into.
    closure: Option<String>,
    /// submit only: designer-mcp server command, whitespace-split.
    designer_mcp: Option<Vec<String>>,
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
    fn parse(args: &[String], for_submit: bool) -> Result<Self, Failure> {
        let mut repo = None;
        let mut package = None;
        let mut distro = "Fedora".to_string();
        let mut tree = None;
        let mut state_root = None;
        let mut api_base = None;
        let mut closure = None;
        let mut designer_mcp = None;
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
                "--closure" => closure = Some(value("--closure")?),
                "--designer-mcp" => designer_mcp = Some(value("--designer-mcp")?),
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
        let designer_mcp = match designer_mcp {
            Some(cmd) => {
                let parts: Vec<String> = cmd.split_whitespace().map(str::to_string).collect();
                if parts.is_empty() {
                    return Err(Failure::Usage("--designer-mcp command is empty".into()));
                }
                Some(parts)
            }
            None => None,
        };
        if for_submit {
            if closure.is_none() {
                return Err(Failure::Usage("submit requires --closure NAME".into()));
            }
            if designer_mcp.is_none() {
                return Err(Failure::Usage(
                    "submit requires --designer-mcp 'CMD [ARGS...]'".into(),
                ));
            }
        } else if closure.is_some() || designer_mcp.is_some() {
            return Err(Failure::Usage(
                "--closure / --designer-mcp only apply to submit".into(),
            ));
        }
        Ok(Self {
            source,
            tree,
            state_root,
            api_base,
            closure,
            designer_mcp,
        })
    }
}

fn runtime(e: upstream_watcher::Error) -> Failure {
    Failure::Runtime(e.to_string())
}

fn tree_name(opts: &PollOpts) -> Result<&str, Failure> {
    opts.tree
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            Failure::Usage(format!(
                "--tree {} has no terminal name to key state by",
                opts.tree.display()
            ))
        })
}

/// The backend config plus a human provenance string for the
/// designer's target row.
fn source_setup(opts: &PollOpts) -> (SourceKind, &'static str, String) {
    match &opts.source {
        Source::Github(repo) => (
            SourceKind::GithubReleases { repo: repo.clone() },
            "https://api.github.com",
            format!("https://github.com/{repo} (releases)"),
        ),
        Source::Anitya { distro, package } => (
            SourceKind::ReleaseMonitoringOrg {
                distro: distro.clone(),
                package: package.clone(),
            },
            "https://release-monitoring.org",
            format!("https://release-monitoring.org/ ({distro} package {package})"),
        ),
    }
}

fn watch_config(opts: &PollOpts) -> WatchConfig {
    let (source_kind, default_base, _) = source_setup(opts);
    WatchConfig {
        source_kind,
        upstream_url: opts
            .api_base
            .clone()
            .unwrap_or_else(|| default_base.to_string()),
        recipe_dir: opts.tree.clone(),
        state_root: opts.state_root.clone(),
        poll_interval: Duration::from_secs(0),
    }
}

fn poll(opts: &PollOpts) -> Result<(), Failure> {
    let name = tree_name(opts)?;
    match load_state(&opts.state_root, name).map_err(runtime)? {
        Some(state) => println!("state:    last_seen {}", state.last_seen),
        None => println!("state:    none (never polled)"),
    }
    let config = watch_config(opts);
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

fn submit(opts: &PollOpts) -> Result<(), Failure> {
    let name = tree_name(opts)?;
    let closure = opts.closure.as_deref().expect("validated by parse");
    let designer_cmd = opts.designer_mcp.clone().expect("validated by parse");
    match load_state(&opts.state_root, name).map_err(runtime)? {
        Some(state) => println!("state:    last_seen {}", state.last_seen),
        None => println!("state:    none (never polled)"),
    }
    let config = watch_config(opts);
    let (_, _, upstream_note) = source_setup(opts);

    let Some(observed) = poll_once(&config).map_err(runtime)? else {
        println!("verdict:  upstream unchanged; nothing to submit");
        return Ok(());
    };
    println!("observed: {} ({})", observed.raw, observed.artifact_url);

    let recipe = bump::recipe_path(&opts.tree);
    let text = std::fs::read_to_string(&recipe)
        .map_err(|e| Failure::Runtime(format!("read {}: {e}", recipe.display())))?;
    let Some(plan) = bump::plan(&text, &recipe, &observed.raw).map_err(runtime)? else {
        // The recipe already carries this version (bumped by hand,
        // or via another node). Quiet future polls.
        store_state(
            &opts.state_root,
            name,
            &TreeState {
                last_seen: observed.raw.clone(),
            },
        )
        .map_err(runtime)?;
        println!(
            "verdict:  recipe.toml is already at {}; last_seen advanced",
            observed.raw
        );
        return Ok(());
    };
    println!(
        "bump:     {} -> {} (release {} -> 1)",
        plan.old_version, plan.new_version, plan.old_release
    );
    println!("fetch:    {}", plan.new_url);
    let sha = artifact::fetch_sha256(
        &plan.new_url,
        &artifact::UreqByteSource::new(),
        artifact::DEFAULT_MAX_ARTIFACT_BYTES,
    )
    .map_err(runtime)?;
    println!("sha256:   {sha}");

    let work = opts.state_root.join("work").join(name);
    handoff::stage_candidate(&opts.tree, &work).map_err(runtime)?;
    bump::bump_recipe(&work, &observed, &sha).map_err(runtime)?;
    let work_abs = std::path::absolute(&work)
        .map_err(|e| Failure::Runtime(format!("absolutize {}: {e}", work.display())))?;

    let mcp = McpHandoff::new(designer_cmd).map_err(runtime)?;
    let receipt = mcp
        .submit(&CandidateSubmission {
            closure: closure.to_string(),
            name: name.to_string(),
            recipe_dir: work_abs,
            upstream: upstream_note,
        })
        .map_err(runtime)?;
    println!(
        "designer: target {} ({})",
        receipt.target_id,
        if receipt.deduped {
            "deduped: already holds this version+release"
        } else if receipt.reopened {
            "reopened existing target"
        } else {
            "new target filed"
        }
    );
    println!("          candidate {}", receipt.candidate_dir);

    store_state(
        &opts.state_root,
        name,
        &TreeState {
            last_seen: observed.raw.clone(),
        },
    )
    .map_err(runtime)?;
    println!("state:    last_seen advanced to {}", observed.raw);
    Ok(())
}
