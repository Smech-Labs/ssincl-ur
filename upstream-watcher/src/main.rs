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
//! last_seen on success.
//!
//! `upstream-watcher watch --recipe-root DIR ...` is the long-running
//! service: it reconciles the registry into the watch DB (watch-by-
//! default) and runs the submit pipeline for every watched row, each
//! on its own poll interval, with failure backoff and per-upstream
//! error isolation, re-reconciling periodically so newly promoted
//! recipes come under watch. `--once` runs a single pass and exits.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use upstream_watcher::db::{Db, DbStore, WatchState};
use upstream_watcher::handoff::McpHandoff;
use upstream_watcher::{
    Outcome, Scheduler, ServiceDefaults, SourceKind, Track, WatchConfig, WatchEntry, assess_bump,
    bump, bump_to_version, default_state_root, import_file_state, load_state, poll_once, reconcile,
    submit_once, watch_db, watch_entry, watchfile,
};

const USAGE: &str = "usage: upstream-watcher poll   (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR [--state-root DIR] [--api-base URL]
       upstream-watcher submit (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR --closure NAME --designer-mcp 'CMD [ARGS...]' [--state-root DIR] [--api-base URL]
       upstream-watcher watch  --recipe-root DIR --closure NAME --designer-mcp 'CMD' [--state-root DIR] [--poll-interval SECS] [--reconcile-interval SECS] [--once]
       upstream-watcher status --config FILE
       upstream-watcher gen-config --recipe-root DIR --closure NAME --designer-mcp 'CMD' [--overrides FILE] [--state-root DIR] [--poll-interval SECS] [--out FILE]
       upstream-watcher bump   --recipe-root DIR --recipe NAME --closure NAME --designer-mcp 'CMD' [--origin STR] [--note STR] [--track TEMPLATE | --allow-major] [--to-version V] [--state-root DIR]
       upstream-watcher reconcile --recipe-root DIR [--state-root DIR]
       upstream-watcher import [--state-root DIR]
       upstream-watcher list   [--state watched|unwatchable|disabled] [--state-root DIR]
       upstream-watcher disable --recipe NAME --reason STR [--state-root DIR]
       upstream-watcher assign  --recipe NAME (--github OWNER/REPO | --anitya PKG [--distro NAME] | --index URL [--pattern RE]) [--track TEMPLATE] [--state-root DIR]

poll runs one read-only poll of an upstream and reports what it
observed, printing the recipe.toml bump a new version would produce
without applying it. submit performs the bump for real: fetch + hash
the new artifact, stage a bumped working copy under the state root,
submit it to the designer via designer-mcp (e.g. --designer-mcp
'designer-mcp serve /data/designer'), and advance last_seen. State
lives in --state-root (default: $XDG_STATE_HOME/upstream-watcher or
~/.local/state/upstream-watcher), keyed by the --tree directory's
name; never inside the tree. watch is the service: it reconciles the
registry under --recipe-root into the watch DB (watch-by-default) and
polls every watched row, forever (each on its own interval, failures
backed off and isolated, re-reconciling every --reconcile-interval) --
or exactly once over every watched row with --once. bump performs a one-shot bump of a
single recipe (backend inferred from its source url); it defaults to
pinning the recipe's current major series so it never crosses a major
silently (an off-major latest is reported OffTrack, not submitted).
Pass --track TEMPLATE for an explicit series filter, or --allow-major
to bump to the latest across majors. --to-version V bumps to exactly V
(skipping the poll) instead of the latest -- cve-watcher uses this to
target the CVE-fixed version; it refuses to downgrade.";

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

#[derive(Debug)]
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
        "watch" => {
            let opts = WatchOpts::parse(rest)?;
            watch_cmd(&opts)
        }
        "status" => {
            let config = config_flag(rest)?;
            status_cmd(&config)
        }
        "gen-config" => {
            let opts = GenOpts::parse(rest)?;
            gen_cmd(&opts)
        }
        "bump" => {
            let opts = BumpOpts::parse(rest)?;
            bump_cmd(&opts)
        }
        "reconcile" => reconcile_cmd(rest),
        "import" => import_cmd(rest),
        "list" => list_cmd(rest),
        "disable" => disable_cmd(rest),
        "assign" => assign_cmd(rest),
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

struct WatchOpts {
    recipe_root: PathBuf,
    closure: String,
    designer_mcp: Vec<String>,
    state_root: PathBuf,
    poll_interval: Duration,
    reconcile_interval: Duration,
    once: bool,
}

impl WatchOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut recipe_root = None;
        let mut closure = None;
        let mut designer_mcp = None;
        let mut state_root = None;
        let mut poll_interval = Duration::from_secs(21_600);
        let mut reconcile_interval = Duration::from_secs(3_600);
        let mut once = false;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut value = |what: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{what} needs a value")))
            };
            match flag.as_str() {
                "--recipe-root" => recipe_root = Some(PathBuf::from(value("--recipe-root")?)),
                "--closure" => closure = Some(value("--closure")?),
                "--designer-mcp" => {
                    designer_mcp = Some(
                        value("--designer-mcp")?
                            .split_whitespace()
                            .map(str::to_string)
                            .collect::<Vec<_>>(),
                    );
                }
                "--state-root" => state_root = Some(PathBuf::from(value("--state-root")?)),
                "--poll-interval" => poll_interval = secs(&value("--poll-interval")?)?,
                "--reconcile-interval" => {
                    reconcile_interval = secs(&value("--reconcile-interval")?)?
                }
                "--once" => once = true,
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        let recipe_root =
            recipe_root.ok_or_else(|| Failure::Usage("watch requires --recipe-root DIR".into()))?;
        let closure =
            closure.ok_or_else(|| Failure::Usage("watch requires --closure NAME".into()))?;
        let designer_mcp = designer_mcp
            .filter(|d| !d.is_empty())
            .ok_or_else(|| Failure::Usage("watch requires --designer-mcp 'CMD'".into()))?;
        let state_root = state_root.or_else(default_state_root).ok_or_else(|| {
            Failure::Usage("--state-root DIR is required (no XDG_STATE_HOME or HOME set)".into())
        })?;
        Ok(Self {
            recipe_root,
            closure,
            designer_mcp,
            state_root,
            poll_interval,
            reconcile_interval,
            once,
        })
    }
}

fn secs(s: &str) -> Result<Duration, Failure> {
    let n: u64 = s
        .parse()
        .map_err(|_| Failure::Usage(format!("expected seconds, got {s:?}")))?;
    if n == 0 {
        return Err(Failure::Usage("interval must be > 0 seconds".into()));
    }
    Ok(Duration::from_secs(n))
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

fn source_kind(opts: &PollOpts) -> SourceKind {
    match &opts.source {
        Source::Github(repo) => SourceKind::GithubReleases { repo: repo.clone() },
        Source::Anitya { distro, package } => SourceKind::ReleaseMonitoringOrg {
            distro: distro.clone(),
            package: package.clone(),
        },
    }
}

fn watch_config(opts: &PollOpts) -> WatchConfig {
    let source_kind = source_kind(opts);
    let upstream_url = opts
        .api_base
        .clone()
        .unwrap_or_else(|| source_kind.default_api_base().to_string());
    WatchConfig {
        source_kind,
        upstream_url,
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
            if let Some(ev) = assess_bump(&config, &p.old_version, &p.new_version) {
                println!(
                    "flag:     {} -- crosses series {} -> {}; suggested track {}",
                    ev.anomaly.as_str(),
                    ev.current_series,
                    ev.observed_series,
                    ev.suggested_track.as_deref().unwrap_or("(decide)")
                );
                let map: Vec<String> = ev
                    .series_summary
                    .iter()
                    .take(6)
                    .map(|s| format!("{}->{} (x{})", s.series, s.latest, s.count))
                    .collect();
                println!("          series: {}", map.join(", "));
            }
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
    let entry = WatchEntry {
        name: name.to_string(),
        closure: closure.to_string(),
        upstream_note: config.source_kind.provenance(),
        track: None,
        config,
        origin: "upstream-watcher".to_string(),
    };
    let mcp = McpHandoff::new(designer_cmd).map_err(runtime)?;
    let outcome =
        submit_once(&entry, &mcp, &mut |line| println!("{line}")).map_err(runtime)?;
    report_outcome(outcome);
    Ok(())
}

fn report_outcome(outcome: Outcome) {
    match outcome {
        Outcome::Unchanged => {
            println!("verdict:  upstream unchanged; nothing to submit");
        }
        Outcome::OffTrack { observed, track } => {
            println!("verdict:  {observed} is off track {track}; nothing submitted");
        }
        Outcome::AlreadyCurrent { observed } => {
            println!("verdict:  recipe.toml is already at {observed}; last_seen advanced");
        }
        Outcome::Submitted {
            observed,
            receipt,
            flag,
        } => {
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
            if let Some(ev) = flag {
                println!(
                    "flag:     {} -- {} -> {} crosses series {} -> {}; suggested track {}",
                    ev.anomaly.as_str(),
                    ev.current,
                    ev.observed,
                    ev.current_series,
                    ev.observed_series,
                    ev.suggested_track.as_deref().unwrap_or("(decide)")
                );
            }
            println!("state:    last_seen advanced to {observed}");
        }
    }
}

/// On-demand bump of a single recipe by name -- the backend is inferred
/// from the recipe's source URL (no watch-config entry needed). Used by
/// cve-watcher to hand a CVE-driven bump to upstream-watcher rather than
/// reinventing the version-bump pipeline.
#[derive(Debug)]
struct BumpOpts {
    recipe_root: PathBuf,
    recipe: String,
    closure: String,
    designer_mcp: Vec<String>,
    origin: String,
    note: Option<String>,
    state_root: PathBuf,
    /// Explicit version-track template (`--track`). Overrides the
    /// default major-pin.
    track: Option<String>,
    /// `--allow-major`: drop the default major-pin and bump to the
    /// latest observed version even across a major series.
    allow_major: bool,
    /// `--to-version V`: bump to exactly `V` instead of polling for the
    /// latest (cve-watcher hands the CVE-fixed version). Still subject
    /// to the track guard; refuses to downgrade.
    to_version: Option<String>,
}

impl BumpOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut recipe_root = None;
        let mut recipe = None;
        let mut closure = None;
        let mut designer_mcp = None;
        let mut origin = None;
        let mut note = None;
        let mut state_root = None;
        let mut track = None;
        let mut allow_major = false;
        let mut to_version = None;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut value = |what: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{what} needs a value")))
            };
            match flag.as_str() {
                "--recipe-root" => recipe_root = Some(PathBuf::from(value("--recipe-root")?)),
                "--recipe" => recipe = Some(value("--recipe")?),
                "--closure" => closure = Some(value("--closure")?),
                "--designer-mcp" => designer_mcp = Some(value("--designer-mcp")?),
                "--origin" => origin = Some(value("--origin")?),
                "--note" => note = Some(value("--note")?),
                "--state-root" => state_root = Some(PathBuf::from(value("--state-root")?)),
                "--track" => track = Some(value("--track")?),
                "--allow-major" => allow_major = true,
                "--to-version" => to_version = Some(value("--to-version")?),
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        if track.is_some() && allow_major {
            return Err(Failure::Usage(
                "--track and --allow-major are mutually exclusive".into(),
            ));
        }
        let recipe_root =
            recipe_root.ok_or_else(|| Failure::Usage("bump requires --recipe-root DIR".into()))?;
        let recipe = recipe.ok_or_else(|| Failure::Usage("bump requires --recipe NAME".into()))?;
        let closure =
            closure.ok_or_else(|| Failure::Usage("bump requires --closure NAME".into()))?;
        let designer_mcp = designer_mcp
            .ok_or_else(|| Failure::Usage("bump requires --designer-mcp 'CMD [ARGS...]'".into()))?;
        let designer_mcp: Vec<String> =
            designer_mcp.split_whitespace().map(str::to_string).collect();
        if designer_mcp.is_empty() {
            return Err(Failure::Usage("--designer-mcp command is empty".into()));
        }
        let state_root = state_root.or_else(default_state_root).ok_or_else(|| {
            Failure::Usage("--state-root DIR is required (no XDG_STATE_HOME or HOME set)".into())
        })?;
        Ok(Self {
            recipe_root,
            recipe,
            closure,
            designer_mcp,
            origin: origin.unwrap_or_else(|| "cve-watcher".to_string()),
            note,
            state_root,
            track,
            allow_major,
            to_version,
        })
    }
}

fn bump_cmd(opts: &BumpOpts) -> Result<(), Failure> {
    use upstream_watcher::generate::{self, GenKind};
    let source_kind = match generate::infer(&opts.recipe_root, &opts.recipe).map_err(runtime)? {
        GenKind::Github(repo) => SourceKind::GithubReleases { repo },
        GenKind::Anitya { distro, package } => SourceKind::ReleaseMonitoringOrg {
            distro: distro.unwrap_or_else(|| "Fedora".to_string()),
            package,
        },
        GenKind::Index { .. } | GenKind::Excluded => {
            return Err(Failure::Runtime(format!(
                "recipe {:?} needs an explicit backend (directory-index / excluded); \
                 on-demand bump only infers github / anitya",
                opts.recipe
            )));
        }
        GenKind::Skipped(why) => {
            return Err(Failure::Runtime(format!("cannot bump {:?}: {why}", opts.recipe)));
        }
    };
    let upstream_note = match &opts.note {
        Some(n) => format!("{}\n{n}", source_kind.provenance()),
        None => source_kind.provenance(),
    };
    let config = WatchConfig {
        upstream_url: source_kind.default_api_base().to_string(),
        source_kind,
        recipe_dir: opts.recipe_root.join(&opts.recipe),
        state_root: opts.state_root.clone(),
        poll_interval: Duration::from_secs(0),
    };
    // A bump must not silently cross a major series: openssl 3.x -> 4.x
    // is a soname break that cascades a world rebuild, and a CVE fix
    // (3.5.6 -> 3.6.2) lives within the current major. So unless the
    // caller asks otherwise, pin the recipe's current major and let an
    // off-major "latest" fall to OffTrack (surfaced, not submitted).
    let track = match (&opts.track, opts.allow_major) {
        (Some(t), _) => {
            let parsed =
                Track::parse(t).map_err(|e| Failure::Usage(format!("--track {t:?}: {e}")))?;
            println!("track:    {parsed} (explicit)");
            Some(parsed)
        }
        (None, true) => {
            println!("track:    none (--allow-major: bumps to latest across majors)");
            None
        }
        (None, false) => {
            let current = bump::current_version(&config.recipe_dir).map_err(runtime)?;
            match Track::pin_major(&current) {
                Some(t) => {
                    println!(
                        "track:    pinned to major {t} (from current {current}); --allow-major to override"
                    );
                    Some(t)
                }
                None => {
                    println!(
                        "track:    none (current version {current:?} has no major to pin)"
                    );
                    None
                }
            }
        }
    };
    let entry = WatchEntry {
        name: opts.recipe.clone(),
        closure: opts.closure.clone(),
        upstream_note,
        track,
        config,
        origin: opts.origin.clone(),
    };
    let mcp = McpHandoff::new(opts.designer_mcp.clone()).map_err(runtime)?;
    let outcome = match &opts.to_version {
        Some(v) => {
            println!("target:   {v} (explicit --to-version)");
            bump_to_version(&entry, v, &mcp, &mut |line| println!("{line}"))
        }
        None => submit_once(&entry, &mcp, &mut |line| println!("{line}")),
    }
    .map_err(runtime)?;
    report_outcome(outcome);
    Ok(())
}

/// Shared `--config FILE` parse for subcommands that take only that.
fn config_flag(args: &[String]) -> Result<PathBuf, Failure> {
    let mut config = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--config" => {
                config = Some(PathBuf::from(it.next().cloned().ok_or_else(|| {
                    Failure::Usage("--config needs a value".into())
                })?));
            }
            other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
        }
    }
    config.ok_or_else(|| Failure::Usage("status requires --config FILE".into()))
}

fn status_cmd(config: &std::path::Path) -> Result<(), Failure> {
    let set = watchfile::load(config).map_err(runtime)?;
    let records = upstream_watcher::status::load_all(&set.state_root).map_err(runtime)?;
    let by_name: std::collections::HashMap<&str, &upstream_watcher::StatusRecord> =
        records.iter().map(|r| (r.name.as_str(), r)).collect();
    let now = upstream_watcher::status::now_unix();

    println!("upstreams: {} configured", set.entries.len());
    let mut flagged = Vec::new();
    let mut erroring = Vec::new();
    for e in &set.entries {
        match by_name.get(e.name.as_str()) {
            Some(r) => {
                println!(
                    "  {:<24} {:<16} {:>8}  {}",
                    e.name,
                    r.outcome,
                    age(now, r.last_poll),
                    if r.flagged { "[FLAGGED]" } else { "" }
                );
                if r.flagged {
                    flagged.push((e.name.as_str(), r.detail.as_str()));
                }
                if r.outcome == "error" {
                    erroring.push((e.name.as_str(), r.consecutive_failures, r.detail.as_str()));
                }
            }
            None => println!("  {:<24} {:<16} {:>8}", e.name, "(never polled)", "-"),
        }
    }

    if !flagged.is_empty() {
        println!("\nflagged (branch decision needed): {}", flagged.len());
        for (name, detail) in &flagged {
            println!("  {name}: {detail}");
        }
    }
    if !erroring.is_empty() {
        println!("\nerroring: {}", erroring.len());
        for (name, fails, detail) in &erroring {
            println!("  {name} (x{fails}): {detail}");
        }
    }

    match watchfile::coverage(&set).map_err(runtime)? {
        Some(cov) => {
            println!(
                "\ncoverage: {} watched, {} drift (unwatched but watchable), {} excluded, {} unwatchable",
                cov.watched.len(),
                cov.drift.len(),
                cov.excluded.len(),
                cov.unwatchable.len()
            );
            if !cov.drift.is_empty() {
                println!("  DRIFT -- registry recipes with no watch entry:");
                println!("    {}", cov.drift.join(" "));
            }
        }
        None => println!("\ncoverage: n/a (no recipe_root in config)"),
    }
    Ok(())
}

/// Humanize an age in seconds: 12s / 5m / 3h / 4d.
fn age(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h", s / 3600)
    } else {
        format!("{}d", s / 86400)
    }
}

struct GenOpts {
    recipe_root: PathBuf,
    closure: String,
    designer_mcp: String,
    state_root: Option<String>,
    poll_interval: Option<u64>,
    overrides: Option<PathBuf>,
    out: Option<PathBuf>,
}

impl GenOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let (mut recipe_root, mut closure, mut designer_mcp) = (None, None, None);
        let (mut state_root, mut poll_interval, mut overrides, mut out) = (None, None, None, None);
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut value = |what: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{what} needs a value")))
            };
            match flag.as_str() {
                "--recipe-root" => recipe_root = Some(PathBuf::from(value("--recipe-root")?)),
                "--closure" => closure = Some(value("--closure")?),
                "--designer-mcp" => designer_mcp = Some(value("--designer-mcp")?),
                "--state-root" => state_root = Some(value("--state-root")?),
                "--poll-interval" => {
                    poll_interval = Some(value("--poll-interval")?.parse().map_err(|_| {
                        Failure::Usage("--poll-interval wants an integer (seconds)".into())
                    })?)
                }
                "--overrides" => overrides = Some(PathBuf::from(value("--overrides")?)),
                "--out" => out = Some(PathBuf::from(value("--out")?)),
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        Ok(Self {
            recipe_root: recipe_root
                .ok_or_else(|| Failure::Usage("gen-config requires --recipe-root DIR".into()))?,
            closure: closure
                .ok_or_else(|| Failure::Usage("gen-config requires --closure NAME".into()))?,
            designer_mcp: designer_mcp.ok_or_else(|| {
                Failure::Usage("gen-config requires --designer-mcp 'CMD [ARGS...]'".into())
            })?,
            state_root,
            poll_interval,
            overrides,
            out,
        })
    }
}

fn gen_cmd(o: &GenOpts) -> Result<(), Failure> {
    use upstream_watcher::generate::{self, GenKind};
    let overrides = match &o.overrides {
        Some(p) => generate::load_overrides(p).map_err(runtime)?,
        None => generate::Overrides::new(),
    };
    let entries = generate::generate(&o.recipe_root, &overrides).map_err(runtime)?;
    let header = generate::Header {
        state_root: o.state_root.clone(),
        recipe_root: o.recipe_root.display().to_string(),
        closure: o.closure.clone(),
        designer_mcp: o.designer_mcp.clone(),
        poll_interval: o.poll_interval,
    };
    let toml = generate::render(&header, &entries);

    let (mut gh, mut an, mut ix, mut excl, mut skip) = (0, 0, 0, 0, 0);
    for e in &entries {
        match e.kind {
            GenKind::Github(_) => gh += 1,
            GenKind::Anitya { .. } => an += 1,
            GenKind::Index { .. } => ix += 1,
            GenKind::Excluded => excl += 1,
            GenKind::Skipped(_) => skip += 1,
        }
    }
    let watched = gh + an + ix;
    if watched == 0 {
        return Err(Failure::Runtime(format!(
            "no watchable recipes under {}",
            o.recipe_root.display()
        )));
    }
    eprintln!(
        "gen-config: {watched} watched ({gh} github, {an} anitya, {ix} index), {excl} excluded, {skip} unwatchable"
    );

    match &o.out {
        Some(path) => {
            std::fs::write(path, &toml)
                .map_err(|e| Failure::Runtime(format!("write {}: {e}", path.display())))?;
            eprintln!("gen-config: wrote {}", path.display());
        }
        None => print!("{toml}"),
    }
    Ok(())
}

fn watch_cmd(opts: &WatchOpts) -> Result<(), Failure> {
    let db = open_db(&opts.state_root)?;
    let mcp = McpHandoff::new(opts.designer_mcp.clone()).map_err(runtime)?;
    let defaults = ServiceDefaults {
        closure: opts.closure.clone(),
        poll_interval: opts.poll_interval,
        work_root: opts.state_root.clone(),
    };
    let mut emit = |line: &str| println!("{line}");
    if opts.once {
        // One reconcile + one pass over every watched row, then exit.
        let now_iso = db.now_iso().map_err(runtime)?;
        let rep = reconcile(&db, &opts.recipe_root, &now_iso).map_err(runtime)?;
        println!(
            "reconcile: {} scanned, {} newly tracked",
            rep.scanned,
            rep.inserted.len()
        );
        let entries: Vec<WatchEntry> = db
            .list_watched()
            .map_err(runtime)?
            .iter()
            .filter_map(|row| watch_entry(row, &defaults).ok())
            .collect();
        let store = DbStore::new(&db);
        let now = Instant::now();
        let mut scheduler = Scheduler::new(entries, now).map_err(runtime)?;
        let reports = scheduler.run_due(now, &store, &mcp, &mut emit);
        let submitted = reports
            .iter()
            .filter(|r| matches!(r.result, Ok(Outcome::Submitted { .. })))
            .count();
        let failed = reports.iter().filter(|r| r.result.is_err()).count();
        println!(
            "once: {} polled, {} submitted, {} failed",
            reports.len(),
            submitted,
            failed
        );
        if failed > 0 {
            return Err(Failure::Runtime(format!("{failed} upstream(s) failed")));
        }
        Ok(())
    } else {
        watch_db(
            &db,
            &opts.recipe_root,
            &defaults,
            opts.reconcile_interval,
            &mcp,
            &mut emit,
        )
        .map_err(runtime)
    }
}

/// The watch registry DB lives beside the watcher's state.
fn open_db(state_root: &std::path::Path) -> Result<Db, Failure> {
    Db::open_or_init(&state_root.join("upstreams.db")).map_err(runtime)
}

/// Resolve `--state-root DIR` (or the XDG default) plus any other flags
/// the caller pulls from `extra`. Returns the leftover flags untouched.
fn state_root_flag(args: &[String]) -> Result<(PathBuf, Vec<String>), Failure> {
    let mut state_root = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--state-root" => {
                state_root = Some(PathBuf::from(it.next().cloned().ok_or_else(|| {
                    Failure::Usage("--state-root needs a value".into())
                })?));
            }
            _ => {
                rest.push(flag.clone());
                if let Some(v) = it.next() {
                    rest.push(v.clone());
                }
            }
        }
    }
    let state_root = state_root.or_else(default_state_root).ok_or_else(|| {
        Failure::Usage("--state-root DIR is required (no XDG_STATE_HOME or HOME set)".into())
    })?;
    Ok((state_root, rest))
}

fn one_flag(rest: &[String], name: &str) -> Result<Option<String>, Failure> {
    let mut it = rest.iter();
    let mut found = None;
    while let Some(f) = it.next() {
        if f == name {
            found = Some(
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{name} needs a value")))?,
            );
        }
    }
    Ok(found)
}

fn reconcile_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    let recipe_root = one_flag(&rest, "--recipe-root")?
        .ok_or_else(|| Failure::Usage("reconcile requires --recipe-root DIR".into()))?;
    let db = open_db(&state_root)?;
    let now = db.now_iso().map_err(runtime)?;
    let report = reconcile(&db, std::path::Path::new(&recipe_root), &now).map_err(runtime)?;
    println!(
        "reconcile: {} scanned, {} newly tracked",
        report.scanned,
        report.inserted.len()
    );
    for name in &report.inserted {
        println!("  + {name}");
    }
    Ok(())
}

fn import_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, _rest) = state_root_flag(args)?;
    let db = open_db(&state_root)?;
    let n = import_file_state(&db, &state_root).map_err(runtime)?;
    println!("import: folded TOML state into {n} rows");
    Ok(())
}

fn list_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    let only = one_flag(&rest, "--state")?;
    let db = open_db(&state_root)?;
    let rows = db.list().map_err(runtime)?;
    let mut shown = 0;
    // Unwatchable and disabled first -- the rows wanting a decision.
    let order = |s: WatchState| match s {
        WatchState::Unwatchable => 0,
        WatchState::Disabled => 1,
        WatchState::Watched => 2,
    };
    let mut rows = rows;
    rows.sort_by_key(|r| (order(r.state), r.name.clone()));
    for r in &rows {
        if let Some(want) = &only {
            if r.state.as_str() != want {
                continue;
            }
        }
        let backend = match (&r.backend_param, &r.backend_extra) {
            (Some(p), Some(e)) => format!("{} {p} ({e})", r.backend),
            (Some(p), None) => format!("{} {p}", r.backend),
            _ => r.backend.clone(),
        };
        let extra = match (&r.available, &r.disable_reason) {
            (Some(a), _) => format!("  behind: {a}"),
            (_, Some(reason)) => format!("  ({reason})"),
            _ => String::new(),
        };
        println!("{:<24} {:<12} {backend}{extra}", r.name, r.state.as_str());
        shown += 1;
    }
    if shown == 0 {
        return Err(Failure::Runtime("no matching upstreams".into()));
    }
    Ok(())
}

fn disable_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    let name = one_flag(&rest, "--recipe")?
        .ok_or_else(|| Failure::Usage("disable requires --recipe NAME".into()))?;
    let reason = one_flag(&rest, "--reason")?
        .ok_or_else(|| Failure::Usage("disable requires --reason STR".into()))?;
    let db = open_db(&state_root)?;
    if db.get(&name).map_err(runtime)?.is_none() {
        return Err(Failure::Runtime(format!("no upstream named {name:?}")));
    }
    db.disable(&name, &reason).map_err(runtime)?;
    println!("disabled {name}: {reason}");
    Ok(())
}

fn assign_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    let name = one_flag(&rest, "--recipe")?
        .ok_or_else(|| Failure::Usage("assign requires --recipe NAME".into()))?;
    let track = one_flag(&rest, "--track")?;
    let github = one_flag(&rest, "--github")?;
    let anitya = one_flag(&rest, "--anitya")?;
    let index = one_flag(&rest, "--index")?;
    let distro = one_flag(&rest, "--distro")?;
    let pattern = one_flag(&rest, "--pattern")?;
    let (backend, param, extra) = match (github, anitya, index) {
        (Some(repo), None, None) => ("github", repo, None),
        (None, Some(pkg), None) => ("anitya", pkg, Some(distro.unwrap_or_else(|| "Fedora".into()))),
        (None, None, Some(url)) => ("index", url, pattern),
        _ => {
            return Err(Failure::Usage(
                "assign requires exactly one of --github / --anitya / --index".into(),
            ));
        }
    };
    let db = open_db(&state_root)?;
    if db.get(&name).map_err(runtime)?.is_none() {
        return Err(Failure::Runtime(format!("no upstream named {name:?}")));
    }
    db.set_backend(&name, backend, Some(&param), extra.as_deref(), track.as_deref())
        .map_err(runtime)?;
    println!("assigned {name}: {backend} {param}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bump_args(extra: &[&str]) -> Vec<String> {
        let mut v = vec![
            "--recipe-root", "/r",
            "--recipe", "openssl",
            "--closure", "upstream-bumps",
            "--designer-mcp", "designer-mcp serve /d",
            "--state-root", "/s",
        ];
        v.extend_from_slice(extra);
        v.into_iter().map(str::to_string).collect()
    }

    #[test]
    fn bump_defaults_to_no_explicit_track_and_no_allow_major() {
        let o = BumpOpts::parse(&bump_args(&[])).unwrap();
        assert!(o.track.is_none());
        assert!(!o.allow_major);
        assert_eq!(o.origin, "cve-watcher");
    }

    #[test]
    fn bump_parses_explicit_track() {
        let o = BumpOpts::parse(&bump_args(&["--track", "3.{int}"])).unwrap();
        assert_eq!(o.track.as_deref(), Some("3.{int}"));
        assert!(!o.allow_major);
    }

    #[test]
    fn bump_parses_allow_major() {
        let o = BumpOpts::parse(&bump_args(&["--allow-major"])).unwrap();
        assert!(o.allow_major);
        assert!(o.track.is_none());
    }

    #[test]
    fn bump_parses_to_version() {
        let o = BumpOpts::parse(&bump_args(&["--to-version", "3.6.2"])).unwrap();
        assert_eq!(o.to_version.as_deref(), Some("3.6.2"));
    }

    #[test]
    fn bump_track_and_allow_major_conflict() {
        let err = BumpOpts::parse(&bump_args(&["--track", "3", "--allow-major"])).unwrap_err();
        match err {
            Failure::Usage(m) => assert!(m.contains("mutually exclusive"), "{m}"),
            other => panic!("{other:?}"),
        }
    }
}
