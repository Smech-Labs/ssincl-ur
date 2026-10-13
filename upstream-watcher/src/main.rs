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
//! `upstream-watcher watch --dispatch-config PATH ...` is the
//! long-running service: it discovers the watched registries from the
//! dispatcher topology (each release-mode registry's recipe root, its
//! bump closure defaulting to `<name>-bumps`), reconciles them into the
//! watch DB (watch-by-default), and runs the submit pipeline for every
//! watched row -- or, as an explicit override, takes one or more
//! `--recipe-root DIR` plus a `--closure NAME` directly. Each row runs
//! on its own poll interval, with failure backoff and per-upstream
//! error isolation, re-reconciling periodically so newly promoted
//! recipes come under watch. `--once` runs a single pass and exits.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use upstream_watcher::db::{Db, DbStore, UpstreamRow, WatchState};
use upstream_watcher::handoff::McpHandoff;
use upstream_watcher::reconcile::WatchRoots;
use upstream_watcher::{
    Outcome, Scheduler, ServiceDefaults, SourceKind, Track, UreqFetcher, WatchConfig, WatchEntry,
    assess_bump, bump, bump_to_version_store, default_state_root, export_curation,
    import_curation, import_file_state, latest_of, load_state, observe, poll_once, reconcile,
    submit_once,
    submit_once_store, watch_db, watch_entry_in,
};

const USAGE: &str = "usage: upstream-watcher poll   (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR [--state-root DIR] [--api-base URL]
       upstream-watcher submit (--github OWNER/REPO | --anitya PACKAGE [--distro NAME]) --tree DIR --closure NAME --designer-mcp 'CMD [ARGS...]' [--state-root DIR] [--api-base URL]
       upstream-watcher watch  (--dispatch-config PATH | --recipe-root DIR [--recipe-root DIR ...] --closure NAME) --designer-mcp 'CMD' [--state-root DIR] [--poll-interval SECS] [--reconcile-interval SECS] [--once]
       upstream-watcher bump   [--dispatch-config PATH | --recipe-root DIR --closure NAME] --recipe NAME [--designer-mcp 'CMD'] [--origin STR] [--note STR] [--cause STR] [--track PREDICATE | --allow-major] [--to-version V] [--state-root DIR]
       upstream-watcher reconcile (--recipe-root DIR [--recipe-root DIR ...] | --dispatch-config PATH) [--reinfer] [--state-root DIR]
       upstream-watcher import [--state-root DIR]
       upstream-watcher export-curation [-o FILE] [--state-root DIR]
       upstream-watcher import-curation FILE [--state-root DIR]
       upstream-watcher check  --recipe NAME [--state-root DIR]
       upstream-watcher list   [--state watched|unwatchable|disabled] [--stale [DAYS]] [--state-root DIR]
       upstream-watcher disable --recipe NAME --reason STR [--state-root DIR]
       upstream-watcher assign  --recipe NAME (--github OWNER/REPO | --anitya PKG [--distro NAME] | --index URL [--pattern RE]) [--track PREDICATE] [--pack LUA] [--unpack LUA] [--rust-member DIR] [--state-root DIR]
       upstream-watcher version

poll runs one read-only poll of an upstream and reports what it
observed, printing the recipe.toml bump a new version would produce
without applying it. submit performs the bump for real: fetch + hash
the new artifact, stage a bumped working copy under the state root,
submit it to the designer via designer-mcp (e.g. --designer-mcp
'designer-mcp serve'), and advance last_seen. State
lives in --state-root (default: the deployment's live
/var/lib/dispatcher/state/upstream-watcher), keyed by the --tree directory's
name; never inside the tree. watch is the service: --dispatch-config
PATH is the primary driver -- it discovers the watched registries from
the dispatcher topology (each release-mode registry's local_path is a
recipe-root; its topology closure routes that registry's bumps,
defaulting to <name>-bumps). As an explicit override, pass one or more
--recipe-root DIR with a single --closure NAME instead. Either way it
reconciles the selected registries into the watch DB (watch-by-default)
and polls every watched row, forever (each on its own interval, failures
backed off and isolated, re-reconciling every --reconcile-interval) --
or exactly once over every watched row with --once. bump performs a one-shot bump of a
single recipe (backend inferred from its source url); it defaults to
pinning the recipe's current major series so it never crosses a major
silently (an off-major latest is reported OffTrack, not submitted).
Pass --track PREDICATE (a Lua snippet over the version table, e.g.
'return v.major == 3') for an explicit series filter, or --allow-major
to bump to the latest across majors. --to-version V bumps to exactly V
(skipping the poll) instead of the latest -- cve-watcher uses this to
target the CVE-fixed version; it refuses to downgrade. bump defaults
--dispatch-config to the deployment topology and --designer-mcp to
'designer-mcp serve'.";

const DEFAULT_DESIGNER_MCP: &str = "designer-mcp serve";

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
        "bump" => {
            let opts = BumpOpts::parse(rest)?;
            bump_cmd(&opts)
        }
        "reconcile" => reconcile_cmd(rest),
        "import" => import_cmd(rest),
        "export-curation" => export_curation_cmd(rest),
        "import-curation" => import_curation_cmd(rest),
        "check" => check_cmd(rest),
        "list" => list_cmd(rest),
        "disable" => disable_cmd(rest),
        "assign" => assign_cmd(rest),
        "version" | "--version" | "-V" => {
            println!("upstream-watcher {}", version_stamp::VERSION);
            Ok(())
        }
        other => Err(Failure::Usage(format!("unknown subcommand {other:?}"))),
    }
}

struct PollOpts {
    source: Source,
    tree: PathBuf,
    state_root: PathBuf,
    api_base: Option<String>,
    closure: Option<String>,
    designer_mcp: Option<Vec<String>>,
}

struct WatchOpts {
    roots: WatchRoots,
    /// Empty in topology mode: each registry's own closure applies.
    closure: String,
    registry_closures: std::collections::BTreeMap<String, String>,
    designer_mcp: Vec<String>,
    state_root: PathBuf,
    poll_interval: Duration,
    reconcile_interval: Duration,
    once: bool,
    /// The topology a track's `pkgversion` reads published versions through.
    topology: PathBuf,
}

impl WatchOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut recipe_roots: Vec<PathBuf> = Vec::new();
        let mut closure = None;
        let mut registry_closures: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        let mut designer_mcp = None;
        let mut state_root = None;
        let mut poll_interval = Duration::from_secs(21_600);
        let mut reconcile_interval = Duration::from_secs(3_600);
        let mut once = false;
        let mut dispatch_config: Option<PathBuf> = None;
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let mut value = |what: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| Failure::Usage(format!("{what} needs a value")))
            };
            match flag.as_str() {
                // Repeatable: one per repo (registry.toml) root, e.g. base
                // then common. Membership is the union of their registries.
                "--recipe-root" => recipe_roots.push(PathBuf::from(value("--recipe-root")?)),
                // Repeatable REGISTRY=CLOSURE: route a registry's bumps to
                // a closure bound to that registry (e.g.
                // common=upstream-bumps-common). Unmapped registries fall
                // back to --closure.
                "--registry-closure" => {
                    let v = value("--registry-closure")?;
                    let (reg, cl) = v.split_once('=').ok_or_else(|| {
                        Failure::Usage(format!(
                            "--registry-closure wants REGISTRY=CLOSURE, got {v:?}"
                        ))
                    })?;
                    registry_closures.insert(reg.to_string(), cl.to_string());
                }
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
                // Optional dispatcher topology: excludes a registry's root
                // when its primary realizer sets watch_upstream = false.
                "--dispatch-config" => {
                    dispatch_config = Some(PathBuf::from(value("--dispatch-config")?))
                }
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        // Paths are compiled in, so the topology needs no flag: default to
        // it whenever no explicit recipe-root was given. The unit used to
        // pass --dispatch-config and lost it in the move to system units,
        // which left `watch` dying on a usage error at every start.
        if dispatch_config.is_none() && recipe_roots.is_empty() {
            dispatch_config = Some(deploy_env::Layout::system().topology());
        }

        // Topology-driven targeting: with a --dispatch-config and no explicit
        // --recipe-root, the watched registries come from the topology -- a
        // repo's `watch_upstream` flag selects the registry it realizes, whose
        // `local_path` is the recipe-root and whose `closure` routes its bumps.
        // It is re-read every reconcile tick, so an empty set idles rather
        // than failing the unit. Explicit --recipe-root keeps the old
        // behaviour (exclude disabled, needs --closure).
        let roots = match &dispatch_config {
            Some(dispatch) if recipe_roots.is_empty() => WatchRoots::Topology(dispatch.clone()),
            _ => {
                if let Some(dispatch) = &dispatch_config {
                    for dropped in
                        upstream_watcher::reconcile::watch_disabled_roots(dispatch, &recipe_roots)
                    {
                        eprintln!(
                            "upstream-watcher: recipe-root {} excluded (registry watch_upstream = false)",
                            dropped.display()
                        );
                        recipe_roots.retain(|r| r != &dropped);
                    }
                }
                if closure.is_none() {
                    return Err(Failure::Usage(
                        "watch --recipe-root requires --closure NAME".into(),
                    ));
                }
                WatchRoots::Fixed(recipe_roots)
            }
        };
        let designer_mcp = designer_mcp
            .filter(|d| !d.is_empty())
            .ok_or_else(|| Failure::Usage("watch requires --designer-mcp 'CMD'".into()))?;
        let state_root = state_root.unwrap_or_else(default_state_root);
        let topology = dispatch_config.unwrap_or_else(|| deploy_env::Layout::system().topology());
        Ok(Self {
            roots,
            closure: closure.unwrap_or_default(),
            registry_closures,
            designer_mcp,
            state_root,
            poll_interval,
            reconcile_interval,
            once,
            topology,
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
        let state_root = state_root.unwrap_or_else(default_state_root);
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
                println!("flag:     {}", ev.summary_line());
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
        published: Default::default(),
        pack: None,
        unpack: None,
        config,
        origin: "upstream-watcher".to_string(),
        cause: None,
        // The one-shot submit CLI targets a single upstream; the rust-plan
        // lane runs from the DB service. An interior `rust-*` name is still
        // short-circuited by the guard in submit_observed_store.
        rust_root: false,
        rust_member: None,
    };
    let mcp = McpHandoff::new(designer_cmd).map_err(runtime)?;
    let outcome =
        submit_once(&entry, &mcp, &mut |line| println!("{line}")).map_err(runtime)?;
    print!("{}", outcome_report(outcome));
    Ok(())
}

/// What a one-shot submit or bump prints about its outcome.
fn outcome_report(outcome: Outcome) -> String {
    let mut out = String::new();
    let mut say = |line: String| {
        out.push_str(&line);
        out.push('\n');
    };
    match outcome {
        Outcome::Unchanged => {
            say("verdict:  upstream unchanged; nothing to submit".into());
        }
        Outcome::OffTrack { observed, track } => {
            say(format!("verdict:  {observed} is off track {track}; nothing submitted"));
        }
        Outcome::AlreadyCurrent { observed } => {
            say(format!("verdict:  recipe.toml is already at {observed}; last_seen advanced"));
        }
        Outcome::Downgrade { observed, current } => {
            say(format!(
                "verdict:  observed {observed} is OLDER than the recipe's {current}; refused\n\
                 \x20         nothing staged or submitted, last_seen unchanged. Check the\n\
                 \x20         backend's addressing: a too-loose index pattern matching an\n\
                 \x20         old series is the usual cause."
            ));
        }
        Outcome::Submitted {
            observed,
            receipt,
            flag,
        } => {
            say(format!(
                "designer: target {} ({})",
                receipt.target_id,
                if receipt.deduped {
                    "deduped: already holds this version+release"
                } else if receipt.reopened {
                    "reopened existing target"
                } else {
                    "new target filed"
                }
            ));
            say(format!("          candidate {}", receipt.candidate_dir));
            if let Some(ev) = flag {
                say(format!("flag:     {}", ev.summary_line()));
            }
            say(format!("state:    last_seen advanced to {observed}"));
        }
        Outcome::RustManaged { name } => {
            say(format!("verdict:  {name} is rust-managed; version derived from consumer roots via rust_plan, not bumped"));
        }
        Outcome::Planned {
            observed,
            planned,
            submitted,
        } => {
            say(format!("designer: rust_plan filed {submitted}/{planned} crate(s) for {observed}"));
            if submitted < planned {
                say(format!(
                    "flag:     {} crate(s) collided with a version pinned by another root; surfaced, not overwritten",
                    planned - submitted
                ));
            }
            say(format!("state:    last_seen advanced to {observed}"));
        }
        Outcome::PlanSkipped { observed, reason } => {
            say(format!("verdict:  {observed} plan skipped: {reason}; last_seen advanced"));
        }
    }
    out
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
    /// `--cause`: the machine-shaped fact behind a non-routine origin,
    /// carried to the designer's promotion rationale (cve-watcher passes
    /// the CVE ids). Distinct from `--note`, which is human-readable
    /// provenance prose on the target row.
    cause: Option<String>,
    state_root: PathBuf,
    /// Explicit version-track predicate (`--track`). Overrides the
    /// default major-pin.
    track: Option<String>,
    /// `--allow-major`: drop the default major-pin and bump to the
    /// latest observed version even across a major series.
    allow_major: bool,
    /// `--to-version V`: bump to exactly `V` instead of polling for the
    /// latest (cve-watcher hands the CVE-fixed version). Still subject
    /// to the track guard; refuses to downgrade.
    to_version: Option<String>,
    /// The topology a track's `pkgversion` reads published versions through.
    topology: PathBuf,
}

impl BumpOpts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut recipe_root = None;
        let mut recipe = None;
        let mut closure = None;
        let mut designer_mcp = None;
        let mut origin = None;
        let mut note = None;
        let mut cause = None;
        let mut state_root = None;
        let mut track = None;
        let mut allow_major = false;
        let mut to_version = None;
        let mut dispatch_config: Option<PathBuf> = None;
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
                "--cause" => cause = Some(value("--cause")?),
                "--state-root" => state_root = Some(PathBuf::from(value("--state-root")?)),
                "--track" => track = Some(value("--track")?),
                "--allow-major" => allow_major = true,
                "--to-version" => to_version = Some(value("--to-version")?),
                // Topology-driven: resolve --recipe-root and --closure from the
                // recipe's own registry, so cve-watcher hands only --recipe.
                "--dispatch-config" => {
                    dispatch_config = Some(PathBuf::from(value("--dispatch-config")?))
                }
                other => return Err(Failure::Usage(format!("unknown flag {other:?}"))),
            }
        }
        if track.is_some() && allow_major {
            return Err(Failure::Usage(
                "--track and --allow-major are mutually exclusive".into(),
            ));
        }
        let recipe = recipe.ok_or_else(|| Failure::Usage("bump requires --recipe NAME".into()))?;
        // As in `watch`: the topology is compiled in, so it needs no flag.
        let dispatch_config = dispatch_config
            .or_else(|| recipe_root.is_none().then(|| deploy_env::Layout::system().topology()));
        // With a --dispatch-config, resolve any missing recipe-root/closure
        // from the registry that owns the recipe (its topology `closure`,
        // default `<name>-bumps`), so the bump lands in the recipe's own
        // registry closure rather than a fixed one.
        if (recipe_root.is_none() || closure.is_none()) && dispatch_config.is_some() {
            if let Some(wr) = upstream_watcher::reconcile::resolve_recipe_registry(
                dispatch_config.as_deref().unwrap(),
                &recipe,
            ) {
                recipe_root.get_or_insert(wr.recipe_root);
                closure.get_or_insert(wr.closure);
            }
        }
        let recipe_root = recipe_root.ok_or_else(|| {
            Failure::Usage(
                "bump requires --recipe-root DIR (or --dispatch-config that carries the recipe)"
                    .into(),
            )
        })?;
        let closure = closure.ok_or_else(|| {
            Failure::Usage("bump requires --closure NAME (or --dispatch-config)".into())
        })?;
        let designer_mcp = designer_mcp.unwrap_or_else(|| DEFAULT_DESIGNER_MCP.to_string());
        let designer_mcp: Vec<String> =
            designer_mcp.split_whitespace().map(str::to_string).collect();
        if designer_mcp.is_empty() {
            return Err(Failure::Usage("--designer-mcp command is empty".into()));
        }
        let state_root = state_root.unwrap_or_else(default_state_root);
        let topology = dispatch_config.unwrap_or_else(|| deploy_env::Layout::system().topology());
        Ok(Self {
            recipe_root,
            recipe,
            closure,
            designer_mcp,
            origin: origin.unwrap_or_else(|| "cve-watcher".to_string()),
            note,
            cause,
            state_root,
            track,
            allow_major,
            to_version,
            topology,
        })
    }
}

fn bump_cmd(opts: &BumpOpts) -> Result<(), Failure> {
    // Advance the same DB state the service reads (the row may not exist
    // yet if cve-watcher bumps a recipe the backfill has not seen).
    let db = open_db(&opts.state_root)?;
    let entry = bump_entry(opts, &db)?;
    let mcp = McpHandoff::new(opts.designer_mcp.clone()).map_err(runtime)?;
    let store = DbStore::new(&db);
    let fetcher = UreqFetcher::new();
    let bytes = upstream_watcher::artifact::UreqByteSource::new();
    let outcome = match &opts.to_version {
        Some(v) => {
            println!("target:   {v} (explicit --to-version)");
            bump_to_version_store(&entry, v, &store, &fetcher, &bytes, &mcp, &mut |line| {
                println!("{line}")
            })
        }
        None => submit_once_store(&entry, &store, &fetcher, &bytes, &mcp, &mut |line| {
            println!("{line}")
        }),
    }
    .map_err(runtime)?;
    print!("{}", outcome_report(outcome));
    Ok(())
}

/// The entry a bump runs with: the recipe's curated row when it has one,
/// else the row inferred from its source url (recorded for the service).
fn bump_entry(opts: &BumpOpts, db: &Db) -> Result<WatchEntry, Failure> {
    let recipe_dir = opts.recipe_root.join(&opts.recipe);
    // The curated row carries the mechanics the guess cannot: backend,
    // pack/unpack, api_base, track. A `none` backend has none to offer.
    let row = match db.get(&opts.recipe).map_err(runtime)?.filter(|r| r.backend != "none") {
        Some(row) => row,
        None => {
            let inferred = inferred_row(opts, &recipe_dir, db)?;
            db.insert_if_absent(&inferred).map_err(runtime)?;
            inferred
        }
    };
    let defaults = ServiceDefaults {
        closure: opts.closure.clone(),
        registry_closures: Default::default(),
        poll_interval: Duration::from_secs(0),
        work_root: opts.state_root.clone(),
        topology: Some(opts.topology.clone()),
    };
    let row = UpstreamRow { recipe_dir: recipe_dir.display().to_string(), ..row };
    let mut entry = watch_entry_in(db, &row, &defaults).map_err(runtime)?;
    entry.closure = opts.closure.clone();
    entry.origin = opts.origin.clone();
    entry.cause = opts.cause.clone();
    if let Some(n) = &opts.note {
        entry.upstream_note = format!("{}\n{n}", entry.upstream_note);
    }
    // The on-demand bump (cve-watcher) targets a single recipe; rust-plan
    // regeneration is the DB-service path only.
    entry.rust_root = false;
    entry.rust_member = None;
    // A bump must not silently cross a major series: openssl 3.x -> 4.x
    // is a soname break that cascades a world rebuild, and a CVE fix
    // (3.5.6 -> 3.6.2) lives within the current major. An explicit --track
    // wins, then the row's curated track, then a pin on the current major;
    // an off-track target falls to OffTrack (surfaced, not submitted).
    entry.track = match (&opts.track, entry.track.take(), opts.allow_major) {
        (Some(t), _, _) => {
            let parsed =
                Track::parse(t).map_err(|e| Failure::Usage(format!("--track {t:?}: {e}")))?;
            println!("track:    {parsed} (explicit)");
            Some(parsed)
        }
        (None, Some(curated), _) => {
            println!("track:    {curated} (curated row)");
            Some(curated)
        }
        (None, None, true) => {
            println!("track:    none (--allow-major: bumps to latest across majors)");
            None
        }
        (None, None, false) => {
            let current = bump::current_version(&recipe_dir).map_err(runtime)?;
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
    Ok(entry)
}

/// The row a bump would watch with when no curated one exists, inferred
/// from the recipe's source url like the backfill does.
fn inferred_row(opts: &BumpOpts, recipe_dir: &std::path::Path, db: &Db) -> Result<UpstreamRow, Failure> {
    use upstream_watcher::generate::{self, GenKind};
    let (backend, param, extra) = match generate::infer(&opts.recipe_root, &opts.recipe).map_err(runtime)? {
        GenKind::Github(repo) => ("github", repo, None),
        GenKind::CratesIo(crate_name) => ("cratesio", crate_name, None),
        GenKind::MetaCpan(distribution) => ("metacpan", distribution, None),
        GenKind::Anitya { distro, package } => ("anitya", package, Some(distro.unwrap_or_else(|| "Fedora".to_string()))),
        GenKind::Index { url, pattern } => ("index", url, pattern),
        GenKind::Skipped(why) => {
            return Err(Failure::Runtime(format!("cannot bump {:?}: {why}", opts.recipe)));
        }
    };
    Ok(UpstreamRow::discovered(
        opts.recipe.clone(),
        recipe_dir.display().to_string(),
        WatchState::Watched,
        backend,
        Some(param),
        extra,
        db.now_iso().map_err(runtime)?,
    ))
}

fn watch_cmd(opts: &WatchOpts) -> Result<(), Failure> {
    let db = open_db(&opts.state_root)?;
    let mcp = McpHandoff::new(opts.designer_mcp.clone()).map_err(runtime)?;
    let mut defaults = ServiceDefaults {
        closure: opts.closure.clone(),
        registry_closures: opts.registry_closures.clone(),
        poll_interval: opts.poll_interval,
        work_root: opts.state_root.clone(),
        topology: Some(opts.topology.clone()),
    };
    let mut emit = |line: &str| println!("{line}");
    if opts.once {
        // One reconcile + one pass over every watched row, then exit.
        let set = opts.roots.resolve().ok_or_else(|| {
            Failure::Runtime("the dispatcher topology could not be read".into())
        })?;
        if set.roots.is_empty() {
            println!("once: no registry has watch_upstream on -- nothing to poll");
            return Ok(());
        }
        for (reg, closure) in set.registry_closures {
            defaults.registry_closures.entry(reg).or_insert(closure);
        }
        if defaults.closure.is_empty() {
            defaults.closure = set.first_closure.unwrap_or_default();
        }
        let now_iso = db.now_iso().map_err(runtime)?;
        let rep = reconcile(&db, &set.roots, &now_iso).map_err(runtime)?;
        println!(
            "reconcile: {} scanned, {} newly tracked, {} repointed, {} retired, {} restored",
            rep.scanned,
            rep.inserted.len(),
            rep.repointed.len(),
            rep.retired.len(),
            rep.restored.len(),
        );
        let entries: Vec<WatchEntry> = db
            .list_watched()
            .map_err(runtime)?
            .iter()
            .filter_map(|row| watch_entry_in(&db, row, &defaults).ok())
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
            &opts.roots,
            &defaults,
            opts.reconcile_interval,
            &mcp,
            &mut emit,
        )
        .map_err(runtime)
    }
}

fn open_db(state_root: &std::path::Path) -> Result<Db, Failure> {
    Db::open_or_init(&state_root.join("upstreams.db")).map_err(runtime)
}

/// Resolve `--state-root DIR` (or the deployment default) plus any other flags
/// the caller pulls from `extra`. Returns the leftover flags untouched.
///
/// A pass-through flag consumes a following token only when that token is
/// not itself a `--flag`. The unconditional version swallowed the flag
/// AFTER any boolean one, so `--reinfer --state-root DIR` parsed
/// `--state-root` as `--reinfer`'s value and silently fell back to the
/// default state root -- pointing a scratch run at the live DB.
fn state_root_flag(args: &[String]) -> Result<(PathBuf, Vec<String>), Failure> {
    let mut state_root = None;
    let mut rest = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--state-root" => {
                state_root = Some(PathBuf::from(it.next().cloned().ok_or_else(|| {
                    Failure::Usage("--state-root needs a value".into())
                })?));
            }
            _ => {
                rest.push(flag.clone());
                if let Some(v) = it.next_if(|v| !v.starts_with("--")) {
                    rest.push(v.clone());
                }
            }
        }
    }
    let state_root = state_root.unwrap_or_else(default_state_root);
    Ok((state_root, rest))
}

fn many_flag(rest: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = rest.iter();
    while let Some(f) = it.next() {
        if f == name {
            if let Some(v) = it.next() {
                out.push(v.clone());
            }
        }
    }
    out
}

/// A typo'd flag (`--tracc`) must fail, not silently drop its value.
fn reject_unknown_flags(rest: &[String], valued: &[&str], boolean: &[&str]) -> Result<(), Failure> {
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if valued.contains(&a.as_str()) {
            it.next();
        } else if a.starts_with('-') && !boolean.contains(&a.as_str()) {
            return Err(Failure::Usage(format!("unknown flag {a:?}")));
        }
    }
    Ok(())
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
    reject_unknown_flags(&rest, &["--recipe-root", "--dispatch-config"], &["--reinfer"])?;
    let mut recipe_roots: Vec<PathBuf> = many_flag(&rest, "--recipe-root").into_iter().map(PathBuf::from).collect();
    if recipe_roots.is_empty() {
        return Err(Failure::Usage(
            "reconcile requires at least one --recipe-root DIR (a repo dir with registry.toml)".into(),
        ));
    }
    if let Some(dispatch) = many_flag(&rest, "--dispatch-config").into_iter().next() {
        let dispatch = PathBuf::from(dispatch);
        for dropped in upstream_watcher::reconcile::watch_disabled_roots(&dispatch, &recipe_roots) {
            eprintln!(
                "upstream-watcher: recipe-root {} excluded (registry watch_upstream = false)",
                dropped.display()
            );
            recipe_roots.retain(|r| r != &dropped);
        }
        if recipe_roots.is_empty() {
            return Err(Failure::Usage(
                "reconcile: every --recipe-root has watch_upstream = false; refusing to retire every row".into(),
            ));
        }
    }
    let db = open_db(&state_root)?;
    let now = db.now_iso().map_err(runtime)?;
    let report = reconcile(&db, &recipe_roots, &now).map_err(runtime)?;
    println!(
        "reconcile: {} scanned, {} newly tracked, {} repointed, {} retired, {} restored",
        report.scanned,
        report.inserted.len(),
        report.repointed.len(),
        report.retired.len(),
        report.restored.len(),
    );
    for name in &report.inserted {
        println!("  + {name}");
    }
    for name in &report.repointed {
        println!("  ~ {name} (repointed)");
    }
    for name in &report.retired {
        println!("  - {name} (retired)");
    }
    for name in &report.restored {
        println!("  + {name} (restored)");
    }
    // Opt-in: backfill infers a backend once, at insert, so an improvement
    // to inference never reaches the rows that motivated it. Off by default
    // -- the service's own reconcile pass must not rewrite backends under a
    // running watch.
    if rest.iter().any(|a| a == "--reinfer") {
        let moved = upstream_watcher::reconcile::reinfer(&db, &recipe_roots).map_err(runtime)?;
        println!("reinfer: {} row(s) moved to a different backend", moved.len());
        for m in &moved {
            println!("  ~ {} : {} -> {}", m.name, m.from, m.to);
        }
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

fn export_curation_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    let out = one_flag(&rest, "-o")?.or(one_flag(&rest, "--out")?);
    let db = open_db(&state_root)?;
    let text = export_curation(&db).map_err(runtime)?;
    match out {
        Some(path) => {
            std::fs::write(&path, &text)
                .map_err(|e| Failure::Runtime(format!("write {path}: {e}")))?;
            eprintln!("export-curation: wrote {path}");
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn import_curation_cmd(args: &[String]) -> Result<(), Failure> {
    let mut state_root = None;
    let mut path = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--state-root" => {
                state_root = Some(PathBuf::from(it.next().cloned().ok_or_else(|| {
                    Failure::Usage("--state-root needs a value".into())
                })?));
            }
            _ if a.starts_with('-') => {
                return Err(Failure::Usage(format!("unknown flag {a:?}")));
            }
            _ => path = Some(a.clone()),
        }
    }
    let path =
        path.ok_or_else(|| Failure::Usage("import-curation requires a catalog FILE".into()))?;
    let state_root = state_root.unwrap_or_else(default_state_root);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Failure::Runtime(format!("read {path}: {e}")))?;
    let db = open_db(&state_root)?;
    let report = import_curation(&db, &text, std::path::Path::new(&path)).map_err(runtime)?;
    println!(
        "import-curation: {} applied, {} skipped (not in registry)",
        report.applied.len(),
        report.skipped.len()
    );
    for name in &report.skipped {
        println!("  skipped {name}");
    }
    Ok(())
}

/// Days without a successful upstream check after which a watched row
/// is a hard error rather than a slow one.
const STALE_DAYS: u64 = 30;

/// "3w" / "5d" / "never" -- how long since this row last learned
/// anything about its upstream.
fn success_age(now: u64, last_success: Option<u64>) -> String {
    match last_success {
        None => "never".into(),
        Some(t) => {
            let d = now.saturating_sub(t) / 86_400;
            if d >= 7 {
                format!("{}w", d / 7)
            } else {
                format!("{d}d")
            }
        }
    }
}

fn list_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    reject_unknown_flags(&rest, &["--state"], &["--stale"])?;
    let only = one_flag(&rest, "--state")?;
    let stale_days = stale_days_arg(&rest);
    let now = upstream_watcher::status::now_unix();
    let db = open_db(&state_root)?;
    let rows = db.list().map_err(runtime)?;
    let lines = list_lines(rows, only.as_deref(), stale_days, now);
    for line in &lines {
        println!("{line}");
    }
    if lines.is_empty() && stale_days.is_none() {
        return Err(Failure::Runtime("no matching upstreams".into()));
    }
    Ok(())
}

/// `--stale [DAYS]`: the curation triage view -- watched rows with no
/// successful check inside the window, worst first. A bare --stale
/// takes STALE_DAYS.
fn stale_days_arg(rest: &[String]) -> Option<u64> {
    let i = rest.iter().position(|a| a == "--stale")?;
    Some(
        rest.get(i + 1)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(STALE_DAYS),
    )
}

/// The `list` table: unwatchable and disabled rows first (the ones
/// wanting a decision), or with `stale_days` only the watched rows gone
/// that long without a successful check, worst first.
fn list_lines(
    mut rows: Vec<UpstreamRow>,
    only: Option<&str>,
    stale_days: Option<u64>,
    now: u64,
) -> Vec<String> {
    let order = |s: WatchState| match s {
        WatchState::Unwatchable => 0,
        WatchState::Disabled => 1,
        WatchState::Watched => 2,
        WatchState::RustManaged => 3,
    };
    if let Some(days) = stale_days {
        let cutoff = now.saturating_sub(days.saturating_mul(86_400));
        rows.retain(|r| {
            r.state == WatchState::Watched && r.last_success.map(|t| t < cutoff).unwrap_or(true)
        });
        // Worst first: never-succeeded, then oldest success.
        rows.sort_by_key(|r| (r.last_success.unwrap_or(0), r.name.clone()));
    } else {
        rows.sort_by_key(|r| (order(r.state), r.name.clone()));
    }
    let mut lines = Vec::new();
    for r in &rows {
        if only.is_some_and(|want| r.state.as_str() != want) {
            continue;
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
        lines.push(if stale_days.is_some() {
            format!(
                "{:<24} last-ok {:<6} {backend}  {}",
                r.name,
                success_age(now, r.last_success),
                r.detail.as_deref().unwrap_or("-"),
            )
        } else {
            format!("{:<24} {:<12} {backend}{extra}", r.name, r.state.as_str())
        });
    }
    lines
}

/// `check --recipe NAME`: poll one row's configured backend read-only
/// and report what it actually sees.
///
/// The curation counterpart to `assign`: nothing is written -- not
/// last_seen, not the monitoring trail, not a designer candidate -- so
/// it is safe to run repeatedly while iterating on a backend, regex, or
/// track predicate. It prints the row's config, every version the
/// backend reports, the track verdict on the newest on-track one, and
/// the source url a bump would derive, which is where a config that
/// polls fine still fails.
fn check_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    reject_unknown_flags(&rest, &["--recipe"], &[])?;
    let name = one_flag(&rest, "--recipe")?
        .ok_or_else(|| Failure::Usage("check requires --recipe NAME".into()))?;
    let db = open_db(&state_root)?;
    let row = db
        .get(&name)
        .map_err(runtime)?
        .ok_or_else(|| Failure::Runtime(format!("no upstream named {name:?}")))?;

    println!("recipe:    {} ({})", row.name, row.recipe_dir);
    println!("state:     {}", row.state.as_str());
    println!(
        "backend:   {} {}{}",
        row.backend,
        row.backend_param.as_deref().unwrap_or("-"),
        row.backend_extra
            .as_deref()
            .map(|e| format!(" [{e}]"))
            .unwrap_or_default(),
    );
    println!("track:     {}", row.track.as_deref().unwrap_or("(none)"));
    println!("last_seen: {}", row.last_seen.as_deref().unwrap_or("(none)"));

    let defaults = ServiceDefaults {
        closure: "check".into(),
        registry_closures: Default::default(),
        poll_interval: Duration::from_secs(21_600),
        work_root: state_root.join("work"),
        topology: Some(deploy_env::Layout::system().topology()),
    };
    // A row whose stored config does not even build into an entry is
    // already the answer: the backend addressing is malformed.
    let entry = watch_entry_in(&db, &row, &defaults).map_err(|e| {
        Failure::Runtime(format!("config does not resolve into a pollable entry: {e}"))
    })?;

    let seen = observe(&entry.config).map_err(runtime)?;
    for line in observed_report(&entry, &seen, std::path::Path::new(&row.recipe_dir)) {
        println!("{line}");
    }
    Ok(())
}

/// What `check` says about the versions a backend reported: the list,
/// the track verdict, the newest on-track version and the bump it would
/// plan against the recipe in `recipe_dir`.
fn observed_report(entry: &WatchEntry, seen: &[String], recipe_dir: &std::path::Path) -> Vec<String> {
    let mut lines = Vec::new();
    if seen.is_empty() {
        lines.push("\nobserved:  NOTHING -- the backend answered but reported no versions.".to_string());
        lines.push("           The addressing param is wrong (an anitya package with no".to_string());
        lines.push("           mapping, an index regex matching nothing), not the network.".to_string());
        return lines;
    }
    lines.push(format!("\nobserved {} version(s):", seen.len()));
    for v in seen.iter().take(15) {
        lines.push(format!("  {v}"));
    }
    if seen.len() > 15 {
        lines.push(format!("  ... {} more", seen.len() - 15));
    }

    // What the row would actually adopt: the newest version that passes
    // the track, ranked numerically. A listing arrives in page order, so
    // neither "the first one" nor lexical max is the answer.
    for (name, version) in &entry.published {
        match version {
            Ok(v) => lines.push(format!("pkgversion({name:?}) = {v}")),
            Err(e) => lines.push(format!("pkgversion({name:?}): {e}")),
        }
    }
    let (on_track, report) = track_report(entry, seen);
    lines.extend(report);
    let Some(newest) = latest_of(on_track.iter().copied()) else {
        lines.push("\nno on-track version to bump to".to_string());
        return lines;
    };
    lines.push(format!("newest on-track: {newest}"));

    if let Some(top) = latest_of(seen.iter().map(String::as_str))
        && top != newest
    {
        lines.push(format!("  (the backend's overall newest is {top}, which the track rejects)"));
    }

    // The stage that fails after a clean poll: the observed version has
    // to be substitutable into the recipe's own source url.
    let recipe = bump::recipe_path(recipe_dir);
    match std::fs::read_to_string(&recipe) {
        Err(e) => lines.push(format!("\nrecipe:    unreadable ({e})")),
        Ok(text) => match bump::plan(&text, &recipe, newest) {
            Err(e) => lines.push(format!("\nbump {newest}: WOULD FAIL: {e}")),
            Ok(None) => lines.push(format!("\nbump {newest}: nothing to do (recipe already at or above it)")),
            Ok(Some(p)) => {
                lines.push(format!("\nbump {} -> {}", p.old_version, p.new_version));
                lines.push(format!("  url: {}", p.new_url));
                lines.push("  (not fetched -- run the url by hand to confirm it resolves)".to_string());
            }
        },
    }
    lines
}

fn disable_cmd(args: &[String]) -> Result<(), Failure> {
    let (state_root, rest) = state_root_flag(args)?;
    reject_unknown_flags(&rest, &["--recipe", "--reason"], &[])?;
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
    reject_unknown_flags(
        &rest,
        &[
            "--recipe", "--track", "--github", "--anitya", "--index", "--distro", "--pattern",
            "--pack", "--unpack", "--rust-member",
        ],
        &[],
    )?;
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
    // Version pack/unpack: the url spells the version differently from
    // the way upstream reports it (7-zip publishes 26.02 as `7z2602`).
    // Either direction may be set alone.
    let pack = one_flag(&rest, "--pack")?;
    let unpack = one_flag(&rest, "--unpack")?;
    for (flag, snippet) in [("--pack", &pack), ("--unpack", &unpack)] {
        if let Some(s) = snippet {
            upstream_watcher::validate_lua(s)
                .map_err(|e| Failure::Usage(format!("{flag} {s:?}: {e}")))?;
        }
    }
    // Which workspace member a Rust root plans from. Needed when the
    // release's root manifest is a virtual workspace, or when the member
    // directory does not follow from the recipe name.
    let rust_member = one_flag(&rest, "--rust-member")?;
    if let Some(t) = &track {
        upstream_watcher::Track::parse(t).map_err(|e| Failure::Usage(format!("--track {t:?}: {e}")))?;
    }
    if let (Some(p), "index") = (&extra, backend) {
        upstream_watcher::validate_index_pattern(p, &param)
            .map_err(|e| Failure::Usage(format!("--pattern: {e}")))?;
    }
    let db = open_db(&state_root)?;
    let Some(existing) = db.get(&name).map_err(runtime)? else {
        return Err(Failure::Runtime(format!("no upstream named {name:?}")));
    };
    if track.is_none() {
        if let Some(old) = &existing.track {
            eprintln!("upstream-watcher: {name}: no --track given; clearing the existing track {old:?}");
        }
    }
    db.set_backend(&name, backend, Some(&param), extra.as_deref(), track.as_deref())
        .map_err(runtime)?;
    if pack.is_some() || unpack.is_some() {
        db.set_transforms(&name, pack.as_deref(), unpack.as_deref())
            .map_err(runtime)?;
    }
    if let Some(m) = &rust_member {
        db.set_rust_member(&name, Some(m)).map_err(runtime)?;
    }
    println!("assigned {name}: {backend} {param}");
    Ok(())
}

/// The observed versions `entry`'s track keeps, and what `check` says
/// about them. A track that fails to evaluate is reported as the error,
/// never as a predicate that rejects everything.
fn track_report<'a>(entry: &WatchEntry, seen: &'a [String]) -> (Vec<&'a str>, Vec<String>) {
    let mut kept = Vec::new();
    let mut first_err = None;
    let mut errors = 0;
    for v in seen {
        match entry.on_track(v) {
            Ok(true) => kept.push(v.as_str()),
            Ok(false) => {}
            Err(e) => {
                errors += 1;
                first_err.get_or_insert(e);
            }
        }
    }
    let mut lines = Vec::new();
    if entry.track.is_some() {
        lines.push(format!("\ntrack kept {} of {}", kept.len(), seen.len()));
        if let Some(e) = first_err {
            lines.push(format!("  track error on {errors} of {}: {e}", seen.len()));
        } else if kept.is_empty() {
            lines.push("  the predicate rejects every observed version -- it is pinning a".into());
            lines.push("  series upstream no longer publishes, or reading the wrong field".into());
        }
    }
    (kept, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_with_track(track: &str) -> WatchEntry {
        WatchEntry {
            name: "t".into(),
            closure: "check".into(),
            upstream_note: String::new(),
            track: Some(Track::parse(track).unwrap()),
            published: Default::default(),
            pack: None,
            unpack: None,
            config: WatchConfig {
                source_kind: SourceKind::CratesIo { crate_name: "t".into() },
                upstream_url: String::new(),
                recipe_dir: PathBuf::from("/nonexistent/t"),
                state_root: PathBuf::from("/nonexistent"),
                poll_interval: Duration::from_secs(0),
            },
            origin: "test".into(),
            cause: None,
            rust_root: false,
            rust_member: None,
        }
    }

    #[test]
    fn check_names_a_track_runtime_error_instead_of_the_rejection_hint() {
        let seen = args(&["1.0.0", "1.1.0"]);
        let (kept, lines) = track_report(&entry_with_track("return v.nosuch.x == 1"), &seen);
        assert!(kept.is_empty());
        let text = lines.join("\n");
        assert!(text.contains("track error on 2 of 2: track predicate: "), "{text}");
        assert!(!text.contains("rejects every observed version"), "{text}");
    }

    #[test]
    fn check_keeps_the_rejection_hint_for_a_predicate_that_says_no() {
        let seen = args(&["1.0.0", "2.0.0"]);
        let (kept, lines) = track_report(&entry_with_track("return v.major == 2"), &seen);
        assert_eq!(kept, ["2.0.0"]);
        assert!(!lines.join("\n").contains("rejects every"));
        let (kept, lines) = track_report(&entry_with_track("return v.major == 9"), &seen);
        assert!(kept.is_empty());
        let text = lines.join("\n");
        assert!(text.contains("rejects every observed version") && !text.contains("track error"), "{text}");
    }

    #[test]
    fn success_age_reads_in_weeks_past_the_first_one() {
        let now = 1_000_000_000;
        assert_eq!(success_age(now, None), "never");
        assert_eq!(success_age(now, Some(now)), "0d");
        assert_eq!(success_age(now, Some(now - 3 * 86_400)), "3d");
        assert_eq!(success_age(now, Some(now - 6 * 86_400)), "6d");
        assert_eq!(success_age(now, Some(now - 7 * 86_400)), "1w");
        assert_eq!(success_age(now, Some(now - 30 * 86_400)), "4w");
        // A clock that went backwards must not underflow into a huge age.
        assert_eq!(success_age(now, Some(now + 86_400)), "0d");
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn watch_with_no_watched_registry_parses_instead_of_failing() {
        let tmp = tempfile::tempdir().unwrap();
        let topo = tmp.path().join("topology.toml");
        std::fs::write(
            &topo,
            "[[registries]]\nname = \"opensource\"\nlocal_path = \"/r/opensource\"\n\
             [[stage_repos]]\nname = \"Opensource\"\nrealizes = \"opensource\"\n\
             primary = true\nwatch_upstream = false\n",
        )
        .unwrap();
        let opts = WatchOpts::parse(&args(&[
            "--dispatch-config", topo.to_str().unwrap(),
            "--designer-mcp", "designer-mcp serve",
        ]))
        .unwrap_or_else(|_| panic!("an empty watched set must not be a usage error"));
        assert!(matches!(opts.roots, WatchRoots::Topology(_)));
        assert_eq!(opts.closure, "");
    }

    #[test]
    fn watch_with_explicit_recipe_roots_still_needs_a_closure() {
        let r = WatchOpts::parse(&args(&[
            "--recipe-root", "/r",
            "--designer-mcp", "designer-mcp serve",
        ]));
        assert!(matches!(r, Err(Failure::Usage(m)) if m.contains("--closure")));
    }

    #[test]
    fn reconcile_with_only_watch_disabled_roots_is_usage_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("base");
        std::fs::create_dir_all(&root).unwrap();
        let topo = tmp.path().join("dispatch.toml");
        std::fs::write(
            &topo,
            format!(
                "[[registries]]\nname = \"base\"\ngit_url = \"x\"\nlocal_path = \"{}\"\n\n\
                 [[stage_repos]]\nname = \"Base\"\nroot = \"/r/Base\"\ntrust_root_path = \"x\"\n\
                 realizes = \"base\"\nprimary = true\nwatch_upstream = false\n",
                root.display()
            ),
        )
        .unwrap();
        let state = tmp.path().join("state");
        let r = reconcile_cmd(&args(&[
            "--recipe-root", root.to_str().unwrap(),
            "--dispatch-config", topo.to_str().unwrap(),
            "--state-root", state.to_str().unwrap(),
        ]));
        assert!(matches!(r, Err(Failure::Usage(m)) if m.contains("watch_upstream")));
        assert!(!state.join("upstreams.db").exists());
    }

    #[test]
    fn a_typod_flag_is_a_usage_error_before_any_write() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let s = state.to_str().unwrap();
        for a in [
            args(&["--recipe", "x", "--github", "o/r", "--tracc", "return true", "--state-root", s]),
            args(&["--recipe", "x", "--github", "o/r", "--track", "return v.major ==", "--state-root", s]),
            args(&["--recipe", "x", "--index", "https://h/", "--pattern", "x-[0-9]+", "--state-root", s]),
        ] {
            assert!(matches!(assign_cmd(&a), Err(Failure::Usage(_))), "{a:?}");
        }
        assert!(matches!(
            disable_cmd(&args(&["--recipe", "x", "--reasn", "r", "--state-root", s])),
            Err(Failure::Usage(_))
        ));
        assert!(!state.join("upstreams.db").exists());
    }

    #[test]
    fn known_flags_and_flag_like_values_pass_the_unknown_check() {
        let rest = args(&["--reason", "-wip", "--stale", "7"]);
        assert!(reject_unknown_flags(&rest, &["--reason"], &["--stale"]).is_ok());
        assert!(reject_unknown_flags(&args(&["--bogus"]), &[], &[]).is_err());
    }

    #[test]
    fn usage_names_the_deployment_state_root_not_xdg() {
        assert!(!USAGE.contains("XDG"));
        assert!(default_state_root().ends_with("upstream-watcher"));
    }

    #[test]
    fn secs_rejects_zero_and_non_numbers() {
        assert_eq!(secs("90").unwrap(), Duration::from_secs(90));
        assert!(matches!(secs("0"), Err(Failure::Usage(_))));
        assert!(matches!(secs("1h"), Err(Failure::Usage(_))));
    }

    #[test]
    fn flag_readers_take_values_and_last_wins() {
        let rest = args(&["--recipe-root", "/a", "--x", "1", "--recipe-root", "/b"]);
        assert_eq!(many_flag(&rest, "--recipe-root"), vec!["/a".to_string(), "/b".to_string()]);
        assert_eq!(one_flag(&rest, "--recipe-root").unwrap().as_deref(), Some("/b"));
        assert_eq!(one_flag(&rest, "--absent").unwrap(), None);
        assert!(matches!(one_flag(&args(&["--x"]), "--x"), Err(Failure::Usage(_))));
    }

    #[test]
    fn run_without_or_with_an_unknown_subcommand_is_usage() {
        assert!(matches!(run(&[]), Err(Failure::Usage(_))));
        assert!(matches!(run(&args(&["bogus"])), Err(Failure::Usage(_))));
    }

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

    /// A boolean flag must not swallow the flag that follows it. It did,
    /// and `reconcile --reinfer --state-root DIR` therefore ignored DIR
    /// and wrote the default (live) state root instead.
    #[test]
    fn state_root_survives_a_preceding_boolean_flag() {
        let args: Vec<String> = ["--recipe-root", "/r", "--reinfer", "--state-root", "/scratch"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let (root, rest) = state_root_flag(&args).unwrap();
        assert_eq!(root, PathBuf::from("/scratch"));
        // The boolean stays in rest for its own command to read, and the
        // valued flag keeps its value.
        assert!(rest.iter().any(|a| a == "--reinfer"), "{rest:?}");
        assert_eq!(many_flag(&rest, "--recipe-root"), vec!["/r".to_string()]);
    }

    #[test]
    fn state_root_still_parses_when_it_comes_first() {
        let args: Vec<String> = ["--state-root", "/scratch", "--recipe-root", "/r", "--reinfer"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let (root, rest) = state_root_flag(&args).unwrap();
        assert_eq!(root, PathBuf::from("/scratch"));
        assert!(rest.iter().any(|a| a == "--reinfer"), "{rest:?}");
        assert_eq!(many_flag(&rest, "--recipe-root"), vec!["/r".to_string()]);
    }

    #[test]
    fn bump_defaults_to_no_explicit_track_and_no_allow_major() {
        let o = BumpOpts::parse(&bump_args(&[])).unwrap();
        assert!(o.track.is_none());
        assert!(!o.allow_major);
        assert_eq!(o.origin, "cve-watcher");
    }

    #[test]
    fn bump_defaults_designer_mcp_to_designer_mcp_serve() {
        let args: Vec<String> = ["--recipe-root", "/r", "--recipe", "openssl", "--closure", "c"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let o = BumpOpts::parse(&args).unwrap();
        assert_eq!(o.designer_mcp, vec!["designer-mcp", "serve"]);
    }

    #[test]
    fn bump_without_a_recipe_root_resolves_through_the_system_topology() {
        let args: Vec<String> = ["--recipe", "no-such-recipe-xyz"].into_iter().map(str::to_string).collect();
        // The topology names no such recipe, so the error is about the recipe root, not a missing flag.
        match BumpOpts::parse(&args) {
            Err(Failure::Usage(m)) => assert!(m.contains("--recipe-root"), "{m}"),
            Ok(_) => panic!("resolved a recipe that does not exist"),
            Err(other) => panic!("{other:?}"),
        }
    }

    #[test]
    fn bump_parses_explicit_track() {
        let o = BumpOpts::parse(&bump_args(&["--track", "return v.major == 3"])).unwrap();
        assert_eq!(o.track.as_deref(), Some("return v.major == 3"));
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

    fn bump_opts(root: &std::path::Path, recipe: &str, url: &str, extra: &[&str]) -> BumpOpts {
        let d = root.join(recipe);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("recipe.toml"),
            format!("[recipe]\nname=\"{recipe}\"\nversion=\"3.46.0\"\nrelease=1\n\n[[source]]\nurl=\"{url}\"\nsha256=\"0\"\n"),
        )
        .unwrap();
        let mut a: Vec<String> = [
            "--recipe-root", root.to_str().unwrap(), "--recipe", recipe, "--closure", "c",
            "--designer-mcp", "designer-mcp serve", "--state-root", root.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        a.extend(extra.iter().map(|s| s.to_string()));
        BumpOpts::parse(&a).unwrap()
    }

    /// cve-watcher's `bump --to-version` must plan with what curation set,
    /// not what the url guesses: sqlite's pack, its backend, its track.
    #[test]
    fn a_bump_uses_the_curated_row() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = bump_opts(tmp.path(), "sqlite", "https://sqlite.org/2024/sqlite-autoconf-3460000.tar.gz", &[]);
        let db = Db::open_in_memory().unwrap();
        let mut row = UpstreamRow::discovered("sqlite", "/elsewhere/sqlite", WatchState::Watched, "anitya",
            Some("sqlite".into()), Some("Fedora".into()), "t");
        row.pack = Some("return string.format('%d%02d%02d00', v.major, v.minor, v.patch)".into());
        row.unpack = Some("return v.major".into());
        row.track = Some("return v.major == 3".into());
        row.api_base = Some("https://mirror.example/api".into());
        db.insert_if_absent(&row).unwrap();

        let e = bump_entry(&opts, &db).unwrap();
        assert!(matches!(e.config.source_kind, SourceKind::ReleaseMonitoringOrg { .. }));
        assert_eq!(e.pack, row.pack);
        assert_eq!(e.unpack, row.unpack);
        assert_eq!(e.config.upstream_url, "https://mirror.example/api");
        assert_eq!(e.track.as_ref().map(|t| t.to_string()), Some("return v.major == 3".into()));
        assert_eq!(e.config.recipe_dir, tmp.path().join("sqlite"), "the caller's recipe root wins");
        assert_eq!(e.closure, "c");

        let explicit = bump_opts(tmp.path(), "sqlite", "https://sqlite.org/x.tar.gz", &["--track", "return true"]);
        let e = bump_entry(&explicit, &db).unwrap();
        assert_eq!(e.track.as_ref().map(|t| t.to_string()), Some("return true".into()));
    }

    #[test]
    fn a_bump_with_no_row_infers_an_index_and_pins_the_major() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = bump_opts(
            tmp.path(),
            "glib",
            "https://download.gnome.org/sources/glib/3.46/glib-3.46.0.tar.xz",
            &["--to-version", "3.46.1"],
        );
        let db = Db::open_in_memory().unwrap();
        let e = bump_entry(&opts, &db).unwrap();
        assert!(matches!(e.config.source_kind, SourceKind::FtpIndex { .. }), "{:?}", e.config.source_kind);
        assert!(e.track.is_some(), "no curated track: the current major is pinned");
        assert_eq!(db.get("glib").unwrap().unwrap().backend, "index", "the inferred row is recorded");
    }

    fn base_registry(root: &std::path::Path, recipes: &[(&str, &str)]) {
        let mut reg = String::from("[registry]\nname=\"base\"\n");
        for (name, url) in recipes {
            let d = root.join(name);
            std::fs::create_dir_all(&d).unwrap();
            let source = if url.is_empty() {
                String::new()
            } else {
                format!("\n[[source]]\nurl=\"{url}\"\nsha256=\"0\"\n")
            };
            std::fs::write(
                d.join("recipe.toml"),
                format!("[recipe]\nname=\"{name}\"\nversion=\"1.0\"\nrelease=1\n{source}"),
            )
            .unwrap();
            reg.push_str(&format!("\n[[recipe]]\npath = \"{name}\"\n"));
        }
        std::fs::write(root.join("registry.toml"), reg).unwrap();
    }

    fn muted_topology(path: &std::path::Path, muted: &std::path::Path) {
        std::fs::write(
            path,
            format!(
                "[[registries]]\nname = \"base\"\nlocal_path = \"{}\"\n\n\
                 [[stage_repos]]\nname = \"Base\"\nrealizes = \"base\"\nprimary = true\nwatch_upstream = false\n",
                muted.display()
            ),
        )
        .unwrap();
    }

    #[test]
    fn watch_takes_the_given_topology_or_the_given_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let (muted, kept) = (tmp.path().join("muted"), tmp.path().join("kept"));
        std::fs::create_dir_all(&muted).unwrap();
        std::fs::create_dir_all(&kept).unwrap();
        let topo = tmp.path().join("dispatch.toml");
        muted_topology(&topo, &muted);
        let t = topo.to_str().unwrap();
        let o = WatchOpts::parse(&args(&["--dispatch-config", t, "--designer-mcp", "d"])).unwrap();
        assert!(matches!(&o.roots, WatchRoots::Topology(p) if p == &topo));
        let o = WatchOpts::parse(&args(&[
            "--dispatch-config", t,
            "--recipe-root", muted.to_str().unwrap(),
            "--recipe-root", kept.to_str().unwrap(),
            "--closure", "c",
            "--designer-mcp", "d",
        ]))
        .unwrap();
        assert!(matches!(&o.roots, WatchRoots::Fixed(r) if r == &vec![kept.clone()]));
    }

    #[test]
    fn poll_opts_take_exactly_one_well_formed_source() {
        let o = PollOpts::parse(&args(&["--github", "o/r", "--tree", "/t/repo"]), false).unwrap();
        assert!(matches!(&o.source, Source::Github(r) if r == "o/r"));
        let o = PollOpts::parse(&args(&["--anitya", "bash", "--tree", "/t/bash"]), false).unwrap();
        assert!(matches!(&o.source, Source::Anitya { distro, package } if distro == "Fedora" && package == "bash"));
        for bad in ["o", "o/r/x", "o//"] {
            assert!(PollOpts::parse(&args(&["--github", bad, "--tree", "/t/r"]), false).is_err(), "{bad}");
        }
        for submit_only in [["--closure", "c"], ["--designer-mcp", "d"]] {
            let mut a = args(&["--github", "o/r", "--tree", "/t/r"]);
            a.extend(args(&submit_only));
            assert!(matches!(PollOpts::parse(&a, false), Err(Failure::Usage(_))), "{submit_only:?}");
        }
        let a = args(&["--github", "o/r", "--tree", "/t/r", "--closure", "c", "--designer-mcp", "d"]);
        assert!(PollOpts::parse(&a, true).is_ok());
    }

    #[test]
    fn state_is_keyed_by_the_tree_dir_name() {
        let o = PollOpts::parse(&args(&["--github", "o/r", "--tree", "/t/repo"]), false).unwrap();
        assert_eq!(tree_name(&o).unwrap(), "repo");
        let o = PollOpts::parse(&args(&["--github", "o/r", "--tree", "/"]), false).unwrap();
        assert!(matches!(tree_name(&o), Err(Failure::Usage(_))));
    }

    #[test]
    fn poll_and_submit_surface_an_unreadable_state_file() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("repo.toml"), "= broken").unwrap();
        let tree = tmp.path().join("repo");
        let base = args(&["--github", "o/r", "--tree", tree.to_str().unwrap(), "--state-root", state.to_str().unwrap()]);
        let o = PollOpts::parse(&base, false).unwrap();
        assert!(matches!(poll(&o), Err(Failure::Runtime(_))));
        let mut a = base.clone();
        a.extend(args(&["--closure", "c", "--designer-mcp", "no-such-designer-mcp"]));
        let o = PollOpts::parse(&a, true).unwrap();
        assert!(matches!(submit(&o), Err(Failure::Runtime(_))));
    }

    #[test]
    fn a_partial_rust_plan_reports_its_collisions() {
        let partial = outcome_report(Outcome::Planned { observed: "v2".into(), planned: 3, submitted: 1 });
        assert_eq!(
            partial,
            "designer: rust_plan filed 1/3 crate(s) for v2\n\
             flag:     2 crate(s) collided with a version pinned by another root; surfaced, not overwritten\n\
             state:    last_seen advanced to v2\n"
        );
        let whole = outcome_report(Outcome::Planned { observed: "v2".into(), planned: 3, submitted: 3 });
        assert_eq!(whole, "designer: rust_plan filed 3/3 crate(s) for v2\nstate:    last_seen advanced to v2\n");
        assert_eq!(outcome_report(Outcome::Unchanged), "verdict:  upstream unchanged; nothing to submit\n");
    }

    #[test]
    fn bump_resolves_only_what_was_not_given_from_the_topology() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("base");
        std::fs::create_dir_all(reg.join("recipes/gnupg")).unwrap();
        let topo = tmp.path().join("dispatch.toml");
        std::fs::write(
            &topo,
            format!("[[registries]]\nname = \"base\"\nlocal_path = \"{}\"\n", reg.display()),
        )
        .unwrap();
        let t = topo.to_str().unwrap();
        let o = BumpOpts::parse(&args(&["--recipe", "gnupg", "--closure", "mine", "--dispatch-config", t])).unwrap();
        assert_eq!((o.recipe_root.clone(), o.closure.as_str()), (reg.clone(), "mine"));
        let o = BumpOpts::parse(&args(&["--recipe", "gnupg", "--recipe-root", "/r", "--dispatch-config", t])).unwrap();
        assert_eq!((o.recipe_root.clone(), o.closure.as_str()), (PathBuf::from("/r"), "base-bumps"));
        let r = BumpOpts::parse(&args(&["--recipe", "gnupg", "--recipe-root", "/r"]));
        assert!(matches!(r, Err(Failure::Usage(m)) if m.contains("--closure")));
    }

    #[test]
    fn bump_records_the_row_it_ran_with() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = bump_opts(
            tmp.path(),
            "glib",
            "https://download.gnome.org/sources/glib/3.46/glib-3.46.0.tar.xz",
            &["--to-version", "3.46.0"],
        );
        bump_cmd(&opts).unwrap();
        let db = open_db(tmp.path()).unwrap();
        assert_eq!(db.get("glib").unwrap().unwrap().backend, "index");
    }

    fn watch_once(reg: &std::path::Path, state: &std::path::Path) -> Result<(), Failure> {
        let o = WatchOpts::parse(&args(&[
            "--recipe-root", reg.to_str().unwrap(),
            "--closure", "c",
            "--designer-mcp", "no-such-designer-mcp",
            "--state-root", state.to_str().unwrap(),
            "--once",
        ]))
        .unwrap();
        watch_cmd(&o)
    }

    fn serve_listing(body: &'static str) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });
        url
    }

    #[test]
    fn watch_once_fails_on_a_failed_poll_and_on_nothing_to_poll() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("base");
        base_registry(&reg, &[("filesystem", "")]);
        let state = tmp.path().join("s1");
        assert!(matches!(watch_once(&reg, &state), Err(Failure::Runtime(_))));

        let reg = tmp.path().join("base2");
        base_registry(&reg, &[("foo", "http://127.0.0.1:1/foo-1.0.tar.gz")]);
        let ok_url = serve_listing("<a href=\"foo-1.0.tar.gz\">foo-1.0.tar.gz</a>");
        for (url, ok) in [("http://127.0.0.1:1/", false), (ok_url.as_str(), true)] {
            let state = tmp.path().join(format!("s-{ok}"));
            let s = state.to_str().unwrap();
            reconcile_cmd(&args(&["--recipe-root", reg.to_str().unwrap(), "--state-root", s])).unwrap();
            assign_cmd(&args(&[
                "--recipe", "foo", "--index", url, "--pattern", "foo-([0-9.]+)\\.tar\\.gz", "--state-root", s,
            ]))
            .unwrap();
            let r = watch_once(&reg, &state);
            assert_eq!(r.is_ok(), ok, "{url}: {r:?}");
            let row = open_db(&state).unwrap().get("foo").unwrap().unwrap();
            assert_eq!(row.outcome.as_deref(), Some(if ok { "already-current" } else { "error" }));
        }
    }

    #[test]
    fn reconcile_reinfers_only_when_asked() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("base");
        base_registry(&reg, &[("rhash", "https://github.com/rhash/RHash/archive/v1.0.tar.gz")]);
        let state = tmp.path().join("s");
        let a = args(&["--recipe-root", reg.to_str().unwrap(), "--state-root", state.to_str().unwrap()]);
        reconcile_cmd(&a).unwrap();
        open_db(&state).unwrap().set_backend_auto("rhash", "github", Some("old/RHash"), None).unwrap();
        reconcile_cmd(&a).unwrap();
        let param = || open_db(&state).unwrap().get("rhash").unwrap().unwrap().backend_param;
        assert_eq!(param().as_deref(), Some("old/RHash"));
        let mut b = a.clone();
        b.push("--reinfer".into());
        reconcile_cmd(&b).unwrap();
        assert_eq!(param().as_deref(), Some("rhash/RHash"));
    }

    #[test]
    fn import_opens_the_state_db() {
        let tmp = tempfile::tempdir().unwrap();
        import_cmd(&args(&["--state-root", tmp.path().to_str().unwrap()])).unwrap();
        assert!(tmp.path().join("upstreams.db").is_file());
    }

    #[test]
    fn import_curation_rejects_an_unknown_flag_as_usage() {
        let r = import_curation_cmd(&args(&["--bogus"]));
        assert!(matches!(r, Err(Failure::Usage(m)) if m.contains("--bogus")));
    }

    #[test]
    fn stale_takes_an_optional_day_count() {
        assert_eq!(stale_days_arg(&args(&["--state", "watched"])), None);
        assert_eq!(stale_days_arg(&args(&["--stale"])), Some(STALE_DAYS));
        assert_eq!(stale_days_arg(&args(&["--stale", "7"])), Some(7));
        assert_eq!(stale_days_arg(&args(&["--state", "watched", "--stale", "7"])), Some(7));
        assert_eq!(stale_days_arg(&args(&["--stale", "--state", "watched"])), Some(STALE_DAYS));
    }

    fn listed(name: &str, state: WatchState, last_success: Option<u64>) -> UpstreamRow {
        let mut r = UpstreamRow::discovered(name, format!("/r/{name}"), state, "github", None, None, "t");
        r.last_success = last_success;
        r
    }

    #[test]
    fn list_orders_rows_wanting_a_decision_first() {
        let mut gnupg = listed("gnupg", WatchState::Watched, None);
        gnupg.backend = "anitya".into();
        gnupg.backend_param = Some("gnupg2".into());
        gnupg.backend_extra = Some("Fedora".into());
        gnupg.available = Some("2.5.1".into());
        let mut rhash = listed("rhash", WatchState::Disabled, None);
        rhash.backend_param = Some("rhash/RHash".into());
        rhash.disable_reason = Some("paused".into());
        let fs = listed("filesystem", WatchState::Unwatchable, None);
        let rows = vec![gnupg, rhash, fs];
        let lines = list_lines(rows.clone(), None, None, 0);
        assert_eq!(
            lines,
            vec![
                format!("{:<24} {:<12} github", "filesystem", "unwatchable"),
                format!("{:<24} {:<12} github rhash/RHash  (paused)", "rhash", "disabled"),
                format!("{:<24} {:<12} anitya gnupg2 (Fedora)  behind: 2.5.1", "gnupg", "watched"),
            ]
        );
        assert_eq!(list_lines(rows, Some("disabled"), None, 0).len(), 1);
    }

    #[test]
    fn list_stale_shows_watched_rows_past_the_window_worst_first() {
        let day = 86_400;
        let now = 100 * day;
        let rows = vec![
            listed("fresh", WatchState::Watched, Some(now - day)),
            listed("edge", WatchState::Watched, Some(now - 7 * day)),
            listed("old", WatchState::Watched, Some(now - 8 * day)),
            listed("never", WatchState::Watched, None),
            listed("off", WatchState::Disabled, None),
        ];
        let lines = list_lines(rows, None, Some(7), now);
        let names: Vec<&str> = lines.iter().map(|l| l.split_whitespace().next().unwrap()).collect();
        assert_eq!(names, ["never", "old"]);
        assert_eq!(lines[1], format!("{:<24} last-ok {:<6} github  -", "old", "1w"));
    }

    #[test]
    fn an_empty_list_is_an_error_but_an_empty_stale_view_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        let s = tmp.path().to_str().unwrap();
        assert!(matches!(list_cmd(&args(&["--state-root", s])), Err(Failure::Runtime(_))));
        assert!(list_cmd(&args(&["--stale", "--state-root", s])).is_ok());
    }

    #[test]
    fn check_on_an_unknown_recipe_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let r = check_cmd(&args(&["--recipe", "ghost", "--state-root", tmp.path().to_str().unwrap()]));
        assert!(matches!(r, Err(Failure::Runtime(m)) if m.contains("ghost")));
    }

    #[test]
    fn check_lists_at_most_fifteen_versions() {
        let e = entry_with_track("return true");
        let mut seen: Vec<String> = (1..=15).map(|n| format!("1.{n}")).collect();
        let lines = observed_report(&e, &seen, std::path::Path::new("/nonexistent"));
        assert!(lines.contains(&"  1.15".to_string()), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("more")), "{lines:?}");
        seen.push("1.16".into());
        let lines = observed_report(&e, &seen, std::path::Path::new("/nonexistent"));
        assert!(!lines.contains(&"  1.16".to_string()), "{lines:?}");
        assert!(lines.contains(&"  ... 1 more".to_string()), "{lines:?}");
    }

    #[test]
    fn check_says_when_the_track_rejects_the_overall_newest() {
        let seen = args(&["1.0.0", "2.0.0"]);
        let hint = |track: &str| {
            observed_report(&entry_with_track(track), &seen, std::path::Path::new("/nonexistent"))
                .iter()
                .any(|l| l == "  (the backend's overall newest is 2.0.0, which the track rejects)")
        };
        assert!(hint("return v.major == 1"));
        assert!(!hint("return true"));
    }

    #[test]
    fn assign_takes_any_one_backend_and_a_lone_transform() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("base");
        base_registry(&reg, &[("foo", "https://example.org/foo-1.0.tar.gz")]);
        let s = tmp.path().join("s");
        let s = s.to_str().unwrap();
        reconcile_cmd(&args(&["--recipe-root", reg.to_str().unwrap(), "--state-root", s])).unwrap();
        let row = || open_db(std::path::Path::new(s)).unwrap().get("foo").unwrap().unwrap();
        assign_cmd(&args(&["--recipe", "foo", "--anitya", "foo2", "--unpack", "return v.raw", "--state-root", s])).unwrap();
        let r = row();
        assert_eq!((r.backend.as_str(), r.backend_param.as_deref()), ("anitya", Some("foo2")));
        assert_eq!(r.backend_extra.as_deref(), Some("Fedora"));
        assert_eq!((r.pack.as_deref(), r.unpack.as_deref()), (None, Some("return v.raw")));
        assign_cmd(&args(&["--recipe", "foo", "--index", "https://example.org/", "--state-root", s])).unwrap();
        let r = row();
        assert_eq!((r.backend.as_str(), r.backend_param.as_deref()), ("index", Some("https://example.org/")));
    }
}
