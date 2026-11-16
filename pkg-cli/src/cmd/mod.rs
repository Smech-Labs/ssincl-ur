use std::path::PathBuf;
use std::process::ExitCode;

use crate::cli::{
    BundleAction, Cli, Command, ComposeBackend, ListSetsArgs, OfflineCmd, ProvenanceCmd, RepoCmd,
    SetCmd,
};

pub mod autoremove;
mod build;
mod bundle;
mod check_update;
pub mod complete;
mod completion;
mod compose;
pub mod history;
mod info;
pub mod install;
mod keygen;
mod license;
mod list;
mod offline;
pub mod pin;
mod provenance;
mod query;
pub mod remove;
mod repair;
pub mod rollback;
mod repo;
pub mod sbom;
mod search;
mod set;
mod sign;
mod stage_update;
mod triggers;
mod upgrade;
pub mod upgrade_to;
mod verify;
mod verify_sig;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("manifest at {path}: {source}")]
    Manifest {
        path: PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("resolve: {0}")]
    Resolve(String),
    #[error("install: {0}")]
    Install(String),
    #[error("state: {0}")]
    State(String),
    #[error("permission denied: {}{}", path.display(), denied_detail(source))]
    Denied {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0} needs root")]
    NeedsRoot(String),
    #[error("verify: {0}")]
    Verify(String),
    #[error("repair: {0}")]
    Repair(String),
    #[error("compose: {0}")]
    Compose(String),
    #[error("bundle: {0}")]
    Bundle(String),
    #[error("offline: {0}")]
    Offline(String),
    #[error("sign: {0}")]
    Sign(String),
    #[error("provenance: {0}")]
    Provenance(String),
    #[error("build: {0}")]
    Build(String),
    #[error("set: {0}")]
    Set(String),
    #[error("license: {0}")]
    License(String),
    #[error("sbom: {0}")]
    Sbom(String),
    #[error("repo: {0}")]
    Repo(String),
    #[error("triggers: {0}")]
    Trigger(String),
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    #[error("confirmation: {0}")]
    Confirm(String),
    #[error("aborted at user request")]
    Aborted,
    #[error(
        "no current-version pointer for {name}/{subpkg}: {count} versions coexist on disk \
         ({versions}) and this repo has no metadata/targets.json naming a current one; \
         pass {name}=<version> to pick one, or publish/sign the repo so it names a current version"
    )]
    AmbiguousCurrent {
        name: String,
        subpkg: String,
        count: usize,
        versions: String,
    },
}

impl From<pkg_state::Error> for Error {
    fn from(e: pkg_state::Error) -> Self {
        match e {
            pkg_state::Error::Io { path, source } | pkg_state::Error::Lock { path, source }
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Error::Denied { path, source }
            }
            e => Error::State(e.to_string()),
        }
    }
}

impl From<pkg_install::Error> for Error {
    fn from(e: pkg_install::Error) -> Self {
        match e {
            pkg_install::Error::State { source, .. } => source.into(),
            e => Error::Install(e.to_string()),
        }
    }
}

impl Error {
    /// A permission failure, wherever it came from: running as root may be the fix.
    pub fn is_denied(&self) -> bool {
        match self {
            Error::Denied { .. } | Error::NeedsRoot(_) => true,
            Error::Io { source, .. } => source.kind() == std::io::ErrorKind::PermissionDenied,
            _ => false,
        }
    }
}

// Plain EACCES says nothing the "permission denied" prefix did not; a
// constructed error (a lock file owned by someone else) does.
fn denied_detail(source: &std::io::Error) -> String {
    match source.raw_os_error() {
        Some(_) => String::new(),
        None => format!(": {source}"),
    }
}

/// Clone so a command can derive a variant of its own invocation context --
/// `compose --composition` replaces `configured` with the repos the descriptor
/// names, leaving the caller's Ctx untouched. Every field is owned data;
/// cloning one is cheap relative to anything a command then does with it.
#[derive(Clone)]
pub struct Ctx {
    pub state_root: PathBuf,
    pub repo_dir: PathBuf,
    pub payload_dir: PathBuf,
    pub repo_url: Vec<String>,
    pub tuf_root: Vec<PathBuf>,
    /// Where the drop-ins in `configured` came from. `pkg repo` writes here;
    /// everything else only reads what was already loaded.
    pub repos_dir: PathBuf,
    /// `/etc/pkg/pins.d`: local pins above the whole chain.
    pub pins_dir: PathBuf,
    /// Configured repos in precedence order, highest first. Empty when
    /// --repo-url was given (explicit flags override the config) or when no
    /// repos.d exists.
    pub configured: Vec<crate::common::repos::RepoConfig>,
    /// `[install] include_subpkgs` from `--config` (`/etc/pkg.toml`): subpkg
    /// selectors added to every bare-name install expansion.
    pub include_subpkgs: Vec<String>,
    /// Top-level `confirm` level from `--config` (`/etc/pkg.toml`): how much
    /// confirmation system-modifying operations need.
    pub confirm: crate::common::confirm::Level,
    /// `[license]` from `--config` (`/etc/pkg.toml`): which licenses this
    /// machine accepts. Empty by default, and an empty policy permits
    /// everything.
    pub license: crate::common::config::LicenseConfig,
    /// `[history]` from `--config`: what pruning keeps after a transaction.
    pub history: pkg_state::Retention,
    /// `--yes`: skip the confirmation prompt for this invocation.
    pub assume_yes: bool,
    /// `--collapse`: how far a human listing folds a package's subpackages.
    /// `None` leaves each command on its own default -- `roots` for `pkg
    /// list`, `main` for every other listing.
    pub collapse: Option<crate::cli::Collapse>,
    pub json: bool,
}

impl Ctx {
    /// Only what a completion reads: where state and repos live. A config that
    /// does not load is no repos rather than an error on a tab press.
    pub(crate) fn for_completion(cli: Cli) -> Self {
        let configured = if cli.repo_url.is_empty() {
            crate::common::repos::load_dir(&cli.repos_dir)
                .ok()
                .and_then(|r| crate::common::repos::order(r).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Ctx {
            state_root: cli.state_root,
            payload_dir: cli.repo.clone(),
            repo_dir: cli.repo,
            repo_url: cli.repo_url,
            tuf_root: cli.tuf_root,
            repos_dir: cli.repos_dir,
            pins_dir: cli.pins_dir,
            configured,
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            history: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }
}

#[cfg(test)]
impl Ctx {
    /// State, repo and payload all at `root`, nothing configured; tests
    /// override the fields they care about.
    pub(crate) fn for_test(root: &std::path::Path) -> Self {
        Ctx {
            state_root: root.to_path_buf(),
            repo_dir: root.to_path_buf(),
            payload_dir: root.to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: PathBuf::new(),
            pins_dir: PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            history: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        }
    }
}

pub fn dispatch(cli: Cli) -> Result<ExitCode, Error> {
    crate::common::verbose::set_level(cli.verbose);
    // Only `pkg list` answers `sets` and `roots`; refuse them before any
    // other command has built an index or printed a line.
    if !matches!(cli.command, Command::List(_)) {
        crate::common::collapse::package_level(cli.collapse)?;
    }
    // --json output must stay byte-exact, and a `\r` line on stderr is still
    // something a caller capturing both streams would have to filter.
    crate::common::progress::configure(
        !cli.no_progress && !cli.json,
        cli.collapse.unwrap_or(crate::cli::Collapse::Main),
    );
    let payload_dir = cli.payload_dir.unwrap_or_else(|| cli.repo.clone());
    // Explicit flags win outright: a caller naming repos on the command line
    // is deliberately bypassing whatever the machine is configured with.
    let configured = if cli.repo_url.is_empty() {
        let loaded = crate::common::repos::load_dir(&cli.repos_dir)
            .map_err(|e| Error::InvalidArg(e.to_string()))?;
        crate::common::repos::order(loaded).map_err(|e| Error::InvalidArg(e.to_string()))?
    } else {
        Vec::new()
    };
    let config = crate::common::config::load(&cli.config).map_err(Error::InvalidArg)?;
    // Published once rather than threaded through: the readers that build TUF
    // clients sit several frames down, a process is one command, and one
    // command is one state root.
    crate::common::trust_state::set_root(&cli.state_root);
    // The same reasoning for the proxy: every HTTP client is built below here.
    pkg_fetch_blob::configure_proxy(pkg_fetch_blob::ProxyConfig {
        proxy: config.network.proxy,
        no_proxy: config.network.no_proxy,
        origin: "[network]".to_string(),
    })
    .map_err(|e| Error::InvalidArg(format!("{}: {e}", cli.config.display())))?;
    let ctx = Ctx {
        state_root: cli.state_root,
        repo_dir: cli.repo,
        payload_dir,
        repo_url: cli.repo_url,
        tuf_root: cli.tuf_root,
        repos_dir: cli.repos_dir,
        pins_dir: cli.pins_dir,
        configured,
        include_subpkgs: config.install.include_subpkgs,
        confirm: config.confirm,
        license: config.license,
        history: config.history.retention(),
        assume_yes: cli.yes,
        collapse: cli.collapse,
        json: cli.json,
    };
    if walks_metadata(&cli.command) && !ctx.json {
        crate::common::progress::startup(startup_line(&ctx));
    }
    // Most commands answer "did it work?", which is the two-value question
    // ExitCode::SUCCESS/FAILURE already covers. `check-update` answers a
    // three-value one -- no updates / updates / could not tell -- so it owns
    // its exit code rather than having one inferred from Ok vs Err.
    let outcome = match cli.command {
        Command::CheckUpdate(a) => check_update::run(&ctx, a),
        // Same reason as check-update: `--check` answers a two-value question
        // that is not "did the command work", so it owns its exit code rather
        // than having one inferred from Ok vs Err.
        Command::License(a) => license::run(&ctx, a),
        other => dispatch_unit(other, &ctx).map(|()| ExitCode::SUCCESS),
    };
    // Raise this machine's rollback floor by whatever the command verified.
    // After the command, including a failed one: a set that was verified was
    // verified, and the reason the command failed is usually not the repo.
    crate::common::record_trusted_versions();
    // Here rather than beside the target sweep: that one runs only when a
    // command builds an index, and the metadata cache is written by commands
    // that never build one.
    if let Some((n, bytes)) = crate::common::cache::prune_metadata_if_due(
        &crate::common::cache::metadata_dir(),
    ) {
        crate::common::verbose::log(
            1,
            format!(
                "metadata cache: pruned {n} expired entry(s), {}",
                crate::common::units::bytes(bytes)
            ),
        );
    }
    // Whatever happened, the terminal goes back to the operator with no
    // half-drawn line on it.
    crate::common::progress::clear();
    outcome
}

/// `pkg-0.0.84 starting, fetching Common, Base`, which the spinner dots.
fn startup_line(ctx: &Ctx) -> String {
    if ctx.repo_url.is_empty() && ctx.configured.is_empty() {
        let dir = ctx.repo_dir.display().to_string();
        return startup_text(version_stamp::VERSION, "reading", &[dir]);
    }
    startup_text(version_stamp::VERSION, "fetching", &crate::common::repo_labels(ctx))
}

/// Held under 80 columns with its dots, dropping whole names for a `+N`: a
/// repaint that wraps cannot `\r` back over the row it wrapped from.
fn startup_text(version: &str, verb: &str, names: &[String]) -> String {
    const MAX: usize = 76;
    let head = format!("pkg-{version} starting, {verb} ");
    let mut line = head.clone();
    for (i, name) in names.iter().enumerate() {
        let sep = if i == 0 { "" } else { ", " };
        let rest = names.len() - i - 1;
        let more = if rest == 0 { String::new() } else { format!(", +{rest}") };
        if line.len() + sep.len() + name.len() + more.len() > MAX && line != head {
            line.push_str(&format!(", +{}", names.len() - i));
            break;
        }
        line.push_str(sep);
        line.push_str(name);
    }
    line.chars().take(MAX).collect()
}

fn dispatch_unit(command: Command, ctx: &Ctx) -> Result<(), Error> {
    match command {
        // Handled by `dispatch`, which owns the exit code.
        Command::CheckUpdate(_) => unreachable!("check-update is dispatched with its exit code"),
        Command::License(_) => unreachable!("license is dispatched with its exit code"),
        Command::Install(a) => install::run(ctx, a),
        Command::Remove(a) => remove::run(ctx, a),
        Command::Autoremove(a) => autoremove::run(ctx, a),
        Command::Upgrade(a) => upgrade::run(ctx, a),
        Command::StageUpdate(a) => stage_update::run(ctx, a),
        Command::Search(a) => search::run(ctx, a),
        Command::List(a) => list::run(ctx, a),
        Command::ListSets(a) => set::list(ctx, a),
        Command::Query(a) => query::run(ctx, a),
        Command::Verify(a) => verify::run(ctx, a),
        Command::Repair(a) => repair::run(ctx, a),
        Command::Info(a) => info::run(ctx, a),
        Command::Sbom(a) => sbom::run(ctx, a),
        // uid-0 semantics for every backend (chown 0:0, setuid bits survive);
        // here because unshare(CLONE_NEWUSER) refuses a multi-threaded process.
        Command::Compose(mut a) => {
            match crate::common::userns::enter()? {
                crate::common::userns::Entered::NewNamespace => {
                    crate::common::verbose::log(1, "entered a user namespace as uid 0");
                }
                crate::common::userns::Entered::RootOnly(why) => {
                    eprintln!(
                        "pkg: warning: composing with uid 0 alone mapped ({why}); a set-id \
                         file owned by any other id, such as setgid-tty wall, loses its bit"
                    );
                }
                // Real root is what a device install runs as, and it mounts
                // the target while writing it. Not fatal: every mount is also
                // undone on drop, and only a killed process would leave one.
                crate::common::userns::Entered::AlreadyRoot => {
                    if let Err(e) = crate::common::userns::private_mounts() {
                        eprintln!(
                            "pkg: warning: {e}; mounts made while composing are visible system-wide"
                        );
                    }
                }
            }
            match a.backend.take() {
                None => compose::from_composition(ctx, a),
                Some(ComposeBackend::Root(r)) => compose::root(ctx, r),
                Some(ComposeBackend::Slice(s)) => compose::slice(ctx, s),
                Some(ComposeBackend::Oci(o)) => compose::oci(ctx, o),
                Some(ComposeBackend::Image(i)) => compose::image(ctx, i),
                Some(ComposeBackend::Squashfs(q)) => compose::squashfs(ctx, q),
            }
        }
        Command::Bundle(a) => match a.action {
            BundleAction::Create(c) => bundle::create(ctx, c),
            BundleAction::Install(i) => bundle::install(ctx, i),
        },
        Command::Offline(a) => match a.cmd {
            OfflineCmd::ExportPins(e) => offline::export_pins(ctx, e),
            OfflineCmd::BundleCreate(c) => offline::bundle_create(ctx, c),
            OfflineCmd::Upgrade(u) => offline::upgrade(ctx, u),
        },
        Command::Sign(a) => sign::run(ctx, a),
        Command::VerifySig(a) => verify_sig::run(ctx, a),
        Command::Keygen(a) => keygen::run(ctx, a),
        Command::Build(a) => build::run(ctx, a),
        Command::Set(a) => match a.cmd {
            // `pkg set list` is the older spelling of `pkg list-sets --all`.
            SetCmd::List => set::list(ctx, ListSetsArgs { all: true }),
            SetCmd::Show(s) => set::show(ctx, s),
        },
        Command::Repo(a) => match a.cmd {
            RepoCmd::List(l) => repo::list(ctx, l),
            RepoCmd::Add(r) => repo::add(ctx, r),
            RepoCmd::Remove(r) => repo::remove(ctx, r),
            RepoCmd::Enable(t) => repo::enable(ctx, t),
            RepoCmd::Disable(t) => repo::disable(ctx, t),
        },
        Command::Provenance(a) => match a.cmd {
            ProvenanceCmd::Verify(v) => provenance::verify(ctx, v),
            ProvenanceCmd::Rebuild(r) => provenance::rebuild(ctx, r),
            ProvenanceCmd::DownloadSources(d) => provenance::download_sources(ctx, d),
        },
        Command::Pin(a) => pin::pin(ctx, a),
        Command::Rollback(a) => rollback::run(ctx, a),
        Command::Unpin(a) => pin::unpin(ctx, a),
        Command::History(a) => match a.cmd {
            None => history::list(ctx, a.package.as_deref(), a.limit),
            Some(crate::cli::HistoryCmd::Info(i)) => history::info(ctx, i.seq),
            Some(crate::cli::HistoryCmd::Export(e)) => history::export(ctx, e),
        },
        Command::Triggers(a) => match a.cmd {
            crate::cli::TriggersCmd::Run(r) => triggers::run(ctx, r),
            crate::cli::TriggersCmd::List => triggers::list(ctx),
        },
        Command::Completion(a) => completion::run(ctx, a),
    }
}


/// The commands that open with a walk of the repo metadata, which get the
/// startup line and its spinner thread. Never compose or build: their user
/// namespace needs a single-threaded process.
fn walks_metadata(command: &Command) -> bool {
    matches!(
        command,
        Command::Install(_)
            | Command::Remove(_)
            | Command::Autoremove(_)
            | Command::Upgrade(_)
            | Command::CheckUpdate(_)
            | Command::StageUpdate(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T5 (review 2026-10-27): the startup spinner is a thread, so a command
    /// that enters a user namespace must never get it. Only a terminal shows
    /// the spinner, and no test has one, so the match itself is pinned.
    #[test]
    fn only_metadata_walks_get_the_startup_line() {
        use clap::Parser;
        let walks = |args: &[&str]| {
            let cli = crate::cli::Cli::try_parse_from([&["pkg"], args].concat()).unwrap();
            walks_metadata(&cli.command)
        };
        assert!(walks(&["install", "foo"]));
        assert!(walks(&["upgrade"]));
        assert!(!walks(&["compose", "--composition", "c.toml"]));
        assert!(!walks(&["build", "recipe", "--out", "repo"]));
        assert!(!walks(&["query", "foo"]));
    }

    #[test]
    fn the_startup_line_names_the_version_and_the_repos() {
        let mut ctx = Ctx::for_test(std::path::Path::new("/r"));
        let version = version_stamp::VERSION;
        assert_eq!(startup_line(&ctx), format!("pkg-{version} starting, reading /r"));
        ctx.repo_url = vec!["http://a".into(), "http://b".into()];
        assert!(startup_line(&ctx).ends_with(" starting, fetching http://a, http://b"));
    }

    #[test]
    fn a_long_startup_line_drops_whole_names() {
        let names: Vec<String> = ["Sandcastle-Common", "Sandcastle-Base", "Sandcastle-Extra"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let line = startup_text("0.0.88-9-gebf527b5-dirty", "fetching", &names);
        assert_eq!(
            line,
            "pkg-0.0.88-9-gebf527b5-dirty starting, fetching Sandcastle-Common, +2"
        );
        let one = startup_text("0.0.84", "fetching", &["x".repeat(200)]);
        assert_eq!(one.chars().count(), 76);
    }
}
