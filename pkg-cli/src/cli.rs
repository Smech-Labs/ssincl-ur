use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "pkg",
    version = version_stamp::VERSION,
    about = "Ur Project package and composition CLI",
    propagate_version = true
)]
pub struct Cli {
    #[arg(long, global = true, help = "Emit JSON output instead of human text")]
    pub json: bool,

    #[arg(
        short = 'y',
        long = "yes",
        global = true,
        help = "Assume yes: skip the confirmation prompt for system-modifying \
                operations. The prompt is governed by the top-level `confirm` \
                setting in /etc/pkg.toml (none | dangerous | destructive | all; \
                default destructive). --yes is also how a script or --json run \
                proceeds non-interactively, since a prompt cannot be answered \
                without a terminal."
    )]
    pub yes: bool,

    #[arg(
        long,
        global = true,
        value_enum,
        value_name = "LEVEL",
        help = "How far a human listing collapses the subpackages \
                autobuilder-classify split a package into. `main` collapses \
                each package's runtime subpackages (bin, lib, data, boot, mod, \
                ...) into one row carrying the classes in brackets -- \
                `name V-R [/bin, /lib]` -- and leaves non-runtime ones (dev, \
                man, doc, lang, server, debug, debugsrc, source) on their own \
                `name/subpkg` row; `none` is one row per subpackage. `sets` \
                and `roots` collapse further, onto what the operator selected, \
                and only `pkg list` can answer them: `roots` (its default) \
                shows one row per selection root covering every row that \
                root's members and their dependency closure account for, and \
                `sets` covers only what a set literally names. Everything else \
                -- the transaction plan, a compose closure, search results, \
                the fetch progress lines -- defaults to `main`. Presentation only: JSON is always the flat \
                per-subpackage list."
    )]
    pub collapse: Option<Collapse>,

    #[arg(
        short = 'v',
        long,
        global = true,
        action = clap::ArgAction::Count,
        help = "Trace what pkg is doing, to stderr (stdout stays clean for \
                --json). Cumulative -- each level adds to the ones below it. \
                -v: outcome -- one line per phase the command ran, with its \
                duration and the counts it produced (index built, goals \
                expanded, closure resolved, applied). -vv: progress -- the \
                same phases announced as they start, plus per-repo and \
                per-package step detail. -vvv: per-item waterfall -- every \
                manifest read, goal, closure member, blob and fetch URL. \
                Deliberately voluminous. Levels past -vvv behave as -vvv. \
                Contract and per-command map: pkg-cli/VERBOSITY.md."
    )]
    pub verbose: u8,

    #[arg(
        long = "no-progress",
        global = true,
        help = "Do not draw the download progress line. Progress is drawn on \
                stderr while pkg waits on the network -- the per-manifest \
                metadata walk and each payload fetch -- and is already off \
                whenever stderr is not a terminal or --json was given, so this \
                is for the interactive run that wants silence anyway."
    )]
    pub no_progress: bool,

    #[arg(
        long,
        global = true,
        default_value = "/var/lib/pkg",
        help = "Root directory holding pkg-state (installed/, installed.staging/, index/)"
    )]
    pub state_root: PathBuf,

    #[arg(
        long,
        global = true,
        default_value = "/var/lib/pkg/repo",
        help = "Directory containing pkg-meta manifests (*.pkg-meta) for the repo index"
    )]
    pub repo: PathBuf,

    #[arg(
        long,
        global = true,
        help = "Directory holding payload blobs. \
                Canonical layout: <dir>/data/<sha[:2]>/<sha[2:4]>/<sha>. \
                Flat dev layout: <dir>/<sha>.pkg-data. \
                Defaults to --repo so a single canonical-layout root \
                works without passing both flags."
    )]
    pub payload_dir: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        default_value = crate::common::repos::DEFAULT_REPOS_DIR,
        help = "Directory of drop-in repo definitions (*.toml), one file per \
                repo, each carrying name, url, tuf_root, priority, enabled and \
                optional consumes. This is the normal way to configure repos; \
                --repo-url / --tuf-root override it entirely when given. \
                A missing directory simply means no configured repos."
    )]
    pub repos_dir: PathBuf,

    #[arg(
        long,
        global = true,
        default_value = crate::common::local_pins::DEFAULT_PINS_DIR,
        help = "Directory of local pins (*.toml): names this machine resolves \
                to an exact build, above every repo. Written by pkg pin and \
                pkg rollback. A missing directory means no local pins."
    )]
    pub pins_dir: PathBuf,

    #[arg(
        long,
        global = true,
        help = "Base URL of a remote repo. When combined with --tuf-root, \
                pkg-cli builds a TUF client that fetches + verifies signed \
                metadata from <url>/metadata/ and fetches manifests + blobs \
                under <url>/. Repeatable: pass one --repo-url + one --tuf-root \
                per repo, highest precedence first. The Nth --repo-url is \
                verified by the Nth --tuf-root. Overrides --repos-dir. \
                Takes precedence over --payload-dir for blobs; blob fetches \
                try each repo in turn."
    )]
    pub repo_url: Vec<String>,

    #[arg(
        long,
        global = true,
        help = "Path to a TUF 1.root.json file holding the operator's trust \
                anchor for the correspondingly-positioned --repo-url. Required \
                once per --repo-url used for manifest discovery. The root must \
                be obtained out-of-band (with the installer, on a USB stick, \
                baked into a release image -- not over the same URL the \
                metadata lives at)."
    )]
    pub tuf_root: Vec<PathBuf>,

    #[arg(
        long,
        global = true,
        default_value = crate::common::config::DEFAULT_CONFIG_PATH,
        help = "System client config (TOML). Top-level `confirm` (none | \
                dangerous | destructive | all; default destructive) governs the \
                confirmation prompt for system-modifying operations; `[install] \
                include_subpkgs` lists extra subpackages pulled in on every \
                install. A missing file means the defaults."
    )]
    pub config: PathBuf,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    #[command(about = "Install one or more packages", alias = "add")]
    Install(InstallArgs),
    #[command(about = "Remove one or more installed packages", aliases = ["delete", "uninstall", "erase"])]
    Remove(RemoveArgs),
    #[command(about = "Remove installed packages no selection root still reaches (orphans)")]
    Autoremove(AutoremoveArgs),
    // `update` is a hidden alias for `upgrade` -- same behaviour, no warning or
    // hint. Hidden (not visible_alias) so it stays out of --help and the
    // generated shell completions; `upgrade` remains the documented name.
    #[command(about = "Upgrade installed packages", alias = "update")]
    Upgrade(UpgradeArgs),
    #[command(
        about = "Report whether updates are available, changing nothing \
                 (exit 0 none, 100 available)",
        alias = "check-updates"
    )]
    CheckUpdate(CheckUpdateArgs),
    #[command(about = "Pre-download the payloads an upgrade would install")]
    StageUpdate(StageUpdateArgs),
    #[command(
        about = "Search the repo chain by name, capability or file, or the \
                 installed set alone with --installed",
        alias = "find"
    )]
    Search(SearchArgs),
    #[command(about = "List installed packages, or every known package with --all")]
    List(ListArgs),
    #[command(about = "List installed package sets, or every set in the chain with --all")]
    ListSets(ListSetsArgs),
    #[command(about = "Print details of an installed package", alias = "show")]
    Query(QueryArgs),
    #[command(about = "Verify the on-disk state of installed packages", alias = "check")]
    Verify(VerifyArgs),
    #[command(about = "Restore an installed package's drifted files from its payload")]
    Repair(RepairArgs),
    #[command(about = "Print details of a manifest file")]
    Info(InfoArgs),
    #[command(
        about = "Report what the installed set, or one package, is licensed \
                 under, and print the license text it ships"
    )]
    License(LicenseArgs),
    #[command(about = "Emit an SBOM for the installed set, in SPDX or CycloneDX")]
    Sbom(SbomArgs),

    #[command(about = "Compose a deployable artifact from a closure")]
    Compose(ComposeArgs),

    #[command(about = "Produce or install an offline .pkgtar bundle")]
    Bundle(BundleArgs),

    #[command(about = "Update an air-gapped system by hand-carried bundle")]
    Offline(OfflineArgs),

    #[command(about = "Sign a pkg-meta manifest")]
    Sign(SignArgs),
    #[command(about = "Verify the signature on a pkg-meta manifest")]
    VerifySig(VerifySigArgs),
    #[command(about = "Create the key pkg build signs with ($XDG_CONFIG_HOME/pkg/build.key)")]
    Keygen(KeygenArgs),
    #[command(about = "Build a recipe directory into a signed local repo")]
    Build(BuildArgs),

    #[command(about = "List or inspect package sets (+name) published across the repo chain")]
    Set(SetArgs),

    #[command(about = "Add, remove or list configured repos (/etc/pkg/repos.d)")]
    Repo(RepoArgs),

    #[command(about = "Buildroot-attestation provenance")]
    Provenance(ProvenanceArgs),

    #[command(about = "Run or list the system trigger ruleset (cache/preset regeneration)")]
    Triggers(TriggersArgs),

    #[command(
        about = "Show committed transactions, newest first; `info N` shows one, \
                 `export N` writes the installed set after it as a pins file"
    )]
    History(HistoryArgs),

    #[command(
        about = "Hold installed packages at the build they are at now \
                 (/etc/pkg/pins.d/local.toml); with no names, list every local pin"
    )]
    Pin(PinArgs),

    #[command(about = "Release local pins, so the chain decides those packages again")]
    Unpin(UnpinArgs),

    #[command(
        about = "Undo the newest transaction, or with --to N return to the state \
                 after transaction N; pins what moved so `pkg upgrade` keeps it"
    )]
    Rollback(RollbackArgs),

    #[command(
        about = "Print a shell completion script to stdout (e.g. pkg completion \
                 bash > /usr/share/bash-completion/completions/pkg)"
    )]
    Completion(CompletionArgs),
}

#[derive(Args, Debug)]
pub struct CompletionArgs {
    #[arg(value_enum, help = "Shell to emit a completion script for")]
    pub shell: clap_complete::Shell,
}

#[derive(Args, Debug)]
pub struct SetArgs {
    #[command(subcommand)]
    pub cmd: SetCmd,
}

#[derive(Subcommand, Debug)]
pub enum SetCmd {
    #[command(about = "List every set name published across the repo chain")]
    List,
    #[command(
        about = "Show a set's union membership, which repo contributed each member, \
                 and each member's resolved N-V-R (or unpinned)"
    )]
    Show(SetShowArgs),
}

#[derive(Args, Debug)]
pub struct SetShowArgs {
    #[arg(required = true, help = "Set reference, with or without the + sigil (e.g. +dev-tools)")]
    pub name: String,
}

#[derive(Args, Debug)]
pub struct RepoArgs {
    #[command(subcommand)]
    pub cmd: RepoCmd,
}

#[derive(Subcommand, Debug)]
pub enum RepoCmd {
    #[command(about = "List the configured repos in chain order, highest precedence first")]
    List(RepoListArgs),
    #[command(
        about = "Add a repo from its base URL: fetch and check its trust anchor, \
                 then write the drop-in and the anchor after confirmation"
    )]
    Add(RepoAddArgs),
    #[command(
        about = "Remove a configured repo, its drop-in file and its trust anchor",
        aliases = ["rm", "delete"]
    )]
    Remove(RepoRemoveArgs),
    #[command(
        about = "Re-enable a parked repo, keeping its URL, anchor and priority"
    )]
    Enable(RepoToggleArgs),
    #[command(
        about = "Park a repo without discarding its URL, anchor or priority"
    )]
    Disable(RepoToggleArgs),
}

#[derive(Args, Debug)]
pub struct RepoToggleArgs {
    #[arg(required = true, help = "Name of the configured repo to enable or disable")]
    pub name: String,

    #[arg(
        long,
        help = "Flip it even when the result is a chain no later pkg command \
                would accept -- a consumer left pointing at a parked repo, or a \
                parked repo's own edge pointing at one that is still parked."
    )]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct RepoListArgs {
    #[arg(long, help = "Include repos whose drop-in sets enabled = false")]
    pub all: bool,
    #[arg(
        long,
        help = "Also show what this machine trusts per repo: the anchor's root version and \
                sha256, the newest root version recorded here, and the repo's current root \
                walked from the anchor over the network, with its sha256 to compare against \
                the published fingerprint"
    )]
    pub trust: bool,
}

#[derive(Args, Debug)]
pub struct RepoAddArgs {
    #[arg(
        required = true,
        help = "Base URL of the repo, e.g. http://host:8082/Common. The repo \
                name defaults to the last path segment; metadata is expected \
                under <url>/metadata/."
    )]
    pub url: String,

    #[arg(
        long,
        help = "Repo name, overriding the last path segment of the URL. Must be \
                a safe filename component -- it names the drop-in and the anchor."
    )]
    pub name: Option<String>,

    #[arg(
        long,
        help = "The expected sha256 of one of the repo's roots -- the newest, or \
                any older one in its chain -- obtained through a channel \
                independent of this fetch. The newest root is what gets pinned. \
                This is the only way to actually \
                authenticate the anchor: without it, add is trust-on-first-use \
                and requires an interactive confirmation. A mismatch writes \
                nothing. Passing it is also how a script, a --json run, or CI \
                adds a repo non-interactively -- --yes does not substitute."
    )]
    pub fingerprint: Option<String>,

    #[arg(
        long,
        help = "Chain priority; higher sorts earlier among repos no consume edge \
                relates. Defaults to the highest configured priority plus 10, so \
                a repo added later sits above the ones already present."
    )]
    pub priority: Option<i64>,

    #[arg(
        long,
        help = "Repos this one sits on top of, overriding the edge the repo \
                attests in its own metadata. Repeatable. Each must already be \
                configured -- an edge to an absent repo makes every later pkg \
                command fail with a dangling-consume error."
    )]
    pub consumes: Vec<String>,

    #[arg(long, help = "Write the drop-in with enabled = false, so it is parked, not active")]
    pub disabled: bool,

    #[arg(
        long,
        help = "Add this repo even though it belongs to a different product \
                line than the repos already configured. Mixing two streams \
                resolves packages across product lines that were never built \
                or tested together; the one time it is legitimate is the \
                window while migrating from one to the other."
    )]
    pub allow_mixed_stream: bool,

    #[arg(
        long,
        help = "Run every check and print what would be written, including the \
                anchor's sha256, without writing anything. This is how to get \
                the fingerprint to compare out-of-band."
    )]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
pub struct RepoRemoveArgs {
    #[arg(required = true, help = "Name of the configured repo to remove")]
    pub name: String,

    #[arg(
        long,
        help = "Leave the trust anchor file on disk. By default the anchor is \
                removed too, unless another configured repo points at it."
    )]
    pub keep_anchor: bool,

    #[arg(
        long,
        help = "Remove even when other configured repos consume this one. Their \
                edges become dangling, which refuses every later pkg command \
                until they are fixed."
    )]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct ProvenanceArgs {
    #[command(subcommand)]
    pub cmd: ProvenanceCmd,
}

#[derive(Subcommand, Debug)]
pub enum ProvenanceCmd {
    #[command(
        about = "Verify a published package's provenance record: signature + \
                 output binding, and that every pinned input is present and \
                 hash-intact in the repo (reproduction-completeness). Also \
                 lists each upstream source and its pin-time signature \
                 attestation (which key verified it, when signed)."
    )]
    Verify(ProvVerifyArgs),

    #[command(
        about = "Reproduce a published package offline from its provenance \
                 record: materialize the pinned input sysroot content-addressed, \
                 re-run the recipe build in the sandbox, and compare the rebuilt \
                 payload hashes against the record's signed [[output]]."
    )]
    Rebuild(ProvRebuildArgs),

    #[command(
        about = "Download the upstream source archives a published package was \
                 built from, resolved via its signed provenance record and \
                 fetched from the repo's sources/ store (sha-verified)."
    )]
    DownloadSources(ProvDownloadSourcesArgs),
}

/// Help shared by the provenance verbs' common flags.
const PROV_TRUST_KEY_HELP: &str = "A key a pkg-meta given by PATH may be signed with, beyond the keys \
    installed packages are signed with. Repeatable. The record must be signed by the same key as \
    the pkg-meta it attests.";
const PROV_INPUT_BASE_HELP: &str = "Where to fetch pinned inputs from a repo no configured drop-in \
    names, such as the Buildroot-N.R floor a Base package was built on: <URL>/<repo name>/... . \
    Every input is hash-checked against the signed record, so this names a location, not a trust \
    root. Default: beside the repo serving the target.";
const PROV_CACHE_SIZE_HELP: &str = "What the fetch cache ($XDG_CACHE_HOME/pkg/provenance) may \
    hold after the command, least recently used trimmed first. Bytes or K/M/G/T; \
    0 keeps nothing";

const PROV_EXTRA_REPO_HELP: &str = "A repo drop-in (the repos.d format) to add to the configured \
    repos for this command only, below every configured repo. Repeatable. Its enabled key is \
    ignored. Lets a record's inputs resolve to a repo this machine does not configure, such as a \
    Buildroot-N.R floor or another distribution's repos.";

#[derive(Args, Debug)]
pub struct ProvVerifyArgs {
    #[arg(
        required = true,
        help = "A package NAME (its installed build, else the build the \
                configured repos publish; its pkg-meta is read from --repo or \
                fetched) or a PATH to a published pkg-meta. Either way the \
                sibling provenance.toml stub points at the signed record; input \
                repos resolve as siblings of --repo."
    )]
    pub target: String,

    #[arg(
        long = "trust-key",
        help = PROV_TRUST_KEY_HELP
    )]
    pub trust_key: Vec<String>,

    #[arg(
        long = "input-base",
        value_name = "URL",
        help = PROV_INPUT_BASE_HELP
    )]
    pub input_base: Option<String>,

    #[arg(
        long = "with-extra-repo",
        value_name = "FILE",
        help = PROV_EXTRA_REPO_HELP
    )]
    pub with_extra_repo: Vec<PathBuf>,

    #[arg(
        long = "cache-size",
        value_name = "SIZE",
        default_value = "10G",
        value_parser = crate::common::units::parse_size,
        help = PROV_CACHE_SIZE_HELP
    )]
    pub cache_size: u64,
}

#[derive(Args, Debug)]
pub struct ProvDownloadSourcesArgs {
    #[arg(
        required = true,
        help = "A package NAME (its installed build, else the build the \
                configured repos publish) or a PATH to a published pkg-meta; \
                the sibling provenance.toml stub points at the signed record \
                naming the source archives."
    )]
    pub target: String,

    #[arg(
        long = "trust-key",
        help = PROV_TRUST_KEY_HELP
    )]
    pub trust_key: Vec<String>,

    #[arg(
        long,
        required = true,
        help = "Directory to write the source archives into (created if absent). \
                Each archive is written under its recipe source name, or its \
                sha256 on a name collision."
    )]
    pub out: PathBuf,

    #[arg(
        long = "with-extra-repo",
        value_name = "FILE",
        help = PROV_EXTRA_REPO_HELP
    )]
    pub with_extra_repo: Vec<PathBuf>,

    #[arg(
        long = "cache-size",
        value_name = "SIZE",
        default_value = "10G",
        value_parser = crate::common::units::parse_size,
        help = PROV_CACHE_SIZE_HELP
    )]
    pub cache_size: u64,
}

#[derive(Args, Debug)]
pub struct ProvRebuildArgs {
    #[arg(
        required = true,
        help = "A package NAME (its installed build is rebuilt, else the build \
                the configured repos publish; its pkg-meta is read from --repo \
                or fetched) or a PATH to a published pkg-meta. Either way the \
                sibling provenance.toml stub points at the signed record; input \
                repos resolve as siblings of --repo."
    )]
    pub target: String,

    #[arg(
        long = "trust-key",
        help = PROV_TRUST_KEY_HELP
    )]
    pub trust_key: Vec<String>,

    #[arg(
        long = "input-base",
        value_name = "URL",
        help = PROV_INPUT_BASE_HELP
    )]
    pub input_base: Option<String>,

    #[arg(
        long = "with-extra-repo",
        value_name = "FILE",
        help = PROV_EXTRA_REPO_HELP
    )]
    pub with_extra_repo: Vec<PathBuf>,

    #[arg(
        long,
        help = "Recipe tree (dir holding recipe.toml + sidecars) whose n-v-r \
                matches the record's [recipe]. Optional for a schema-5 record, \
                which pins the recipe by content address -- the bundle is read \
                from the repo's recipes/ store and this flag overrides it. \
                Required for older (schema 1-4) records that carry no bundle."
    )]
    pub recipe: Option<PathBuf>,

    #[arg(
        long,
        help = "Scratch dir for the materialized sysroot, source cache, and \
                build tree. Defaults to a disk-backed per-user dir under \
                $XDG_CACHE_HOME/pkg/rebuild (else ~/.cache/pkg/rebuild), removed \
                on exit -- never /tmp, which is often a small tmpfs a full \
                sysroot would overflow. Point it at a large mount for big builds; \
                a directory named here must be new, empty, or one pkg made."
    )]
    pub work: Option<PathBuf>,

    #[arg(
        long,
        help = "Keep the scratch dir (sysroot + build tree) after the run for \
                inspection instead of removing it."
    )]
    pub keep: bool,

    #[arg(
        long,
        value_name = "DIR",
        help = "Fallback operator SPDX reference-text corpus for schema-1 \
                records that predate license-ref pinning. Schema-2 records \
                carry their used [[license_ref]] texts and assemble the corpus \
                from the repo automatically, ignoring this flag."
    )]
    pub license_corpus: Option<PathBuf>,

    #[arg(
        long = "cache-size",
        value_name = "SIZE",
        default_value = "10G",
        value_parser = crate::common::units::parse_size,
        help = PROV_CACHE_SIZE_HELP
    )]
    pub cache_size: u64,
}

#[derive(Args, Debug)]
pub struct TriggersArgs {
    #[command(subcommand)]
    pub cmd: TriggersCmd,
}

#[derive(Subcommand, Debug)]
pub enum TriggersCmd {
    #[command(
        about = "Run trigger rules now against the live system. With no \
                 --changed, runs the whole ruleset (regenerate every cache, \
                 apply systemd presets, ...). Use -v/-vv/-vvv to see each rule, \
                 its command, and its output."
    )]
    Run(TriggersRunArgs),
    #[command(about = "List the trigger ruleset (rule name, watch globs, command)")]
    List,
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
pub struct HistoryArgs {
    #[command(subcommand)]
    pub cmd: Option<HistoryCmd>,
    #[arg(
        long,
        value_name = "NAME",
        help = "Only transactions that installed, replaced or removed a \
                subpackage of NAME, or added or dropped it as a root"
    )]
    pub package: Option<String>,
    #[arg(short = 'n', long = "limit", value_name = "N", help = "At most N transactions")]
    pub limit: Option<usize>,
}

#[derive(Subcommand, Debug)]
pub enum HistoryCmd {
    #[command(about = "Show one transaction: every change with both digests, roots, pins")]
    Info(HistorySeqArgs),
    #[command(
        about = "Write the installed set right after transaction N as a pins file, \
                 for `pkg upgrade --to` or `pkg offline bundle-create`"
    )]
    Export(HistoryExportArgs),
}

#[derive(Args, Debug)]
pub struct RollbackArgs {
    #[arg(
        long,
        value_name = "N",
        help = "Return to the state right after transaction N, as `pkg history` \
                lists it. Without it, undo the newest transaction."
    )]
    pub to: Option<u64>,
    #[arg(
        long,
        help = "Pin nothing: the next `pkg upgrade` moves the rolled-back \
                packages forward again. For trying whether an older build helps."
    )]
    pub transient: bool,
    #[arg(long, help = "Compute and print the plan only; change nothing")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "Proceed past removal blockers (a running process maps an \
                outgoing file, a module is loaded). Never past a pin."
    )]
    pub force: bool,
    #[command(flatten)]
    pub trust: RunTrustArgs,
    /// Set by the in-process undo of a pkg that does not run: the restored
    /// pkg is not checked again, so a broken one cannot loop.
    #[arg(skip)]
    pub no_verify: bool,
    /// Pin only these names (the undo pins pkg alone), not every name moved.
    #[arg(skip)]
    pub pin_only: Option<Vec<String>>,
}

/// Keys a manifest may be signed with for this one run, beyond those its
/// repo's root chain enrolls from the pinned anchor on.
#[derive(Args, Debug, Clone, Default)]
pub struct RunTrustArgs {
    #[arg(
        long,
        value_name = "HEX",
        help = "Hex-encoded Ed25519 public key a manifest may be signed with, \
                for this run only. Repeatable. For a build signed by a key \
                retired before this system's anchor, as a rollback past a key \
                rotation reaches; copy it from the project's published key \
                list, never from the repo. Nothing is written."
    )]
    pub trust_key: Vec<String>,
    #[arg(long, value_name = "PATH", help = "File of trust keys, one per line, for this run only. Repeatable.")]
    pub trust_key_file: Vec<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PinArgs {
    #[arg(value_name = "NAME", help = "Package names to hold at their installed build")]
    pub names: Vec<String>,
}

#[derive(Args, Debug)]
pub struct UnpinArgs {
    #[arg(value_name = "NAME", help = "Package names to release, from whichever pins file holds them")]
    pub names: Vec<String>,
    #[arg(long, conflicts_with = "names", help = "Release every local pin")]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct HistorySeqArgs {
    #[arg(value_name = "N", help = "The transaction number, as `pkg history` lists it")]
    pub seq: u64,
}

#[derive(Args, Debug)]
pub struct HistoryExportArgs {
    #[arg(value_name = "N", help = "The transaction number, as `pkg history` lists it")]
    pub seq: u64,
    #[arg(
        long,
        help = "Where to write. A directory (or a path ending in /) gets \
                <hostname>.history-N.pins.toml; anything else is used \
                verbatim. Defaults to the current directory."
    )]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct TriggersRunArgs {
    #[arg(
        long = "changed",
        value_name = "PATH",
        help = "Restrict to rules whose watch globs match these paths, as a \
                package transaction touching them would. Repeatable. With none \
                given, every rule in the ruleset runs."
    )]
    pub changed: Vec<PathBuf>,
}

#[derive(Args, Debug)]
pub struct InstallArgs {
    #[arg(required = true, help = "Package specs (name or name=version)")]
    pub specs: Vec<String>,
    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past both kinds of refusal: a \
                dependency the repo cannot satisfy (the edge is dropped and \
                the rest of the closure installs) and a pre-flight GC blocker \
                on a removal (a running process maps an outgoing file, an \
                installed binary still needs a soname, a kernel module is \
                loaded). Will not install a package that does not exist, and \
                will not break a hold. Everything it overrides is reported, \
                never silenced -- and passing it makes the command confirm."
    )]
    pub force: bool,
    #[command(flatten)]
    pub trust: RunTrustArgs,
}

#[derive(Args, Debug)]
pub struct RemoveArgs {
    #[arg(required = true, help = "Installed package names")]
    pub names: Vec<String>,
    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "Also remove every installed package that depends on the named \
                ones (their reverse-dependency closure), instead of refusing \
                when a dependent still needs a removed soname. The full set is \
                listed in the plan before anything is applied."
    )]
    pub cascade: bool,
    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past both kinds of refusal: a \
                dependency the repo cannot satisfy (the edge is dropped and \
                the rest of the closure installs) and a pre-flight GC blocker \
                on a removal (a running process maps an outgoing file, an \
                installed binary still needs a soname, a kernel module is \
                loaded). Will not install a package that does not exist, and \
                will not break a hold. Everything it overrides is reported, \
                never silenced -- and passing it makes the command confirm."
    )]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct AutoremoveArgs {
    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past both kinds of refusal: a \
                dependency the repo cannot satisfy (the edge is dropped and \
                the rest of the closure installs) and a pre-flight GC blocker \
                on a removal (a running process maps an outgoing file, an \
                installed binary still needs a soname, a kernel module is \
                loaded). Will not install a package that does not exist, and \
                will not break a hold. Everything it overrides is reported, \
                never silenced -- and passing it makes the command confirm."
    )]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    #[arg(help = "Optional package names (or `+set`s, for their installed members) to limit the upgrade to")]
    pub names: Vec<String>,
    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "Converge onto the staged provisional pins (provisional_pins.json) \
                instead of the blessed current pins (pins.json)"
    )]
    pub provisional: bool,
    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past both kinds of refusal: a \
                dependency the repo cannot satisfy (the edge is dropped and \
                the rest of the closure installs) and a pre-flight GC blocker \
                on a removal (a running process maps an outgoing file, an \
                installed binary still needs a soname, a kernel module is \
                loaded). Will not install a package that does not exist, and \
                will not break a hold. Everything it overrides is reported, \
                never silenced -- and passing it makes the command confirm."
    )]
    pub force: bool,
    #[arg(
        long,
        help = "Keep payloads staged by `pkg stage-update` after they have been \
                installed. By default a successful upgrade drops the ones it \
                consumed, since an extracted payload's staged copy is the same \
                bytes stored twice. Keep them to re-apply offline, or when the \
                cache is deliberately shared."
    )]
    pub keep_staged: bool,
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["names", "provisional"],
        help = "Converge onto one build instead of the chain's pins. FILE is a \
                pins file (<name>.pins.toml, as a pins composition or `pkg offline \
                export-pins` writes it) or a published build's image.json, told \
                apart by content. One transaction leaves every (name, subpkg) the \
                file names installed at exactly its payload digest: upgraded, \
                downgraded, rebuilt at the same version, or installed fresh. \
                Installed packages the file does not name are left alone, and one \
                the pinned set would break is refused by name (--force overrides). \
                The digests only select: every manifest still verifies through the \
                configured repo chain, and a digest no configured repo serves is \
                refused, never replaced"
    )]
    pub to: Option<PathBuf>,
    #[command(flatten)]
    pub trust: RunTrustArgs,
}

#[derive(Args, Debug)]
pub struct CheckUpdateArgs {
    #[arg(help = "Optional package names to limit the check to")]
    pub names: Vec<String>,
    #[arg(
        long,
        help = "Resolve the full plan instead of diffing pins. Authoritative \
                -- it sees dependency closures, shed subpkgs and payload \
                digests -- but costs a complete index build, which is what the \
                default exists to avoid."
    )]
    pub exact: bool,
    #[arg(
        long,
        help = "Compare against the staged provisional pins \
                (provisional_pins.json) instead of the blessed current pins"
    )]
    pub provisional: bool,
    #[arg(
        long,
        help = "Ignore the cached metadata and re-fetch every repo's chain. \
                A cache hit is already signature-verified, so this is for \
                diagnosing the cache itself, not for trusting the answer more."
    )]
    pub no_cache: bool,
}

#[derive(Args, Debug)]
pub struct StageUpdateArgs {
    #[arg(help = "Optional package names (or `+set`s, for their installed members) to limit the staging to")]
    pub names: Vec<String>,
    #[arg(
        long,
        help = "Compare against the staged provisional pins \
                (provisional_pins.json) instead of the blessed current pins"
    )]
    pub provisional: bool,
    #[arg(
        long,
        help = "Report what would be downloaded, and how much, without \
                fetching anything"
    )]
    pub dry_run: bool,
    #[arg(
        long,
        conflicts_with = "names",
        help = "Delete staged payloads no current plan needs, then exit. Staging \
                pins bytes for a plan that may never be applied, so this is \
                how the cache stays bounded. Always measured against the whole \
                upgrade; with --dry-run, reports what would be deleted."
    )]
    pub prune: bool,
    #[arg(
        long,
        help = "Re-hash every already-staged payload instead of trusting its \
                size. Catches same-size corruption a size check cannot, at \
                the cost of reading everything staged."
    )]
    pub verify: bool,
}

#[derive(Args, Debug)]
pub struct SearchArgs {
    #[arg(required = true)]
    pub query: String,

    #[arg(
        long,
        help = "Also match packages whose provides capabilities contain the \
                query (matched against the `namespace:name` form, e.g. \
                soname:libc.so.6, pkgconfig:glib-2.0)."
    )]
    pub provides: bool,

    #[arg(
        long,
        help = "Also match packages whose requires capabilities contain the query."
    )]
    pub requires: bool,

    #[arg(
        long,
        help = "Also match packages whose conflicts capabilities contain the query."
    )]
    pub conflicts: bool,

    #[arg(
        long,
        help = "Also match packages that ship a file the query names, in the \
                repo chain AND in the installed set (each hit says which). \
                Matching is case-sensitive, and the slash picks the subject: a \
                query containing `/` matches the whole path (/usr/bin/gzip), \
                one without it matches the file name alone (gzip). `*` (any \
                run of characters, including `/`) and `?` (exactly one) glob \
                whichever subject that chose, so `*.so.6` asks for a file name \
                at any depth and `/usr/lib64/*` asks for a directory's contents."
    )]
    pub file: bool,

    #[arg(
        long,
        help = "Answer from the installed set alone, never consulting the repo \
                chain. Building that index means parsing every current manifest \
                in the chain -- seconds, and the whole cost of the command -- so \
                a question about this machine is far cheaper asked this way. \
                Combines with --file to ask which installed package ships a path."
    )]
    pub installed: bool,
}

#[derive(Args, Debug)]
pub struct RepairArgs {
    #[arg(required = true)]
    pub name: String,

    #[arg(
        long,
        default_value = "/",
        help = "Filesystem root the package's files are restored under \
                (matches `pkg verify --root`). Defaults to `/`."
    )]
    pub root: PathBuf,

    #[arg(long, help = "Report which files would be restored without writing anything.")]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
pub struct QueryArgs {
    #[arg(required = true)]
    pub name: String,

    #[arg(long, help = "List the files the package ships, one per line, with type and mode.")]
    pub files: bool,

    #[arg(long, help = "List the package's provides capabilities.")]
    pub provides: bool,

    #[arg(long, help = "List the package's requires capabilities.")]
    pub requires: bool,

    #[arg(long, help = "List the package's conflicts capabilities.")]
    pub conflicts: bool,
}

/// How far the human listing collapses. Ordered: each level subsumes the one
/// below it. Presentation only -- JSON is always the flat per-subpkg list.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Collapse {
    /// One row per subpackage.
    None,
    /// Runtime subpackages collapse into one row per package name.
    Main,
    /// Rows an installed set names collapse into one `+set` row.
    Sets,
    /// Rows any selection root -- set or package -- reaches collapse into
    /// that root's row, membership and dependency closure alike.
    Roots,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum OciLayout {
    /// The whole closure in one layer.
    Merged,
    /// One layer per slice.
    #[value(alias = "perslice")]
    PerSlice,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    #[arg(
        long,
        help = "List every package the configured repos make current, not just \
                the installed set."
    )]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct ListSetsArgs {
    #[arg(
        long,
        help = "List every set published across the configured repo chain, not \
                just the installed ones."
    )]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    #[arg(
        required_unless_present = "all",
        conflicts_with = "all",
        help = "Package (`name` or `name/subpkg`) or set (`+name`) to verify. \
                A set verifies each of its members that is installed."
    )]
    pub names: Vec<String>,

    #[arg(long, help = "Verify every installed package.")]
    pub all: bool,

    #[arg(
        long,
        default_value = "/",
        help = "Filesystem root the package's absolute paths are checked \
                against. Defaults to `/` (the live system); point it at a \
                staged tree or mounted image to verify off-line."
    )]
    pub root: PathBuf,

    #[arg(
        long,
        help = "Report only files that fail verification; omit the OK lines."
    )]
    pub quiet: bool,
}

#[derive(Args, Debug)]
pub struct SbomArgs {
    #[arg(
        long,
        value_name = "FORMAT",
        value_delimiter = ',',
        help = "Which document to emit: `spdx` (SPDX 2.3 JSON, the \
                procurement and regulatory ask) or `cyclonedx` (CycloneDX \
                1.6 JSON, what the vulnerability tooling speaks). Repeatable \
                or comma-separated; both render from one model, so they \
                cannot disagree about what is installed. Default: spdx."
    )]
    pub format: Vec<String>,

    #[arg(
        long,
        help = "Write to this path instead of standard output. With two \
                formats it is the base name and each document takes its own \
                extension. Standard output is the default because this is a \
                report: pipe it into jq or a scanner."
    )]
    pub output: Option<PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "What the document calls its subject. There is no identity \
                pkg can read off a machine that is not a guess, so this is \
                the operator's to state; the default claims nothing beyond \
                what it is."
    )]
    pub name: Option<String>,

    #[arg(
        long = "sign-key",
        value_name = "FILE",
        requires = "output",
        help = "Sign each document with this Ed25519 key (32 raw bytes, the \
                `pkg keygen` format), writing a detached <document>.sig \
                beside it. Needs --output: a signature is a file of its own."
    )]
    pub sign_key: Option<PathBuf>,

    #[arg(
        long,
        help = "Also read each component's signed provenance record, to name \
                the builder that made it and point at the record. Fetches from \
                the configured repos (cached under ~/.cache/pkg/provenance), so \
                it is opt-in: without it the document is an offline report. A \
                record that does not fetch or verify leaves that component \
                without either."
    )]
    pub provenance: bool,

    #[arg(
        long,
        value_name = "DOCUMENT",
        requires = "trust_key",
        conflicts_with_all = ["format", "output", "name", "sign_key", "provenance"],
        help = "Instead of writing a document, check DOCUMENT against the \
                signature in DOCUMENT.sig. Needs --trust-key: the key comes \
                from you, never from the signature file."
    )]
    pub verify: Option<PathBuf>,

    #[arg(
        long = "trust-key",
        value_name = "HEX",
        requires = "verify",
        help = "Hex-encoded Ed25519 public key a --verify accepts \
                (repeatable)."
    )]
    pub trust_key: Vec<String>,
}

#[derive(Args, Debug)]
pub struct LicenseArgs {
    #[arg(
        help = "A package name, optionally `name/subpkg`. Resolved against \
                the installed set first and the repo chain second, and the \
                report says which answered -- \"what am I running\" and \
                \"what would I be agreeing to\" are both questions about one \
                name. Omit it to report the whole installed set."
    )]
    pub spec: Option<String>,

    #[arg(
        long,
        help = "Print the license text the package ships, each file with a \
                `==> path <==` header. Reads the files `[license] files` \
                names under /usr/share/pkg-licenses, so it needs the package \
                installed. Requires a package argument. Exits non-zero when \
                there is no text to print, rather than succeeding silently."
    )]
    pub text: bool,

    #[arg(
        long,
        help = "List the license files the package ships as `<spdx> <path>`, \
                one per line -- the per-file evidence behind the declared \
                expression. Requires a package argument."
    )]
    pub files: bool,

    #[arg(
        long,
        help = "Report only what cannot be identified: a package whose \
                declared expression uses the SPDX `LicenseRef-` escape \
                hatch, or that ships no license text, or both. Unknown \
                information stated rather than omitted; see \
                docs/design/sbom.md."
    )]
    pub unknown: bool,

    #[arg(
        long,
        help = "Count packages per license id instead of listing them, \
                commonest first. An id carried only by an `OR` branch is \
                also counted as optional -- a license you are offered, not \
                one you are bound by."
    )]
    pub summary: bool,

    #[arg(
        long = "match",
        value_name = "GLOB",
        help = "Report only packages whose expression names a matching \
                license id or WITH exception. Case-insensitive; `*` and `?` \
                glob (`GPL-*`). Applies before every other report, so it \
                narrows the listing, the summary and the policy check alike."
    )]
    pub match_glob: Option<String>,

    #[arg(
        long,
        help = "Report packages shipping a license file whose detected id \
                the declared expression does not name. A review aid, not a \
                defect list: a vendored file under a compatible license the \
                package-level expression does not mention is ordinary."
    )]
    pub mismatch: bool,

    #[arg(
        long,
        help = "Check the reported set against `[license]` in \
                /etc/pkg.toml and exit 1 if anything violates it. Reports \
                what is already installed, which the install-time gate \
                never saw. Never prompts, never changes anything."
    )]
    pub check: bool,

    #[arg(
        long,
        help = "Report what the repo chain makes current instead of the \
                installed set. With a package argument, answer from the \
                chain rather than preferring the installed copy."
    )]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct InfoArgs {
    #[arg(
        required = true,
        help = "Either a path to a pkg-meta TOML file (if the arg names an \
                existing file) or a package name -- optionally `name/subpkg` \
                -- to look up in the configured repo (local --repo, or a \
                signed remote via --repo-url + --tuf-root)."
    )]
    pub target: String,
}

#[derive(Args, Debug)]
pub struct ComposeArgs {
    /// A composition.toml describing what to build, per docs/design/images.md.
    /// `[composition].type` names the backend, so no subcommand is needed --
    /// the descriptor is self-describing and reproducible from git.
    #[arg(
        long,
        help = "composition.toml describing the artifact: [composition].type names the backend, [packages].needed the selection"
    )]
    pub composition: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "target",
        help = "Where to write the artifact (default: beside the descriptor)"
    )]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "output",
        help = "Compose a disk composition directly onto this block device, \
                written in place: the device's own size is used, nothing is \
                created or truncated, and no image file is published. The \
                device must be an empty whole disk -- unmounted, unheld, and \
                carrying no partition table or filesystem signature -- or \
                pass --force. Mutually exclusive with --output."
    )]
    pub target: Option<PathBuf>,
    #[arg(long, help = "Hex-encoded Ed25519 public key to trust (repeatable)")]
    pub trust_key: Vec<String>,
    #[arg(
        long,
        help = "Write --target even though it is not an empty whole disk. \
                Everything overridden is named on stderr; --force never \
                implies --yes."
    )]
    pub force: bool,
    #[arg(long, help = "Compute plan only; do not write")]
    pub dry_run: bool,
    /// The explicit per-backend form. Mutually exclusive with --composition.
    #[command(subcommand)]
    pub backend: Option<ComposeBackend>,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

/// The sidecar documents a compose can write beside its artifact.
#[derive(Args, Debug, Clone, Default)]
pub struct ArtifactReports {
    #[arg(
        long,
        value_name = "FORMAT",
        value_delimiter = ',',
        help = "Also write an SBOM beside the artifact: `spdx`, `cyclonedx`, \
                or both. The component list is the resolved closure, not a \
                scan of the produced tree, and the document reproduces with \
                the artifact."
    )]
    pub sbom: Vec<String>,
    #[arg(
        long,
        help = "Also write a licence report beside the artifact. The SBOM \
                already states every declared expression; this is the detail \
                that does not fit one -- which file in each package the \
                scanner matched and as what, and how much of the closure \
                could not be identified. Licence text is not carried: it is \
                inside the image, at the paths the report names."
    )]
    pub licenses: bool,
    #[arg(
        long = "sbom-sign-key",
        value_name = "FILE",
        requires = "sbom",
        help = "Sign each SBOM with this Ed25519 key (32 raw bytes, the \
                `pkg keygen` format), writing a detached <document>.sig \
                beside it. Check one with `pkg sbom --verify`."
    )]
    pub sbom_sign_key: Option<PathBuf>,
    #[arg(
        long = "sbom-version",
        value_name = "N",
        requires = "sbom",
        value_parser = clap::value_parser!(u64).range(1..),
        help = "The SBOM's revision for this artifact: a number that rises \
                each time the artifact is rebuilt, such as a build number. \
                Omitted, the document claims no revision."
    )]
    pub sbom_version: Option<u64>,
    #[arg(
        long = "sbom-provenance",
        requires = "sbom",
        help = "Also read each component's signed provenance record into the \
                SBOM: the builder that made it, and a pointer to the record. \
                Fetched from the repos the closure came from."
    )]
    pub sbom_provenance: bool,
    #[arg(
        long = "sbom-date",
        value_name = "EPOCH",
        requires = "sbom",
        value_parser = clap::value_parser!(i64).range(0..),
        help = "Date the SBOMs at this time, in seconds since the epoch, in \
                place of SOURCE_DATE_EPOCH. Only the documents take it, not \
                the artifact: pass a time that depends only on the inputs, \
                such as when the release was cut."
    )]
    pub sbom_date: Option<i64>,
    /// What a descriptor says the subject is; no flag sets it.
    #[arg(skip)]
    pub sbom_subject: SbomSubject,
}

/// A composition's identity as its SBOMs state it.
#[derive(Debug, Clone, Default)]
pub struct SbomSubject {
    /// `<product> <composition name>`, when the descriptor names a product.
    pub title: Option<String>,
    pub release: Option<String>,
    pub supplier: Option<String>,
}

/// What a per-backend compose is built from.
#[derive(Args, Debug, Clone)]
pub struct ComposeInputs {
    #[arg(long = "closure", required = true, help = "Package specs to compose from: a bare name, name/subpkg, or +set. No version pins -- an artifact is built from the repo's current set")]
    pub closure: Vec<String>,
    #[arg(long = "include-subpkg", value_name = "SELECTOR", help = "Subpackage selector added to every bare name and set member, as pkg.toml's [install] include_subpkgs: a class (lang) or class/variant (lang/de); repeatable")]
    pub include_subpkgs: Vec<String>,
    #[arg(long, required = true, help = "Hex-encoded Ed25519 public key to trust (repeatable)")]
    pub trust_key: Vec<String>,
    #[arg(long, help = "Compute plan only; do not write")]
    pub dry_run: bool,
}

#[derive(Subcommand, Debug)]
pub enum ComposeBackend {
    #[command(about = "Materialize a closure into a target root directory (FHS)")]
    Root(ComposeRootArgs),
    #[command(about = "Compose an immutable erofs slice")]
    Slice(ComposeSliceArgs),
    #[command(about = "Compose an OCI image")]
    Oci(ComposeOciArgs),
    #[command(about = "Compose a bootable disk image")]
    Image(ComposeImageArgs),
    #[command(about = "Compose a read-only squashfs root filesystem image")]
    Squashfs(ComposeSquashfsArgs),
}

#[derive(Args, Debug)]
pub struct ComposeRootArgs {
    #[arg(long, required = true, help = "Target root directory to materialize the closure into")]
    pub output: PathBuf,
    #[command(flatten)]
    pub inputs: ComposeInputs,
    #[arg(
        long = "state-dir",
        help = "Directory for the pkg-state DB (default: <output>/var/lib/pkg, the same path a live system uses, keeping the root self-contained)"
    )]
    pub state_dir: Option<PathBuf>,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

#[derive(Args, Debug)]
pub struct ComposeSliceArgs {
    #[arg(
        long,
        required = true,
        help = "The .erofs image to write, taken literally. The tree it is \
                built from is staged beside it, with the extension replaced \
                by .staging, and left there afterwards."
    )]
    pub output: PathBuf,
    #[command(flatten)]
    pub inputs: ComposeInputs,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

#[derive(Args, Debug)]
pub struct ComposeOciArgs {
    #[arg(long, required = true)]
    pub output: PathBuf,
    #[command(flatten)]
    pub inputs: ComposeInputs,
    #[arg(long, value_enum, default_value_t = OciLayout::Merged, help = "Layer layout")]
    pub layout: OciLayout,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

#[derive(Args, Debug)]
pub struct ComposeSquashfsArgs {
    #[arg(
        long,
        required = true,
        help = "The .squashfs image to write, taken literally. The tree it is \
                built from is staged beside it, with the extension replaced \
                by .staging, and left there afterwards."
    )]
    pub output: PathBuf,
    #[command(flatten)]
    pub inputs: ComposeInputs,
    #[arg(
        long,
        value_name = "ALG",
        help = "gzip (default), xz, zstd, lz4 or lzo. gzip is the one every \
                squashfs-capable kernel can read."
    )]
    pub compression: Option<String>,
    #[arg(
        long,
        value_name = "N",
        allow_negative_numbers = true,
        help = "Compression level: gzip and lzo 1..=9, zstd 1..=22; xz and lz4 take none"
    )]
    pub level: Option<i64>,
    #[arg(
        long = "block-size-kib",
        value_name = "N",
        allow_negative_numbers = true,
        help = "Data block size in KiB, a power of two from 4 to 1024 (default 128)"
    )]
    pub block_size_kib: Option<i64>,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

#[derive(Args, Debug)]
pub struct ComposeImageArgs {
    // `Option` only so `--target` can stand in for it; `required_unless_present`
    // keeps the file form's contract exactly as it was.
    #[arg(long, required_unless_present = "target", conflicts_with = "target")]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "output",
        help = "Block device to compose onto, written in place. See \
                `pkg compose --help`."
    )]
    pub target: Option<PathBuf>,
    #[command(flatten)]
    pub inputs: ComposeInputs,
    #[arg(long, help = "Write --target even though it is not an empty whole disk")]
    pub force: bool,
    #[command(flatten)]
    pub reports: ArtifactReports,
}

#[derive(Args, Debug)]
pub struct BundleArgs {
    #[command(subcommand)]
    pub action: BundleAction,
}

#[derive(Subcommand, Debug)]
pub enum BundleAction {
    #[command(about = "Produce a .pkgtar bundle from a closure")]
    Create(BundleCreateArgs),
    #[command(about = "Install a .pkgtar bundle onto this system")]
    Install(BundleInstallArgs),
}

#[derive(Args, Debug)]
pub struct BundleCreateArgs {
    #[arg(long, required = true)]
    pub output: PathBuf,
    #[arg(
        long = "closure",
        help = "Package or +set to bundle, with everything it needs from the chain. \
                Repeatable. Omitted: every package the --tuf-dir's repo currently ships."
    )]
    pub closure: Vec<String>,
    #[arg(
        long,
        required_unless_present_any = ["from_repo_dir", "closure"],
        help = "Repo metadata directory the roots are read from when --closure is \
                omitted: every package its targets.json lists. Defaults to \
                <from-repo-dir>/metadata. The bundle's own metadata is signed at \
                bundle time, never copied from here."
    )]
    pub tuf_dir: Option<PathBuf>,
    #[arg(
        long = "sign-key",
        value_name = "FILE",
        help = "Ed25519 private key (32 raw bytes) to sign the bundle's TUF \
                metadata with. Defaults to the `pkg keygen` build key."
    )]
    pub sign_key: Option<PathBuf>,
    #[arg(
        long = "full-closure",
        help = "Also bundle everything the named packages need at runtime, \
                pulled from the rest of the chain, so the bundle installs on a \
                machine that has none of it. Off by default: a bundle carries \
                what it names and nothing else."
    )]
    pub full_closure: bool,
    #[arg(
        long = "from-repo-dir",
        value_name = "DIR",
        help = "A local repo to bundle from -- a `pkg build --out` -- put on top of \
                the configured repos for this command only, so it needs no repos.d \
                entry. Its metadata/ is the --tuf-dir unless one is given."
    )]
    pub from_repo_dir: Option<PathBuf>,
}

/// What a hand-carried bundle's manifests are verified against.
#[derive(Args, Debug, Clone, Default)]
pub struct BundleTrustArgs {
    #[arg(
        long,
        help = "Hex-encoded Ed25519 public key a bundled manifest may be signed \
                with, in addition to the keys that signed what this system \
                already runs. Repeatable. Needed only for a key this system has \
                never installed from -- a rotated signing key, a new repo, or a \
                first bundle onto a system with nothing installed."
    )]
    pub trust_key: Vec<String>,
    #[arg(long, help = "File holding a hex-encoded trust key. Repeatable.")]
    pub trust_key_file: Vec<PathBuf>,
    #[arg(
        long,
        help = "Proceed without checking manifest signatures, including against \
                the keys this system already runs software from. A bundle \
                crosses an air gap with no TUF transport to vouch for it, so \
                this discards the only trust left on that path. Lab use: the key \
                each installed manifest names becomes trusted for later bundles \
                until that package is removed."
    )]
    pub no_verify: bool,
}

#[derive(Args, Debug)]
pub struct BundleInstallArgs {
    #[arg(required = true, help = "The .pkgtar to install")]
    pub bundle: PathBuf,

    #[arg(
        long = "spec",
        value_name = "SPEC",
        help = "Install only these, in the ordinary spec grammar (name, \
                name/subpkg), resolved against the bundle rather than the \
                chain. Repeatable. Default: every name the bundle carries, as \
                its runtime content."
    )]
    pub spec: Vec<String>,

    #[arg(
        long = "full-closure",
        help = "Install every manifest the bundle carries, debug symbols and \
                translations included."
    )]
    pub full_closure: bool,

    #[command(flatten)]
    pub trust: BundleTrustArgs,

    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,

    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past a dependency the bundle \
                cannot satisfy and past a pre-flight GC blocker. Everything it \
                overrides is reported, never silenced -- and passing it makes \
                the command confirm."
    )]
    pub force: bool,

    #[arg(
        long,
        help = "Keep payloads staged by `pkg stage-update` after they have been \
                installed."
    )]
    pub keep_staged: bool,
}

/// The air-gap round trip: the system with no route to a repo exports what it
/// has, a connected system turns that into a delta bundle, and the first
/// applies it. One noun because it is one workflow; see
/// docs/design/offline-update.md.
#[derive(Args, Debug)]
pub struct OfflineArgs {
    #[command(subcommand)]
    pub cmd: OfflineCmd,
}

#[derive(Subcommand, Debug)]
pub enum OfflineCmd {
    #[command(about = "Write this system's installed inventory for a connected host")]
    ExportPins(OfflineExportPinsArgs),
    #[command(about = "Build an upgrade bundle for the system a pins file describes")]
    BundleCreate(OfflineBundleCreateArgs),
    #[command(about = "Converge this system onto a hand-carried upgrade bundle")]
    Upgrade(OfflineUpgradeArgs),
}

#[derive(Args, Debug)]
pub struct OfflineExportPinsArgs {
    #[arg(
        long,
        help = "Where to write. A directory (or a path ending in /) gets \
                <hostname>.pins.toml; anything else is used verbatim. \
                Defaults to the current directory."
    )]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        help = "Override the hostname stamped into the file and its name. The \
                stamp is operator convenience -- nothing ever checks it."
    )]
    pub hostname: Option<String>,
}

#[derive(Args, Debug)]
pub struct OfflineBundleCreateArgs {
    #[arg(long, required = true, help = "The pins file the air-gapped system exported")]
    pub pins: PathBuf,
    #[arg(long, help = "Bundle path to write. Defaults to <output-dir>/<hostname>.pkgtar")]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        help = "Directory to write <hostname>.pkgtar into. Defaults to the \
                current directory. Ignored when --output is given."
    )]
    pub output_dir: Option<PathBuf>,
    #[arg(
        long,
        required = true,
        help = "Directory holding targets.json / snapshot.json / timestamp.json"
    )]
    pub tuf_dir: PathBuf,
    #[arg(
        long,
        help = "Build against the staged provisional pins (provisional_pins.json) \
                instead of the blessed current pins (pins.json)"
    )]
    pub provisional: bool,
}

#[derive(Args, Debug)]
pub struct OfflineUpgradeArgs {
    #[arg(required = true, help = "The .pkgtar built for this system")]
    pub bundle: PathBuf,
    #[command(flatten)]
    pub trust: BundleTrustArgs,
    #[arg(long, help = "Compute plan only; do not apply")]
    pub dry_run: bool,
    #[arg(
        long,
        help = "I know, do it anyway. Proceeds past a dependency the bundle \
                cannot satisfy and past a pre-flight GC blocker on a removal. \
                Will not install a package the bundle does not carry, and will \
                not break a hold. Everything it overrides is reported, never \
                silenced -- and passing it makes the command confirm."
    )]
    pub force: bool,
    #[arg(
        long,
        help = "Keep payloads staged by `pkg stage-update` after they have been \
                installed. A bundle carries its own payloads, but applying one \
                still installs artifacts an earlier online staging may have \
                fetched, and those staged copies become the same bytes stored \
                twice."
    )]
    pub keep_staged: bool,
}

#[derive(Args, Debug)]
pub struct SignArgs {
    #[arg(required = true, help = "Path to a pkg-meta TOML file")]
    pub manifest: PathBuf,
    #[arg(long, required = true, help = "Ed25519 private key file (32 raw bytes)")]
    pub key: PathBuf,
}

#[derive(Args, Debug)]
pub struct VerifySigArgs {
    #[arg(required = true, help = "Path to a pkg-meta TOML file")]
    pub manifest: PathBuf,
}

#[derive(Args, Debug)]
pub struct KeygenArgs {
    #[arg(
        long,
        help = "Replace an existing key. Every repo already signed with the old \
                key then needs its trust anchor re-pinned by whoever consumes it."
    )]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct BuildArgs {
    #[arg(
        required = true,
        help = "Recipe directory: recipe.toml plus any patches/ and overrides.lua"
    )]
    pub recipe: PathBuf,

    #[arg(
        long,
        required = true,
        help = "Local repo to publish into, created on first use. Its \
                metadata/1.root.json is the trust anchor to hand consumers."
    )]
    pub out: PathBuf,

    #[arg(
        long = "with",
        value_name = "SPEC",
        help = "Extra package to stage into the buildroot, as a [build_deps] \
                entry would be (name or name/subpkg). Repeatable. For trying a \
                build dep before declaring it in the recipe."
    )]
    pub with: Vec<String>,

    #[arg(
        long = "trust-key",
        value_name = "HEX",
        help = "Ed25519 public key trusted to sign buildroot manifests, beyond \
                the keys that signed this system's installed packages. Repeatable."
    )]
    pub trust_key: Vec<String>,

    #[arg(
        long,
        help = "Scratch dir for the sysroot and build tree. Defaults \
                to $XDG_CACHE_HOME/pkg/build/<name>-<version>-<release> (else \
                ~/.cache/pkg/build/...) -- never /tmp, which a sysroot would overflow. \
                Removed after a successful build unless --keep, so a directory named \
                here must be new, empty, or one pkg made."
    )]
    pub work: Option<PathBuf>,

    #[arg(
        long,
        help = "Keep the scratch dir after a successful build; a failed build always keeps it"
    )]
    pub keep: bool,

    #[arg(
        long,
        help = "Retract a build of the same N-V-R from --out before publishing, \
                instead of refusing the new one"
    )]
    pub replace: bool,

    #[arg(
        long = "cache-size",
        value_name = "SIZE",
        default_value = "10G",
        value_parser = crate::common::units::parse_size,
        help = "What the download cache (buildroot payloads fetched over a network, \
                upstream sources) may hold after the build, least recently used \
                trimmed first. Bytes or K/M/G/T; 0 keeps nothing"
    )]
    pub cache_size: u64,
}

#[cfg(test)]
mod tests {
    // Catches clap attribute conflicts in subcommands no help snapshot covers.
    #[test]
    fn cli_is_well_formed() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}
