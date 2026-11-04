use crate::client::{LayoutApi, MaintApi};
use crate::ops::anchor;
use crate::ops::bless;
use crate::ops::compare;
use crate::ops::gc;
use crate::ops::key::{self, Need};
use crate::ops::maint::{self, Action};
use crate::ops::retain;
use crate::ops::retract::{self, Nvra, Scope};
use crate::ops::services;
use crate::ops::topology;
use crate::ops::verify;
use std::io::Write;
use std::process::ExitCode;

pub struct Io<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

// A file name or HTTP body printed here must not drive the terminal.
macro_rules! outln {
    ($io:expr, $($t:tt)*) => {{
        let _ = writeln!($io.out, "{}", plain_lines(&format!($($t)*)));
    }};
}
macro_rules! errln {
    ($io:expr, $($t:tt)*) => {{
        let _ = writeln!($io.err, "{}", plain_lines(&format!($($t)*)));
    }};
}

fn plain_lines(s: &str) -> String {
    s.split('\n').map(crate::style::plain).collect::<Vec<_>>().join("\n")
}

pub const USAGE: &str = "\
usage: dispatch-tui [--root PATH] [<command>]

  (no command)          interactive console
  status                every repo's trust posture
  provision <repo>      mint and install a signing key, then reload trust
  reload                reload-trust only, for a seed already on disk
  seal <repo>           shred a finished repo's seed, then reload trust, so
                        nothing can sign for it again. Only a published
                        repo that realizes nothing and floors no other repo.
                        Prints the plan and stops unless --yes.
  install-root <repo> <file>
                        hand the daemon a ceremony-signed N.root.json, which
                        it re-signs the repo under. Checks the root extends
                        the repo's chain by one version, prints what it
                        enrolls and stops unless --yes.
  services              every unit's state and every socket's reachability
  maint                 every repo's routing and what is building into it
  detach <repo>         clear realizes + floor + primary in one patch
  delete-repo <repo>    remove a repo from the topology
  cancel <repo>         cancel every run building into a repo
  quiesce <repo>        turn every watch flag off
  resume <repo>         turn every watch flag on
  bless <generation>    finalize a converged generation: attest the tip,
                        record it as a permanent floor, repoint the floors
                        that still name the outgoing tip, and move the
                        scratch and bump-watcher floors onto it. Prints the
                        plan and stops unless --yes. --tip R overrides the
                        auto-detected tip (still verified).
  compare [<a> <b> <c>] triple-double check over three rounds of one
                        generation -- `compare 5.3 5.4 5.5`, or no arguments
                        for the newest wave's tip triple. Exits non-zero
                        unless the triple-double holds.
  verify [quick|pins|full] [--contents]
                        verify the deployment cryptographically. quick =
                        chain + signatures over the current pins; pins =
                        adds payload hashing; full = every NVR. --contents
                        also hashes each file inside every payload, which
                        costs hours rather than minutes.
  anchor-advance <repo> <version> [--orphan]
                        run the quick verify, then print the root file and
                        sha256 that moving the repo's installed anchor to
                        <version> ships in pkg-repo-sandcastle. Refused while
                        the repo has findings, and while current builds are
                        signed by a clerk only older roots enroll, unless
                        --orphan. Writes nothing.
  retract <repo> <name> every build of <name> the repo's metadata names,
                        and which subpackages are on disk or current
  retract <repo> <name> <version>-<release> <arch>
                        drop that build from archive.json and targets.json,
                        delete any pkg-meta left of it, and re-sign with the
                        repo's gated seed. Prints the plan and stops unless
                        --yes.
  retract-missing       run the quick verify, then retract every build whose
                        pkg-meta are all gone from disk. A build with any
                        subpackage still on disk is refused, not taken.
                        Prints the plans and stops unless --yes.
  gc <repo> [--min-age <N>h|<N>d] [-v]
                        delete the payload, source and record blobs nothing
                        in <repo> references any more, such as what a
                        retraction left behind, once older than the min-age
                        (default 24h, floor 1h). A retraction restarts its
                        payload's age. Prints the plan and stops unless --yes;
                        -v lists every blob and what still names it.
  retain <repo> [--signed-before-root N] [--before YYYY-MM-DD]
         [--no-provenance] [--buildroot-below G] [--superseded]
         [--keep K] [--budget <N>G|<N>builds] [-v]
                        plan a payload eviction pass: whole superseded builds
                        matching every selector, oldest first, never the
                        current build, the newest K superseded per name
                        (default 2) or an input of another repo's current
                        build, up to the budget (default 50G). --yes marks
                        them evicted in one roll; the next gc frees them.
  version

Every maintenance verb prints its plan and stops. Add --yes to run it, and
--force to set the daemon's `?override=true`, which pushes a routing change
past the converge gate while the repo is still building. A flag a verb does
not take is refused, never dropped.

Key material is written to the daemon's gated trust key directory, which
the layout API deliberately cannot touch. That directory belongs to the
daemon's user, so provisioning normally needs sudo.";

/// `--root PATH` taken out of `args`, wherever it sits.
pub fn take_root(args: &mut Vec<String>) -> Result<Option<std::path::PathBuf>, String> {
    let Some(i) = args.iter().position(|a| a == "--root") else {
        return Ok(None);
    };
    if i + 1 >= args.len() {
        return Err("--root needs a path".to_string());
    }
    let root = std::path::PathBuf::from(args.remove(i + 1));
    args.remove(i);
    Ok(Some(root))
}

/// Every non-interactive verb. `args` is non-empty: no command is the console.
pub fn run(
    args: &[String],
    api: &dyn MaintApi,
    layout: &deploy_env::Layout,
    io: &mut Io,
) -> ExitCode {
    let Some(cmd) = args.first() else {
        errln!(io, "{USAGE}");
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    if let ("status" | "reload" | "maint" | "services" | "version", Some(a)) =
        (cmd.as_str(), rest.first())
    {
        errln!(io, "dispatch-tui: {cmd} takes no arguments, not '{a}'");
        return ExitCode::FAILURE;
    }
    match cmd.as_str() {
        "status" => status(api.as_layout(), layout, io),
        "reload" => reload(api.as_layout(), io),
        "verify" => verify(layout, rest, io),
        "retract" => retract_cmd(api.as_layout(), layout, rest, io),
        "anchor-advance" => anchor_advance(layout, rest, io),
        "install-root" => install_root_cmd(api.as_layout(), layout, rest, io),
        "seal" => seal_cmd(api.as_layout(), rest, io),
        "retract-missing" => retract_missing(api.as_layout(), layout, rest, io),
        "gc" => gc_cmd(layout, rest, io),
        "retain" => retain_cmd(api.as_layout(), layout, rest, io),
        "compare" => compare_rounds(layout, rest, io),
        "bless" => bless_generation(api, layout, rest, io),
        "maint" => maint_list(api, io),
        "services" => services_list(layout, io),
        v @ ("detach" | "delete-repo" | "cancel" | "quiesce" | "resume") => {
            let action = match v {
                "detach" => Action::Detach,
                "delete-repo" => Action::Delete,
                "cancel" => Action::Cancel,
                "quiesce" => Action::Quiesce,
                _ => Action::Resume,
            };
            match parse_flags(v, rest, &["--yes", "--force"], &[]) {
                Ok(f) => match f.positional.as_slice() {
                    [repo] => maint_run(api, repo, action, &f, io),
                    _ => {
                        errln!(io, "dispatch-tui: {v} needs a repo name");
                        ExitCode::FAILURE
                    }
                },
                Err(e) => {
                    errln!(io, "dispatch-tui: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "provision" => match parse_flags("provision", rest, &[], &[]) {
            Ok(f) => match f.positional.as_slice() {
                [repo] => provision(api.as_layout(), repo, io),
                _ => {
                    errln!(io, "dispatch-tui: provision needs a repo name");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                errln!(io, "dispatch-tui: {e}");
                ExitCode::FAILURE
            }
        },
        "version" => {
            outln!(io, "dispatch-tui {}", version_stamp::VERSION);
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => {
            outln!(io, "{USAGE}");
            ExitCode::SUCCESS
        }
        other => {
            errln!(io, "dispatch-tui: unknown command '{other}'\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn status(api: &dyn LayoutApi, layout: &deploy_env::Layout, io: &mut Io) -> ExitCode {
    let snap = match api.snapshot() {
        Ok(s) => s,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut rows = key::survey(&snap);
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    // Same column order and widths as the console's tables, so a screenshot
    // and a paste of this output describe the deployment the same way.
    outln!(io, 
        "{:<22} {:<11} {:<18} {:<9} ANCHOR",
        "REPO", "REALIZES", "FLOOR", "NEED"
    );
    for r in &rows {
        outln!(io, 
            "{:<22} {:<11} {:<18} {:<9} {}",
            r.name,
            r.realizes.as_deref().unwrap_or("-"),
            r.floor.as_deref().unwrap_or("-"),
            need_word(r.need()),
            r.anchor(layout).word(r.federated).0
        );
    }
    ExitCode::SUCCESS
}

fn provision(api: &dyn LayoutApi, repo: &str, io: &mut Io) -> ExitCode {
    let plan = match api.snapshot().and_then(|s| key::plan(&s, repo)) {
        Ok(p) => p,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    errln!(io, 
        "provision {}: write {} owned by uid {} gid {}, then reload trust",
        plan.repo,
        plan.seed_path.display(),
        plan.owner.0,
        plan.owner.1
    );
    match key::apply(&plan, api) {
        Ok(o) if o.loaded => {
            outln!(io, "{} keyed; pubkey {}", o.repo, o.public_key);
            ExitCode::SUCCESS
        }
        Ok(o) => {
            errln!(io, 
                "dispatch-tui: {} written to {} but the daemon still reports no key for {}",
                o.repo,
                o.seed_path.display(),
                o.repo
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn reload(api: &dyn LayoutApi, io: &mut Io) -> ExitCode {
    match key::reload(api) {
        Ok(rows) => {
            let keyed = rows.iter().filter(|r| r.need() == Need::Ready).count();
            outln!(io, "reload-trust ok; {keyed}/{} repos keyed", rows.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Finalize a converged generation. Dry run by default: the plan is the
/// valuable part, because it derives what is left to do rather than making an
/// operator rediscover it one call at a time.
fn bless_generation(api: &dyn MaintApi, layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let (generation, forced_tip, yes) = match parse_bless_args(rest) {
        Ok(a) => a,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let topo = match topology::read(layout) {
        Ok(t) => t,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match bless::plan(layout, &topo, generation, forced_tip) {
        Ok(p) => p,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    outln!(io, 
        "generation {}: converged tip {} ({} == {} == {} over {} targets)",
        plan.generation,
        plan.tip,
        plan.triple[0],
        plan.triple[1],
        plan.triple[2],
        plan.proved_over
    );
    if let Some(out) = &plan.outgoing {
        outln!(io, "replacing blessed tip {out}");
    }
    if plan.nothing_to_do() {
        outln!(io, "\nalready blessed; nothing to do");
        return ExitCode::SUCCESS;
    }
    outln!(io, "\nplan:");
    for (i, s) in plan.steps.iter().enumerate() {
        outln!(io, "  {}. {}", i + 1, s.describe());
    }
    if plan.needs_restart() {
        outln!(io, 
            "\nscratch_buildroot_repo is read only at startup, so this needs\n\
             `systemctl restart dispatcher` afterwards to take effect."
        );
    }
    if !yes {
        outln!(io, "\ndry run. Add --yes to apply.");
        return ExitCode::SUCCESS;
    }

    match bless::apply(api, &plan, &mut |line| outln!(io, "{line}")) {
        Ok(done) => {
            outln!(io, "\n{} step(s) applied", done.len());
            if plan.needs_restart() {
                outln!(io, "now run: systemctl restart dispatcher");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

/// One verb's arguments: the switches and valued flags it was given, and the
/// rest in order.
struct Flags {
    switches: Vec<&'static str>,
    values: Vec<(&'static str, String)>,
    positional: Vec<String>,
}

impl Flags {
    fn has(&self, flag: &str) -> bool {
        self.switches.contains(&flag)
    }

    fn value(&self, flag: &str) -> Option<&str> {
        self.values.iter().find(|(k, _)| *k == flag).map(|(_, v)| v.as_str())
    }
}

/// Every verb's argument parser. `valued` pairs a flag with what its value
/// is, for the error when it is missing; `--flag=value` works too. A flag
/// the verb does not name is refused: dropping it would run something other
/// than what the operator asked for.
fn parse_flags(
    verb: &str,
    rest: &[String],
    switches: &[&'static str],
    valued: &[(&'static str, &str)],
) -> Result<Flags, String> {
    let mut f = Flags {
        switches: Vec::new(),
        values: Vec::new(),
        positional: Vec::new(),
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            f.positional.push(a.clone());
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (a.as_str(), None),
        };
        if let Some(&s) = switches.iter().find(|s| **s == name) {
            if inline.is_some() {
                return Err(format!("{s} takes no value"));
            }
            if !f.has(s) {
                f.switches.push(s);
            }
        } else if let Some(&(k, what)) = valued.iter().find(|(k, _)| *k == name) {
            let v = match inline {
                Some(v) => Some(v),
                None => it.next().map(String::as_str).filter(|v| !v.starts_with("--")),
            };
            let v = v.filter(|v| !v.is_empty()).ok_or_else(|| format!("{k} needs {what}"))?;
            if f.value(k).is_some() {
                return Err(format!("{k} given twice"));
            }
            f.values.push((k, v.to_string()));
        } else {
            return Err(format!("{verb} does not take {name}"));
        }
    }
    Ok(f)
}

/// `(generation, --tip round, --yes)`.
fn parse_bless_args(rest: &[String]) -> Result<(u32, Option<u32>, bool), String> {
    let f = parse_flags(
        "bless",
        rest,
        &["--yes"],
        &[("--tip", "a round, e.g. `--tip 5` or `--tip Buildroot-9.5`")],
    )?;
    let generation = match f.positional.as_slice() {
        [] => return Err("bless needs a generation number, e.g. `bless 5`".to_string()),
        [g] => g
            .parse::<u32>()
            .map_err(|_| format!("bless takes a generation number, not '{g}'"))?,
        _ => return Err("bless takes exactly one generation".to_string()),
    };
    let tip = match f.value("--tip") {
        None => None,
        Some(v) => Some(tip_round(v, generation)?),
    };
    Ok((generation, tip, f.has("--yes")))
}

fn tip_round(v: &str, generation: u32) -> Result<u32, String> {
    if let Ok(n) = v.parse::<u32>() {
        return Ok(n);
    }
    let full = if v.starts_with("Buildroot-") {
        v.to_string()
    } else {
        format!("Buildroot-{v}")
    };
    match compare::round_number(&full) {
        Some((g, r)) if g == generation => Ok(r),
        Some((g, _)) => Err(format!(
            "--tip {v} is a round of generation {g}, not {generation}"
        )),
        None => Err(format!(
            "--tip {v} is not a round: give its number or its name, e.g. Buildroot-{generation}.5"
        )),
    }
}

/// Exit is the verdict, so a timer or a wave script can gate on it.
fn compare_rounds(layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let picks = match parse_flags("compare", rest, &[], &[]) {
        Ok(f) => f.positional,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let topo = match topology::read(layout) {
        Ok(t) => t,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let sel = match compare::select(layout, &topo, &picks) {
        Ok(s) => s,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let started = std::time::Instant::now();
    let triple = compare::run(&sel, &mut |ev| {
        if let compare::Event::Round { name, index, total } = ev {
            errln!(io, "[{}/{total}] {name}", index + 1);
        }
    });
    let triple = match triple {
        Ok(t) => t,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let names = sel.names();
    outln!(io, 
        "generation {}   {} -> {} -> {}",
        triple.generation, names[0], names[1], names[2]
    );
    for (i, l) in triple.links.iter().enumerate() {
        outln!(io, 
            "CHAIN {} -> {} {}{}",
            short(&triple.rounds[i]),
            short(&triple.rounds[i + 1]),
            l.label(),
            match l {
                compare::Link::Broken(why) => format!(": {why}"),
                _ => String::new(),
            }
        );
    }
    for l in &triple.unreadable {
        outln!(io, "UNREADABLE {l}");
    }

    // Same column order and widths as the console's table, so a paste of this
    // reads like the screen it mirrors.
    outln!(io, 
        "\n{:<13} {:<8} {:<8} {:<8} {:<7} {:<6} VERDICT",
        "BOUNDARY", "TARGETS", "MATCHED", "CONTENT", "ABSENT", "ADDED"
    );
    for b in [&triple.ab, &triple.bc] {
        outln!(io, 
            "{:<13} {:<8} {:<8} {:<8} {:<7} {:<6} {}",
            format!("{} -> {}", short(&b.first), short(&b.witness)),
            b.total,
            b.matched,
            b.content,
            b.absent,
            b.added,
            b.verdict().label()
        );
    }

    let duplicates: std::collections::BTreeSet<String> = [&triple.ab, &triple.bc]
        .iter()
        .flat_map(|b| &b.drift)
        .filter_map(|d| match d {
            compare::Drift::Duplicate { coord, round } => {
                Some(format!("DUPLICATE {coord} in {}", short(round)))
            }
            _ => None,
        })
        .collect();
    for l in duplicates {
        outln!(io, "{l}");
    }

    let mut localized = 0;
    for b in [&triple.ab, &triple.bc] {
        for d in b.drift.iter().filter(|d| matches!(d, compare::Drift::Content { .. })) {
            if localized >= compare::MAX_LOCALIZED {
                break;
            }
            localized += 1;
            outln!(io, 
                "\nCONTENT {} [{} -> {}]",
                d.coord(),
                short(&b.first),
                short(&b.witness)
            );
            match compare::localize(d) {
                Ok(lines) => {
                    for l in lines {
                        outln!(io, "  {l}");
                    }
                }
                Err(e) => outln!(io, "  could not localize: {e}"),
            }
        }
    }
    let content = triple.ab.content + triple.bc.content;
    if content > localized {
        outln!(io, "\n... {} more content divergence(s) not localized", content - localized);
    }

    outln!(io, 
        "\n{} manifests read in {:.1}s",
        triple.read.iter().sum::<usize>(),
        started.elapsed().as_secs_f64()
    );
    outln!(io, "{}", triple.summary());
    if triple.holds() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn short(name: &str) -> &str {
    name.strip_prefix("Buildroot-").unwrap_or(name)
}

fn verify(layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let f = match parse_flags("verify", rest, &["--contents"], &[]) {
        Ok(f) => f,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let preset = match f.positional.as_slice() {
        [] => None,
        [p] => Some(p.as_str()),
        _ => {
            errln!(io, "dispatch-tui: verify takes one preset (quick|pins|full)");
            return ExitCode::FAILURE;
        }
    };
    let mut opts = match preset {
        None | Some("quick") => verify::Options::quick(),
        Some("pins") => verify::Options::pins(),
        Some("full") => verify::Options::full(),
        Some(other) => {
            errln!(io, "dispatch-tui: unknown verify preset '{other}' (quick|pins|full)");
            return ExitCode::FAILURE;
        }
    };
    opts.contents = f.has("--contents");

    let started = std::time::Instant::now();
    let mut current = String::new();
    let report = verify::run(layout, &opts, &mut |ev| match ev {
        verify::Event::Repo { name, index, total } => {
            current = name.to_string();
            errln!(io, "[{}/{total}] {name}", index + 1);
        }
        verify::Event::Stage(s) => errln!(io, "  {}", s.label()),
        verify::Event::Note(line) => errln!(io, "  {line}"),
        verify::Event::Finding(f) => {
            outln!(io, 
                "FINDING {} {} {}: {}",
                f.repo,
                f.stage.label(),
                f.subject,
                f.detail
            )
        }
        verify::Event::Progress { .. } => {}
    });
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            errln!(io, "dispatch-tui: {e} (while verifying {current})");
            return ExitCode::FAILURE;
        }
    };

    let c = &report.counts;
    outln!(io, 
        "\n{} roots, {} manifests ({} hash-pinned, {} evicted), {} payloads, {}, {} files, in {:.1}s",
        c.roots,
        c.manifests,
        c.pinned,
        c.evicted,
        c.payloads,
        human(c.payload_bytes),
        c.files,
        started.elapsed().as_secs_f64()
    );
    let bad = report.findings().count();
    if bad == 0 {
        outln!(io, "clean");
        ExitCode::SUCCESS
    } else {
        outln!(io, "{bad} finding(s)");
        ExitCode::FAILURE
    }
}

fn maint_states(
    api: &(impl MaintApi + ?Sized),
) -> Result<Vec<maint::RepoState>, crate::Error> {
    let snap = api.snapshot()?;
    let jobs = api.in_flight()?;
    let converge = api.converge_status().unwrap_or_default();
    let mut rows = maint::survey(&snap, &jobs, &converge);
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

/// Unit and socket health. Deliberately asks the daemon nothing: this is
/// what an operator runs when the daemon is the thing that is down, so it
/// must not need the daemon to answer.
fn services_list(layout: &deploy_env::Layout, io: &mut Io) -> ExitCode {
    services_report(&services::survey(layout), io)
}

fn services_report(r: &services::Report, io: &mut Io) -> ExitCode {
    if let Some(e) = &r.systemd_error {
        errln!(io, "dispatch-tui: {e}");
    }
    outln!(io, 
        "{:<28} {:<9} {:<9} {:<8} {:<8} {:<24} DESCRIPTION",
        "UNIT", "STATE", "UPTIME", "PID", "RESTARTS", "VERSION"
    );
    for u in &r.units {
        let version = match u.version() {
            (v, services::Certainty::Stale) => format!("{v}*"),
            (v, _) => v,
        };
        outln!(io, 
            "{:<28} {:<9} {:<9} {:<8} {:<8} {:<24} {}",
            u.short(),
            u.state().word(),
            u.uptime(r.host_uptime_s)
                .map(services::human_uptime)
                .unwrap_or_else(|| "-".to_string()),
            if u.pid == 0 {
                "-".to_string()
            } else {
                u.pid.to_string()
            },
            u.restarts,
            version,
            u.description
        );
    }
    outln!(io, "\n{:<28} {:<9} LISTENING ON", "SOCKET", "STATE");
    for s in &r.sockets {
        let path = match s.live() {
            Some(e) => e.path.display().to_string(),
            None => s
                .endpoints
                .first()
                .map(|e| e.path.display().to_string())
                .unwrap_or_default(),
        };
        outln!(io, 
            "{:<28} {:<9} {path}",
            s.name,
            if s.reachable() { "up" } else { "refused" },
        );
        // An orphan is a note, not a state: a client still pointed at it gets only "connection refused".
        for e in s.stale() {
            outln!(io, "{:<28} {:<9} {} (orphan)", "", "", e.path.display());
        }
    }
    for u in r.units.iter().filter(|u| u.build.stale()) {
        errln!(io, 
            "\nnote: {} runs {} (*); {} is now {}. Restart it to pick that up.",
            u.short(),
            u.build.running.as_deref().unwrap_or_default(),
            u.exec_path,
            u.build.installed.as_deref().unwrap_or_default()
        );
    }
    let (failed, down, stale) = (r.failed(), r.unreachable(), r.stale());
    for u in r.units.iter().filter(|u| u.latched_failure()) {
        errln!(io, 
            "\nnote: {} is failed from an earlier run; its last start was skipped on an \
             unmet condition, so it will not recur. `systemctl reset-failed {}` clears it.",
            u.short(),
            u.id
        );
    }
    if stale > 0 {
        errln!(io, "\n{stale} orphaned socket file(s); the daemons are reachable elsewhere");
    }
    if failed == 0 && down == 0 && r.systemd_error.is_none() {
        ExitCode::SUCCESS
    } else {
        errln!(io, "{failed} unit(s) failed, {down} daemon(s) unreachable");
        ExitCode::FAILURE
    }
}

fn maint_list(api: &dyn MaintApi, io: &mut Io) -> ExitCode {
    let rows = match maint_states(api) {
        Ok(r) => r,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    outln!(io, 
        "{:<22} {:<11} {:<18} {:<8} {:<4} {:<5} {:<4} FLOOR FOR",
        "REPO", "REALIZES", "FLOOR", "STATE", "PRIM", "WATCH", "JOBS"
    );
    for r in &rows {
        outln!(io, 
            "{:<22} {:<11} {:<18} {:<8} {:<4} {:<5} {:<4} {}",
            r.name,
            r.realizes.as_deref().unwrap_or("-"),
            r.floor.as_deref().unwrap_or("-"),
            r.health.word(),
            if r.primary { "yes" } else { "-" },
            if r.watch.any() { "on" } else { "off" },
            if r.in_flight.is_empty() {
                "-".to_string()
            } else {
                r.in_flight.len().to_string()
            },
            if r.floor_for.is_empty() {
                "-".to_string()
            } else {
                r.floor_for.join(", ")
            }
        );
    }
    ExitCode::SUCCESS
}

fn maint_run(api: &dyn MaintApi, repo: &str, action: Action, f: &Flags, io: &mut Io) -> ExitCode {
    let yes = f.has("--yes");
    let force = f.has("--force");

    let rows = match maint_states(api) {
        Ok(r) => r,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match maint::plan(&rows, repo, action) {
        Ok(p) => p,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    outln!(io, "{}: {}", plan.action.verb(), plan.summary);
    for n in &plan.notes {
        outln!(io, "  - {n}");
    }
    if plan.needs_override() {
        outln!(io, 
            "  ! the converge gate will refuse this: {} job(s) in flight",
            plan.blockers.len()
        );
        for j in maint::distinct_runs(&plan.blockers) {
            outln!(io, "    {} {} (run {})", j.repo, j.recipe, j.run_id);
        }
        if !force {
            outln!(io, "  ! add --force to override the gate");
        }
    }
    if !yes {
        outln!(io, "\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    if plan.needs_override() && !force {
        errln!(io, "dispatch-tui: refusing to run a gated change without --force");
        return ExitCode::FAILURE;
    }

    let live = rows.iter().find(|s| s.name == repo).expect("planned repo");
    match maint::apply(&plan, live, api, force) {
        Ok(o) => {
            outln!(io, "{}{}", o.detail, if o.forced { " (forced)" } else { "" });
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn seal_cmd(api: &dyn LayoutApi, rest: &[String], io: &mut Io) -> ExitCode {
    let fail = |io: &mut Io, m: String| {
        errln!(io, "dispatch-tui: {m}");
        ExitCode::FAILURE
    };
    let f = match parse_flags("seal", rest, &["--yes"], &[]) {
        Ok(f) => f,
        Err(e) => return fail(io, e),
    };
    let [repo] = f.positional.as_slice() else {
        return fail(io, "seal needs a repo name".to_string());
    };
    let plan = match api.snapshot().and_then(|s| key::seal_plan(&s, repo)) {
        Ok(p) => p,
        Err(e) => return fail(io, e.to_string()),
    };
    outln!(io, "seal {} at timestamp v{}", plan.repo, plan.timestamp);
    outln!(io, "  shred  {}", plan.seed_path.display());
    outln!(io, "  then   reload trust");
    outln!(io, "  after  nothing can publish, retract or roll back in {}", plan.repo);
    if !f.has("--yes") {
        outln!(io, "\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    match key::seal(&plan, api) {
        Ok(o) if o.sealed => {
            outln!(io, "{} sealed", o.repo);
            ExitCode::SUCCESS
        }
        Ok(o) => fail(
            io,
            format!(
                "{} shredded but the daemon does not read {} as sealed",
                o.seed_path.display(),
                o.repo
            ),
        ),
        Err(e) => fail(io, e.to_string()),
    }
}

fn install_root_cmd(api: &dyn LayoutApi, layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let fail = |io: &mut Io, m: String| {
        errln!(io, "dispatch-tui: {m}");
        ExitCode::FAILURE
    };
    let f = match parse_flags("install-root", rest, &["--yes"], &[]) {
        Ok(f) => f,
        Err(e) => return fail(io, e),
    };
    let [repo, file] = f.positional.as_slice() else {
        return fail(io, "install-root needs <repo> <file>".to_string());
    };
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => return fail(io, format!("{file}: {e}")),
    };
    let plan = match topology::read(layout)
        .and_then(|topo| api.snapshot().and_then(|snap| key::install_root_plan(&topo, &snap, repo, bytes)))
    {
        Ok(p) => p,
        Err(e) => return fail(io, e.to_string()),
    };
    outln!(io, "install-root {}: v{} -> v{}", plan.repo, plan.from, plan.version);
    outln!(io, "  sha256   {}", plan.sha256);
    outln!(io, "  expires  {}", plan.expires);
    outln!(io, "  root     {}", plan.root_keyids.join(", "));
    outln!(io, "  clerk    {}", plan.clerk_keyids.join(", "));
    if !f.has("--yes") {
        outln!(io, "\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    match key::install_root(&plan, api) {
        Ok(r) => {
            outln!(
                io,
                "installed {} v{} (sha256 {}), expires {}{}",
                r.repo,
                r.version,
                r.sha256,
                r.expires,
                if r.public { ", public" } else { "" }
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(io, e.to_string()),
    }
}

fn anchor_advance(layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let fail = |io: &mut Io, m: String| {
        errln!(io, "dispatch-tui: {m}");
        ExitCode::FAILURE
    };
    let f = match parse_flags("anchor-advance", rest, &["--orphan"], &[]) {
        Ok(f) => f,
        Err(e) => return fail(io, e),
    };
    let [repo, version] = f.positional.as_slice() else {
        return fail(io, "anchor-advance needs <repo> <version>".to_string());
    };
    let Ok(version) = version.trim_start_matches('v').parse::<u64>() else {
        return fail(io, format!("anchor-advance: '{version}' is not a root version"));
    };
    let report = match verify::run(layout, &verify::Options::quick(), &mut |_| {}) {
        Ok(r) => r,
        Err(e) => return fail(io, e.to_string()),
    };
    let plan = match anchor::plan(layout, &report, repo, version) {
        Ok(p) => p,
        Err(e) => return fail(io, e),
    };
    if let Err(e) = anchor::gate(&plan, f.has("--orphan")) {
        for k in &plan.orphans {
            outln!(io, "  {k}");
        }
        return fail(io, e);
    }
    for line in anchor::describe(&plan) {
        outln!(io, "{line}");
    }
    ExitCode::SUCCESS
}

fn retract_cmd(api: &dyn LayoutApi, layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let f = match parse_flags("retract", rest, &["--yes"], &[]) {
        Ok(f) => f,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let yes = f.has("--yes");
    let pos: Vec<&str> = f.positional.iter().map(String::as_str).collect();
    let topo = match topology::read(layout) {
        Ok(t) => t,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    match pos.as_slice() {
        [repo, name] => retract_list(&topo, repo, name, io),
        [repo, name, vr, arch] => {
            let Some((version, release)) = vr
                .rsplit_once('-')
                .and_then(|(v, r)| r.parse().ok().map(|r| (v, r)))
            else {
                errln!(io, "dispatch-tui: '{vr}' is not <version>-<release>");
                return ExitCode::FAILURE;
            };
            let nvra = Nvra {
                name: name.to_string(),
                version: version.to_string(),
                release,
                arch: arch.to_string(),
            };
            let snap = match api.snapshot() {
                Ok(s) => s,
                Err(e) => {
                    errln!(io, "dispatch-tui: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let plan = match retract::plan(&topo, &snap, repo, &nvra, Scope::Whole) {
                Ok(p) => p,
                Err(e) => {
                    errln!(io, "dispatch-tui: {e}");
                    return ExitCode::FAILURE;
                }
            };
            print_retract_plan(&plan, io);
            if !yes {
                outln!(io, "\nnothing done. add --yes to run it.");
                return ExitCode::SUCCESS;
            }
            apply_retract(&plan, io)
        }
        _ => {
            errln!(io, "dispatch-tui: retract needs <repo> <name> [<version>-<release> <arch>]");
            ExitCode::FAILURE
        }
    }
}

fn retract_list(topo: &topology::Topology, repo: &str, name: &str, io: &mut Io) -> ExitCode {
    let Some(t) = topo.get(repo) else {
        let known: Vec<&str> = topo.stage_repos.iter().map(|r| r.name.as_str()).collect();
        errln!(io, 
            "dispatch-tui: {repo} is not in the topology. Known repos: {}",
            known.join(", ")
        );
        return ExitCode::FAILURE;
    };
    let builds = match retract::lookup(&t.root, name) {
        Ok(b) => b,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    if builds.is_empty() {
        outln!(io, "{repo} names no build of {name}");
        return ExitCode::SUCCESS;
    }
    for b in &builds {
        let total = b.subpkgs.len();
        let disk = match b.on_disk() {
            n if n == total => "on disk".to_string(),
            0 => "MISSING from disk".to_string(),
            n => format!("{n} of {total} on disk"),
        };
        let state = if b.current() > 0 {
            "current"
        } else {
            "superseded"
        };
        outln!(io, 
            "{}-{} {}  {state}, {disk}",
            b.nvra.version, b.nvra.release, b.nvra.arch
        );
        for s in &b.subpkgs {
            outln!(io, 
                "    {:<14} {}{}",
                s.name(),
                if s.on_disk { "on disk" } else { "missing" },
                if s.current { ", current" } else { "" }
            );
        }
    }
    ExitCode::SUCCESS
}

fn retract_missing(api: &dyn LayoutApi, layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let yes = match parse_flags("retract-missing", rest, &["--yes"], &[]) {
        Ok(f) if f.positional.is_empty() => f.has("--yes"),
        Ok(f) => {
            errln!(io, "dispatch-tui: retract-missing takes no repo or name, not '{}'", f.positional[0]);
            return ExitCode::FAILURE;
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = match verify::run(layout, &verify::Options::quick(), &mut |_| {}) {
        Ok(r) => r,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let builds = retract::missing_builds(report.missing());
    if builds.is_empty() {
        outln!(io, "verify found no pkg-meta missing from disk");
        return ExitCode::SUCCESS;
    }
    let (topo, snap) = match (topology::read(layout), api.snapshot()) {
        (Ok(t), Ok(s)) => (t, s),
        (Err(e), _) | (_, Err(e)) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut plans = Vec::new();
    let mut refused = 0usize;
    for (repo, nvra) in &builds {
        match retract::plan(&topo, &snap, repo, nvra, Scope::Missing) {
            Ok(p) => {
                print_retract_plan(&p, io);
                plans.push(p);
            }
            Err(e) => {
                outln!(io, "skip {nvra} in {repo}: {e}");
                refused += 1;
            }
        }
    }
    if !yes {
        outln!(io, 
            "\nnothing done. add --yes to run {} retraction(s).",
            plans.len()
        );
        return if refused == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let failed = plans
        .iter()
        .filter(|p| apply_retract(p, io) != ExitCode::SUCCESS)
        .count();
    if failed + refused == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn gc_cmd(layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let f = match parse_flags("gc", &short_verbose(rest), &["--yes", "--verbose"], &[("--min-age", "a value")]) {
        Ok(f) => f,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let yes = f.has("--yes");
    let min_age = match f.value("--min-age").map(gc::parse_min_age) {
        None => gc::DEFAULT_MIN_AGE,
        Some(Ok(d)) => d,
        Some(Err(e)) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let [repo] = f.positional.as_slice() else {
        errln!(io, "dispatch-tui: gc needs <repo> [--min-age <N>h|<N>d]");
        return ExitCode::FAILURE;
    };
    let plan = match topology::read(layout)
        .and_then(|topo| gc::plan(&topo, repo, min_age))
    {
        Ok(p) => p,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let hours = plan.min_age.as_secs() / 3600;
    outln!(io, "gc {} (min-age {hours}h)", plan.repo);
    for line in plan.stores.iter().filter_map(|s| gc_store_line(s, hours)) {
        outln!(io, "{line}");
    }
    if f.has("--verbose") {
        for line in gc_items(&plan.stores) {
            outln!(io, "{line}");
        }
    }
    if plan.is_empty() {
        outln!(io, "  nothing to delete");
        return ExitCode::SUCCESS;
    }
    outln!(io, "  - takes the repo lock every publish takes, so the daemon can stay up");
    if !yes {
        outln!(io, "\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    match gc::apply(&plan) {
        Ok(st) => {
            outln!(io, 
                "gc {}: deleted {} blob(s), {}; kept {}",
                plan.repo,
                st.deleted,
                human(st.bytes_freed),
                st.kept_recent
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: gc {}: {e}", plan.repo);
            ExitCode::FAILURE
        }
    }
}

fn retain_cmd(api: &dyn LayoutApi, layout: &deploy_env::Layout, rest: &[String], io: &mut Io) -> ExitCode {
    let f = match parse_flags(
        "retain",
        &short_verbose(rest),
        &["--yes", "--no-provenance", "--superseded", "--verbose"],
        &[
            ("--signed-before-root", "a root version"),
            ("--before", "a date"),
            ("--buildroot-below", "a generation"),
            ("--keep", "a count"),
            ("--budget", "a size or build count"),
        ],
    ) {
        Ok(f) => f,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let [repo] = f.positional.as_slice() else {
        errln!(io, "dispatch-tui: retain needs <repo> and a selector; see --help");
        return ExitCode::FAILURE;
    };
    let ask = match retain_ask(&f) {
        Ok(a) => a,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match topology::read(layout).and_then(|topo| retain::plan(&topo, layout, repo, &ask)) {
        Ok(p) => p,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    print_retain_plan(&plan, f.has("--verbose"), io);
    if plan.plan.builds.is_empty() {
        return ExitCode::SUCCESS;
    }
    if !f.has("--yes") {
        outln!(io, "\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    let seed = match api.snapshot().and_then(|s| retract::seed_path(&s, repo)) {
        Ok(s) => s,
        Err(e) => {
            errln!(io, "dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    match retain::apply(&plan, &seed) {
        Ok(out) => {
            outln!(
                io,
                "retain {}: evicted {} pkg-meta key(s) of {} build(s){}. Run `dispatch-tui gc {}` \
                 once the min-age has passed to free the payloads.",
                plan.repo,
                out.evicted_keys.len(),
                plan.plan.builds.len(),
                if out.already_evicted > 0 {
                    format!(", {} already evicted", out.already_evicted)
                } else {
                    String::new()
                },
                plan.repo
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: retain {}: {e}", plan.repo);
            ExitCode::FAILURE
        }
    }
}

fn retain_ask(f: &Flags) -> Result<retain::Ask, String> {
    fn number<T: std::str::FromStr>(f: &Flags, flag: &str) -> Result<Option<T>, String> {
        f.value(flag)
            .map(|v| v.parse().map_err(|_| format!("{flag} '{v}' is not a number")))
            .transpose()
    }
    Ok(retain::Ask {
        signed_before_root: number(f, "--signed-before-root")?,
        before: f.value("--before").map(retain::parse_date).transpose().map_err(|e| e.to_string())?,
        no_provenance: f.has("--no-provenance"),
        buildroot_below: number(f, "--buildroot-below")?,
        keep: number(f, "--keep")?.unwrap_or(retain::DEFAULT_KEEP),
        budget: f
            .value("--budget")
            .map(retain::parse_budget)
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or_default(),
        superseded: f.has("--superseded"),
    })
}

fn print_retain_plan(plan: &retain::Plan, all: bool, io: &mut Io) {
    let ask = &plan.ask;
    let mut what = Vec::new();
    if let Some(n) = ask.signed_before_root {
        let short: Vec<String> = plan.keys.iter().map(|k| format!("{}...", head(k, 8))).collect();
        what.push(format!("signed by a key only roots before {n} enroll ({})", short.join(", ")));
    }
    if let Some(t) = ask.before {
        what.push(format!("published before {}", day(t)));
    }
    if ask.no_provenance {
        what.push("no provenance record".to_string());
    }
    if let Some(g) = ask.buildroot_below {
        what.push(format!("built on Buildroot below {g}"));
    }
    if what.is_empty() {
        what.push("every superseded build".to_string());
    }
    let budget = match ask.budget {
        retain::Budget::Bytes(b) => human(b),
        retain::Budget::Builds(n) => format!("{n} builds"),
    };
    let p = &plan.plan;
    outln!(io, "retain {}: {}; keep {}, budget {budget}", plan.repo, what.join(", "), ask.keep);
    outln!(
        io,
        "  matched {} superseded build(s); kept {} as the newest {} of their name, {} as inputs of \
         another repo's current build ({} payload(s) guarded)",
        p.matched,
        p.kept_newest,
        ask.keep,
        p.kept_protected,
        plan.protected.len()
    );
    if p.already_evicted > 0 {
        outln!(io, "  {} build(s) already evicted", p.already_evicted);
    }
    let (Some(first), Some(last)) = (p.builds.first(), p.builds.last()) else {
        outln!(io, "  nothing to evict");
        return;
    };
    outln!(
        io,
        "  evicts {} build(s) published {} to {}; the next gc frees {} in {} blob(s)",
        p.builds.len(),
        day(first.published),
        day(last.published),
        human(p.frees_bytes),
        p.frees_blobs
    );
    if p.over_budget > 0 {
        outln!(io, "  {} more build(s) are past the budget and wait for a later pass", p.over_budget);
    }
    let mut largest: Vec<&repo_server::PlannedBuild> = p.builds.iter().collect();
    let shown = if all {
        outln!(io, "  every build, oldest first:");
        p.builds.len()
    } else {
        largest.sort_by_key(|b| std::cmp::Reverse(b.frees_bytes));
        outln!(io, "  largest (-v lists every build):");
        15
    };
    for b in largest.iter().take(shown) {
        outln!(io, "    {:<40} {:>8}  {}", b.build.to_string(), human(b.frees_bytes), day(b.published));
    }
    if largest.len() > shown {
        outln!(io, "    ... {} more", largest.len() - shown);
    }
    outln!(
        io,
        "  - one roll: archive.json marks every subpackage of each build evicted; \
         pkg-meta, stubs and records stay"
    );
    outln!(io, "  - re-signs targets, snapshot and timestamp with the repo's gated seed");
    outln!(io, "  - takes the repo lock every publish takes, so the daemon can stay up");
}

fn day(t: std::time::SystemTime) -> String {
    pkg_tuf::format_expires(t)[..10].to_string()
}

/// `-v` is `--verbose`, the one short flag the listing verbs take.
fn short_verbose(rest: &[String]) -> Vec<String> {
    rest.iter()
        .map(|a| if a == "-v" { "--verbose".to_string() } else { a.clone() })
        .collect()
}

/// The first `n` characters; a byte slice would panic inside a non-ASCII name.
fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Every blob gc would delete, largest first within each store.
fn gc_items(stores: &[gc::Store]) -> Vec<String> {
    let mut out = Vec::new();
    for s in stores.iter().filter(|s| !s.items.is_empty()) {
        let mut items: Vec<&repo_server::GcItem> = s.items.iter().collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.size));
        out.push(format!("  {}/:", s.store));
        for i in items {
            let label = i.label.as_deref().unwrap_or("named by nothing left on disk");
            out.push(format!("    {}  {:>8}  {}", head(&i.sha256, 12), human(i.size), label));
        }
    }
    out
}

fn gc_store_line(s: &gc::Store, hours: u64) -> Option<String> {
    if s.reap + s.young + s.held == 0 {
        return None;
    }
    let mut kept = String::new();
    if s.young > 0 {
        kept += &format!("; {} younger than {hours}h kept", s.young);
    }
    if s.held > 0 {
        kept += &format!(
            "; {} held while a source they root is inside its license window \
             (2y copyleft, 6mo other)",
            s.held
        );
    }
    Some(format!(
        "  - {:<13} {} orphan(s) to delete, {}{kept}",
        format!("{}/", s.store),
        s.reap,
        human(s.reap_bytes),
    ))
}

fn print_retract_plan(p: &retract::Plan, io: &mut Io) {
    outln!(io, "retract {} from {}", p.build.nvra, p.repo);
    for n in &p.notes {
        outln!(io, "  - {n}");
    }
}

fn apply_retract(p: &retract::Plan, io: &mut Io) -> ExitCode {
    match retract::apply(p) {
        Ok(o) => {
            outln!(io, 
                "retracted {} from {}: {} key(s), {} file(s) removed",
                o.nvra,
                o.repo,
                o.removed_keys.len(),
                o.removed_files.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!(io, "dispatch-tui: {} in {}: {e}", p.build.nvra, p.repo);
            ExitCode::FAILURE
        }
    }
}

fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < U.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1}{}", U[i])
}

fn need_word(n: Need) -> &'static str {
    match n {
        Need::Ready => "ready",
        Need::Unkeyed => "unkeyed",
        Need::Unloaded => "unloaded",
        Need::Mirror => "mirror",
        Need::Seed => "seed",
        Need::Sealed => "sealed",
        Need::Ungated => "ungated",
    }
}

#[cfg(test)]
mod tests {
    use super::{gc_store_line, gc_items, short_verbose, human, parse_bless_args, services_report, Io};
    use crate::ops::{gc, services};
    use std::path::PathBuf;
    use std::process::ExitCode;

    fn store(reap: usize, young: usize, held: usize) -> gc::Store {
        gc::Store {
            store: "data".into(),
            reap,
            reap_bytes: 2048,
            young,
            held,
            items: Vec::new(),
        }
    }

    #[test]
    fn gc_items_list_each_store_largest_first_and_say_when_nothing_names_one() {
        let item = |sha: &str, size, label: Option<&str>| repo_server::GcItem {
            sha256: sha.repeat(64),
            size,
            label: label.map(str::to_string),
        };
        let mut s = store(2, 0, 0);
        s.items = vec![item("a", 10, None), item("b", 4096, Some("zlib/bin 1.3-1 x86_64, evicted"))];
        assert_eq!(
            gc_items(&[s, store(0, 1, 0)]),
            [
                "  data/:".to_string(),
                format!("    {}      4.0K  zlib/bin 1.3-1 x86_64, evicted", "b".repeat(12)),
                format!("    {}     10.0B  named by nothing left on disk", "a".repeat(12)),
            ]
        );
        let args = ["x".to_string(), "-v".to_string()];
        assert_eq!(short_verbose(&args), ["x", "--verbose"]);
    }

    #[test]
    fn a_non_ascii_blob_name_is_shortened_by_characters() {
        let mut s = store(1, 0, 0);
        s.items = vec![repo_server::GcItem { sha256: format!("a{}", "\u{e9}".repeat(20)), size: 1, label: None }];
        assert!(gc_items(&[s])[1].starts_with(&format!("    a{}  ", "\u{e9}".repeat(11))));
        assert_eq!(super::head("ab\u{e9}cd", 3), "ab\u{e9}");
    }

    #[test]
    fn a_gc_store_line_names_only_what_it_keeps() {
        assert_eq!(gc_store_line(&store(0, 0, 0), 24), None);
        assert_eq!(
            gc_store_line(&store(1, 0, 0), 24).unwrap(),
            "  - data/         1 orphan(s) to delete, 2.0K"
        );
        assert_eq!(
            gc_store_line(&store(0, 1, 0), 24).unwrap(),
            "  - data/         0 orphan(s) to delete, 2.0K; 1 younger than 24h kept"
        );
        assert_eq!(
            gc_store_line(&store(0, 0, 2), 24).unwrap(),
            "  - data/         0 orphan(s) to delete, 2.0K; 2 held while a source they root \
             is inside its license window (2y copyleft, 6mo other)"
        );
        assert!(gc_store_line(&store(0, 1, 1), 24).is_some());
    }

    #[test]
    fn human_sizes_stop_at_terabytes() {
        assert_eq!(human(0), "0.0B");
        assert_eq!(human(1023), "1023.0B");
        assert_eq!(human(1024), "1.0K");
        assert_eq!(human(3 << 30), "3.0G");
        assert_eq!(human(1 << 50), "1024.0T");
    }

    fn report(stale: bool) -> (ExitCode, String) {
        let ep = |reachable| services::Endpoint {
            home: services::Home::Runtime,
            path: PathBuf::from("/run/x.sock"),
            reachable,
            error: None,
        };
        let mut endpoints = vec![ep(true)];
        if stale {
            endpoints.push(ep(false));
        }
        let r = services::Report {
            sockets: vec![services::Socket {
                name: "x".into(),
                endpoints,
            }],
            ..Default::default()
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = services_report(&r, &mut Io { out: &mut out, err: &mut err });
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn an_orphaned_socket_is_a_note_not_a_failure() {
        let (code, err) = report(true);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(err.contains("1 orphaned socket file(s)"), "{err}");
        let (code, err) = report(false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(err.is_empty(), "{err}");
    }

    fn args(a: &[&str]) -> Result<(u32, Option<u32>, bool), String> {
        parse_bless_args(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn a_tip_value_is_never_the_generation() {
        assert_eq!(args(&["--tip", "7", "5"]), Ok((5, Some(7), false)));
        assert_eq!(args(&["5", "--tip", "7", "--yes"]), Ok((5, Some(7), true)));
        assert_eq!(args(&["--yes", "--yes", "5"]), Ok((5, None, true)));
    }

    #[test]
    fn a_tip_is_named_by_number_or_by_round() {
        assert_eq!(args(&["5", "--tip", "Buildroot-5.4"]), Ok((5, Some(4), false)));
        assert_eq!(args(&["5", "--tip", "5.4"]), Ok((5, Some(4), false)));
        let e = args(&["5", "--tip", "Buildroot-6.4"]).unwrap_err();
        assert!(e.contains("generation 6"), "{e}");
        let e = args(&["5", "--tip", "four"]).unwrap_err();
        assert!(e.contains("not a round"), "{e}");
    }

    #[test]
    fn a_missing_or_repeated_value_is_refused() {
        for bad in [
            &["5", "--tip"][..],
            &["5", "--tip", "--yes"],
            &["5", "--tip", "3", "--tip", "4"],
            &["5", "6"],
            &["five"],
            &["--yes"],
            &["5", "--force"],
            &["5", "--tip="],
            &["5", "--yes=1"],
            &["5", "--tip=4", "--tip", "4"],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_unknown_flag_is_refused_not_dropped() {
        let e = args(&["5", "--tpi", "4", "--yes"]).unwrap_err();
        assert_eq!(e, "bless does not take --tpi");
        assert_eq!(args(&["5", "--tip=5.4", "--yes"]), Ok((5, Some(4), true)));
    }
}
