//! `dispatch-tui` -- the console, plus the same ceremonies non-interactively
//! so they can be scripted and so the interactive path is not the only way
//! to reach them.

use dispatch_tui::client::{LayoutApi, MaintApi, Uds};
use dispatch_tui::ops::bless;
use dispatch_tui::ops::compare;
use dispatch_tui::ops::key::{self, Need};
use dispatch_tui::ops::maint::{self, Action};
use dispatch_tui::ops::services;
use dispatch_tui::ops::verify;
use dispatch_tui::term;
use dispatch_tui::ui::App;
use std::process::ExitCode;

const USAGE: &str = "\
usage: dispatch-tui [--root PATH] [<command>]

  (no command)          interactive console
  status                every repo's trust posture
  provision <repo>      mint and install a signing key, then reload trust
  reload                reload-trust only, for a seed already on disk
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
  version

Every maintenance verb prints its plan and stops. Add --yes to run it, and
--force to set the daemon's `?override=true`, which pushes a routing change
past the converge gate while the repo is still building.

Key material is written to the daemon's gated trust key directory, which
the layout API deliberately cannot touch. That directory belongs to the
daemon's user, so provisioning normally needs sudo.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();

    let mut root = None;
    if let Some(i) = args.iter().position(|a| a == "--root") {
        if i + 1 >= args.len() {
            eprintln!("dispatch-tui: --root needs a path");
            return ExitCode::FAILURE;
        }
        root = Some(std::path::PathBuf::from(args.remove(i + 1)));
        args.remove(i);
    }

    let layout = deploy_env::Layout::from_root_arg(root);
    let api = Uds::new(&layout);
    let socket = api.socket().display().to_string();

    match args.first().map(String::as_str) {
        None => interactive(&api, socket, &layout),
        Some("status") => status(&api),
        Some("reload") => reload(&api),
        Some("verify") => verify(&layout, &args[1..]),
        Some("compare") => compare_rounds(&layout, &args[1..]),
        Some("bless") => bless_generation(&api, &layout, &args[1..]),
        Some("maint") => maint_list(&api),
        Some("services") => services_list(&layout),
        Some(v @ ("detach" | "delete-repo" | "cancel" | "quiesce" | "resume")) => {
            let action = match v {
                "detach" => Action::Detach,
                "delete-repo" => Action::Delete,
                "cancel" => Action::Cancel,
                "quiesce" => Action::Quiesce,
                _ => Action::Resume,
            };
            match args.iter().skip(1).find(|a| !a.starts_with("--")) {
                Some(repo) => maint_run(&api, repo, action, &args[1..]),
                None => {
                    eprintln!("dispatch-tui: {v} needs a repo name");
                    ExitCode::FAILURE
                }
            }
        }
        Some("provision") => match args.get(1) {
            Some(repo) => provision(&api, repo),
            None => {
                eprintln!("dispatch-tui: provision needs a repo name");
                ExitCode::FAILURE
            }
        },
        Some("version") => {
            println!("dispatch-tui {}", version_stamp::VERSION);
            ExitCode::SUCCESS
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("dispatch-tui: unknown command '{other}'\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn interactive(api: &Uds, socket: String, layout: &deploy_env::Layout) -> ExitCode {
    let _raw = match term::Raw::enter() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatch-tui: not a terminal ({e}); try `dispatch-tui status`");
            return ExitCode::FAILURE;
        }
    };
    match App::new(api, socket, layout.clone()).run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            drop(_raw);
            eprintln!("dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn status(api: &dyn LayoutApi) -> ExitCode {
    let snap = match api.snapshot() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut rows = key::survey(&snap);
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    // Same column order and widths as the console's tables, so a screenshot
    // and a paste of this output describe the deployment the same way.
    println!(
        "{:<22} {:<11} {:<18} {:<9} ANCHOR",
        "REPO", "REALIZES", "FLOOR", "NEED"
    );
    for r in &rows {
        println!(
            "{:<22} {:<11} {:<18} {:<9} {}",
            r.name,
            r.realizes.as_deref().unwrap_or("-"),
            r.floor.as_deref().unwrap_or("-"),
            need_word(r.need()),
            if r.trust_root_present {
                "ok"
            } else {
                "missing"
            }
        );
    }
    ExitCode::SUCCESS
}

fn provision(api: &dyn LayoutApi, repo: &str) -> ExitCode {
    let plan = match api.snapshot().and_then(|s| key::plan(&s, repo)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "provision {}: write {} owned by uid {} gid {}, then reload trust",
        plan.repo,
        plan.seed_path.display(),
        plan.owner.0,
        plan.owner.1
    );
    match key::apply(&plan, api) {
        Ok(o) if o.loaded => {
            println!("{} keyed; pubkey {}", o.repo, o.public_key);
            ExitCode::SUCCESS
        }
        Ok(o) => {
            eprintln!(
                "dispatch-tui: {} written to {} but the daemon still reports no key for {}",
                o.repo,
                o.seed_path.display(),
                o.repo
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn reload(api: &dyn LayoutApi) -> ExitCode {
    match key::reload(api) {
        Ok(rows) => {
            let keyed = rows.iter().filter(|r| r.need() == Need::Ready).count();
            println!("reload-trust ok; {keyed}/{} repos keyed", rows.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The triple-double, non-interactively.
///
/// Exit is the verdict, so a timer or a wave script can gate on it: zero only
/// when both boundaries are at a fixed point over a sound floor chain.
/// Finalize a converged generation. Dry run by default: the plan is the
/// valuable part, because it derives what is left to do rather than making an
/// operator rediscover it one call at a time.
fn bless_generation(api: &Uds, layout: &deploy_env::Layout, rest: &[String]) -> ExitCode {
    let yes = rest.iter().any(|a| a == "--yes");
    let forced_tip = parse_after(rest, "--tip").and_then(|v| v.parse::<u32>().ok());
    let generation = match rest
        .iter()
        .find(|a| !a.starts_with("--") && a.parse::<u32>().is_ok())
    {
        Some(g) => g.parse::<u32>().expect("checked above"),
        None => {
            eprintln!("dispatch-tui: bless needs a generation number, e.g. `bless 5`");
            return ExitCode::FAILURE;
        }
    };

    let topo = match dispatch_tui::ops::topology::read(layout) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match bless::plan(layout, &topo, generation, forced_tip) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "generation {}: converged tip {} ({} == {} == {} over {} targets)",
        plan.generation,
        plan.tip,
        plan.triple[0],
        plan.triple[1],
        plan.triple[2],
        plan.proved_over
    );
    if let Some(out) = &plan.outgoing {
        println!("replacing blessed tip {out}");
    }
    if plan.nothing_to_do() {
        println!("\nalready blessed; nothing to do");
        return ExitCode::SUCCESS;
    }
    println!("\nplan:");
    for (i, s) in plan.steps.iter().enumerate() {
        println!("  {}. {}", i + 1, s.describe());
    }
    if plan.needs_restart() {
        println!(
            "\nscratch_buildroot_repo is read only at startup, so this needs\n\
             `systemctl restart dispatcher` afterwards to take effect."
        );
    }
    if !yes {
        println!("\ndry run. Add --yes to apply.");
        return ExitCode::SUCCESS;
    }

    match bless::apply(api, &plan, &mut |line| println!("{line}")) {
        Ok(done) => {
            println!("\n{} step(s) applied", done.len());
            if plan.needs_restart() {
                println!("now run: systemctl restart dispatcher");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The value after `flag`, when the flag is present with one.
fn parse_after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).map(String::as_str)
}

fn compare_rounds(layout: &deploy_env::Layout, rest: &[String]) -> ExitCode {
    let picks: Vec<String> = rest.iter().filter(|a| !a.starts_with("--")).cloned().collect();
    let topo = match dispatch_tui::ops::topology::read(layout) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let sel = match compare::select(layout, &topo, &picks) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let started = std::time::Instant::now();
    let triple = compare::run(&sel, &mut |ev| {
        if let compare::Event::Round { name, index, total } = ev {
            eprintln!("[{}/{total}] {name}", index + 1);
        }
    });
    let triple = match triple {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    let names = sel.names();
    println!(
        "generation {}   {} -> {} -> {}",
        triple.generation, names[0], names[1], names[2]
    );
    for (i, l) in triple.links.iter().enumerate() {
        println!(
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
        println!("UNREADABLE {l}");
    }

    // Same column order and widths as the console's table, so a paste of this
    // reads like the screen it mirrors.
    println!(
        "\n{:<13} {:<8} {:<8} {:<8} {:<7} {:<6} VERDICT",
        "BOUNDARY", "TARGETS", "MATCHED", "CONTENT", "ABSENT", "ADDED"
    );
    for b in [&triple.ab, &triple.bc] {
        println!(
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

    let mut localized = 0;
    for b in [&triple.ab, &triple.bc] {
        for d in b.drift.iter().filter(|d| matches!(d, compare::Drift::Content { .. })) {
            if localized >= compare::MAX_LOCALIZED {
                break;
            }
            localized += 1;
            println!(
                "\nCONTENT {} [{} -> {}]",
                d.coord(),
                short(&b.first),
                short(&b.witness)
            );
            match compare::localize(d) {
                Ok(lines) => {
                    for l in lines {
                        println!("  {l}");
                    }
                }
                Err(e) => println!("  could not localize: {e}"),
            }
        }
    }
    let content = triple.ab.content + triple.bc.content;
    if content > localized {
        println!("\n... {} more content divergence(s) not localized", content - localized);
    }

    println!(
        "\n{} manifests read in {:.1}s",
        triple.read.iter().sum::<usize>(),
        started.elapsed().as_secs_f64()
    );
    println!("{}", triple.summary());
    if triple.holds() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn short(name: &str) -> &str {
    name.strip_prefix("Buildroot-").unwrap_or(name)
}

fn verify(layout: &deploy_env::Layout, rest: &[String]) -> ExitCode {
    let contents = rest.iter().any(|a| a == "--contents");
    let preset = rest.iter().find(|a| !a.starts_with("--"));
    let mut opts = match preset.map(String::as_str) {
        None | Some("quick") => verify::Options::quick(),
        Some("pins") => verify::Options::pins(),
        Some("full") => verify::Options::full(),
        Some(other) => {
            eprintln!("dispatch-tui: unknown verify preset '{other}' (quick|pins|full)");
            return ExitCode::FAILURE;
        }
    };
    opts.contents = contents;

    let started = std::time::Instant::now();
    let mut current = String::new();
    let report = verify::run(layout, &opts, &mut |ev| match ev {
        verify::Event::Repo { name, index, total } => {
            current = name.to_string();
            eprintln!("[{}/{total}] {name}", index + 1);
        }
        verify::Event::Stage(s) => eprintln!("  {}", s.label()),
        verify::Event::Note(line) => eprintln!("  {line}"),
        verify::Event::Finding(f) => {
            println!(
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
            eprintln!("dispatch-tui: {e} (while verifying {current})");
            return ExitCode::FAILURE;
        }
    };

    let c = &report.counts;
    println!(
        "\n{} roots, {} manifests ({} hash-pinned), {} payloads, {}, {} files, in {:.1}s",
        c.roots,
        c.manifests,
        c.pinned,
        c.payloads,
        human(c.payload_bytes),
        c.files,
        started.elapsed().as_secs_f64()
    );
    let bad = report.findings().count();
    if bad == 0 {
        println!("clean");
        ExitCode::SUCCESS
    } else {
        println!("{bad} finding(s)");
        ExitCode::FAILURE
    }
}

fn maint_states(
    api: &(impl MaintApi + ?Sized),
) -> Result<Vec<maint::RepoState>, dispatch_tui::Error> {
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
fn services_list(layout: &deploy_env::Layout) -> ExitCode {
    let r = services::survey(layout);
    if let Some(e) = &r.systemd_error {
        eprintln!("dispatch-tui: {e}");
    }
    println!(
        "{:<28} {:<9} {:<9} {:<8} {:<8} DESCRIPTION",
        "UNIT", "STATE", "UPTIME", "PID", "RESTARTS"
    );
    for u in &r.units {
        println!(
            "{:<28} {:<9} {:<9} {:<8} {:<8} {}",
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
            u.description
        );
    }
    println!("\n{:<28} {:<9} LISTENING ON", "SOCKET", "STATE");
    for s in &r.sockets {
        let path = match s.live() {
            Some(e) => e.path.display().to_string(),
            None => s
                .endpoints
                .first()
                .map(|e| e.path.display().to_string())
                .unwrap_or_default(),
        };
        println!(
            "{:<28} {:<9} {path}",
            s.name,
            if s.reachable() { "up" } else { "refused" },
        );
        // An orphan is not an outage, so it is a note rather than a state --
        // but a client still configured with that path fails against a
        // daemon that is perfectly healthy, and the error it gets says only
        // "connection refused".
        for e in s.stale() {
            println!("{:<28} {:<9} {} (orphan)", "", "", e.path.display());
        }
    }
    let (failed, down, stale) = (r.failed(), r.unreachable(), r.stale());
    for u in r.units.iter().filter(|u| u.latched_failure()) {
        eprintln!(
            "\nnote: {} is failed from an earlier run; its last start was skipped on an \
             unmet condition, so it will not recur. `systemctl reset-failed {}` clears it.",
            u.short(),
            u.id
        );
    }
    if stale > 0 {
        eprintln!("\n{stale} orphaned socket file(s); the daemons are reachable elsewhere");
    }
    if failed == 0 && down == 0 && r.systemd_error.is_none() {
        ExitCode::SUCCESS
    } else {
        eprintln!("{failed} unit(s) failed, {down} daemon(s) unreachable");
        ExitCode::FAILURE
    }
}

fn maint_list(api: &dyn MaintApi) -> ExitCode {
    let rows = match maint_states(api) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{:<22} {:<11} {:<18} {:<8} {:<4} {:<5} {:<4} FLOOR FOR",
        "REPO", "REALIZES", "FLOOR", "STATE", "PRIM", "WATCH", "JOBS"
    );
    for r in &rows {
        println!(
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

fn maint_run(api: &dyn MaintApi, repo: &str, action: Action, rest: &[String]) -> ExitCode {
    let yes = rest.iter().any(|a| a == "--yes");
    let force = rest.iter().any(|a| a == "--force");

    let rows = match maint_states(api) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };
    let plan = match maint::plan(&rows, repo, action) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("{}: {}", plan.action.verb(), plan.summary);
    for n in &plan.notes {
        println!("  - {n}");
    }
    if plan.needs_override() {
        println!(
            "  ! the converge gate will refuse this: {} job(s) in flight",
            plan.blockers.len()
        );
        for j in maint::distinct_runs(&plan.blockers) {
            println!("    {} {} (run {})", j.repo, j.recipe, j.run_id);
        }
        if !force {
            println!("  ! add --force to override the gate");
        }
    }
    if !yes {
        println!("\nnothing done. add --yes to run it.");
        return ExitCode::SUCCESS;
    }
    if plan.needs_override() && !force {
        eprintln!("dispatch-tui: refusing to run a gated change without --force");
        return ExitCode::FAILURE;
    }

    let live = rows.iter().find(|s| s.name == repo).expect("planned repo");
    match maint::apply(&plan, live, api, force) {
        Ok(o) => {
            println!("{}{}", o.detail, if o.forced { " (forced)" } else { "" });
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dispatch-tui: {e}");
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
        Need::Ungated => "ungated",
    }
}
