//! `dispatch-tui` -- the console, plus the same ceremonies non-interactively
//! so they can be scripted and so the interactive path is not the only way
//! to reach them.

use dispatch_tui::client::{LayoutApi, Uds};
use dispatch_tui::ops::key::{self, Need};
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
  verify [quick|pins|full] [--contents]
                        verify the deployment cryptographically. quick =
                        chain + signatures over the current pins; pins =
                        adds payload hashing; full = every NVR. --contents
                        also hashes each file inside every payload, which
                        costs hours rather than minutes.
  version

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
    println!(
        "{:<24} {:<9} {:<11} {:<18} ANCHOR",
        "REPO", "NEED", "REALIZES", "FLOOR"
    );
    for r in &rows {
        println!(
            "{:<24} {:<9} {:<11} {:<18} {}",
            r.name,
            need_word(r.need()),
            r.realizes.as_deref().unwrap_or("-"),
            r.floor.as_deref().unwrap_or("-"),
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
