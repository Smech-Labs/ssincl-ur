//! The verification tab: a progress header and an output pane.
//!
//! The sweep runs on its own thread and reports through a channel. It has
//! to: `pins` over this deployment is minutes and `full --contents` is
//! hours, and a console that stops servicing the keyboard for that long is
//! one an operator cannot quit, resize, or read.

use crate::client::LayoutApi;
use crate::ops::retract;
use crate::ops::topology;
use crate::ops::verify::{self, Event, Finding, Options, Report, Stage};
use crate::term;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};

/// Lines kept in the output pane. A full sweep emits far more than a screen,
/// and holding all of it would grow without bound on the `--contents` runs
/// that need this pane the most.
const SCROLLBACK: usize = 2000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Quick,
    Pins,
    Full,
}

impl Preset {
    pub fn label(self) -> &'static str {
        match self {
            Preset::Quick => "quick",
            Preset::Pins => "pins",
            Preset::Full => "full",
        }
    }

    fn options(self, contents: bool) -> Options {
        let mut o = match self {
            Preset::Quick => Options::quick(),
            Preset::Pins => Options::pins(),
            Preset::Full => Options::full(),
        };
        o.contents = contents;
        o
    }

    fn cost(self, contents: bool) -> &'static str {
        match (self, contents) {
            (_, true) => "hours -- every file inside every payload",
            (Preset::Quick, _) => "seconds -- chain and signatures, current pins",
            (Preset::Pins, _) => "minutes -- adds payload hashing",
            (Preset::Full, _) => "minutes -- every NVR, not just current pins",
        }
    }

    fn next(self) -> Preset {
        match self {
            Preset::Quick => Preset::Pins,
            Preset::Pins => Preset::Full,
            Preset::Full => Preset::Quick,
        }
    }
}

enum Line {
    Note(String),
    Bad(String),
}

/// Retractions planned from the last sweep's missing keys, waiting on y/n.
struct Retraction {
    plans: Vec<retract::Plan>,
    /// Builds preflight would not retract, with the reason.
    refused: Vec<String>,
}

/// Where the worker leaves its result. Set before the sender is dropped,
/// so a disconnected channel means both "every event has been delivered"
/// and "the outcome is readable".
type Outcome = Arc<Mutex<Option<Result<Box<Report>, String>>>>;

enum Run {
    Idle,
    Running {
        rx: Receiver<Event>,
        outcome: Outcome,
        started: std::time::Instant,
    },
    Done {
        report: Box<Report>,
        elapsed: std::time::Duration,
    },
    Failed(String),
}

pub struct Verify {
    layout: deploy_env::Layout,
    pub preset: Preset,
    pub contents: bool,
    run: Run,
    lines: Vec<Line>,
    repo: String,
    repo_at: (usize, usize),
    stage: Option<Stage>,
    progress: (u64, u64),
    findings: usize,
    /// Lines scrolled up from the bottom. 0 follows the tail.
    scroll: usize,
    retraction: Option<Retraction>,
}

impl Verify {
    pub fn new(layout: deploy_env::Layout) -> Verify {
        Verify {
            layout,
            preset: Preset::Quick,
            contents: false,
            run: Run::Idle,
            lines: Vec::new(),
            repo: String::new(),
            repo_at: (0, 0),
            stage: None,
            progress: (0, 0),
            findings: 0,
            scroll: 0,
            retraction: None,
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Running { .. })
    }

    /// A retraction dialog is open and waiting on an answer.
    pub fn armed(&self) -> bool {
        self.retraction.is_some()
    }

    fn missing(&self) -> usize {
        match &self.run {
            Run::Done { report, .. } => report.missing().count(),
            _ => 0,
        }
    }

    pub fn key(&mut self, k: term::Key, api: &dyn LayoutApi) {
        if self.retraction.is_some() {
            match k {
                term::Key::Char('y') | term::Key::Char('Y') => self.retract(),
                term::Key::Char('n') | term::Key::Char('N') | term::Key::Esc => {
                    self.retraction = None;
                    self.push(Line::Note("retraction cancelled".to_string()));
                }
                // Enter is deliberately not a confirm: the key that opens a
                // dialog must not also answer it.
                _ => {}
            }
            return;
        }
        match k {
            term::Key::Char('v') if !self.running() => self.start(),
            term::Key::Char('p') if !self.running() => self.preset = self.preset.next(),
            term::Key::Char('c') if !self.running() => self.contents = !self.contents,
            term::Key::Char('x') if self.missing() > 0 => self.stage_retraction(api),
            term::Key::Up => self.scroll += 1,
            term::Key::Down => self.scroll = self.scroll.saturating_sub(1),
            _ => {}
        }
    }

    /// Plan a Missing-scope retraction for every build the sweep found keys
    /// missing for. Nothing is written until the dialog is answered, and a
    /// sweep where every build is refused never opens one.
    fn stage_retraction(&mut self, api: &dyn LayoutApi) {
        let builds = match &self.run {
            Run::Done { report, .. } => retract::missing_builds(report.missing()),
            _ => return,
        };
        let (topo, snap) = match (topology::read(&self.layout), api.snapshot()) {
            (Ok(t), Ok(s)) => (t, s),
            (Err(e), _) | (_, Err(e)) => {
                self.push(Line::Bad(format!("cannot plan a retraction: {e}")));
                return;
            }
        };
        let mut plans = Vec::new();
        let mut refused = Vec::new();
        for (repo, nvra) in &builds {
            match retract::plan(&topo, &snap, repo, nvra, retract::Scope::Missing) {
                Ok(p) => plans.push(p),
                Err(e) => refused.push(format!("{nvra} in {repo}: {e}")),
            }
        }
        if plans.is_empty() {
            for r in refused {
                self.push(Line::Bad(format!("not retracting {r}")));
            }
            return;
        }
        self.scroll = 0;
        self.retraction = Some(Retraction { plans, refused });
    }

    fn retract(&mut self) {
        let Some(r) = self.retraction.take() else {
            return;
        };
        for p in &r.plans {
            match retract::apply(p) {
                Ok(o) => {
                    self.push(Line::Note(format!(
                        "retracted {} from {}: {} key(s), {} file(s) removed",
                        o.nvra,
                        o.repo,
                        o.removed_keys.len(),
                        o.removed_files.len()
                    )));
                    // The report is still on screen; it should stop offering
                    // a retraction for what is already gone.
                    if let Run::Done { report, .. } = &mut self.run {
                        for repo in report.repos.iter_mut().filter(|x| x.name == o.repo) {
                            repo.missing
                                .retain(|k| retract::Nvra::from_key(k).as_ref() != Some(&o.nvra));
                        }
                    }
                }
                Err(e) => self.push(Line::Bad(format!("{} in {}: {e}", p.build.nvra, p.repo))),
            }
        }
        for s in r.refused {
            self.push(Line::Bad(format!("not retracted: {s}")));
        }
        self.push(Line::Note(
            "re-run verify to confirm the repo is clean".to_string(),
        ));
    }

    fn start(&mut self) {
        self.lines.clear();
        self.findings = 0;
        self.scroll = 0;
        self.progress = (0, 0);
        self.stage = None;
        self.repo.clear();

        let (tx, rx) = channel();
        let outcome: Outcome = Arc::new(Mutex::new(None));
        let opts = self.preset.options(self.contents);
        let layout = self.layout.clone();
        let slot = outcome.clone();
        // Detached: the process owns it, and quitting the console exits the
        // process. Nothing here writes, so an abandoned sweep costs only
        // wasted I/O.
        std::thread::spawn(move || {
            let result = verify::run(&layout, &opts, &mut |e| {
                let _ = tx.send(e);
            });
            if let Ok(mut g) = slot.lock() {
                *g = Some(result.map(Box::new).map_err(|e| e.to_string()));
            }
            drop(tx);
        });
        self.run = Run::Running {
            rx,
            outcome,
            started: std::time::Instant::now(),
        };
    }

    /// Drain whatever the worker has produced since the last frame.
    pub fn pump(&mut self) {
        let Run::Running { rx, started, .. } = &self.run else {
            return;
        };
        let started = *started;
        // Collect first, then apply: the receiver borrows `self.run`, and
        // applying an event needs `&mut self`.
        let mut batch = Vec::new();
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(e) => batch.push(e),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        for e in batch {
            match e {
                Event::Repo { name, index, total } => {
                    self.repo = name;
                    self.repo_at = (index + 1, total);
                    self.stage = None;
                    self.progress = (0, 0);
                }
                Event::Stage(st) => {
                    self.stage = Some(st);
                    self.progress = (0, 0);
                }
                Event::Progress { done, total } => self.progress = (done, total),
                Event::Note(n) => self.push(Line::Note(n)),
                Event::Finding(f) => {
                    self.findings += 1;
                    self.push(Line::Bad(render_finding(&f)));
                }
            }
        }

        if !disconnected {
            return;
        }
        let Run::Running { outcome, .. } = &self.run else {
            return;
        };
        let taken = outcome.lock().ok().and_then(|mut g| g.take());
        self.run = match taken {
            Some(Ok(report)) => Run::Done {
                report,
                elapsed: started.elapsed(),
            },
            Some(Err(e)) => Run::Failed(e),
            // The worker died without recording anything -- a panic. Say so
            // rather than showing a clean idle screen.
            None => Run::Failed("the verification worker stopped unexpectedly".to_string()),
        };
    }

    fn push(&mut self, l: Line) {
        self.lines.push(l);
        if self.lines.len() > SCROLLBACK {
            self.lines.drain(..self.lines.len() - SCROLLBACK);
        }
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);

        out.push_str(&term::section("sweep", w, term::ON_BAR));
        out.push_str(&term::line(
            &format!(
                "{}preset{} {}{:<6}{}  {}contents{} {:<4}  {}{}{}",
                term::DIM,
                term::RESET,
                term::BOLD,
                self.preset.label(),
                term::RESET,
                term::DIM,
                term::RESET,
                if self.contents { "on" } else { "off" },
                term::DIM,
                self.preset.cost(self.contents),
                term::RESET
            ),
            w,
        ));

        match &self.run {
            Run::Idle => out.push_str(&term::line(
                &format!("{}nothing has been verified yet", term::DIM),
                w,
            )),
            Run::Running { .. } => {
                out.push_str(&term::line(
                    &format!(
                        "[{}/{}] {}{}{}  {}{}{}",
                        self.repo_at.0,
                        self.repo_at.1,
                        term::BOLD,
                        self.repo,
                        term::RESET,
                        term::CYAN,
                        self.stage.map(Stage::label).unwrap_or(""),
                        term::RESET
                    ),
                    w,
                ));
                out.push_str(&term::line(
                    &bar(self.progress, w.saturating_sub(term::MARGIN * 2)),
                    w,
                ));
            }
            Run::Done { report, elapsed } => {
                let c = &report.counts;
                let (colour, verdict) = if report.clean() {
                    (term::GREEN, "clean".to_string())
                } else {
                    (term::RED, format!("{} finding(s)", self.findings))
                };
                out.push_str(&term::line(
                    &format!(
                        "{}{}{}{}  {}in {:.1}s",
                        term::BOLD,
                        colour,
                        verdict,
                        term::RESET,
                        term::DIM,
                        elapsed.as_secs_f64()
                    ),
                    w,
                ));
                out.push_str(&term::line(
                    &format!(
                        "{}{} roots, {} manifests ({} hash-pinned), {} payloads, {}, {} files",
                        term::DIM,
                        c.roots,
                        c.manifests,
                        c.pinned,
                        c.payloads,
                        human(c.payload_bytes),
                        c.files
                    ),
                    w,
                ));
                let missing = report.missing().count();
                if missing > 0 {
                    out.push_str(&term::line(
                        &format!(
                            "{}{missing} pkg-meta missing from disk -- x plans their retraction{}",
                            term::YELLOW,
                            term::RESET
                        ),
                        w,
                    ));
                }
            }
            Run::Failed(e) => out.push_str(&term::line(
                &format!("{}{}could not run: {e}", term::BOLD, term::RED),
                w,
            )),
        }
        out.push_str("\r\n");

        if let Some(r) = &self.retraction {
            out.push_str(&term::section("confirm", w, term::ON_WARN));
            out.push_str(&term::line(
                &format!(
                    "{}retract {} build(s) whose pkg-meta are gone from disk?{}",
                    term::BOLD,
                    r.plans.len(),
                    term::RESET
                ),
                w,
            ));
            for p in &r.plans {
                out.push_str(&term::line(
                    &format!(
                        "{}{} from {}{}",
                        term::BOLD,
                        p.build.nvra,
                        p.repo,
                        term::RESET
                    ),
                    w,
                ));
                for n in &p.notes {
                    bullet(out, n, "", w);
                }
            }
            for s in &r.refused {
                bullet(out, &format!("skipped {s}"), term::RED, w);
            }
            return;
        }

        let (title, style) = if self.findings > 0 {
            (
                format!("output -- {} finding(s)", self.findings),
                term::ON_DANGER,
            )
        } else {
            ("output".to_string(), term::ON_BAR)
        };
        out.push_str(&term::section(&title, w, style));

        // Title, blank, tab strip, blank, the sweep block, this heading and
        // the key line.
        let room = (rows as usize).saturating_sub(13).max(1);
        let end = self.lines.len().saturating_sub(self.scroll);
        let start = end.saturating_sub(room);
        for l in &self.lines[start..end] {
            let inner = match l {
                Line::Note(t) => t.clone(),
                Line::Bad(t) => format!("{}{}{}", term::RED, t, term::RESET),
            };
            out.push_str(&term::line(&inner, w));
        }
        if self.scroll > 0 {
            out.push_str(&term::line(
                &format!("{}... {} more line(s) below", term::DIM, self.scroll),
                w,
            ));
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        if self.armed() {
            return super::keybar(&[("y", "retract"), ("n", "cancel")], cols);
        }
        if self.missing() > 0 && !self.running() {
            return super::keybar(
                &[
                    ("v", "verify"),
                    ("x", "retract missing"),
                    ("p", "preset"),
                    ("c", "contents"),
                    ("up/down", "scroll"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            );
        }
        if self.running() {
            super::keybar(
                &[
                    ("up/down", "scroll"),
                    ("q", "quit (the sweep is read-only)"),
                ],
                cols,
            )
        } else {
            super::keybar(
                &[
                    ("v", "verify"),
                    ("p", "preset"),
                    ("c", "contents"),
                    ("up/down", "scroll"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            )
        }
    }
}

fn render_finding(f: &Finding) -> String {
    format!(
        "{} [{}] {}: {}",
        f.repo,
        f.stage.label(),
        f.subject,
        f.detail
    )
}

fn bar((done, total): (u64, u64), width: usize) -> String {
    if total == 0 {
        return String::new();
    }
    let inner = width.saturating_sub(12).max(4);
    let filled = ((done as f64 / total as f64) * inner as f64).round() as usize;
    let filled = filled.min(inner);
    format!(
        "[{}{}] {done}/{total}",
        "#".repeat(filled),
        " ".repeat(inner - filled)
    )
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

/// One `- ` item, wrapped under its own indent.
fn bullet(out: &mut String, text: &str, colour: &str, w: usize) {
    let room = w.saturating_sub(term::MARGIN * 2 + 2).max(8);
    for (i, l) in term::wrap(text, room).into_iter().enumerate() {
        let prefix = if i == 0 {
            format!("{}-{} ", term::DIM, term::RESET)
        } else {
            "  ".to_string()
        };
        out.push_str(&term::line(
            &format!("{prefix}{colour}{l}{}", term::RESET),
            w,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::retract::{Build, Nvra, Plan, Scope, Subpkg};
    use crate::ops::verify::{Counts, RepoReport};
    use crate::ui::tests::{Fake, strip_ansi};

    const GONE: &str = "pkgs/openssl/lib/4.0.1/1/x86_64/pkg-meta";

    fn done(missing: &[&str]) -> Verify {
        let mut v = Verify::new(deploy_env::Layout::under(std::path::Path::new(
            "/nonexistent-dispatch-tui",
        )));
        v.run = Run::Done {
            report: Box::new(Report {
                repos: vec![RepoReport {
                    name: "Sandcastle-Base".to_string(),
                    skipped: None,
                    counts: Counts::default(),
                    findings: Vec::new(),
                    missing: missing.iter().map(|k| k.to_string()).collect(),
                }],
                counts: Counts::default(),
            }),
            elapsed: std::time::Duration::from_secs(1),
        };
        v
    }

    fn plan() -> Plan {
        Plan {
            repo: "Sandcastle-Base".to_string(),
            root: "/nonexistent-dispatch-tui/repo".into(),
            seed_path: "/nonexistent-dispatch-tui/seed".into(),
            build: Build {
                nvra: Nvra::from_key(GONE).unwrap(),
                subpkgs: vec![Subpkg {
                    key: GONE.to_string(),
                    on_disk: false,
                    current: false,
                    archived: true,
                }],
            },
            scope: Scope::Missing,
            notes: vec![
                "drops 1 pkg-meta key(s) (lib) from archive.json, and re-signs targets, \
                 snapshot and timestamp with /var/lib/dispatcher/keys/Sandcastle-Base.seed"
                    .to_string(),
            ],
        }
    }

    fn text(v: &Verify) -> String {
        v.lines
            .iter()
            .map(|l| match l {
                Line::Note(s) | Line::Bad(s) => s.as_str(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn empty_api() -> Fake {
        Fake::from_json(r#"{"registries":[],"repos":[]}"#)
    }

    #[test]
    fn retraction_is_offered_only_when_the_sweep_found_something_missing() {
        assert!(!done(&[]).keys(200).contains("retract missing"));
        assert!(done(&[GONE]).keys(200).contains("retract missing"));
        let plain = strip_ansi(&{
            let mut s = String::new();
            done(&[GONE]).frame(100, 40, &mut s);
            s
        });
        assert!(plain.contains("1 pkg-meta missing from disk"), "{plain}");
    }

    #[test]
    fn a_topology_that_cannot_be_read_is_said_and_opens_no_dialog() {
        let mut v = done(&[GONE]);
        v.key(term::Key::Char('x'), &empty_api());
        assert!(!v.armed());
        assert!(
            text(&v).contains("cannot plan a retraction"),
            "{}",
            text(&v)
        );
    }

    #[test]
    fn the_dialog_names_each_build_and_fits_an_eighty_column_terminal() {
        let mut v = done(&[GONE]);
        v.retraction = Some(Retraction {
            plans: vec![plan()],
            refused: vec![
                "openssl-3.0.0-1.x86_64 in Sandcastle-Base: still has pkg-meta on disk \
                 for bin, and a retraction removes every subpackage of a build"
                    .to_string(),
            ],
        });
        let mut f = String::new();
        v.frame(80, 40, &mut f);
        for line in f.split("\r\n") {
            assert!(term::visible_len(line) <= 80, "overflows: {line:?}");
        }
        let plain = strip_ansi(&f);
        assert!(plain.contains("retract 1 build(s)"), "{plain}");
        assert!(
            plain.contains("openssl-4.0.1-1.x86_64 from Sandcastle-Base"),
            "{plain}"
        );
        assert!(plain.contains("skipped openssl-3.0.0-1.x86_64"), "{plain}");
        assert!(strip_ansi(&v.keys(80)).contains("retract"));
    }

    #[test]
    fn answering_no_closes_the_dialog_and_retracts_nothing() {
        let mut v = done(&[GONE]);
        v.retraction = Some(Retraction {
            plans: vec![plan()],
            refused: Vec::new(),
        });
        // Enter opened nothing and must not answer either.
        v.key(term::Key::Enter, &empty_api());
        assert!(v.armed());
        v.key(term::Key::Char('n'), &empty_api());
        assert!(!v.armed());
        let t = text(&v);
        assert!(t.contains("cancelled"), "{t}");
        assert!(!t.contains("retracted "), "{t}");
    }
}
