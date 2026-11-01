//! The verification tab; the sweep runs on a thread because full --contents takes hours.

use crate::client::LayoutApi;
use crate::ops::anchor;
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
    /// Anchor advances that orphan current builds, each waiting on y/n
    /// before its plan is shown.
    advances: Vec<anchor::Plan>,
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
            advances: Vec::new(),
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Running { .. })
    }

    /// A retraction or anchor-advance dialog is open and waiting on an answer.
    pub fn armed(&self) -> bool {
        self.retraction.is_some() || !self.advances.is_empty()
    }

    #[cfg(test)]
    pub(super) fn arm(&mut self) {
        self.retraction = Some(Retraction {
            plans: Vec::new(),
            refused: Vec::new(),
        });
    }

    /// The finished sweep has a root past some repo's installed anchor.
    fn can_advance(&self) -> bool {
        match &self.run {
            Run::Done { report, .. } => report.repos.iter().any(|r| !r.advances.is_empty()),
            _ => false,
        }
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
        if !self.advances.is_empty() {
            match k {
                term::Key::Char('y') | term::Key::Char('Y') => {
                    let p = self.advances.remove(0);
                    for l in anchor::describe(&p) {
                        self.push(Line::Note(l));
                    }
                }
                term::Key::Char('n') | term::Key::Char('N') | term::Key::Esc => {
                    let p = self.advances.remove(0);
                    self.push(Line::Note(format!("not advancing {}'s anchor", p.repo)));
                }
                _ => {}
            }
            return;
        }
        match k {
            term::Key::Char('v') if !self.running() => self.start(),
            term::Key::Char('a') if self.can_advance() => self.stage_advances(),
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

    /// Plan each repo's advance to its newest root. A safe one is shown at
    /// once; one that orphans current builds waits on its own dialog.
    /// Nothing is written either way.
    fn stage_advances(&mut self) {
        let Run::Done { report, .. } = &self.run else {
            return;
        };
        let wanted: Vec<(String, u64)> = report
            .repos
            .iter()
            .filter_map(|r| r.advances.last().map(|a| (r.name.clone(), a.version)))
            .collect();
        let plans: Vec<Result<anchor::Plan, String>> = wanted
            .iter()
            .map(|(repo, v)| anchor::plan(&self.layout, report, repo, *v))
            .collect();
        self.scroll = 0;
        for p in plans {
            match p {
                Ok(p) if p.orphans.is_empty() => {
                    for l in anchor::describe(&p) {
                        self.push(Line::Note(l));
                    }
                }
                Ok(p) => self.advances.push(p),
                Err(e) => self.push(Line::Bad(format!("no anchor advance: {e}"))),
            }
        }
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
                        forget(report, &o.repo, &o.nvra);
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
        self.lines.drain(..self.lines.len().saturating_sub(SCROLLBACK));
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
                    &bar(self.progress, w.saturating_sub(term::MARGINS)),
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
                        "{}{} roots, {} manifests ({} hash-pinned, {} evicted), {} payloads, {}, {} files",
                        term::DIM,
                        c.roots,
                        c.manifests,
                        c.pinned,
                        c.evicted,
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
        if let Some(p) = self.advances.first() {
            out.push_str(&term::section("confirm", w, term::ON_WARN));
            out.push_str(&term::line(
                &format!(
                    "{}advancing {}'s anchor to v{} orphans {} current build(s){}",
                    term::BOLD,
                    p.repo,
                    p.version,
                    p.orphans.len(),
                    term::RESET
                ),
                w,
            ));
            bullet(
                out,
                "every system installing it refuses them; rebuild them under the current clerk first",
                "",
                w,
            );
            let room = (rows as usize).saturating_sub(15).max(1);
            for k in p.orphans.iter().take(room) {
                bullet(out, k, term::RED, w);
            }
            if p.orphans.len() > room {
                bullet(out, &format!("and {} more", p.orphans.len() - room), term::RED, w);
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
        if !self.advances.is_empty() {
            return super::keybar(&[("y", "show the plan anyway"), ("n", "cancel")], cols);
        }
        if self.armed() {
            return super::keybar(&[("y", "retract"), ("n", "cancel")], cols);
        }
        if self.running() {
            return super::keybar(
                &[
                    ("up/down", "scroll"),
                    ("q", "quit (the sweep is read-only)"),
                ],
                cols,
            );
        }
        let mut keys = vec![("v", "verify")];
        if self.missing() > 0 {
            keys.push(("x", "retract missing"));
        }
        if self.can_advance() {
            keys.push(("a", "anchor advance"));
        }
        keys.extend([
            ("p", "preset"),
            ("c", "contents"),
            ("up/down", "scroll"),
            ("tab", "next tab"),
            ("q", "quit"),
        ]);
        super::keybar(&keys, cols)
    }
}

/// Drop `nvra`'s keys from `repo`'s missing list.
fn forget(report: &mut Report, repo: &str, nvra: &retract::Nvra) {
    for r in report.repos.iter_mut().filter(|x| x.name == repo) {
        r.missing.retain(|k| retract::Nvra::from_key(k).as_ref() != Some(nvra));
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
    crate::style::bar(done as f64 / total as f64, &format!("{done}/{total}"), width)
}

pub(super) fn human(bytes: u64) -> String {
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
    let room = w.saturating_sub(term::MARGINS + 2).max(8);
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
                    advances: Vec::new(),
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
                    evicted: false,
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

    fn frame_of(v: &Verify, rows: u16) -> String {
        let mut s = String::new();
        v.frame(100, rows, &mut s);
        strip_ansi(&s)
    }

    fn finding() -> Finding {
        Finding {
            repo: "Sandcastle-Base".to_string(),
            stage: Stage::Payloads,
            subject: "data/ab/cd/abcd".to_string(),
            detail: "sha256 mismatch".to_string(),
        }
    }

    fn running() -> (Verify, std::sync::mpsc::Sender<Event>, Outcome) {
        let mut v = Verify::new(deploy_env::Layout::under(std::path::Path::new(
            "/nonexistent-dispatch-tui",
        )));
        let (tx, rx) = channel();
        let outcome: Outcome = Arc::new(Mutex::new(None));
        v.run = Run::Running {
            rx,
            outcome: outcome.clone(),
            started: std::time::Instant::now(),
        };
        (v, tx, outcome)
    }

    #[test]
    fn idle_cycles_its_preset_and_contents_and_says_what_each_costs() {
        let mut v = done(&[]);
        v.run = Run::Idle;
        let api = empty_api();
        assert!(frame_of(&v, 40).contains("nothing has been verified yet"));
        assert!(frame_of(&v, 40).contains("seconds -- chain and signatures"));
        v.key(term::Key::Char('p'), &api);
        assert!(v.preset == Preset::Pins && frame_of(&v, 40).contains("adds payload hashing"));
        v.key(term::Key::Char('p'), &api);
        assert!(v.preset == Preset::Full && frame_of(&v, 40).contains("every NVR"));
        v.key(term::Key::Char('p'), &api);
        assert!(v.preset == Preset::Quick);
        v.key(term::Key::Char('c'), &api);
        assert!(v.contents);
        let f = frame_of(&v, 40);
        assert!(f.contains("contents on") && f.contains("hours -- every file"), "{f}");
        assert!(strip_ansi(&v.keys(200)).contains("verify"));
        v.key(term::Key::Char('x'), &api);
        assert!(!v.armed());
    }

    #[test]
    fn a_running_sweep_shows_its_place_and_ignores_the_setup_keys() {
        let (mut v, tx, outcome) = running();
        let api = empty_api();
        tx.send(Event::Repo { name: "Sandcastle-Base".into(), index: 0, total: 2 }).unwrap();
        tx.send(Event::Stage(Stage::Payloads)).unwrap();
        tx.send(Event::Progress { done: 3, total: 4 }).unwrap();
        tx.send(Event::Note("reading targets".into())).unwrap();
        tx.send(Event::Finding(finding())).unwrap();
        v.pump();
        assert!(v.running());
        let f = frame_of(&v, 40);
        assert!(f.contains("[1/2] Sandcastle-Base"), "{f}");
        assert!(f.contains(Stage::Payloads.label()), "{f}");
        assert!(f.contains("3/4"), "{f}");
        assert!(f.contains("OUTPUT -- 1 FINDING(S)"), "{f}");
        assert!(f.contains("Sandcastle-Base [payloads] data/ab/cd/abcd: sha256 mismatch"), "{f}");
        assert!(f.contains("reading targets"), "{f}");
        assert!(strip_ansi(&v.keys(200)).contains("the sweep is read-only"));
        for k in ['v', 'p', 'c'] {
            v.key(term::Key::Char(k), &api);
        }
        assert!(v.preset == Preset::Quick && !v.contents && v.running());

        *outcome.lock().unwrap() = Some(Ok(Box::new(Report {
            repos: Vec::new(),
            counts: Counts::default(),
        })));
        drop(tx);
        v.pump();
        assert!(!v.running());
        let f = frame_of(&v, 40);
        assert!(f.contains("clean") && f.contains("0 roots, 0 manifests"), "{f}");
        v.pump();
    }

    #[test]
    fn a_sweep_that_failed_or_whose_worker_died_says_so() {
        let (mut v, tx, outcome) = running();
        *outcome.lock().unwrap() = Some(Err("topology.toml: unreadable".into()));
        drop(tx);
        v.pump();
        assert!(frame_of(&v, 40).contains("could not run: topology.toml: unreadable"));

        let (mut v, tx, _) = running();
        drop(tx);
        v.pump();
        assert!(frame_of(&v, 40).contains("the verification worker stopped unexpectedly"));
    }

    #[test]
    fn a_finished_sweep_with_findings_is_red_and_counted() {
        let mut v = done(&[]);
        if let Run::Done { report, .. } = &mut v.run {
            report.repos[0].findings.push(finding());
        }
        v.findings = 1;
        let f = frame_of(&v, 40);
        assert!(f.contains("1 finding(s)  in 1.0s"), "{f}");
    }

    #[test]
    fn the_output_pane_scrolls_and_keeps_a_bounded_scrollback() {
        let mut v = done(&[]);
        let api = empty_api();
        for i in 0..SCROLLBACK + 5 {
            v.push(Line::Note(format!("line {i}")));
        }
        assert_eq!(v.lines.len(), SCROLLBACK);
        assert!(text(&v).starts_with("line 5\n"));
        let f = frame_of(&v, 20);
        assert!(f.contains(&format!("line {}", SCROLLBACK + 4)), "{f}");
        v.key(term::Key::Up, &api);
        v.key(term::Key::Up, &api);
        let f = frame_of(&v, 20);
        assert!(f.contains("... 2 more line(s) below"), "{f}");
        assert!(!f.contains(&format!("line {}", SCROLLBACK + 4)), "{f}");
        v.key(term::Key::Down, &api);
        v.key(term::Key::Down, &api);
        v.key(term::Key::Down, &api);
        assert_eq!(v.scroll, 0);
    }

    #[test]
    fn escape_cancels_the_dialog_too() {
        let mut v = done(&[GONE]);
        v.retraction = Some(Retraction {
            plans: vec![plan()],
            refused: Vec::new(),
        });
        v.key(term::Key::Esc, &empty_api());
        assert!(!v.armed());
        assert!(text(&v).contains("retraction cancelled"));
    }

    #[test]
    fn answering_yes_reports_each_plan_that_failed_and_each_refusal() {
        let mut v = done(&[GONE]);
        v.retraction = Some(Retraction {
            plans: vec![plan()],
            refused: vec!["openssl-3.0.0-1.x86_64 in Sandcastle-Base: still on disk".into()],
        });
        v.key(term::Key::Char('y'), &empty_api());
        assert!(!v.armed());
        let t = text(&v);
        assert!(t.contains("openssl-4.0.1-1.x86_64 in Sandcastle-Base: "), "{t}");
        assert!(t.contains("not retracted: openssl-3.0.0-1.x86_64"), "{t}");
        assert!(t.ends_with("re-run verify to confirm the repo is clean"), "{t}");
        v.retract();
    }

    fn deployment() -> (tempfile::TempDir, deploy_env::Layout) {
        let d = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(d.path());
        let root = d.path().join("repos/Sandcastle-Base");
        std::fs::create_dir_all(root.join("pkgs")).unwrap();
        std::fs::create_dir_all(layout.topology().parent().unwrap()).unwrap();
        std::fs::write(
            layout.topology(),
            format!("[[stage_repos]]\nname = \"Sandcastle-Base\"\nroot = \"{}\"\n", root.display()),
        )
        .unwrap();
        (d, layout)
    }

    #[test]
    fn a_retraction_preflight_refuses_every_build_opens_no_dialog() {
        let (_d, layout) = deployment();
        let mut v = done(&[GONE]);
        v.layout = layout;
        v.key(term::Key::Char('x'), &empty_api());
        assert!(!v.armed());
        assert!(text(&v).contains("not retracting openssl-4.0.1-1.x86_64 in Sandcastle-Base"), "{}", text(&v));
    }

    /// A finished sweep of `deployment()` whose installed anchor is v1 and
    /// whose v2 root would orphan `stale`.
    fn advanceable(stale: &[&str]) -> (tempfile::TempDir, Verify) {
        let (d, layout) = deployment();
        let signer = pkg_tuf::Signer::new(pkg_sign::generate().1).unwrap();
        let mut r = pkg_tuf::Root::new(2, "2099-01-01T00:00:00Z".to_string());
        for role in [
            pkg_tuf::RoleName::Root,
            pkg_tuf::RoleName::Targets,
            pkg_tuf::RoleName::Snapshot,
            pkg_tuf::RoleName::Timestamp,
        ] {
            pkg_tuf::enroll(&mut r, role, &signer).unwrap();
        }
        let meta = d.path().join("repos/Sandcastle-Base/metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("2.root.json"), signer.sign_role(r).unwrap().to_json_bytes().unwrap()).unwrap();
        let mut v = Verify::new(layout);
        v.run = Run::Done {
            report: Box::new(Report {
                repos: vec![RepoReport {
                    name: "Sandcastle-Base".to_string(),
                    skipped: None,
                    counts: Counts::default(),
                    findings: Vec::new(),
                    missing: Vec::new(),
                    advances: vec![verify::Advance {
                        version: 2,
                        stale: stale.iter().map(|k| k.to_string()).collect(),
                    }],
                }],
                counts: Counts::default(),
            }),
            elapsed: std::time::Duration::from_secs(1),
        };
        (d, v)
    }

    #[test]
    fn a_safe_anchor_advance_prints_its_plan_without_a_dialog() {
        let (_d, mut v) = advanceable(&[]);
        assert!(v.keys(200).contains("anchor advance"), "{}", v.keys(200));
        assert!(!done(&[]).keys(200).contains("anchor advance"));
        v.key(term::Key::Char('a'), &empty_api());
        assert!(!v.armed());
        let t = text(&v);
        assert!(t.contains("advance Sandcastle-Base's anchor from v1 to v2"), "{t}");
        assert!(t.contains("pkg-repo-sandcastle source/sandcastle-base.root.json"), "{t}");
    }

    #[test]
    fn an_anchor_advance_that_orphans_builds_waits_on_a_dialog() {
        let (_d, mut v) = advanceable(&["pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"]);
        v.key(term::Key::Char('a'), &empty_api());
        assert!(v.armed());
        let f = frame_of(&v, 40);
        assert!(f.contains("orphans 1 current build(s)"), "{f}");
        assert!(f.contains("pkgs/zstd/bin/1.0/1/x86_64/pkg-meta"), "{f}");
        assert!(v.keys(200).contains("show the plan anyway"), "{}", v.keys(200));
        // Enter, v and a do nothing while it is open.
        for k in [term::Key::Enter, term::Key::Char('v'), term::Key::Char('a')] {
            v.key(k, &empty_api());
            assert!(v.armed() && !v.running());
        }
        v.key(term::Key::Char('n'), &empty_api());
        assert!(!v.armed());
        assert!(text(&v).contains("not advancing Sandcastle-Base's anchor"), "{}", text(&v));
        assert!(!text(&v).contains("sha256"), "{}", text(&v));

        v.key(term::Key::Char('a'), &empty_api());
        v.key(term::Key::Char('y'), &empty_api());
        assert!(!v.armed());
        let t = text(&v);
        assert!(t.contains("  sha256     ") && t.contains("It orphans 1 current build(s)"), "{t}");
    }

    #[test]
    fn v_starts_a_real_sweep_that_finishes_clean() {
        let (_d, layout) = deployment();
        let mut v = Verify::new(layout);
        v.key(term::Key::Char('v'), &empty_api());
        assert!(v.running());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while v.running() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(10));
            v.pump();
        }
        assert!(!v.running());
        let f = frame_of(&v, 40);
        assert!(f.contains("clean"), "{f}");
    }

    #[test]
    fn sizes_and_bars() {
        assert_eq!(human(0), "0.0B");
        assert_eq!(human(1536), "1.5K");
        assert_eq!(human(5 * 1024 * 1024 * 1024 * 1024 * 1024), "5120.0T");
        assert_eq!(bar((0, 0), 40), "");
    }

    #[test]
    fn x_with_nothing_missing_plans_nothing() {
        let mut v = done(&[]);
        v.key(term::Key::Char('x'), &empty_api());
        assert!(!v.armed());
        assert_eq!(text(&v), "");
    }

    #[test]
    fn a_clean_sweep_draws_no_missing_line_no_finding_count_and_no_scroll_hint() {
        let f = frame_of(&done(&[]), 40);
        assert!(!f.contains("missing from disk"), "{f}");
        assert!(f.contains("\r\n  OUTPUT "), "{f}");
        assert!(!f.contains("FINDING"), "{f}");
        assert!(!f.contains("more line(s) below"), "{f}");
    }

    #[test]
    fn a_retracted_build_leaves_only_its_own_repo_missing_list() {
        const KEPT: &str = "pkgs/openssl/lib/3.5.7/1/x86_64/pkg-meta";
        let mut v = done(&[GONE, KEPT, "junk"]);
        let Run::Done { report, .. } = &mut v.run else { unreachable!() };
        let mut other = report.repos[0].clone();
        other.name = "Sandcastle-Other".to_string();
        report.repos.push(other);
        forget(report, "Sandcastle-Base", &Nvra::from_key(GONE).unwrap());
        assert_eq!(report.repos[0].missing, [KEPT, "junk"]);
        assert_eq!(report.repos[1].missing, [GONE, KEPT, "junk"]);
    }

    #[test]
    fn the_progress_bar_is_the_done_fraction() {
        assert_eq!(bar((1, 4), 20), crate::style::bar(0.25, "1/4", 20));
        assert_eq!(bar((3, 4), 20), crate::style::bar(0.75, "3/4", 20));
    }

    #[test]
    fn a_bullet_wraps_under_its_own_indent() {
        let mut out = String::new();
        bullet(&mut out, "aaaa bbbb cccc", term::RED, 16);
        let red = term::RED;
        let reset = term::RESET;
        let dim = term::DIM;
        assert_eq!(
            out,
            format!(
                "  {dim}-{reset} {red}aaaa bbbb{reset}{reset}\r\n    {red}cccc{reset}{reset}\r\n"
            )
        );
    }
}
