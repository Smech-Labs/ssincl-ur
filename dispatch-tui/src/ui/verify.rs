//! The verification tab: a progress header and an output pane.
//!
//! The sweep runs on its own thread and reports through a channel. It has
//! to: `pins` over this deployment is minutes and `full --contents` is
//! hours, and a console that stops servicing the keyboard for that long is
//! one an operator cannot quit, resize, or read.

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
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Running { .. })
    }

    pub fn key(&mut self, k: term::Key) {
        match k {
            term::Key::Char('v') if !self.running() => self.start(),
            term::Key::Char('p') if !self.running() => self.preset = self.preset.next(),
            term::Key::Char('c') if !self.running() => self.contents = !self.contents,
            term::Key::Up => self.scroll += 1,
            term::Key::Down => self.scroll = self.scroll.saturating_sub(1),
            _ => {}
        }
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

        out.push_str(&term::pane_top("sweep", w));
        out.push_str(&term::pane_row(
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

        let body = match &self.run {
            Run::Idle => vec![format!(
                "{}nothing has been verified yet{}",
                term::DIM,
                term::RESET
            )],
            Run::Running { .. } => vec![
                format!(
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
                bar(self.progress, w.saturating_sub(6)),
            ],
            Run::Done { report, elapsed } => {
                let c = &report.counts;
                let (colour, verdict) = if report.clean() {
                    (term::GREEN, "clean".to_string())
                } else {
                    (term::RED, format!("{} finding(s)", self.findings))
                };
                vec![
                    format!(
                        "{}{}{}{}  {}in {:.1}s{}",
                        term::BOLD,
                        colour,
                        verdict,
                        term::RESET,
                        term::DIM,
                        elapsed.as_secs_f64(),
                        term::RESET
                    ),
                    format!(
                        "{}{} roots, {} manifests ({} hash-pinned), {} payloads, {}, {} files{}",
                        term::DIM,
                        c.roots,
                        c.manifests,
                        c.pinned,
                        c.payloads,
                        human(c.payload_bytes),
                        c.files,
                        term::RESET
                    ),
                ]
            }
            Run::Failed(e) => vec![format!(
                "{}{}could not run: {e}{}",
                term::BOLD,
                term::RED,
                term::RESET
            )],
        };
        for line in body {
            out.push_str(&term::pane_row(&line, w));
        }
        out.push_str(&term::pane_bottom(w));

        let title = if self.findings > 0 {
            format!(
                "{}{}output -- {} finding(s){}",
                term::BOLD,
                term::RED,
                self.findings,
                term::GREY
            )
        } else {
            "output".to_string()
        };
        out.push_str(&term::pane_top(&title, w));

        // Header block (4), the sweep pane (5), this pane's own frame and
        // the key and status lines.
        let room = (rows as usize).saturating_sub(15).max(1);
        let end = self.lines.len().saturating_sub(self.scroll);
        let start = end.saturating_sub(room);
        for l in &self.lines[start..end] {
            let inner = match l {
                Line::Note(t) => t.clone(),
                Line::Bad(t) => format!("{}{}{}", term::RED, t, term::RESET),
            };
            out.push_str(&term::pane_row(&inner, w));
        }
        for _ in (end - start)..room.min(3) {
            out.push_str(&term::pane_row("", w));
        }
        if self.scroll > 0 {
            out.push_str(&term::pane_row(
                &format!(
                    "{}... {} more line(s) below{}",
                    term::DIM,
                    self.scroll,
                    term::RESET
                ),
                w,
            ));
        }
        out.push_str(&term::pane_bottom(w));
    }

    pub fn keys(&self, cols: usize) -> String {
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
