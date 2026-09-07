//! The bless tab: what finalizing a converged generation still requires, and
//! the one keystroke that does it.
//!
//! The plan is the screen. Every step here is a write an operator would
//! otherwise have to derive -- which floors still name the outgoing tip, which
//! boundary has no attestation, which of the two config files the daemon
//! rewrites underneath you -- and deriving it wrongly is how a generation ends
//! up half-blessed, with the distribution floored on a base that no signed
//! record says reached a fixed point.
//!
//! Both phases run on a worker thread. Planning compares whole repo trees and
//! applying can spend minutes inside one `round` call, and a console that
//! stops servicing the keyboard through either is one an operator cannot quit.

use crate::client::MaintApi;
use crate::ops::bless::{self, Done, Plan};
use crate::ops::compare::{self, Wave};
use crate::term;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};

type Planned = Arc<Mutex<Option<Result<Box<Plan>, String>>>>;
type Applied = Arc<Mutex<Option<Result<Vec<Done>, String>>>>;

enum Run {
    Idle,
    Planning {
        outcome: Planned,
    },
    Planned(Box<Plan>),
    /// The plan is on screen and the operator has armed the write.
    Confirm(Box<Plan>),
    Applying {
        rx: Receiver<String>,
        outcome: Applied,
        lines: Vec<String>,
        plan: Box<Plan>,
    },
    Applied {
        plan: Box<Plan>,
        lines: Vec<String>,
    },
    Failed {
        why: String,
        lines: Vec<String>,
    },
}

pub struct Bless {
    layout: deploy_env::Layout,
    waves: Vec<Wave>,
    wave: usize,
    load: Option<String>,
    run: Run,
}

impl Bless {
    pub fn new(layout: deploy_env::Layout) -> Bless {
        Bless {
            layout,
            waves: Vec::new(),
            wave: 0,
            load: None,
            run: Run::Idle,
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Planning { .. } | Run::Applying { .. })
    }

    /// True while a dialog is open, so the shell's `q` cannot double as an
    /// answer to it.
    pub fn armed(&self) -> bool {
        matches!(self.run, Run::Confirm(_))
    }

    pub fn enter(&mut self) {
        if !self.waves.is_empty() || self.load.is_some() {
            return;
        }
        match crate::ops::topology::read(&self.layout) {
            Ok(topo) => {
                self.waves = compare::waves_on_disk(&self.layout, &topo);
                self.wave = self
                    .waves
                    .iter()
                    .position(|w| w.rounds.len() >= 3)
                    .unwrap_or(0);
            }
            Err(e) => self.load = Some(e.to_string()),
        }
    }

    fn generation(&self) -> Option<u32> {
        self.waves.get(self.wave).map(|w| w.generation)
    }

    pub fn key(&mut self, k: term::Key, api: &dyn MaintApi) {
        if self.running() {
            return;
        }
        match (&self.run, k) {
            // The dialog owns y/n while it is open; nothing else does.
            (Run::Confirm(_), term::Key::Char('y') | term::Key::Char('Y')) => self.apply(api),
            (Run::Confirm(plan), term::Key::Char('n') | term::Key::Char('N') | term::Key::Esc) => {
                self.run = Run::Planned(plan.clone());
            }
            (_, term::Key::Char('p') | term::Key::Char('g')) => self.start_plan(),
            (Run::Planned(plan), term::Key::Char('b')) if !plan.nothing_to_do() => {
                self.run = Run::Confirm(plan.clone());
            }
            (_, term::Key::Char('w')) if !self.waves.is_empty() => {
                self.wave = (self.wave + 1) % self.waves.len();
                // The plan describes a generation; keeping it on screen beside
                // a different one is the one way this tab could lie.
                self.run = Run::Idle;
            }
            _ => {}
        }
    }

    fn start_plan(&mut self) {
        let Some(generation) = self.generation() else {
            return;
        };
        let layout = self.layout.clone();
        let outcome: Planned = Arc::new(Mutex::new(None));
        let slot = outcome.clone();
        std::thread::spawn(move || {
            let built = crate::ops::topology::read(&layout)
                .and_then(|topo| bless::plan(&layout, &topo, generation, None));
            if let Ok(mut g) = slot.lock() {
                *g = Some(built.map(Box::new).map_err(|e| e.to_string()));
            }
        });
        self.run = Run::Planning { outcome };
    }

    /// The write. Only reachable through the dialog.
    fn apply(&mut self, api: &dyn MaintApi) {
        let Run::Confirm(plan) = &self.run else {
            return;
        };
        let plan = plan.clone();
        let (tx, rx) = channel();
        let outcome: Applied = Arc::new(Mutex::new(None));
        let slot = outcome.clone();

        // The API handle cannot cross the thread boundary, so the ceremony
        // runs here and the console redraws between steps. Each step is one
        // call; the long one is `round`, which the client gives its own
        // deadline.
        let done = bless::apply(api, &plan, &mut |line| {
            let _ = tx.send(line.to_string());
        });
        if let Ok(mut g) = slot.lock() {
            *g = Some(done.map_err(|e| e.to_string()));
        }
        drop(tx);
        self.run = Run::Applying {
            rx,
            outcome,
            lines: Vec::new(),
            plan,
        };
        self.pump();
    }

    pub fn pump(&mut self) {
        match &mut self.run {
            Run::Planning { outcome } => {
                let taken = outcome.lock().ok().and_then(|mut g| g.take());
                match taken {
                    Some(Ok(plan)) => self.run = Run::Planned(plan),
                    Some(Err(why)) => {
                        self.run = Run::Failed {
                            why,
                            lines: Vec::new(),
                        }
                    }
                    None => {}
                }
            }
            Run::Applying {
                rx, lines, ..
            } => {
                let mut disconnected = false;
                loop {
                    match rx.try_recv() {
                        Ok(l) => lines.push(l),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
                if !disconnected {
                    return;
                }
                let Run::Applying {
                    outcome,
                    lines,
                    plan,
                    ..
                } = std::mem::replace(&mut self.run, Run::Idle)
                else {
                    return;
                };
                let taken = outcome.lock().ok().and_then(|mut g| g.take());
                self.run = match taken {
                    Some(Ok(_)) => Run::Applied { plan, lines },
                    Some(Err(why)) => Run::Failed { why, lines },
                    None => Run::Failed {
                        why: "the ceremony stopped unexpectedly".to_string(),
                        lines,
                    },
                };
            }
            _ => {}
        }
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);

        out.push_str(&term::section("bless", w, term::ON_BAR));
        self.head(w, out);
        out.push_str("\r\n");

        let (title, style) = match &self.run {
            Run::Confirm(_) => ("confirm".to_string(), term::ON_WARN),
            Run::Applied { .. } => ("applied".to_string(), term::ON_BAR),
            Run::Failed { .. } => ("stopped".to_string(), term::ON_DANGER),
            Run::Planned(p) if p.nothing_to_do() => ("plan".to_string(), term::ON_BAR),
            Run::Planned(p) => (format!("plan -- {} step(s)", p.steps.len()), term::ON_BAR),
            _ => ("plan".to_string(), term::ON_BAR),
        };
        out.push_str(&term::section(&title, w, style));
        self.body(w, rows, out);
    }

    fn head(&self, w: usize, out: &mut String) {
        if let Some(e) = &self.load {
            out.push_str(&super::status_text(
                &format!("cannot read the topology: {e}"),
                &format!("{}{}", term::BOLD, term::RED),
                w,
            ));
            out.push_str("\r\n");
            return;
        }
        let Some(wave) = self.waves.get(self.wave) else {
            out.push_str(&term::line(
                &format!("{}no Buildroot-N.M rounds on this machine", term::DIM),
                w,
            ));
            return;
        };
        out.push_str(&term::line(
            &format!(
                "{}generation{} {}   {}{} round(s) on disk{}",
                term::DIM,
                term::RESET,
                wave.generation,
                term::GREY,
                wave.rounds.len(),
                term::RESET
            ),
            w,
        ));

        match &self.run {
            Run::Planned(p) | Run::Confirm(p) | Run::Applied { plan: p, .. } => {
                out.push_str(&term::line(
                    &format!(
                        "{}tip{}        {}{}{}",
                        term::DIM,
                        term::RESET,
                        term::BOLD,
                        p.tip,
                        term::RESET
                    ),
                    w,
                ));
                out.push_str(&term::line(
                    &format!(
                        "{}proof{}      {} == {} == {} {}over {} targets{}",
                        term::DIM,
                        term::RESET,
                        p.triple[0],
                        short(&p.triple[1]),
                        short(&p.triple[2]),
                        term::GREY,
                        p.proved_over,
                        term::RESET
                    ),
                    w,
                ));
                if let Some(o) = &p.outgoing {
                    out.push_str(&term::line(
                        &format!("{}replacing{}  {o}", term::DIM, term::RESET),
                        w,
                    ));
                }
            }
            _ => {}
        }
    }

    fn body(&self, w: usize, rows: u16, out: &mut String) {
        let room = (rows as usize).saturating_sub(lines_drawn(out) + 5).max(1);
        match &self.run {
            Run::Idle => out.push_str(&term::line(
                &format!(
                    "{}press p to work out what blessing this generation still needs{}",
                    term::DIM,
                    term::RESET
                ),
                w,
            )),
            Run::Planning { .. } => out.push_str(&term::line(
                &format!("{}comparing the wave's rounds{}", term::DIM, term::RESET),
                w,
            )),
            Run::Planned(p) if p.nothing_to_do() => out.push_str(&term::line(
                &format!(
                    "{}{}already blessed; nothing to do{}",
                    term::BOLD,
                    term::GREEN,
                    term::RESET
                ),
                w,
            )),
            Run::Planned(p) | Run::Confirm(p) => {
                for (i, s) in p.steps.iter().enumerate().take(room) {
                    out.push_str(&term::line(
                        &format!("{}{}.{} {}", term::DIM, i + 1, term::RESET, s.describe()),
                        w,
                    ));
                }
                if matches!(self.run, Run::Confirm(_)) {
                    out.push_str("\r\n");
                    out.push_str(&term::section("apply all of the above?", w, term::ON_WARN));
                    if p.needs_restart() {
                        out.push_str(&term::line(
                            &format!(
                                "{}scratch_buildroot_repo is read only at startup; this needs \
                                 a dispatcher restart afterwards{}",
                                term::DIM,
                                term::RESET
                            ),
                            w,
                        ));
                    }
                }
            }
            Run::Applying { lines, .. } | Run::Applied { lines, .. } => {
                for l in lines.iter().rev().take(room).rev() {
                    out.push_str(&term::line(l, w));
                }
                if let Run::Applied { plan, .. } = &self.run {
                    out.push_str(&term::line(
                        &format!(
                            "{}{}{} blessed{}",
                            term::BOLD,
                            term::GREEN,
                            plan.tip,
                            term::RESET
                        ),
                        w,
                    ));
                    if plan.needs_restart() {
                        out.push_str(&term::line(
                            &format!(
                                "{}now run: systemctl restart dispatcher{}",
                                term::YELLOW,
                                term::RESET
                            ),
                            w,
                        ));
                    }
                }
            }
            Run::Failed { why, lines } => {
                for l in lines.iter().rev().take(room.saturating_sub(2)).rev() {
                    out.push_str(&term::line(l, w));
                }
                out.push_str(&super::status_text(
                    why,
                    &format!("{}{}", term::BOLD, term::RED),
                    w,
                ));
                out.push_str("\r\n");
            }
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        match &self.run {
            Run::Planning { .. } | Run::Applying { .. } => {
                super::keybar(&[("", "working")], cols)
            }
            Run::Confirm(_) => super::keybar(&[("y", "bless"), ("n", "cancel")], cols),
            Run::Planned(p) if !p.nothing_to_do() => super::keybar(
                &[
                    ("b", "bless"),
                    ("g", "re-plan"),
                    ("w", "wave"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            ),
            _ => super::keybar(
                &[
                    ("p", "plan"),
                    ("w", "wave"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            ),
        }
    }
}

fn short(name: &str) -> &str {
    name.strip_prefix("Buildroot-").unwrap_or(name)
}

fn lines_drawn(out: &str) -> usize {
    out.matches("\r\n").count()
}
