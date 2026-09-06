//! The maintenance tab: per-repo emergency operations, including the ones
//! the daemon refuses until `override` is set.
//!
//! Override is armed as a separate, visible gesture and disarms itself after
//! every committed action. Forcing a change past the converge gate is the
//! one thing here that can land mixed-lineage output in a repo, so it is
//! never a mode the console can be left sitting in.

use crate::client::MaintApi;
use crate::error::Error;
use crate::ops::maint::{self, Action, Plan, RepoState};
use crate::term::{self, Key};

pub struct Maint {
    pub rows: Vec<RepoState>,
    pub cursor: usize,
    pub armed: bool,
    pub confirm: Option<Plan>,
    status: Status,
}

enum Status {
    Note(String),
    Bad(String),
    Good(String),
}

impl Status {
    /// Wrapped to the terminal, not truncated. A refusal names the remedy
    /// and is long on purpose; the half that gets cut is the half that says
    /// what to do next.
    fn render(&self, cols: usize) -> String {
        let (colour, text) = match self {
            Status::Note(s) => (term::DIM.to_string(), s),
            Status::Bad(s) => (format!("{}{}", term::BOLD, term::RED), s),
            Status::Good(s) => (term::GREEN.to_string(), s),
        };
        term::wrap(text, cols.saturating_sub(term::MARGIN * 2).max(8))
            .into_iter()
            .map(|l| format!("{}{colour}{l}{}", " ".repeat(term::MARGIN), term::RESET))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    fn text(&self) -> &str {
        match self {
            Status::Note(s) | Status::Bad(s) | Status::Good(s) => s,
        }
    }
}

impl Default for Maint {
    fn default() -> Maint {
        Maint {
            rows: Vec::new(),
            cursor: 0,
            armed: false,
            confirm: None,
            status: Status::Note("not loaded".to_string()),
        }
    }
}

impl Maint {
    pub fn new() -> Maint {
        Maint::default()
    }

    pub fn status_text(&self) -> &str {
        self.status.text()
    }

    /// Re-read the topology and the in-flight picture without touching the
    /// status line. Same split as the signing tab: an outcome is the only
    /// thing on screen saying what just happened.
    fn reload_rows(&mut self, api: &dyn MaintApi) -> Result<(), Error> {
        let snap = api.snapshot()?;
        let jobs = api.in_flight()?;
        self.rows = maint::survey(&snap, &jobs);
        self.rows.sort_by(|a, b| a.name.cmp(&b.name));
        self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        Ok(())
    }

    pub fn refresh(&mut self, api: &dyn MaintApi) {
        match self.reload_rows(api) {
            Ok(()) => {
                let building: usize = self.rows.iter().map(|r| r.in_flight.len()).sum();
                self.status = Status::Note(format!(
                    "{} repos, {building} job(s) running or pending",
                    self.rows.len()
                ));
            }
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    pub fn key(&mut self, k: Key, api: &dyn MaintApi) {
        if self.confirm.is_some() {
            match k {
                Key::Char('y') | Key::Char('Y') => self.commit(api),
                Key::Char('n') | Key::Char('N') | Key::Esc => {
                    self.confirm = None;
                    self.status = Status::Note("cancelled".to_string());
                }
                // Enter is deliberately not a confirm: the key that opens a
                // dialog must not also answer it.
                _ => {}
            }
            return;
        }
        match k {
            Key::Up | Key::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            Key::Down | Key::Char('j') => {
                if self.cursor + 1 < self.rows.len() {
                    self.cursor += 1;
                }
            }
            Key::Char('g') => self.refresh(api),
            Key::Char('o') => {
                self.armed = !self.armed;
                self.status = Status::Note(if self.armed {
                    "override armed for the next action only".to_string()
                } else {
                    "override disarmed".to_string()
                });
            }
            Key::Char('d') => self.stage(Action::Detach),
            Key::Char('x') => self.stage(Action::Delete),
            Key::Char('c') => self.stage(Action::Cancel),
            Key::Char('w') => {
                let on = self.rows.get(self.cursor).is_some_and(|r| r.watch.any());
                self.stage(if on { Action::Quiesce } else { Action::Resume });
            }
            _ => {}
        }
    }

    /// Build the plan and show it. A refusal never becomes a dialog.
    fn stage(&mut self, action: Action) {
        let Some(row) = self.rows.get(self.cursor) else {
            return;
        };
        let name = row.name.clone();
        match maint::plan(&self.rows, &name, action) {
            Ok(p) => self.confirm = Some(p),
            Err(Error::Refused { reason }) => self.status = Status::Bad(reason),
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn commit(&mut self, api: &dyn MaintApi) {
        let Some(plan) = self.confirm.take() else {
            return;
        };
        let force = self.armed;
        let Some(live) = self.rows.iter().find(|s| s.name == plan.repo).cloned() else {
            self.status = Status::Bad(format!("{} is no longer in the list", plan.repo));
            return;
        };
        let outcome = maint::apply(&plan, &live, api, force);
        // Disarm before anything else can go wrong: an armed override that
        // survives into the next action is how a forced delete happens by
        // accident.
        self.armed = false;
        let _ = self.reload_rows(api);
        self.status = match outcome {
            Ok(o) => Status::Good(format!(
                "{}{}",
                o.detail,
                if o.forced {
                    " (forced past the converge gate)"
                } else {
                    ""
                }
            )),
            Err(Error::Refused { reason }) => Status::Bad(reason),
            Err(e) => Status::Bad(e.to_string()),
        };
    }

    pub fn keys(&self, cols: usize) -> String {
        if self.confirm.is_some() {
            return format!(
                "  {}{} y {}{} confirm    {}{} n {}{} cancel{}",
                term::BOLD,
                term::REVERSE,
                term::RESET,
                term::CYAN,
                term::BOLD,
                term::REVERSE,
                term::RESET,
                term::CYAN,
                term::RESET
            );
        }
        super::keybar(
            &[
                ("up/down", "move"),
                ("d", "detach"),
                ("x", "delete"),
                ("c", "cancel builds"),
                ("w", "watch"),
                ("o", "arm override"),
                ("g", "refresh"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            cols,
        )
    }

    pub fn frame(&self, cols: u16, rows: u16, s: &mut String) {
        let w = (cols as usize).max(20);

        if self.armed {
            s.push_str(&format!(
                "  {}{} OVERRIDE ARMED {} {}the next action bypasses the converge gate{}\r\n",
                term::BOLD,
                term::ON_RED,
                term::RESET,
                term::RED,
                term::RESET
            ));
        }

        s.push_str(&term::pane_top("topology", w));
        s.push_str(&term::pane_row(
            &super::head(&[
                ("REPO", super::W_REPO),
                ("REALIZES", super::W_REALIZES),
                ("FLOOR", super::W_FLOOR),
                ("PRIM", 4),
                ("WATCH", 5),
                ("JOBS", 4),
                ("FLOOR FOR", 20),
            ]),
            w,
        ));

        let room = (rows as usize)
            .saturating_sub(if self.armed { 19 } else { 18 })
            .max(1);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, r) in self.rows.iter().enumerate().skip(first).take(room) {
            let sel = i == self.cursor;
            let jobs = r.in_flight.len();
            let line = format!(
                "{} {} {} {} {} {} {}",
                super::cell(&r.name, super::W_REPO, "", sel),
                super::opt_cell(r.realizes.as_deref(), super::W_REALIZES, sel),
                super::opt_cell(r.floor.as_deref(), super::W_FLOOR, sel),
                super::flag_cell(r.primary, "yes", "-", 4, term::GREEN, sel),
                super::flag_cell(r.watch.any(), "on", "off", 5, term::GREEN, sel),
                // A live job is what the converge gate cites, so it is the
                // one cell here that changes what an action will do.
                if jobs == 0 {
                    super::cell("-", 4, term::GREY, sel)
                } else {
                    super::cell(&jobs.to_string(), 4, term::YELLOW, sel)
                },
                super::opt_cell(
                    if r.floor_for.is_empty() {
                        None
                    } else {
                        Some(r.floor_for.join(", "))
                    }
                    .as_deref(),
                    20,
                    sel,
                ),
            );
            s.push_str(&term::pane_row(&super::row(&line, sel), w));
        }
        s.push_str(&term::pane_bottom(w));

        if let Some(p) = &self.confirm {
            self.dialog(p, w, s);
        } else if let Some(r) = self.rows.get(self.cursor) {
            s.push_str(&term::pane_top(&trunc(&r.name, 40), w));
            self.detail(r, w, s);
            s.push_str(&term::pane_bottom(w));
        }
    }

    pub fn status_line(&self, cols: usize) -> String {
        self.status.render(cols)
    }

    fn detail(&self, r: &RepoState, w: usize, s: &mut String) {
        let mut push = |line: String| {
            s.push_str(&term::pane_row(&line, w));
        };
        if r.in_flight.is_empty() {
            push(format!(
                "{}nothing is building into {}{}",
                term::DIM,
                r.name,
                term::RESET
            ));
        } else {
            for j in maint::distinct_runs(&r.in_flight).iter().take(4) {
                push(format!(
                    "{}{:<9}{}{} {} {}(run {}){}",
                    term::YELLOW,
                    j.state,
                    term::RESET,
                    j.repo,
                    j.recipe,
                    term::DIM,
                    j.run_id,
                    term::RESET
                ));
            }
        }
        if !r.floor_for.is_empty() {
            push(format!(
                "{}floor for{} {}",
                term::DIM,
                term::RESET,
                r.floor_for.join(", ")
            ));
        }
    }

    fn dialog(&self, p: &Plan, w: usize, s: &mut String) {
        s.push_str(&term::pane_top(
            &format!("{}{}confirm{}", term::BOLD, term::YELLOW, term::GREY),
            w,
        ));
        let mut push = |line: String| {
            s.push_str(&term::pane_row(&line, w));
        };
        push(format!(
            "{}{}{}?{}",
            term::BOLD,
            term::YELLOW,
            p.summary,
            term::RESET
        ));
        let room = term::pane_width(w).saturating_sub(6).max(8);
        for n in &p.notes {
            for (i, l) in term::wrap(n, room).into_iter().enumerate() {
                if i == 0 {
                    push(format!("{}-{} {l}", term::DIM, term::RESET));
                } else {
                    push(format!("  {l}"));
                }
            }
        }
        if p.needs_override() {
            push(format!(
                "{}! the converge gate will refuse this: {} job(s) in flight{}",
                term::RED,
                p.blockers.len(),
                term::RESET
            ));
            for j in maint::distinct_runs(&p.blockers).iter().take(4) {
                push(format!("    {} {} (run {})", j.repo, j.recipe, j.run_id));
            }
            if !self.armed {
                push(format!(
                    "{}! override is not armed -- cancel, press o, then retry{}",
                    term::RED,
                    term::RESET
                ));
            }
        }
        if self.armed {
            push(format!(
                "{}{} this will be sent with override=true {}",
                term::BOLD,
                term::ON_RED,
                term::RESET
            ));
        }
        s.push_str(&term::pane_bottom(w));
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    s.chars().take(n.saturating_sub(1)).collect::<String>() + "~"
}
