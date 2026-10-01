//! The maintenance tab: per-repo emergency operations, including the ones
//! the daemon refuses until `override` is set.
//!
//! Override is armed as a separate, visible gesture and disarms itself after
//! every committed action. Forcing a change past the converge gate is the
//! one thing here that can land mixed-lineage output in a repo, so it is
//! never a mode the console can be left sitting in.

use crate::client::{Converge, MaintApi};
use crate::error::Error;
use crate::ops::maint::{self, Action, Health, Plan, RepoState};
use crate::term::{self, Key};

pub struct Maint {
    pub rows: Vec<RepoState>,
    /// Last convergence status. Cached because the call costs seconds on
    /// this deployment (2.0s against 12ms for the rest of the view): the
    /// daemon loads every registry and walks the stage tree for it. Paying
    /// that after every action would put a two-second stall between
    /// confirming a delete and seeing that it happened.
    converge: Vec<Converge>,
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
        super::status_text(text, &colour, cols)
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
            converge: Vec::new(),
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
        self.rows = maint::survey(&snap, &jobs, &self.converge);
        self.rows.sort_by(|a, b| a.name.cmp(&b.name));
        self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        Ok(())
    }

    /// The full reload, including convergence. This is what `g` does and
    /// what the tab does when first opened.
    ///
    /// A convergence failure degrades the health column to "?" rather than
    /// emptying the list: the routing view is what the destructive actions
    /// read from, and it must stay usable when the expensive call does not.
    pub fn refresh(&mut self, api: &dyn MaintApi) {
        self.converge = api.converge_status().unwrap_or_default();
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
                let on = self.rows.get(self.cursor).is_some_and(|r| r.watch.all());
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
        if plan.action == Action::Cancel {
            let planned = self.runs_of(&plan.repo);
            if let Err(e) = self.reload_rows(api) {
                self.armed = false;
                self.status = Status::Bad(e.to_string());
                return;
            }
            if self.runs_of(&plan.repo) != planned {
                self.armed = false;
                self.status = Status::Bad(format!(
                    "the runs building into {} changed since the plan; nothing was \
                     cancelled. Re-plan with c.",
                    plan.repo
                ));
                return;
            }
        }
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

    fn runs_of(&self, repo: &str) -> Option<Vec<String>> {
        let row = self.rows.iter().find(|s| s.name == repo)?;
        let mut runs: Vec<String> = maint::distinct_runs(&row.in_flight)
            .iter()
            .map(|j| j.run_id.clone())
            .collect();
        runs.sort();
        Some(runs)
    }

    pub fn keys(&self, cols: usize) -> String {
        if self.confirm.is_some() {
            return super::keybar(&[("y", "confirm"), ("n", "cancel")], cols);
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
            s.push_str(&term::fill(
                "OVERRIDE ARMED -- the next action bypasses the converge gate",
                w,
                term::ON_DANGER,
            ));
            s.push_str("\r\n");
        }

        s.push_str(&term::section("topology", w, term::ON_BAR));
        s.push_str(&term::line(
            &super::head(&[
                ("REPO", super::W_REPO),
                ("REALIZES", super::W_REALIZES),
                ("FLOOR", super::W_FLOOR),
                ("STATE", 8),
                ("PRIM", 4),
                ("WATCH", 5),
                ("JOBS", 4),
                ("FLOOR FOR", 16),
            ]),
            w,
        ));

        let room = (rows as usize)
            .saturating_sub(if self.armed { 18 } else { 16 })
            .max(1);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, r) in self.rows.iter().enumerate().skip(first).take(room) {
            let sel = i == self.cursor;
            let jobs = r.in_flight.len();
            let line = format!(
                "{} {} {} {} {} {} {} {}",
                super::cell(&r.name, super::W_REPO, "", sel),
                super::opt_cell(r.realizes.as_deref(), super::W_REALIZES, sel),
                super::opt_cell(r.floor.as_deref(), super::W_FLOOR, sel),
                super::cell(r.health.word(), 8, health_colour(r.health), sel),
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
                    16,
                    sel,
                ),
            );
            s.push_str(&super::row(&line, w, sel));
        }
        s.push_str("\r\n");

        if let Some(p) = &self.confirm {
            self.dialog(p, w, s);
        } else if let Some(r) = self.rows.get(self.cursor) {
            s.push_str(&term::section(&r.name, w, term::ON_BAR));
            self.detail(r, w, s);
        }
    }

    pub fn status_line(&self, cols: usize) -> String {
        self.status.render(cols)
    }

    fn detail(&self, r: &RepoState, w: usize, s: &mut String) {
        if r.in_flight.is_empty() {
            s.push_str(&term::line(
                &format!("{}nothing is building into {}", term::DIM, r.name),
                w,
            ));
        } else {
            for j in maint::distinct_runs(&r.in_flight).iter().take(4) {
                s.push_str(&term::line(
                    &format!(
                        "{}{:<9}{}{} {} {}(run {})",
                        term::YELLOW,
                        j.state,
                        term::RESET,
                        j.repo,
                        j.recipe,
                        term::DIM,
                        j.run_id
                    ),
                    w,
                ));
            }
        }
        s.push_str(&term::line(
            &format!(
                "{}{:<9}{}{}",
                health_colour(r.health),
                r.health.word(),
                term::RESET,
                r.health_note
            ),
            w,
        ));
        if !r.floor_for.is_empty() {
            s.push_str(&term::line(
                &format!(
                    "{}floor for{} {}",
                    term::DIM,
                    term::RESET,
                    r.floor_for.join(", ")
                ),
                w,
            ));
        }
    }

    fn dialog(&self, p: &Plan, w: usize, s: &mut String) {
        s.push_str(&term::section("confirm", w, term::ON_WARN));
        s.push_str(&term::line(
            &format!("{}{}?{}", term::BOLD, p.summary, term::RESET),
            w,
        ));
        let room = w.saturating_sub(term::MARGIN * 2 + 2).max(8);
        for n in &p.notes {
            for (i, l) in term::wrap(n, room).into_iter().enumerate() {
                let prefix = if i == 0 {
                    format!("{}-{} ", term::DIM, term::RESET)
                } else {
                    "  ".to_string()
                };
                s.push_str(&term::line(&format!("{prefix}{l}"), w));
            }
        }
        if p.needs_override() {
            s.push_str(&term::line(
                &format!(
                    "{}the converge gate will refuse this: {} job(s) in flight{}",
                    term::RED,
                    p.blockers.len(),
                    term::RESET
                ),
                w,
            ));
            for j in maint::distinct_runs(&p.blockers).iter().take(4) {
                s.push_str(&term::line(
                    &format!("  {} {} {}(run {})", j.repo, j.recipe, term::DIM, j.run_id),
                    w,
                ));
            }
            if !self.armed {
                s.push_str(&term::line(
                    &format!(
                        "{}override is not armed -- cancel, press o, then retry{}",
                        term::RED,
                        term::RESET
                    ),
                    w,
                ));
            }
        }
        if self.armed {
            s.push_str(&term::fill(
                "this will be sent with override=true",
                w,
                term::ON_DANGER,
            ));
        }
    }
}

/// Health takes the table palette: green converged, yellow wants a
/// decision, red broken, grey not-applicable. `working` and `waiting` are
/// both ordinary activity and carry no alarm, so they stay plain -- the
/// JOBS count next to them is what actually constrains an action.
fn health_colour(h: Health) -> &'static str {
    match h {
        Health::Idle => term::GREEN,
        Health::Stuck | Health::Error => term::RED,
        Health::Keyless => term::YELLOW,
        Health::Inert | Health::Unknown => term::GREY,
        Health::Working | Health::Waiting => "",
    }
}
