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
    fn render(&self) -> String {
        match self {
            Status::Note(s) => format!("{}{s}{}", term::DIM, term::RESET),
            Status::Bad(s) => format!("{}{}{s}{}", term::BOLD, term::RED, term::RESET),
            Status::Good(s) => format!("{}{s}{}", term::GREEN, term::RESET),
        }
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

    pub fn keys(&self) -> String {
        if self.confirm.is_some() {
            return format!(
                "  {}y{} confirm    {}n{} cancel",
                term::BOLD,
                term::RESET,
                term::BOLD,
                term::RESET
            );
        }
        let c = term::CYAN;
        let r = term::RESET;
        format!(
            "  {c}up/down{r} move   {c}d{r} detach   {c}x{r} delete   {c}c{r} cancel builds   \
             {c}w{r} watch   {c}o{r} arm override   {c}g{r} refresh   {c}tab{r} next   {c}q{r} quit"
        )
    }

    pub fn frame(&self, cols: u16, rows: u16, s: &mut String) {
        let w = (cols as usize).max(8);

        if self.armed {
            s.push_str(&format!(
                "  {}{} OVERRIDE ARMED {} next action bypasses the converge gate\r\n\r\n",
                term::REVERSE,
                term::RED,
                term::RESET
            ));
        }

        s.push_str(&format!(
            "{}  {:<22} {:<10} {:<4} {:<17} {:<5} {:<8} {}{}\r\n",
            term::DIM,
            "REPO",
            "REALIZES",
            "PRIM",
            "FLOOR",
            "WATCH",
            "BUILDING",
            "FLOOR FOR",
            term::RESET
        ));

        let room = (rows as usize).saturating_sub(14).max(3);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, r) in self.rows.iter().enumerate().skip(first).take(room) {
            let line = format!(
                "{:<22} {:<10} {:<4} {:<17} {:<5} {:<8} {}",
                trunc(&r.name, 22),
                trunc(r.realizes.as_deref().unwrap_or("-"), 10),
                if r.primary { "yes" } else { "-" },
                trunc(r.floor.as_deref().unwrap_or("-"), 17),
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
            if i == self.cursor {
                s.push_str(&format!(
                    "{}> {}{}\r\n",
                    term::REVERSE,
                    trunc(&line, w.saturating_sub(2)),
                    term::RESET
                ));
            } else {
                s.push_str(&format!("  {}\r\n", trunc(&line, w.saturating_sub(2))));
            }
        }

        s.push_str("\r\n");
        if let Some(p) = &self.confirm {
            self.dialog(p, s);
        } else if let Some(r) = self.rows.get(self.cursor) {
            self.detail(r, s);
        }
        s.push_str(&format!("\r\n  {}\r\n", self.status.render()));
    }

    fn detail(&self, r: &RepoState, s: &mut String) {
        if r.in_flight.is_empty() {
            s.push_str(&format!(
                "  {}nothing is building into {}{}\r\n",
                term::DIM,
                r.name,
                term::RESET
            ));
        } else {
            for j in maint::distinct_runs(&r.in_flight).iter().take(4) {
                s.push_str(&format!(
                    "  {}{:<9}{}{} {} (run {})\r\n",
                    term::DIM,
                    j.state,
                    term::RESET,
                    j.repo,
                    j.recipe,
                    j.run_id
                ));
            }
        }
        if !r.floor_for.is_empty() {
            s.push_str(&format!(
                "  {}floor for{} {}\r\n",
                term::DIM,
                term::RESET,
                r.floor_for.join(", ")
            ));
        }
    }

    fn dialog(&self, p: &Plan, s: &mut String) {
        s.push_str(&format!(
            "{}{}  {}?{}\r\n",
            term::BOLD,
            term::YELLOW,
            p.summary,
            term::RESET
        ));
        for n in &p.notes {
            s.push_str(&format!("    - {n}\r\n"));
        }
        if p.needs_override() {
            s.push_str(&format!(
                "    {}! the converge gate will refuse this: {} job(s) in flight{}\r\n",
                term::RED,
                p.blockers.len(),
                term::RESET
            ));
            for j in maint::distinct_runs(&p.blockers).iter().take(4) {
                s.push_str(&format!(
                    "      {} {} (run {})\r\n",
                    j.repo, j.recipe, j.run_id
                ));
            }
            if !self.armed {
                s.push_str(&format!(
                    "    {}! override is not armed -- cancel, press o, then retry{}\r\n",
                    term::RED,
                    term::RESET
                ));
            }
        }
        if self.armed {
            s.push_str(&format!(
                "    {}{} this will be sent with override=true {}\r\n",
                term::REVERSE,
                term::RED,
                term::RESET
            ));
        }
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    s.chars().take(n.saturating_sub(1)).collect::<String>() + "~"
}
