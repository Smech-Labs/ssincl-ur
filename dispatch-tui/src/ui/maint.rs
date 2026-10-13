//! The maintenance tab; override disarms after every action so the console never sits in it.

use crate::client::{Converge, MaintApi};
use crate::error::Error;
use crate::ops::maint::{self, Action, Health, Plan, RepoState};
use crate::term::{self, Key};

pub struct Maint {
    pub rows: Vec<RepoState>,
    /// Cached: the convergence call costs seconds and would stall every action.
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

    /// Full reload; a convergence failure degrades health to "?" and keeps the routing view usable.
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
                super::flag_cell(r.routes_primary(), "yes", "-", 4, term::GREEN, sel),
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
        let room = w.saturating_sub(term::MARGINS + 2).max(8);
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

/// Health in the table palette; working and waiting are ordinary, so plain.
fn health_colour(h: Health) -> &'static str {
    match h {
        Health::Idle => term::GREEN,
        Health::Stuck | Health::Error => term::RED,
        Health::Keyless => term::YELLOW,
        Health::Inert | Health::Unknown => term::GREY,
        Health::Working | Health::Waiting => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::{Fake, strip_ansi};

    fn tab(api: &Fake) -> Maint {
        let mut m = Maint::new();
        m.refresh(api);
        m
    }

    fn on(m: &mut Maint, name: &str) {
        m.cursor = m.rows.iter().position(|r| r.name == name).unwrap();
    }

    fn frame(m: &Maint, cols: u16) -> String {
        let mut s = String::new();
        m.frame(cols, 40, &mut s);
        s
    }

    #[test]
    fn the_status_line_and_keys_are_drawn() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        assert_eq!(
            m.status_line(80),
            format!("  {}2 repos, 2 job(s) running or pending{}", term::DIM, term::RESET)
        );
        assert!(strip_ansi(&m.keys(200)).contains("arm override"));
        m.armed = true;
        on(&mut m, "Buildroot-5.2");
        m.key(Key::Char('x'), &api);
        assert_eq!(m.keys(200), super::super::keybar(&[("y", "confirm"), ("n", "cancel")], 200));
    }

    #[test]
    fn n_and_esc_cancel_the_dialog() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        on(&mut m, "Buildroot-5.2");
        for no in [Key::Char('n'), Key::Char('N'), Key::Esc] {
            m.armed = true;
            m.key(Key::Char('x'), &api);
            assert!(m.confirm.is_some());
            m.key(no, &api);
            assert!(m.confirm.is_none());
            assert_eq!(m.status_text(), "cancelled");
        }
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn up_and_down_stay_inside_the_list() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        m.key(Key::Down, &api);
        assert_eq!(m.cursor, 1);
        m.key(Key::Char('j'), &api);
        assert_eq!(m.cursor, 1);
        m.key(Key::Up, &api);
        assert_eq!(m.cursor, 0);
        m.key(Key::Char('j'), &api);
        m.key(Key::Char('k'), &api);
        assert_eq!(m.cursor, 0);
    }

    #[test]
    fn the_selected_row_is_marked_and_its_detail_names_what_it_floors() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        let f = strip_ansi(&frame(&m, 120));
        assert!(f.contains("floor for Buildroot-5.2"), "{f}");
        on(&mut m, "Buildroot-5.2");
        let f = strip_ansi(&frame(&m, 120));
        let row = |name: &str| f.lines().find(|l| l.get(2..).is_some_and(|r| r.starts_with(name))).unwrap();
        assert!(row("Buildroot-5.2").starts_with("> "), "{f}");
        assert!(row("Buildroot-5.1").starts_with("  "), "{f}");
        assert!(!f.contains("floor for"), "{f}");
    }

    #[test]
    fn dialog_notes_wrap_under_their_own_indent() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        on(&mut m, "Buildroot-5.2");
        m.armed = true;
        m.key(Key::Char('x'), &api);
        let notes = m.confirm.as_ref().unwrap().notes.clone();
        assert!(notes.iter().any(|n| term::wrap(n, 24).len() > 1), "{notes:?}");
        let mut want = String::new();
        for n in &notes {
            for (i, l) in term::wrap(n, 24).into_iter().enumerate() {
                let prefix = if i == 0 {
                    format!("{}-{} ", term::DIM, term::RESET)
                } else {
                    "  ".to_string()
                };
                want.push_str(&term::line(&format!("{prefix}{l}"), 30));
            }
        }
        let f = frame(&m, 30);
        assert!(f.contains(&want), "{f:?}\n{want:?}");
    }

    #[test]
    fn health_takes_the_table_palette() {
        assert_eq!(health_colour(Health::Idle), term::GREEN);
        assert_eq!(health_colour(Health::Stuck), term::RED);
        assert_eq!(health_colour(Health::Error), term::RED);
        assert_eq!(health_colour(Health::Keyless), term::YELLOW);
        assert_eq!(health_colour(Health::Inert), term::GREY);
        assert_eq!(health_colour(Health::Unknown), term::GREY);
        assert_eq!(health_colour(Health::Working), "");
        assert_eq!(health_colour(Health::Waiting), "");
    }
}
