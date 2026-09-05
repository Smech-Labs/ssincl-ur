//! The signing tab. One list, one confirm dialog, one status line.

use crate::client::LayoutApi;
use crate::error::Error;
use crate::ops::key::{self, Need, RepoTrust};
use crate::term::{self, Key};
use std::io::Write;

pub struct App<'a> {
    api: &'a dyn LayoutApi,
    socket: String,
    rows: Vec<RepoTrust>,
    cursor: usize,
    status: Status,
    confirm: Option<key::Plan>,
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
}

impl<'a> App<'a> {
    pub fn new(api: &'a dyn LayoutApi, socket: String) -> App<'a> {
        App {
            api,
            socket,
            rows: Vec::new(),
            cursor: 0,
            status: Status::Note("loading".to_string()),
            confirm: None,
        }
    }

    pub fn refresh(&mut self) {
        match self.api.snapshot() {
            Ok(snap) => {
                self.rows = key::survey(&snap);
                self.rows.sort_by(|a, b| a.name.cmp(&b.name));
                self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
                let unkeyed = self
                    .rows
                    .iter()
                    .filter(|r| r.need() == Need::Unkeyed)
                    .count();
                self.status = if unkeyed == 0 {
                    Status::Note(format!("{} repos, all keyed", self.rows.len()))
                } else {
                    Status::Note(format!(
                        "{} repos, {unkeyed} awaiting a signing key",
                        self.rows.len()
                    ))
                };
            }
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    pub fn run(&mut self) -> std::io::Result<()> {
        self.refresh();
        loop {
            self.draw()?;
            let Some(k) = term::read_key()? else { continue };
            if self.confirm.is_some() {
                match k {
                    Key::Char('y') | Key::Char('Y') => self.commit(),
                    Key::Char('n') | Key::Char('N') | Key::Esc => {
                        self.confirm = None;
                        self.status = Status::Note("cancelled".to_string());
                    }
                    _ => {}
                }
                continue;
            }
            match k {
                Key::Char('q') | Key::Esc => return Ok(()),
                Key::Up | Key::Char('k') => self.cursor = self.cursor.saturating_sub(1),
                Key::Down | Key::Char('j') => {
                    if self.cursor + 1 < self.rows.len() {
                        self.cursor += 1;
                    }
                }
                Key::Char('g') => self.refresh(),
                Key::Char('r') => self.reload(),
                Key::Char('p') | Key::Enter => self.stage(),
                _ => {}
            }
        }
    }

    /// Build the plan and show it. Nothing is written until the operator
    /// answers the dialog; a refusal never becomes a dialog at all.
    fn stage(&mut self) {
        let Some(row) = self.rows.get(self.cursor) else {
            return;
        };
        let name = row.name.clone();
        match self.api.snapshot().and_then(|s| key::plan(&s, &name)) {
            Ok(p) => self.confirm = Some(p),
            Err(Error::Refused { reason }) => self.status = Status::Bad(reason),
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn commit(&mut self) {
        let Some(plan) = self.confirm.take() else {
            return;
        };
        match key::apply(&plan, self.api) {
            Ok(o) if o.loaded => {
                self.status = Status::Good(format!(
                    "{}: key installed and loaded, pubkey {}",
                    o.repo, o.public_key
                ));
                self.refresh();
            }
            Ok(o) => {
                self.status = Status::Bad(format!(
                    "{}: seed written to {} but the daemon still reports no key",
                    o.repo,
                    o.seed_path.display()
                ));
                self.refresh();
            }
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn reload(&mut self) {
        match key::reload(self.api) {
            Ok(_) => {
                self.status = Status::Good("reload-trust ok".to_string());
                self.refresh();
            }
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn draw(&self) -> std::io::Result<()> {
        let (cols, rows) = term::size();
        let w = cols as usize;
        let mut s = String::from(term::CLEAR);

        s.push_str(&format!(
            "{}dispatch-tui{}  signing{}  {}{}\r\n\r\n",
            term::BOLD,
            term::RESET,
            term::DIM,
            self.socket,
            term::RESET
        ));
        s.push_str(&format!(
            "{}  {:<24} {:<9} {:<11} {:<18} {}{}\r\n",
            term::DIM,
            "REPO",
            "NEED",
            "REALIZES",
            "FLOOR",
            "ANCHOR",
            term::RESET
        ));

        // Two header lines, a blank, the detail block and the key line.
        let room = (rows as usize).saturating_sub(10).max(3);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, r) in self.rows.iter().enumerate().skip(first).take(room) {
            let sel = i == self.cursor;
            let (badge, colour) = badge(r.need());
            let line = format!(
                "{:<24} {:<9} {:<11} {:<18} {}",
                trunc(&r.name, 24),
                badge,
                trunc(r.realizes.as_deref().unwrap_or("-"), 11),
                trunc(r.floor.as_deref().unwrap_or("-"), 18),
                if r.trust_root_present {
                    "ok"
                } else {
                    "missing"
                }
            );
            if sel {
                s.push_str(&format!(
                    "{}> {}{}\r\n",
                    term::REVERSE,
                    trunc(&line, w - 2),
                    term::RESET
                ));
            } else {
                s.push_str(&format!(
                    "  {}{}{}\r\n",
                    colour,
                    trunc(&line, w - 2),
                    term::RESET
                ));
            }
        }

        s.push_str("\r\n");
        if let Some(r) = self.rows.get(self.cursor) {
            match &r.seed_path {
                Some(p) => s.push_str(&format!(
                    "  {}seed{}  {}\r\n",
                    term::DIM,
                    term::RESET,
                    p.display()
                )),
                None => s.push_str(&format!(
                    "  {}seed{}  (this deployment gates no key directory)\r\n",
                    term::DIM,
                    term::RESET
                )),
            }
            s.push_str(&format!(
                "  {}anchor{}  {}\r\n",
                term::DIM,
                term::RESET,
                r.trust_root_path.display()
            ));
        }

        s.push_str("\r\n");
        if let Some(p) = &self.confirm {
            s.push_str(&format!(
                "{}{}  mint a signing key for {}?{}\r\n",
                term::BOLD,
                term::YELLOW,
                p.repo,
                term::RESET
            ));
            s.push_str(&format!("    write   {}\r\n", p.seed_path.display()));
            s.push_str(&format!(
                "    owner   uid {} gid {} (the daemon's user)\r\n",
                p.owner.0, p.owner.1
            ));
            s.push_str("    then    POST /api/v1/layout/reload-trust\r\n\r\n");
            s.push_str(&format!(
                "  {}y{} confirm    {}n{} cancel\r\n",
                term::BOLD,
                term::RESET,
                term::BOLD,
                term::RESET
            ));
        } else {
            s.push_str(&format!(
                "  {}up/down{} move   {}p{} provision   {}r{} reload-trust   \
                 {}g{} refresh   {}q{} quit\r\n",
                term::CYAN,
                term::RESET,
                term::CYAN,
                term::RESET,
                term::CYAN,
                term::RESET,
                term::CYAN,
                term::RESET,
                term::CYAN,
                term::RESET
            ));
        }

        s.push_str(&format!("\r\n  {}\r\n", self.status.render()));

        let mut out = std::io::stdout();
        out.write_all(s.as_bytes())?;
        out.flush()
    }
}

fn badge(n: Need) -> (&'static str, &'static str) {
    match n {
        Need::Ready => ("ready", term::GREEN),
        Need::Unkeyed => ("unkeyed", term::YELLOW),
        Need::Unloaded => ("unloaded", term::RED),
        Need::Mirror => ("mirror", term::DIM),
        Need::Ungated => ("ungated", term::DIM),
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    s.chars().take(n.saturating_sub(1)).collect::<String>() + "~"
}
