//! The console shell: tab bar, signing tab, confirm dialog and status line.

pub mod bless;
pub mod compare;
pub mod maint;
pub mod retain;
pub mod rollback;
pub mod services;
pub mod tokens;
pub mod verify;

use crate::client::MaintApi;
use crate::error::Error;
use crate::style;
use crate::ops::key::{self, Need, RepoTrust};
use crate::term::{self, Key};
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Services,
    Maint,
    Signing,
    Verify,
    Compare,
    Bless,
    Tokens,
    Rollback,
    Retain,
}

pub struct App<'a> {
    api: &'a dyn MaintApi,
    tab: Tab,
    verify: verify::Verify,
    compare: compare::Compare,
    bless: bless::Bless,
    maint: maint::Maint,
    services: services::Services,
    tokens: tokens::Tokens,
    rollback: rollback::Rollback,
    retain: retain::Retain,
    layout: deploy_env::Layout,
    socket: String,
    rows: Vec<RepoTrust>,
    cursor: usize,
    status: Status,
    confirm: Option<Pending>,
}

/// The signing tab's open dialog.
enum Pending {
    Provision(key::Plan),
    Seal(key::SealPlan),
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
        status_text(text, &colour, cols)
    }
}

impl<'a> App<'a> {
    pub fn new(api: &'a dyn MaintApi, socket: String, layout: deploy_env::Layout) -> App<'a> {
        App {
            api,
            tab: Tab::Services,
            verify: verify::Verify::new(layout.clone()),
            compare: compare::Compare::new(layout.clone()),
            bless: bless::Bless::new(layout.clone()),
            maint: maint::Maint::new(),
            services: services::Services::new(),
            tokens: tokens::Tokens::new(),
            rollback: rollback::Rollback::new(layout.clone()),
            retain: retain::Retain::new(layout.clone()),
            layout,
            socket,
            rows: Vec::new(),
            cursor: 0,
            status: Status::Note("loading".to_string()),
            confirm: None,
        }
    }

    /// Re-read the rows without overwriting the last action's outcome in the status line.
    fn reload_rows(&mut self) -> Result<(), Error> {
        let snap = self.api.snapshot()?;
        self.rows = key::survey(&snap);
        self.rows.sort_by(|a, b| a.name.cmp(&b.name));
        self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        Ok(())
    }

    pub fn refresh(&mut self) {
        match self.reload_rows() {
            Ok(()) => {
                let unkeyed = self
                    .rows
                    .iter()
                    .filter(|r| r.need() == Need::Unkeyed)
                    .count();
                let n = self.rows.len();
                let repos = if n == 1 { "repo" } else { "repos" };
                self.status = if unkeyed == 0 {
                    Status::Note(format!("{n} {repos}, all keyed"))
                } else {
                    Status::Note(format!("{n} {repos}, {unkeyed} awaiting a signing key"))
                };
            }
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    pub fn run(&mut self) -> std::io::Result<()> {
        self.refresh();
        self.enter_tab();
        loop {
            self.verify.pump();
            self.compare.pump();
            self.bless.pump(self.api);
            self.rollback.pump();
            self.retain.pump();
            if self.tab == Tab::Services {
                self.services.tick(&self.layout);
            }
            self.draw()?;
            // A sweep on the worker thread has to keep being serviced, so
            // input polls rather than blocks while one is running.
            let k = if self.busy() {
                term::wait_key(120)?
            } else if self.tab == Tab::Services {
                let ms = self.services.until_due().as_millis().clamp(1, i32::MAX as u128);
                term::wait_key(ms as i32)?
            } else {
                term::read_key()?
            };
            let Some(k) = k else { continue };
            if self.handle(k) {
                return Ok(());
            }
        }
    }

    fn busy(&self) -> bool {
        self.verify.running()
            || self.compare.running()
            || self.bless.running()
            || self.rollback.running()
            || self.retain.running()
    }

    /// Act on one key; true when it quits the console.
    fn handle(&mut self, k: Key) -> bool {
        // The tokens tab is a form: digits and letters are its input, so
        // it sees every key but Tab before the console-wide bindings do.
        if self.tab == Tab::Tokens && k != Key::Char('\t') {
            return self.tokens.key(k, &self.layout.keys()) == tokens::Outcome::Quit;
        }
        if self.tab == Tab::Rollback && self.rollback.typing() && k != Key::Char('\t') {
            self.rollback.key(k, self.api.as_layout());
            return false;
        }
        match k {
            Key::Char('\t') => {
                self.tab = match self.tab {
                    Tab::Services => Tab::Maint,
                    Tab::Maint => Tab::Signing,
                    Tab::Signing => Tab::Verify,
                    Tab::Verify => Tab::Compare,
                    Tab::Compare => Tab::Bless,
                    Tab::Bless => Tab::Tokens,
                    Tab::Tokens => Tab::Rollback,
                    Tab::Rollback => Tab::Retain,
                    Tab::Retain => Tab::Services,
                };
                self.enter_tab();
                return false;
            }
            Key::Char('1') => {
                self.tab = Tab::Services;
                self.enter_tab();
                return false;
            }
            Key::Char('2') => {
                self.tab = Tab::Maint;
                self.enter_tab();
                return false;
            }
            Key::Char('3') => {
                self.tab = Tab::Signing;
                return false;
            }
            Key::Char('4') => {
                self.tab = Tab::Verify;
                return false;
            }
            Key::Char('5') => {
                self.tab = Tab::Compare;
                self.enter_tab();
                return false;
            }
            Key::Char('6') => {
                self.tab = Tab::Bless;
                self.enter_tab();
                return false;
            }
            Key::Char('7') => {
                self.tab = Tab::Tokens;
                return false;
            }
            Key::Char('8') => {
                self.tab = Tab::Rollback;
                self.enter_tab();
                return false;
            }
            Key::Char('9') => {
                self.tab = Tab::Retain;
                self.enter_tab();
                return false;
            }
            _ => {}
        }
        if self.tab == Tab::Services {
            match k {
                // The dialog's own n/Esc closes it first, so a quit
                // keystroke can never double as an answer to it.
                Key::Char('q') | Key::Esc if !self.services.armed() => return true,
                _ => self.services.key(k, &self.layout),
            }
            return false;
        }
        if self.tab == Tab::Maint {
            match k {
                // `q` and Esc leave only when no dialog is open: the
                // dialog's own `n`/Esc closes it first, so a quit
                // keystroke can never double as an answer to it.
                Key::Char('q') | Key::Esc if self.maint.confirm.is_none() => return true,
                _ => self.maint.key(k, self.api),
            }
            return false;
        }
        if self.tab == Tab::Verify {
            match k {
                // The dialog's own n/Esc closes it first, so a quit
                // keystroke can never double as an answer to it.
                Key::Char('q') if !self.verify.armed() => return true,
                // Esc quits only when idle: mid-sweep it is far more
                // likely a stray escape sequence than an intent to
                // leave, and the run would be lost.
                Key::Esc if !self.verify.running() && !self.verify.armed() => {
                    return true;
                }
                _ => self.verify.key(k, self.api.as_layout()),
            }
            return false;
        }
        if self.tab == Tab::Compare {
            match k {
                Key::Char('q') => return true,
                // Esc quits only when idle, for the same reason the
                // verify tab does: mid-run it is far likelier a stray
                // escape sequence than an intent to leave.
                Key::Esc if !self.compare.running() => return true,
                _ => self.compare.key(k),
            }
            return false;
        }
        if self.tab == Tab::Rollback {
            match k {
                // The dialog's own n/Esc closes it first, so a quit
                // keystroke can never double as consent to roll back.
                Key::Char('q') if !self.rollback.running() && !self.rollback.armed() => return true,
                _ => self.rollback.key(k, self.api.as_layout()),
            }
            return false;
        }
        if self.tab == Tab::Retain {
            match k {
                // The dialog's own n/Esc closes it first, so a quit
                // keystroke can never double as consent to evict.
                Key::Char('q') | Key::Esc if !self.retain.running() && !self.retain.armed() => return true,
                _ => self.retain.key(k, self.api.as_layout()),
            }
            return false;
        }
        if self.tab == Tab::Bless {
            match k {
                // The dialog's own n/Esc closes it first, so a quit
                // keystroke can never double as consent to bless.
                Key::Char('q') | Key::Esc
                    if !self.bless.running() && !self.bless.armed() =>
                {
                    return true;
                }
                _ => self.bless.key(k),
            }
            return false;
        }
        if self.confirm.is_some() {
            match k {
                Key::Char('y') | Key::Char('Y') => self.commit(),
                Key::Char('n') | Key::Char('N') | Key::Esc => {
                    self.confirm = None;
                    self.status = Status::Note("cancelled".to_string());
                }
                _ => {}
            }
            return false;
        }
        match k {
            Key::Char('q') | Key::Esc => return true,
            Key::Up | Key::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            Key::Down | Key::Char('j') => {
                if self.cursor + 1 < self.rows.len() {
                    self.cursor += 1;
                }
            }
            Key::Char('g') => self.refresh(),
            Key::Char('r') => self.reload(),
            Key::Char('p') | Key::Enter => self.stage(),
            Key::Char('s') => self.stage_seal(),
            _ => {}
        }
        false
    }

    /// Load a tab's data the first time it is opened. The maintenance tab
    /// costs two extra API calls, so it is not paid for by an operator who
    /// only came to sign a repo.
    fn enter_tab(&mut self) {
        match self.tab {
            Tab::Maint if self.maint.rows.is_empty() => self.maint.refresh(self.api),
            Tab::Services => self.services.enter(&self.layout),
            Tab::Compare => self.compare.enter(),
            Tab::Bless => self.bless.enter(),
            Tab::Rollback => self.rollback.enter(),
            Tab::Retain => self.retain.enter(),
            _ => {}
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
            Ok(p) => self.confirm = Some(Pending::Provision(p)),
            Err(Error::Refused { reason }) => self.status = Status::Bad(reason),
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn stage_seal(&mut self) {
        let Some(row) = self.rows.get(self.cursor) else {
            return;
        };
        let name = row.name.clone();
        match self.api.snapshot().and_then(|s| key::seal_plan(&s, &name)) {
            Ok(p) => self.confirm = Some(Pending::Seal(p)),
            Err(Error::Refused { reason }) => self.status = Status::Bad(reason),
            Err(e) => self.status = Status::Bad(e.to_string()),
        }
    }

    fn commit(&mut self) {
        let plan = match self.confirm.take() {
            None => return,
            Some(Pending::Seal(p)) => return self.commit_seal(&p),
            Some(Pending::Provision(p)) => p,
        };
        let outcome = key::apply(&plan, self.api.as_layout());
        let _ = self.reload_rows();
        self.status = match outcome {
            Ok(o) if o.loaded => Status::Good(format!(
                "{}: key installed and loaded, pubkey {}",
                o.repo, o.public_key
            )),
            Ok(o) => Status::Bad(format!(
                "{}: seed written to {} but the daemon still reports no key",
                o.repo,
                o.seed_path.display()
            )),
            Err(e) => Status::Bad(e.to_string()),
        };
    }

    fn commit_seal(&mut self, plan: &key::SealPlan) {
        let outcome = key::seal(plan, self.api.as_layout());
        let _ = self.reload_rows();
        self.status = match outcome {
            Ok(o) if o.sealed => Status::Good(format!(
                "{}: sealed; {} shredded and trust reloaded",
                o.repo,
                o.seed_path.display()
            )),
            Ok(o) => Status::Bad(format!(
                "{}: {} shredded but the daemon does not read the repo as sealed",
                o.repo,
                o.seed_path.display()
            )),
            Err(e) => Status::Bad(e.to_string()),
        };
    }

    fn reload(&mut self) {
        let done = key::reload(self.api.as_layout());
        let _ = self.reload_rows();
        self.status = match done {
            Ok(rows) => {
                let keyed = rows.iter().filter(|r| r.need() == Need::Ready).count();
                Status::Good(format!(
                    "reload-trust ok; {keyed}/{} repos keyed",
                    rows.len()
                ))
            }
            Err(e) => Status::Bad(e.to_string()),
        };
    }

    fn draw(&self) -> std::io::Result<()> {
        let (cols, rows) = term::size();
        let mut out = std::io::stdout();
        out.write_all(self.frame(cols, rows).as_bytes())?;
        out.flush()
    }

    /// The whole screen as a string. Split out from `draw` so the states an
    /// operator actually acts on -- the confirm dialog above all -- can be
    /// asserted without a terminal.
    fn frame(&self, cols: u16, rows: u16) -> String {
        let w = (cols as usize).max(8);
        let mut s = String::from(term::CLEAR);

        s.push_str(&self.header(w));

        if self.tab == Tab::Verify {
            self.verify.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.verify.keys(w)));
            return s;
        }
        if self.tab == Tab::Compare {
            self.compare.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.compare.keys(w)));
            return s;
        }
        if self.tab == Tab::Bless {
            self.bless.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.bless.keys(w)));
            return s;
        }
        if self.tab == Tab::Retain {
            self.retain.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.retain.keys(w)));
            return s;
        }
        if self.tab == Tab::Rollback {
            self.rollback.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.rollback.keys(w)));
            return s;
        }
        if self.tab == Tab::Tokens {
            self.tokens.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.tokens.keys(w)));
            return s;
        }
        if self.tab == Tab::Services {
            self.services.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.services.keys(w)));
            s.push_str(&format!("\r\n{}\r\n", self.services.status_line(w)));
            return s;
        }
        if self.tab == Tab::Maint {
            self.maint.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.maint.keys(w)));
            s.push_str(&format!("\r\n{}\r\n", self.maint.status_line(w)));
            return s;
        }
        s.push_str(&term::section("repos", w, term::ON_BAR));
        s.push_str(&term::line(
            &head(&[
                ("REPO", W_REPO),
                ("REALIZES", W_REALIZES),
                ("FLOOR", W_FLOOR),
                ("NEED", 9),
                ("ANCHOR", 7),
            ]),
            w,
        ));

        // Title, blank, tab strip, blank, this section's heading and header,
        // the detail block and the key and status lines.
        let room = (rows as usize).saturating_sub(15).max(1);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, r) in self.rows.iter().enumerate().skip(first).take(room) {
            let sel = i == self.cursor;
            let (word, colour) = badge(r.need());
            let line = format!(
                "{} {} {} {} {}",
                cell(&r.name, W_REPO, "", sel),
                opt_cell(r.realizes.as_deref(), W_REALIZES, sel),
                opt_cell(r.floor.as_deref(), W_FLOOR, sel),
                cell(word, 9, colour, sel),
                {
                    let anchor = r.anchor(&self.layout);
                    let (a, fault) = anchor.word(r.federated);
                    let colour = match (anchor.present, fault) {
                        (true, _) => term::GREEN,
                        (false, true) => term::RED,
                        (false, false) => term::GREY,
                    };
                    cell(&a, 7, colour, sel)
                },
            );
            s.push_str(&row(&line, w, sel));
        }
        s.push_str("\r\n");

        if let Some(p) = &self.confirm {
            s.push_str(&term::section("confirm", w, term::ON_WARN));
            let dim = |k: &str, v: String| format!("{}{k}{}{v}", term::DIM, term::RESET);
            let lines = match p {
                Pending::Provision(p) => vec![
                    format!("{}mint a signing key for {}?{}", term::BOLD, p.repo, term::RESET),
                    dim("write", format!("   {}", p.seed_path.display())),
                    dim(
                        "owner",
                        format!("   uid {} gid {} (the daemon's user)", p.owner.0, p.owner.1),
                    ),
                    dim("then", "    POST /api/v1/layout/reload-trust".to_string()),
                ],
                Pending::Seal(p) => vec![
                    format!(
                        "{}seal {} at timestamp v{}? nothing can sign for it again{}",
                        term::BOLD,
                        p.repo,
                        p.timestamp,
                        term::RESET
                    ),
                    dim("shred", format!("   {}", p.seed_path.display())),
                    dim("then", "    POST /api/v1/layout/reload-trust".to_string()),
                    dim("after", "   no publish, retract or rollback into it".to_string()),
                ],
            };
            for l in lines {
                s.push_str(&term::line(&l, w));
            }
        } else if let Some(r) = self.rows.get(self.cursor) {
            s.push_str(&term::section(&r.name, w, term::ON_BAR));
            let seed = match &r.seed_path {
                Some(p) => p.display().to_string(),
                None => "(this deployment gates no key directory)".to_string(),
            };
            for l in [
                format!("{}seed{}    {seed}", term::DIM, term::RESET),
                format!(
                    "{}anchor{}  {}",
                    term::DIM,
                    term::RESET,
                    r.anchor(&self.layout).path.display()
                ),
            ] {
                s.push_str(&term::line(&l, w));
            }
        }

        s.push_str("\r\n");
        if self.confirm.is_some() {
            s.push_str(&keybar(&[("y", "confirm"), ("n", "cancel")], w));
            s.push_str("\r\n");
        } else {
            s.push_str(&keybar(
                &[
                    ("up/down", "move"),
                    ("p", "provision"),
                    ("s", "seal"),
                    ("r", "reload-trust"),
                    ("g", "refresh"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                w,
            ));
            s.push_str("\r\n");
        }

        s.push_str(&format!("\r\n{}\r\n", self.status.render(w)));
        s
    }

    /// Title line and the tab strip.
    fn header(&self, w: usize) -> String {
        let tabs: Vec<(&str, bool)> = [
            (Tab::Services, "1 services"),
            (Tab::Maint, "2 maintenance"),
            (Tab::Signing, "3 signing"),
            (Tab::Verify, "4 verify"),
            (Tab::Compare, "5 compare"),
            (Tab::Bless, "6 bless"),
            (Tab::Tokens, "7 tokens"),
            (Tab::Rollback, "8 rollback"),
            (Tab::Retain, "9 retention"),
        ]
        .into_iter()
        .map(|(tab, name)| (name, self.tab == tab))
        .collect();
        format!(
            "{}\r\n\r\n{}\r\n\r\n",
            style::title("dispatch-tui", &self.socket, w),
            style::chips(&tabs, w)
        )
    }
}

/// Shared widths, so REPO, REALIZES and FLOOR sit in the same columns on every tab.
pub(super) const W_REPO: usize = 22;
pub(super) const W_REALIZES: usize = 11;
pub(super) const W_FLOOR: usize = 18;

pub(super) use crate::style::{cell, flag_cell, head, opt_cell};

pub(super) fn row(line: &str, cols: usize, sel: bool) -> String {
    format!("{}\r\n", style::row(line, cols, sel))
}

pub(super) fn status_text(text: &str, colour: &str, cols: usize) -> String {
    style::status(text, colour, cols).join("\r\n")
}

fn keybar(keys: &[(&str, &str)], cols: usize) -> String {
    style::keybar(keys, cols).join("\r\n")
}

fn badge(n: Need) -> (&'static str, &'static str) {
    match n {
        Need::Ready => ("ready", term::GREEN),
        Need::Unkeyed => ("unkeyed", term::YELLOW),
        Need::Unloaded => ("unloaded", term::RED),
        // Neither is a problem and neither is actionable, so both take the
        // same grey as any other not-applicable cell.
        Need::Mirror => ("mirror", term::GREY),
        Need::Seed => ("seed", term::GREY),
        Need::Sealed => ("sealed", term::GREY),
        Need::Ungated => ("ungated", term::GREY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{
        Converge, InFlight, LayoutApi, RepoCreate, RepoPatch, RoundOutcome, Snapshot,
    };
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    /// A mutating daemon stand-in enforcing the converge gate and the live-floor check.
    pub(super) struct Fake {
        snap: RefCell<Snapshot>,
        pub jobs: RefCell<Vec<InFlight>>,
        honest_reload: bool,
        reloads: Cell<u32>,
        /// Every mutating call, as "verb name force".
        pub calls: RefCell<Vec<String>>,
        /// How many times the expensive convergence call was made.
        pub converges: Cell<u32>,
    }

    impl Fake {
        pub(super) fn new(dir: &Path, name: &str, keyed: bool) -> Fake {
            Fake::from_json(&format!(
                r#"{{"registries":[],"repos":[{{
                    "name":"{name}","root":"/repos/{name}","kind":"native",
                    "realizes":"buildroot","primary":true,"scratch_floor":false,
                    "buildroot_repo":"Buildroot-4.5",
                    "watch":{{"upstream":true,"cve":true,"bump":true,"malware":true}},
                    "trust":{{"trust_root_path":"/trust/{name}.root.json",
                             "has_signing_key":{keyed},"trust_root_present":false,
                             "signing_key_path":"{}/{name}.seed"}}}}]}}"#,
                dir.display()
            ))
        }

        pub(super) fn from_json(json: &str) -> Fake {
            Fake {
                snap: RefCell::new(serde_json::from_str(json).expect("fixture parses")),
                jobs: RefCell::new(Vec::new()),
                honest_reload: true,
                reloads: Cell::new(0),
                calls: RefCell::new(Vec::new()),
                converges: Cell::new(0),
            }
        }

        /// The two-repo shape this tool was built for: 5.2 floors on 5.1,
        /// 5.1 is the registry's primary, and both realize `buildroot`.
        pub(super) fn stuck_buildroot() -> Fake {
            let repo = |name: &str, primary: bool, floor: &str| {
                format!(
                    r#"{{"name":"{name}","root":"/repos/{name}","kind":"native",
                        "realizes":"buildroot","primary":{primary},"scratch_floor":false,
                        "buildroot_repo":"{floor}",
                        "watch":{{"upstream":false,"cve":false,"bump":false,"malware":false}},
                        "trust":{{"trust_root_path":"/t/{name}.json","has_signing_key":true,
                                 "trust_root_present":true}}}}"#
                )
            };
            let f = Fake::from_json(&format!(
                r#"{{"registries":[],"repos":[{},{}]}}"#,
                repo("Buildroot-5.1", true, "Buildroot-4.5"),
                repo("Buildroot-5.2", false, "Buildroot-5.1")
            ));
            // A run on each: 5.2's blast radius excludes its own floor, so one job would leave it ungated.
            f.jobs.borrow_mut().extend([
                InFlight {
                    job_id: "job-1".into(),
                    run_id: "run-1".into(),
                    repo: "Buildroot-5.1".into(),
                    recipe: "zstd".into(),
                    state: "running".into(),
                },
                InFlight {
                    job_id: "job-2".into(),
                    run_id: "run-2".into(),
                    repo: "Buildroot-5.2".into(),
                    recipe: "python".into(),
                    state: "pending".into(),
                },
            ]);
            f
        }

        fn deaf(mut self) -> Fake {
            self.honest_reload = false;
            self
        }

        /// Repos whose in-flight builds the gate weighs: the target plus
        /// everything that floors on it, transitively.
        fn radius(&self, name: &str) -> Vec<String> {
            let snap = self.snap.borrow();
            let mut out = vec![name.to_string()];
            let mut i = 0;
            while i < out.len() {
                let cur = out[i].clone();
                for r in &snap.repos {
                    if r.buildroot_repo.as_deref() == Some(cur.as_str()) && !out.contains(&r.name) {
                        out.push(r.name.clone());
                    }
                }
                i += 1;
            }
            out
        }

        fn gate(&self, name: &str, force: bool) -> Result<(), Error> {
            if force {
                return Ok(());
            }
            let radius = self.radius(name);
            let n = self
                .jobs
                .borrow()
                .iter()
                .filter(|j| radius.contains(&j.repo))
                .count();
            if n == 0 {
                return Ok(());
            }
            Err(Error::Api {
                method: "PATCH".into(),
                path: format!("/api/v1/layout/repos/{name}"),
                status: 409,
                body: format!("topology change refused: {n} still converging"),
            })
        }
    }

    impl LayoutApi for Fake {
        fn snapshot(&self) -> Result<Snapshot, Error> {
            Ok(self.snap.borrow().clone())
        }

        fn reload_trust(&self) -> Result<Snapshot, Error> {
            self.reloads.set(self.reloads.get() + 1);
            let mut snap = self.snapshot()?;
            if self.honest_reload {
                for r in &mut snap.repos {
                    if let Some(p) = &r.trust.signing_key_path {
                        r.trust.has_signing_key = Path::new(p).exists();
                    }
                }
            }
            *self.snap.borrow_mut() = snap.clone();
            Ok(snap)
        }

        fn install_root(&self, _: &str, _: &[u8]) -> Result<crate::client::RootInstalled, Error> {
            unreachable!("the console has no install-root action")
        }
    }

    impl MaintApi for Fake {
        fn as_layout(&self) -> &dyn LayoutApi {
            self
        }

        fn in_flight(&self) -> Result<Vec<InFlight>, Error> {
            Ok(self.jobs.borrow().clone())
        }

        fn converge_status(&self) -> Result<Vec<Converge>, Error> {
            self.converges.set(self.converges.get() + 1);
            Ok(self
                .snap
                .borrow()
                .repos
                .iter()
                .filter(|r| r.realizes.is_some())
                .map(|r| Converge {
                    repo: r.name.clone(),
                    built: 10,
                    ..Default::default()
                })
                .collect())
        }

        fn patch_repo(
            &self,
            name: &str,
            patch: &RepoPatch,
            force: bool,
        ) -> Result<Snapshot, Error> {
            self.calls
                .borrow_mut()
                .push(format!("patch {name} {force}"));
            self.gate(name, force)?;
            {
                let mut snap = self.snap.borrow_mut();
                let r = snap
                    .repos
                    .iter_mut()
                    .find(|r| r.name == name)
                    .expect("patched repo exists");
                if let Some(v) = &patch.realizes {
                    r.realizes = v.clone();
                }
                if let Some(v) = &patch.buildroot_repo {
                    r.buildroot_repo = v.clone();
                }
                if let Some(v) = patch.primary {
                    r.primary = v;
                }
                if let Some(v) = patch.watch_upstream {
                    r.watch.upstream = v;
                }
                if let Some(v) = patch.watch_cve {
                    r.watch.cve = v;
                }
                if let Some(v) = patch.watch_bump {
                    r.watch.bump = v;
                }
                if let Some(v) = patch.watch_malware {
                    r.watch.malware = v;
                }
            }
            self.snapshot()
        }

        fn delete_repo(&self, name: &str, force: bool) -> Result<Snapshot, Error> {
            self.calls
                .borrow_mut()
                .push(format!("delete {name} {force}"));
            let floored: Vec<String> = self
                .snap
                .borrow()
                .repos
                .iter()
                .filter(|r| r.buildroot_repo.as_deref() == Some(name))
                .map(|r| r.name.clone())
                .collect();
            // The live-floor check runs before the gate and override never
            // reaches it -- the same order the daemon uses.
            if !floored.is_empty() {
                return Err(Error::Api {
                    method: "DELETE".into(),
                    path: format!("/api/v1/layout/repos/{name}"),
                    status: 409,
                    body: format!(
                        "stage repo {name} is a live floor for: {}",
                        floored.join(", ")
                    ),
                });
            }
            self.gate(name, force)?;
            self.snap.borrow_mut().repos.retain(|r| r.name != name);
            self.snapshot()
        }

        fn create_repo(&self, new: &RepoCreate) -> Result<Snapshot, Error> {
            self.calls
                .borrow_mut()
                .push(format!("create {} false", new.name));
            let mut snap = self.snap.borrow_mut();
            snap.repos.push(serde_json::from_value(serde_json::json!({
                "name": new.name, "root": new.root, "kind": "native",
                "primary": new.primary, "scratch_floor": false,
                "buildroot_repo": new.buildroot_repo,
                "watch": {"upstream": false, "cve": false, "bump": false, "malware": false},
                "trust": {"trust_root_path": new.trust_root_path,
                          "has_signing_key": true, "trust_root_present": true}
            })).expect("fixture repo parses"));
            Ok(snap.clone())
        }

        fn round(&self, registry: &str, s1: &str, s2: &str) -> Result<RoundOutcome, Error> {
            self.calls
                .borrow_mut()
                .push(format!("round {registry} {s1} {s2}"));
            Ok(RoundOutcome::FixedPoint {
                total: 1,
                attestation: format!("/repos/{s2}/attestations/01TEST.toml").into(),
            })
        }

        fn cancel_run(&self, job_id: &str) -> Result<(), Error> {
            self.calls.borrow_mut().push(format!("cancel {job_id}"));
            let run = self
                .jobs
                .borrow()
                .iter()
                .find(|j| j.job_id == job_id)
                .map(|j| j.run_id.clone());
            if let Some(run) = run {
                self.jobs.borrow_mut().retain(|j| j.run_id != run);
            }
            Ok(())
        }
    }

    /// The signing tab, which is no longer the one the console opens on.
    fn app<'a>(api: &'a Fake) -> App<'a> {
        let mut a = App::new(
            api,
            "/run/dispatcher/api.sock".to_string(),
            deploy_env::Layout::default(),
        );
        a.refresh();
        a.tab = Tab::Signing;
        a
    }

    /// The shared fields land in the same columns, asserted on what is drawn.
    #[test]
    fn the_shared_columns_line_up_across_tabs() {
        let api = Fake::stuck_buildroot();
        let mut a = app(&api);
        a.maint.refresh(&api);

        let header_of = |a: &App| -> String {
            strip_ansi(&a.frame(100, 24))
                .lines()
                // "REPOS" is the section heading band, not the table header.
                .find(|l| l.contains("REALIZES"))
                .expect("a header row")
                .to_string()
        };
        a.tab = Tab::Maint;
        let maint = header_of(&a);
        a.tab = Tab::Signing;
        let signing = header_of(&a);

        for col in ["REPO", "REALIZES", "FLOOR"] {
            assert_eq!(
                maint.find(col),
                signing.find(col),
                "{col} sits in a different column on each tab\n{maint}\n{signing}"
            );
        }
        // ...and the rows under them, not just the headers.
        let row_of = |a: &App| -> String {
            strip_ansi(&a.frame(100, 24))
                .lines()
                .find(|l| l.contains("Buildroot-5.1  "))
                .expect("a data row")
                .to_string()
        };
        a.tab = Tab::Maint;
        let maint = row_of(&a);
        a.tab = Tab::Signing;
        let signing = row_of(&a);
        assert_eq!(maint.find("buildroot "), signing.find("buildroot "));
        assert_eq!(maint.find("Buildroot-4.5"), signing.find("Buildroot-4.5"));
    }

    #[test]
    fn the_console_opens_on_the_services_tab() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let a = App::new(&api, "/s".to_string(), deploy_env::Layout::default());
        assert_eq!(a.tab, Tab::Services);
        let plain = strip_ansi(&a.frame(100, 40));
        assert!(plain.contains("1 services"), "{plain}");
        assert!(plain.contains("2 maintenance"), "{plain}");
        assert!(plain.contains("3 signing"), "{plain}");
        assert!(plain.contains("4 verify"), "{plain}");
        assert!(plain.contains("5 compare"), "{plain}");
        assert!(plain.contains("6 bless"), "{plain}");
    }

    fn status_text(a: &App) -> String {
        match &a.status {
            Status::Note(s) | Status::Bad(s) | Status::Good(s) => s.clone(),
        }
    }

    #[test]
    fn the_list_shows_a_repo_that_is_awaiting_a_key() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let a = app(&api);
        let f = a.frame(100, 40);
        assert!(f.contains("Buildroot-5.1"), "{f}");
        assert!(f.contains("unkeyed"), "{f}");
        assert!(status_text(&a).contains("1 awaiting a signing key"));
    }

    #[test]
    fn provisioning_opens_a_dialog_naming_the_file_and_the_owner() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = app(&api);
        a.stage();
        assert!(a.confirm.is_some(), "no dialog opened");
        let f = a.frame(100, 40);
        assert!(f.contains("mint a signing key for Buildroot-5.1?"), "{f}");
        assert!(f.contains("Buildroot-5.1.seed"), "{f}");
        assert!(f.contains("the daemon's user"), "{f}");
        assert!(f.contains("y"), "{f}");
        // Staging is preflight only; nothing has been written.
        assert!(!d.path().join("Buildroot-5.1.seed").exists());
    }

    #[test]
    fn confirming_installs_the_key_and_reports_the_public_half() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = app(&api);
        a.stage();
        a.commit();
        assert!(matches!(a.status, Status::Good(_)), "{}", status_text(&a));
        assert!(d.path().join("Buildroot-5.1.seed").exists());
        assert!(a.confirm.is_none(), "the dialog should close");
        assert_eq!(api.reloads.get(), 1);
        let msg = status_text(&a);
        assert!(msg.contains("installed and loaded"), "{msg}");
        // The list refreshed, so the badge is no longer `unkeyed`.
        assert!(!a.frame(100, 40).contains("unkeyed"));
    }

    #[test]
    fn a_refused_repo_never_opens_a_dialog() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Sandcastle-Base", true);
        let mut a = app(&api);
        a.stage();
        assert!(a.confirm.is_none(), "a refusal must not become a dialog");
        assert!(matches!(a.status, Status::Bad(_)));
        assert!(status_text(&a).contains("already has a signing key"));
    }

    #[test]
    fn a_seed_the_daemon_does_not_load_is_not_reported_as_success() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false).deaf();
        let mut a = app(&api);
        a.stage();
        a.commit();
        assert!(
            d.path().join("Buildroot-5.1.seed").exists(),
            "the seed landed"
        );
        assert!(matches!(a.status, Status::Bad(_)), "{}", status_text(&a));
        assert!(status_text(&a).contains("still reports no key"));
    }

    #[test]
    fn cancelling_leaves_the_key_directory_untouched() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = app(&api);
        a.stage();
        a.confirm = None;
        assert!(!d.path().join("Buildroot-5.1.seed").exists());
        assert_eq!(api.reloads.get(), 0);
    }

    #[test]
    fn sealing_names_the_seed_and_shreds_it_only_on_yes() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("Buildroot-1.5");
        std::fs::create_dir_all(&root).unwrap();
        let (_, private) = pkg_sign::generate();
        let hex = hex::encode(private.to_bytes().as_slice());
        let signer =
            pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
        repo_server::Repo::open(&root)
            .unwrap()
            .publish_layer(&[], Some(&repo_server::PinSet::default()), Some(&signer))
            .unwrap();
        let seed = d.path().join("Buildroot-1.5.seed");
        std::fs::write(&seed, format!("{hex}\n")).unwrap();
        let api = Fake::from_json(&format!(
            r#"{{"registries":[],"repos":[{{"name":"Buildroot-1.5","root":"{}","kind":"native",
                "trust":{{"trust_root_path":"/t.json","has_signing_key":true,
                         "signing_key_path":"{}"}}}}]}}"#,
            root.display(),
            seed.display()
        ));
        let mut a = app(&api);
        a.handle(Key::Char('s'));
        let f = strip_ansi(&a.frame(120, 40));
        assert!(f.contains("seal Buildroot-1.5 at timestamp v"), "{f}");
        assert!(f.contains("Buildroot-1.5.seed"), "{f}");
        assert!(seed.exists(), "staging wrote something");

        a.handle(Key::Char('y'));
        assert!(matches!(a.status, Status::Good(_)), "{}", status_text(&a));
        assert!(!seed.exists());
        assert!(strip_ansi(&a.frame(120, 40)).contains("sealed"));
    }

    #[test]
    fn a_repo_that_still_realizes_a_registry_never_opens_a_seal_dialog() {
        let api = Fake::stuck_buildroot();
        let mut a = app(&api);
        a.handle(Key::Char('s'));
        assert!(a.confirm.is_none());
        assert!(status_text(&a).contains("realizes buildroot"), "{}", status_text(&a));
    }

    #[test]
    fn a_terminal_too_narrow_to_draw_does_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = app(&api);
        a.stage();
        for (c, r) in [(1u16, 1u16), (2, 3), (8, 10), (400, 200)] {
            let _ = a.frame(c, r);
        }
    }

    /// Drop SGR escapes so a test can reason about what is actually drawn.
    pub(super) fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c != '\x1b' {
                out.push(c);
                continue;
            }
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        }
        out
    }

    /// A band that stops short of the right edge reads as a highlight on
    /// its text rather than as the boundary of a block -- which is the only
    /// thing delineating blocks now that nothing is drawn with characters.
    #[test]
    fn every_band_spans_the_terminal_on_every_tab() {
        let api = Fake::stuck_buildroot();
        let mut a = app(&api);
        a.maint.refresh(&api);
        a.maint.armed = true;
        for tab in [
            Tab::Maint,
            Tab::Services,
            Tab::Signing,
            Tab::Verify,
            Tab::Compare,
            Tab::Bless,
        ] {
            a.tab = tab;
            let f = a.frame(100, 40);
            let mut bands = 0;
            for line in f.split("\r\n") {
                let painted = [term::ON_BAR, term::ON_SEL, term::ON_WARN, term::ON_DANGER]
                    .iter()
                    .any(|st| line.starts_with(st));
                if !painted {
                    continue;
                }
                bands += 1;
                assert_eq!(
                    term::visible_len(line),
                    100,
                    "band stops short on {tab:?}: {line:?}"
                );
            }
            assert!(bands > 0, "{tab:?} drew no bands at all");
        }
    }

    #[test]
    fn every_tab_fits_an_eighty_column_terminal() {
        let api = Fake::stuck_buildroot();
        let mut a = app(&api);
        a.maint.refresh(&api);
        a.maint.armed = true;
        a.maint.key(term::Key::Char('x'), &api);
        for tab in [
            Tab::Maint,
            Tab::Services,
            Tab::Signing,
            Tab::Verify,
            Tab::Compare,
            Tab::Bless,
        ] {
            a.tab = tab;
            let f = a.frame(80, 40);
            for line in f.strip_prefix(term::CLEAR).unwrap().split("\r\n") {
                assert!(
                    term::visible_len(line) <= 80,
                    "overflows 80 columns: {line:?}"
                );
            }
        }
    }

    /// A refusal is the longest text this console shows and the most
    /// important: it names the remedy. It has to wrap into the terminal
    /// rather than run off the right edge or be cut mid-sentence.
    #[test]
    fn a_long_refusal_wraps_into_the_terminal() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Sandcastle-Base", true);
        let mut a = app(&api);
        a.stage();
        let f = a.frame(80, 40);
        for line in f.strip_prefix(term::CLEAR).unwrap().split("\r\n") {
            assert!(
                term::visible_len(line) <= 80,
                "line runs off an 80-column terminal: {line:?}"
            );
        }
        let plain = strip_ansi(&f);
        assert!(plain.contains("already has a signing key"), "{plain}");
        // The remedy is the half that a truncation would have eaten.
        assert!(plain.contains("every client breaks"), "{plain}");
    }
}

#[cfg(test)]
mod health_tab_tests {
    use super::maint::Maint;
    use super::tests::Fake;
    use crate::term::Key;

    fn tab(api: &Fake) -> Maint {
        let mut m = Maint::new();
        m.refresh(api);
        m
    }

    /// The point of the column: an operator scanning the list sees which
    /// repos are busy and which are not moving, without selecting each one
    /// to read its detail line.
    #[test]
    fn the_list_shows_each_repos_state_without_selecting_it() {
        let api = Fake::stuck_buildroot();
        let m = tab(&api);
        let mut s = String::new();
        m.frame(120, 40, &mut s);
        let plain = super::tests::strip_ansi(&s);
        assert!(plain.contains("STATE"), "{plain}");
        // Both rows are visible and both carry a word, not just the
        // selected one.
        assert_eq!(plain.matches("working").count(), 3, "{plain}");
    }

    /// The convergence call costs seconds. Paying it after every action
    /// would put a stall between confirming a delete and seeing it happen,
    /// so only an explicit refresh re-fetches it.
    #[test]
    fn an_action_does_not_re_fetch_convergence() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        assert_eq!(api.converges.get(), 1, "the first load fetches it once");

        m.armed = true;
        m.cursor = m
            .rows
            .iter()
            .position(|r| r.name == "Buildroot-5.2")
            .expect("repo in list");
        m.key(Key::Char('x'), &api);
        m.key(Key::Char('y'), &api);
        assert_eq!(api.converges.get(), 1, "an action must not re-fetch it");

        m.key(Key::Char('g'), &api);
        assert_eq!(api.converges.get(), 2, "refresh must re-fetch it");
    }
}

#[cfg(test)]
mod verify_tab_tests {
    use super::verify::Verify;
    use crate::term;

    fn tab() -> Verify {
        Verify::new(deploy_env::Layout::default())
    }

    fn api() -> super::tests::Fake {
        super::tests::Fake::from_json(r#"{"registries":[],"repos":[]}"#)
    }

    #[test]
    fn the_idle_tab_names_the_preset_and_what_it_will_cost() {
        let v = tab();
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("quick"), "{s}");
        assert!(s.contains("seconds"), "{s}");
        assert!(s.contains("nothing has been verified yet"), "{s}");
    }

    #[test]
    fn cycling_the_preset_changes_the_stated_cost() {
        let mut v = tab();
        assert_eq!(v.preset.label(), "quick");
        v.key(term::Key::Char('p'), &api());
        assert_eq!(v.preset.label(), "pins");
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("minutes"), "{s}");
        v.key(term::Key::Char('p'), &api());
        v.key(term::Key::Char('p'), &api());
        assert_eq!(v.preset.label(), "quick", "preset should cycle");
    }

    #[test]
    fn turning_contents_on_says_it_costs_hours() {
        let mut v = tab();
        assert!(!v.contents);
        v.key(term::Key::Char('c'), &api());
        assert!(v.contents);
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("hours"), "an hours-long run must say so: {s}");
    }

    #[test]
    fn an_idle_tab_offers_verify_and_a_running_one_does_not() {
        let v = tab();
        assert!(v.keys(100).contains("verify"));
        assert!(!v.running());
    }

    /// Drives the worker thread for real; no topology makes it fail fast and deterministically.
    #[test]
    fn a_run_that_cannot_read_the_topology_reports_failure_rather_than_silence() {
        let mut v = Verify::new(deploy_env::Layout::under("/nonexistent-dispatch-tui-test"));
        v.key(term::Key::Char('v'), &api());
        assert!(v.running(), "pressing v should start a run");
        for _ in 0..2000 {
            v.pump();
            if !v.running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!v.running(), "the run never completed");
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("could not run"), "{s}");
    }

    #[test]
    fn pump_on_an_idle_tab_is_a_no_op() {
        let mut v = tab();
        v.pump();
        assert!(!v.running());
    }

    #[test]
    fn no_terminal_size_makes_the_verify_tab_panic() {
        let mut v = tab();
        v.key(term::Key::Char('c'), &api());
        for (c, r) in [(1u16, 1u16), (2, 3), (20, 12), (400, 200)] {
            let mut s = String::new();
            v.frame(c, r, &mut s);
        }
    }
}

#[cfg(test)]
mod maint_tab_tests {
    use super::maint::Maint;
    use super::tests::Fake;
    use crate::ops::maint::Action;
    use crate::term::Key;

    fn tab(api: &Fake) -> Maint {
        let mut m = Maint::new();
        m.refresh(api);
        m
    }

    fn select(m: &mut Maint, name: &str) {
        m.cursor = m
            .rows
            .iter()
            .position(|r| r.name == name)
            .expect("repo in list");
    }

    #[test]
    fn the_list_shows_routing_and_what_is_building() {
        let api = Fake::stuck_buildroot();
        let m = tab(&api);
        let mut s = String::new();
        m.frame(120, 40, &mut s);
        assert!(s.contains("Buildroot-5.1"), "{s}");
        assert!(s.contains("buildroot"), "{s}");
        // 5.2 floors on 5.1, so 5.1's row names it.
        assert!(s.contains("Buildroot-5.2"), "{s}");
        assert!(m.status_text().contains("2 job(s) running or pending"));
    }

    /// The exact wall the operator hit: deleting the floor of a live repo.
    /// It must be refused locally, name the dependent, and say plainly that
    /// override is not the answer -- otherwise the next thing tried is `o`.
    #[test]
    fn deleting_a_live_floor_is_refused_and_says_override_will_not_help() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.1");
        m.key(Key::Char('x'), &api);
        assert!(m.confirm.is_none(), "a refusal must not become a dialog");
        let msg = m.status_text();
        assert!(msg.contains("Buildroot-5.2"), "{msg}");
        assert!(msg.contains("override does not bypass"), "{msg}");
        assert!(
            api.calls.borrow().is_empty(),
            "nothing should have been sent"
        );
    }

    /// The other half of the wall: detaching the primary realizer while a
    /// sibling still realizes the registry.
    #[test]
    fn detaching_the_primary_is_refused_while_a_sibling_still_realizes() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.1");
        m.key(Key::Char('d'), &api);
        assert!(m.confirm.is_none());
        let msg = m.status_text();
        assert!(msg.contains("primary realizer"), "{msg}");
        assert!(msg.contains("override does not help"), "{msg}");
    }

    #[test]
    fn a_gated_action_says_so_before_it_is_confirmed() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('x'), &api);
        let p = m.confirm.as_ref().expect("dialog opened");
        assert!(p.needs_override(), "5.2 has a run in flight");
        let mut s = String::new();
        m.frame(120, 40, &mut s);
        assert!(s.contains("converge gate will refuse"), "{s}");
        assert!(s.contains("override is not armed"), "{s}");
    }

    #[test]
    fn confirming_without_arming_sends_no_override_and_reports_the_refusal() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('x'), &api);
        m.key(Key::Char('y'), &api);
        assert_eq!(
            api.calls.borrow().as_slice(),
            ["delete Buildroot-5.2 false"]
        );
        let msg = m.status_text();
        assert!(msg.contains("the daemon refused"), "{msg}");
        assert!(msg.contains("converge gate"), "{msg}");
        assert_eq!(m.rows.len(), 2, "nothing was removed");
    }

    #[test]
    fn arming_override_forces_the_delete_through() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('o'), &api);
        assert!(m.armed);
        m.key(Key::Char('x'), &api);
        m.key(Key::Char('y'), &api);
        assert_eq!(api.calls.borrow().as_slice(), ["delete Buildroot-5.2 true"]);
        let msg = m.status_text();
        assert!(msg.contains("removed from the topology"), "{msg}");
        assert!(msg.contains("forced past the converge gate"), "{msg}");
        assert_eq!(m.rows.len(), 1, "the list refreshed");
    }

    /// Override must not persist. An armed console is one keystroke away
    /// from forcing a change nobody weighed.
    #[test]
    fn override_disarms_itself_after_one_action() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('o'), &api);
        m.key(Key::Char('x'), &api);
        m.key(Key::Char('y'), &api);
        assert!(
            !m.armed,
            "override must not survive the action it was armed for"
        );
        let mut s = String::new();
        m.frame(120, 40, &mut s);
        assert!(!s.contains("OVERRIDE ARMED"), "{s}");
    }

    /// The whole teardown, in the order the tool derives, against a fake
    /// that enforces the same refusals the daemon does.
    #[test]
    fn the_full_teardown_succeeds_in_dependent_first_order() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);

        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('o'), &api);
        m.key(Key::Char('x'), &api);
        m.key(Key::Char('y'), &api);
        assert_eq!(m.rows.len(), 1);

        // With 5.2 gone, 5.1 is neither a live floor nor a primary with
        // siblings, so it plans cleanly.
        select(&mut m, "Buildroot-5.1");
        m.key(Key::Char('o'), &api);
        m.key(Key::Char('x'), &api);
        assert!(
            m.confirm.is_some(),
            "5.1 should now be deletable: {}",
            m.status_text()
        );
        m.key(Key::Char('y'), &api);
        assert!(m.rows.is_empty(), "{}", m.status_text());
    }

    #[test]
    fn a_cancel_whose_runs_changed_since_the_plan_cancels_nothing() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('c'), &api);
        let mut late = api.jobs.borrow()[1].clone();
        late.job_id = "job-3".into();
        late.run_id = "run-3".into();
        api.jobs.borrow_mut().push(late);
        m.key(Key::Char('y'), &api);
        assert!(m.status_text().contains("changed since the plan"), "{}", m.status_text());
        assert!(api.calls.borrow().is_empty(), "{:?}", api.calls.borrow());
        assert_eq!(api.jobs.borrow().len(), 3);
    }

    /// Cancelling the runs clears the gate honestly, so the same delete
    /// then goes through with no override at all.
    #[test]
    fn cancelling_the_runs_opens_the_gate_without_override() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('c'), &api);
        m.key(Key::Char('y'), &api);
        assert!(
            m.status_text().contains("cancelled 1 run"),
            "{}",
            m.status_text()
        );

        m.key(Key::Char('x'), &api);
        let p = m.confirm.as_ref().expect("dialog opened");
        assert!(!p.needs_override(), "nothing is building any more");
        m.key(Key::Char('y'), &api);
        assert_eq!(m.rows.len(), 1, "{}", m.status_text());
        assert!(
            api.calls
                .borrow()
                .iter()
                .any(|c| c == "delete Buildroot-5.2 false"),
            "{:?}",
            api.calls.borrow()
        );
    }

    #[test]
    fn quiescing_a_repo_says_it_does_not_stop_convergence() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.1");
        // Every flag is already off in this fixture, so `w` resumes.
        m.key(Key::Char('w'), &api);
        let p = m.confirm.as_ref().expect("dialog opened");
        assert_eq!(p.action, Action::Resume);
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("do NOT gate convergence")),
            "{:?}",
            p.notes
        );
        assert!(!p.needs_override(), "watch edits are never gated");
    }

    #[test]
    fn enter_does_not_answer_the_dialog() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        select(&mut m, "Buildroot-5.2");
        m.key(Key::Char('x'), &api);
        m.key(Key::Enter, &api);
        assert!(m.confirm.is_some(), "Enter must not confirm");
        assert!(api.calls.borrow().is_empty());
    }

    #[test]
    fn a_terminal_too_narrow_to_draw_does_not_panic() {
        let api = Fake::stuck_buildroot();
        let mut m = tab(&api);
        m.armed = true;
        m.key(Key::Char('x'), &api);
        for (c, r) in [(1u16, 1u16), (2, 3), (8, 10), (400, 200)] {
            let mut s = String::new();
            m.frame(c, r, &mut s);
        }
    }
}

#[cfg(test)]
mod compare_tab_tests {
    use super::compare::Compare;
    use super::tests::strip_ansi;
    use crate::term;
    use pkg_format::{
        Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature,
    };
    use std::collections::BTreeMap;
    use std::path::Path;

    /// A deployment with a gen-9 wave. `bytes` per round decides whether that
    /// round's one target matches its neighbours; `extra` adds a second
    /// target so a round can be short of another's.
    pub(super) fn deployment(rounds: &[(&str, &str, bool)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let mut topo = String::new();
        for (name, bytes, extra) in rounds {
            let root = d.path().join("repos").join(name);
            write_target(&root, "zstd", bytes);
            if *extra {
                write_target(&root, "perl", "p");
            }
            topo.push_str(&format!(
                "[[stage_repos]]\nname = \"{name}\"\nroot = \"{}\"\nkind = \"native\"\n",
                root.display()
            ));
        }
        let path = deploy_env::Layout::under(d.path()).topology();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, topo).unwrap();
        d
    }

    /// One target's canonical `pkg-meta` bytes. Shared with the bless tab's
    /// fixtures so both describe a round the same way.
    pub(super) fn meta(bytes: &str) -> Vec<u8> {
        pkg_format::write(&manifest("zstd", bytes))
    }

    fn write_target(root: &Path, name: &str, bytes: &str) {
        let dir = root.join(format!("pkgs/{name}/bin/1.0/1/x86_64"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&manifest(name, bytes))).unwrap();
    }

    pub(super) fn manifest(name: &str, bytes: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: sha(bytes),
                size: 1,
            },
            deps: Deps {
                requires: BTreeMap::new(),
                provides: BTreeMap::new(),
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/bin/{name}"),
                mode: 0o755,
                sha256: sha(bytes),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    pub(super) fn sha(s: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("{:x}", h.finalize())
    }

    /// Open the tab on a deployment and run one comparison to completion.
    fn compared(dir: &tempfile::TempDir) -> Compare {
        let mut c = Compare::new(deploy_env::Layout::under(dir.path()));
        c.enter();
        c.key(term::Key::Char('c'));
        assert!(c.running(), "pressing c should start a comparison");
        for _ in 0..2000 {
            c.pump();
            if !c.running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!c.running(), "the comparison never completed");
        c
    }

    /// The frame, colour stripped and lowercased, since section titles are upper-cased.
    fn plain(c: &Compare) -> String {
        let mut s = String::new();
        c.frame(100, 40, &mut s);
        strip_ansi(&s).to_lowercase()
    }

    /// The screen answers one question, so the answer has to be on it in
    /// those words.
    #[test]
    fn a_converged_wave_says_the_triple_double_holds() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        let p = plain(&compared(&d));
        assert!(p.contains("triple-double holds"), "{p}");
        assert!(p.contains("holds"), "{p}");
        assert!(
            p.contains("every target matched across both boundaries"),
            "{p}"
        );
    }

    /// Content sorts above absent, or a filling round buries the divergences.
    #[test]
    fn a_content_divergence_sorts_above_the_targets_that_are_merely_absent() {
        // 9.3 rebuilt zstd differently and has not built perl at all. In
        // coordinate order "perl" precedes "zstd".
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", false),
        ]);
        let c = compared(&d);
        let drift = c.drift();
        assert_eq!(drift.len(), 2, "{:?}", drift.iter().map(|(t, d)| (t, d.label())).collect::<Vec<_>>());
        assert_eq!(drift[0].1.label(), "content");
        assert_eq!(drift[1].1.label(), "absent");

        let p = plain(&c);
        let content_at = p.find("content").expect("a content row");
        let absent_at = p.find("absent").expect("an absent row");
        assert!(content_at < absent_at, "{p}");
    }

    /// A filling round is not an emergency and must not be dressed as one:
    /// the answer is to wait, and the heading colour is how an operator reads
    /// that at a glance.
    #[test]
    fn a_filling_round_is_not_painted_as_danger() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", false),
        ]);
        let c = compared(&d);
        let mut s = String::new();
        c.frame(100, 40, &mut s);
        assert!(!s.contains(term::ON_DANGER), "a filling wave was painted red");
        let p = strip_ansi(&s);
        assert!(p.contains("filling"), "{p}");
        assert!(p.contains("wait"), "{p}");
    }

    /// ...and a content divergence is.
    #[test]
    fn a_content_divergence_is_painted_as_danger() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", true),
        ]);
        let c = compared(&d);
        let mut s = String::new();
        c.frame(100, 40, &mut s);
        assert!(s.contains(term::ON_DANGER), "a diverged wave was not painted");
    }

    /// The selected content drift names the file that moved. That is the only
    /// thing on the screen an operator can act on -- everything above it says
    /// that something moved, not what.
    #[test]
    fn the_selected_content_drift_names_the_file_that_moved() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", true),
        ]);
        let c = compared(&d);
        let p = plain(&c);
        assert!(p.contains("what moved"), "{p}");
        assert!(p.contains("changed: /usr/bin/zstd"), "{p}");
    }

    /// No provenance and no floor: unproven, and not in red.
    #[test]
    fn a_chain_with_nothing_to_read_says_unproven_without_shouting() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        let c = compared(&d);
        let p = plain(&c);
        assert!(p.contains("chain unproven"), "{p}");
        assert!(p.contains("triple-double holds"), "{p}");
    }

    /// Moving the window makes the last result describe a different triple.
    /// Leaving it on screen would label counts with rounds they were not
    /// computed over, which is the one way this screen could lie.
    #[test]
    fn shifting_the_triple_drops_the_result_it_no_longer_describes() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
            ("Buildroot-9.4", "z", true),
        ]);
        let mut c = compared(&d);
        assert_eq!(
            c.selection().unwrap().names(),
            ["Buildroot-9.2", "Buildroot-9.3", "Buildroot-9.4"],
            "the tab opens on the tip"
        );
        assert!(plain(&c).contains("triple-double holds"));

        c.key(term::Key::Char('['));
        assert_eq!(
            c.selection().unwrap().names(),
            ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"]
        );
        let p = plain(&c);
        assert!(!p.contains("triple-double holds"), "a stale verdict survived: {p}");
        assert!(p.contains("nothing compared yet"), "{p}");
    }

    /// A wave too short to carry a triple-double says why instead of showing
    /// an empty table.
    #[test]
    fn a_wave_of_two_rounds_says_a_triple_double_needs_three() {
        let d = deployment(&[("Buildroot-9.1", "z", true), ("Buildroot-9.2", "z", true)]);
        let mut c = Compare::new(deploy_env::Layout::under(d.path()));
        c.enter();
        assert!(c.selection().is_none());
        let p = plain(&c);
        assert!(p.contains("a triple-double needs three"), "{p}");
        // And pressing compare does nothing rather than panicking.
        c.key(term::Key::Char('c'));
        assert!(!c.running());
    }

    /// An unreadable topology is a different statement from a deployment with
    /// no rounds, and the tab must not make the reassuring one.
    #[test]
    fn an_unreadable_topology_is_not_an_empty_wave_list() {
        let mut c = Compare::new(deploy_env::Layout::under("/nonexistent-dispatch-tui-compare"));
        c.enter();
        let p = plain(&c);
        assert!(p.contains("cannot read the topology"), "{p}");
    }

    /// Every variable-height block at once, against a range of terminal sizes.
    #[test]
    fn the_frame_never_outgrows_the_terminal() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", false),
        ]);
        // An unparseable manifest on top of the divergence, so the warning
        // block is open too.
        std::fs::write(
            d.path()
                .join("repos/Buildroot-9.2/pkgs/perl/bin/1.0/1/x86_64/pkg-meta"),
            b"not a manifest",
        )
        .unwrap();
        let c = compared(&d);

        for (cols, rows) in [(80u16, 24u16), (80, 12), (100, 40), (60, 20), (200, 8)] {
            let mut s = String::new();
            c.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", c.keys(cols as usize)));
            let drawn = s.matches("\r\n").count();
            assert!(
                drawn <= rows as usize,
                "{drawn} rows drawn into a {rows}-row terminal at {cols} columns:\n{}",
                strip_ansi(&s)
            );
        }
    }

    #[test]
    fn w_cycles_waves_and_the_window_stays_inside_the_wave() {
        let d = deployment(&[
            ("Buildroot-8.1", "z", true),
            ("Buildroot-8.2", "z", true),
            ("Buildroot-8.3", "z", true),
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        let mut c = Compare::new(deploy_env::Layout::under(d.path()));
        c.enter();
        c.enter();
        assert_eq!(c.selection().unwrap().generation, 9);
        c.key(term::Key::Char(']'));
        assert_eq!(c.selection().unwrap().names()[0], "Buildroot-9.1");
        c.key(term::Key::Char('w'));
        assert_eq!(c.selection().unwrap().generation, 8);
        c.key(term::Key::Char('w'));
        assert_eq!(c.selection().unwrap().generation, 9);
        c.key(term::Key::Char('x'));
        let mut empty = Compare::new(deploy_env::Layout::under(d.path().join("none")));
        empty.key(term::Key::Char('w'));
        assert!(empty.selection().is_none());
    }

    #[test]
    fn up_and_down_walk_the_drift_and_stop_at_its_ends() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", false),
        ]);
        let mut c = compared(&d);
        assert!(plain(&c).contains("changed: /usr/bin/zstd"));
        c.key(term::Key::Down);
        c.key(term::Key::Down);
        c.key(term::Key::Down);
        assert!(!plain(&c).contains("changed: /usr/bin/zstd"), "{}", plain(&c));
        c.key(term::Key::Up);
        c.key(term::Key::Up);
        c.key(term::Key::Up);
        assert!(plain(&c).contains("changed: /usr/bin/zstd"));
    }

    #[test]
    fn a_running_comparison_shows_progress_and_takes_no_window_keys() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        let mut c = Compare::new(deploy_env::Layout::under(d.path()));
        c.enter();
        c.key(term::Key::Enter);
        assert!(c.running());
        let before = c.selection().unwrap().names().map(String::from);
        c.key(term::Key::Char('['));
        c.key(term::Key::Char('w'));
        assert_eq!(c.selection().unwrap().names().map(String::from), before);
        let mut s = String::new();
        c.frame(100, 40, &mut s);
        assert!(strip_ansi(&c.keys(200)).contains("the comparison only reads"));
        assert!(c.drift().is_empty());
        for _ in 0..2000 {
            c.pump();
            if !c.running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!c.running());
        c.pump();
    }

    #[test]
    fn a_round_with_no_tree_fails_the_comparison_visibly() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        std::fs::remove_dir_all(d.path().join("repos/Buildroot-9.2")).unwrap();
        let p = plain(&compared(&d));
        assert!(p.contains("could not compare: buildroot-9.2: no repo tree"), "{p}");
    }

    #[test]
    fn a_grown_round_and_a_duplicate_are_both_shown_for_what_they_are() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", false),
            ("Buildroot-9.2", "z", false),
            ("Buildroot-9.3", "z", true),
        ]);
        let p = plain(&compared(&d));
        assert!(p.contains("grew"), "{p}");
        assert!(p.contains("added"), "{p}");

        let dup = d.path().join("repos/Buildroot-9.3/pkgs/zzz/bin/1.0/1/x86_64");
        std::fs::create_dir_all(&dup).unwrap();
        std::fs::write(dup.join("pkg-meta"), meta("other")).unwrap();
        let c = compared(&d);
        assert_eq!(c.drift()[0].1.label(), "duplicate");
        let p = plain(&c);
        assert!(p.contains("buildroot-9.3 holds two pkg-meta with different content"), "{p}");
    }

    #[test]
    fn no_terminal_size_makes_the_compare_tab_panic() {
        let d = deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "DIFFERENT", false),
        ]);
        let c = compared(&d);
        for (cols, rows) in [(1u16, 1u16), (2, 3), (20, 12), (80, 24), (400, 200)] {
            let mut s = String::new();
            c.frame(cols, rows, &mut s);
        }
    }
}

#[cfg(test)]
mod bless_tab_tests {
    use super::bless::Bless;
    use super::tests::{Fake, strip_ansi};
    use crate::term::Key;

    /// A converged gen-9 wave laid out where `Layout::repos()` points, with
    /// the three config files the ceremony reads.
    pub(super) fn deployment(blessed: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(d.path());
        std::fs::create_dir_all(layout.topology().parent().unwrap()).unwrap();
        std::fs::create_dir_all(layout.config_file("x").parent().unwrap()).unwrap();
        std::fs::write(layout.topology(), "").unwrap();
        std::fs::write(layout.config_file("blessed-bases.list"), blessed).unwrap();
        std::fs::write(
            layout.config_file("dispatch.toml"),
            "scratch_buildroot_repo = \"Buildroot-8.5\"\n",
        )
        .unwrap();
        std::fs::write(
            layout.config_file("bump-watcher.toml"),
            "floor = \"Buildroot-8.5\"\n",
        )
        .unwrap();
        for n in 1..=3 {
            let dir = layout
                .repos()
                .join(format!("Buildroot-9.{n}"))
                .join("pkgs/zstd/bin/1.0/1/x86_64");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pkg-meta"), super::compare_tab_tests::meta("z")).unwrap();
        }
        d
    }

    fn planned(dir: &tempfile::TempDir) -> Bless {
        let mut b = Bless::new(deploy_env::Layout::under(dir.path()));
        b.enter();
        let api = Fake::stuck_buildroot();
        b.key(Key::Char('p'));
        for _ in 0..2000 {
            b.pump(&api);
            if !b.running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!b.running(), "planning never finished");
        b
    }

    fn plain(b: &Bless) -> String {
        let mut s = String::new();
        b.frame(100, 40, &mut s);
        strip_ansi(&s).to_lowercase()
    }

    #[test]
    fn the_plan_names_the_tip_and_what_it_proved() {
        let d = deployment("Buildroot-8.5\n");
        let p = plain(&planned(&d));
        assert!(p.contains("buildroot-9.3"), "{p}");
        assert!(p.contains("9.1 == 9.2 == 9.3"), "{p}");
        assert!(p.contains("replacing"), "{p}");
        assert!(p.contains("buildroot-8.5"), "{p}");
    }

    /// Blessing is reached only through the dialog. `b` arms it; nothing else
    /// writes, and the shell will not let `q` answer it.
    #[test]
    fn blessing_goes_through_a_dialog_and_nothing_else() {
        let d = deployment("Buildroot-8.5\n");
        let api = Fake::stuck_buildroot();
        let mut b = planned(&d);
        assert!(!b.armed());

        b.key(Key::Char('b'));
        assert!(b.armed(), "b should arm the dialog");
        let p = plain(&b);
        assert!(p.contains("apply all of the above?"), "{p}");
        assert!(b.keys(100).contains("cancel"));
        assert!(api.calls.borrow().is_empty(), "arming wrote something");

        b.key(Key::Char('n'));
        assert!(!b.armed(), "n should close the dialog");
        assert!(api.calls.borrow().is_empty(), "cancelling wrote something");
    }

    /// Confirming runs the ceremony, and the restored round goes back out.
    #[test]
    fn confirming_applies_every_step() {
        let d = deployment("Buildroot-8.5\n");
        let api = Fake::stuck_buildroot();
        let mut b = planned(&d);
        b.key(Key::Char('b'));
        b.key(Key::Char('y'));
        // The first pump only lets the banner be drawn; nothing is written yet.
        b.pump(&api);
        assert!(plain(&b).contains("do not interrupt"), "{}", plain(&b));
        assert!(api.calls.borrow().is_empty(), "applied before the banner was shown");
        for _ in 0..2000 {
            b.pump(&api);
            if !b.running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let calls = api.calls.borrow().clone();
        assert!(
            calls.iter().any(|c| c.starts_with("round buildroot Buildroot-9.2")),
            "{calls:?}"
        );
        let p = plain(&b);
        assert!(p.contains("blessed"), "{p}");
        assert!(p.contains("restart dispatcher"), "{p}");
    }

    /// A generation already blessed says so, and offers no way to do it twice.
    #[test]
    fn an_already_blessed_generation_offers_no_bless_key() {
        let d = deployment("Buildroot-8.5\nBuildroot-9.3\n");
        let layout = deploy_env::Layout::under(d.path());
        std::fs::write(
            layout.config_file("dispatch.toml"),
            "scratch_buildroot_repo = \"Buildroot-9.3\"\n",
        )
        .unwrap();
        std::fs::write(
            layout.config_file("bump-watcher.toml"),
            "floor = \"Buildroot-9.3\"\n",
        )
        .unwrap();
        let dir = layout.repos().join("Buildroot-9.3").join("attestations");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.toml"),
            "[attestation]\nrecipes_fail = 0\n\n[verifier]\n\
             stage1_repo = \"Buildroot-9.2\"\nstage2_repo = \"Buildroot-9.3\"\n",
        )
        .unwrap();

        let mut b = planned(&d);
        let p = plain(&b);
        assert!(p.contains("already blessed"), "{p}");
        assert!(!b.keys(100).contains("bless"), "{}", b.keys(100));
        b.key(Key::Char('b'));
        assert!(!b.armed(), "a blessed generation must not arm");
    }

    /// An unconverged wave is refused, and says where it still moves rather
    /// than offering a tip.
    #[test]
    fn an_unconverged_wave_cannot_be_blessed() {
        let d = deployment("Buildroot-8.5\n");
        let layout = deploy_env::Layout::under(d.path());
        let dir = layout
            .repos()
            .join("Buildroot-9.3")
            .join("pkgs/zstd/bin/1.0/1/x86_64");
        std::fs::write(dir.join("pkg-meta"), super::compare_tab_tests::meta("MOVED")).unwrap();

        let mut b = planned(&d);
        let p = plain(&b);
        assert!(p.contains("has not converged"), "{p}");
        b.key(Key::Char('b'));
        assert!(!b.armed(), "an unconverged wave must not arm");
    }
}

#[cfg(test)]
mod shell_tests {
    use super::services::Services;
    use super::tests::{Fake, strip_ansi};
    use super::*;
    use crate::ops::services::{Report, Unit, Verb};
    use std::path::Path;

    fn one_unit(_: &deploy_env::Layout) -> Report {
        Report {
            units: crate::ops::services::parse_show(
                "Id=dispatcher.service\nDescription=d\nActiveState=active\nSubState=running\n\n",
            ),
            ..Report::default()
        }
    }

    fn refuse(_: Verb, _: &Unit) -> Result<(), Error> {
        Err(Error::refused("not in a test"))
    }

    fn shell<'a>(api: &'a Fake, dir: &Path, tab: Tab) -> App<'a> {
        let mut a = App::new(api, "/s".to_string(), deploy_env::Layout::under(dir));
        a.services = Services::with(one_unit, refuse);
        a.tab = tab;
        a
    }

    fn said(a: &App) -> String {
        match &a.status {
            Status::Note(s) | Status::Bad(s) | Status::Good(s) => s.clone(),
        }
    }

    #[test]
    fn tab_and_the_digits_reach_every_tab() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        for want in [
            Tab::Verify,
            Tab::Compare,
            Tab::Bless,
            Tab::Tokens,
            Tab::Rollback,
            Tab::Retain,
            Tab::Services,
            Tab::Maint,
            Tab::Signing,
        ] {
            assert!(!a.handle(Key::Char('\t')));
            assert_eq!(a.tab, want);
        }
        for (k, want) in [
            ('1', Tab::Services),
            ('2', Tab::Maint),
            ('3', Tab::Signing),
            ('4', Tab::Verify),
            ('5', Tab::Compare),
            ('6', Tab::Bless),
            ('8', Tab::Rollback),
            ('9', Tab::Retain),
            // Last: the tokens form takes the digits as input.
            ('7', Tab::Tokens),
        ] {
            assert!(!a.handle(Key::Char(k)));
            assert_eq!(a.tab, want, "{k}");
        }
    }

    #[test]
    fn the_tokens_form_takes_every_key_but_tab_and_esc_leaves() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Tokens);
        assert!(!a.handle(Key::Char('1')));
        assert!(!a.handle(Key::Char('q')));
        assert_eq!(a.tab, Tab::Tokens);
        assert!(a.handle(Key::Esc));
        assert!(!a.handle(Key::Char('\t')));
        assert_eq!(a.tab, Tab::Rollback);
    }

    #[test]
    fn opening_a_tab_loads_it_once() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.handle(Key::Char('1'));
        assert_eq!(a.services.report.units.len(), 1);
        a.handle(Key::Char('2'));
        assert_eq!(a.maint.rows.len(), 2);
        assert_eq!(api.converges.get(), 1);
        a.handle(Key::Char('1'));
        a.handle(Key::Char('2'));
        assert_eq!(api.converges.get(), 1);
        for (k, tab) in [('5', Tab::Compare), ('6', Tab::Bless)] {
            let mut b = shell(&api, d.path(), tab);
            let unopened = b.frame(100, 40);
            b.tab = Tab::Signing;
            b.handle(Key::Char(k));
            assert_ne!(b.frame(100, 40), unopened, "{tab:?}");
        }
    }

    #[test]
    fn services_quits_unless_a_dialog_is_open() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.handle(Key::Char('1'));
        assert!(a.handle(Key::Char('q')));
        assert!(a.handle(Key::Esc));
        a.handle(Key::Char('x'));
        assert!(a.services.armed());
        assert!(!a.handle(Key::Char('q')));
        assert!(!a.handle(Key::Esc));
        assert!(!a.services.armed());
    }

    #[test]
    fn maintenance_quits_unless_a_dialog_is_open() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.handle(Key::Char('2'));
        assert!(a.handle(Key::Char('q')));
        assert!(a.handle(Key::Esc));
        a.maint.armed = true;
        a.maint.cursor = a.maint.rows.iter().position(|r| r.name == "Buildroot-5.2").unwrap();
        a.handle(Key::Char('x'));
        assert!(a.maint.confirm.is_some());
        assert!(!a.handle(Key::Char('q')));
        assert!(a.maint.confirm.is_some());
    }

    #[test]
    fn verify_quits_on_q_unless_armed_and_on_esc_only_when_idle() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Verify);
        assert!(!a.busy());
        assert!(a.handle(Key::Char('q')));
        assert!(a.handle(Key::Esc));
        a.verify.arm();
        assert!(!a.handle(Key::Char('q')));
        assert!(a.verify.armed());
        assert!(!a.handle(Key::Esc));
        assert!(!a.verify.armed());
        a.handle(Key::Char('v'));
        assert!(a.verify.running());
        assert!(a.busy());
        assert!(!a.handle(Key::Esc));
        assert!(a.handle(Key::Char('q')));
    }

    #[test]
    fn compare_quits_on_q_and_on_esc_only_when_idle() {
        let d = super::compare_tab_tests::deployment(&[
            ("Buildroot-9.1", "z", true),
            ("Buildroot-9.2", "z", true),
            ("Buildroot-9.3", "z", true),
        ]);
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.handle(Key::Char('5'));
        assert!(a.handle(Key::Esc));
        a.handle(Key::Enter);
        assert!(a.compare.running());
        assert!(a.busy());
        assert!(!a.handle(Key::Esc));
        assert!(a.handle(Key::Char('q')));
    }

    #[test]
    fn bless_quits_only_when_idle() {
        let d = super::bless_tab_tests::deployment("Buildroot-8.5\n");
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.handle(Key::Char('6'));
        assert!(a.handle(Key::Char('q')));
        assert!(a.handle(Key::Esc));
        a.handle(Key::Char('p'));
        assert!(a.bless.running());
        assert!(a.busy());
        assert!(!a.handle(Key::Char('q')));
        assert!(!a.handle(Key::Esc));
    }

    #[test]
    fn the_signing_dialog_answers_yes_no_and_esc() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.refresh();
        assert_eq!(said(&a), "1 repo, 1 awaiting a signing key");
        for no in [Key::Char('n'), Key::Char('N'), Key::Esc] {
            a.handle(Key::Char('p'));
            assert!(a.confirm.is_some());
            assert!(!a.handle(Key::Char('q')));
            assert!(!a.handle(no));
            assert!(a.confirm.is_none());
            assert_eq!(said(&a), "cancelled");
        }
        a.handle(Key::Enter);
        assert!(a.confirm.is_some());
        assert!(!a.handle(Key::Char('y')));
        assert!(a.confirm.is_none());
        assert!(said(&a).contains("installed and loaded"), "{}", said(&a));
        a.handle(Key::Char('p'));
        assert!(a.confirm.is_none());
        assert!(a.handle(Key::Char('q')));
        assert!(a.handle(Key::Esc));
    }

    #[test]
    fn the_signing_list_moves_inside_its_rows_and_refreshes() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        a.refresh();
        assert_eq!(said(&a), "2 repos, all keyed");
        a.handle(Key::Down);
        assert_eq!(a.cursor, 1);
        let f = strip_ansi(&a.frame(100, 40));
        let row = |name: &str| f.lines().find(|l| l.contains(&format!("{name} "))).unwrap().to_string();
        assert!(row("Buildroot-5.2").starts_with("> "), "{f}");
        assert!(row("Buildroot-5.1").starts_with("  "), "{f}");
        a.handle(Key::Char('j'));
        assert_eq!(a.cursor, 1);
        a.handle(Key::Up);
        assert_eq!(a.cursor, 0);
        a.handle(Key::Char('j'));
        a.handle(Key::Char('k'));
        assert_eq!(a.cursor, 0);
        a.status = Status::Note("stale".to_string());
        a.handle(Key::Char('g'));
        assert_eq!(said(&a), "2 repos, all keyed");
        a.handle(Key::Char('r'));
        assert_eq!(said(&a), "reload-trust ok; 2/2 repos keyed");
    }

    #[test]
    fn each_tab_draws_its_own_body_and_marks_only_itself() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::stuck_buildroot();
        let mut a = shell(&api, d.path(), Tab::Signing);
        assert!(!strip_ansi(&a.frame(100, 40)).contains("SWEEP"));
        let h = a.header(100);
        assert!(h.contains(&format!("{}{} 3 signing {}", term::BOLD, term::ON_SEL, term::RESET)));
        assert!(h.contains(&format!("{} 4 verify {}", term::ON_BAR, term::RESET)));
        assert_eq!(h.matches(term::ON_SEL).count(), 1, "{h:?}");
        a.tab = Tab::Verify;
        assert!(strip_ansi(&a.frame(100, 40)).contains("SWEEP"));
    }

    #[test]
    fn run_draws_and_quits_on_q_from_a_pipe() {
        const CHILD: &str = "DISPATCH_TUI_SHELL_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let d = tempfile::tempdir().unwrap();
            let api = Fake::stuck_buildroot();
            let mut a = shell(&api, d.path(), Tab::Services);
            println!("ran={:?}", a.run());
            return;
        }
        let mut c = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "ui::shell_tests::run_draws_and_quits_on_q_from_a_pipe",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(b"q").unwrap();
        let out = c.wait_with_output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(term::CLEAR), "{text}");
        assert!(strip_ansi(&text).contains("dispatch-tui"), "{text}");
        assert!(text.contains("ran=Ok(())"), "{text}");
    }
}
