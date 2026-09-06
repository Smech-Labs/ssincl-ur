//! The signing tab. One list, one confirm dialog, one status line.

pub mod verify;

use crate::client::LayoutApi;
use crate::error::Error;
use crate::ops::key::{self, Need, RepoTrust};
use crate::term::{self, Key};
use std::io::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Signing,
    Verify,
}

pub struct App<'a> {
    api: &'a dyn LayoutApi,
    tab: Tab,
    verify: verify::Verify,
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
    pub fn new(api: &'a dyn LayoutApi, socket: String, layout: deploy_env::Layout) -> App<'a> {
        App {
            api,
            tab: Tab::Signing,
            verify: verify::Verify::new(layout),
            socket,
            rows: Vec::new(),
            cursor: 0,
            status: Status::Note("loading".to_string()),
            confirm: None,
        }
    }

    /// Re-read the list without touching the status line.
    ///
    /// Kept separate from [`App::refresh`] because an action's outcome is
    /// the only thing on screen that says what just happened: a provision
    /// that reports the public key, or one that reports the daemon did not
    /// pick the seed up. Refreshing the rows must not overwrite either with
    /// a summary count.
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
        loop {
            self.verify.pump();
            self.draw()?;
            // A sweep on the worker thread has to keep being serviced, so
            // input polls rather than blocks while one is running.
            let k = if self.verify.running() {
                term::wait_key(120)?
            } else {
                term::read_key()?
            };
            let Some(k) = k else { continue };
            match k {
                Key::Char('\t') => {
                    self.tab = match self.tab {
                        Tab::Signing => Tab::Verify,
                        Tab::Verify => Tab::Signing,
                    };
                    continue;
                }
                Key::Char('1') => {
                    self.tab = Tab::Signing;
                    continue;
                }
                Key::Char('2') => {
                    self.tab = Tab::Verify;
                    continue;
                }
                _ => {}
            }
            if self.tab == Tab::Verify {
                match k {
                    Key::Char('q') => return Ok(()),
                    // Esc quits only when idle: mid-sweep it is far more
                    // likely a stray escape sequence than an intent to
                    // leave, and the run would be lost.
                    Key::Esc if !self.verify.running() => return Ok(()),
                    _ => self.verify.key(k),
                }
                continue;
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
        let outcome = key::apply(&plan, self.api);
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

    fn reload(&mut self) {
        let done = key::reload(self.api);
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

        s.push_str(&format!(
            "{}dispatch-tui{}  {}  {}{}{}\r\n\r\n",
            term::BOLD,
            term::RESET,
            self.tab_bar(),
            term::DIM,
            self.socket,
            term::RESET
        ));

        if self.tab == Tab::Verify {
            self.verify.frame(cols, rows, &mut s);
            s.push_str(&format!("\r\n{}\r\n", self.verify.keys()));
            return s;
        }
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
                    "  {}{:<7}{}{}\r\n",
                    term::DIM,
                    "seed",
                    term::RESET,
                    p.display()
                )),
                None => s.push_str(&format!(
                    "  {}{:<7}{}(this deployment gates no key directory)\r\n",
                    term::DIM,
                    "seed",
                    term::RESET
                )),
            }
            s.push_str(&format!(
                "  {}{:<7}{}{}\r\n",
                term::DIM,
                "anchor",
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
                 {}g{} refresh   {}tab{} verify   {}q{} quit\r\n",
                term::CYAN,
                term::RESET,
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
        s
    }

    fn tab_bar(&self) -> String {
        let mut out = String::new();
        for (i, (tab, name)) in [(Tab::Signing, "signing"), (Tab::Verify, "verify")]
            .into_iter()
            .enumerate()
        {
            if i > 0 {
                out.push_str("  ");
            }
            if self.tab == tab {
                out.push_str(&format!("{}{}{}", term::REVERSE, name, term::RESET));
            } else {
                out.push_str(&format!("{}{}{}", term::DIM, name, term::RESET));
            }
        }
        out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Snapshot;
    use std::cell::Cell;
    use std::path::Path;

    struct Fake {
        json: String,
        honest_reload: bool,
        reloads: Cell<u32>,
    }

    impl Fake {
        fn new(dir: &Path, name: &str, keyed: bool) -> Fake {
            Fake {
                json: format!(
                    r#"{{"registries":[],"repos":[{{
                        "name":"{name}","root":"/repos/{name}","kind":"native",
                        "realizes":"buildroot","primary":true,"scratch_floor":false,
                        "buildroot_repo":"Buildroot-4.5",
                        "watch":{{"upstream":true,"cve":true,"bump":true,"malware":true}},
                        "trust":{{"trust_root_path":"/trust/{name}.root.json",
                                 "has_signing_key":{keyed},"trust_root_present":false,
                                 "signing_key_path":"{}/{name}.seed"}}}}]}}"#,
                    dir.display()
                ),
                honest_reload: true,
                reloads: Cell::new(0),
            }
        }

        fn deaf(mut self) -> Fake {
            self.honest_reload = false;
            self
        }
    }

    impl LayoutApi for Fake {
        fn snapshot(&self) -> Result<Snapshot, Error> {
            Ok(serde_json::from_str(&self.json).expect("fixture parses"))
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
            Ok(snap)
        }
    }

    fn app<'a>(api: &'a Fake) -> App<'a> {
        let mut a = App::new(
            api,
            "/run/dispatcher/api.sock".to_string(),
            deploy_env::Layout::default(),
        );
        a.refresh();
        a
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
    fn a_terminal_too_narrow_to_draw_does_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let api = Fake::new(d.path(), "Buildroot-5.1", false);
        let mut a = app(&api);
        a.stage();
        for (c, r) in [(1u16, 1u16), (2, 3), (8, 10), (400, 200)] {
            let _ = a.frame(c, r);
        }
    }
}

#[cfg(test)]
mod verify_tab_tests {
    use super::verify::Verify;
    use crate::term;

    fn tab() -> Verify {
        Verify::new(deploy_env::Layout::default())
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
        v.key(term::Key::Char('p'));
        assert_eq!(v.preset.label(), "pins");
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("minutes"), "{s}");
        v.key(term::Key::Char('p'));
        v.key(term::Key::Char('p'));
        assert_eq!(v.preset.label(), "quick", "preset should cycle");
    }

    #[test]
    fn turning_contents_on_says_it_costs_hours() {
        let mut v = tab();
        assert!(!v.contents);
        v.key(term::Key::Char('c'));
        assert!(v.contents);
        let mut s = String::new();
        v.frame(100, 40, &mut s);
        assert!(s.contains("hours"), "an hours-long run must say so: {s}");
    }

    #[test]
    fn an_idle_tab_offers_verify_and_a_running_one_does_not() {
        let v = tab();
        assert!(v.keys().contains("verify"));
        assert!(!v.running());
    }

    /// The threading is the risky part of this tab, so one test drives it
    /// for real: start a run, pump until the worker is done, and require the
    /// outcome to have made it back. A layout with no topology fails fast,
    /// which is what makes this deterministic.
    #[test]
    fn a_run_that_cannot_read_the_topology_reports_failure_rather_than_silence() {
        let mut v = Verify::new(deploy_env::Layout::under("/nonexistent-dispatch-tui-test"));
        v.key(term::Key::Char('v'));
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
        v.key(term::Key::Char('c'));
        for (c, r) in [(1u16, 1u16), (2, 3), (20, 12), (400, 200)] {
            let mut s = String::new();
            v.frame(c, r, &mut s);
        }
    }
}
