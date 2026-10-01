//! The services tab: unit state and socket reachability, and start, stop
//! and restart for the units.

use crate::error::Error;
use crate::ops::services::{self, Certainty, Home, Report, Socket, State, Unit, Verb};
use crate::term::{self, Key};

type Survey = fn(&deploy_env::Layout) -> Report;
type Control = fn(Verb, &Unit) -> Result<(), Error>;

pub struct Services {
    pub report: Report,
    pub cursor: usize,
    loaded: bool,
    /// A stop or restart waiting on y/n. Start has no dialog: bringing up
    /// a unit that is down interrupts nothing.
    confirm: Option<(Verb, Unit)>,
    /// The last action's result. Shown in place of the health summary until
    /// the next refresh, because it is the only thing saying what happened.
    outcome: Option<Result<String, String>>,
    survey: Survey,
    control: Control,
}

impl Default for Services {
    fn default() -> Services {
        Services {
            report: Report::default(),
            cursor: 0,
            loaded: false,
            confirm: None,
            outcome: None,
            survey: services::survey,
            control: services::control,
        }
    }
}

impl Services {
    pub fn new() -> Services {
        Services::default()
    }

    #[cfg(test)]
    pub(crate) fn with(survey: Survey, control: Control) -> Services {
        Services {
            survey,
            control,
            ..Services::default()
        }
    }

    /// A dialog is open, so `q` and Esc answer it rather than quit.
    pub fn armed(&self) -> bool {
        self.confirm.is_some()
    }

    /// Rows are units then sockets, one list, so up/down walks the whole
    /// screen rather than trapping the cursor in the first half.
    fn len(&self) -> usize {
        self.report.units.len() + self.report.sockets.len()
    }

    pub fn refresh(&mut self, layout: &deploy_env::Layout) {
        self.outcome = None;
        self.reload(layout);
    }

    fn reload(&mut self, layout: &deploy_env::Layout) {
        self.report = (self.survey)(layout);
        self.cursor = self.cursor.min(self.len().saturating_sub(1));
        self.loaded = true;
    }

    /// Load once when the tab is first opened. Probing every socket means
    /// a connect per daemon, so it is not paid by someone who never comes
    /// here.
    pub fn enter(&mut self, layout: &deploy_env::Layout) {
        if !self.loaded {
            self.refresh(layout);
        }
    }

    pub fn key(&mut self, k: Key, layout: &deploy_env::Layout) {
        if let Some((verb, unit)) = &self.confirm {
            match k {
                Key::Char('y') | Key::Char('Y') => {
                    let (verb, unit) = (*verb, unit.clone());
                    self.confirm = None;
                    self.act(verb, &unit, layout);
                }
                Key::Char('n') | Key::Char('N') | Key::Esc => {
                    self.confirm = None;
                    self.outcome = Some(Ok("cancelled".to_string()));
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
                if self.cursor + 1 < self.len() {
                    self.cursor += 1;
                }
            }
            Key::Char('g') => self.refresh(layout),
            Key::Char('s') => self.stage(Verb::Start, layout),
            Key::Char('x') => self.stage(Verb::Stop, layout),
            Key::Char('r') => self.stage(Verb::Restart, layout),
            _ => {}
        }
    }

    fn stage(&mut self, verb: Verb, layout: &deploy_env::Layout) {
        let Some(unit) = self.selected_unit() else {
            self.outcome = Some(Err("no unit owns this socket".to_string()));
            return;
        };
        match verb {
            Verb::Start => self.act(verb, &unit, layout),
            Verb::Stop | Verb::Restart => self.confirm = Some((verb, unit)),
        }
    }

    /// The unit under the cursor, or for a socket row the unit it belongs to.
    fn selected_unit(&self) -> Option<Unit> {
        let units = &self.report.units;
        if let Some(u) = units.get(self.cursor) {
            return Some(u.clone());
        }
        let socket = self.report.sockets.get(self.cursor - units.len())?;
        units.iter().find(|u| u.short() == socket.name).cloned()
    }

    /// The job is queued, not waited on, so success here means systemd
    /// accepted it; the reloaded row is what shows it taking effect.
    fn act(&mut self, verb: Verb, unit: &Unit, layout: &deploy_env::Layout) {
        let result = (self.control)(verb, unit);
        self.reload(layout);
        self.outcome = Some(match result {
            Ok(()) => Ok(format!(
                "{} queued for {} -- g to refresh as it settles",
                verb.word(),
                unit.id
            )),
            Err(e) => Err(e.to_string()),
        });
    }

    pub fn keys(&self, cols: usize) -> String {
        if self.confirm.is_some() {
            return super::keybar(&[("y", "confirm"), ("n", "cancel")], cols);
        }
        super::keybar(
            &[
                ("up/down", "move"),
                ("s", "start"),
                ("x", "stop"),
                ("r", "restart"),
                ("g", "refresh"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            cols,
        )
    }

    pub fn status_line(&self, cols: usize) -> String {
        match &self.outcome {
            Some(Ok(m)) => return super::status_text(m, term::GREEN, cols),
            Some(Err(m)) => {
                return super::status_text(
                    m,
                    format!("{}{}", term::BOLD, term::RED).as_str(),
                    cols,
                );
            }
            None => {}
        }
        let r = &self.report;
        if let Some(e) = &r.systemd_error {
            return super::status_text(
                &format!("systemd could not be consulted: {e}"),
                term::RED,
                cols,
            );
        }
        if !self.loaded {
            return super::status_text("not loaded", term::DIM, cols);
        }
        let (failed, down, stale, latched) = (r.failed(), r.unreachable(), r.stale(), r.latched());
        let pending = r.restart_pending();
        if failed > 0 || down > 0 {
            return super::status_text(
                &format!("{failed} unit(s) failed, {down} daemon(s) unreachable"),
                format!("{}{}", term::BOLD, term::RED).as_str(),
                cols,
            );
        }
        if stale > 0 || latched > 0 || pending > 0 {
            return super::status_text(
                &format!(
                    "{} unit(s) healthy, {} daemon(s) reachable, \
                     {pending} awaiting a restart onto the installed build, \
                     {stale} orphaned socket file(s), {latched} latched failure(s)",
                    r.units.len(),
                    r.sockets.len()
                ),
                term::YELLOW,
                cols,
            );
        }
        super::status_text(
            &format!(
                "{} unit(s) healthy, {} daemon(s) reachable",
                r.units.len(),
                r.sockets.len()
            ),
            term::GREEN,
            cols,
        )
    }

    pub fn frame(&self, cols: u16, rows: u16, s: &mut String) {
        let w = (cols as usize).max(20);
        let units = self.report.units.len();

        s.push_str(&term::section("units", w, term::ON_BAR));
        s.push_str(&term::line(
            &super::head(&[
                ("UNIT", 26),
                ("STATE", 9),
                ("UPTIME", 9),
                ("PID", 8),
                ("RESTARTS", 8),
                ("VERSION", 24),
                ("DESCRIPTION", 40),
            ]),
            w,
        ));

        // Two headings and their column rows, the sockets heading, the key
        // line and the status line.
        let chrome = if self.confirm.is_some() { 17 } else { 14 };
        let room = ((rows as usize).saturating_sub(chrome)).max(2);
        let total = self.len();
        let first = self.cursor.saturating_sub(room - 1).min(total.saturating_sub(room));
        let end = (first + room).min(total);
        for i in first..end.min(units) {
            let u = &self.report.units[i];
            s.push_str(&super::row(
                &self.unit_row(u, i == self.cursor),
                w,
                i == self.cursor,
            ));
        }
        s.push_str("\r\n");

        s.push_str(&term::section("sockets", w, term::ON_BAR));
        s.push_str(&term::line(
            &super::head(&[
                ("SOCKET", 26),
                ("STATE", 9),
                ("ORPHANS", 8),
                ("LISTENING ON", 52),
            ]),
            w,
        ));
        for i in first.max(units)..end {
            let sel = i == self.cursor;
            s.push_str(&super::row(&self.socket_row(&self.report.sockets[i - units], sel), w, sel));
        }

        if let Some(detail) = self.detail() {
            s.push_str("\r\n");
            for l in term::wrap(&detail, w.saturating_sub(term::MARGIN * 2).max(8)) {
                s.push_str(&term::line(&format!("{}{l}", term::DIM), w));
            }
        }

        if let Some((verb, unit)) = &self.confirm {
            s.push_str("\r\n");
            s.push_str(&term::section("confirm", w, term::ON_WARN));
            s.push_str(&term::line(
                &format!("{}{} {}?{}", term::BOLD, verb.word(), unit.id, term::RESET),
                w,
            ));
        }
    }

    fn unit_row(&self, u: &Unit, sel: bool) -> String {
        let st = u.state();
        let up = match u.uptime(self.report.host_uptime_s) {
            Some(d) => services::human_uptime(d),
            None => "-".to_string(),
        };
        let (version, certainty) = u.version();
        let version_colour = match certainty {
            Certainty::Running => "",
            Certainty::Stale => term::YELLOW,
            Certainty::Installed | Certainty::Unconfirmed | Certainty::Unknown => term::GREY,
        };
        format!(
            "{} {} {} {} {} {} {}",
            super::cell(u.short(), 26, "", sel),
            super::cell(
                st.word(),
                9,
                if u.latched_failure() {
                    term::YELLOW
                } else {
                    state_colour(st)
                },
                sel,
            ),
            super::cell(&up, 9, if up == "-" { term::GREY } else { "" }, sel),
            super::cell(
                &if u.pid == 0 {
                    "-".to_string()
                } else {
                    u.pid.to_string()
                },
                8,
                if u.pid == 0 { term::GREY } else { "" },
                sel,
            ),
            // A daemon that keeps restarting is up right now and still the
            // thing to look at, so the count is coloured even when the
            // state says running.
            super::cell(
                &u.restarts.to_string(),
                8,
                if u.restarts > 0 {
                    term::YELLOW
                } else {
                    term::GREY
                },
                sel,
            ),
            super::cell(&version, 24, version_colour, sel),
            super::cell(&u.description, 40, term::DIM, sel),
        )
    }

    fn socket_row(&self, sk: &Socket, sel: bool) -> String {
        let stale = sk.stale().len();
        let state = if !sk.reachable() {
            super::cell("refused", 9, term::RED, sel)
        } else {
            super::cell("up", 9, term::GREEN, sel)
        };
        let path = match sk.live() {
            Some(e) => e.path.display().to_string(),
            None => sk
                .endpoints
                .first()
                .map(|e| e.path.display().to_string())
                .unwrap_or_default(),
        };
        format!(
            "{} {} {} {}",
            super::cell(&sk.name, 26, "", sel),
            state,
            super::cell(
                &if stale > 0 {
                    format!("{stale} stale")
                } else {
                    "-".to_string()
                },
                8,
                if stale > 0 { term::YELLOW } else { term::GREY },
                sel,
            ),
            super::cell(&path, 52, term::DIM, sel),
        )
    }

    /// The selected row's explanation, when it has one worth a line.
    fn detail(&self) -> Option<String> {
        let units = self.report.units.len();
        if self.cursor < units {
            let u = self.report.units.get(self.cursor)?;
            let mut parts = vec![u.description.clone()];
            if u.latched_failure() {
                parts.push(format!(
                    "failed with result '{}' on an earlier run; its last start \
                     was skipped on an unmet condition, so this will not recur \
                     and nothing clears it -- `systemctl reset-failed {}` if \
                     the red is in the way",
                    u.result, u.id
                ));
            } else if u.state() == State::Failed {
                parts.push(format!(
                    "failed with result '{}' -- `systemctl status {}` and \
                     `journalctl -u {}` have the detail",
                    u.result, u.id, u.id
                ));
            }
            if u.restarts > 0 {
                parts.push(format!("{} restart(s) since boot", u.restarts));
            }
            if let Some(b) = build_note(u) {
                parts.push(b);
            }
            return Some(parts.join("   "));
        }
        let sk = self.report.sockets.get(self.cursor - units)?;
        let mut parts = Vec::new();
        for e in &sk.endpoints {
            let home = match e.home {
                Home::Runtime => "runtime",
                Home::Client => "client",
            };
            parts.push(match (&e.error, sk.reachable()) {
                (None, _) => format!("{home} {} accepting", e.path.display()),
                // Refused while another path answers: the daemon moved and
                // left this file behind. A client still configured with it
                // fails against a healthy daemon.
                (Some(err), true) => format!(
                    "{home} {} stale ({err}) -- an orphan from an earlier layout, \
                     safe to remove; a client pointed at it fails against a \
                     daemon that is up",
                    e.path.display()
                ),
                (Some(err), false) => format!("{home} {} {err}", e.path.display()),
            });
        }
        Some(parts.join("   "))
    }
}

/// What the version column cannot say on its own: which build is installed
/// when it differs, and why a running version is missing.
fn build_note(u: &Unit) -> Option<String> {
    let b = &u.build;
    if b.stale() {
        return Some(format!(
            "running {}, {} is now {} -- r to restart onto it",
            b.running.as_deref().unwrap_or_default(),
            u.exec_path,
            b.installed.as_deref().unwrap_or_default()
        ));
    }
    if u.pid != 0 && b.running.is_none() {
        return Some(format!(
            "running build unknown: /proc/{}/exe is readable only as root or \
             the unit's user, and the binary must answer --version",
            u.pid
        ));
    }
    if b.replaced {
        return Some(format!(
            "{} was reinstalled after this process started, at the same version",
            u.exec_path
        ));
    }
    None
}

fn state_colour(s: State) -> &'static str {
    match s {
        State::Running | State::Working => term::GREEN,
        State::Failed => term::RED,
        // An armed timer is the healthy resting state of everything it
        // starts, so it reads like a running daemon.
        State::Waiting => term::GREEN,
        // A oneshot that completed, and a unit that was never meant to be
        // up, are both fine. Neither is news. A disabled timer is a
        // deliberate choice, not a fault.
        State::Exited | State::Inactive | State::Disabled => term::GREY,
        State::Starting | State::Stopping | State::Unknown => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn two_units(_: &deploy_env::Layout) -> Report {
        Report {
            units: services::parse_show(
                "Id=dispatcher.service\nDescription=Ur Project dispatcher\n\
                 ActiveState=active\nSubState=running\n\n\
                 Id=dispatch-web.service\nDescription=Ur Project dispatch-web\n\
                 ActiveState=inactive\nSubState=dead\n",
            ),
            ..Report::default()
        }
    }

    fn record(verb: Verb, unit: &Unit) -> Result<(), Error> {
        CALLS.with(|c| c.borrow_mut().push(format!("{} {}", verb.word(), unit.id)));
        Ok(())
    }

    fn deny(verb: Verb, unit: &Unit) -> Result<(), Error> {
        Err(Error::refused(services::control_failure(
            verb,
            unit,
            "Interactive authentication required.",
        )))
    }

    fn calls() -> Vec<String> {
        CALLS.with(|c| c.borrow_mut().drain(..).collect())
    }

    fn tab(control: Control) -> (Services, deploy_env::Layout) {
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(two_units, control);
        s.enter(&layout);
        calls();
        (s, layout)
    }

    #[test]
    fn start_acts_at_once() {
        let (mut s, l) = tab(record);
        s.key(Key::Down, &l);
        s.key(Key::Char('s'), &l);
        assert!(!s.armed());
        assert_eq!(calls(), ["start dispatch-web.service"]);
        assert!(s.status_line(200).contains("start queued for dispatch-web.service"));
    }

    #[test]
    fn stop_and_restart_wait_for_a_yes() {
        let (mut s, l) = tab(record);
        s.key(Key::Char('x'), &l);
        assert!(s.armed());
        s.key(Key::Enter, &l);
        assert!(calls().is_empty(), "Enter must not answer the dialog");
        s.key(Key::Char('n'), &l);
        assert!(!s.armed());
        assert!(calls().is_empty());

        s.key(Key::Char('r'), &l);
        let mut frame = String::new();
        s.frame(120, 40, &mut frame);
        assert!(frame.contains("restart dispatcher.service?"), "{frame}");
        s.key(Key::Char('y'), &l);
        assert_eq!(calls(), ["restart dispatcher.service"]);
    }

    fn one_stale(_: &deploy_env::Layout) -> Report {
        let mut r = two_units(&deploy_env::Layout::under(std::path::Path::new("/")));
        r.units[0].exec_path = "/usr/bin/dispatch".to_string();
        r.units[0].pid = 7;
        r.units[0].build = services::Build {
            running: Some("0.0.43".into()),
            installed: Some("0.0.44".into()),
            replaced: true,
        };
        r
    }

    #[test]
    fn a_build_waiting_on_a_restart_is_named() {
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(one_stale, record);
        s.enter(&layout);
        assert!(s.status_line(400).contains("1 awaiting a restart"));
        let mut frame = String::new();
        s.frame(160, 40, &mut frame);
        assert!(frame.contains("0.0.43"), "{frame}");
        assert!(frame.contains("/usr/bin/dispatch is now 0.0.44"), "{frame}");
    }

    fn with_sockets(_: &deploy_env::Layout) -> Report {
        let socket = |name: &str| Socket {
            name: name.to_string(),
            endpoints: Vec::new(),
        };
        Report {
            sockets: vec![socket("dispatch-web"), socket("orphan")],
            ..two_units(&deploy_env::Layout::under(std::path::Path::new("/")))
        }
    }

    #[test]
    fn a_key_on_a_socket_row_acts_on_its_unit() {
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(with_sockets, record);
        s.enter(&layout);
        s.cursor = 2;
        s.key(Key::Char('s'), &layout);
        assert_eq!(calls(), ["start dispatch-web.service"]);

        s.cursor = 3;
        s.key(Key::Char('s'), &layout);
        assert!(calls().is_empty());
        assert!(s.status_line(400).contains("no unit owns this socket"));
    }

    fn crowded(_: &deploy_env::Layout) -> Report {
        let show: String = (0..14)
            .map(|i| format!("Id=unit{i:02}.service\nDescription=Ur Project unit{i:02}\n\n"))
            .collect();
        Report {
            units: services::parse_show(&show),
            sockets: (0..7)
                .map(|i| Socket {
                    name: format!("sock{i}"),
                    endpoints: Vec::new(),
                })
                .collect(),
            ..Report::default()
        }
    }

    #[test]
    fn the_cursor_row_is_always_drawn_on_a_short_terminal() {
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(crowded, record);
        s.enter(&layout);
        for (cursor, name, hidden) in [
            (0, "unit00", "sock6"),
            (13, "unit13", "unit00"),
            (20, "sock6", "unit00"),
        ] {
            s.cursor = cursor;
            let mut frame = String::new();
            s.frame(160, 24, &mut frame);
            assert!(frame.contains(name), "{cursor}: {frame}");
            assert!(!frame.contains(hidden), "{cursor}: {frame}");
        }
        s.cursor = 13;
        s.key(Key::Char('s'), &layout);
        assert_eq!(calls(), ["start unit13.service"]);
    }

    #[test]
    fn a_polkit_refusal_is_shown_until_the_next_refresh() {
        let (mut s, l) = tab(deny);
        s.key(Key::Char('s'), &l);
        assert!(s.status_line(400).contains("50-dispatch-tui.rules"));
        s.key(Key::Char('g'), &l);
        assert!(s.status_line(400).contains("healthy"));
    }
}
