//! The services tab: unit and socket state, and start, stop and restart.

use crate::error::Error;
use crate::ops::services::{self, Certainty, Home, Report, Socket, State, Unit, Verb};
use crate::term::{self, Key};
use std::time::{Duration, Instant};

type Survey = fn(&deploy_env::Layout) -> Report;
type Control = fn(Verb, &Unit) -> Result<(), Error>;

/// How long the tab may sit open before it surveys again on its own.
pub const AUTO_REFRESH: Duration = Duration::from_secs(600);

pub struct Services {
    pub report: Report,
    pub cursor: usize,
    loaded: bool,
    surveyed: Option<Instant>,
    /// A stop or restart waiting on y/n. Start has no dialog: bringing up
    /// a unit that is down interrupts nothing.
    confirm: Option<(Verb, Vec<Unit>)>,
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
            surveyed: None,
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
        self.surveyed = Some(Instant::now());
    }

    /// Time left before [`Services::tick`] re-surveys, for the key wait.
    pub fn until_due(&self) -> Duration {
        self.surveyed
            .map_or(Duration::ZERO, |at| AUTO_REFRESH.saturating_sub(at.elapsed()))
    }

    /// Re-survey once [`AUTO_REFRESH`] has passed. Keeps the last outcome,
    /// and waits while a dialog is open so the y/n is not asked about rows
    /// that moved underneath it.
    pub fn tick(&mut self, layout: &deploy_env::Layout) {
        if self.loaded && self.confirm.is_none() && self.until_due().is_zero() {
            self.reload(layout);
        }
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
        if let Some((verb, targets)) = &self.confirm {
            match k {
                Key::Char('y') | Key::Char('Y') => {
                    let (verb, targets) = (*verb, targets.clone());
                    self.confirm = None;
                    self.act(verb, &targets, layout);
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
            Key::Char('R') => self.stage_restart_all(),
            _ => {}
        }
    }

    /// Running daemons only: restart starts an idle unit, and a timer's
    /// service is a job its timer owns.
    fn stage_restart_all(&mut self) {
        let running: Vec<Unit> = self
            .report
            .units
            .iter()
            .filter(|u| u.state() == State::Running && !u.timer_driven())
            .cloned()
            .collect();
        if running.is_empty() {
            self.outcome = Some(Err("no running unit to restart".to_string()));
            return;
        }
        self.confirm = Some((Verb::Restart, running));
    }

    fn stage(&mut self, verb: Verb, layout: &deploy_env::Layout) {
        let Some(unit) = self.selected_unit() else {
            self.outcome = Some(Err("no unit owns this socket".to_string()));
            return;
        };
        match verb {
            Verb::Start => self.act(verb, &[unit], layout),
            Verb::Stop | Verb::Restart => self.confirm = Some((verb, vec![unit])),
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
    fn act(&mut self, verb: Verb, targets: &[Unit], layout: &deploy_env::Layout) {
        let errors: Vec<String> = targets
            .iter()
            .filter_map(|u| (self.control)(verb, u).err().map(|e| e.to_string()))
            .collect();
        self.reload(layout);
        let queued = targets.len() - errors.len();
        self.outcome = Some(if errors.is_empty() {
            Ok(format!(
                "{} queued for {} -- g to refresh as it settles",
                verb.word(),
                names(targets)
            ))
        } else if queued == 0 {
            Err(errors.join("; "))
        } else {
            Err(format!(
                "{} queued for {queued} of {}; {}",
                verb.word(),
                targets.len(),
                errors.join("; ")
            ))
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
                ("R", "restart all"),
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
            for l in term::wrap(&detail, w.saturating_sub(term::MARGINS).max(8)) {
                s.push_str(&term::line(&format!("{}{l}", term::DIM), w));
            }
        }

        if let Some((verb, targets)) = &self.confirm {
            s.push_str("\r\n");
            s.push_str(&term::section("confirm", w, term::ON_WARN));
            s.push_str(&term::line(
                &format!("{}{} {}?{}", term::BOLD, verb.word(), names(targets), term::RESET),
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

fn names(units: &[Unit]) -> String {
    match units {
        [one] => one.id.clone(),
        many => format!(
            "all {} running units ({})",
            many.len(),
            many.iter().map(Unit::short).collect::<Vec<_>>().join(", ")
        ),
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
    fn tick_resurveys_only_when_due_and_keeps_the_outcome() {
        let (mut s, l) = tab(record);
        s.key(Key::Char('x'), &l);
        s.report = Report::default();
        s.tick(&l);
        assert!(s.report.units.is_empty(), "not due yet");

        s.surveyed = Some(Instant::now() - AUTO_REFRESH);
        s.tick(&l);
        assert!(s.report.units.is_empty(), "an open dialog holds the refresh");

        s.key(Key::Esc, &l);
        s.tick(&l);
        assert_eq!(s.report.units.len(), 2);
        assert!(s.status_line(200).contains("cancelled"));
        assert!(!s.until_due().is_zero());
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

    fn three_running(_: &deploy_env::Layout) -> Report {
        Report {
            units: services::parse_show(
                "Id=dispatcher.service\nDescription=d\nActiveState=active\nSubState=running\n\n\
                 Id=dispatch-web.service\nDescription=w\nActiveState=inactive\nSubState=dead\n\n\
                 Id=designer.service\nDescription=s\nActiveState=active\nSubState=running\n\
                 TriggeredBy=designer.socket\n\n\
                 Id=gc.service\nDescription=g\nActiveState=active\nSubState=running\n\
                 TriggeredBy=gc.timer\n\n\
                 Id=gc.timer\nDescription=t\nActiveState=active\nSubState=waiting\n",
            ),
            ..Report::default()
        }
    }

    #[test]
    fn restart_all_takes_only_the_running_units_after_a_yes() {
        let l = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(three_running, record);
        s.enter(&l);
        calls();
        s.key(Key::Char('R'), &l);
        assert!(s.armed());
        let mut frame = String::new();
        s.frame(160, 40, &mut frame);
        assert!(
            frame.contains("restart all 2 running units (dispatcher, designer)?"),
            "{frame}"
        );
        assert!(calls().is_empty());
        s.key(Key::Char('y'), &l);
        assert_eq!(calls(), ["restart dispatcher.service", "restart designer.service"]);
        assert!(s.status_line(200).contains("restart queued for all 2 running units"));
    }

    #[test]
    fn restart_all_with_nothing_running_says_so() {
        let (mut s, l) = tab(record);
        s.report.units[0].active = "inactive".to_string();
        s.key(Key::Char('R'), &l);
        assert!(!s.armed());
        assert!(s.status_line(200).contains("no running unit to restart"));
    }

    #[test]
    fn restart_all_reports_the_units_that_refused() {
        let l = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(three_running, deny);
        s.enter(&l);
        s.key(Key::Char('R'), &l);
        s.key(Key::Char('y'), &l);
        let line = s.status_line(400);
        assert!(line.contains("restart dispatcher.service:"), "{line}");
        assert!(line.contains("restart designer.service:"), "{line}");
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

    fn troubled(_: &deploy_env::Layout) -> Report {
        let mut units = services::parse_show(
            "Id=dispatcher.service\nDescription=Ur Project dispatcher\nActiveState=failed\n\
             SubState=failed\nResult=exit-code\nNRestarts=3\n\n\
             Id=first-boot.service\nDescription=Ur Project first boot\nActiveState=failed\n\
             SubState=failed\nResult=exit-code\nConditionResult=no\n\n\
             Id=dispatch-web.service\nDescription=Ur Project web\nActiveState=active\n\
             SubState=running\nMainPID=42\nActiveEnterTimestampMonotonic=1000000\n\n\
             Id=mirror.service\nDescription=Ur Project mirror\nActiveState=active\n\
             SubState=running\nMainPID=43\n\n\
             Id=push.timer\nDescription=Ur Project push\nActiveState=inactive\n\
             UnitFileState=disabled\n",
        );
        units[2].build.running = Some("0.0.44".into());
        units[3].exec_path = "/usr/bin/mirror".into();
        units[3].build = services::Build {
            running: Some("0.0.44".into()),
            installed: Some("0.0.44".into()),
            replaced: true,
        };
        let ep = |home, path: &str, error: Option<&str>| services::Endpoint {
            home,
            path: path.into(),
            reachable: error.is_none(),
            error: error.map(String::from),
        };
        Report {
            units,
            sockets: vec![
                Socket {
                    name: "dispatch-web".into(),
                    endpoints: vec![
                        ep(Home::Runtime, "/run/ur/web.sock", None),
                        ep(Home::Client, "/run/web/web.sock", Some("connection refused")),
                    ],
                },
                Socket {
                    name: "dispatcher".into(),
                    endpoints: vec![ep(Home::Runtime, "/run/ur/d.sock", Some("no such file"))],
                },
            ],
            host_uptime_s: 3601,
            systemd_error: None,
        }
    }

    fn detail_at(s: &mut Services, cursor: usize) -> String {
        s.cursor = cursor;
        s.detail().unwrap_or_default()
    }

    #[test]
    fn each_row_explains_itself() {
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(troubled, record);
        assert!(s.status_line(200).contains("not loaded"));
        s.enter(&layout);
        let d = detail_at(&mut s, 0);
        assert!(d.contains("failed with result 'exit-code'") && d.contains("journalctl -u dispatcher.service"), "{d}");
        assert!(d.contains("3 restart(s) since boot"), "{d}");
        let d = detail_at(&mut s, 1);
        assert!(d.contains("systemctl reset-failed first-boot.service"), "{d}");
        let d = detail_at(&mut s, 2);
        assert!(!d.contains("running build unknown") && !d.contains("reinstalled"), "{d}");
        let d = detail_at(&mut s, 3);
        assert!(d.contains("/usr/bin/mirror was reinstalled"), "{d}");
        let d = detail_at(&mut s, 5);
        assert!(d.contains("runtime /run/ur/web.sock accepting"), "{d}");
        assert!(d.contains("client /run/web/web.sock stale (connection refused) -- an orphan"), "{d}");
        let d = detail_at(&mut s, 6);
        assert_eq!(d, "runtime /run/ur/d.sock no such file");
        assert_eq!(detail_at(&mut s, 9), "");

        let st = strip(&s.status_line(200));
        assert!(st.contains("1 unit(s) failed, 1 daemon(s) unreachable"), "{st}");
        let mut f = String::new();
        s.cursor = 0;
        s.frame(200, 40, &mut f);
        let f = strip(&f);
        for want in ["dispatch-web", "1h 0m", "42", "refused", "1 stale", "/run/ur/web.sock", "disabled"] {
            assert!(f.contains(want), "{want}: {f}");
        }
    }

    fn strip(s: &str) -> String {
        crate::ui::tests::strip_ansi(s)
    }

    #[test]
    fn a_reinstalled_binary_at_the_same_version_is_noted() {
        let mut u = troubled(&deploy_env::Layout::under(std::path::Path::new("/"))).units.remove(3);
        assert_eq!(build_note(&u).as_deref(), Some("/usr/bin/mirror was reinstalled after this process started, at the same version"));
        u.build.running = None;
        assert!(build_note(&u).unwrap().starts_with("running build unknown: /proc/43/exe"));
        u.pid = 0;
        u.build.replaced = false;
        assert_eq!(build_note(&u), None);
    }

    #[test]
    fn systemd_that_cannot_be_asked_is_the_status() {
        fn broken(_: &deploy_env::Layout) -> Report {
            Report {
                systemd_error: Some("systemctl: not found".into()),
                ..Report::default()
            }
        }
        let layout = deploy_env::Layout::under(std::path::Path::new("/nonexistent"));
        let mut s = Services::with(broken, record);
        s.enter(&layout);
        assert!(strip(&s.status_line(200)).contains("systemd could not be consulted: systemctl: not found"));
        s.key(Key::Char('s'), &layout);
        assert!(strip(&s.status_line(200)).contains("no unit owns this socket"));
    }

    #[test]
    fn j_k_move_and_escape_cancels_with_a_word() {
        let (mut s, l) = tab(record);
        s.key(Key::Char('j'), &l);
        s.key(Key::Char('j'), &l);
        assert_eq!(s.cursor, 1);
        s.key(Key::Char('k'), &l);
        s.key(Key::Char('k'), &l);
        assert_eq!(s.cursor, 0);
        s.key(Key::Char('r'), &l);
        assert!(strip(&s.keys(200)).contains("confirm"));
        s.key(Key::Esc, &l);
        assert!(!s.armed());
        assert!(strip(&s.status_line(200)).contains("cancelled"));
        assert!(strip(&s.keys(200)).contains("restart"));
        s.key(Key::Char('z'), &l);
        assert!(calls().is_empty());
    }

    #[test]
    fn every_state_has_a_colour() {
        for st in [
            State::Running, State::Working, State::Failed, State::Waiting, State::Exited,
            State::Inactive, State::Disabled, State::Starting, State::Stopping, State::Unknown,
        ] {
            let _ = state_colour(st);
        }
        assert_eq!(state_colour(State::Failed), term::RED);
        assert_eq!(state_colour(State::Starting), "");
    }

    fn endpoint(path: &str, up: bool) -> services::Endpoint {
        services::Endpoint {
            home: Home::Runtime,
            path: path.into(),
            reachable: up,
            error: (!up).then(|| "connection refused".to_string()),
        }
    }

    fn socket(name: &str, ups: &[bool]) -> Socket {
        Socket {
            name: name.to_string(),
            endpoints: ups
                .iter()
                .enumerate()
                .map(|(i, up)| endpoint(&format!("/run/{name}{i}.sock"), *up))
                .collect(),
        }
    }

    fn loaded(units: &str, sockets: Vec<Socket>) -> Services {
        let mut s = Services::new();
        s.report = Report {
            units: services::parse_show(units),
            sockets,
            ..Report::default()
        };
        s.loaded = true;
        s
    }

    const RUNNING: &str = "Id=web.service\nDescription=web\nActiveState=active\nSubState=running\n\n";
    const FAILED: &str = "Id=web.service\nDescription=web\nActiveState=failed\nSubState=failed\n\n";
    const LATCHED: &str =
        "Id=web.service\nDescription=web\nActiveState=failed\nSubState=failed\nConditionResult=no\n\n";

    fn said(s: &Services, colour: &str, text: &str) {
        assert_eq!(s.status_line(400), super::super::status_text(text, colour, 400));
    }

    #[test]
    fn the_summary_names_each_trouble_on_its_own() {
        let red = format!("{}{}", term::BOLD, term::RED);
        said(&loaded(RUNNING, vec![socket("d", &[true])]), term::GREEN, "1 unit(s) healthy, 1 daemon(s) reachable");
        said(&loaded(FAILED, vec![socket("d", &[true])]), &red, "1 unit(s) failed, 0 daemon(s) unreachable");
        said(&loaded(RUNNING, vec![socket("d", &[false])]), &red, "0 unit(s) failed, 1 daemon(s) unreachable");
        let yellow = |pending, stale, latched| {
            format!(
                "1 unit(s) healthy, 1 daemon(s) reachable, {pending} awaiting a restart onto the \
                 installed build, {stale} orphaned socket file(s), {latched} latched failure(s)"
            )
        };
        said(&loaded(RUNNING, vec![socket("d", &[true, false])]), term::YELLOW, &yellow(0, 1, 0));
        said(&loaded(LATCHED, vec![socket("d", &[true])]), term::YELLOW, &yellow(0, 0, 1));
        let mut pending = loaded(RUNNING, vec![socket("d", &[true])]);
        pending.report.units[0].build = services::Build {
            running: Some("0.0.1".into()),
            installed: Some("0.0.2".into()),
            replaced: false,
        };
        said(&pending, term::YELLOW, &yellow(1, 0, 0));
    }

    #[test]
    fn the_selected_unit_or_socket_row_is_the_marked_one() {
        let mut s = loaded(
            "Id=a.service\nDescription=a\n\nId=b.service\nDescription=b\n\n",
            vec![socket("sa", &[true]), socket("sb", &[false])],
        );
        let marked = |s: &Services| -> Vec<String> {
            let mut f = String::new();
            s.frame(200, 40, &mut f);
            strip(&f)
                .lines()
                .filter(|l| l.starts_with("> "))
                .map(|l| l[2..].split(' ').next().unwrap().to_string())
                .collect()
        };
        s.cursor = 1;
        assert_eq!(marked(&s), ["b"]);
        let mut f = String::new();
        s.frame(200, 40, &mut f);
        let described = |d: &str| f.contains(&format!("{}{d}{}", term::DIM, " ".repeat(39)));
        assert!(described("a") && !described("b"), "{f:?}");
        s.cursor = 3;
        assert_eq!(marked(&s), ["sb"]);
    }

    #[test]
    fn a_socket_cell_says_up_or_refused() {
        let s = loaded(RUNNING, Vec::new());
        let up = s.socket_row(&socket("d", &[true]), false);
        assert!(up.contains(&format!("{}up       {}", term::GREEN, term::RESET)), "{up:?}");
        let down = s.socket_row(&socket("d", &[false]), false);
        assert!(down.contains(&format!("{}refused  {}", term::RED, term::RESET)), "{down:?}");
    }

    #[test]
    fn a_unit_that_never_restarted_says_nothing_about_restarts() {
        let s = loaded(RUNNING, Vec::new());
        assert_eq!(s.detail().as_deref(), Some("web"));
    }
}
