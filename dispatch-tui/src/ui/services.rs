//! The services tab: unit state and socket reachability.

use crate::ops::services::{self, Home, Report, Socket, State, Unit};
use crate::term::{self, Key};

#[derive(Default)]
pub struct Services {
    pub report: Report,
    pub cursor: usize,
    loaded: bool,
}

impl Services {
    pub fn new() -> Services {
        Services::default()
    }

    /// Rows are units then sockets, one list, so up/down walks the whole
    /// screen rather than trapping the cursor in the first half.
    fn len(&self) -> usize {
        self.report.units.len() + self.report.sockets.len()
    }

    pub fn refresh(&mut self, layout: &deploy_env::Layout) {
        self.report = services::survey(layout);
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
        match k {
            Key::Up | Key::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            Key::Down | Key::Char('j') => {
                if self.cursor + 1 < self.len() {
                    self.cursor += 1;
                }
            }
            Key::Char('g') => self.refresh(layout),
            _ => {}
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        super::keybar(
            &[
                ("up/down", "move"),
                ("g", "refresh"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            cols,
        )
    }

    pub fn status_line(&self, cols: usize) -> String {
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
        if failed > 0 || down > 0 {
            return super::status_text(
                &format!("{failed} unit(s) failed, {down} daemon(s) unreachable"),
                format!("{}{}", term::BOLD, term::RED).as_str(),
                cols,
            );
        }
        if stale > 0 || latched > 0 {
            return super::status_text(
                &format!(
                    "{} unit(s) healthy, {} daemon(s) reachable, \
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
                ("DESCRIPTION", 40),
            ]),
            w,
        ));

        // Two headings and their column rows, the sockets heading, the key
        // line and the status line.
        let room = ((rows as usize).saturating_sub(14)).max(2);
        let unit_room = room.saturating_sub(self.report.sockets.len()).max(1);
        for (i, u) in self.report.units.iter().enumerate().take(unit_room) {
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
        for (i, sk) in self.report.sockets.iter().enumerate() {
            let sel = units + i == self.cursor;
            s.push_str(&super::row(&self.socket_row(sk, sel), w, sel));
        }

        if let Some(detail) = self.detail() {
            s.push_str("\r\n");
            for l in term::wrap(&detail, w.saturating_sub(term::MARGIN * 2).max(8)) {
                s.push_str(&term::line(&format!("{}{l}", term::DIM), w));
            }
        }
    }

    fn unit_row(&self, u: &Unit, sel: bool) -> String {
        let st = u.state();
        let up = match u.uptime(self.report.host_uptime_s) {
            Some(d) => services::human_uptime(d),
            None => "-".to_string(),
        };
        format!(
            "{} {} {} {} {} {}",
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
            super::cell(&u.description, 40, term::DIM, sel),
        )
    }

    fn socket_row(&self, sk: &Socket, sel: bool) -> String {
        let stale = sk.stale().len();
        let state = if !sk.reachable() {
            super::cell("refused", 9, term::RED, sel)
        } else if stale > 0 {
            // Reachable, but a client using the other path would fail. Not
            // an outage, so not red.
            super::cell("up", 9, term::GREEN, sel)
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
