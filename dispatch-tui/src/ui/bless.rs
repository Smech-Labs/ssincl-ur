//! The bless tab; apply runs inline with signal keys off because the API handle cannot cross threads.

use crate::client::MaintApi;
use crate::ops::bless::{self, Done, Plan};
use crate::ops::compare::{self, Wave};
use crate::term;
use std::sync::{Arc, Mutex};

type Planned = Arc<Mutex<Option<Result<Box<Plan>, String>>>>;

enum Run {
    Idle,
    Planning {
        outcome: Planned,
    },
    Planned(Box<Plan>),
    /// The plan is on screen and the operator has armed the write.
    Confirm(Box<Plan>),
    /// Confirmed; the next pump runs it, after one frame has said so.
    Applying {
        plan: Box<Plan>,
        shown: bool,
    },
    Applied {
        plan: Box<Plan>,
        lines: Vec<String>,
    },
    Failed {
        why: String,
        lines: Vec<String>,
    },
}

pub struct Bless {
    layout: deploy_env::Layout,
    waves: Vec<Wave>,
    wave: usize,
    load: Option<String>,
    run: Run,
}

impl Bless {
    pub fn new(layout: deploy_env::Layout) -> Bless {
        Bless {
            layout,
            waves: Vec::new(),
            wave: 0,
            load: None,
            run: Run::Idle,
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Planning { .. } | Run::Applying { .. })
    }

    /// True while a dialog is open, so the shell's `q` cannot double as an
    /// answer to it.
    pub fn armed(&self) -> bool {
        matches!(self.run, Run::Confirm(_))
    }

    pub fn enter(&mut self) {
        if !self.waves.is_empty() || self.load.is_some() {
            return;
        }
        match crate::ops::topology::read(&self.layout) {
            Ok(topo) => {
                self.waves = compare::waves_on_disk(&self.layout, &topo);
                self.wave = self
                    .waves
                    .iter()
                    .position(|w| w.rounds.len() >= 3)
                    .unwrap_or(0);
            }
            Err(e) => self.load = Some(e.to_string()),
        }
    }

    fn generation(&self) -> Option<u32> {
        self.waves.get(self.wave).map(|w| w.generation)
    }

    pub fn key(&mut self, k: term::Key) {
        if self.running() {
            return;
        }
        match (&self.run, k) {
            // The dialog owns y/n while it is open; nothing else does.
            (Run::Confirm(_), term::Key::Char('y') | term::Key::Char('Y')) => self.apply(),
            (Run::Confirm(plan), term::Key::Char('n') | term::Key::Char('N') | term::Key::Esc) => {
                self.run = Run::Planned(plan.clone());
            }
            (_, term::Key::Char('p') | term::Key::Char('g')) => self.start_plan(),
            (Run::Planned(plan), term::Key::Char('b')) if !plan.nothing_to_do() => {
                self.run = Run::Confirm(plan.clone());
            }
            (_, term::Key::Char('w')) if !self.waves.is_empty() => {
                self.wave = (self.wave + 1) % self.waves.len();
                // The plan describes a generation; keeping it on screen beside
                // a different one is the one way this tab could lie.
                self.run = Run::Idle;
            }
            _ => {}
        }
    }

    fn start_plan(&mut self) {
        let Some(generation) = self.generation() else {
            return;
        };
        let layout = self.layout.clone();
        let outcome: Planned = Arc::new(Mutex::new(None));
        let slot = outcome.clone();
        std::thread::spawn(move || {
            let built = crate::ops::topology::read(&layout)
                .and_then(|topo| bless::plan(&layout, &topo, generation, None));
            if let Ok(mut g) = slot.lock() {
                *g = Some(built.map(Box::new).map_err(|e| e.to_string()));
            }
        });
        self.run = Run::Planning { outcome };
    }

    /// The write. Only reachable through the dialog; `pump` runs it.
    fn apply(&mut self) {
        let Run::Confirm(plan) = &self.run else {
            return;
        };
        self.run = Run::Applying { plan: plan.clone(), shown: false };
    }

    fn run_apply(&mut self, api: &dyn MaintApi) {
        let Run::Applying { plan, .. } = std::mem::replace(&mut self.run, Run::Idle) else {
            return;
        };
        let mut lines = Vec::new();
        let done: Result<Vec<Done>, _> = {
            let _guard = term::NoSignals::enter();
            bless::apply(api, &plan, &mut |line| lines.push(line.to_string()))
        };
        self.run = match done {
            Ok(_) => Run::Applied { plan, lines },
            Err(e) => Run::Failed { why: e.to_string(), lines },
        };
    }

    pub fn pump(&mut self, api: &dyn MaintApi) {
        match &mut self.run {
            Run::Planning { outcome } => {
                let taken = outcome.lock().ok().and_then(|mut g| g.take());
                match taken {
                    Some(Ok(plan)) => self.run = Run::Planned(plan),
                    Some(Err(why)) => {
                        self.run = Run::Failed {
                            why,
                            lines: Vec::new(),
                        }
                    }
                    None => {}
                }
            }
            Run::Applying { shown, .. } => {
                if *shown {
                    self.run_apply(api);
                } else {
                    // Let the shell draw the banner before the call blocks.
                    *shown = true;
                }
            }
            _ => {}
        }
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);

        out.push_str(&term::section("bless", w, term::ON_BAR));
        self.head(w, out);
        out.push_str("\r\n");

        let (title, style) = match &self.run {
            Run::Confirm(_) => ("confirm".to_string(), term::ON_WARN),
            Run::Applied { .. } => ("applied".to_string(), term::ON_BAR),
            Run::Failed { .. } => ("stopped".to_string(), term::ON_DANGER),
            Run::Planned(p) if p.nothing_to_do() => ("plan".to_string(), term::ON_BAR),
            Run::Planned(p) => (format!("plan -- {} step(s)", p.steps.len()), term::ON_BAR),
            _ => ("plan".to_string(), term::ON_BAR),
        };
        out.push_str(&term::section(&title, w, style));
        self.body(w, rows, out);
    }

    fn head(&self, w: usize, out: &mut String) {
        if let Some(e) = &self.load {
            out.push_str(&super::status_text(
                &format!("cannot read the topology: {e}"),
                &format!("{}{}", term::BOLD, term::RED),
                w,
            ));
            out.push_str("\r\n");
            return;
        }
        let Some(wave) = self.waves.get(self.wave) else {
            out.push_str(&term::line(
                &format!("{}no Buildroot-N.M rounds on this machine", term::DIM),
                w,
            ));
            return;
        };
        out.push_str(&term::line(
            &format!(
                "{}generation{} {}   {}{} round(s) on disk{}",
                term::DIM,
                term::RESET,
                wave.generation,
                term::GREY,
                wave.rounds.len(),
                term::RESET
            ),
            w,
        ));

        match &self.run {
            Run::Planned(p) | Run::Confirm(p) | Run::Applied { plan: p, .. } => {
                out.push_str(&term::line(
                    &format!(
                        "{}tip{}        {}{}{}",
                        term::DIM,
                        term::RESET,
                        term::BOLD,
                        p.tip,
                        term::RESET
                    ),
                    w,
                ));
                out.push_str(&term::line(
                    &format!(
                        "{}proof{}      {} == {} == {} {}over {} targets{}",
                        term::DIM,
                        term::RESET,
                        p.triple[0],
                        short(&p.triple[1]),
                        short(&p.triple[2]),
                        term::GREY,
                        p.proved_over,
                        term::RESET
                    ),
                    w,
                ));
                if let Some(o) = &p.outgoing {
                    out.push_str(&term::line(
                        &format!("{}replacing{}  {o}", term::DIM, term::RESET),
                        w,
                    ));
                }
            }
            _ => {}
        }
    }

    fn body(&self, w: usize, rows: u16, out: &mut String) {
        let room = (rows as usize).saturating_sub(lines_drawn(out) + 5).max(1);
        match &self.run {
            Run::Idle => out.push_str(&term::line(
                &format!(
                    "{}press p to work out what blessing this generation still needs{}",
                    term::DIM,
                    term::RESET
                ),
                w,
            )),
            Run::Planning { .. } => out.push_str(&term::line(
                &format!("{}comparing the wave's rounds{}", term::DIM, term::RESET),
                w,
            )),
            Run::Planned(p) if p.nothing_to_do() => out.push_str(&term::line(
                &format!(
                    "{}{}already blessed; nothing to do{}",
                    term::BOLD,
                    term::GREEN,
                    term::RESET
                ),
                w,
            )),
            Run::Planned(p) | Run::Confirm(p) => {
                for (i, s) in p.steps.iter().enumerate().take(room) {
                    out.push_str(&term::line(
                        &format!("{}{}.{} {}", term::DIM, i + 1, term::RESET, s.describe()),
                        w,
                    ));
                }
                if matches!(self.run, Run::Confirm(_)) {
                    out.push_str("\r\n");
                    out.push_str(&term::section("apply all of the above?", w, term::ON_WARN));
                    if p.needs_restart() {
                        out.push_str(&term::line(
                            &format!(
                                "{}scratch_buildroot_repo is read only at startup; this needs \
                                 a dispatcher restart afterwards{}",
                                term::DIM,
                                term::RESET
                            ),
                            w,
                        ));
                    }
                }
            }
            Run::Applying { .. } => {
                out.push_str(&term::section(
                    "applying: this blocks for up to 30 min -- do not interrupt",
                    w,
                    term::ON_WARN,
                ));
            }
            Run::Applied { lines, .. } => {
                for l in lines.iter().rev().take(room).rev() {
                    out.push_str(&term::line(l, w));
                }
                if let Run::Applied { plan, .. } = &self.run {
                    out.push_str(&term::line(
                        &format!(
                            "{}{}{} blessed{}",
                            term::BOLD,
                            term::GREEN,
                            plan.tip,
                            term::RESET
                        ),
                        w,
                    ));
                    if plan.needs_restart() {
                        out.push_str(&term::line(
                            &format!(
                                "{}now run: systemctl restart dispatcher{}",
                                term::YELLOW,
                                term::RESET
                            ),
                            w,
                        ));
                    }
                }
            }
            Run::Failed { why, lines } => {
                for l in lines.iter().rev().take(room.saturating_sub(2)).rev() {
                    out.push_str(&term::line(l, w));
                }
                out.push_str(&super::status_text(
                    why,
                    &format!("{}{}", term::BOLD, term::RED),
                    w,
                ));
                out.push_str("\r\n");
            }
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        match &self.run {
            Run::Planning { .. } | Run::Applying { .. } => {
                super::keybar(&[("", "working")], cols)
            }
            Run::Confirm(_) => super::keybar(&[("y", "bless"), ("n", "cancel")], cols),
            Run::Planned(p) if !p.nothing_to_do() => super::keybar(
                &[
                    ("b", "bless"),
                    ("g", "re-plan"),
                    ("w", "wave"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            ),
            _ => super::keybar(
                &[
                    ("p", "plan"),
                    ("w", "wave"),
                    ("tab", "next tab"),
                    ("q", "quit"),
                ],
                cols,
            ),
        }
    }
}

fn short(name: &str) -> &str {
    name.strip_prefix("Buildroot-").unwrap_or(name)
}

fn lines_drawn(out: &str) -> usize {
    out.matches("\r\n").count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::bless::Step;
    use crate::ops::compare::Round;
    use crate::ui::tests::strip_ansi;

    fn wave(generation: u32, n: u32) -> Wave {
        Wave {
            generation,
            rounds: (1..=n)
                .map(|i| Round {
                    name: format!("Buildroot-{generation}.{i}"),
                    number: i,
                    root: format!("/nonexistent-dispatch-tui/{i}").into(),
                    floor: None,
                })
                .collect(),
        }
    }

    fn plan(steps: usize) -> Box<Plan> {
        Box::new(Plan {
            generation: 9,
            tip: "Buildroot-9.3".to_string(),
            triple: ["Buildroot-9.1".into(), "Buildroot-9.2".into(), "Buildroot-9.3".into()],
            proved_over: 4,
            outgoing: None,
            steps: (0..steps)
                .map(|i| Step::Repoint {
                    repo: format!("Repo-{i}"),
                    from: "Buildroot-8.5".to_string(),
                })
                .collect(),
        })
    }

    fn tab(run: Run) -> Bless {
        let mut b = Bless::new(deploy_env::Layout::under(std::path::Path::new(
            "/nonexistent-dispatch-tui",
        )));
        b.waves = vec![wave(9, 3), wave(8, 1)];
        b.run = run;
        b
    }

    fn frame(b: &Bless, rows: u16) -> String {
        let mut s = String::new();
        b.frame(100, rows, &mut s);
        s
    }

    #[test]
    fn each_state_titles_its_block() {
        let titled = |run: Run, title: &str, style: &str| {
            let f = frame(&tab(run), 40);
            assert!(f.contains(&term::section(title, 100, style)), "{title}: {f:?}");
        };
        titled(Run::Confirm(plan(2)), "confirm", term::ON_WARN);
        titled(Run::Applied { plan: plan(2), lines: Vec::new() }, "applied", term::ON_BAR);
        titled(Run::Failed { why: "no".into(), lines: Vec::new() }, "stopped", term::ON_DANGER);
        titled(Run::Planned(plan(0)), "plan", term::ON_BAR);
        titled(Run::Planned(plan(2)), "plan -- 2 step(s)", term::ON_BAR);
    }

    #[test]
    fn a_plan_with_steps_lists_them_and_offers_bless() {
        let b = tab(Run::Planned(plan(2)));
        let f = strip_ansi(&frame(&b, 40));
        assert!(f.contains("1. repoint Repo-0"), "{f}");
        assert!(f.contains("2. repoint Repo-1"), "{f}");
        assert!(!f.contains("already blessed"), "{f}");
        assert!(strip_ansi(&b.keys(200)).contains("bless"));
        let done = tab(Run::Planned(plan(0)));
        assert!(strip_ansi(&frame(&done, 40)).contains("already blessed; nothing to do"));
        assert!(!strip_ansi(&done.keys(200)).contains("bless"));
    }

    #[test]
    fn the_steps_take_only_the_rows_left() {
        let b = tab(Run::Planned(plan(30)));
        let steps = |rows: u16| strip_ansi(&frame(&b, rows)).matches(". repoint ").count();
        assert_eq!(steps(20), 9);
        assert_eq!(steps(30), 19);
        assert_eq!(steps(60), 30);
    }

    #[test]
    fn a_busy_tab_offers_only_the_working_key() {
        let b = tab(Run::Planning { outcome: Arc::new(Mutex::new(None)) });
        assert_eq!(b.keys(80), super::super::keybar(&[("", "working")], 80));
        let b = tab(Run::Applying { plan: plan(1), shown: false });
        assert_eq!(b.keys(80), super::super::keybar(&[("", "working")], 80));
    }

    #[test]
    fn w_cycles_the_waves_and_drops_the_plan() {
        let mut b = tab(Run::Planned(plan(1)));
        b.key(term::Key::Char('w'));
        assert_eq!(b.wave, 1);
        assert!(matches!(b.run, Run::Idle));
        b.key(term::Key::Char('w'));
        assert_eq!(b.wave, 0);
        let mut none = tab(Run::Idle);
        none.waves.clear();
        none.key(term::Key::Char('w'));
        assert_eq!(none.wave, 0);
    }

    #[test]
    fn enter_opens_the_wave_that_can_hold_a_triple_and_reads_once() {
        let d = crate::ui::bless_tab_tests::deployment("Buildroot-8.5\n");
        let layout = deploy_env::Layout::under(d.path());
        let dir = layout.repos().join("Buildroot-8.1").join("pkgs/zstd/bin/1.0/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), crate::ui::compare_tab_tests::meta("z")).unwrap();
        let mut b = Bless::new(layout.clone());
        b.enter();
        assert_eq!(b.waves.len(), 2);
        assert_eq!(b.generation(), Some(9));

        let mut again = Bless::new(layout);
        again.load = Some("stale".to_string());
        again.enter();
        assert!(again.waves.is_empty());
        assert_eq!(again.load.as_deref(), Some("stale"));
    }
}
