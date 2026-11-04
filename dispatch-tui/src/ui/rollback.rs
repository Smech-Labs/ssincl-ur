//! The rollback tab: repo, then package, then the build to go back to; planning and applying run on a worker.

use crate::client::{LayoutApi, Snapshot};
use crate::ops::rollback::{self, Dispatch, Plan, Survey};
use crate::ops::topology::{self, Topology};
use crate::term::{self, Key};
use std::sync::{Arc, Mutex};

type Slot<T> = Arc<Mutex<Option<T>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Repos,
    Names,
    Builds,
}

enum Run {
    Idle,
    Planning(Slot<Result<Box<Plan>, String>>),
    Planned(Box<Plan>),
    /// The plan is on screen and the operator has armed the write.
    Confirm(Box<Plan>),
    Applying {
        plan: Box<Plan>,
        lines: Arc<Mutex<Vec<String>>>,
        done: Slot<Result<(), String>>,
        /// ^C must not cut a rollback between the commit and the pins.
        _quiet: term::NoSignals,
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

pub struct Rollback {
    layout: deploy_env::Layout,
    topo: Option<Topology>,
    load: Option<String>,
    repos: Vec<(String, String)>,
    repo: usize,
    names: Vec<String>,
    filter: String,
    name: usize,
    survey: Option<Survey>,
    build: usize,
    retract: bool,
    stage: Stage,
    run: Run,
}

impl Rollback {
    pub fn new(layout: deploy_env::Layout) -> Rollback {
        Rollback {
            layout,
            topo: None,
            load: None,
            repos: Vec::new(),
            repo: 0,
            names: Vec::new(),
            filter: String::new(),
            name: 0,
            survey: None,
            build: 0,
            retract: true,
            stage: Stage::Repos,
            run: Run::Idle,
        }
    }

    pub fn enter(&mut self) {
        if self.topo.is_some() {
            return;
        }
        match topology::read(&self.layout) {
            Ok(t) => {
                self.repos = rollback::repos(&t);
                self.topo = Some(t);
                self.load = None;
            }
            Err(e) => self.load = Some(e.to_string()),
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Planning(_) | Run::Applying { .. })
    }

    /// A dialog is open: the shell's `q` must not double as an answer.
    pub fn armed(&self) -> bool {
        matches!(self.run, Run::Confirm(_))
    }

    /// The package filter is a text field: it takes every key but Tab.
    pub fn typing(&self) -> bool {
        self.stage == Stage::Names && matches!(self.run, Run::Idle)
    }

    fn shown(&self) -> Vec<&String> {
        let f = self.filter.to_ascii_lowercase();
        self.names
            .iter()
            .filter(|n| n.to_ascii_lowercase().contains(&f))
            .collect()
    }

    pub fn key(&mut self, k: Key, api: &dyn LayoutApi) {
        if self.running() {
            return;
        }
        match &self.run {
            Run::Confirm(plan) => {
                match k {
                    Key::Char('y') | Key::Char('Y') => self.start_apply(),
                    Key::Char('n') | Key::Char('N') | Key::Esc => {
                        self.run = Run::Planned(plan.clone());
                    }
                    _ => {}
                }
                return;
            }
            Run::Planned(plan) => {
                match k {
                    Key::Char('r') => self.run = Run::Confirm(plan.clone()),
                    Key::Esc => self.run = Run::Idle,
                    _ => {}
                }
                return;
            }
            Run::Applied { .. } | Run::Failed { .. } => {
                if matches!(k, Key::Esc | Key::Char('g') | Key::Enter) {
                    self.run = Run::Idle;
                    self.resurvey();
                }
                return;
            }
            _ => {}
        }
        match self.stage {
            Stage::Repos => match k {
                Key::Up | Key::Char('k') => self.repo = self.repo.saturating_sub(1),
                Key::Down | Key::Char('j') => {
                    self.repo = (self.repo + 1).min(self.repos.len().saturating_sub(1));
                }
                Key::Enter => self.open_repo(),
                _ => {}
            },
            Stage::Names => match k {
                Key::Up => self.name = self.name.saturating_sub(1),
                Key::Down => self.name = (self.name + 1).min(self.shown().len().saturating_sub(1)),
                Key::Enter => self.open_name(),
                Key::Esc if !self.filter.is_empty() => {
                    self.filter.clear();
                    self.name = 0;
                }
                Key::Esc => self.stage = Stage::Repos,
                Key::Char('\x7f') | Key::Char('\x08') => {
                    self.filter.pop();
                    self.name = 0;
                }
                Key::Char(c) if !c.is_control() => {
                    self.filter.push(c);
                    self.name = 0;
                }
                _ => {}
            },
            Stage::Builds => match k {
                Key::Up | Key::Char('k') => self.build = self.build.saturating_sub(1),
                Key::Down | Key::Char('j') => {
                    let n = self.survey.as_ref().map_or(0, |s| s.releases.len());
                    self.build = (self.build + 1).min(n.saturating_sub(1));
                }
                Key::Char('x') => self.retract = !self.retract,
                Key::Char('g') => self.resurvey(),
                Key::Enter | Key::Char('p') => self.start_plan(false, api),
                Key::Char('d') => self.start_plan(true, api),
                Key::Esc => {
                    self.stage = Stage::Names;
                    self.survey = None;
                }
                _ => {}
            },
        }
    }

    fn repo_name(&self) -> Option<&str> {
        self.repos.get(self.repo).map(|(r, _)| r.as_str())
    }

    fn open_repo(&mut self) {
        let (Some(topo), Some(repo)) = (&self.topo, self.repo_name()) else {
            return;
        };
        let Some(root) = topo.get(repo).map(|r| r.root.clone()) else {
            return;
        };
        match rollback::names(&root) {
            Ok(n) => {
                self.names = n;
                self.filter.clear();
                self.name = 0;
                self.stage = Stage::Names;
            }
            Err(e) => self.fail(e.to_string()),
        }
    }

    fn open_name(&mut self) {
        let Some(name) = self.shown().get(self.name).map(|s| s.to_string()) else {
            return;
        };
        self.filter = name;
        self.build = 0;
        self.resurvey();
        if self.survey.is_some() {
            self.stage = Stage::Builds;
        }
    }

    fn resurvey(&mut self) {
        let (Some(topo), Some(repo)) = (&self.topo, self.repo_name()) else {
            return;
        };
        if self.stage == Stage::Repos {
            return;
        }
        let name = self
            .survey
            .as_ref()
            .map_or(self.filter.clone(), |s| s.name.clone());
        match rollback::survey(topo, repo, &name) {
            Ok(s) => {
                self.build = self.build.min(s.releases.len().saturating_sub(1));
                self.survey = Some(s);
            }
            Err(e) => self.fail(e.to_string()),
        }
    }

    fn fail(&mut self, why: String) {
        self.run = Run::Failed {
            why,
            lines: Vec::new(),
        };
    }

    fn start_plan(&mut self, drop: bool, api: &dyn LayoutApi) {
        let (Some(topo), Some(s)) = (self.topo.clone(), self.survey.clone()) else {
            return;
        };
        let Some(vr) = s.releases.get(self.build).map(|r| r.vr.clone()) else {
            return;
        };
        // The seed path for re-signing is only the daemon's to tell; a
        // rollback that retracts nothing does not need the daemon up.
        let snap = if drop || self.retract {
            match api.snapshot() {
                Ok(s) => s,
                Err(e) => return self.fail(e.to_string()),
            }
        } else {
            Snapshot { repos: Vec::new() }
        };
        let retract = self.retract;
        let slot: Slot<Result<Box<Plan>, String>> = Arc::new(Mutex::new(None));
        let out = slot.clone();
        std::thread::spawn(move || {
            let built = if drop {
                rollback::plan_drop(&topo, &snap, &s.repo, &s.name, &vr)
            } else {
                rollback::plan(&topo, &snap, &s.repo, &s.name, &vr, retract)
            };
            if let Ok(mut g) = out.lock() {
                *g = Some(built.map(Box::new).map_err(|e| e.to_string()));
            }
        });
        self.run = Run::Planning(slot);
    }

    fn start_apply(&mut self) {
        let Run::Confirm(plan) = &self.run else {
            return;
        };
        let plan = plan.clone();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let done: Slot<Result<(), String>> = Arc::new(Mutex::new(None));
        let (p, l, d) = (plan.clone(), lines.clone(), done.clone());
        let prefix = self.layout.prefix().map(std::path::Path::to_path_buf);
        let quiet = term::NoSignals::enter();
        std::thread::spawn(move || {
            let r = rollback::apply(&p, &Dispatch { prefix }, &mut |s| {
                if let Ok(mut g) = l.lock() {
                    g.push(s);
                }
            });
            if let Ok(mut g) = d.lock() {
                *g = Some(r.map_err(|e| e.to_string()));
            }
        });
        self.run = Run::Applying {
            plan,
            lines,
            done,
            _quiet: quiet,
        };
    }

    pub fn pump(&mut self) {
        match &self.run {
            Run::Planning(slot) => {
                let taken = slot.lock().ok().and_then(|mut g| g.take());
                match taken {
                    Some(Ok(p)) => self.run = Run::Planned(p),
                    Some(Err(why)) => self.fail(why),
                    None => {}
                }
            }
            Run::Applying { done, .. } => {
                let taken = done.lock().ok().and_then(|mut g| g.take());
                let Some(r) = taken else { return };
                let Run::Applying { plan, lines, .. } = std::mem::replace(&mut self.run, Run::Idle)
                else {
                    return;
                };
                let lines = lines.lock().map(|g| g.clone()).unwrap_or_default();
                self.run = match r {
                    Ok(()) => Run::Applied { plan, lines },
                    Err(why) => Run::Failed { why, lines },
                };
            }
            _ => {}
        }
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);
        out.push_str(&term::section("rollback", w, term::ON_BAR));
        if let Some(e) = &self.load {
            out.push_str(&super::status_text(
                &format!("cannot read the topology: {e}"),
                &format!("{}{}", term::BOLD, term::RED),
                w,
            ));
            out.push_str("\r\n");
            return;
        }
        self.head(w, out);
        out.push_str("\r\n");
        let room = (rows as usize).saturating_sub(lines_drawn(out) + 6).max(1);
        match &self.run {
            Run::Idle | Run::Planning(_) => self.pick(w, room, out),
            Run::Planned(p) | Run::Confirm(p) => self.plan(p, w, room, out),
            Run::Applying { lines, .. } => {
                let lines = lines.lock().map(|g| g.clone()).unwrap_or_default();
                for l in lines.iter().rev().take(room.saturating_sub(2)).rev() {
                    out.push_str(&term::line(l, w));
                }
                out.push_str(&term::section(
                    "applying -- do not interrupt",
                    w,
                    term::ON_WARN,
                ));
            }
            Run::Applied { plan, lines } => {
                out.push_str(&term::section("applied", w, term::ON_BAR));
                for l in lines.iter().rev().take(room.saturating_sub(1)).rev() {
                    out.push_str(&term::line(l, w));
                }
                let done = match &plan.target {
                    Some(t) => format!("{} in {} now pins {t}", plan.name, plan.repo),
                    None => format!(
                        "{} {} retracted",
                        plan.name,
                        plan.drop
                            .as_ref()
                            .map(|d| d.to_string())
                            .unwrap_or_default()
                    ),
                };
                out.push_str(&term::line(
                    &format!("{}{}{done}{}", term::BOLD, term::GREEN, term::RESET),
                    w,
                ));
            }
            Run::Failed { why, lines } => {
                out.push_str(&term::section("stopped", w, term::ON_DANGER));
                for l in lines.iter().rev().take(room.saturating_sub(3)).rev() {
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

    fn head(&self, w: usize, out: &mut String) {
        let dim = |k: &str, v: String| format!("{}{k:<9}{}{v}", term::DIM, term::RESET);
        let Some(repo) = self.repo_name().filter(|_| self.stage != Stage::Repos) else {
            out.push_str(&term::line(
                &format!(
                    "{}takes a package back to an earlier build: the recipe, the pin, then the retraction{}",
                    term::DIM,
                    term::RESET
                ),
                w,
            ));
            return;
        };
        let registry = self
            .repos
            .get(self.repo)
            .map(|(_, g)| g.as_str())
            .unwrap_or("");
        out.push_str(&term::line(
            &dim(
                "repo",
                format!("{repo}  {}(registry {registry}){}", term::GREY, term::RESET),
            ),
            w,
        ));
        let Some(s) = &self.survey else { return };
        let or_none = |v: &Option<rollback::Vr>| match v {
            Some(v) => v.to_string(),
            None => format!("{}none{}", term::RED, term::RESET),
        };
        out.push_str(&term::line(
            &dim(
                "package",
                format!("{}{}{}", term::BOLD, s.name, term::RESET),
            ),
            w,
        ));
        out.push_str(&term::line(
            &dim(
                "pinned",
                format!(
                    "{}   {}registry{} {}",
                    or_none(&s.pinned),
                    term::DIM,
                    term::RESET,
                    or_none(&s.registry_at)
                ),
            ),
            w,
        ));
    }

    fn pick(&self, w: usize, room: usize, out: &mut String) {
        match self.stage {
            Stage::Repos => {
                out.push_str(&term::line(
                    &super::head(&[("REPO", super::W_REPO), ("REGISTRY", 12)]),
                    w,
                ));
                if self.repos.is_empty() {
                    out.push_str(&term::line(
                        &format!(
                            "{}no repo is the primary of a registry{}",
                            term::DIM,
                            term::RESET
                        ),
                        w,
                    ));
                }
                for (i, (r, g)) in self.repos.iter().enumerate().take(room) {
                    let sel = i == self.repo;
                    let line = format!(
                        "{} {}",
                        super::cell(r, super::W_REPO, "", sel),
                        super::cell(g, 12, "", sel)
                    );
                    out.push_str(&super::row(&line, w, sel));
                }
            }
            Stage::Names => {
                out.push_str(&term::line(
                    &format!(
                        "{}package{}  {}{}_{}",
                        term::DIM,
                        term::RESET,
                        term::BOLD,
                        self.filter,
                        term::RESET
                    ),
                    w,
                ));
                let shown = self.shown();
                let first = self.name.saturating_sub(room.saturating_sub(2));
                for (i, n) in shown
                    .iter()
                    .enumerate()
                    .skip(first)
                    .take(room.saturating_sub(1))
                {
                    let sel = i == self.name;
                    out.push_str(&super::row(&super::cell(n, 40, "", sel), w, sel));
                }
                if shown.is_empty() {
                    out.push_str(&term::line(
                        &format!("{}no package matches{}", term::DIM, term::RESET),
                        w,
                    ));
                }
            }
            Stage::Builds => self.builds(w, room, out),
        }
        if matches!(self.run, Run::Planning(_)) {
            out.push_str(&term::line(
                &format!(
                    "{}planning: reading the registry's history{}",
                    term::DIM,
                    term::RESET
                ),
                w,
            ));
        }
    }

    fn builds(&self, w: usize, room: usize, out: &mut String) {
        let Some(s) = &self.survey else { return };
        out.push_str(&term::line(
            &super::head(&[
                ("BUILD", 14),
                ("", 8),
                ("ARCHES", 16),
                ("SUBPKGS", 8),
                ("STATE", 12),
            ]),
            w,
        ));
        for (i, r) in s.releases.iter().enumerate().take(room.saturating_sub(2)) {
            let sel = i == self.build;
            let mut marks = Vec::new();
            if s.pinned.as_ref() == Some(&r.vr) {
                marks.push("PIN");
            }
            if s.registry_at.as_ref() == Some(&r.vr) {
                marks.push("REG");
            }
            let (state, colour) = if r.complete() {
                ("whole", term::GREEN)
            } else if r.evicted() {
                ("evicted", term::GREY)
            } else if r.archived() {
                ("incomplete", term::RED)
            } else {
                ("retracted", term::GREY)
            };
            let arches: Vec<String> = r.arches().into_iter().collect();
            let line = format!(
                "{} {} {} {} {}",
                super::cell(&r.vr.to_string(), 14, "", sel),
                super::cell(&marks.join(" "), 8, term::YELLOW, sel),
                super::cell(&arches.join(" "), 16, "", sel),
                super::cell(&r.subpkgs().len().to_string(), 8, "", sel),
                super::cell(state, 12, colour, sel),
            );
            out.push_str(&super::row(&line, w, sel));
        }
        out.push_str("\r\n");
        out.push_str(&term::line(
            &format!(
                "{}retract the dropped build{}  {}",
                term::DIM,
                term::RESET,
                if self.retract {
                    "yes"
                } else {
                    "no, keep it archived"
                }
            ),
            w,
        ));
    }

    fn plan(&self, p: &Plan, w: usize, room: usize, out: &mut String) {
        let title = match &p.target {
            Some(t) => format!("plan -- roll {} back to {t}", p.name),
            None => format!(
                "plan -- retract {} {}",
                p.name,
                p.drop.as_ref().map(|d| d.to_string()).unwrap_or_default()
            ),
        };
        out.push_str(&term::section(&title, w, term::ON_BAR));
        for (i, s) in p.steps.iter().enumerate() {
            out.push_str(&term::line(
                &format!("{}{}.{} {}", term::DIM, i + 1, term::RESET, s.describe(p)),
                w,
            ));
        }
        let mut used = p.steps.len();
        for (what, list, colour) in [("removes", &p.removes, term::YELLOW), ("adds", &p.adds, "")] {
            if list.is_empty() || used + 1 >= room {
                continue;
            }
            out.push_str(&term::line(
                &format!(
                    "{}clients{}  upgrade {what} {colour}{}{}",
                    term::DIM,
                    term::RESET,
                    abbreviate(list, 6),
                    term::RESET
                ),
                w,
            ));
            used += 1;
        }
        if p.steps
            .iter()
            .any(|s| matches!(s, rollback::Step::Commit { .. }))
        {
            out.push_str(&term::line(
                &format!(
                    "{}author{}   {} <{}>",
                    term::DIM,
                    term::RESET,
                    p.author.name,
                    p.author.email
                ),
                w,
            ));
        }
        if matches!(self.run, Run::Confirm(_)) {
            out.push_str("\r\n");
            out.push_str(&term::section("apply all of the above?", w, term::ON_WARN));
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        let k: &[(&str, &str)] = match (&self.run, self.stage) {
            (Run::Planning(_) | Run::Applying { .. }, _) => &[("", "working")],
            (Run::Confirm(_), _) => &[("y", "roll back"), ("n", "cancel")],
            (Run::Planned(_), _) => &[
                ("r", "apply"),
                ("esc", "back"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            (Run::Applied { .. } | Run::Failed { .. }, _) => {
                &[("esc", "back"), ("tab", "next tab"), ("q", "quit")]
            }
            (Run::Idle, Stage::Repos) => &[
                ("up/down", "move"),
                ("enter", "open"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            (Run::Idle, Stage::Names) => &[
                ("type", "filter"),
                ("up/down", "move"),
                ("enter", "open"),
                ("esc", "back"),
            ],
            (Run::Idle, Stage::Builds) => &[
                ("up/down", "move"),
                ("enter", "roll back to"),
                ("d", "retract"),
                ("x", "keep dropped"),
                ("esc", "back"),
                ("q", "quit"),
            ],
        };
        super::keybar(k, cols)
    }
}

fn abbreviate(list: &[String], n: usize) -> String {
    let mut s = list.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if list.len() > n {
        s.push_str(&format!(" and {} more", list.len() - n));
    }
    format!("{} subpackage(s): {s}", list.len())
}

fn lines_drawn(out: &str) -> usize {
    out.matches("\r\n").count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::strip_ansi;

    fn tab() -> Rollback {
        let mut r = Rollback::new(deploy_env::Layout::under(std::path::Path::new(
            "/nonexistent-dispatch-tui",
        )));
        r.topo = Some(Topology::default());
        r.repos = vec![("Sandcastle-Base".into(), "base".into())];
        r.names = vec!["glibc".into(), "glib2".into(), "zlib".into()];
        r.stage = Stage::Names;
        r
    }

    struct NoApi;
    impl LayoutApi for NoApi {
        fn snapshot(&self) -> Result<Snapshot, crate::error::Error> {
            Err(crate::error::Error::Wire("no daemon in this test".into()))
        }
        fn reload_trust(&self) -> Result<Snapshot, crate::error::Error> {
            unreachable!()
        }
        fn install_root(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<crate::client::RootInstalled, crate::error::Error> {
            unreachable!()
        }
    }

    #[test]
    fn typing_filters_and_backspace_and_esc_unwind_it() {
        let mut r = tab();
        assert!(r.typing());
        for c in "gli".chars() {
            r.key(Key::Char(c), &NoApi);
        }
        assert_eq!(r.shown(), ["glibc", "glib2"]);
        r.key(Key::Char('b'), &NoApi);
        r.key(Key::Char('c'), &NoApi);
        assert_eq!(r.shown(), ["glibc"]);
        r.key(Key::Char('\x7f'), &NoApi);
        assert_eq!(r.filter, "glib");
        assert_eq!(r.shown().len(), 2);
        r.key(Key::Esc, &NoApi);
        assert!(r.filter.is_empty());
        r.key(Key::Esc, &NoApi);
        assert_eq!(r.stage, Stage::Repos);
        assert!(!r.typing());
    }

    #[test]
    fn q_is_a_letter_while_typing() {
        let mut r = tab();
        r.key(Key::Char('q'), &NoApi);
        assert_eq!(r.filter, "q");
    }

    #[test]
    fn the_names_stage_draws_the_filter_and_the_matches() {
        let mut r = tab();
        r.key(Key::Char('z'), &NoApi);
        let mut s = String::new();
        r.frame(100, 30, &mut s);
        let s = strip_ansi(&s);
        assert!(s.contains("package  z_"), "{s}");
        assert!(s.contains("zlib") && !s.contains("glibc"), "{s}");
    }

    fn planned(confirm: bool) -> Rollback {
        let vr = |r| rollback::Vr {
            version: "2.44".into(),
            release: r,
        };
        let p = Box::new(Plan {
            repo: "Sandcastle-Base".into(),
            root: "/nonexistent-dispatch-tui".into(),
            name: "glibc".into(),
            target: Some(vr(8)),
            drop: Some(vr(9)),
            steps: vec![rollback::Step::Pins],
            removes: vec!["locale/de_DE".into(), "locale/en_US".into()],
            adds: Vec::new(),
            author: registry_git::Identity::new("sofar", "sofar@ur-build"),
        });
        let mut r = tab();
        r.stage = Stage::Builds;
        r.run = if confirm {
            Run::Confirm(p)
        } else {
            Run::Planned(p)
        };
        r
    }

    #[test]
    fn a_plan_names_its_steps_and_what_clients_lose_and_r_arms_it() {
        let mut r = planned(false);
        let mut s = String::new();
        r.frame(120, 40, &mut s);
        let s = strip_ansi(&s);
        assert!(s.contains("PLAN -- ROLL GLIBC BACK TO 2.44-8"), "{s}");
        assert!(
            s.contains("1. re-roll Sandcastle-Base's pins; glibc must then pin 2.44-8"),
            "{s}"
        );
        assert!(
            s.contains("upgrade removes 2 subpackage(s): locale/de_DE, locale/en_US"),
            "{s}"
        );
        assert!(!s.contains("author"), "no commit step, no author line: {s}");
        assert!(!r.armed());
        r.key(Key::Char('y'), &NoApi);
        assert!(!r.armed(), "y means nothing until r arms the dialog");
        r.key(Key::Char('r'), &NoApi);
        assert!(r.armed());
        r.key(Key::Esc, &NoApi);
        assert!(matches!(r.run, Run::Planned(_)));
    }

    #[test]
    fn the_confirm_dialog_asks_before_anything_runs() {
        let r = planned(true);
        let mut s = String::new();
        r.frame(120, 40, &mut s);
        assert!(strip_ansi(&s).contains("APPLY ALL OF THE ABOVE?"));
        assert!(strip_ansi(&r.keys(200)).contains("roll back"));
    }

    #[test]
    fn a_long_client_list_is_abbreviated() {
        let l: Vec<String> = (0..9).map(|i| format!("locale/x{i}")).collect();
        let s = abbreviate(&l, 6);
        assert!(s.starts_with("9 subpackage(s): locale/x0"), "{s}");
        assert!(s.ends_with("and 3 more"), "{s}");
    }

    #[test]
    fn the_builds_stage_labels_each_release_by_its_state() {
        use crate::ops::retract::{Build, Nvra, Subpkg};
        let release = |r: u64, archived: bool, on_disk: bool, evicted: bool| rollback::Release {
            vr: rollback::Vr { version: "2.44".into(), release: r },
            builds: vec![Build {
                nvra: Nvra { name: "glibc".into(), version: "2.44".into(), release: r, arch: "x86_64".into() },
                subpkgs: vec![Subpkg {
                    key: format!("pkgs/glibc/lib/2.44/{r}/x86_64/pkg-meta"),
                    on_disk,
                    current: false,
                    archived,
                    evicted,
                }],
            }],
        };
        let mut r = tab();
        r.stage = Stage::Builds;
        r.survey = Some(Survey {
            repo: "Sandcastle-Base".into(),
            registry: "base".into(),
            name: "glibc".into(),
            pinned: Some(rollback::Vr { version: "2.44".into(), release: 9 }),
            registry_at: Some(rollback::Vr { version: "2.44".into(), release: 9 }),
            releases: vec![
                release(9, true, true, false),
                release(8, true, true, true),
                release(7, true, false, false),
                release(6, false, false, false),
            ],
        });
        let mut s = String::new();
        r.frame(120, 40, &mut s);
        let s = strip_ansi(&s);
        let state = |vr: &str| {
            let line = s.lines().find(|l| l.contains(vr) && l.contains("x86_64")).unwrap_or_else(|| panic!("{vr}: {s}"));
            line.split_whitespace().last().unwrap().to_string()
        };
        assert_eq!(state("2.44-9"), "whole");
        assert!(s.lines().any(|l| l.contains("2.44-9") && l.contains("PIN REG")), "{s}");
        assert_eq!(state("2.44-8"), "evicted");
        assert_eq!(state("2.44-7"), "incomplete");
        assert_eq!(state("2.44-6"), "retracted");
    }
}
