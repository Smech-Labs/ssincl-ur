//! The retention tab: pick a repo and a policy, plan a payload eviction pass on
//! a worker thread, then evict it after a y/n.

use crate::client::LayoutApi;
use crate::ops::retain::{self, Ask, Budget, Plan};
use crate::term;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

type Slot<T> = Arc<Mutex<Option<Result<T, String>>>>;

const AGES: [u64; 5] = [0, 365, 180, 90, 30];
const BUDGETS: [u64; 6] = [10, 50, 100, 250, 500, 1024];

enum Run {
    Idle,
    Planning(Slot<Box<Plan>>),
    Planned(Box<Plan>),
    Confirm(Box<Plan>),
    Evicting { plan: Box<Plan>, outcome: Slot<repo_server::EvictOutcome> },
    Evicted { plan: Box<Plan>, keys: usize },
    Failed(String),
}

pub struct Retain {
    layout: deploy_env::Layout,
    /// Local, non-mirror repos and how many roots each has.
    repos: Vec<(String, u64)>,
    repo: usize,
    load: Option<String>,
    /// Index into the repo's roots: 0 is off, otherwise `--signed-before-root`.
    retired_root: u64,
    age: usize,
    no_provenance: bool,
    floor: Option<u32>,
    superseded: bool,
    keep: usize,
    budget: usize,
    run: Run,
}

impl Retain {
    pub fn new(layout: deploy_env::Layout) -> Retain {
        Retain {
            layout,
            repos: Vec::new(),
            repo: 0,
            load: None,
            retired_root: 0,
            age: 0,
            no_provenance: false,
            floor: None,
            superseded: false,
            keep: retain::DEFAULT_KEEP,
            budget: 1,
            run: Run::Idle,
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Planning(_) | Run::Evicting { .. })
    }

    pub fn armed(&self) -> bool {
        matches!(self.run, Run::Confirm(_))
    }

    pub fn enter(&mut self) {
        if !self.repos.is_empty() || self.load.is_some() {
            return;
        }
        match crate::ops::topology::read(&self.layout) {
            Ok(topo) => {
                self.repos = topo
                    .stage_repos
                    .iter()
                    .filter(|r| r.url.is_none() && r.root.join("metadata/1.root.json").exists())
                    .map(|r| (r.name.clone(), roots(&r.root.join("metadata"))))
                    .collect();
            }
            Err(e) => self.load = Some(e.to_string()),
        }
    }

    fn ask(&self) -> Ask {
        let days = AGES[self.age];
        Ask {
            signed_before_root: (self.retired_root > 0).then_some(self.retired_root),
            before: (days > 0).then(|| SystemTime::now() - Duration::from_secs(days * 86_400)),
            no_provenance: self.no_provenance,
            buildroot_below: self.floor,
            keep: self.keep,
            budget: Budget::Bytes(BUDGETS[self.budget] << 30),
            superseded: self.superseded,
        }
    }

    pub fn key(&mut self, k: term::Key, api: &dyn LayoutApi) {
        if self.running() {
            return;
        }
        match (&self.run, k) {
            (Run::Confirm(_), term::Key::Char('y') | term::Key::Char('Y')) => self.evict(api),
            (Run::Confirm(plan), term::Key::Char('n') | term::Key::Char('N') | term::Key::Esc) => {
                self.run = Run::Planned(plan.clone());
            }
            (Run::Confirm(_), _) => {}
            (_, term::Key::Char('p') | term::Key::Enter) => self.start_plan(),
            (Run::Planned(plan), term::Key::Char('e')) if !plan.plan.builds.is_empty() => {
                self.run = Run::Confirm(plan.clone());
            }
            (_, k) => {
                if self.adjust(k) {
                    // A plan for other settings beside these would be the one way the tab lies.
                    self.run = Run::Idle;
                }
            }
        }
    }

    /// A settings key; true when it changed something.
    fn adjust(&mut self, k: term::Key) -> bool {
        let roots = self.repos.get(self.repo).map_or(0, |r| r.1);
        match k {
            term::Key::Char('r') if !self.repos.is_empty() => {
                self.repo = (self.repo + 1) % self.repos.len();
                self.retired_root = 0;
            }
            term::Key::Char('k') => {
                self.retired_root = match self.retired_root {
                    0 if roots >= 2 => 2,
                    n if n > 0 && n < roots => n + 1,
                    _ => 0,
                };
            }
            term::Key::Char('d') => self.age = (self.age + 1) % AGES.len(),
            term::Key::Char('v') => self.no_provenance = !self.no_provenance,
            term::Key::Char('f') => {
                self.floor = match self.floor {
                    None => Some(2),
                    Some(g) if g < 9 => Some(g + 1),
                    Some(_) => None,
                };
            }
            term::Key::Char('s') => self.superseded = !self.superseded,
            term::Key::Char('+') => self.keep += 1,
            term::Key::Char('-') => self.keep = self.keep.saturating_sub(1),
            term::Key::Char('b') => self.budget = (self.budget + 1) % BUDGETS.len(),
            _ => return false,
        }
        true
    }

    fn start_plan(&mut self) {
        let Some((repo, _)) = self.repos.get(self.repo).cloned() else {
            return;
        };
        let (layout, ask) = (self.layout.clone(), self.ask());
        let outcome: Slot<Box<Plan>> = Arc::new(Mutex::new(None));
        let slot = outcome.clone();
        std::thread::spawn(move || {
            let built = crate::ops::topology::read(&layout)
                .and_then(|topo| retain::plan(&topo, &layout, &repo, &ask));
            if let Ok(mut g) = slot.lock() {
                *g = Some(built.map(Box::new).map_err(|e| e.to_string()));
            }
        });
        self.run = Run::Planning(outcome);
    }

    /// The seed path needs the daemon, which cannot cross threads; the write
    /// itself goes to a worker so the keyboard stays live.
    fn evict(&mut self, api: &dyn LayoutApi) {
        let Run::Confirm(plan) = std::mem::replace(&mut self.run, Run::Idle) else {
            return;
        };
        let seed = match api.snapshot().and_then(|s| crate::ops::retract::seed_path(&s, &plan.repo)) {
            Ok(s) => s,
            Err(e) => {
                self.run = Run::Failed(e.to_string());
                return;
            }
        };
        let outcome: Slot<repo_server::EvictOutcome> = Arc::new(Mutex::new(None));
        let (slot, job) = (outcome.clone(), plan.clone());
        std::thread::spawn(move || {
            let done = retain::apply(&job, &seed).map_err(|e| e.to_string());
            if let Ok(mut g) = slot.lock() {
                *g = Some(done);
            }
        });
        self.run = Run::Evicting { plan, outcome };
    }

    pub fn pump(&mut self) {
        match &mut self.run {
            Run::Planning(slot) => match slot.lock().ok().and_then(|mut g| g.take()) {
                Some(Ok(plan)) => self.run = Run::Planned(plan),
                Some(Err(why)) => self.run = Run::Failed(why),
                None => {}
            },
            Run::Evicting { plan, outcome } => match outcome.lock().ok().and_then(|mut g| g.take()) {
                Some(Ok(out)) => {
                    let plan = plan.clone();
                    self.run = Run::Evicted { plan, keys: out.evicted_keys.len() };
                }
                Some(Err(why)) => self.run = Run::Failed(why),
                None => {}
            },
            _ => {}
        }
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);
        out.push_str(&term::section("retention", w, term::ON_BAR));
        self.head(w, out);
        out.push_str("\r\n");
        let (title, style) = match &self.run {
            Run::Confirm(_) => ("confirm", term::ON_WARN),
            Run::Failed(_) => ("stopped", term::ON_DANGER),
            Run::Evicted { .. } => ("evicted", term::ON_BAR),
            _ => ("plan", term::ON_BAR),
        };
        out.push_str(&term::section(title, w, style));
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
        let Some((repo, roots)) = self.repos.get(self.repo) else {
            out.push_str(&term::line(&format!("{}no published local repo{}", term::DIM, term::RESET), w));
            return;
        };
        let field = |key: &str, name: &str, value: String| {
            format!("{}{key}{} {name:<18} {value}", term::YELLOW, term::RESET)
        };
        let off = || format!("{}off{}", term::GREY, term::RESET);
        let lines = [
            field("r", "repo", format!("{}{repo}{}  {}{roots} root(s){}", term::BOLD, term::RESET, term::GREY, term::RESET)),
            field(
                "k",
                "retired key",
                if self.retired_root > 0 {
                    format!("signed by a key only roots before {} enroll", self.retired_root)
                } else {
                    off()
                },
            ),
            field(
                "d",
                "published before",
                match AGES[self.age] {
                    0 => off(),
                    days => format!("{days} days ago"),
                },
            ),
            field("v", "no provenance", if self.no_provenance { "yes".to_string() } else { off() }),
            field("f", "buildroot below", self.floor.map_or_else(off, |g| format!("Buildroot-{g}"))),
            field("s", "all superseded", if self.superseded { "yes".to_string() } else { off() }),
            field("+-", "keep", format!("the newest {} superseded build(s) per name", self.keep)),
            field("b", "budget", format!("{}G per pass", BUDGETS[self.budget])),
        ];
        for l in lines {
            out.push_str(&term::line(&l, w));
        }
    }

    fn body(&self, w: usize, rows: u16, out: &mut String) {
        let dim = |s: &str| term::line(&format!("{}{s}{}", term::DIM, term::RESET), w);
        let room = (rows as usize).saturating_sub(out.matches("\r\n").count() + 5).max(1);
        match &self.run {
            Run::Idle => out.push_str(&dim("press p to plan a pass with these settings")),
            Run::Planning(_) => out.push_str(&dim("walking every manifest and record in the repo")),
            Run::Evicting { .. } => out.push_str(&term::section("evicting: one roll of the repo's metadata", w, term::ON_WARN)),
            Run::Failed(why) => {
                out.push_str(&super::status_text(why, &format!("{}{}", term::BOLD, term::RED), w));
                out.push_str("\r\n");
            }
            Run::Evicted { plan, keys } => {
                out.push_str(&term::line(
                    &format!(
                        "{}{}{} pkg-meta key(s) of {} build(s) evicted in {}{}",
                        term::BOLD,
                        term::GREEN,
                        keys,
                        plan.plan.builds.len(),
                        plan.repo,
                        term::RESET
                    ),
                    w,
                ));
                out.push_str(&dim(&format!(
                    "gc frees {} once the {}h min-age has passed: dispatch-tui gc {} --yes",
                    super::verify::human(plan.plan.frees_bytes),
                    crate::ops::gc::DEFAULT_MIN_AGE.as_secs() / 3600,
                    plan.repo
                )));
            }
            Run::Planned(p) | Run::Confirm(p) => {
                for l in summary(p).into_iter().take(room.saturating_sub(4)) {
                    out.push_str(&term::line(&l, w));
                }
                if matches!(self.run, Run::Confirm(_)) {
                    out.push_str("\r\n");
                    out.push_str(&term::section(
                        &format!("evict these {} build(s)?", p.plan.builds.len()),
                        w,
                        term::ON_WARN,
                    ));
                    out.push_str(&dim(
                        "their payloads go at the next gc; pkg-meta, stubs and records stay, \
                         and republishing a build brings it back",
                    ));
                }
            }
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        match &self.run {
            Run::Planning(_) | Run::Evicting { .. } => super::keybar(&[("", "working")], cols),
            Run::Confirm(_) => super::keybar(&[("y", "evict"), ("n", "cancel")], cols),
            Run::Planned(p) if !p.plan.builds.is_empty() => super::keybar(
                &[("e", "evict"), ("p", "re-plan"), ("r k d v f s + - b", "settings"), ("tab", "next tab"), ("q", "quit")],
                cols,
            ),
            _ => super::keybar(
                &[("p", "plan"), ("r k d v f s + - b", "settings"), ("tab", "next tab"), ("q", "quit")],
                cols,
            ),
        }
    }
}

/// The plan as lines: what matched, what the guards kept, and the largest builds.
fn summary(plan: &Plan) -> Vec<String> {
    let p = &plan.plan;
    let mut out = vec![format!(
        "matched {} superseded build(s); kept {} as the newest {}, {} as inputs of another \
         repo's current build",
        p.matched, p.kept_newest, plan.ask.keep, p.kept_protected
    )];
    if p.already_evicted > 0 {
        out.push(format!("{} build(s) already evicted", p.already_evicted));
    }
    let (Some(first), Some(last)) = (p.builds.first(), p.builds.last()) else {
        out.push("nothing to evict".to_string());
        return out;
    };
    out.push(format!(
        "{}{}{} build(s), published {} to {}: the next gc frees {}{}{} in {} blob(s)",
        term::BOLD,
        p.builds.len(),
        term::RESET,
        day(first.published),
        day(last.published),
        term::BOLD,
        super::verify::human(p.frees_bytes),
        term::RESET,
        p.frees_blobs
    ));
    if p.over_budget > 0 {
        out.push(format!("{} more past the budget wait for a later pass", p.over_budget));
    }
    let mut largest: Vec<&repo_server::PlannedBuild> = p.builds.iter().collect();
    largest.sort_by_key(|b| std::cmp::Reverse(b.frees_bytes));
    out.push(String::new());
    for b in largest {
        out.push(format!(
            "  {:<40} {:>8}  {}{}{}",
            b.build.to_string(),
            super::verify::human(b.frees_bytes),
            term::GREY,
            day(b.published),
            term::RESET
        ));
    }
    out
}

fn day(t: SystemTime) -> String {
    pkg_tuf::format_expires(t)[..10].to_string()
}

fn roots(meta: &std::path::Path) -> u64 {
    (1u64..).take_while(|n| meta.join(format!("{n}.root.json")).exists()).count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::strip_ansi;

    fn tab() -> Retain {
        let mut t = Retain::new(deploy_env::Layout::under(std::path::Path::new("/nonexistent-dispatch-tui")));
        t.repos = vec![("Sandcastle-Base".to_string(), 3), ("Sandcastle-Common".to_string(), 2)];
        t
    }

    fn planned(builds: usize) -> Box<Plan> {
        let at = |s| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        Box::new(Plan {
            repo: "Sandcastle-Base".to_string(),
            root: "/nonexistent-dispatch-tui/repo".into(),
            ask: Ask { keep: 2, ..Default::default() },
            keys: Default::default(),
            protected: Default::default(),
            topo: Default::default(),
            plan: repo_server::RetentionPlan {
                builds: (0..builds)
                    .map(|i| repo_server::PlannedBuild {
                        build: repo_server::BuildId { name: "llvm".into(), version: "21.1.8".into(), release: i as u64 + 8 },
                        keys: Vec::new(),
                        published: at(1_780_000_000 + i as u64 * 86_400),
                        frees_bytes: (i as u64 + 1) << 30,
                        frees_blobs: 1,
                    })
                    .collect(),
                frees_bytes: 3 << 30,
                frees_blobs: builds,
                matched: builds + 2,
                kept_newest: 2,
                ..Default::default()
            },
        })
    }

    fn frame(t: &Retain) -> String {
        let mut s = String::new();
        t.frame(120, 50, &mut s);
        strip_ansi(&s)
    }

    #[test]
    fn k_walks_the_roots_past_the_first_and_back_to_off() {
        let mut t = tab();
        let seen: Vec<u64> = (0..4)
            .map(|_| {
                t.adjust(term::Key::Char('k'));
                t.retired_root
            })
            .collect();
        assert_eq!(seen, [2, 3, 0, 2]);
        t.adjust(term::Key::Char('r'));
        assert_eq!(t.retired_root, 0, "a new repo starts with no key picked");
        t.adjust(term::Key::Char('k'));
        t.adjust(term::Key::Char('k'));
        assert_eq!(t.retired_root, 0, "Common has 2 roots: only 2 is a choice");
    }

    #[test]
    fn a_settings_key_drops_the_plan() {
        let mut t = tab();
        t.run = Run::Planned(planned(2));
        let api = crate::ui::tests::Fake::from_json(r#"{"repos":[]}"#);
        t.key(term::Key::Char('+'), &api);
        assert!(matches!(t.run, Run::Idle));
        assert_eq!(t.keep, 3);
    }

    #[test]
    fn a_plan_lists_the_largest_first_and_arms_on_e() {
        let mut t = tab();
        t.run = Run::Planned(planned(3));
        let f = frame(&t);
        let big = f.find("llvm 21.1.8-10").unwrap();
        let small = f.find("llvm 21.1.8-8").unwrap();
        assert!(big < small, "{f}");
        assert!(f.contains("3 build(s), published"), "{f}");
        let api = crate::ui::tests::Fake::from_json(r#"{"repos":[]}"#);
        t.key(term::Key::Char('e'), &api);
        assert!(t.armed());
        assert!(frame(&t).contains("EVICT THESE 3 BUILD(S)?"));
        t.key(term::Key::Char('n'), &api);
        assert!(matches!(t.run, Run::Planned(_)));
    }

    #[test]
    fn an_empty_plan_cannot_be_armed() {
        let mut t = tab();
        t.run = Run::Planned(planned(0));
        t.key(term::Key::Char('e'), &crate::ui::tests::Fake::from_json(r#"{"repos":[]}"#));
        assert!(!t.armed());
        assert!(frame(&t).contains("nothing to evict"));
    }

    #[test]
    fn a_dialog_ignores_settings_keys() {
        let mut t = tab();
        t.run = Run::Confirm(planned(1));
        t.key(term::Key::Char('+'), &crate::ui::tests::Fake::from_json(r#"{"repos":[]}"#));
        assert!(t.armed());
        assert_eq!(t.keep, retain::DEFAULT_KEEP);
    }

    const BASE: &str = "Sandcastle-Base";

    /// Base with zstd 1.0-1 superseded by the current 1.0-2, its seed where
    /// `Fake::new` says the daemon keeps it, and a topology naming it.
    fn published() -> (tempfile::TempDir, Retain) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("repos").join(BASE);
        std::fs::create_dir_all(&root).unwrap();
        let (_, private) = pkg_sign::generate();
        let hex = hex::encode(private.to_bytes().as_slice());
        let signer = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
        std::fs::write(d.path().join(format!("{BASE}.seed")), format!("{hex}\n")).unwrap();
        let items: Vec<repo_server::PublishItem> = [1u32, 2]
            .iter()
            .map(|&release| {
                let body = format!("zstd-{release}");
                let mut m = crate::ui::compare_tab_tests::manifest("zstd", &body);
                m.package.release = release;
                m.payload.size = body.len() as u64;
                let payload_path = d.path().join(format!("{body}.pkg-data"));
                std::fs::write(&payload_path, &body).unwrap();
                repo_server::PublishItem {
                    name: "zstd".into(),
                    subpkg: "bin".into(),
                    version: "1.0".into(),
                    release: release.into(),
                    arch: "x86_64".into(),
                    claimed_sha256: crate::ui::compare_tab_tests::sha(&body),
                    manifest_bytes: pkg_format::canonical_bytes(&m),
                    payload_path,
                }
            })
            .collect();
        let pins = repo_server::PinSet {
            current: [("zstd".to_string(), repo_server::Nvr { version: "1.0".into(), release: 2 })].into(),
            ..Default::default()
        };
        repo_server::Repo::open(&root).unwrap().publish_layer(&items, Some(&pins), Some(&signer)).unwrap();
        let layout = deploy_env::Layout::under(d.path());
        std::fs::create_dir_all(layout.topology().parent().unwrap()).unwrap();
        std::fs::write(layout.topology(), format!("[[stage_repos]]\nname = \"{BASE}\"\nroot = \"{}\"\n", root.display()))
            .unwrap();
        let mut t = Retain::new(layout);
        t.enter();
        assert_eq!(t.repos, [(BASE.to_string(), 1)]);
        (d, t)
    }

    /// Pump until the worker settles, as the console's tick does.
    fn settle(t: &mut Retain) {
        for _ in 0..500 {
            t.pump();
            if !t.running() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the worker never finished");
    }

    #[test]
    fn plan_then_e_then_y_evicts_on_a_worker() {
        let (d, mut t) = published();
        let api = crate::ui::tests::Fake::new(d.path(), BASE, true);
        for k in ['s', '-', '-'] {
            t.key(term::Key::Char(k), &api);
        }
        t.key(term::Key::Char('p'), &api);
        assert!(t.running());
        settle(&mut t);
        let Run::Planned(p) = &t.run else { panic!("{}", frame(&t)) };
        assert_eq!(p.plan.builds.len(), 1);

        t.key(term::Key::Char('e'), &api);
        t.key(term::Key::Char('y'), &api);
        assert!(matches!(t.run, Run::Evicting { .. }));
        settle(&mut t);
        assert!(matches!(t.run, Run::Evicted { keys: 1, .. }), "{}", frame(&t));
        assert!(frame(&t).contains("1 pkg-meta key(s) of 1 build(s) evicted in Sandcastle-Base"));
        let hours = crate::ops::gc::DEFAULT_MIN_AGE.as_secs() / 3600;
        assert!(frame(&t).contains(&format!("once the {hours}h min-age has passed")), "{}", frame(&t));
    }

    #[test]
    fn a_failed_plan_or_a_missing_seed_path_stops_the_tab() {
        let (_d, mut t) = published();
        let api = crate::ui::tests::Fake::from_json(r#"{"repos":[]}"#);
        t.key(term::Key::Char('p'), &api);
        settle(&mut t);
        assert!(matches!(&t.run, Run::Failed(why) if why.contains("name a selector")), "{}", frame(&t));

        for k in ['s', '-', '-', 'p'] {
            t.key(term::Key::Char(k), &api);
        }
        settle(&mut t);
        t.key(term::Key::Char('e'), &api);
        t.key(term::Key::Char('y'), &api);
        assert!(matches!(&t.run, Run::Failed(why) if why.contains("no gated seed path")), "{}", frame(&t));
        assert!(frame(&t).contains("STOPPED"));
    }

    #[test]
    fn each_settings_key_changes_what_is_asked() {
        type Field = fn(&Ask) -> String;
        let mut t = tab();
        let fields: [(char, Field); 7] = [
            ('d', |a| format!("{}", a.before.is_some())),
            ('v', |a| format!("{}", a.no_provenance)),
            ('f', |a| format!("{:?}", a.buildroot_below)),
            ('s', |a| format!("{}", a.superseded)),
            ('+', |a| format!("{}", a.keep)),
            ('-', |a| format!("{}", a.keep)),
            ('b', |a| format!("{:?}", a.budget)),
        ];
        for (k, field) in fields {
            let before = field(&t.ask());
            assert!(t.adjust(term::Key::Char(k)), "{k}");
            assert_ne!(field(&t.ask()), before, "{k}");
        }
        assert!(!t.adjust(term::Key::Char('x')));
    }
}
