//! The compare tab: a wave's rounds, its two tip boundaries, and the drift.
//!
//! The question is one bit -- does the triple-double hold -- and the screen is
//! built around answering it before anything else. What follows is the drift,
//! ordered so the class that survives waiting is at the top: a round still
//! filling produces thousands of `absent` lines, and three genuine content
//! divergences buried under them would never be read.
//!
//! The comparison runs on its own thread. Three rounds is several thousand
//! manifest parses over a repo tree the size of a distribution, and a console
//! that stops servicing the keyboard for that long is one an operator cannot
//! quit or resize.

use crate::ops::compare::{self, Drift, Event, Selection, Triple, Verdict, Wave};
use crate::term;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};

/// Where the worker leaves its result. Set before the sender is dropped, so a
/// disconnected channel means both "every event has been delivered" and "the
/// outcome is readable".
type Outcome = Arc<Mutex<Option<Result<Box<Triple>, String>>>>;

enum Run {
    Idle,
    Running {
        rx: Receiver<Event>,
        outcome: Outcome,
        started: std::time::Instant,
    },
    Done {
        triple: Box<Triple>,
        elapsed: std::time::Duration,
    },
    Failed(String),
}

pub struct Compare {
    layout: deploy_env::Layout,
    waves: Vec<Wave>,
    /// Index into `waves`, and the first of the three rounds inside it.
    wave: usize,
    offset: usize,
    /// Set when the topology could not be read at all. Without it the tab
    /// would show an empty wave list and read as "this deployment has no
    /// rounds", which is a different and much more alarming statement.
    load: Option<String>,
    run: Run,
    round: String,
    round_at: (usize, usize),
    progress: (u64, u64),
    cursor: usize,
    /// The selected content drift, localized to the files that moved. Cached
    /// against the cursor it was computed for: localizing re-reads two
    /// manifests, which is cheap once per selection and not once per frame.
    detail: Option<(usize, Vec<String>)>,
}

impl Compare {
    pub fn new(layout: deploy_env::Layout) -> Compare {
        Compare {
            layout,
            waves: Vec::new(),
            wave: 0,
            offset: 0,
            load: None,
            run: Run::Idle,
            round: String::new(),
            round_at: (0, 0),
            progress: (0, 0),
            cursor: 0,
            detail: None,
        }
    }

    pub fn running(&self) -> bool {
        matches!(self.run, Run::Running { .. })
    }

    /// Read the topology the first time the tab is opened. Cheap -- one small
    /// file -- but it is still not paid for by an operator who came to sign a
    /// repo.
    pub fn enter(&mut self) {
        if !self.waves.is_empty() || self.load.is_some() {
            return;
        }
        match crate::ops::topology::read(&self.layout) {
            Ok(topo) => {
                // On-disk discovery, not topology alone: a settled wave has
                // its intermediates dropped from the topology while the trees
                // remain, and that is exactly when the proof is wanted.
                self.waves = compare::waves_on_disk(&self.layout, &topo);
                // Open on the newest wave that could hold a triple-double at
                // all: a retired generation survives as a single blessed tip
                // and stays in the topology forever, so "newest" and "newest
                // worth looking at" are different questions.
                self.wave = self
                    .waves
                    .iter()
                    .position(|w| w.rounds.len() >= 3)
                    .unwrap_or(0);
                self.offset = self.tip_offset();
            }
            Err(e) => self.load = Some(e.to_string()),
        }
    }

    fn tip_offset(&self) -> usize {
        self.waves
            .get(self.wave)
            .map(|w| w.rounds.len().saturating_sub(3))
            .unwrap_or(0)
    }

    /// The three rounds the tab is pointed at, if the wave has three.
    pub fn selection(&self) -> Option<Selection> {
        let w = self.waves.get(self.wave)?;
        let r = w.rounds.get(self.offset..self.offset + 3)?;
        Some(Selection {
            generation: w.generation,
            rounds: [r[0].clone(), r[1].clone(), r[2].clone()],
        })
    }

    pub fn key(&mut self, k: term::Key) {
        match k {
            term::Key::Char('c') | term::Key::Enter if !self.running() => self.start(),
            term::Key::Char('w') if !self.running() => self.next_wave(),
            term::Key::Char('[') if !self.running() => {
                self.offset = self.offset.saturating_sub(1);
                self.invalidate();
            }
            term::Key::Char(']') if !self.running() => {
                let last = self.tip_offset();
                self.offset = (self.offset + 1).min(last);
                self.invalidate();
            }
            term::Key::Up => {
                self.cursor = self.cursor.saturating_sub(1);
                self.localize();
            }
            term::Key::Down => {
                if self.cursor + 1 < self.drift().len() {
                    self.cursor += 1;
                }
                self.localize();
            }
            _ => {}
        }
    }

    /// A window change makes the last result describe a different triple, so
    /// it stops being shown rather than sitting there labelled with rounds it
    /// was not computed over.
    fn invalidate(&mut self) {
        self.run = Run::Idle;
        self.cursor = 0;
        self.detail = None;
    }

    fn next_wave(&mut self) {
        if self.waves.is_empty() {
            return;
        }
        self.wave = (self.wave + 1) % self.waves.len();
        self.offset = self.tip_offset();
        self.invalidate();
    }

    fn start(&mut self) {
        let Some(sel) = self.selection() else {
            return;
        };
        self.cursor = 0;
        self.detail = None;
        self.progress = (0, 0);
        self.round.clear();

        let (tx, rx) = channel();
        let outcome: Outcome = Arc::new(Mutex::new(None));
        let slot = outcome.clone();
        // Detached: nothing here writes, so an abandoned comparison costs
        // only wasted reads, and quitting the console exits the process.
        std::thread::spawn(move || {
            let result = compare::run(&sel, &mut |e| {
                let _ = tx.send(e);
            });
            if let Ok(mut g) = slot.lock() {
                *g = Some(result.map(Box::new).map_err(|e| e.to_string()));
            }
            drop(tx);
        });
        self.run = Run::Running {
            rx,
            outcome,
            started: std::time::Instant::now(),
        };
    }

    /// Drain whatever the worker has produced since the last frame.
    pub fn pump(&mut self) {
        let Run::Running { rx, started, .. } = &self.run else {
            return;
        };
        let started = *started;
        let mut batch = Vec::new();
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(e) => batch.push(e),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        for e in batch {
            match e {
                Event::Round { name, index, total } => {
                    self.round = name;
                    self.round_at = (index + 1, total);
                    self.progress = (0, 0);
                }
                Event::Progress { done, total } => self.progress = (done, total),
            }
        }

        if !disconnected {
            return;
        }
        let Run::Running { outcome, .. } = &self.run else {
            return;
        };
        let taken = outcome.lock().ok().and_then(|mut g| g.take());
        self.run = match taken {
            Some(Ok(triple)) => Run::Done {
                triple,
                elapsed: started.elapsed(),
            },
            Some(Err(e)) => Run::Failed(e),
            // The worker died without recording anything -- a panic. Say so
            // rather than falling back to a clean idle screen.
            None => Run::Failed("the comparison worker stopped unexpectedly".to_string()),
        };
        self.localize();
    }

    /// Both boundaries' drift as one list, worst class first.
    ///
    /// Merged rather than shown per boundary because the operator's question
    /// is about the wave, not about a pair: a content divergence matters the
    /// same whichever boundary produced it, and splitting the list puts the
    /// three that matter below a thousand that do not.
    pub fn drift(&self) -> Vec<(String, &Drift)> {
        let Run::Done { triple, .. } = &self.run else {
            return Vec::new();
        };
        let mut out: Vec<(String, &Drift)> = Vec::new();
        for b in [&triple.ab, &triple.bc] {
            let tag = boundary_tag(&b.first, &b.witness);
            out.extend(b.drift.iter().map(|d| (tag.clone(), d)));
        }
        out.sort_by(|(ta, a), (tb, b)| {
            (rank(a), ta, a.coord()).cmp(&(rank(b), tb, b.coord()))
        });
        out
    }

    fn localize(&mut self) {
        let cursor = self.cursor;
        if self.detail.as_ref().is_some_and(|(c, _)| *c == cursor) {
            return;
        }
        let lines = match self.drift().get(cursor) {
            Some((_, d @ Drift::Content { .. })) => match compare::localize(d) {
                Ok(l) => l,
                Err(e) => vec![e.to_string()],
            },
            _ => Vec::new(),
        };
        self.detail = Some((cursor, lines));
    }

    pub fn frame(&self, cols: u16, rows: u16, out: &mut String) {
        let w = (cols as usize).max(20);

        out.push_str(&term::section("wave", w, term::ON_BAR));
        self.wave_block(w, out);
        out.push_str("\r\n");

        let (title, style) = match &self.run {
            Run::Done { triple, .. } if triple.holds() => {
                ("boundaries -- triple-double holds".to_string(), term::ON_BAR)
            }
            // Painted only for the two verdicts that need a decision. A
            // filling wave is the ordinary state of every wave in progress,
            // and a band that is coloured for weeks is one nobody reads by
            // the time it means something.
            Run::Done { triple, .. } => (
                format!("boundaries -- {}", triple.verdict().label()),
                match triple.verdict() {
                    Verdict::Diverged | Verdict::Grew => term::ON_DANGER,
                    _ => term::ON_BAR,
                },
            ),
            _ => ("boundaries".to_string(), term::ON_BAR),
        };
        out.push_str(&term::section(&title, w, style));
        self.boundaries_block(w, out);
        out.push_str("\r\n");

        let drift = self.drift();
        let heading = if drift.is_empty() {
            "drift".to_string()
        } else {
            format!("drift -- {} target(s)", drift.len())
        };
        out.push_str(&term::section(&heading, w, term::ON_BAR));

        // Budgeted against what has actually been drawn, not against a
        // constant: every block above is variable height -- a wrapped verdict,
        // a chain explanation, an unreadable-manifest warning -- and a frame
        // one line too tall scrolls the terminal, which pushes the title off
        // the top and tears every band on the way down.
        //
        // What gives way on a short terminal is ordered: the drift list keeps
        // at least one row and the detail block goes entirely, because a list
        // with nothing in it says less than a list with one row. The verdict
        // above them never gives way -- it is the answer.
        let keys = self.keys(w).split("\r\n").count();
        let budget = (rows as usize).saturating_sub(lines_drawn(out) + keys + 1);
        let mut detail = self.detail_lines();
        let mut after = if detail.is_empty() { 0 } else { 2 + detail.len() };
        if budget < after + 1 {
            detail.clear();
            after = 0;
        }
        let room = budget.saturating_sub(after);
        let first = self.cursor.saturating_sub(room.saturating_sub(1));
        for (i, (tag, d)) in drift.iter().enumerate().skip(first).take(room) {
            let sel = i == self.cursor;
            let (word, colour) = class_badge(d);
            let line = format!(
                "{} {} {}",
                super::cell(word, 8, colour, sel),
                super::cell(&d.coord().to_string(), 46, "", sel),
                super::cell(tag, 13, term::GREY, sel),
            );
            out.push_str(&super::row(&line, w, sel));
        }
        if drift.is_empty() && room > 0 {
            out.push_str(&term::line(
                &format!("{}{}", term::DIM, self.drift_placeholder()),
                w,
            ));
        }

        if !detail.is_empty() {
            out.push_str("\r\n");
            out.push_str(&term::section("what moved", w, term::ON_BAR));
            for l in &detail {
                out.push_str(&term::line(l, w));
            }
        }

        // The backstop. The blocks above the drift list can outgrow a short
        // terminal on their own, and the budget cannot shrink what it has
        // already drawn -- so the frame is cut to fit rather than allowed to
        // scroll. A clipped bottom loses the least: the answer is at the top.
        clip(out, (rows as usize).saturating_sub(keys + 1));
    }

    fn drift_placeholder(&self) -> &'static str {
        match &self.run {
            Run::Done { .. } => "every target matched across both boundaries",
            Run::Running { .. } => "comparing",
            Run::Failed(_) => "the comparison did not finish",
            Run::Idle => "nothing compared yet",
        }
    }

    /// The selected content drift's file changes, clipped to what fits.
    fn detail_lines(&self) -> Vec<String> {
        let Some((c, lines)) = &self.detail else {
            return Vec::new();
        };
        if *c != self.cursor || lines.is_empty() {
            return Vec::new();
        }
        let shown: Vec<String> = lines
            .iter()
            .take(6)
            .map(|l| format!("{}{l}{}", term::DIM, term::RESET))
            .collect();
        let mut shown = shown;
        if lines.len() > 6 {
            shown.push(format!(
                "{}... {} more file change(s){}",
                term::DIM,
                lines.len() - 6,
                term::RESET
            ));
        }
        shown
    }

    fn wave_block(&self, w: usize, out: &mut String) {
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
                &format!("{}no Buildroot-N.M rounds in the topology", term::DIM),
                w,
            ));
            return;
        };

        // The whole wave, with the three under comparison bracketed, so the
        // triple is read as a window onto the generation rather than as the
        // only rounds that exist.
        let mut strip = String::new();
        for (i, r) in wave.rounds.iter().enumerate() {
            let inside = i >= self.offset && i < self.offset + 3;
            let short = format!("{}.{}", wave.generation, r.number);
            if inside {
                strip.push_str(&format!("{}[{short}]{} ", term::BOLD, term::RESET));
            } else {
                strip.push_str(&format!("{} {short} {}", term::GREY, term::RESET));
            }
        }
        out.push_str(&term::line(
            &format!(
                "{}generation{} {:<4} {strip}",
                term::DIM,
                term::RESET,
                wave.generation
            ),
            w,
        ));

        let Some(sel) = self.selection() else {
            out.push_str(&term::line(
                &format!(
                    "{}{}generation {} has {} round(s); a triple-double needs three",
                    term::BOLD,
                    term::YELLOW,
                    wave.generation,
                    wave.rounds.len()
                ),
                w,
            ));
            return;
        };

        let names = sel.names();
        let chain = format!(
            "{} -> {} -> {}",
            names[0],
            short_of(names[1]),
            short_of(names[2])
        );

        // Before a run the topology is all there is, and a settled round is
        // detached, so an absent floor there is normal and is not claimed as
        // evidence either way. After a run the rounds' own provenance has
        // spoken and the line says which.
        let Run::Done { triple, .. } = &self.run else {
            out.push_str(&term::line(
                &format!(
                    "{}chain{}      {chain}  {}from the topology{}",
                    term::DIM,
                    term::RESET,
                    term::GREY,
                    term::RESET
                ),
                w,
            ));
            return;
        };

        let (colour, note) = chain_note(triple);
        out.push_str(&term::line(
            &format!(
                "{}chain{}      {chain}  {colour}{note}{}",
                term::DIM,
                term::RESET,
                term::RESET
            ),
            w,
        ));
        for why in triple.broken_links() {
            out.push_str(&super::status_text(
                why,
                &format!("{}{}", term::BOLD, term::RED),
                w,
            ));
            out.push_str("\r\n");
        }
    }

    fn boundaries_block(&self, w: usize, out: &mut String) {
        match &self.run {
            Run::Idle => {
                out.push_str(&term::line(
                    &format!(
                        "{}press c to compare -- reads every manifest in all three rounds{}",
                        term::DIM,
                        term::RESET
                    ),
                    w,
                ));
            }
            Run::Running { .. } => {
                out.push_str(&term::line(
                    &format!(
                        "[{}/{}] {}{}{}",
                        self.round_at.0,
                        self.round_at.1,
                        term::BOLD,
                        self.round,
                        term::RESET
                    ),
                    w,
                ));
                out.push_str(&term::line(
                    &bar(self.progress, w.saturating_sub(term::MARGIN * 2)),
                    w,
                ));
            }
            Run::Failed(e) => {
                out.push_str(&super::status_text(
                    &format!("could not compare: {e}"),
                    &format!("{}{}", term::BOLD, term::RED),
                    w,
                ));
                out.push_str("\r\n");
            }
            Run::Done { triple, elapsed } => {
                out.push_str(&term::line(&super::head(&COLUMNS), w));
                for b in [&triple.ab, &triple.bc] {
                    let (word, colour) = verdict_badge(b.verdict());
                    let line = format!(
                        "{} {} {} {} {} {} {}",
                        super::cell(&boundary_tag(&b.first, &b.witness), 13, "", false),
                        super::cell(&b.total.to_string(), 8, "", false),
                        super::cell(&b.matched.to_string(), 8, "", false),
                        count_cell(b.content, 8, term::RED),
                        count_cell(b.absent, 7, term::YELLOW),
                        count_cell(b.added, 6, term::RED),
                        super::cell(word, 9, colour, false),
                    );
                    out.push_str(&term::line(&line, w));
                }
                let colour = if triple.holds() {
                    format!("{}{}", term::BOLD, term::GREEN)
                } else {
                    format!("{}{}", term::BOLD, term::YELLOW)
                };
                out.push_str(&super::status_text(&triple.summary(), &colour, w));
                out.push_str("\r\n");
                if !triple.unreadable.is_empty() {
                    out.push_str(&super::status_text(
                        &format!(
                            "{} manifest(s) could not be read, so this comparison is over \
                             fewer targets than the rounds hold: {}",
                            triple.unreadable.len(),
                            triple.unreadable.first().map(String::as_str).unwrap_or("")
                        ),
                        &format!("{}{}", term::BOLD, term::RED),
                        w,
                    ));
                    out.push_str("\r\n");
                }
                out.push_str(&term::line(
                    &format!(
                        "{}{} / {} / {} manifests read in {:.1}s{}",
                        term::DIM,
                        triple.read[0],
                        triple.read[1],
                        triple.read[2],
                        elapsed.as_secs_f64(),
                        term::RESET
                    ),
                    w,
                ));
            }
        }
    }

    pub fn keys(&self, cols: usize) -> String {
        if self.running() {
            return super::keybar(&[("q", "quit (the comparison only reads)")], cols);
        }
        super::keybar(
            &[
                ("c", "compare"),
                ("w", "wave"),
                ("[ ]", "shift triple"),
                ("up/down", "drift"),
                ("tab", "next tab"),
                ("q", "quit"),
            ],
            cols,
        )
    }
}

/// Rows the frame has already committed to the screen.
fn lines_drawn(out: &str) -> usize {
    out.matches("\r\n").count()
}

/// Cut the frame to `lines` rows, on a row boundary.
fn clip(out: &mut String, lines: usize) {
    if lines == 0 {
        out.clear();
        return;
    }
    if let Some((at, _)) = out.match_indices("\r\n").nth(lines - 1) {
        out.truncate(at + 2);
    }
}

const COLUMNS: [(&str, usize); 7] = [
    ("BOUNDARY", 13),
    ("TARGETS", 8),
    ("MATCHED", 8),
    ("CONTENT", 8),
    ("ABSENT", 7),
    ("ADDED", 6),
    ("VERDICT", 9),
];

/// Zero is not a health signal, so it stays grey like any other absent value;
/// only a non-zero count takes the colour of what it means.
fn count_cell(n: usize, w: usize, colour: &str) -> String {
    if n == 0 {
        super::cell("0", w, term::GREY, false)
    } else {
        super::cell(&n.to_string(), w, colour, false)
    }
}

/// `Buildroot-5.3` -> `5.3`. The generation is on the line above and repeating
/// it six times across a table costs the columns the counts need.
fn short_of(name: &str) -> &str {
    name.strip_prefix("Buildroot-").unwrap_or(name)
}

fn boundary_tag(first: &str, witness: &str) -> String {
    format!("{} -> {}", short_of(first), short_of(witness))
}

/// Worst first. Content survives waiting; the other two are answered by time
/// or by the wave being restarted.
fn rank(d: &Drift) -> u8 {
    match d {
        Drift::Content { .. } => 0,
        Drift::Added(_) => 1,
        Drift::Absent(_) => 2,
    }
}

fn class_badge(d: &Drift) -> (&'static str, &'static str) {
    match d {
        Drift::Content { .. } => ("content", term::RED),
        Drift::Added(_) => ("added", term::RED),
        Drift::Absent(_) => ("absent", term::YELLOW),
    }
}

/// One phrase for the chain, coloured by how much the comparison below it can
/// be trusted. "Unproven" is deliberately not red: every settled round in this
/// deployment is detached, so a red chain line would be permanent and would
/// stop being read exactly when a real broken link appeared.
fn chain_note(triple: &Triple) -> (&'static str, &'static str) {
    if !triple.broken_links().is_empty() {
        return (term::RED, "not a wave chain");
    }
    if triple.chain_unproven() {
        return (term::YELLOW, "chain unproven -- no provenance to read");
    }
    (term::GREEN, "each round built on the one before")
}

fn verdict_badge(v: Verdict) -> (&'static str, &'static str) {
    match v {
        Verdict::Holds => ("holds", term::GREEN),
        Verdict::Filling => ("filling", term::YELLOW),
        Verdict::Grew => ("grew", term::RED),
        Verdict::Diverged => ("diverged", term::RED),
    }
}

fn bar((done, total): (u64, u64), width: usize) -> String {
    if total == 0 {
        return String::new();
    }
    let inner = width.saturating_sub(14).max(4);
    let filled = ((done as f64 / total as f64) * inner as f64).round() as usize;
    let filled = filled.min(inner);
    format!(
        "[{}{}] {done}/{total}",
        "#".repeat(filled),
        " ".repeat(inner - filled)
    )
}
