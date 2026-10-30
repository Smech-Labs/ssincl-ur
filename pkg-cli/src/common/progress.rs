//! Live progress for the parts of a command that wait on the network.
//!
//! A remote `pkg install` spends nearly all of its wall clock in two places:
//! walking the repo metadata, and pulling payloads. Both were silent, so a
//! command that was working and a command that was wedged looked identical for
//! minutes at a time. This draws what is in flight.
//!
//! ### Where it is drawn
//!
//! stderr, with a carriage return, so it never reaches `--json` stdout and
//! never has to be parsed by anything. It is off unless stderr is a terminal:
//! a redirected log gets no `\r` spam, and neither does a systemd timer.
//! `--no-progress` turns it off outright.
//!
//! A finished package leaves one permanent line behind; the line repainted in
//! place below them is the whole transfer, not any one stream. "Package" is
//! as `--collapse` says: under `main` a name's runtime subpackages are one
//! row, finished when its last payload is, so a plan reads as the packages an
//! operator asked about rather than every /bin, /lib and /data of them. Upgrade pulls
//! several payloads at once, and a live line per stream took turns on the one
//! row, flickering between items and never saying how far along the plan was.
//! [`clear`] takes the live line down, and `verbose::log` calls that first, so
//! a `-vvv` waterfall and a progress line coexist without smearing.
//!
//! Before any of that, [`startup`] says the command is alive: the first TUF
//! round trips can take seconds, and a prompt that sits there printing nothing
//! reads as a hang. On a terminal it animates until the first thing written
//! takes it down; elsewhere it is one plain line.
//!
//! ### Where the numbers come from
//!
//! Nothing here measures the work; it only reports it. The transport hands
//! over a `Read` and no size, so the totals -- how many payloads, how many
//! bytes, which package a digest belongs to -- come from the plan, registered
//! by whichever command built it via [`expect_fetches`] or [`expect_closure`].
//! Without a registration a fetch still reports its own bytes and rate; it
//! just cannot say which of how many it is.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Repaint no faster than this. A 64 KiB read at line rate fires hundreds of
/// times a second; the eye wants about ten.
const REPAINT_EVERY: Duration = Duration::from_millis(100);

/// How often a spinner's dots step.
const SPIN_EVERY: Duration = Duration::from_millis(300);

static ON: AtomicBool = AtomicBool::new(false);

/// Fold runtime subpackages into one row per name; off for `--collapse=none`.
static FOLD: AtomicBool = AtomicBool::new(true);

/// The animating spinner, [`startup`]'s or [`busy`]'s, while it is up.
static STARTUP: Mutex<Option<Spinner>> = Mutex::new(None);

/// The text a [`Busy`] stands for, put back up whenever the fetch line goes
/// idle under it.
static BUSY: Mutex<Option<String>> = Mutex::new(None);

struct Spinner {
    stop: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

/// Width of the line currently on screen, 0 when the line is clear. Held so
/// [`clear`] and the next paint can wipe a longer previous line rather than
/// leaving its tail behind.
static PAINTED: Mutex<usize> = Mutex::new(0);

/// Always taken before [`PAINTED`], never after, so a finished line and the
/// live line are written in the order the tally changed.
static BOARD: Mutex<Board> = Mutex::new(Board::new());

/// Every fetch of the command, finished and in flight, in one tally.
///
/// The items counted are rows, not payloads: a registered payload belongs to
/// the row [`row_of`] puts it in, and the row is done when all of its are.
struct Board {
    /// payload digest -> (row token, declared size).
    items: BTreeMap<String, (String, u64)>,
    /// row token -> the subpackages folded into it and how far along they are.
    rows: BTreeMap<String, Row>,
    total_items: usize,
    total_bytes: u64,
    done_items: usize,
    done_bytes: u64,
    /// Fetch id -> (label, bytes so far), in the order they were opened.
    active: BTreeMap<u64, (String, u64)>,
    next_id: u64,
    started: Option<Instant>,
    last_paint: Option<Instant>,
}

impl Board {
    const fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            rows: BTreeMap::new(),
            total_items: 0,
            total_bytes: 0,
            done_items: 0,
            done_bytes: 0,
            active: BTreeMap::new(),
            next_id: 0,
            started: None,
            last_paint: None,
        }
    }

    /// A payload's label and size, from the plan when it was registered. An
    /// unregistered size still joins the byte total, so a lone named fetch
    /// with no plan behind it reports a percentage.
    fn open(&mut self, key: Option<&str>, label: String, size: u64) -> (u64, String, u64) {
        let (label, size) = match key.and_then(|k| self.items.get(k)) {
            Some((l, s)) => (l.clone(), *s),
            None => {
                self.total_bytes += size;
                (label, size)
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        self.active.insert(id, (label.clone(), 0));
        self.started.get_or_insert_with(Instant::now);
        (id, label, size)
    }

    fn advance(&mut self, id: u64, n: u64) {
        if let Some((_, done)) = self.active.get_mut(&id) {
            *done += n;
        }
    }

    /// Retire a fetch. Only a completed one counts toward the tally; a failed
    /// one's partial bytes leave with it, or a retry would count them twice.
    /// What comes back is the row it finished, if it was that row's last.
    fn close(&mut self, id: u64, completed: bool) -> Option<Done> {
        let (label, done) = self.active.remove(&id)?;
        if !completed {
            return None;
        }
        self.done_bytes += done;
        let (bytes, bracket) = match self.rows.get_mut(&label) {
            Some(row) => {
                row.pending = row.pending.saturating_sub(1);
                row.bytes += done;
                if row.pending > 0 {
                    return None;
                }
                (row.bytes, row.bracket())
            }
            None => (done, None),
        };
        self.done_items += 1;
        Some(Done { index: self.done_items, label, bytes, bracket })
    }

    fn bytes_so_far(&self) -> u64 {
        self.done_bytes + self.active.values().map(|(_, d)| d).sum::<u64>()
    }

    /// Bytes per second across every stream, once enough of the transfer has
    /// elapsed for the figure to mean anything. A rate computed over the first
    /// few milliseconds is noise, and a wrong one is worse than none.
    fn rate(&self) -> Option<f64> {
        let secs = self.started?.elapsed().as_secs_f64();
        let bytes = self.bytes_so_far();
        (secs >= 0.25 && bytes > 0).then(|| bytes as f64 / secs)
    }

    fn live_line(&self) -> String {
        // Two streams of one row are one name on the line, not `glibc +1`.
        let mut labels: Vec<&str> = Vec::new();
        for (l, _) in self.active.values() {
            if !labels.contains(&l.as_str()) {
                labels.push(l);
            }
        }
        render_live(
            self.done_items,
            self.total_items,
            &labels,
            self.bytes_so_far(),
            self.total_bytes,
            self.rate(),
        )
    }

    fn due(&self) -> bool {
        self.last_paint.is_none_or(|t| t.elapsed() >= REPAINT_EVERY)
    }

    fn repaint(&mut self) {
        self.last_paint = Some(Instant::now());
        if self.active.is_empty() {
            clear();
            if let Some(text) = lock(&BUSY).clone() {
                spin(text);
            }
        } else {
            paint(&self.live_line());
        }
    }
}

/// One fetch row's share of the tally.
#[derive(Default)]
struct Row {
    subs: std::collections::BTreeSet<String>,
    pending: usize,
    bytes: u64,
}

impl Row {
    /// `[/bin, /lib]` for a folded row, the way a collapsed listing says it.
    fn bracket(&self) -> Option<String> {
        let subs: Vec<String> = self.subs.iter().map(|s| format!("/{s}")).collect();
        (!subs.is_empty()).then(|| format!("[{}]", subs.join(", ")))
    }
}

/// A row whose last payload just landed.
#[derive(Debug, PartialEq)]
struct Done {
    index: usize,
    label: String,
    bytes: u64,
    bracket: Option<String>,
}

/// The row a `name/subpkg` label folds into: the bare name for a runtime
/// subpackage when folding, the label itself otherwise. The same split
/// `collapse::rows` makes, so a plan and its fetch list name the same rows.
fn row_of(label: &str, fold: bool) -> (String, Option<String>) {
    match label.split_once('/') {
        Some((name, sub)) if fold && super::subpkg::is_runtime(sub) => {
            (name.to_string(), Some(sub.to_string()))
        }
        _ => (label.to_string(), None),
    }
}

/// Turn progress on, subject to stderr actually being a terminal, and fold
/// its rows as `level` says. Called once from `dispatch`; everything else
/// only reads the answer.
pub fn configure(wanted: bool, level: crate::cli::Collapse) {
    ON.store(wanted && std::io::stderr().is_terminal(), Ordering::Relaxed);
    FOLD.store(level != crate::cli::Collapse::None, Ordering::Relaxed);
}

/// `text...` on stderr, before the command's first network round trip. With
/// progress on, the dots step in place until the next thing this module
/// writes, or a [`clear`], stops them; without it, a single line.
///
/// Never for a command that unshares a user namespace: the kernel refuses
/// `CLONE_NEWUSER` to a multi-threaded process, and this is a thread.
pub fn startup(text: String) {
    if !enabled() {
        eprintln!("{text}...");
        return;
    }
    spin(text);
}

/// `text...`, animated like [`startup`], for as long as the returned guard
/// lives: the stretch after the last payload lands where a transaction
/// extracts, promotes and commits with nothing else to show, and reads as a
/// hang. A fetch the apply still makes takes the line over and hands it
/// back when it finishes. Silent without progress: a log needs no such line.
pub fn busy(text: impl Into<String>) -> Busy {
    let text = text.into();
    if enabled() {
        *lock(&BUSY) = Some(text.clone());
        spin(text);
    }
    Busy
}

#[must_use = "the line comes down when the guard is dropped"]
pub struct Busy;

impl Drop for Busy {
    fn drop(&mut self) {
        if lock(&BUSY).take().is_some() {
            clear();
        }
    }
}

fn spin(text: String) {
    stop_startup();
    let (stop, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        for dots in (1..=3).cycle() {
            // Padded to the full three so the cursor holds one column.
            paint_line(&format!("{text}{:<3}", ".".repeat(dots)));
            if rx.recv_timeout(SPIN_EVERY) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                return;
            }
        }
    });
    *lock(&STARTUP) = Some(Spinner { stop, thread });
}

/// Stop the dots, leaving the last frame painted for the caller to replace.
/// Never called with [`PAINTED`] held: the spinner takes it to paint.
fn stop_startup() {
    let Some(spinner) = lock(&STARTUP).take() else {
        return;
    };
    let _ = spinner.stop.send(());
    let _ = spinner.thread.join();
}

pub fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Register the payloads a [`pkg_install::Plan`] will pull.
pub fn expect_fetches<'a>(fetches: impl IntoIterator<Item = &'a pkg_install::FetchSpec>) {
    expect(fetches.into_iter().map(|f| {
        (
            f.data_sha256.clone(),
            format!("{}/{}", f.selected.id.name, f.selected.id.subpkg),
            f.data_size,
        )
    }));
}

/// Register the payloads a resolved closure will pull, looking each selection's
/// digest and declared size up in `idx`.
///
/// Version *and* release, as everywhere else: two builds of one version coexist
/// in a store, and matching on version alone labels the line with the wrong
/// build's size.
pub fn expect_closure<'a, I>(idx: &pkg_resolve::RepoIndex, selected: I)
where
    I: IntoIterator<Item = &'a pkg_resolve::Selected>,
{
    if !enabled() {
        return;
    }
    expect(closure_payloads(idx, selected));
}

/// Register payloads already looked up, as `(sha256, label, size)`.
pub fn expect_payloads<I: IntoIterator<Item = (String, String, u64)>>(items: I) {
    expect(items);
}

/// Each selection's payload as `(sha256, "name/subpkg", declared size)`,
/// looked up in `idx` the way [`expect_closure`] does.
pub fn closure_payloads<'a, I>(
    idx: &pkg_resolve::RepoIndex,
    selected: I,
) -> Vec<(String, String, u64)>
where
    I: IntoIterator<Item = &'a pkg_resolve::Selected>,
{
    selected
        .into_iter()
        .filter_map(|s| {
            idx.candidates(&s.id)
                .iter()
                .find(|m| m.package.version == s.version && m.package.release == s.release)
                .map(|m| {
                    (
                        m.payload.sha256.clone(),
                        format!("{}/{}", s.id.name, s.id.subpkg),
                        m.payload.size,
                    )
                })
        })
        .collect()
}

fn expect<I: IntoIterator<Item = (String, String, u64)>>(items: I) {
    if !enabled() {
        return;
    }
    *lock(&BOARD) = Board::expecting(items, FOLD.load(Ordering::Relaxed));
}

impl Board {
    fn expecting<I: IntoIterator<Item = (String, String, u64)>>(items: I, fold: bool) -> Self {
        let mut board = Board::new();
        for (sha, label, size) in items {
            let (row, sub) = row_of(&label, fold);
            board.rows.entry(row.clone()).or_default().subs.extend(sub);
            board.items.insert(sha, (row, size));
        }
        // Counted off the digest map, so a payload listed twice is awaited once.
        for (row, size) in board.items.values() {
            board.total_bytes += size;
            if let Some(r) = board.rows.get_mut(row) {
                r.pending += 1;
            }
        }
        board.total_items = board.rows.len();
        board
    }
}

/// Wrap a payload stream so its bytes are reported as they arrive. The digest
/// is the key into whatever [`expect_fetches`] registered; an unregistered one
/// still gets a line, just without a name or a percentage.
pub fn reader<'a>(sha256: &str, inner: Box<dyn Read + 'a>) -> Box<dyn Read + 'a> {
    if !enabled() {
        return inner;
    }
    Box::new(Meter::open(inner, Some(sha256), short(sha256), 0))
}

/// Wrap a stream whose size and name the caller already knows -- a content
/// fetch that does not go through a payload store.
pub fn named_reader<'a>(
    label: impl Into<String>,
    size: u64,
    inner: impl Read + 'a,
) -> Box<dyn Read + 'a> {
    if !enabled() {
        return Box::new(inner);
    }
    Box::new(Meter::open(inner, None, label.into(), size))
}

/// A counted walk with no byte total: the per-manifest metadata fetch, where
/// what an operator wants is "45 of 190", not a transfer rate.
pub struct Steps {
    label: String,
    total: usize,
    done: usize,
    last: Instant,
}

pub fn steps(label: impl Into<String>, total: usize) -> Steps {
    Steps {
        label: label.into(),
        total,
        done: 0,
        last: Instant::now() - REPAINT_EVERY,
    }
}

impl Steps {
    pub fn tick(&mut self) {
        self.done += 1;
        if !enabled() || self.last.elapsed() < REPAINT_EVERY {
            return;
        }
        self.last = Instant::now();
        paint(&render_steps(&self.label, self.done, self.total));
    }
}

impl Drop for Steps {
    fn drop(&mut self) {
        clear();
    }
}

/// A stream that reports itself to the [`BOARD`] as it is drained.
///
/// Finalisation hangs off `Drop` as well as the EOF read: a payload whose
/// extraction fails part-way is dropped without ever reaching EOF, and it
/// still has to leave the live line before the error is printed.
struct Meter<R> {
    inner: R,
    id: u64,
    size: u64,
    done: u64,
    eof: bool,
    closed: bool,
}

impl<R: Read> Meter<R> {
    fn open(inner: R, key: Option<&str>, label: String, size: u64) -> Self {
        let mut board = lock(&BOARD);
        let (id, _, size) = board.open(key, label, size);
        if board.due() {
            board.repaint();
        }
        Self { inner, id, size, done: 0, eof: false, closed: false }
    }
}

impl<R> Meter<R> {
    /// A reader that stops at the declared size without asking for the EOF
    /// has still been handed the whole payload.
    fn completed(&self) -> bool {
        self.eof || (self.size > 0 && self.done >= self.size)
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut board = lock(&BOARD);
        if let Some(done) = board.close(self.id, self.completed()) {
            print_line(&render_done(&done, board.total_items));
        }
        board.repaint();
    }
}

impl<R: Read> Read for Meter<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.done += n as u64;
        if n == 0 && !buf.is_empty() {
            self.eof = true;
            self.close();
            return Ok(0);
        }
        let mut board = lock(&BOARD);
        board.advance(self.id, n as u64);
        if board.due() {
            board.repaint();
        }
        Ok(n)
    }
}

impl<R> Drop for Meter<R> {
    fn drop(&mut self) {
        self.close();
    }
}

/// `fetch   [ 12/190] glibc/lib +3            45.2 MiB / 310.0 MiB  14%  12.3 MiB/s`
///
/// The counter is payloads finished, the bytes are everything so far including
/// the streams still open. Fixed columns rather than a bar: the width of a
/// terminal is not knowable here without a dependency, and a line that fits 80
/// columns everywhere beats one that wraps into a smear on the narrow ones.
fn render_live(
    done_items: usize,
    total_items: usize,
    active: &[&str],
    done: u64,
    size: u64,
    rate: Option<f64>,
) -> String {
    let mut out = String::from("fetch   ");
    push_counter(&mut out, done_items, total_items);
    let who = match active {
        [] => String::new(),
        [one] => elide(one, 22),
        [first, rest @ ..] => {
            let more = format!(" +{}", rest.len());
            format!("{}{more}", elide(first, 22 - more.len()))
        }
    };
    out.push_str(&format!("{who:<22} "));
    let human = super::units::human_bytes;
    match size {
        0 => out.push_str(&format!("{:>9}          ", human(done))),
        _ => out.push_str(&format!(
            "{:>9} / {:<9} {:>3}%",
            human(done),
            human(size),
            percent(done, size)
        )),
    }
    if let Some(r) = rate {
        out.push_str(&format!("  {}/s", human(r as u64)));
    }
    out
}

/// `fetched [ 12/190] glibc                   9.1 MiB  [/bin, /lib]`
///
/// The bracket goes past the size, as in a collapsed listing: it is the long,
/// variable part, and in the fixed columns it would push the sizes apart.
fn render_done(done: &Done, total: usize) -> String {
    let mut out = String::from("fetched ");
    push_counter(&mut out, done.index, total);
    out.push_str(&format!(
        "{:<22} {:>9}",
        elide(&done.label, 22),
        super::units::human_bytes(done.bytes)
    ));
    if let Some(b) = &done.bracket {
        out.push_str(&format!("  {b}"));
    }
    out
}

fn push_counter(out: &mut String, n: usize, total: usize) {
    if total > 0 {
        let w = digits(total);
        out.push_str(&format!("[{n:>w$}/{total}] "));
    }
}

fn render_steps(label: &str, done: usize, total: usize) -> String {
    let w = digits(total);
    format!("{label} [{done:>w$}/{total}]")
}

/// Never 100% before the last byte: a plan that reads "100%" and then keeps
/// going is the specific thing a progress line exists to avoid.
fn percent(done: u64, size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    // u128 because `done * 100` overflows u64 for a size past ~184 PiB, and a
    // saturating multiply there returns a percentage of nonsense rather than a
    // number that is merely large.
    let pct = (done as u128 * 100 / size as u128) as u64;
    if pct >= 100 && done < size { 99 } else { pct.min(100) }
}

fn digits(n: usize) -> usize {
    n.to_string().len()
}

/// Keep the tail, which is the subpkg: `linux-kernel-stable/mod` truncated from
/// the left still says which package it is, truncated from the right does not.
fn elide(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width {
        return s.to_string();
    }
    let keep: String = s.chars().skip(n - (width - 3)).collect();
    format!("...{keep}")
}

fn short(sha256: &str) -> String {
    sha256[..sha256.len().min(12)].to_string()
}

fn paint(text: &str) {
    stop_startup();
    paint_line(text);
}

fn paint_line(text: &str) {
    let mut painted = lock(&PAINTED);
    let width = text.chars().count();
    let pad = painted.saturating_sub(width);
    let mut err = std::io::stderr();
    let _ = write!(err, "\r{text}{:pad$}", "");
    let _ = err.flush();
    *painted = width;
}

/// Write a line that stays, over whatever live line is on screen.
fn print_line(text: &str) {
    stop_startup();
    let mut painted = lock(&PAINTED);
    let pad = painted.saturating_sub(text.chars().count());
    let mut err = std::io::stderr();
    let _ = writeln!(err, "\r{text}{:pad$}", "");
    let _ = err.flush();
    *painted = 0;
}

/// One line to stderr, with the live line taken down first: what a warning
/// or note goes through, so it never smears over a bar or a spinner.
pub fn eprint_line(text: impl std::fmt::Display) {
    clear();
    eprintln!("{text}");
}

/// Take the line down. Anything that writes to stderr calls this first --
/// without it a full-width `-vvv` line lands on top of a half-width bar and
/// the tail of the bar survives as garbage at the end of it.
pub fn clear() {
    if !enabled() {
        return;
    }
    stop_startup();
    let mut painted = lock(&PAINTED);
    if *painted == 0 {
        return;
    }
    let mut err = std::io::stderr();
    let _ = write!(err, "\r{:width$}\r", "", width = *painted);
    let _ = err.flush();
    *painted = 0;
}

/// A panic in a formatting path must not wedge every later fetch behind a
/// poisoned lock; progress is decoration, and the command still has to finish.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn the_live_line_reports_the_whole_transfer() {
        let line = render_live(12, 190, &["glibc/lib"], 4 * MIB, 9 * MIB, None);
        assert!(line.starts_with("fetch   [ 12/190] glibc/lib"), "{line}");
        assert!(line.contains("4.0 MiB / 9.0 MiB"), "{line}");
        assert!(line.contains("44%"), "{line}");
        // No rate until the transfer has run long enough to have one.
        assert!(!line.contains("/s"), "{line}");

        let with_rate = render_live(1, 2, &["a/bin"], 1024, 2048, Some(5.0 * MIB as f64));
        assert!(with_rate.contains("5.0 MiB/s"), "{with_rate}");
    }

    #[test]
    fn concurrent_streams_share_one_slot() {
        let line = render_live(3, 9, &["glibc/lib", "vim/bin", "gcc/lib"], MIB, 4 * MIB, None);
        assert!(line.contains("glibc/lib +2 "), "{line}");
        assert!(!line.contains("vim"), "{line}");

        let long = render_live(0, 9, &["linux-kernel-stable-lts/mod", "a/bin"], 0, MIB, None);
        assert!(long.contains("...l-stable-lts/mod +1 "), "{long}");
    }

    fn done(index: usize, label: &str, bytes: u64, bracket: Option<&str>) -> Done {
        Done { index, label: label.into(), bytes, bracket: bracket.map(Into::into) }
    }

    #[test]
    fn a_finished_line_says_which_and_how_much() {
        assert_eq!(
            render_done(&done(7, "glibc/lib", 9 * MIB + MIB / 10, None), 12),
            "fetched [ 7/12] glibc/lib                9.1 MiB"
        );
        assert_eq!(
            render_done(&done(1, "aabbccddeeff", 2048, None), 0),
            "fetched aabbccddeeff             2.0 KiB"
        );
        assert_eq!(
            render_done(&done(3, "glibc", 12 * MIB, Some("[/bin, /lib]")), 40),
            "fetched [ 3/40] glibc                   12.0 MiB  [/bin, /lib]"
        );
    }

    fn plan() -> Vec<(String, String, u64)> {
        [("s1", "glibc/bin"), ("s2", "glibc/lib"), ("s3", "glibc/dev"), ("s4", "zlib/lib")]
            .into_iter()
            .map(|(sha, label)| (sha.to_string(), label.to_string(), 100))
            .collect()
    }

    #[test]
    fn runtime_subpkgs_fetch_as_one_row_finished_by_its_last_payload() {
        let mut b = Board::expecting(plan(), true);
        assert_eq!((b.total_items, b.total_bytes), (3, 400));

        let (bin, label, _) = b.open(Some("s1"), "s1".into(), 0);
        assert_eq!(label, "glibc");
        let (lib, _, _) = b.open(Some("s2"), "s2".into(), 0);
        // Both streams are one row's, so the line names it once.
        let line = b.live_line();
        assert!(line.contains("glibc ") && !line.contains('+'), "{line}");

        b.advance(bin, 100);
        assert_eq!(b.close(bin, true), None, "glibc still has /lib in flight");
        b.advance(lib, 100);
        assert_eq!(b.close(lib, true), Some(done(1, "glibc", 200, Some("[/bin, /lib]"))));

        // A non-runtime subpackage keeps its own row, as in a listing.
        let (dev, label, _) = b.open(Some("s3"), "s3".into(), 0);
        assert_eq!(label, "glibc/dev");
        b.advance(dev, 100);
        assert_eq!(b.close(dev, true), Some(done(2, "glibc/dev", 100, None)));
    }

    #[test]
    fn a_failed_payload_holds_its_row_open_until_the_retry_lands() {
        let mut b = Board::expecting(plan(), true);
        let (first, _, _) = b.open(Some("s4"), "s4".into(), 0);
        b.advance(first, 40);
        assert_eq!(b.close(first, false), None);
        let (retry, _, _) = b.open(Some("s4"), "s4".into(), 0);
        b.advance(retry, 100);
        assert_eq!(b.close(retry, true), Some(done(1, "zlib", 100, Some("[/lib]"))));
        assert_eq!(b.bytes_so_far(), 100);
    }

    #[test]
    fn collapse_none_keeps_a_row_per_payload() {
        let b = Board::expecting(plan(), false);
        assert_eq!(b.total_items, 4);
        assert!(b.rows.values().all(|r| r.bracket().is_none() && r.pending == 1));
        assert!(b.rows.contains_key("glibc/bin"));
    }

    // An unregistered digest still gets a line: bytes and rate are the fetch's
    // own, and the counter simply has nothing to say.
    #[test]
    fn an_unknown_size_reports_what_it_has() {
        let line = render_live(0, 0, &["aabbccddeeff"], 2048, 0, None);
        assert!(!line.contains('['), "{line}");
        assert!(!line.contains('%'), "{line}");
        assert!(line.contains("2.0 KiB"), "{line}");
    }

    #[test]
    fn the_board_counts_finished_payloads_and_every_open_byte() {
        let mut b = Board::new();
        for (sha, label) in [("s1", "a/bin"), ("s2", "b/lib"), ("s3", "c/data")] {
            b.total_items += 1;
            b.total_bytes += 100;
            b.items.insert(sha.into(), (label.into(), 100));
        }
        let (one, label, size) = b.open(Some("s1"), "s1".into(), 0);
        assert_eq!((label.as_str(), size), ("a/bin", 100));
        let (two, _, _) = b.open(Some("s2"), "s2".into(), 0);
        b.advance(one, 100);
        b.advance(two, 40);
        assert_eq!(b.bytes_so_far(), 140);

        assert_eq!(b.close(one, true), Some(done(1, "a/bin", 100, None)));
        // A failed stream leaves nothing behind, so its retry starts clean.
        assert_eq!(b.close(two, false), None);
        assert_eq!((b.done_items, b.bytes_so_far()), (1, 100));
        assert!(b.active.is_empty());
        assert_eq!(b.close(one, true), None, "a fetch is retired once");

        let line = b.live_line();
        assert!(line.starts_with("fetch   [1/3] "), "{line}");
        assert!(line.contains("33%"), "{line}");
    }

    #[test]
    fn an_unregistered_fetch_brings_its_own_size() {
        let mut b = Board::new();
        let (id, label, size) = b.open(None, "sources/x.tar".into(), 2048);
        assert_eq!((label.as_str(), size, b.total_bytes), ("sources/x.tar", 2048, 2048));
        b.advance(id, 1024);
        assert!(b.live_line().contains("50%"), "{}", b.live_line());
    }

    #[test]
    fn the_counter_is_width_aligned_to_the_total() {
        assert_eq!(render_steps("metadata Common", 45, 190), "metadata Common [ 45/190]");
        assert_eq!(render_steps("metadata Base", 7, 9), "metadata Base [7/9]");
    }

    #[test]
    fn percentage_never_completes_early_and_never_overflows() {
        assert_eq!(percent(0, 100), 0);
        assert_eq!(percent(50, 100), 50);
        assert_eq!(percent(100, 100), 100);
        // A repo that under-declares the size must not read 100% mid-stream,
        // nor exceed it once past the declared end.
        assert_eq!(percent(u64::MAX, u64::MAX - 1), 100);
        assert_eq!(percent(999, 1000), 99);
        assert_eq!(percent(5, 0), 0);
    }

    #[test]
    fn a_long_label_keeps_the_subpkg_it_ends_with() {
        assert_eq!(elide("vim/bin", 22), "vim/bin");
        let long = elide("linux-kernel-stable-lts/mod", 22);
        assert_eq!(long.chars().count(), 22);
        assert!(long.ends_with("/mod"), "{long}");
        assert!(long.starts_with("..."), "{long}");
    }

    // Progress is off by default, so a wrapper is the identity function and
    // nothing is painted from a test run or a redirected pipe.
    #[test]
    fn disabled_progress_wraps_nothing() {
        assert!(!enabled());
        let body = b"payload bytes";
        let mut r = reader(&"aa".repeat(32), Box::new(&body[..]));
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, body);
    }

    #[test]
    fn a_meter_passes_every_byte_through_and_sees_the_end() {
        let body: Vec<u8> = (0..4096u32).map(|i| i as u8).collect();
        let mut m = Meter { inner: &body[..], id: u64::MAX, size: 0, done: 0, eof: false, closed: false };
        let mut got = Vec::new();
        m.read_to_end(&mut got).unwrap();
        assert_eq!(got, body);
        assert_eq!(m.done, body.len() as u64);
        assert!(m.completed());
    }

    #[test]
    fn a_meter_dropped_short_of_its_size_did_not_complete() {
        let m = Meter { inner: &b""[..], id: u64::MAX, size: 10, done: 4, eof: false, closed: false };
        assert!(!m.completed());
        let full = Meter { inner: &b""[..], id: u64::MAX, size: 10, done: 10, eof: false, closed: false };
        assert!(full.completed());
    }
}
