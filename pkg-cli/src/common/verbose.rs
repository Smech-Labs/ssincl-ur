//! Operator-facing tracing: where the time went, and what the resolver did.
//!
//! Everything goes to stderr so `--json` stdout stays machine-parseable, and
//! everything is gated on `-v` so the default output stays quiet.
//!
//! Levels (cumulative -- `-vvv` shows the `-v` and `-vv` lines too):
//! - `-v` (1): outcome -- one line per phase the command ran, with its
//!   duration and the counts it produced. Bounded by the number of phases,
//!   never by the number of items.
//! - `-vv` (2): progress -- the same phases announced *before* they run, plus
//!   per-repo / per-goal / per-stage counts. Bounded by repos + goals.
//! - `-vvv` (3): per-item waterfall -- one line per manifest, blob, URL,
//!   input, or file. Deliberately unbounded.
//!
//! The full contract, and the per-command map of what each level emits, is
//! [`pkg-cli/VERBOSITY.md`](../../VERBOSITY.md). Instrument new commands with
//! [`phase`] rather than bare [`log`] calls: a phase announces itself at 2 and
//! reports its duration at 1, which is what keeps the two tiers consistent
//! without every call site re-deciding.

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

static LEVEL: AtomicU8 = AtomicU8::new(0);
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub fn set_level(level: u8) {
    LEVEL.store(level, Ordering::Relaxed);
    let _ = START.set(Instant::now());
    if level >= 3 && ::log::set_logger(&NetLog).is_ok() {
        ::log::set_max_level(::log::LevelFilter::Debug);
    }
}

/// ureq, net-proxy and pkg-fetch-blob report where requests go through the
/// `log` facade.
/// ureq's are an allowlist by message: the rest is pool and stream chatter and
/// whole request preludes, which answer no question an operator asks.
struct NetLog;

const UREQ_FORWARDED: &[&str] =
    &["connecting to ", "sending request ", "response ", "redirect ", "retrying request "];

impl ::log::Log for NetLog {
    fn enabled(&self, m: &::log::Metadata) -> bool {
        m.level() <= ::log::Level::Debug
            && ["ureq", "net_proxy", "pkg_fetch_blob"].iter().any(|t| m.target().starts_with(t))
    }

    fn log(&self, record: &::log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let msg = record.args().to_string();
        if record.target().starts_with("ureq") && !UREQ_FORWARDED.iter().any(|p| msg.starts_with(p)) {
            return;
        }
        log(3, format!("net: {msg}"));
    }

    fn flush(&self) {}
}

pub(crate) fn level() -> u8 {
    LEVEL.load(Ordering::Relaxed)
}

pub fn enabled(at: u8) -> bool {
    level() >= at
}

fn elapsed() -> f64 {
    START.get().map(|s| s.elapsed().as_secs_f64()).unwrap_or(0.0)
}

/// Emit a line at verbosity `at`. Timestamped from process start so the
/// numbers read as a timeline rather than isolated durations.
pub fn log(at: u8, msg: impl AsRef<str>) {
    if !enabled(at) {
        return;
    }
    // Both streams are stderr, and a progress line is a bare `\r` with no
    // newline: writing over it without taking it down first leaves its tail
    // hanging off the end of this line.
    super::progress::clear();
    let _ = writeln!(
        std::io::stderr(),
        "[{:7.3}s] {}",
        elapsed(),
        msg.as_ref()
    );
}

/// A unit of work with a name: announced at `-vv` when it starts, reported
/// with its duration at `-v` when it finishes. Every command's `-v` skeleton
/// is a sequence of these, so the two tiers stay consistent by construction
/// instead of by each call site's judgement.
///
/// Dropping a phase without calling [`Phase::done`] or [`Phase::done_with`]
/// reports it as abandoned -- an error path bailed out mid-phase, which is
/// exactly when knowing how far it got is worth a line.
pub struct Phase {
    label: String,
    t: Instant,
    done: bool,
}

/// Start a phase. See [`Phase`].
pub fn phase(label: impl Into<String>) -> Phase {
    let label = label.into();
    log(2, format!("-> {label}"));
    Phase { label, t: Instant::now(), done: false }
}

impl Phase {
    /// Finish, reporting only the duration.
    pub fn done(self) {
        self.finish(None);
    }

    /// Finish, reporting the duration and what the phase produced (counts --
    /// the "how big was the work" half of the `-v` line).
    pub fn done_with(self, detail: impl AsRef<str>) {
        self.finish(Some(detail.as_ref()));
    }

    fn finish(mut self, detail: Option<&str>) {
        self.done = true;
        let secs = self.t.elapsed().as_secs_f64();
        match detail {
            Some(d) => log(1, format!("{} ({secs:.3}s): {d}", self.label)),
            None => log(1, format!("{} ({secs:.3}s)", self.label)),
        }
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        if !self.done {
            log(
                1,
                format!("{} ({:.3}s): abandoned", self.label, self.t.elapsed().as_secs_f64()),
            );
        }
    }
}

/// Run `f` as a [`Phase`], returning whatever it returns so it can wrap an
/// expression in place. Use [`phase`] directly when the finishing line should
/// carry counts, or when the work is spread over several statements.
pub fn timed<T>(label: &str, f: impl FnOnce() -> T) -> T {
    let p = phase(label);
    let out = f();
    p.done();
    out
}

/// A running total, for costs accumulated across a loop (per-manifest fetch
/// and parse) where per-item logging would be noise.
#[derive(Default)]
pub struct Tally {
    pub count: usize,
    pub fetch: std::time::Duration,
    pub parse: std::time::Duration,
    pub bytes: u64,
}

impl Tally {
    /// Full detail incl. the fetch/parse time split -- `-vvv` only.
    fn render(&self, what: &str) -> String {
        format!(
            "{what}: {} manifests, {:.1} MiB (fetch {:.3}s, parse {:.3}s)",
            self.count,
            self.bytes as f64 / (1024.0 * 1024.0),
            self.fetch.as_secs_f64(),
            self.parse.as_secs_f64(),
        )
    }

    /// Operational summary -- counts and size, no times (`-vv`).
    fn render_summary(&self, what: &str) -> String {
        format!("{what}: {} manifests, {:.1} MiB", self.count, self.bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Log the manifest tally at the right tier: the full time-split at `-vvv`,
/// else the count/size summary at `-vv`.
pub fn log_tally(tally: &Tally, what: &str) {
    if enabled(3) {
        log(3, tally.render(what));
    } else {
        log(2, tally.render_summary(what));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tally_renders_times_only_in_full_detail() {
        let t = Tally {
            count: 3,
            fetch: std::time::Duration::from_millis(1500),
            parse: std::time::Duration::from_millis(250),
            bytes: 3 * 1024 * 1024 / 2,
        };
        assert_eq!(t.render("idx"), "idx: 3 manifests, 1.5 MiB (fetch 1.500s, parse 0.250s)");
        assert_eq!(t.render_summary("idx"), "idx: 3 manifests, 1.5 MiB");
    }
}
