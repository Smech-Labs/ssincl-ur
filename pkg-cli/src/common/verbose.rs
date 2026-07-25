//! Operator-facing tracing: where the time went, and what the resolver did.
//!
//! Everything goes to stderr so `--json` stdout stays machine-parseable, and
//! everything is gated on `-v` so the default output stays quiet.
//!
//! Levels:
//! - `-v` (1): outcome summary -- the chain, goal counts, per-phase timings.
//! - `-vv` (2): operational phase progress -- what step is running now
//!   (loading a repo, probing/fetching, verifying N inputs), and per-repo
//!   manifest counts. No per-manifest times.
//! - `-vvv` (3): per-item detail -- per-manifest fetch/parse times, every
//!   fetch URL.

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

static LEVEL: AtomicU8 = AtomicU8::new(0);
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub fn set_level(level: u8) {
    LEVEL.store(level, Ordering::Relaxed);
    let _ = START.set(Instant::now());
}

pub fn level() -> u8 {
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
    let _ = writeln!(
        std::io::stderr(),
        "[{:7.3}s] {}",
        elapsed(),
        msg.as_ref()
    );
}

/// Time `f`, logging `label` with its duration. Returns whatever `f` returns,
/// so it can wrap an expression in place.
pub fn timed<T>(at: u8, label: &str, f: impl FnOnce() -> T) -> T {
    if !enabled(at) {
        return f();
    }
    let t = Instant::now();
    let out = f();
    log(at, format!("{label} ({:.3}s)", t.elapsed().as_secs_f64()));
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
    pub fn render(&self, what: &str) -> String {
        format!(
            "{what}: {} manifests, {:.1} MiB (fetch {:.3}s, parse {:.3}s)",
            self.count,
            self.bytes as f64 / (1024.0 * 1024.0),
            self.fetch.as_secs_f64(),
            self.parse.as_secs_f64(),
        )
    }

    /// Operational summary -- counts and size, no times (`-vv`).
    pub fn render_summary(&self, what: &str) -> String {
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
