//! Performance regression guard for pkg-lua.
//!
//! The MVP spec doesn't mandate a performance gate, but a guard
//! catches drift in hook overhead, lua-state lifecycle cost, and
//! stdlib-open time. Numbers below were measured locally on Fedora
//! 43, kernel 6.19, debug build (`cargo test --test perf`), on an
//! AMD Ryzen-class host; the asserted budgets carry roughly 20x
//! headroom over those numbers so CI on slower runners (and the
//! variance of a 20-sample percentile) does not flake.
//!
//! Measured medians (dev box, debug build):
//!   create + drop:                          ~27us
//!   create + open_safe_stdlib + drop:       ~36us
//!   trampoline call cost (1k per script):   ~40ns each
//!   100k-instruction script (hook armed):   ~300us
//!
//! Numbers print via eprintln so `cargo test --test perf --
//! --nocapture` surfaces them.

use pkg_lua::LuaSandbox;
use std::time::{Duration, Instant};

const ONE_MIB: usize = 1 << 20;
const ONE_BILLION: u64 = 1 << 30;
const ITERATIONS: usize = 20;

fn percentile(mut times: Vec<Duration>, p: usize) -> Duration {
    times.sort();
    let idx = (times.len() * p).saturating_sub(1) / 100;
    times[idx]
}

fn report(label: &str, times: Vec<Duration>) -> (Duration, Duration) {
    let median = percentile(times.clone(), 50);
    let p95 = percentile(times, 95);
    eprintln!("{label}: median={median:?} p95={p95:?}");
    (median, p95)
}

#[test]
fn perf_create_and_drop() {
    let budget_median = Duration::from_micros(500);
    let budget_p95 = Duration::from_millis(2);

    let mut times = Vec::with_capacity(ITERATIONS);
    // Warm-up: first run pays the dynamic-link / first-alloc cost.
    drop(LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("warmup"));

    for _ in 0..ITERATIONS {
        let t = Instant::now();
        let sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        drop(sb);
        times.push(t.elapsed());
    }
    let (median, p95) = report("create+drop", times);
    assert!(median < budget_median, "median {median:?} exceeded {budget_median:?}");
    assert!(p95 < budget_p95, "p95 {p95:?} exceeded {budget_p95:?}");
}

#[test]
fn perf_create_open_safe_stdlib_drop() {
    let budget_median = Duration::from_millis(1);
    let budget_p95 = Duration::from_millis(5);

    let mut times = Vec::with_capacity(ITERATIONS);
    {
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("warmup");
        sb.open_safe_stdlib().expect("warmup stdlib");
    }

    for _ in 0..ITERATIONS {
        let t = Instant::now();
        let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
        sb.open_safe_stdlib().expect("open_safe_stdlib");
        drop(sb);
        times.push(t.elapsed());
    }
    let (median, p95) = report("create+open_safe_stdlib+drop", times);
    assert!(median < budget_median, "median {median:?} exceeded {budget_median:?}");
    assert!(p95 < budget_p95, "p95 {p95:?} exceeded {budget_p95:?}");
}

#[test]
fn perf_trampoline_dispatch_overhead() {
    // Register a no-op host function, then call it 1000 times from a
    // single lua script. Total minus the empty-loop baseline isolates
    // the trampoline + closure dispatch cost.
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.register("noop", |_ctx| Ok(0)).expect("register");

    let script_with_calls = r#"
        for _ = 1, 1000 do noop() end
    "#;
    let script_empty = r#"
        for _ = 1, 1000 do end
    "#;

    let mut with_call_times = Vec::with_capacity(ITERATIONS);
    let mut empty_times = Vec::with_capacity(ITERATIONS);
    sb.run(script_with_calls).expect("warmup");

    for _ in 0..ITERATIONS {
        let t = Instant::now();
        sb.run(script_with_calls).expect("script_with_calls");
        with_call_times.push(t.elapsed());
    }
    for _ in 0..ITERATIONS {
        let t = Instant::now();
        sb.run(script_empty).expect("script_empty");
        empty_times.push(t.elapsed());
    }

    let (with_median, _) = report("1000x trampoline call (incl. loop)", with_call_times);
    let (empty_median, _) = report("1000x empty loop", empty_times);
    let per_call = with_median.checked_sub(empty_median).unwrap_or_default() / 1000;
    eprintln!("estimated per-trampoline-call cost: {per_call:?}");

    // Dev-box median is ~40ns. Sub-microsecond differences vanish
    // into measurement noise on a 20-sample mean, so a 5us soft
    // ceiling is the tightest assertion that won't flake -- it still
    // catches a 100x regression (e.g., a debug print landing on the
    // hot path).
    let budget_per_call = Duration::from_micros(5);
    assert!(
        per_call < budget_per_call,
        "per-call {per_call:?} exceeded {budget_per_call:?}",
    );
}

#[test]
fn perf_instruction_cap_hook_overhead() {
    // Hook fires every 1000 instructions. Measure a script that
    // burns ~100k VM instructions under the armed hook.
    let mut sb = LuaSandbox::create(ONE_MIB, ONE_BILLION).expect("create");
    sb.open_safe_stdlib().expect("open_safe_stdlib");

    let busy = r#"
        local n = 0
        for i = 1, 25000 do n = n + i end
    "#;
    sb.run(busy).expect("warmup");

    let mut times = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let t = Instant::now();
        sb.run(busy).expect("busy");
        times.push(t.elapsed());
    }
    let (median, p95) = report("~100k-instruction script (hook armed)", times);

    // Dev-box median is ~300us; budget allows ~20x headroom for
    // release/CI variance while still catching a hook-overhead
    // regression that would push it to milliseconds-per-call.
    let budget_median = Duration::from_millis(5);
    let budget_p95 = Duration::from_millis(20);
    assert!(median < budget_median, "median {median:?} exceeded {budget_median:?}");
    assert!(p95 < budget_p95, "p95 {p95:?} exceeded {budget_p95:?}");
}
