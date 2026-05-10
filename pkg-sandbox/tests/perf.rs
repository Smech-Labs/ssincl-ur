//! Performance budget: sandbox setup overhead must be < 50ms per launch
//! (MVP acceptance criterion in docs/components/pkg-sandbox.md).
//!
//! "Setup" is everything spawn_command does end to end: parent-side
//! validation, BPF compile, fork, userns + netns + landlock + seccomp
//! application, exec, exit, wait, and pipe-drainer join. Measured here
//! with /bin/true so the program itself contributes a constant ~1ms and
//! the variability comes from our setup path.
//!
//! Real measurements (Fedora 43, kernel 6.19, debug build, AMD Ryzen-class
//! host) showed median around 10ms under Minimal+NetMode::None. We assert
//! the spec budget (50ms) on the median, plus a softer ceiling on p95 to
//! catch outliers without flaking on bursty CI. Numbers are printed via
//! eprintln so they show up under `cargo test -- --nocapture`.

use std::process::Command as StdCommand;
use std::time::{Duration, Instant};

use pkg_sandbox::{
    Command, FsAccess, FsRule, IdRange, NetMode, SandboxSpec, SyscallProfile, UidMap, spawn_command,
};

const SETUP_BUDGET_MEDIAN: Duration = Duration::from_millis(50);
const SETUP_BUDGET_P95: Duration = Duration::from_millis(150);
const ITERATIONS: usize = 20;

fn root_uidmap() -> UidMap {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    UidMap {
        uid_ranges: vec![IdRange { inside: 0, outside: uid, count: 1 }],
        gid_ranges: vec![IdRange { inside: 0, outside: gid, count: 1 }],
    }
}

fn launchable(profile: SyscallProfile, net: NetMode) -> SandboxSpec {
    let mut s = SandboxSpec::deny_all("/tmp");
    s.uid_map = root_uidmap();
    s.timeout = Duration::from_secs(10);
    s.fs_allow = vec![
        FsRule::new("/usr", FsAccess::RX),
        FsRule::new("/etc/ld.so.cache", FsAccess::RO),
    ];
    s.syscall_allow = profile;
    s.net = net;
    s
}

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

fn measure(spec_fn: impl Fn() -> SandboxSpec, label: &str) -> (Duration, Duration, Duration) {
    // Warm-up launch: first run pays for dynamic-linker cold cache and
    // similar one-time costs that aren't part of the steady-state budget.
    let _ = spawn_command(spec_fn(), Command::new("/bin/true")).unwrap();

    let mut samples = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let started = Instant::now();
        let out = spawn_command(spec_fn(), Command::new("/bin/true")).unwrap();
        let elapsed = started.elapsed();
        assert!(out.success(), "/bin/true launch failed mid-benchmark: {out:?}");
        samples.push(elapsed);
    }
    samples.sort();
    let median = samples[ITERATIONS / 2];
    let p95 = samples[(ITERATIONS * 95) / 100];
    let max = *samples.last().unwrap();
    eprintln!(
        "[perf {label}] n={ITERATIONS} median={median:?} p95={p95:?} max={max:?}",
    );
    (median, p95, max)
}

#[test]
fn setup_budget_minimal_netmode_none() {
    skip_unless_userns!();
    let (median, p95, _max) =
        measure(|| launchable(SyscallProfile::Minimal, NetMode::None), "Minimal/None");
    assert!(
        median <= SETUP_BUDGET_MEDIAN,
        "median {median:?} exceeds budget {SETUP_BUDGET_MEDIAN:?}",
    );
    assert!(
        p95 <= SETUP_BUDGET_P95,
        "p95 {p95:?} exceeds soft ceiling {SETUP_BUDGET_P95:?}",
    );
}

#[test]
fn setup_budget_build_netmode_loopback() {
    // Loopback adds one netlink round-trip on top of the Build BPF (which
    // is larger than Minimal). Both costs are part of the steady-state
    // setup overhead and must still fit the same budget.
    skip_unless_userns!();
    let (median, p95, _max) =
        measure(|| launchable(SyscallProfile::Build, NetMode::Loopback), "Build/Loopback");
    assert!(
        median <= SETUP_BUDGET_MEDIAN,
        "median {median:?} exceeds budget {SETUP_BUDGET_MEDIAN:?}",
    );
    assert!(
        p95 <= SETUP_BUDGET_P95,
        "p95 {p95:?} exceeds soft ceiling {SETUP_BUDGET_P95:?}",
    );
}
