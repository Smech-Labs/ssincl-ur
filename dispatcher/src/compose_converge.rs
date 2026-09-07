//! The composition drift sweep: the composition-side peer of
//! [`crate::convergence`].
//!
//! Per composition, compare two things against the last published build:
//! the descriptor's content hash, and the resolved closure's fingerprint.
//! Either differing is drift, and drift dispatches -- subject to
//! `[compose].hold_off_secs`.
//!
//! Level-triggered, like convergence. A pass computes the answer from the
//! world as it currently is and does not carry state between passes, so a
//! suppressed dispatch is a delay and never a loss: the next pass past the
//! hold-off window sees the same drift and acts on it.
//!
//! Spec: docs/components/dispatcher.md, "Data flow (composition side)".

use std::path::Path;
use std::sync::Arc;

use autobuilder_api::{BuildMode, RunId, Trigger};

use crate::Error;
use crate::compositions::CompositionRef;
use crate::config::ComposeConfig;
use crate::publisher_images::closure_fingerprint;
use crate::scheduler::{DispatchKind, DispatchRequest, Scheduler};
use crate::state::StateStore;

/// Why a pass did or did not dispatch one composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Never composed. The first build of a new descriptor.
    NeverBuilt,
    /// The `composition.toml` changed since the last build.
    DescriptorChanged { from: String, to: String },
    /// The resolved closure changed: a package in it moved.
    ClosureChanged { from: String, to: String },
    /// Drift, but the last build finished less than `hold_off_secs` ago.
    /// Not a refusal -- the next pass past the window dispatches it.
    HeldOff { seconds_remaining: u64 },
    /// Nothing moved.
    UpToDate,
    /// The closure could not be resolved: a broken descriptor, an
    /// unreachable repo, a package that no longer exists. Reported rather
    /// than dispatched, because composing would fail the same way, slower.
    Unresolvable { error: String },
}

impl Verdict {
    pub fn wants_dispatch(&self) -> bool {
        matches!(
            self,
            Verdict::NeverBuilt | Verdict::DescriptorChanged { .. } | Verdict::ClosureChanged { .. }
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::NeverBuilt => "never-built",
            Verdict::DescriptorChanged { .. } => "descriptor-changed",
            Verdict::ClosureChanged { .. } => "closure-changed",
            Verdict::HeldOff { .. } => "held-off",
            Verdict::UpToDate => "up-to-date",
            Verdict::Unresolvable { .. } => "unresolvable",
        }
    }
}

/// One composition's standing after a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub composition: String,
    pub verdict: Verdict,
}

/// A compose run this pass queued.
///
/// Carries the run id because dispatching only persists the rows -- the
/// caller still has to drive the executor, and it needs the id to do it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedCompose {
    pub composition: String,
    pub run_id: RunId,
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub assessed: Vec<Assessment>,
    pub dispatched: Vec<DispatchedCompose>,
    pub held_off: usize,
    pub unresolvable: usize,
}

/// Resolve a descriptor's closure. Injected so a pass is testable without
/// a `pkg` binary; the daemon passes [`crate::worker_compose::resolve_closure`].
pub trait ClosureResolver: Send + Sync {
    fn fingerprint(&self, cfg: &ComposeConfig, descriptor: &Path) -> Result<String, Error>;
}

/// The live resolver: shells out to `pkg compose --json --dry-run`.
pub struct PkgResolver;

impl ClosureResolver for PkgResolver {
    fn fingerprint(&self, cfg: &ComposeConfig, descriptor: &Path) -> Result<String, Error> {
        Ok(closure_fingerprint(&crate::worker_compose::resolve_closure(cfg, descriptor)?))
    }
}

/// Assess one composition without dispatching anything.
///
/// The order of the checks is the point. The descriptor hash is free and
/// the closure resolve costs a subprocess, so a descriptor that changed
/// short-circuits before paying for a resolve whose answer cannot change
/// the verdict. The hold-off is checked *after* drift is established, so a
/// held-off composition still reports what it is holding off on -- an
/// operator asking "why has this not rebuilt" gets "closure changed, 41
/// minutes to go" rather than a bare "held".
pub fn assess(
    cfg: &ComposeConfig,
    c: &CompositionRef,
    store: &dyn StateStore,
    resolver: &dyn ClosureResolver,
    now_epoch: i64,
) -> Result<Verdict, Error> {
    let Some(last) = store.latest_composition_build(&c.dir_name)? else {
        return Ok(Verdict::NeverBuilt);
    };

    let drift = if last.descriptor_sha256 != c.toml_sha256 {
        Some(Verdict::DescriptorChanged {
            from: last.descriptor_sha256.clone(),
            to: c.toml_sha256.clone(),
        })
    } else {
        match resolver.fingerprint(cfg, &c.path) {
            Err(e) => return Ok(Verdict::Unresolvable { error: e.to_string() }),
            Ok(fp) if fp != last.closure_fingerprint => Some(Verdict::ClosureChanged {
                from: last.closure_fingerprint.clone(),
                to: fp,
            }),
            Ok(_) => None,
        }
    };

    let Some(drift) = drift else {
        return Ok(Verdict::UpToDate);
    };

    if cfg.hold_off_secs > 0 {
        if let Some(published) = parse_rfc3339_epoch(&last.published_at) {
            let elapsed = now_epoch.saturating_sub(published);
            if elapsed >= 0 && (elapsed as u64) < cfg.hold_off_secs {
                return Ok(Verdict::HeldOff {
                    seconds_remaining: cfg.hold_off_secs - elapsed as u64,
                });
            }
        }
        // An unparseable timestamp does not hold anything off. The
        // alternative -- treating it as "just published" -- would wedge a
        // composition forever on one bad row, and the row is the daemon's
        // own writing, so a parse failure means something is already wrong.
    }

    Ok(drift)
}

/// Run one sweep over every composition under `root`.
///
/// `max_in_flight` counts compose jobs *this pass* dispatches, not jobs
/// already running: the caller subtracts what is in flight before calling.
/// The cap fills toward capacity rather than firing the whole drifted set,
/// same as convergence.
pub fn converge_once(
    cfg: &ComposeConfig,
    root: &Path,
    store: &dyn StateStore,
    scheduler: &Arc<dyn Scheduler>,
    resolver: &dyn ClosureResolver,
    now_epoch: i64,
    budget: usize,
) -> Report {
    let mut report = Report::default();
    let scan = crate::compositions::scan(root);

    // A directory that will not parse is surfaced here too, not only in the
    // API listing: a sweep that silently skipped it would let a typo take a
    // composition out of rotation with nothing in any log.
    for p in &scan.problems {
        report.assessed.push(Assessment {
            composition: p.dir_name.clone(),
            verdict: Verdict::Unresolvable { error: p.error.clone() },
        });
        report.unresolvable += 1;
    }

    for c in &scan.compositions {
        if !c.kind.publishes_artifact() {
            continue;
        }
        let verdict = match assess(cfg, c, store, resolver, now_epoch) {
            Ok(v) => v,
            Err(e) => Verdict::Unresolvable { error: e.to_string() },
        };

        match &verdict {
            Verdict::HeldOff { .. } => report.held_off += 1,
            Verdict::Unresolvable { .. } => report.unresolvable += 1,
            _ => {}
        }

        if verdict.wants_dispatch() && report.dispatched.len() < budget {
            match scheduler.dispatch_run(DispatchRequest {
                kind: DispatchKind::Composition {
                    composition: c.dir_name.clone(),
                },
                // Composition has no bootstrap/release axis; the field is
                // required by the request and ignored by the compose path.
                mode: BuildMode::Release,
                trigger: Trigger::Scheduled,
                attestations: Vec::new(),
            }) {
                Ok(run_id) => report.dispatched.push(DispatchedCompose {
                    composition: c.dir_name.clone(),
                    run_id,
                }),
                Err(e) => {
                    eprintln!("compose-converge: dispatch {} failed: {e}", c.dir_name);
                }
            }
        }

        report.assessed.push(Assessment {
            composition: c.dir_name.clone(),
            verdict,
        });
    }

    report.assessed.sort_by(|a, b| a.composition.cmp(&b.composition));
    report
}

/// Seconds since the epoch for an RFC3339 timestamp, or `None`.
///
/// A hand-rolled parse of the shape [`crate::clock::now_rfc3339`] emits
/// (`YYYY-MM-DDTHH:MM:SSZ`) rather than a date-library dependency for one
/// subtraction. Anything else returns `None`, and the caller treats that as
/// "do not hold off" rather than as an error.
pub fn parse_rfc3339_epoch(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |a: usize, z: usize| -> Option<i64> { s.get(a..z)?.parse().ok() };
    let (y, mo, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (h, mi, sec) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Days since 1970-01-01 for a proleptic Gregorian date. Howard Hinnant's
/// `days_from_civil`, which is the standard closed form and needs no table.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compositions::Kind;
    use crate::state::CompositionBuild;
    use std::path::PathBuf;
    use std::sync::Mutex;

    struct StubResolver {
        fingerprint: Mutex<Result<String, String>>,
        calls: Mutex<usize>,
    }

    impl StubResolver {
        fn ok(fp: &str) -> Self {
            StubResolver {
                fingerprint: Mutex::new(Ok(fp.to_string())),
                calls: Mutex::new(0),
            }
        }
        fn failing(msg: &str) -> Self {
            StubResolver {
                fingerprint: Mutex::new(Err(msg.to_string())),
                calls: Mutex::new(0),
            }
        }
        fn calls(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    impl ClosureResolver for StubResolver {
        fn fingerprint(&self, _cfg: &ComposeConfig, _d: &Path) -> Result<String, Error> {
            *self.calls.lock().unwrap() += 1;
            self.fingerprint
                .lock()
                .unwrap()
                .clone()
                .map_err(|message| Error::Publish { message })
        }
    }

    fn comp(name: &str, sha: &str) -> CompositionRef {
        CompositionRef {
            dir_name: name.into(),
            declared_name: name.into(),
            description: String::new(),
            kind: Kind::Oci,
            arch: None,
            version: None,
            path: PathBuf::from("/nowhere/composition.toml"),
            toml_sha256: sha.into(),
            repos: Vec::new(),
        }
    }

    fn store_with(build: Option<CompositionBuild>) -> crate::SqliteStateStore {
        let s = crate::SqliteStateStore::open_in_memory().unwrap();
        if let Some(b) = build {
            s.record_composition_build(&b).unwrap();
        }
        s
    }

    fn last(desc: &str, fp: &str, at: &str) -> CompositionBuild {
        CompositionBuild {
            build_id: "j-1".into(),
            composition: "container-base".into(),
            run_id: "r-1".into(),
            descriptor_sha256: desc.into(),
            closure_fingerprint: fp.into(),
            published_at: at.into(),
            artifact_sha256: "cc".into(),
        }
    }

    /// 2026-09-06T12:00:00Z, the reference "now" for the hold-off tests.
    const NOW: i64 = 1_788_696_000;

    fn no_hold_off() -> ComposeConfig {
        ComposeConfig {
            hold_off_secs: 0,
            ..ComposeConfig::default()
        }
    }

    #[test]
    fn a_composition_never_built_wants_its_first_build() {
        let s = store_with(None);
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), NOW)
            .unwrap();
        assert_eq!(v, Verdict::NeverBuilt);
        assert!(v.wants_dispatch());
    }

    #[test]
    fn nothing_moving_is_up_to_date() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f1"), NOW)
            .unwrap();
        assert_eq!(v, Verdict::UpToDate);
        assert!(!v.wants_dispatch());
    }

    #[test]
    fn a_moved_closure_is_drift_even_with_an_unchanged_descriptor() {
        // The case the whole sweep exists for: a package published into the
        // repo, nobody touched the descriptor.
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW)
            .unwrap();
        assert!(matches!(v, Verdict::ClosureChanged { .. }), "{v:?}");
        assert!(v.wants_dispatch());
    }

    /// The descriptor hash is free and a closure resolve costs a
    /// subprocess, so an edited descriptor must not pay for an answer that
    /// cannot change the verdict.
    #[test]
    fn an_edited_descriptor_short_circuits_before_resolving() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let r = StubResolver::ok("f1");
        let v = assess(&no_hold_off(), &comp("container-base", "d2"), &s, &r, NOW).unwrap();
        assert!(matches!(v, Verdict::DescriptorChanged { .. }), "{v:?}");
        assert_eq!(r.calls(), 0, "resolver must not run once the descriptor already differs");
    }

    #[test]
    fn drift_inside_the_hold_off_window_is_suppressed_not_dispatched() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        // Published 10 minutes ago.
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:50:00Z")));
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW).unwrap();
        match v {
            Verdict::HeldOff { seconds_remaining } => assert_eq!(seconds_remaining, 3000),
            other => panic!("{other:?}"),
        }
    }

    /// The suppression is a delay, never a loss: the same drift, assessed
    /// after the window, dispatches. This is what makes the sweep's
    /// level-triggered design safe.
    #[test]
    fn the_same_drift_dispatches_once_the_window_has_passed() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:50:00Z")));
        let c = comp("container-base", "d1");

        assert!(matches!(
            assess(&cfg, &c, &s, &StubResolver::ok("f2"), NOW).unwrap(),
            Verdict::HeldOff { .. }
        ));
        // Same store, same descriptor, same closure -- one hour later.
        let v = assess(&cfg, &c, &s, &StubResolver::ok("f2"), NOW + 3600).unwrap();
        assert!(matches!(v, Verdict::ClosureChanged { .. }), "{v:?}");
    }

    #[test]
    fn a_zero_hold_off_never_suppresses() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T11:59:59Z")));
        let v = assess(&no_hold_off(), &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW)
            .unwrap();
        assert!(v.wants_dispatch(), "{v:?}");
    }

    /// A timestamp the daemon cannot parse is its own writing, so a parse
    /// failure means something is already wrong. Holding off forever on one
    /// bad row would wedge the composition permanently; not holding off is
    /// the recoverable direction.
    #[test]
    fn an_unparseable_publish_time_does_not_wedge_the_composition() {
        let cfg = ComposeConfig {
            hold_off_secs: 3600,
            ..ComposeConfig::default()
        };
        let s = store_with(Some(last("d1", "f1", "not a timestamp")));
        let v = assess(&cfg, &comp("container-base", "d1"), &s, &StubResolver::ok("f2"), NOW).unwrap();
        assert!(v.wants_dispatch(), "{v:?}");
    }

    /// A closure that will not resolve is reported, not dispatched:
    /// composing would fail the same way, only slower and with an artifact
    /// half-written.
    #[test]
    fn an_unresolvable_closure_is_reported_rather_than_dispatched() {
        let s = store_with(Some(last("d1", "f1", "2026-09-06T00:00:00Z")));
        let v = assess(
            &no_hold_off(),
            &comp("container-base", "d1"),
            &s,
            &StubResolver::failing("no trust keys"),
            NOW,
        )
        .unwrap();
        match v {
            Verdict::Unresolvable { ref error } => assert!(error.contains("no trust keys"), "{error}"),
            other => panic!("{other:?}"),
        }
        assert!(!v.wants_dispatch());
    }

    #[test]
    fn rfc3339_parses_the_shape_the_clock_emits_and_rejects_others() {
        assert_eq!(parse_rfc3339_epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_epoch("2026-09-06T12:00:00Z"), Some(NOW));
        // A leap day, because days_from_civil is where that goes wrong.
        assert_eq!(
            parse_rfc3339_epoch("2024-03-01T00:00:00Z").unwrap()
                - parse_rfc3339_epoch("2024-02-28T00:00:00Z").unwrap(),
            2 * 86_400
        );
        for bad in ["", "nonsense", "2026-09-06", "2026/09/06T00:00:00Z", "2026-13-06T00:00:00Z"] {
            assert_eq!(parse_rfc3339_epoch(bad), None, "{bad}");
        }
    }
}
