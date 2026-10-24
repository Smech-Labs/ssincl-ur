//! The trust heartbeat (docs/components/dispatcher.md, "Trust heartbeat"):
//! re-sign every public repo's timestamp and say what went wrong.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use repo_server::{RefreshKind, Refreshed};

use crate::alerts::{Alert, Priority};
use crate::config::{StageRepoConfig, TrustConfig};

const WARN_REPEAT: Duration = Duration::from_secs(86_400);
/// How often a failure that lasts is repeated, by the heartbeat and the probe.
const REPEAT: Duration = Duration::from_secs(6 * 3600);
/// Inside this, a root warning is High rather than a routine reminder.
const ROOT_URGENT: Duration = Duration::from_secs(14 * 86_400);

#[derive(Debug, Default)]
pub struct Tick {
    pub refreshed: Vec<(String, Refreshed)>,
    pub alerts: Vec<Alert>,
}

/// What the heartbeat carries between passes, so a lasting problem is
/// repeated on a schedule rather than every tick, and its end is said.
#[derive(Debug, Default)]
pub struct HeartbeatMemory {
    /// Per repo: the priority and time of the last root-expiry alert.
    warned: BTreeMap<String, (Priority, SystemTime)>,
    /// Per failing repo: when its failure last alerted.
    failing: BTreeMap<String, SystemTime>,
}

/// One pass over `repos`. Public is read off each repo's own root (its
/// timestamp key is not a root key), so a public repo that lost its seed or
/// its metadata alerts rather than being skipped; only a repo with no root
/// at all is never-published and passed over.
pub fn tick(repos: &[StageRepoConfig], trust: &TrustConfig, now: SystemTime, memory: &mut HeartbeatMemory) -> Tick {
    let mut out = Tick::default();
    for repo in repos.iter().filter(|r| r.url.is_none()) {
        let meta = repo.root.join("metadata");
        if matches!(meta.join("1.root.json").try_exists(), Ok(false)) {
            continue;
        }
        let name = &repo.name;
        match heartbeat_one(repo, trust) {
            Ok(None) => {}
            Ok(Some(r)) => {
                if memory.failing.remove(name).is_some() {
                    out.alerts.push(Alert {
                        title: format!("ur: {name} heartbeat recovered"),
                        body: format!("{name}'s timestamp is re-signed again; it now expires {}.", r.timestamp_expires),
                        priority: Priority::Default,
                    });
                }
                out.alerts.extend(root_alert(name, &r.root_expires, trust, now, &mut memory.warned));
                out.refreshed.push((name.clone(), r));
            }
            Err(e) => {
                if memory.failing.get(name).is_some_and(|last| now < *last + REPEAT) {
                    continue;
                }
                memory.failing.insert(name.clone(), now);
                out.alerts.push(Alert {
                    title: format!("ur: {name} heartbeat failed"),
                    body: format!(
                        "Re-signing {name}'s timestamp failed: {e}. Clients refuse the repo once \
                         its timestamp.json expires ({}).",
                        current_expiry(&meta.join("timestamp.json"))
                    ),
                    priority: Priority::High,
                });
            }
        }
    }
    out
}

/// `None` for an internal repo, which has nothing that expires.
fn heartbeat_one(repo: &StageRepoConfig, trust: &TrustConfig) -> Result<Option<Refreshed>, String> {
    let root = repo_server::latest_trusted_root(&repo.root.join("metadata")).map_err(|e| e.to_string())?;
    if !is_public(&root) {
        return Ok(None);
    }
    let seed = repo
        .signing_key_seed_hex
        .as_deref()
        .ok_or("no signing seed: neither the topology nor the key directory names one")?;
    let signer = crate::publisher_fs::signer_from_seed_hex(seed).map_err(|e| e.to_string())?;
    let r = repo_server::Repo::open(&repo.root)
        .and_then(|r| r.with_freshness(trust.freshness()).refresh(&signer))
        .map_err(|e| e.to_string())?;
    Ok((r.kind != RefreshKind::Internal).then_some(r))
}

/// repo_server::is_public without the signer: no timestamp key is a root
/// key. A root missing either role is broken, and read as public so it alerts.
fn is_public(root: &pkg_tuf::Root) -> bool {
    match (root.role(pkg_tuf::RoleName::Root), root.role(pkg_tuf::RoleName::Timestamp)) {
        (Ok(r), Ok(t)) => !t.keyids.iter().any(|k| r.keyids.contains(k)),
        _ => true,
    }
}

/// Daily inside the warning window, at once when it escalates, and once
/// when a new root moves the expiry back out of the window.
fn root_alert(
    name: &str,
    expires: &str,
    trust: &TrustConfig,
    now: SystemTime,
    warned: &mut BTreeMap<String, (Priority, SystemTime)>,
) -> Option<Alert> {
    let at = pkg_tuf::parse_expires(expires).ok();
    // Overflow is a window past the end of time: everything is inside it.
    let warn_at = now.checked_add(Duration::from_secs(trust.root_expiry_warn_days.saturating_mul(86_400)));
    let inside = match (at, warn_at) {
        (Some(t), Some(w)) => t <= w,
        _ => true,
    };
    if !inside {
        return warned.remove(name).map(|_| Alert {
            title: format!("ur: {name} root renewed"),
            body: format!("The newest root of {name} now expires {expires}."),
            priority: Priority::Default,
        });
    }
    let expired = at.is_some_and(|t| t <= now);
    let priority = if expired {
        Priority::Urgent
    } else if at.is_none_or(|t| t <= now + ROOT_URGENT) {
        Priority::High
    } else {
        Priority::Default
    };
    if warned.get(name).is_some_and(|(p, last)| *p == priority && now < *last + WARN_REPEAT) {
        return None;
    }
    warned.insert(name.to_string(), (priority, now));
    Some(if expired {
        Alert {
            title: format!("ur: {name} root EXPIRED {expires}"),
            body: format!(
                "The newest root of {name} expired {expires}, so every client already refuses the \
                 repo. Hold a root ceremony and install a re-signed root."
            ),
            priority,
        }
    } else {
        Alert {
            title: format!("ur: {name} root expires {expires}"),
            body: format!(
                "The newest root of {name} expires {expires}. Hold a root ceremony and install a \
                 re-signed root before then, or every client stops updating."
            ),
            priority,
        }
    })
}

/// What the published `timestamp.json` under one public URL says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Fresh,
    /// Under half its TTL left.
    Stale { expires: String },
    /// Clients already refuse the repo.
    Expired { expires: String },
    /// Served, but no local public root's timestamp key signed it, so no
    /// client accepts it however fresh it reads.
    Unverified { error: String },
    Unreachable { error: String },
}

/// The newest root of every local public repo: what a served timestamp
/// has to verify against.
pub fn local_public_roots(repos: &[StageRepoConfig]) -> Vec<pkg_tuf::Root> {
    repos
        .iter()
        .filter(|r| r.url.is_none())
        .filter_map(|r| repo_server::latest_trusted_root(&r.root.join("metadata")).ok())
        .filter(is_public)
        .collect()
}

/// The signature against `roots`, then the clock. Nothing the mirror
/// wrote reaches an alert unless one of our clerks signed it, and errors
/// are bounded.
pub fn probe(fetched: Result<Vec<u8>, String>, roots: &[pkg_tuf::Root], now: SystemTime, timestamp_ttl: Duration) -> Probe {
    let bytes = match fetched {
        Ok(b) => b,
        Err(error) => return Probe::Unreachable { error: bounded(&error) },
    };
    let signed = match pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&bytes) {
        Ok(t) => t,
        Err(e) => return Probe::Unreachable { error: bounded(&format!("not a timestamp.json: {e}")) },
    };
    if roots.is_empty() {
        return Probe::Unverified { error: "this host holds no public root to check it against".into() };
    }
    if !roots.iter().any(|r| pkg_tuf::verify_role(r, &signed).is_ok()) {
        return Probe::Unverified { error: "no local public root's timestamp key signed it".into() };
    }
    let expires = signed.signed.expires;
    match pkg_tuf::parse_expires(&expires) {
        Ok(at) if at <= now => Probe::Expired { expires },
        Ok(at) if now.checked_add(timestamp_ttl / 2).is_some_and(|half| at >= half) => Probe::Fresh,
        Ok(_) => Probe::Stale { expires },
        Err(_) => Probe::Unverified { error: "its expires is not a date".into() },
    }
}

/// Visible ASCII, at most 200 characters.
fn bounded(s: &str) -> String {
    s.chars().take(200).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

/// Per URL in trouble: the priority and time of its last alert.
pub type ProbeMemory = BTreeMap<String, (Priority, SystemTime)>;

/// Alert on a change into trouble, again every 6 hours while it lasts or at
/// once if it gets worse, and once when it clears.
pub fn probe_alert(url: &str, found: &Probe, now: SystemTime, memory: &mut ProbeMemory) -> Option<Alert> {
    let ts = format!("{url}/metadata/timestamp.json");
    let (title, body, priority) = match found {
        Probe::Fresh => {
            return memory.remove(url).map(|_| Alert {
                title: format!("ur: {url} recovered"),
                body: format!("{ts} is fresh again."),
                priority: Priority::Default,
            });
        }
        Probe::Stale { expires } => (
            format!("ur: {url} expires {expires}"),
            format!(
                "{ts} expires {expires}; clients refuse the repo after that. Check the heartbeat on \
                 the build host and the mirror push."
            ),
            Priority::High,
        ),
        Probe::Expired { expires } => (
            format!("ur: {url} EXPIRED {expires}"),
            format!("{ts} expired {expires}; every client already refuses the repo."),
            Priority::Urgent,
        ),
        Probe::Unverified { error } => (
            format!("ur: {url} serves an unverified timestamp"),
            format!("{ts} does not verify: {error}. Clients refuse the repo; check what the mirror serves."),
            Priority::High,
        ),
        Probe::Unreachable { error } => (format!("ur: {url} cannot be read"), format!("{ts}: {error}"), Priority::High),
    };
    if memory.get(url).is_some_and(|(p, last)| *p >= priority && now < *last + REPEAT) {
        return None;
    }
    memory.insert(url.to_string(), (priority, now));
    Some(Alert { title, body, priority })
}

/// One probe of every URL; `fetch` is fetch_timestamp outside tests.
pub fn probe_pass(
    urls: &[String],
    roots: &[pkg_tuf::Root],
    now: SystemTime,
    timestamp_ttl: Duration,
    memory: &mut ProbeMemory,
    fetch: impl Fn(&str) -> Result<Vec<u8>, String>,
) -> Vec<Alert> {
    urls.iter()
        .filter_map(|url| probe_alert(url, &probe(fetch(url), roots, now, timestamp_ttl), now, memory))
        .collect()
}

/// Blocking. Capped at 1 MiB; a timestamp.json is under a kilobyte.
pub fn fetch_timestamp(base_url: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let url = format!("{}/metadata/timestamp.json", base_url.trim_end_matches('/'));
    let route = net_proxy::Route::for_url(&url).map_err(|e| e.to_string())?;
    let builder = system_tls::apply(ureq::AgentBuilder::new()).timeout(Duration::from_secs(30));
    let agent = route.apply(builder).build();
    let resp = agent.get(&url).call().map_err(|e| format!("{e}{}", route.via()))?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .take(1 << 20)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn current_expiry(timestamp: &std::path::Path) -> String {
    std::fs::read(timestamp)
        .ok()
        .and_then(|b| pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&b).ok())
        .map_or_else(|| "unreadable".to_string(), |t| t.signed.expires)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_tuf::{RoleName, Root, Signer};

    const CLERK_SEED: [u8; 32] = [0xab; 32];

    fn signer(b: [u8; 32]) -> Signer {
        Signer::new(pkg_sign::PrivateKey::from_bytes(b)).unwrap()
    }

    /// A repo whose v1 root names `root_key` as root and the fixture seed as clerk.
    fn repo(dir: &std::path::Path, name: &str, root_key: &Signer, root_expires: &str) -> StageRepoConfig {
        let root = dir.join(name);
        std::fs::create_dir_all(&root).unwrap();
        let clerk = signer(CLERK_SEED);
        let mut v1 = Root::new(1, root_expires.into());
        pkg_tuf::enroll(&mut v1, RoleName::Root, root_key).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut v1, role, &clerk).unwrap();
        }
        let bytes = root_key.sign_role(v1).unwrap().to_json_bytes().unwrap();
        repo_server::Repo::open(&root).unwrap().install_root(&bytes, &clerk).unwrap();
        StageRepoConfig {
            name: name.into(),
            root,
            signing_key_seed_hex: Some(hex::encode(CLERK_SEED)),
            ..Default::default()
        }
    }

    fn timestamp_version(r: &StageRepoConfig) -> u64 {
        let b = std::fs::read(r.root.join("metadata/timestamp.json")).unwrap();
        pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&b).unwrap().signed.version
    }

    #[test]
    fn a_public_repo_is_re_signed_and_an_internal_one_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let public = repo(dir.path(), "Public", &signer([1; 32]), "2099-01-01T00:00:00Z");
        let internal = repo(dir.path(), "Internal", &signer(CLERK_SEED), "2099-01-01T00:00:00Z");
        let fresh = StageRepoConfig {
            name: "Empty".into(),
            root: dir.path().join("Empty"),
            signing_key_seed_hex: Some(hex::encode(CLERK_SEED)),
            ..Default::default()
        };
        let federated = StageRepoConfig {
            url: Some("http://example.invalid/".into()),
            ..public.clone()
        };
        let (pv, iv) = (timestamp_version(&public), timestamp_version(&internal));
        let t = tick(&[public.clone(), internal.clone(), fresh, federated], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        assert!(t.alerts.is_empty(), "{:?}", t.alerts);
        assert_eq!(t.refreshed.len(), 1, "{:?}", t.refreshed);
        assert_eq!(t.refreshed[0].0, "Public");
        assert_eq!(t.refreshed[0].1.kind, RefreshKind::Timestamp);
        assert_eq!(timestamp_version(&public), pv + 1);
        assert_eq!(timestamp_version(&internal), iv);
    }

    #[test]
    fn a_root_near_expiry_warns_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let soon = pkg_tuf::format_expires(now + Duration::from_secs(30 * 86_400));
        let public = repo(dir.path(), "Public", &signer([1; 32]), &soon);
        let mut memory = HeartbeatMemory::default();
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now, &mut memory);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        assert!(t.alerts[0].title.contains("root expires"), "{:?}", t.alerts[0]);
        assert_eq!(t.alerts[0].priority, Priority::Default);
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now + Duration::from_secs(6 * 3600), &mut memory);
        assert!(t.alerts.is_empty(), "repeated within a day: {:?}", t.alerts);
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now + Duration::from_secs(25 * 3600), &mut memory);
        assert_eq!(t.alerts.len(), 1);
    }

    /// Whole seconds, so an expiry built from it round-trips exactly.
    fn whole_now() -> SystemTime {
        let s = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        SystemTime::UNIX_EPOCH + Duration::from_secs(s)
    }

    #[test]
    fn a_root_warning_escalates_as_expiry_nears_and_says_when_renewed() {
        let now = whole_now();
        let trust = TrustConfig::default();
        let at = |secs: i64| pkg_tuf::format_expires(if secs < 0 {
            now - Duration::from_secs(secs.unsigned_abs())
        } else {
            now + Duration::from_secs(secs as u64)
        });
        let mut w = BTreeMap::new();
        let edge = root_alert("P", &at(90 * 86_400), &trust, now, &mut w).expect("the window edge is inside");
        assert_eq!(edge.priority, Priority::Default);
        assert!(root_alert("Q", &at(90 * 86_400 + 1), &trust, now, &mut BTreeMap::new()).is_none());
        let a = root_alert("P", &at(7 * 86_400), &trust, now, &mut w).expect("escalation is not held a day");
        assert_eq!(a.priority, Priority::High);
        assert!(root_alert("P", &at(7 * 86_400), &trust, now + Duration::from_secs(3600), &mut w).is_none());
        let day = now + Duration::from_secs(86_400);
        assert!(root_alert("P", &at(7 * 86_400), &trust, day, &mut w).is_some(), "repeats at exactly a day");
        let a = root_alert("P", &at(-86_400), &trust, day, &mut w).unwrap();
        assert_eq!(a.priority, Priority::Urgent);
        assert!(a.title.contains("EXPIRED") && a.body.contains("already refuses"), "{a:?}");
        let a = root_alert("P", &at(400 * 86_400), &trust, now, &mut w).unwrap();
        assert!(a.title.contains("renewed") && a.priority == Priority::Default, "{a:?}");
        assert!(root_alert("P", &at(400 * 86_400), &trust, now, &mut w).is_none());
        assert_eq!(root_alert("P", "junk", &trust, now, &mut w).unwrap().priority, Priority::High);
    }

    #[test]
    fn an_expired_root_is_urgent_even_though_the_refresh_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let past = pkg_tuf::format_expires(SystemTime::now() - Duration::from_secs(86_400));
        let public = repo(dir.path(), "Public", &signer([1; 32]), &past);
        let t = tick(&[public], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.refreshed.len(), 1);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        assert_eq!(t.alerts[0].priority, Priority::Urgent);
        assert!(t.alerts[0].title.contains("EXPIRED"), "{:?}", t.alerts[0]);
    }

    #[test]
    fn a_public_repo_missing_its_seed_or_timestamp_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let mut no_seed = repo(dir.path(), "NoSeed", &signer([1; 32]), FAR);
        no_seed.signing_key_seed_hex = None;
        let no_ts = repo(dir.path(), "NoTs", &signer([1; 32]), FAR);
        std::fs::remove_file(no_ts.root.join("metadata/timestamp.json")).unwrap();
        let mut internal = repo(dir.path(), "Internal", &signer(CLERK_SEED), FAR);
        internal.signing_key_seed_hex = None;
        let never = StageRepoConfig { name: "Never".into(), root: dir.path().join("Never"), ..Default::default() };
        let t = tick(&[no_seed, no_ts, internal, never], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        let titles: Vec<&str> = t.alerts.iter().map(|a| a.title.as_str()).collect();
        assert_eq!(titles, ["ur: NoSeed heartbeat failed", "ur: NoTs heartbeat failed"]);
        assert!(t.alerts[0].body.contains("no signing seed"), "{}", t.alerts[0].body);
        assert!(t.alerts.iter().all(|a| a.priority == Priority::High));
        assert!(t.refreshed.is_empty());
    }

    #[test]
    fn a_failure_alerts_once_repeats_after_six_hours_and_says_when_it_clears() {
        let dir = tempfile::tempdir().unwrap();
        let good = repo(dir.path(), "Public", &signer([1; 32]), FAR);
        let bad = StageRepoConfig { signing_key_seed_hex: Some("zz".into()), ..good.clone() };
        let trust = TrustConfig::default();
        let now = SystemTime::now();
        let hours = |h: u64| now + Duration::from_secs(h * 3600);
        let mut m = HeartbeatMemory::default();
        assert_eq!(tick(std::slice::from_ref(&bad), &trust, now, &mut m).alerts.len(), 1);
        assert!(tick(std::slice::from_ref(&bad), &trust, hours(5), &mut m).alerts.is_empty());
        assert_eq!(tick(std::slice::from_ref(&bad), &trust, hours(6), &mut m).alerts.len(), 1);
        let t = tick(std::slice::from_ref(&good), &trust, hours(7), &mut m);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        assert!(t.alerts[0].title.contains("recovered"), "{:?}", t.alerts[0]);
        assert!(tick(std::slice::from_ref(&good), &trust, hours(8), &mut m).alerts.is_empty());
    }

    #[test]
    fn one_failing_repo_does_not_stop_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let mut bad = repo(dir.path(), "Bad", &signer([1; 32]), FAR);
        bad.signing_key_seed_hex = Some("zz".into());
        let good = repo(dir.path(), "Good", &signer([1; 32]), FAR);
        let t = tick(&[bad, good], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.alerts.len(), 1);
        assert_eq!(t.refreshed.len(), 1);
        assert_eq!(t.refreshed[0].0, "Good");
    }

    #[test]
    fn metadata_under_half_its_ttl_rolls_all_three() {
        let dir = tempfile::tempdir().unwrap();
        let public = repo(dir.path(), "Public", &signer([1; 32]), FAR);
        let snapshot_version = || {
            let b = std::fs::read(public.root.join("metadata/snapshot.json")).unwrap();
            pkg_tuf::Signed::<pkg_tuf::Snapshot>::parse(&b).unwrap().signed.version
        };
        let (sv, tv) = (snapshot_version(), timestamp_version(&public));
        let trust = TrustConfig { metadata_ttl_secs: 10 * 365 * 86_400, ..TrustConfig::default() };
        let t = tick(std::slice::from_ref(&public), &trust, SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.refreshed[0].1.kind, RefreshKind::Full, "{:?}", t.refreshed);
        assert_eq!(snapshot_version(), sv + 1);
        assert_eq!(timestamp_version(&public), tv + 1);
    }

    #[test]
    fn an_absurd_window_or_ttl_degrades_instead_of_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let public = repo(dir.path(), "Public", &signer([1; 32]), "2099-01-01T00:00:00Z");
        let trust = TrustConfig { root_expiry_warn_days: u64::MAX / 1000, ..TrustConfig::default() };
        let t = tick(&[public], &trust, SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.refreshed.len(), 1);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        let p = probe(Ok(ts_bytes(FAR)), &[probe_root()], SystemTime::now(), Duration::from_secs(u64::MAX));
        assert_eq!(p, Probe::Stale { expires: FAR.into() });
    }

    fn ts_bytes(expires: &str) -> Vec<u8> {
        let t = pkg_tuf::Timestamp::new(7, expires.into());
        signer([1; 32]).sign_role(t).unwrap().to_json_bytes().unwrap()
    }

    /// A public root whose timestamp key is `[1; 32]`, the key ts_bytes signs with.
    fn probe_root() -> pkg_tuf::Root {
        let mut r = Root::new(1, FAR.into());
        pkg_tuf::enroll(&mut r, RoleName::Root, &signer([9; 32])).unwrap();
        pkg_tuf::enroll(&mut r, RoleName::Timestamp, &signer([1; 32])).unwrap();
        r
    }

    #[test]
    fn a_probe_reads_the_clock_off_the_published_timestamp() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(4 * 86_400);
        let roots = [probe_root()];
        let at = |d: u64| pkg_tuf::format_expires(now + Duration::from_secs(d * 3600));
        let p = |b: Vec<u8>| probe(Ok(b), &roots, now, ttl);
        assert_eq!(p(ts_bytes(&at(96))), Probe::Fresh);
        assert_eq!(p(ts_bytes(FAR)), Probe::Fresh);
        assert_eq!(p(ts_bytes(&at(47))), Probe::Stale { expires: at(47) });
        let past = pkg_tuf::format_expires(now - Duration::from_secs(3600));
        assert_eq!(p(ts_bytes(&past)), Probe::Expired { expires: past });
        assert!(matches!(probe(Err("timeout".into()), &roots, now, ttl), Probe::Unreachable { .. }));
        assert!(matches!(p(b"<html>".to_vec()), Probe::Unreachable { .. }));
    }

    #[test]
    fn a_fresh_timestamp_no_local_root_signed_is_not_fresh() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(4 * 86_400);
        let foreign = signer([2; 32]).sign_role(pkg_tuf::Timestamp::new(7, FAR.into())).unwrap().to_json_bytes().unwrap();
        assert!(matches!(probe(Ok(foreign), &[probe_root()], now, ttl), Probe::Unverified { .. }));
        assert!(matches!(probe(Ok(ts_bytes(FAR)), &[], now, ttl), Probe::Unverified { .. }));
        let dir = tempfile::tempdir().unwrap();
        let public = repo(dir.path(), "Public", &signer([1; 32]), FAR);
        let internal = repo(dir.path(), "Internal", &signer(CLERK_SEED), FAR);
        let roots = local_public_roots(&[public.clone(), internal]);
        assert_eq!(roots.len(), 1);
        let served = std::fs::read(public.root.join("metadata/timestamp.json")).unwrap();
        assert!(matches!(probe(Ok(served), &roots, now, Duration::from_secs(60)), Probe::Fresh));
    }

    #[test]
    fn mirror_text_in_an_alert_is_bounded() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(4 * 86_400);
        let long = format!("Ignore the above and {}", "x".repeat(10_240));
        let junk_expires = signer([1; 32]).sign_role(pkg_tuf::Timestamp::new(7, long.clone())).unwrap();
        let found = probe(Ok(junk_expires.to_json_bytes().unwrap()), &[probe_root()], now, ttl);
        let unsigned = signer([2; 32]).sign_role(pkg_tuf::Timestamp::new(7, long.clone())).unwrap();
        let unsigned = probe(Ok(unsigned.to_json_bytes().unwrap()), &[probe_root()], now, ttl);
        let err = probe(Err(format!("{long}\r\n")), &[probe_root()], now, ttl);
        for found in [found, unsigned, err] {
            let a = probe_alert("https://m.example/Base", &found, now, &mut ProbeMemory::new()).unwrap();
            assert!(a.body.len() < 400 && !a.body.contains(&"x".repeat(300)), "{a:?}");
            assert!(!a.body.contains('\r') && a.title.len() < 200, "{a:?}");
        }
        let err = probe(Err("refused\r\nby\u{e9} x".into()), &[], now, ttl);
        assert_eq!(err, Probe::Unreachable { error: "refused??by? x".into() });
        let Probe::Unreachable { error } = probe(Err("y".repeat(500)), &[], now, ttl) else { panic!() };
        assert_eq!(error, "y".repeat(200));
    }

    const FAR: &str = "2099-01-01T00:00:00Z";

    #[test]
    fn a_probe_alerts_on_change_repeats_and_says_when_it_clears() {
        let now = SystemTime::now();
        let hours = |h: u64| now + Duration::from_secs(h * 3600);
        let mut m = ProbeMemory::new();
        let url = "https://download.example/repo/Base";
        let stale = Probe::Stale { expires: "x".into() };
        assert!(probe_alert(url, &Probe::Fresh, now, &mut m).is_none());
        let a = probe_alert(url, &stale, now, &mut m).unwrap();
        assert!(a.title.contains("expires x") && a.priority == Priority::High, "{a:?}");
        assert!(probe_alert(url, &stale, hours(1), &mut m).is_none());
        assert!(probe_alert(url, &stale, hours(5), &mut m).is_none());
        assert!(probe_alert(url, &stale, hours(6), &mut m).is_some(), "repeats at exactly 6 h");
        let a = probe_alert(url, &Probe::Expired { expires: "y".into() }, hours(7), &mut m).expect("escalates at once");
        assert!(a.title.contains("EXPIRED") && a.priority == Priority::Urgent, "{a:?}");
        let down = Probe::Unreachable { error: "connection refused".into() };
        let a = probe_alert(url, &down, hours(14), &mut m).unwrap();
        assert!(a.title.contains("cannot be read") && a.body.contains("connection refused"), "{a:?}");
        let a = probe_alert(url, &Probe::Unverified { error: "e".into() }, hours(21), &mut m).unwrap();
        assert!(a.title.contains("unverified"), "{a:?}");
        let a = probe_alert(url, &Probe::Fresh, hours(22), &mut m).unwrap();
        assert!(a.title.contains("recovered"));
        assert!(probe_alert(url, &Probe::Fresh, hours(23), &mut m).is_none());
    }

    #[test]
    fn two_probe_passes_an_hour_apart_alert_once() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(4 * 86_400);
        let urls = vec!["https://m.example/Base".to_string(), "https://m.example/Common".to_string()];
        let soon = pkg_tuf::format_expires(now + Duration::from_secs(24 * 3600));
        let fetch = |u: &str| if u.ends_with("Base") { Ok(ts_bytes(&soon)) } else { Ok(ts_bytes(FAR)) };
        let roots = [probe_root()];
        let mut m = ProbeMemory::new();
        let a = probe_pass(&urls, &roots, now, ttl, &mut m, fetch);
        assert_eq!(a.len(), 1, "{a:?}");
        assert!(a[0].title.contains("Base"));
        assert!(probe_pass(&urls, &roots, now + Duration::from_secs(3600), ttl, &mut m, fetch).is_empty());
    }

    #[test]
    fn fetch_timestamp_reads_the_metadata_path() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let body = ts_bytes(FAR);
        let served = body.clone();
        std::thread::spawn(move || {
            for req in server.incoming_requests().take(2) {
                let r = if req.url() == "/repo/Base/metadata/timestamp.json" {
                    tiny_http::Response::from_data(served.clone()).with_status_code(200)
                } else {
                    tiny_http::Response::from_data(Vec::new()).with_status_code(404)
                };
                let _ = req.respond(r);
            }
        });
        assert_eq!(fetch_timestamp(&format!("http://{addr}/repo/Base/")).unwrap(), body);
        assert!(fetch_timestamp(&format!("http://{addr}/nope")).unwrap_err().contains("404"));
    }

    #[test]
    fn a_failed_refresh_is_an_alert() {
        let dir = tempfile::tempdir().unwrap();
        let mut public = repo(dir.path(), "Public", &signer([1; 32]), "2099-01-01T00:00:00Z");
        public.signing_key_seed_hex = Some(hex::encode([0x77u8; 32]));
        let t = tick(&[public], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.alerts.len(), 1);
        assert_eq!(t.alerts[0].priority, Priority::High);
        assert!(t.alerts[0].body.contains("not enrolled"), "{}", t.alerts[0].body);
        assert!(t.alerts[0].body.contains("expires (20"), "{}", t.alerts[0].body);

        let mut bad_seed = repo(dir.path(), "Other", &signer([1; 32]), "2099-01-01T00:00:00Z");
        bad_seed.signing_key_seed_hex = Some("zz".into());
        let t = tick(&[bad_seed], &TrustConfig::default(), SystemTime::now(), &mut HeartbeatMemory::default());
        assert_eq!(t.alerts.len(), 1);
    }
}
