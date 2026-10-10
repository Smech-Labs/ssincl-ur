//! The trust heartbeat (docs/components/dispatcher.md, "Trust heartbeat"):
//! re-sign every public repo's timestamp and say what went wrong.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use repo_server::RefreshKind;

use crate::alerts::{Alert, Priority};
use crate::config::{StageRepoConfig, TrustConfig};

const WARN_REPEAT: Duration = Duration::from_secs(86_400);

#[derive(Debug, Default)]
pub struct Tick {
    /// (repo, what was re-signed, timestamp expiry now signed).
    pub refreshed: Vec<(String, RefreshKind, String)>,
    pub alerts: Vec<Alert>,
}

/// One pass over `repos`. `warned` remembers when each repo's root-expiry
/// warning last went out, so it repeats daily rather than every tick.
pub fn tick(
    repos: &[StageRepoConfig],
    trust: &TrustConfig,
    now: SystemTime,
    warned: &mut BTreeMap<String, SystemTime>,
) -> Tick {
    let mut out = Tick::default();
    for repo in repos.iter().filter(|r| r.url.is_none()) {
        let Some(seed) = &repo.signing_key_seed_hex else {
            continue;
        };
        let timestamp = repo.root.join("metadata/timestamp.json");
        if !timestamp.exists() {
            continue;
        }
        let name = &repo.name;
        let refreshed = crate::publisher_fs::signer_from_seed_hex(seed)
            .map_err(|e| e.to_string())
            .and_then(|signer| {
                repo_server::Repo::open(&repo.root)
                    .and_then(|r| r.with_freshness(trust.freshness()).refresh(&signer))
                    .map_err(|e| e.to_string())
            });
        let r = match refreshed {
            Ok(r) => r,
            Err(e) => {
                out.alerts.push(Alert {
                    title: format!("ur: {name} heartbeat failed"),
                    body: format!(
                        "Re-signing {name}'s timestamp failed: {e}. Clients refuse the repo once \
                         its timestamp.json expires ({}).",
                        current_expiry(&timestamp)
                    ),
                    priority: Priority::High,
                });
                continue;
            }
        };
        if r.kind == RefreshKind::Internal {
            continue;
        }
        // Overflow is a window past the end of time: everything is inside it.
        let warn_at = now.checked_add(Duration::from_secs(trust.root_expiry_warn_days.saturating_mul(86_400)));
        let root_ok = warn_at.is_some_and(|w| pkg_tuf::parse_expires(&r.root_expires).is_ok_and(|t| t > w));
        let due = warned.get(name).is_none_or(|last| now >= *last + WARN_REPEAT);
        if !root_ok && due {
            out.alerts.push(Alert {
                title: format!("ur: {name} root expires {}", r.root_expires),
                body: format!(
                    "The newest root of {name} expires {}. Hold a root ceremony and install a \
                     re-signed root before then, or every client stops updating.",
                    r.root_expires
                ),
                priority: Priority::Default,
            });
            warned.insert(name.clone(), now);
        }
        out.refreshed.push((name.clone(), r.kind, r.timestamp_expires));
    }
    out
}

/// What the published `timestamp.json` under one public URL says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Fresh,
    /// Under half its TTL left, or already expired.
    Stale { expires: String },
    Unreachable { error: String },
}

/// Freshness only: a client checks the signatures, this checks the clock.
pub fn probe(fetched: Result<Vec<u8>, String>, now: SystemTime, timestamp_ttl: Duration) -> Probe {
    let bytes = match fetched {
        Ok(b) => b,
        Err(error) => return Probe::Unreachable { error },
    };
    let t = match pkg_tuf::Signed::<pkg_tuf::Timestamp>::parse(&bytes) {
        Ok(t) => t.signed,
        Err(e) => return Probe::Unreachable { error: format!("not a timestamp.json: {e}") },
    };
    match pkg_tuf::parse_expires(&t.expires) {
        Ok(at) if now.checked_add(timestamp_ttl / 2).is_some_and(|half| at >= half) => Probe::Fresh,
        _ => Probe::Stale { expires: t.expires },
    }
}

/// Per URL: whether it was last bad, and when it last alerted.
pub type ProbeMemory = BTreeMap<String, (bool, SystemTime)>;

/// Alert on a change into trouble, again every 6 hours while it lasts, and
/// once when it clears.
pub fn probe_alert(url: &str, found: &Probe, now: SystemTime, memory: &mut ProbeMemory) -> Option<Alert> {
    let was = memory.get(url).copied();
    let bad = *found != Probe::Fresh;
    if !bad {
        memory.insert(url.to_string(), (false, now));
        return was.filter(|(b, _)| *b).map(|_| Alert {
            title: format!("ur: {url} recovered"),
            body: format!("{url}/metadata/timestamp.json is fresh again."),
            priority: Priority::Default,
        });
    }
    if was.is_some_and(|(b, last)| b && now < last + PROBE_REPEAT) {
        return None;
    }
    memory.insert(url.to_string(), (true, now));
    let body = match found {
        Probe::Stale { expires } => format!(
            "{url}/metadata/timestamp.json expires {expires}; clients refuse the repo after that. \
             Check the heartbeat on the build host and the mirror push."
        ),
        Probe::Unreachable { error } => format!("{url}/metadata/timestamp.json: {error}"),
        Probe::Fresh => unreachable!("handled above"),
    };
    Some(Alert {
        title: format!("ur: {url} is going stale"),
        body,
        priority: Priority::High,
    })
}

const PROBE_REPEAT: Duration = Duration::from_secs(6 * 3600);

/// Blocking. Capped at 1 MiB; a timestamp.json is under a kilobyte.
pub fn fetch_timestamp(base_url: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let url = format!("{}/metadata/timestamp.json", base_url.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
    let resp = agent.get(&url).call().map_err(|e| e.to_string())?;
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
        let t = tick(&[public.clone(), internal.clone(), fresh, federated], &TrustConfig::default(), SystemTime::now(), &mut BTreeMap::new());
        assert!(t.alerts.is_empty(), "{:?}", t.alerts);
        assert_eq!(t.refreshed.len(), 1, "{:?}", t.refreshed);
        assert_eq!(t.refreshed[0].0, "Public");
        assert_eq!(t.refreshed[0].1, RefreshKind::Timestamp);
        assert_eq!(timestamp_version(&public), pv + 1);
        assert_eq!(timestamp_version(&internal), iv);
    }

    #[test]
    fn a_root_near_expiry_warns_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let soon = pkg_tuf::format_expires(now + Duration::from_secs(30 * 86_400));
        let public = repo(dir.path(), "Public", &signer([1; 32]), &soon);
        let mut warned = BTreeMap::new();
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now, &mut warned);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        assert!(t.alerts[0].title.contains("root expires"), "{:?}", t.alerts[0]);
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now + Duration::from_secs(6 * 3600), &mut warned);
        assert!(t.alerts.is_empty(), "repeated within a day: {:?}", t.alerts);
        let t = tick(std::slice::from_ref(&public), &TrustConfig::default(), now + Duration::from_secs(25 * 3600), &mut warned);
        assert_eq!(t.alerts.len(), 1);
    }

    #[test]
    fn an_absurd_window_or_ttl_degrades_instead_of_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let public = repo(dir.path(), "Public", &signer([1; 32]), "2099-01-01T00:00:00Z");
        let trust = TrustConfig { root_expiry_warn_days: u64::MAX / 1000, ..TrustConfig::default() };
        let t = tick(&[public], &trust, SystemTime::now(), &mut BTreeMap::new());
        assert_eq!(t.refreshed.len(), 1);
        assert_eq!(t.alerts.len(), 1, "{:?}", t.alerts);
        let p = probe(Ok(ts_bytes(FAR)), SystemTime::now(), Duration::from_secs(u64::MAX));
        assert_eq!(p, Probe::Stale { expires: FAR.into() });
    }

    fn ts_bytes(expires: &str) -> Vec<u8> {
        let t = pkg_tuf::Timestamp::new(7, expires.into());
        signer([1; 32]).sign_role(t).unwrap().to_json_bytes().unwrap()
    }

    #[test]
    fn a_probe_reads_the_clock_off_the_published_timestamp() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(4 * 86_400);
        let at = |d: u64| pkg_tuf::format_expires(now + Duration::from_secs(d * 3600));
        assert_eq!(probe(Ok(ts_bytes(&at(96))), now, ttl), Probe::Fresh);
        assert_eq!(probe(Ok(ts_bytes(FAR)), now, ttl), Probe::Fresh);
        assert_eq!(probe(Ok(ts_bytes(&at(47))), now, ttl), Probe::Stale { expires: at(47) });
        let past = pkg_tuf::format_expires(now - Duration::from_secs(3600));
        assert_eq!(probe(Ok(ts_bytes(&past)), now, ttl), Probe::Stale { expires: past });
        assert!(matches!(probe(Err("timeout".into()), now, ttl), Probe::Unreachable { .. }));
        assert!(matches!(probe(Ok(b"<html>".to_vec()), now, ttl), Probe::Unreachable { .. }));
    }

    const FAR: &str = "2099-01-01T00:00:00Z";

    #[test]
    fn a_probe_alerts_on_change_repeats_and_says_when_it_clears() {
        let now = SystemTime::now();
        let mut m = ProbeMemory::new();
        let url = "https://download.example/repo/Base";
        let stale = Probe::Stale { expires: "x".into() };
        assert!(probe_alert(url, &Probe::Fresh, now, &mut m).is_none());
        let a = probe_alert(url, &stale, now, &mut m).unwrap();
        assert!(a.title.contains("going stale") && a.priority == Priority::High, "{a:?}");
        assert!(probe_alert(url, &stale, now + Duration::from_secs(3600), &mut m).is_none());
        let down = Probe::Unreachable { error: "connection refused".into() };
        let a = probe_alert(url, &down, now + Duration::from_secs(7 * 3600), &mut m).unwrap();
        assert!(a.body.contains("connection refused"));
        let a = probe_alert(url, &Probe::Fresh, now + Duration::from_secs(8 * 3600), &mut m).unwrap();
        assert!(a.title.contains("recovered"));
        assert!(probe_alert(url, &Probe::Fresh, now + Duration::from_secs(9 * 3600), &mut m).is_none());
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
        let t = tick(&[public], &TrustConfig::default(), SystemTime::now(), &mut BTreeMap::new());
        assert_eq!(t.alerts.len(), 1);
        assert_eq!(t.alerts[0].priority, Priority::High);
        assert!(t.alerts[0].body.contains("not enrolled"), "{}", t.alerts[0].body);
        assert!(t.alerts[0].body.contains("expires (20"), "{}", t.alerts[0].body);

        let mut bad_seed = repo(dir.path(), "Other", &signer([1; 32]), "2099-01-01T00:00:00Z");
        bad_seed.signing_key_seed_hex = Some("zz".into());
        let t = tick(&[bad_seed], &TrustConfig::default(), SystemTime::now(), &mut BTreeMap::new());
        assert_eq!(t.alerts.len(), 1);
    }
}
