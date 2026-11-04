//! Building version N+1 of a root, and saying whether a signed root verifies.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use pkg_tuf::{Key, RoleName, Root, Signed};

use crate::Error;

const ONLINE_ROLES: [RoleName; 3] = [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp];
const ALL_ROLES: [RoleName; 4] = [
    RoleName::Root,
    RoleName::Targets,
    RoleName::Snapshot,
    RoleName::Timestamp,
];

#[derive(Debug, Default)]
pub struct Change {
    pub clerk: Option<Key>,
    pub root_key: Option<Key>,
}

pub fn next_root(prev: &Root, change: &Change, expires: String) -> Result<Root, Error> {
    for role in ALL_ROLES {
        let t = prev.role(role)?.threshold;
        if t != 1 {
            return Err(Error::Refused(format!(
                "role {} has threshold {t}; this tool signs threshold-1 roots only",
                role.as_str()
            )));
        }
    }
    let mut next = prev.clone();
    next.version = prev
        .version
        .checked_add(1)
        .ok_or_else(|| Error::Refused("root version is at its maximum".into()))?;
    next.expires = expires;
    if let Some(clerk) = &change.clerk {
        for role in ONLINE_ROLES {
            set_sole(&mut next, role, clerk)?;
        }
    }
    if let Some(root_key) = &change.root_key {
        set_sole(&mut next, RoleName::Root, root_key)?;
    }
    // The offline key on an online role signs from the build host; the
    // clerk as a root key gives the build host the power to rotate roots.
    let root_ids = root_keyids(&next)?;
    for role in ONLINE_ROLES {
        if let Some(shared) = next.role(role)?.keyids.iter().find(|k| root_ids.contains(k)) {
            return Err(Error::Refused(format!(
                "version {} would give role {} the root key {}; the root and online keys stay apart",
                next.version,
                role.as_str(),
                short(shared)
            )));
        }
    }
    Ok(next)
}

/// `next` must be exactly what `sign` builds from `prev` for the same root
/// key, online key and expiry: a cosign vouches for every byte, and a key,
/// role or threshold the change table does not show is the build host's.
pub fn check_successor(prev: &Root, next: &Root) -> Result<(), Error> {
    let changed_to = |role: RoleName| -> Result<Option<Key>, Error> {
        let ids = &next.role(role)?.keyids;
        if *ids == prev.role(role)?.keyids {
            return Ok(None);
        }
        match ids.as_slice() {
            [id] => next.keys.get(id).cloned().map(Some).ok_or_else(|| {
                Error::Refused(format!("role {} names key {} but the root does not carry it", role.as_str(), short(id)))
            }),
            _ => Err(Error::Refused(format!(
                "role {} lists {} keys; sign makes one key the only key",
                role.as_str(),
                ids.len()
            ))),
        }
    };
    let change = Change { clerk: changed_to(RoleName::Targets)?, root_key: changed_to(RoleName::Root)? };
    let expected = next_root(prev, &change, next.expires.clone())?;
    if expected == *next {
        return Ok(());
    }
    let mut odd = Vec::new();
    for (field, a, b) in [
        ("_type", &expected._type, &next._type),
        ("spec_version", &expected.spec_version, &next.spec_version),
        ("version", &expected.version.to_string(), &next.version.to_string()),
        ("consistent_snapshot", &expected.consistent_snapshot.to_string(), &next.consistent_snapshot.to_string()),
    ] {
        if a != b {
            odd.push(format!("{field} {} -> {}", printable(a), printable(b)));
        }
    }
    let names: BTreeSet<&String> = expected.roles.keys().chain(next.roles.keys()).collect();
    for name in names {
        if expected.roles.get(name) != next.roles.get(name) {
            odd.push(format!("role {}", printable(name)));
        }
    }
    if expected.keys != next.keys {
        odd.push("the key list".into());
    }
    Err(Error::Refused(format!(
        "version {} is not what sign builds from version {} with these keys: {} differ{}",
        next.version,
        prev.version,
        odd.join(", "),
        if odd.len() == 1 { "s" } else { "" }
    )))
}

/// Whether `bytes` carries a valid signature by `key` itself, whatever its
/// own roles list.
pub fn signed_by(bytes: &[u8], key: &Key) -> Result<bool, Error> {
    let env = Signed::<Root>::parse(bytes)?;
    let keyid = pkg_tuf::keyid_for(key)?;
    let Ok(msg) = env.signing_bytes() else {
        return Ok(false);
    };
    let Ok(public) = key.check_ed25519() else {
        return Ok(false);
    };
    Ok(env.signatures.iter().any(|s| {
        s.keyid == keyid
            && pkg_sign::Signature::from_hex(&s.sig)
                .is_ok_and(|sig| pkg_sign::verify_bytes(&public, &msg, &sig).is_ok())
    }))
}

/// Enroll first, then revoke the rest: at threshold 1 the reverse is refused.
fn set_sole(root: &mut Root, role: RoleName, key: &Key) -> Result<(), Error> {
    pkg_tuf::enroll_key(root, role, key)?;
    let keep = pkg_tuf::keyid_for(key)?;
    let others: Vec<String> = root
        .role(role)?
        .keyids
        .iter()
        .filter(|k| **k != keep)
        .cloned()
        .collect();
    for other in others {
        pkg_tuf::revoke(root, role, &other)?;
    }
    Ok(())
}

pub fn root_keyids(root: &Root) -> Result<Vec<String>, Error> {
    Ok(root.role(RoleName::Root)?.keyids.clone())
}

/// `days` from `now`, as a TUF `expires`.
pub fn expires_after(now: SystemTime, days: u32) -> String {
    pkg_tuf::format_expires(now + Duration::from_secs(u64::from(days) * 86_400))
}

/// At most the first 16 bytes of a keyid, made printable: keyids in a root
/// file are only parsed, never checked to be hex.
pub fn short(keyid: &str) -> String {
    let mut end = keyid.len().min(16);
    while !keyid.is_char_boundary(end) {
        end -= 1;
    }
    printable(&keyid[..end])
}

/// `s` with every control char as `?`: a root file off the build host must
/// not drive the terminal that shows the change table before `yes`.
pub fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn role_line(root: &Root, role: RoleName) -> String {
    match root.role(role) {
        Ok(e) => e.keyids.iter().map(|k| short(k)).collect::<Vec<_>>().join(", "),
        Err(_) => "(missing)".into(),
    }
}

/// What `sign` shows before asking for `yes`.
pub fn describe_change(prev: &Root, next: &Root) -> String {
    let mut out = format!(
        "version   {} -> {}\nexpires   {} -> {}\n",
        prev.version,
        next.version,
        printable(&prev.expires),
        printable(&next.expires)
    );
    for role in ALL_ROLES {
        let (a, b) = (role_line(prev, role), role_line(next, role));
        let mark = if a == b { "" } else { "   CHANGED" };
        let _ = writeln!(out, "{:<9} {a} -> {b}{mark}", role.as_str());
    }
    out
}

/// Keyids whose signature over `env` verifies under a key `env` or `prev` lists.
fn valid_signers(env: &Signed<Root>, prev: Option<&Root>) -> BTreeSet<String> {
    let Ok(bytes) = env.signing_bytes() else {
        return BTreeSet::new();
    };
    env.signatures
        .iter()
        .filter(|s| {
            let key = env
                .signed
                .keys
                .get(&s.keyid)
                .or_else(|| prev.and_then(|p| p.keys.get(&s.keyid)));
            let (Some(key), Ok(sig)) = (key, pkg_sign::Signature::from_hex(&s.sig)) else {
                return false;
            };
            key.check_ed25519()
                .is_ok_and(|pk| pkg_sign::verify_bytes(&pk, &bytes, &sig).is_ok())
        })
        .map(|s| s.keyid.clone())
        .collect()
}

fn needs(signers: &BTreeSet<String>, wanted: &[String]) -> Option<String> {
    if wanted.iter().any(|k| signers.contains(k)) {
        return None;
    }
    Some(wanted.iter().map(|k| short(k)).collect::<Vec<_>>().join(" or "))
}

/// The state `sign` leaves a root in when its old root key co-signs elsewhere:
/// whole on its own, the next version, short only of the previous root key.
fn waiting_on_predecessor(
    bytes: &[u8],
    root: &Root,
    prev: &Root,
    signers: &BTreeSet<String>,
) -> Result<bool, Error> {
    Ok(pkg_tuf::verify_root(bytes, None).is_ok()
        && prev.version.checked_add(1) == Some(root.version)
        && needs(signers, &root_keyids(prev)?).is_some())
}

pub struct Report {
    pub text: String,
    pub verified: bool,
}

/// The verdict is `pkg_tuf::verify_root`, exactly what a client runs, and
/// an expired root fails it too: it would stop every client. The "needs"
/// lines only explain a failure.
pub fn report(bytes: &[u8], prev: Option<&Root>, now: SystemTime) -> Result<Report, Error> {
    let env = Signed::<Root>::parse(bytes)?;
    let root = &env.signed;
    let mut text = format!("root version {}, expires {}\n", root.version, printable(&root.expires));
    let expired = match pkg_tuf::parse_expires(&root.expires) {
        Ok(at) => match at.duration_since(now) {
            Ok(left) if !left.is_zero() => {
                let _ = writeln!(text, "  expires in {} days", left.as_secs() / 86_400);
                false
            }
            _ => true,
        },
        Err(_) => true,
    };
    for role in ALL_ROLES {
        let _ = writeln!(text, "  {:<9} {}", role.as_str(), role_line(root, role));
    }
    let signers = valid_signers(&env, prev);
    let listed: Vec<String> = env.signatures.iter().map(|s| short(&s.keyid)).collect();
    let _ = writeln!(text, "  signed by {}", if listed.is_empty() { "nobody".into() } else { listed.join(", ") });
    let verdict = pkg_tuf::verify_root(bytes, prev);
    if verdict.is_err() {
        if let Some(n) = needs(&signers, &root_keyids(root)?) {
            let _ = writeln!(text, "  needs a signature from its own root key {n}");
        }
        if let Some(p) = prev {
            if let Some(n) = needs(&signers, &root_keyids(p)?) {
                let _ = writeln!(text, "  needs a signature from version {}'s root key {n}", p.version);
            }
        }
    }
    let verified = match (&verdict, prev) {
        _ if expired => {
            let _ = writeln!(text, "EXPIRED: no client accepts it; check the clock and sign again");
            false
        }
        (Ok(_), Some(p)) => {
            let _ = writeln!(text, "VERIFIES as the successor of version {}", p.version);
            true
        }
        (Ok(_), None) => {
            let _ = writeln!(text, "VERIFIES on its own (no previous version given)");
            true
        }
        (Err(_), Some(p)) if waiting_on_predecessor(bytes, root, p, &signers)? => {
            let _ = writeln!(
                text,
                "SIGNED, WAITING: verifies on its own; it succeeds version {} once \
                 that version's root key signs it too",
                p.version
            );
            false
        }
        (Err(e), _) => {
            let _ = writeln!(text, "DOES NOT VERIFY: {}", printable(&e.to_string()));
            false
        }
    };
    Ok(Report { text, verified })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_sign::PrivateKey;
    use pkg_tuf::Signer;
    use std::time::UNIX_EPOCH;

    fn signer(b: u8) -> Signer {
        Signer::new(PrivateKey::from_bytes([b; 32])).unwrap()
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_790_000_000)
    }

    fn v1(online: &Signer) -> Root {
        let mut r = Root::new(1, "2099-01-01T00:00:00Z".into());
        for role in ALL_ROLES {
            pkg_tuf::enroll(&mut r, role, online).unwrap();
        }
        r
    }

    #[test]
    fn expiry_is_rfc3339_utc() {
        let t = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        assert_eq!(expires_after(t, 0), "2026-09-21T14:13:20Z");
        assert_eq!(expires_after(t, 730), "2028-09-20T14:13:20Z");
        assert_eq!(expires_after(UNIX_EPOCH, 0), "1970-01-01T00:00:00Z");
        assert_eq!(expires_after(UNIX_EPOCH + Duration::from_secs(951_782_400), 0), "2000-02-29T00:00:00Z");
        assert!(pkg_tuf::parse_expires(&expires_after(t, 730)).is_ok());
    }

    #[test]
    fn the_cutover_moves_root_and_clerk_and_needs_both_signatures() {
        let (old, root_key, clerk) = (signer(1), signer(2), signer(3));
        let prev = v1(&old);
        let next = next_root(
            &prev,
            &Change { clerk: Some(clerk.key()), root_key: Some(root_key.key()) },
            "2028-10-02T00:00:00Z".into(),
        )
        .unwrap();
        assert_eq!(next.version, 2);
        assert_eq!(root_keyids(&next).unwrap(), vec![root_key.keyid().to_string()]);
        for role in ONLINE_ROLES {
            assert_eq!(next.role(role).unwrap().keyids, vec![clerk.keyid().to_string()]);
        }
        assert!(!next.keys.contains_key(old.keyid()));

        let one = root_key.sign_role(next).unwrap();
        let r = report(&one.to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(!r.verified);
        assert!(r.text.contains(&format!("needs a signature from version 1's root key {}\n", short(old.keyid()))), "{}", r.text);
        assert!(!r.text.contains("its own root key"), "{}", r.text);
        assert!(r.text.contains("SIGNED, WAITING"), "{}", r.text);
        let both = old.cosign(one).unwrap();
        let r = report(&both.to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(r.verified, "{}", r.text);
    }

    #[test]
    fn a_clerk_rotation_verifies_with_the_root_signature_alone() {
        let (root_key, c1, c2) = (signer(2), signer(3), signer(4));
        let mut prev = Root::new(2, "2028-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut prev, RoleName::Root, &root_key).unwrap();
        for role in ONLINE_ROLES {
            pkg_tuf::enroll(&mut prev, role, &c1).unwrap();
        }
        let next = next_root(&prev, &Change { clerk: Some(c2.key()), root_key: None }, "x".into()).unwrap();
        let text = describe_change(&prev, &next);
        assert!(text.contains("version   2 -> 3"));
        assert!(text.contains("targets") && text.contains("CHANGED"));
        assert!(!text.lines().any(|l| l.starts_with("root") && l.contains("CHANGED")), "{text}");
        let mut next = next;
        next.expires = "2028-10-02T00:00:00Z".into();
        let signed = root_key.sign_role(next).unwrap();
        let r = report(&signed.to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(r.verified, "{}", r.text);
    }

    #[test]
    fn an_unsigned_or_self_unsigned_root_says_what_it_needs() {
        let (old, new) = (signer(1), signer(2));
        let prev = v1(&old);
        let next = next_root(&prev, &Change { clerk: None, root_key: Some(new.key()) }, "2030-01-01T00:00:00Z".into()).unwrap();
        let only_old = old.sign_role(next.clone()).unwrap();
        let r = report(&only_old.to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(!r.verified);
        assert!(r.text.contains(&format!("needs a signature from its own root key {}\n", short(new.keyid()))), "{}", r.text);
        assert!(!r.text.contains("version 1's root key"), "{}", r.text);
        let none = Signed { signed: next, signatures: vec![] };
        let r = report(&none.to_json_bytes().unwrap(), None, now()).unwrap();
        assert!(r.text.contains("signed by nobody"), "{}", r.text);
        assert!(!r.verified);
        let r = report(&none.to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(r.text.contains(&format!("needs a signature from version 1's root key {}\n", short(old.keyid()))), "{}", r.text);
        assert!(r.text.contains("DOES NOT VERIFY") && !r.text.contains("WAITING"), "{}", r.text);
        assert!(!r.verified);
    }

    #[test]
    fn a_skipped_version_does_not_verify() {
        let k = signer(5);
        let prev = v1(&k);
        let change = Change { clerk: Some(signer(6).key()), root_key: None };
        let mut next = next_root(&prev, &change, "2030-01-01T00:00:00Z".into()).unwrap();
        next.version = 3;
        let r = report(&k.sign_role(next).unwrap().to_json_bytes().unwrap(), Some(&prev), now()).unwrap();
        assert!(!r.verified);
        assert!(r.text.contains("DOES NOT VERIFY"));
    }

    /// S2 of the 2026-10-08 root-ceremony review.
    #[test]
    fn the_root_key_never_shares_a_role_with_the_clerk() {
        let (root_key, clerk) = (signer(2), signer(3));
        let mut prev = Root::new(2, "2028-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut prev, RoleName::Root, &root_key).unwrap();
        for role in ONLINE_ROLES {
            pkg_tuf::enroll(&mut prev, role, &clerk).unwrap();
        }
        for change in [
            Change { clerk: Some(root_key.key()), root_key: None },
            Change { clerk: None, root_key: Some(clerk.key()) },
        ] {
            let e = next_root(&prev, &change, "x".into()).unwrap_err().to_string();
            assert!(e.contains("the root and online keys stay apart"), "{e}");
        }
    }

    #[test]
    fn an_expired_root_does_not_verify() {
        let (root_key, clerk) = (signer(2), signer(3));
        let mut r = Root::new(2, "2026-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut r, RoleName::Root, &root_key).unwrap();
        for role in ONLINE_ROLES {
            pkg_tuf::enroll(&mut r, role, &clerk).unwrap();
        }
        let bytes = root_key.sign_role(r).unwrap().to_json_bytes().unwrap();
        let rep = report(&bytes, None, now()).unwrap();
        assert!(!rep.verified);
        assert!(rep.text.contains("EXPIRED"), "{}", rep.text);
        let rep = report(&bytes, None, UNIX_EPOCH + Duration::from_secs(1_767_225_600)).unwrap();
        assert!(!rep.verified);
        assert!(rep.text.contains("EXPIRED") && !rep.text.contains("expires in"), "{}", rep.text);
        let rep = report(&bytes, None, UNIX_EPOCH + Duration::from_secs(1_700_000_000)).unwrap();
        assert!(rep.verified, "{}", rep.text);
        assert!(rep.text.contains("expires in"), "{}", rep.text);
    }

    #[test]
    fn signed_by_checks_the_signature_not_the_keyid() {
        let (r, x) = (signer(2), signer(9));
        let prev = v1(&x);
        let env = x.sign_role(prev).unwrap();
        let bytes = env.to_json_bytes().unwrap();
        assert!(signed_by(&bytes, &x.key()).unwrap());
        assert!(!signed_by(&bytes, &r.key()).unwrap());
        let mut forged = env;
        forged.signatures.push(pkg_tuf::Sig { keyid: r.keyid().to_string(), sig: "00".repeat(64) });
        assert!(!signed_by(&forged.to_json_bytes().unwrap(), &r.key()).unwrap());
    }

    #[test]
    fn a_threshold_above_one_is_refused() {
        let k = signer(5);
        let mut prev = v1(&k);
        prev.roles.get_mut("targets").unwrap().threshold = 2;
        let e = next_root(&prev, &Change::default(), "x".into()).unwrap_err().to_string();
        assert!(e.contains("threshold 2"), "{e}");
    }

    #[test]
    fn a_maximal_version_is_refused() {
        let k = signer(5);
        let mut prev = v1(&k);
        prev.version = u64::MAX;
        assert!(next_root(&prev, &Change::default(), "x".into()).is_err());
    }

    #[test]
    fn a_forged_signature_does_not_count_as_a_signer() {
        let (old, new) = (signer(1), signer(2));
        let prev = v1(&old);
        let next = next_root(&prev, &Change { clerk: None, root_key: Some(new.key()) }, "2030-01-01T00:00:00Z".into()).unwrap();
        let mut env = new.sign_role(next).unwrap();
        env.signatures.push(pkg_tuf::Sig { keyid: old.keyid().to_string(), sig: "00".repeat(64) });
        let bytes = env.to_json_bytes().unwrap();
        assert_eq!(valid_signers(&env, Some(&prev)), BTreeSet::from([new.keyid().to_string()]));
        assert!(!report(&bytes, Some(&prev), now()).unwrap().verified);
    }

    /// What a build host could slip past the change table: each is refused,
    /// and what `sign` itself builds passes.
    #[test]
    fn a_cosign_accepts_only_what_sign_builds() {
        let (old, root_key, clerk, extra) = (signer(1), signer(2), signer(3), signer(4));
        let prev = v1(&old);
        let honest = |c: Change| next_root(&prev, &c, "2028-10-02T00:00:00Z".into()).unwrap();
        for c in [
            Change { clerk: Some(clerk.key()), root_key: Some(root_key.key()) },
            Change { clerk: Some(clerk.key()), root_key: None },
            Change { clerk: None, root_key: Some(root_key.key()) },
        ] {
            check_successor(&prev, &honest(c)).unwrap();
        }
        let cutover = || honest(Change { clerk: Some(clerk.key()), root_key: Some(root_key.key()) });
        type Tamper<'a> = Box<dyn Fn(&mut Root) + 'a>;
        let tamper: [(&str, Tamper); 11] = [
            ("the key list", Box::new(|r| {
                r.keys.insert(extra.keyid().to_string(), extra.key());
            })),
            ("role targets", Box::new(|r| r.roles.get_mut("targets").unwrap().threshold = 2)),
            ("role root", Box::new(|r| r.roles.get_mut("root").unwrap().threshold = 2)),
            ("role timestamp", Box::new(|r| r.roles.get_mut("timestamp").unwrap().threshold = 2)),
            ("_type root -> Root", Box::new(|r| r._type = "Root".into())),
            ("role mirror", Box::new(|r| {
                r.roles.insert("mirror".into(), r.roles["targets"].clone());
            })),
            ("spec_version 1.0.30 -> 1.0.31", Box::new(|r| r.spec_version = "1.0.31".into())),
            ("consistent_snapshot true -> false", Box::new(|r| r.consistent_snapshot = false)),
            ("version 2 -> 3", Box::new(|r| r.version = 3)),
            ("role snapshot", Box::new(|r| {
                pkg_tuf::enroll(r, RoleName::Snapshot, &extra).unwrap();
            })),
            ("sign makes one key the only key", Box::new(|r| {
                pkg_tuf::enroll(r, RoleName::Targets, &extra).unwrap();
            })),
        ];
        for (want, f) in tamper {
            let mut next = cutover();
            f(&mut next);
            let e = check_successor(&prev, &next).unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
        let mut next = honest(Change { clerk: Some(clerk.key()), root_key: None });
        pkg_tuf::enroll(&mut next, RoleName::Snapshot, &extra).unwrap();
        pkg_tuf::revoke(&mut next, RoleName::Snapshot, clerk.keyid()).unwrap();
        let e = check_successor(&prev, &next).unwrap_err().to_string();
        assert!(e.contains("role snapshot"), "{e}");
    }

    /// F2 of the 2026-10-27 review: a keyid with a multi-byte char across
    /// byte 16 panicked report() and check_successor() on a hostile file.
    #[test]
    fn a_non_ascii_keyid_is_a_verdict_not_a_panic() {
        let (old, clerk) = (signer(1), signer(3));
        let prev = v1(&old);
        let mut next = next_root(&prev, &Change { clerk: Some(clerk.key()), root_key: None }, "2099-01-01T00:00:00Z".into()).unwrap();
        let odd = format!("{}\u{e9}bbbbbbbbbb", "a".repeat(15));
        next.roles.get_mut("root").unwrap().keyids.push(odd.clone());
        let bytes = old.sign_role(next.clone()).unwrap().to_json_bytes().unwrap();
        let r = report(&bytes, Some(&prev), now()).unwrap();
        assert!(!r.verified, "{}", r.text);
        assert!(check_successor(&prev, &next).is_err());
        next.roles.get_mut("root").unwrap().keyids = vec![odd.clone()];
        let e = check_successor(&prev, &next).unwrap_err().to_string();
        assert!(e.contains(&"a".repeat(15)) && !e.contains('\u{e9}'), "{e}");
    }

    /// S1 of the 2026-11-01 review: control bytes in a hostile root reached
    /// the terminal, and a keyid cut off mid-char printed whole.
    #[test]
    fn a_hostile_root_prints_no_control_bytes() {
        let (old, clerk) = (signer(1), signer(3));
        let prev = v1(&old);
        let mut next = next_root(&prev, &Change { clerk: Some(clerk.key()), root_key: None }, "2099-01-01T00:00:00Z".into()).unwrap();
        let mut odd = next.clone();
        let esc = format!("\x1b[2J{}", "b".repeat(40));
        odd.roles.insert(esc.clone(), odd.roles["targets"].clone());
        odd.spec_version = esc.clone();
        let wide = format!("{}\u{e9}{}", "a".repeat(15), "c".repeat(40));
        next.roles.get_mut("root").unwrap().keyids.extend([esc.clone(), wide.clone()]);
        next.roles.insert(esc.clone(), next.roles["targets"].clone());
        next.expires = format!("2099-01-01T00:00:00Z{esc}");
        let mut env = old.sign_role(next.clone()).unwrap();
        let mut forged = env.signatures[0].clone();
        forged.keyid = esc.clone();
        env.signatures.push(forged);
        let bytes = env.to_json_bytes().unwrap();
        let text = report(&bytes, Some(&prev), now()).unwrap().text + &describe_change(&prev, &next);
        let e = check_successor(&prev, &odd).unwrap_err().to_string();
        for out in [&text, &e] {
            assert!(!out.contains('\x1b'), "{out}");
        }
        assert!(text.contains(", ?[2Jbbbbbbbbbbbb, aaaaaaaaaaaaaaa\n") && !text.contains('\u{e9}'), "{text}");
        assert!(e.contains("role ?[2Jbbb") && e.contains("-> ?[2Jbbb"), "{e}");
        assert_eq!(short(&wide), "a".repeat(15));
    }
}
