//! Detached-signature issuer extraction + GPG public-key lookup/cache.
//!
//! `sig_inspect` reads the issuer key id from a detached `.sig` (the
//! deterministic replacement for the agent's `gpg --list-packets`).
//! `key_lookup` resolves a fingerprint to an armored public key:
//! local cache first, then keys.openpgp.org, then keyserver.ubuntu.com.
//! Every source is packet-minimized (export-minimal); a minimized key is
//! persisted into the per-clone cache + append-only bootstrap list on
//! request.

use std::path::Path;

use serde::Serialize;

use crate::config::Config;
use crate::error::Error;
use crate::probe::Fetcher;

const OPENPGP_BY_FPR: &str = "https://keys.openpgp.org/vks/v1/by-fingerprint/";
const UBUNTU_LOOKUP: &str = "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_keyid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_fingerprint: Option<String>,
}

/// Either fetch the `.sig` from `sig_url` or use inline bytes.
pub enum SigInput {
    Url(String),
    Bytes(Vec<u8>),
}

/// Parse a detached signature and report its issuer key id /
/// fingerprint (uppercase hex).
pub fn sig_inspect(f: &dyn Fetcher, input: SigInput, cfg: &Config) -> Result<SigInfo, Error> {
    use pgp::composed::{Deserializable, StandaloneSignature};

    let bytes = match input {
        SigInput::Bytes(b) => b,
        SigInput::Url(url) => f
            .get_bytes(&url, cfg.max_sidecar_bytes)?
            .ok_or_else(|| Error::Http(format!("signature URL not found: {url}")))?,
    };

    let sig = match StandaloneSignature::from_armor_single(std::io::Cursor::new(&bytes)) {
        Ok((s, _)) => s,
        Err(_) => StandaloneSignature::from_bytes(std::io::Cursor::new(&bytes))
            .map_err(|e| Error::Pgp(format!("could not parse signature ({e})")))?,
    };

    let issuer_keyid = sig.signature.issuer().first().map(|k| format!("{k:X}"));
    let issuer_fingerprint = sig
        .signature
        .issuer_fingerprint()
        .first()
        .map(|fp| hex::encode(fp.as_bytes()).to_uppercase());

    Ok(SigInfo {
        issuer_keyid,
        issuer_fingerprint,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyResult {
    pub found: bool,
    /// "cache" | "keys.openpgp.org" | "keyserver.ubuntu.com" | "none"
    pub source: String,
    pub fingerprint: String,
    /// All sources are packet-minimized; false only if serializing the
    /// minimized form failed (such a key is never persisted).
    pub minimized: bool,
    pub persisted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub armored: Option<String>,
}

/// Where `key_lookup` reads/writes.
pub struct KeyStore<'a> {
    pub fetcher: &'a dyn Fetcher,
    pub cache_dir: &'a Path,
    pub bootstrap_list: &'a Path,
    pub cfg: &'a Config,
}

/// Normalize a user-supplied fingerprint: drop whitespace + a leading
/// `0x`, uppercase, require an even-length run of 16..=64 hex chars.
/// `None` => the caller returns a bad-request error.
pub fn normalize_fingerprint(raw: &str) -> Option<String> {
    let s: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(&s);
    let up = s.to_ascii_uppercase();
    let ok = (16..=64).contains(&up.len())
        && up.len() % 2 == 0
        && up.chars().all(|c| c.is_ascii_hexdigit());
    ok.then_some(up)
}

/// Resolve `fingerprint` (already normalized) to an armored public key.
pub fn key_lookup(
    store: &KeyStore<'_>,
    fingerprint: &str,
    package: Option<&str>,
    maintainer: Option<&str>,
    persist: bool,
) -> Result<KeyResult, Error> {
    if let Some(cache_path) = find_cached(store.cache_dir, fingerprint) {
        let armored = std::fs::read_to_string(&cache_path)?;
        let full = parse_and_match(&armored, fingerprint)
            .map(|(full, _, _)| full)
            .unwrap_or_else(|| fingerprint.to_string());
        return Ok(KeyResult {
            found: true,
            source: "cache".into(),
            fingerprint: full,
            minimized: true,
            persisted: false,
            armored: Some(armored),
        });
    }

    let sources: [(&str, String); 2] = [
        ("keys.openpgp.org", format!("{OPENPGP_BY_FPR}{fingerprint}")),
        (
            "keyserver.ubuntu.com",
            format!("{UBUNTU_LOOKUP}{fingerprint}"),
        ),
    ];

    for (source, url) in sources {
        let Some(body) = store.fetcher.get_text(&url, store.cfg.max_key_bytes)? else {
            continue;
        };
        // parse_and_match packet-minimizes (export-minimal) regardless of
        // source, so even keyserver.ubuntu.com's SKS-style dumps (hundreds
        // of third-party certs) come back as a clean primary + self-sigs.
        let Some((full, armored, minimized)) = parse_and_match(&body, fingerprint) else {
            continue;
        };
        let persisted = if persist && minimized {
            persist_key(store, &full, &armored, package, maintainer)?;
            true
        } else {
            false
        };
        return Ok(KeyResult {
            found: true,
            source: source.into(),
            fingerprint: full,
            minimized,
            persisted,
            armored: Some(armored),
        });
    }

    Ok(KeyResult {
        found: false,
        source: "none".into(),
        fingerprint: fingerprint.to_string(),
        minimized: false,
        persisted: false,
        armored: None,
    })
}

/// A cached `<FPR>.asc` for `fingerprint`: the exact name, else (for a
/// short key id) a cached full fingerprint ending in it.
fn find_cached(cache_dir: &Path, fingerprint: &str) -> Option<std::path::PathBuf> {
    let exact = cache_dir.join(format!("{fingerprint}.asc"));
    if exact.is_file() {
        return Some(exact);
    }
    std::fs::read_dir(cache_dir).ok()?.flatten().map(|e| e.path()).find(|p| {
        p.extension().is_some_and(|x| x == "asc")
            && p.is_file()
            && p.file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(fingerprint))
                .is_some_and(|head| !head.is_empty())
    })
}

/// Parse an armored key block, return the matching key's full uppercase
/// fingerprint, its minimized re-armored form, and whether minimization
/// succeeded. Matches when the requested fingerprint equals or is a
/// suffix of a key's full fingerprint (so a 16-hex key id works).
fn parse_and_match(body: &str, fingerprint: &str) -> Option<(String, String, bool)> {
    use pgp::composed::{ArmorOptions, Deserializable, SignedPublicKey};
    use pgp::types::PublicKeyTrait;

    let parsed = SignedPublicKey::from_armor_many(std::io::Cursor::new(body.as_bytes())).ok()?;
    for key in parsed.0.flatten() {
        let full = hex::encode(key.primary_key.fingerprint().as_bytes()).to_uppercase();
        if full == fingerprint || full.ends_with(fingerprint) {
            if let Ok(s) = minimize_key(key.clone()).to_armored_string(ArmorOptions::default()) {
                return Some((full, s, true));
            }
            return key
                .to_armored_string(ArmorOptions::default())
                .ok()
                .map(|s| (full, s, false));
        }
    }
    None
}

/// Drop third-party certifications (gpg `export-minimal` semantics):
/// keep only self-signatures on each user id / attribute / subkey. The
/// key's own revocation + direct self-signatures are kept untouched
/// (self-issued by construction). If filtering a component would leave
/// it with zero signatures (a malformed or issuer-subpacket-less key),
/// its originals are kept rather than emit an uncertified component.
fn minimize_key(mut key: pgp::composed::SignedPublicKey) -> pgp::composed::SignedPublicKey {
    use pgp::types::PublicKeyTrait;

    let kid = hex::encode(key.primary_key.key_id().as_ref()).to_uppercase();
    let fpr = hex::encode(key.primary_key.fingerprint().as_bytes()).to_uppercase();
    let retain_self = |sigs: &mut Vec<pgp::packet::Signature>| {
        let kept: Vec<pgp::packet::Signature> = sigs
            .iter()
            .filter(|s| sig_is_from(s, &kid, &fpr))
            .cloned()
            .collect();
        if !kept.is_empty() {
            *sigs = kept;
        }
    };
    for user in &mut key.details.users {
        retain_self(&mut user.signatures);
    }
    for ua in &mut key.details.user_attributes {
        retain_self(&mut ua.signatures);
    }
    for sub in &mut key.public_subkeys {
        retain_self(&mut sub.signatures);
    }
    key
}

/// True if `s` was issued by the key id / fingerprint `kid_up` /
/// `fpr_up` (both uppercase hex) -- i.e. it is a self-signature.
fn sig_is_from(s: &pgp::packet::Signature, kid_up: &str, fpr_up: &str) -> bool {
    s.issuer()
        .iter()
        .any(|k| hex::encode(k.as_ref()).to_uppercase() == kid_up)
        || s.issuer_fingerprint()
            .iter()
            .any(|f| hex::encode(f.as_bytes()).to_uppercase() == fpr_up)
}

fn persist_key(
    store: &KeyStore<'_>,
    fingerprint: &str,
    armored: &str,
    package: Option<&str>,
    maintainer: Option<&str>,
) -> Result<(), Error> {
    if !store.cache_dir.exists() {
        std::fs::create_dir_all(store.cache_dir)?;
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dest = store.cache_dir.join(format!("{fingerprint}.asc"));
    let tmp = store
        .cache_dir
        .join(format!("{fingerprint}.asc.{}.{seq}.tmp", std::process::id()));
    std::fs::write(&tmp, armored)?;
    std::fs::rename(&tmp, &dest)?;

    append_bootstrap(store.bootstrap_list, fingerprint, package, maintainer)?;
    Ok(())
}

/// Append one `<FPR>  # <package>: <maintainer>` line if the
/// fingerprint isn't already listed. Append-only; never rewrites.
fn append_bootstrap(
    list: &Path,
    fingerprint: &str,
    package: Option<&str>,
    maintainer: Option<&str>,
) -> Result<(), Error> {
    static BOOTSTRAP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = BOOTSTRAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(existing) = std::fs::read_to_string(list) {
        let listed = existing.lines().any(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|tok| tok.eq_ignore_ascii_case(fingerprint))
        });
        if listed {
            return Ok(());
        }
    }
    use std::io::Write;
    let line = format!(
        "{fingerprint}  # {}: {}\n",
        package.unwrap_or("unknown"),
        maintainer.unwrap_or("unknown"),
    );
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(list)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeFetcher, make_test_key, sign_detached};

    fn cfg() -> Config {
        Config::default()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        #[test]
        fn key_and_sig_parsers_never_panic(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
            raw in "(?s).{0,80}",
        ) {
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse_and_match(&text, "AAAAAAAAAAAAAAAA");
            let armored = format!(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{text}\n-----END PGP PUBLIC KEY BLOCK-----\n"
            );
            let _ = parse_and_match(&armored, "AAAAAAAAAAAAAAAA");
            let _ = sig_inspect(&FakeFetcher::new(), SigInput::Bytes(bytes), &cfg());
            if let Some(n) = normalize_fingerprint(&raw) {
                proptest::prop_assert!((16..=64).contains(&n.len()) && n.len() % 2 == 0);
                proptest::prop_assert!(n.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F')));
            }
        }
    }

    #[test]
    fn normalize_strips_prefix_spaces_and_uppercases() {
        assert_eq!(
            normalize_fingerprint("0x ab cd ef 01 23 45 67 89").as_deref(),
            Some("ABCDEF0123456789")
        );
        assert_eq!(
            normalize_fingerprint("DEADBEEFCAFEBABE").as_deref(),
            Some("DEADBEEFCAFEBABE")
        );
    }

    #[test]
    fn normalize_rejects_nonhex_and_short() {
        assert!(normalize_fingerprint("xyz").is_none());
        assert!(normalize_fingerprint("ABCD").is_none()); // too short
        assert!(normalize_fingerprint("ABCDE").is_none()); // odd length
    }

    #[test]
    fn sig_inspect_reports_issuer_keyid() {
        let (sk, _pub, fpr) = make_test_key();
        let sig = sign_detached(&sk, b"some tarball bytes");
        let f = FakeFetcher::new();
        let info = sig_inspect(&f, SigInput::Bytes(sig.into_bytes()), &cfg()).unwrap();
        let keyid = info.issuer_keyid.expect("issuer keyid present");
        // v4 key id is the low 8 bytes (16 hex) of the fingerprint.
        assert!(
            fpr.ends_with(&keyid),
            "fpr {fpr} should end with keyid {keyid}"
        );
    }

    #[test]
    fn sig_inspect_fetches_url_when_given() {
        let (sk, _pub, _fpr) = make_test_key();
        let sig = sign_detached(&sk, b"data");
        let f = FakeFetcher::new().with_text("https://h/f.tar.xz.sig", &sig);
        let info = sig_inspect(&f, SigInput::Url("https://h/f.tar.xz.sig".into()), &cfg()).unwrap();
        assert!(info.issuer_keyid.is_some());
    }

    #[test]
    fn sig_inspect_missing_url_errors() {
        let f = FakeFetcher::new();
        let err = sig_inspect(&f, SigInput::Url("https://h/none.sig".into()), &cfg()).unwrap_err();
        assert!(matches!(err, Error::Http(_)));
    }

    #[test]
    fn sig_inspect_rejects_garbage_without_panicking() {
        let (sk, _pub, _fpr) = make_test_key();
        let sig = sign_detached(&sk, b"x");
        let truncated = sig[..sig.len() / 2].to_string();
        let mut noise = vec![0u8; 512];
        for (i, b) in noise.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(151).wrapping_add(7);
        }
        let html = b"<html>nope</html>".to_vec();
        for bytes in [Vec::new(), truncated.into_bytes(), noise, html] {
            let e = sig_inspect(&FakeFetcher::new(), SigInput::Bytes(bytes), &cfg()).unwrap_err();
            assert!(matches!(e, Error::Pgp(_)), "{e:?}");
        }
    }

    #[test]
    fn sig_inspect_reports_an_issuer_fingerprint_without_a_key_id() {
        use pgp::composed::{ArmorOptions, StandaloneSignature};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;

        let (sk, _pub, fpr) = make_test_key();
        let mut sc =
            SignatureConfig::v4(SignatureType::Binary, sk.algorithm(), HashAlgorithm::SHA2_256);
        sc.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                std::time::SystemTime::now().into(),
            )),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sk.fingerprint())),
        ];
        let sig = sc.sign(&sk, String::new, std::io::Cursor::new(b"x")).unwrap();
        let armored = StandaloneSignature::new(sig)
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let input = SigInput::Bytes(armored.into_bytes());
        let info = sig_inspect(&FakeFetcher::new(), input, &cfg()).unwrap();
        assert_eq!(info.issuer_keyid, None);
        assert_eq!(info.issuer_fingerprint.as_deref(), Some(fpr.as_str()));
    }

    fn store_over<'a>(f: &'a FakeFetcher, dir: &'a Path, cfg: &'a Config) -> KeyStore<'a> {
        KeyStore {
            fetcher: f,
            cache_dir: dir,
            bootstrap_list: dir,
            cfg,
        }
    }

    #[test]
    fn key_lookup_non_armor_body_is_a_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let fpr = "C".repeat(40);
        let f = FakeFetcher::new()
            .with_text(&format!("{OPENPGP_BY_FPR}{fpr}"), "<html><body>slow down</body></html>")
            .with_text(&format!("{UBUNTU_LOOKUP}{fpr}"), "No results found");
        let c = cfg();
        let r = key_lookup(&store_over(&f, tmp.path(), &c), &fpr, None, None, true).unwrap();
        assert!(!r.found);
        assert!(!r.persisted);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn key_lookup_oversize_body_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let f = FakeFetcher::new().with_text(&format!("{OPENPGP_BY_FPR}{fpr}"), &pubkey);
        let c = Config {
            max_key_bytes: 16,
            ..cfg()
        };
        let e = key_lookup(&store_over(&f, tmp.path(), &c), &fpr, None, None, false).unwrap_err();
        assert!(matches!(e, Error::Oversize { limit: 16, .. }), "{e:?}");
    }

    #[test]
    fn key_lookup_picks_the_matching_key_from_a_multi_key_body() {
        let tmp = tempfile::tempdir().unwrap();
        let (_ska, pub_a, fpr_a) = make_test_key();
        let (_skb, pub_b, fpr_b) = make_test_key();
        let keys: Vec<_> = [&pub_a, &pub_b]
            .iter()
            .map(|a| {
                use pgp::composed::{Deserializable, SignedPublicKey};
                SignedPublicKey::from_string(a).unwrap().0
            })
            .collect();
        let mut out = Vec::new();
        let block = pgp::armor::BlockType::PublicKey;
        pgp::armor::write(&keys.as_slice(), block, &mut out, None, true).unwrap();
        let body = String::from_utf8(out).unwrap();
        let f = FakeFetcher::new().with_text(&format!("{OPENPGP_BY_FPR}{fpr_b}"), &body);
        let c = cfg();
        let r = key_lookup(&store_over(&f, tmp.path(), &c), &fpr_b, None, None, false).unwrap();
        assert!(r.found);
        assert_eq!(r.fingerprint, fpr_b);
        let (got, _, _) = parse_and_match(r.armored.as_deref().unwrap(), &fpr_b).unwrap();
        assert_eq!(got, fpr_b);
        assert!(parse_and_match(r.armored.as_deref().unwrap(), &fpr_a).is_none());
    }

    #[test]
    fn key_lookup_cache_hit() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join(format!("{fpr}.asc")), &pubkey).unwrap();
        let store = KeyStore {
            fetcher: &FakeFetcher::new(),
            cache_dir: &cache,
            bootstrap_list: &tmp.path().join("boot.list"),
            cfg: &cfg(),
        };
        let r = key_lookup(&store, &fpr, None, None, false).unwrap();
        assert!(r.found);
        assert_eq!(r.source, "cache");
        assert!(r.armored.is_some());
    }

    #[test]
    fn find_cached_takes_only_an_asc_file_whose_stem_extends_the_id() {
        let fpr = "0123456789ABCDEF".repeat(2) + "01234567";
        let kid = &fpr[fpr.len() - 16..];
        let lone = |name: &str, dir: bool| {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join(name);
            if dir {
                std::fs::create_dir(&p).unwrap();
            } else {
                std::fs::write(&p, "k").unwrap();
            }
            let got = find_cached(tmp.path(), kid);
            (tmp, p, got)
        };
        let (_t, p, got) = lone(&format!("{fpr}.asc"), false);
        assert_eq!(got, Some(p));
        for (name, dir) in [
            (format!("{}.asc", "F".repeat(40)), false),
            (format!("{fpr}.txt"), false),
            (fpr.clone(), false),
            (format!("{fpr}.asc"), true),
        ] {
            let (_t, _p, got) = lone(&name, dir);
            assert_eq!(got, None, "{name} dir={dir}");
        }
    }

    #[test]
    fn sig_is_from_accepts_either_issuer_subpacket_alone() {
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        use pgp::types::PublicKeyTrait;

        let (sk, _pub, fpr) = make_test_key();
        let kid = fpr[fpr.len() - 16..].to_string();
        let sign_with = |issuer: SubpacketData| {
            let mut sc =
                SignatureConfig::v4(SignatureType::Binary, sk.algorithm(), HashAlgorithm::SHA2_256);
            sc.hashed_subpackets = vec![
                Subpacket::regular(SubpacketData::SignatureCreationTime(
                    std::time::SystemTime::now().into(),
                )),
                Subpacket::regular(issuer),
            ];
            sc.sign(&sk, String::new, std::io::Cursor::new(b"x")).unwrap()
        };
        let by_kid = sign_with(SubpacketData::Issuer(sk.key_id()));
        let by_fpr = sign_with(SubpacketData::IssuerFingerprint(sk.fingerprint()));
        let other_kid = "0".repeat(16);
        let other_fpr = "0".repeat(40);
        assert!(sig_is_from(&by_kid, &kid, &other_fpr));
        assert!(sig_is_from(&by_fpr, &other_kid, &fpr));
        assert!(!sig_is_from(&by_kid, &other_kid, &fpr));
        assert!(!sig_is_from(&by_fpr, &kid, &other_fpr));
    }

    #[test]
    fn key_lookup_matches_a_16_hex_key_id_suffix() {
        // Looking up by the short key id (a suffix of the full fingerprint)
        // must match via ends_with. parse_and_match's `== || ends_with`
        // turning into `&&` would demand a full-fingerprint equality and
        // miss the key.
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let short = &fpr[fpr.len() - 16..];
        let url = format!("{OPENPGP_BY_FPR}{short}");
        let f = FakeFetcher::new().with_text(&url, &pubkey);
        let store = KeyStore {
            fetcher: &f,
            cache_dir: &tmp.path().join("cache"),
            bootstrap_list: &tmp.path().join("boot.list"),
            cfg: &cfg(),
        };
        let r = key_lookup(&store, short, None, None, false).unwrap();
        assert!(r.found, "16-hex key id must match the full fingerprint by suffix");
        assert!(r.armored.is_some());
    }

    #[test]
    fn key_lookup_by_key_id_returns_and_persists_the_full_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let short = &fpr[fpr.len() - 16..];
        let cache = tmp.path().join("cache");
        let boot = tmp.path().join("boot.list");
        let f = FakeFetcher::new().with_text(&format!("{OPENPGP_BY_FPR}{short}"), &pubkey);
        let store = KeyStore {
            fetcher: &f,
            cache_dir: &cache,
            bootstrap_list: &boot,
            cfg: &cfg(),
        };
        let r = key_lookup(&store, short, Some("tar"), None, true).unwrap();
        assert_eq!(r.fingerprint, fpr);
        assert!(cache.join(format!("{fpr}.asc")).is_file());
        assert!(!cache.join(format!("{short}.asc")).exists());
        let listed = std::fs::read_to_string(&boot).unwrap();
        assert!(listed.starts_with(&format!("{fpr}  #")), "{listed}");

        let again = key_lookup(&store, &fpr, Some("tar"), None, true).unwrap();
        assert_eq!(again.source, "cache");
        assert_eq!(again.fingerprint, fpr);
        let by_id = key_lookup(&store, short, Some("tar"), None, true).unwrap();
        assert_eq!(by_id.source, "cache");
        assert_eq!(by_id.fingerprint, fpr);
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
        assert_eq!(std::fs::read_to_string(&boot).unwrap().lines().count(), 1);
    }

    #[test]
    fn key_lookup_openpgp_then_persists() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let url = format!("{OPENPGP_BY_FPR}{fpr}");
        let cache = tmp.path().join("cache");
        let boot = tmp.path().join("boot.list");
        let f = FakeFetcher::new().with_text(&url, &pubkey);
        let store = KeyStore {
            fetcher: &f,
            cache_dir: &cache,
            bootstrap_list: &boot,
            cfg: &cfg(),
        };
        let r = key_lookup(&store, &fpr, Some("tar"), Some("Some Maintainer"), true).unwrap();
        assert!(r.found);
        assert_eq!(r.source, "keys.openpgp.org");
        assert!(r.minimized);
        assert!(r.persisted);
        assert!(cache.join(format!("{fpr}.asc")).is_file());
        let listed = std::fs::read_to_string(&boot).unwrap();
        assert!(listed.contains(&fpr));
        assert!(listed.contains("tar"));
    }

    #[test]
    fn key_lookup_ubuntu_fallback_is_minimized() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let url = format!("{UBUNTU_LOOKUP}{fpr}");
        let f = FakeFetcher::new().with_text(&url, &pubkey);
        let store = KeyStore {
            fetcher: &f,
            cache_dir: &tmp.path().join("cache"),
            bootstrap_list: &tmp.path().join("boot.list"),
            cfg: &cfg(),
        };
        let r = key_lookup(&store, &fpr, None, None, false).unwrap();
        assert_eq!(r.source, "keyserver.ubuntu.com");
        // Packet-minimized now regardless of source.
        assert!(r.minimized);
        assert!(!r.persisted);
    }

    #[test]
    fn minimize_strips_third_party_certifications() {
        use pgp::composed::{Deserializable, SignedPublicKey};

        let parse = |s: &str| {
            SignedPublicKey::from_armor_many(std::io::Cursor::new(s.as_bytes()))
                .unwrap()
                .0
                .flatten()
                .next()
                .unwrap()
        };
        let (_ska, pub_a, fpr_a) = make_test_key();
        let (_skb, pub_b, fpr_b) = make_test_key();
        let mut key_a = parse(&pub_a);
        let key_b = parse(&pub_b);

        // Graft one of B's self-signatures onto A's user id as a
        // stand-in third-party certification (issuer = B, not A).
        let foreign = key_b.details.users[0].signatures[0].clone();
        key_a.details.users[0].signatures.push(foreign);
        let before = key_a.details.users[0].signatures.len();

        let min = minimize_key(key_a);
        let kept = &min.details.users[0].signatures;
        assert!(kept.len() < before, "foreign cert should be dropped");

        let kid_a = &fpr_a[fpr_a.len() - 16..];
        let kid_b = &fpr_b[fpr_b.len() - 16..];
        let has_issuer = |kid: &str| {
            kept.iter().any(|s| {
                s.issuer()
                    .iter()
                    .any(|k| hex::encode(k.as_ref()).to_uppercase().ends_with(kid))
            })
        };
        assert!(has_issuer(kid_a), "A's own self-sig must be retained");
        assert!(!has_issuer(kid_b), "B's third-party cert must be gone");
    }

    #[test]
    fn key_lookup_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let store = KeyStore {
            fetcher: &FakeFetcher::new(),
            cache_dir: &tmp.path().join("cache"),
            bootstrap_list: &tmp.path().join("boot.list"),
            cfg: &cfg(),
        };
        let r = key_lookup(&store, &"A".repeat(40), None, None, false).unwrap();
        assert!(!r.found);
        assert_eq!(r.source, "none");
        assert!(r.armored.is_none());
    }

    #[test]
    fn append_bootstrap_is_idempotent_on_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let list = tmp.path().join("boot.list");
        append_bootstrap(&list, "FPR1", Some("a"), None).unwrap();
        append_bootstrap(&list, "FPR1", Some("a"), None).unwrap();
        let body = std::fs::read_to_string(&list).unwrap();
        assert_eq!(body.matches("FPR1").count(), 1);
    }

    #[test]
    fn append_bootstrap_dedupes_on_the_leading_token_only() {
        let tmp = tempfile::tempdir().unwrap();
        let list = tmp.path().join("boot.list");
        let fpr = "AB".repeat(20);
        let id = &fpr[24..];
        std::fs::write(&list, format!("# retired {fpr}\n{fpr}  # a: b\n")).unwrap();
        append_bootstrap(&list, id, Some("a"), None).unwrap();
        append_bootstrap(&list, &fpr.to_lowercase(), Some("a"), None).unwrap();
        let body = std::fs::read_to_string(&list).unwrap();
        assert_eq!(body.lines().count(), 3, "{body}");
        assert!(body.lines().last().unwrap().starts_with(id));

        let list2 = tmp.path().join("boot2.list");
        std::fs::write(&list2, format!("# retired {fpr}\n")).unwrap();
        append_bootstrap(&list2, &fpr, None, None).unwrap();
        assert_eq!(std::fs::read_to_string(&list2).unwrap().lines().count(), 2);
    }

    #[test]
    fn concurrent_persists_leave_one_file_and_one_bootstrap_line() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, fpr) = make_test_key();
        let cache = tmp.path().join("cache");
        let boot = tmp.path().join("boot.list");
        let f = FakeFetcher::new().with_text(&format!("{OPENPGP_BY_FPR}{fpr}"), &pubkey);
        let armored = parse_and_match(&pubkey, &fpr).unwrap().1;
        std::thread::scope(|sc| {
            for _ in 0..8 {
                sc.spawn(|| {
                    let store = KeyStore {
                        fetcher: &f,
                        cache_dir: &cache,
                        bootstrap_list: &boot,
                        cfg: &cfg(),
                    };
                    persist_key(&store, &fpr, &armored, Some("p"), None).unwrap();
                });
            }
        });
        let names: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(format!("{fpr}.asc"))]);
        assert_eq!(std::fs::read_to_string(cache.join(format!("{fpr}.asc"))).unwrap(), armored);
        assert_eq!(std::fs::read_to_string(&boot).unwrap().lines().count(), 1);
    }

    #[test]
    fn key_lookup_wrong_fingerprint_in_body_is_a_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let (_sk, pubkey, _fpr) = make_test_key();
        // Ask for a fingerprint the served key does not carry.
        let asked = "F".repeat(40);
        let url = format!("{OPENPGP_BY_FPR}{asked}");
        let f = FakeFetcher::new().with_text(&url, &pubkey);
        let store = KeyStore {
            fetcher: &f,
            cache_dir: &tmp.path().join("cache"),
            bootstrap_list: &tmp.path().join("boot.list"),
            cfg: &cfg(),
        };
        let r = key_lookup(&store, &asked, None, None, false).unwrap();
        assert!(!r.found);
    }
}
