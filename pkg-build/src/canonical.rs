use sha2::{Digest, Sha256};

pub const SOURCE_DATE_EPOCH: &str = "SOURCE_DATE_EPOCH";

pub fn canonical_base_env() -> Vec<(String, String)> {
    vec![
        // LANG is the lowest-priority locale var; a recipe or upstream
        // Makefile that sets LC_COLLATE / LC_ALL silently overrides it
        // and sort order drifts. Pin LC_ALL (which beats everything) to
        // C.UTF-8: C collation, UTF-8 charset -- avoids the ASCII-charset
        // corruption that plain LC_ALL=C inflicts on UTF-8 output.
        ("LC_ALL".into(), "C.UTF-8".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("TZ".into(), "UTC".into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
        // Static-archive determinism. Fedora's binutils ships with
        // --enable-deterministic-archives, so `ar` zeroes member
        // mtime/uid/gid/mode by default -- the `D` modifier is
        // redundant for the `ar` side. `ranlib` is the part that
        // still stamps the symbol-table member's mtime to wall-clock
        // unless `-D` is passed, so force that one. We deliberately do
        // NOT export ARFLAGS/AR_FLAGS: ncurses' CF_AR_FLAGS configure
        // probe ("checking for options to update archives") rejects a
        // pre-set ARFLAGS and bakes its `unknown` sentinel into the
        // archive rule (`ar Dcr unknown <lib> ...`), which breaks the
        // build. Determinism for `ar` rides the binutils default; the
        // repro gate catches any package where that does not hold.
        ("RANLIB".into(), "ranlib -D".into()),
    ]
}

/// Env keys the runner owns. `plan.env` is rejected at validation time
/// if it tries to set any of these. LANG / TZ / PATH and RANLIB are the
/// canonical base env; DESTDIR is injected by `run` for the Install
/// phase. ARFLAGS / AR_FLAGS are intentionally NOT reserved -- the
/// runner no longer sets them (see `canonical_base_env`), so a recipe
/// is free to set them if a package genuinely needs custom archive
/// flags.
pub fn is_reserved_env_key(key: &str) -> bool {
    matches!(
        key,
        "LC_ALL" | "LANG" | "TZ" | "PATH" | "DESTDIR" | "RANLIB"
    )
}

pub fn merge_env(
    base: &[(String, String)],
    overlay: &[(String, String)],
) -> Vec<(String, String)> {
    use std::collections::BTreeSet;
    let overlay_keys: BTreeSet<&str> = overlay.iter().map(|(k, _)| k.as_str()).collect();
    let mut out: Vec<(String, String)> = base
        .iter()
        .filter(|(k, _)| !overlay_keys.contains(k.as_str()))
        .cloned()
        .collect();
    out.extend(overlay.iter().cloned());
    out
}

pub fn env_hash(env: &[(String, String)]) -> [u8; 32] {
    let mut sorted: Vec<&(String, String)> = env.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (k, v) in sorted {
        hasher.update(k.as_bytes());
        hasher.update(b"\0");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_base_env_pins_locale_tz_path() {
        let e = canonical_base_env();
        assert_eq!(e[0], ("LC_ALL".into(), "C.UTF-8".into()));
        assert_eq!(e[1], ("LANG".into(), "C.UTF-8".into()));
        assert_eq!(e[2], ("TZ".into(), "UTC".into()));
        assert_eq!(e[3], ("PATH".into(), "/usr/bin:/bin".into()));
    }

    #[test]
    fn lc_all_overrides_and_is_reserved() {
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("LC_ALL"), Some(&"C.UTF-8"));
        assert!(is_reserved_env_key("LC_ALL"));
    }

    #[test]
    fn canonical_base_env_forces_ranlib_determinism_not_arflags() {
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("RANLIB"), Some(&"ranlib -D"));
        // ARFLAGS/AR_FLAGS are not exported: they trip ncurses'
        // CF_AR_FLAGS probe. `ar` determinism rides the binutils default.
        assert_eq!(by_key.get("ARFLAGS"), None);
        assert_eq!(by_key.get("AR_FLAGS"), None);
    }

    #[test]
    fn is_reserved_env_key_covers_ranlib_not_arflags() {
        assert!(is_reserved_env_key("RANLIB"));
        assert!(!is_reserved_env_key("ARFLAGS"));
        assert!(!is_reserved_env_key("AR_FLAGS"));
    }

    #[test]
    fn merge_env_overlay_wins_for_shared_keys() {
        let base = vec![("A".into(), "1".into()), ("B".into(), "2".into())];
        let overlay = vec![("B".into(), "9".into()), ("C".into(), "3".into())];
        let m = merge_env(&base, &overlay);
        assert_eq!(
            m,
            vec![
                ("A".into(), "1".into()),
                ("B".into(), "9".into()),
                ("C".into(), "3".into()),
            ]
        );
    }

    #[test]
    fn merge_env_preserves_base_order_then_appends_overlay() {
        let base = vec![
            ("Z".into(), "1".into()),
            ("Y".into(), "2".into()),
            ("X".into(), "3".into()),
        ];
        let overlay = vec![("A".into(), "0".into())];
        let m = merge_env(&base, &overlay);
        let keys: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, vec!["Z", "Y", "X", "A"]);
    }

    #[test]
    fn merge_env_empty_overlay_is_clone_of_base() {
        let base = vec![("A".into(), "1".into())];
        assert_eq!(merge_env(&base, &[]), base);
    }

    #[test]
    fn env_hash_is_deterministic() {
        let e = vec![("A".into(), "1".into()), ("B".into(), "2".into())];
        assert_eq!(env_hash(&e), env_hash(&e));
    }

    #[test]
    fn env_hash_is_order_independent() {
        let a = vec![("A".into(), "1".into()), ("B".into(), "2".into())];
        let b = vec![("B".into(), "2".into()), ("A".into(), "1".into())];
        assert_eq!(env_hash(&a), env_hash(&b));
    }

    #[test]
    fn env_hash_changes_with_value() {
        let a = vec![("A".into(), "1".into())];
        let b = vec![("A".into(), "2".into())];
        assert_ne!(env_hash(&a), env_hash(&b));
    }

    #[test]
    fn env_hash_changes_with_key() {
        let a = vec![("A".into(), "1".into())];
        let b = vec![("B".into(), "1".into())];
        assert_ne!(env_hash(&a), env_hash(&b));
    }

    #[test]
    fn env_hash_is_not_substring_collidable() {
        let a = vec![("AB".into(), "CD".into())];
        let b = vec![("A".into(), "BCD".into())];
        assert_ne!(env_hash(&a), env_hash(&b));
    }
}
