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
        // cmake (and meson's Path.home()) fail outright when HOME is
        // unset or nonexistent. Point it at the post-pivot work root:
        // already canonical across hosts (no repro surface if the path
        // leaks into artifacts), never /root (whose ownership is a
        // composition-layer concern), and outside the install root so
        // dotfiles a tool drops there stay job-local and discarded.
        ("HOME".into(), "/build".into()),
        // Pin PWD to the post-pivot work root. Without it, a tool that
        // resolves its cwd via `pwd` (perl's Cwd::cwd, which autoreconf
        // calls) takes the physical path: glibc getcwd can't resolve
        // /build through the pivot, so coreutils pwd falls back to
        // walking up via `..` -- which landlock denies (fs_allow grants
        // the source tree, not its parent). pwd returns empty, and
        // autoreconf's cwd-restore does chdir("") and aborts. With PWD
        // set and valid, `pwd -L` short-circuits to it (stat PWD == stat
        // ".", both granted) and never touches `..`. Canonical across
        // hosts (no repro surface) and matches the pivot root, so a
        // stat-mismatch can't silently disable the short-circuit.
        ("PWD".into(), "/build".into()),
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
        // NOTE: do NOT set XZ_DEFAULTS=--no-landlock here. xz reads
        // XZ_DEFAULTS as prepended CLI args, and `--no-landlock` is a
        // Fedora-patch flag the native from-source xz does not recognize,
        // so it makes every xz / tar -J invocation in the sandbox die with
        // "unrecognized option". It was a workaround for xz 5.4+ crashing
        // when it self-sandboxes via landlock_restrict_self() inside our
        // already-landlocked sandbox; that is now handled properly by
        // allowing the landlock_* syscalls in the Build seccomp profile
        // (pkg-sandbox seccomp_apply.rs), where a nested ruleset can only
        // narrow access, never escape. The env knob is obsolete and, on a
        // native xz, fatal.
    ]
}

/// Env keys the runner owns. `plan.env` is rejected at validation time
/// if it tries to set any of these. LANG / TZ / PATH / HOME / PWD and
/// RANLIB are the canonical base env; DESTDIR is injected by `run` for
/// the Install phase. ARFLAGS / AR_FLAGS are intentionally NOT reserved -- the
/// runner no longer sets them (see `canonical_base_env`), so a recipe
/// is free to set them if a package genuinely needs custom archive
/// flags.
pub fn is_reserved_env_key(key: &str) -> bool {
    matches!(
        key,
        "LC_ALL" | "LANG" | "TZ" | "PATH" | "HOME" | "PWD" | "DESTDIR" | "RANLIB"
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

/// Canonical build-host domain suffix. Fixed (not runtime-configurable):
/// every builder on every host must stamp the identical nodename or the
/// hostname itself becomes a reproducibility hole.
pub const CANONICAL_BUILD_DOMAIN: &str = "build";

/// Linux `HOST_NAME_MAX`. `sethostname(2)` rejects anything longer.
const HOST_NAME_MAX: usize = 64;

/// Compose the canonical build-sandbox hostname for a package:
/// `<sanitized name-version-release>.build`, e.g. `perl-5.40.4-1.build`.
///
/// A deterministic function of the package N-V-R, so it is byte-identical
/// across hosts and across repro-gate passes (it cannot perturb a build),
/// yet it encodes provenance into anything that captures the build host
/// (e.g. perl's `cf_email` in Config.pm). The N-V-R is lowercased and any
/// character outside `[a-z0-9.-]` is collapsed to `-`; the result is capped
/// at `HOST_NAME_MAX` with the `.build` suffix preserved.
pub fn canonical_build_hostname(name: &str, version: &str, release: &str) -> String {
    let mut label: String = format!("{name}-{version}-{release}")
        .chars()
        .map(|c| match c {
            'A'..='Z' => c.to_ascii_lowercase(),
            'a'..='z' | '0'..='9' | '.' | '-' => c,
            _ => '-',
        })
        .collect();
    let suffix = format!(".{CANONICAL_BUILD_DOMAIN}");
    let max_label = HOST_NAME_MAX.saturating_sub(suffix.len());
    if label.len() > max_label {
        label.truncate(max_label);
    }
    while label.ends_with('.') || label.ends_with('-') {
        label.pop();
    }
    format!("{label}{suffix}")
}

/// Floor for the derived source-date-epoch: 2000-01-01T00:00:00Z.
/// The derivation adds a hashed offset on top, so every package lands
/// in `[EPOCH_FLOOR, EPOCH_CEILING)` -- always non-zero.
const EPOCH_FLOOR: u64 = 946_684_800;
/// Exclusive upper bound: 2026-01-01T00:00:00Z, so the range ends
/// 2025-12-31. Both bounds are FIXED and safely in the PAST -- no derived
/// epoch is ever future-dated. This matters because a build-time epoch can
/// leak into runtime semantics: meson bakes `SOURCE_DATE_EPOCH` into
/// systemd's `TIME_EPOCH`, a hard clock floor that clamps the machine's
/// clock forward on every boot, which then breaks DNSSEC and TLS. A future
/// value here bricks that. Only ever move this ceiling to another PAST date.
const EPOCH_CEILING: u64 = 1_767_225_600;
/// Width of the derived-epoch window (2000-01-01 .. 2025-12-31). Wide enough
/// that the hash spreads packages out; the ceiling keeps every value in the
/// past.
const EPOCH_WINDOW: u64 = EPOCH_CEILING - EPOCH_FLOOR;

/// Derive the canonical `SOURCE_DATE_EPOCH` for a package from its
/// N-V-R. Like `canonical_build_hostname`, a pure deterministic
/// function of the package identity -- byte-identical across hosts and
/// repro-gate passes, so it never perturbs a build, and recoverable
/// offline by anyone who has the N-V-R (no stored field, no tarball or
/// VCS timestamp to recover; see `docs/design/build.md`). A `release`
/// bump rolls the value, which is exactly the build-is-allowed-to-differ
/// boundary.
///
/// Guaranteed `> 0`: many tools gate their reproducible branch on a
/// truthy check (e.g. gropdf's `if ($ENV{SOURCE_DATE_EPOCH})`, where
/// Perl treats the string `"0"` as false and silently falls back to
/// wall-clock). The `EPOCH_FLOOR` floor keeps `0` out of the range.
pub fn canonical_source_date_epoch(name: &str, version: &str, release: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(format!("{name}-{version}-{release}").as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let [a, b, c, d, e, f, g, h, ..] = digest;
    let offset = u64::from_be_bytes([a, b, c, d, e, f, g, h]) % EPOCH_WINDOW;
    EPOCH_FLOOR + offset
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
    fn canonical_base_env_sets_home_to_build_pivot() {
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("HOME"), Some(&"/build"));
        assert!(is_reserved_env_key("HOME"));
    }

    #[test]
    fn canonical_base_env_pins_pwd_to_build_pivot() {
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("PWD"), Some(&"/build"));
        assert!(is_reserved_env_key("PWD"));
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
    fn canonical_base_env_does_not_set_xz_defaults() {
        // XZ_DEFAULTS=--no-landlock is a Fedora-patch flag native xz rejects,
        // breaking every xz/tar -J call in the sandbox. xz self-landlock is
        // handled by the Build seccomp profile instead, so this env key must
        // stay unset.
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("XZ_DEFAULTS"), None);
    }

    #[test]
    fn canonical_base_env_forces_ranlib_determinism_not_arflags() {
        let e = canonical_base_env();
        let by_key: std::collections::BTreeMap<&str, &str> =
            e.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(by_key.get("RANLIB"), Some(&"ranlib -D"));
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
    fn canonical_build_hostname_encodes_nvr() {
        assert_eq!(
            canonical_build_hostname("perl", "5.40.4", "1"),
            "perl-5.40.4-1.build"
        );
    }

    #[test]
    fn canonical_build_hostname_sanitizes_illegal_chars() {
        assert_eq!(
            canonical_build_hostname("Foo_Bar", "1.0+git", "2~rc1"),
            "foo-bar-1.0-git-2-rc1.build"
        );
    }

    #[test]
    fn canonical_build_hostname_caps_at_host_name_max() {
        let h = canonical_build_hostname(&"x".repeat(200), "1", "1");
        assert!(h.len() <= HOST_NAME_MAX, "len {} > 64", h.len());
        assert!(h.ends_with(".build"));
        // No dangling separator left before the suffix after truncation.
        assert!(!h[..h.len() - ".build".len()].ends_with(['-', '.']));
    }

    #[test]
    fn canonical_build_hostname_is_deterministic() {
        let a = canonical_build_hostname("ncurses", "6.6", "1");
        let b = canonical_build_hostname("ncurses", "6.6", "1");
        assert_eq!(a, b);
    }

    #[test]
    fn canonical_build_hostname_strips_trailing_separators_before_suffix() {
        // An empty release leaves a trailing '-'; a version ending in
        // '.' leaves a trailing '.'. Both must be peeled before the
        // ".build" suffix so the nodename carries no dangling
        // separator. Pins the `ends_with('.') || ends_with('-')` loop
        // against the `||` -> `&&` mutation (which, since a label can
        // only end in one character, would never strip at all).
        assert_eq!(canonical_build_hostname("foo", "1", ""), "foo-1.build");
        assert_eq!(canonical_build_hostname("foo", "1.", ""), "foo-1.build");
    }

    #[test]
    fn source_date_epoch_is_deterministic() {
        assert_eq!(
            canonical_source_date_epoch("groff", "1.24.1", "1"),
            canonical_source_date_epoch("groff", "1.24.1", "1")
        );
    }

    #[test]
    fn source_date_epoch_is_nonzero_and_in_window() {
        // The whole point: never 0 (Perl-falsy in gropdf et al.), and
        // bounded to the plausible-recent-past window.
        for (n, v, r) in [("groff", "1.24.1", "1"), ("a", "0", "0"), ("z", "9", "99")] {
            let e = canonical_source_date_epoch(n, v, r);
            assert!(e >= EPOCH_FLOOR, "{e} below floor");
            assert!(e < EPOCH_FLOOR + EPOCH_WINDOW, "{e} above window");
        }
    }

    #[test]
    fn source_date_epoch_rolls_with_release() {
        // A release bump (the rebuild-is-allowed-to-differ boundary)
        // must move the epoch; name/version held constant.
        assert_ne!(
            canonical_source_date_epoch("groff", "1.24.1", "1"),
            canonical_source_date_epoch("groff", "1.24.1", "2")
        );
    }

    #[test]
    fn source_date_epoch_varies_by_identity() {
        assert_ne!(
            canonical_source_date_epoch("groff", "1.24.1", "1"),
            canonical_source_date_epoch("groff", "1.23.0", "1")
        );
        assert_ne!(
            canonical_source_date_epoch("groff", "1.24.1", "1"),
            canonical_source_date_epoch("nroff", "1.24.1", "1")
        );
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
