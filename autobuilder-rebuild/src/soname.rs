/// Classifier: is this dep-key shaped like an ELF soname?
///
/// Matches strings of the form `<base>.so.<digits>(.<digits>)*`,
/// where `<base>` is non-empty and contains no `/` (subpackage
/// keys carry a slash). This deliberately rejects:
///
/// - Package keys (`"glibc/bin"`) -- contain `/`.
/// - Bare `libfoo.so` (no version digits) -- not a usable soname.
/// - Non-`.so` provides.
///
/// The classifier is intentionally narrow. False negatives (a
/// truly unusual soname shape that gets missed) under-trigger
/// rebuilds, which is the wrong failure mode -- so the regex
/// stays focused on the conventional ELF case. Extensions (e.g.
/// Mach-O `lib...dylib`, Windows `.dll`) would land as separate
/// classifiers if the Ur Project ever needed them; not in MVP scope.
pub(crate) fn is_soname(key: &str) -> bool {
    if key.is_empty() || key.contains('/') {
        return false;
    }
    let Some((base, ver)) = key.rsplit_once(".so.") else {
        return false;
    };
    if base.is_empty() {
        return false;
    }
    let mut parts = ver.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    parts.all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_accepts_canonical_sonames() {
        assert!(is_soname("libc.so.6"));
        assert!(is_soname("libgcc_s.so.1"));
        assert!(is_soname("libstdc++.so.6"));
        assert!(is_soname("libfoo.so.1.2.3"));
    }

    #[test]
    fn classifier_rejects_non_sonames() {
        assert!(!is_soname(""));
        assert!(!is_soname("glibc/bin"));
        assert!(!is_soname("libfoo.so"));
        assert!(!is_soname("libfoo.so.abc"));
        assert!(!is_soname(".so.1"));
        assert!(!is_soname("libfoo.so."));
        assert!(!is_soname("libfoo.so.1."));
        assert!(!is_soname("libfoo.so.1.2."));
        assert!(!is_soname("libfoo.so.1..2"));
        // A key that contains both a slash and a soname-shaped
        // suffix must still be rejected on the slash check.
        // Catches a mutation that swaps `||` for `&&` in the
        // empty/slash short-circuit.
        assert!(!is_soname("lib/foo.so.1"));
    }
}
