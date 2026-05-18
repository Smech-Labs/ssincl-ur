use serde::{Deserialize, Serialize};

use pkg_format::Manifest;

/// A shared-library soname as it appears in `Deps::provides` /
/// `Deps::requires` keys. The wire form is just a string
/// (`"libfoo.so.1"`); this newtype prevents accidental mixing
/// with package names or arbitrary dep keys.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(transparent)]
pub struct Soname(pub String);

impl Soname {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for Soname {
    fn from(s: String) -> Self {
        Soname(s)
    }
}

impl From<&str> for Soname {
    fn from(s: &str) -> Self {
        Soname(s.to_string())
    }
}

/// Classifier: is this dep-key shaped like an ELF soname?
///
/// Matches strings of the form `<base>.so.<digits>(.<digits>)*`,
/// where `<base>` is non-empty and contains no `/` (subpackage
/// keys carry a slash). This deliberately rejects:
///
/// - Package keys (`"glibc/main"`) -- contain `/`.
/// - Bare `libfoo.so` (no version digits) -- not a usable soname.
/// - Non-`.so` provides.
///
/// The classifier is intentionally narrow. False negatives (a
/// truly unusual soname shape that gets missed) under-trigger
/// rebuilds, which is the wrong failure mode -- so the regex
/// stays focused on the conventional ELF case. Extensions (e.g.
/// Mach-O `lib...dylib`, Windows `.dll`) would land as separate
/// classifiers if urlinux ever needed them; not in MVP scope.
pub fn is_soname(key: &str) -> bool {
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

/// Extract the sonames from a manifest's `Deps::provides` map.
/// Output is sorted for determinism.
pub fn classify_provides(m: &Manifest) -> Vec<Soname> {
    let mut out: Vec<Soname> = m
        .deps
        .provides
        .keys()
        .filter(|k| is_soname(k))
        .map(|k| Soname(k.clone()))
        .collect();
    out.sort();
    out
}

/// Extract the sonames from a manifest's `Deps::requires` map.
/// Output is sorted for determinism.
pub fn classify_requires(m: &Manifest) -> Vec<Soname> {
    let mut out: Vec<Soname> = m
        .deps
        .requires
        .keys()
        .filter(|k| is_soname(k))
        .map(|k| Soname(k.clone()))
        .collect();
    out.sort();
    out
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
        assert!(!is_soname("glibc/main"));
        assert!(!is_soname("libfoo.so"));
        assert!(!is_soname("libfoo.so.abc"));
        assert!(!is_soname(".so.1"));
        assert!(!is_soname("libfoo.so."));
        assert!(!is_soname("libfoo.so.1."));
        assert!(!is_soname("libfoo.so.1.2."));
        assert!(!is_soname("libfoo.so.1..2"));
    }
}
