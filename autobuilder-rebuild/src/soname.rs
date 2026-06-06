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
/// - Package keys (`"glibc/bin"`) -- contain `/`.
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
        .filter(|k| k.namespace.as_str() == "soname" && is_soname(&k.name))
        .map(|k| Soname(k.name.clone()))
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
        .filter(|k| k.namespace.as_str() == "soname" && is_soname(&k.name))
        .map(|k| Soname(k.name.clone()))
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use pkg_format::{
        Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader,
        PayloadRef, ProvideAttrs, Signature,
    };

    fn mk_manifest(
        provides: &[&str],
        requires: &[&str],
    ) -> Manifest {
        let mut p = BTreeMap::new();
        for s in provides {
            p.insert(Capability::soname(*s), ProvideAttrs::default());
        }
        let mut r = BTreeMap::new();
        for s in requires {
            r.insert(Capability::soname(*s), String::new());
        }
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "x".into(),
                subpkg: "bin".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: r,
                provides: p,
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: Vec::new(),
            },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    #[test]
    fn classify_provides_extracts_sonames_sorted() {
        let m = mk_manifest(
            &["libB.so.2", "libA.so.1", "glibc/bin"],
            &[],
        );
        let got = classify_provides(&m);
        let names: Vec<&str> = got.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, vec!["libA.so.1", "libB.so.2"]);
    }

    #[test]
    fn classify_requires_extracts_sonames_sorted() {
        let m = mk_manifest(
            &[],
            &["libZ.so.1", "libA.so.5", "glibc/bin"],
        );
        let got = classify_requires(&m);
        let names: Vec<&str> = got.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, vec!["libA.so.5", "libZ.so.1"]);
    }

    #[test]
    fn soname_accessor_returns_original_string() {
        let s = Soname::from("libfoo.so.7");
        assert_eq!(s.as_str(), "libfoo.so.7");
    }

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
