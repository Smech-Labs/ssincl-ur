use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use pkg_format::Manifest;

use crate::soname::is_soname;

/// A namespaced ABI capability; same `(namespace, base)` with a different `token` is an ABI bump.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AbiCap {
    pub namespace: String,
    pub base: String,
    pub token: String,
}

impl AbiCap {
    /// A soname capability from its wire string (`libfoo.so.6`).
    pub fn soname(wire: &str) -> Self {
        let (base, token) = wire
            .rsplit_once(".so.")
            .map(|(b, t)| (b.to_string(), t.to_string()))
            .unwrap_or_else(|| (wire.to_string(), String::new()));
        AbiCap { namespace: "soname".to_string(), base, token }
    }

    /// A rustlib capability from a crate name and its metadata-hash token.
    pub fn rustlib(crate_name: &str, token: &str) -> Self {
        AbiCap {
            namespace: "rustlib".to_string(),
            base: crate_name.to_string(),
            token: token.to_string(),
        }
    }

    /// A perl module-ABI capability from the interpreter version scoping
    /// `@INC`. The base is the constant `perl`, so every module groups
    /// against the one provider and any version difference is a bump.
    pub fn perlapi(version: &str) -> Self {
        AbiCap {
            namespace: "perlapi".to_string(),
            base: "perl".to_string(),
            token: version.to_string(),
        }
    }

    /// The grouping key. Same key + different `token` = an ABI bump.
    pub fn base_key(&self) -> (String, String) {
        (self.namespace.clone(), self.base.clone())
    }

    /// A human/log rendering. A soname reconstructs its wire form; a
    /// fixed-base namespace (`perlapi`) renders `<ns>:<token>`, matching the
    /// manifest key; any other namespace renders `<ns>:<base>@<token>`.
    pub fn wire(&self) -> String {
        match self.namespace.as_str() {
            "soname" if self.token.is_empty() => self.base.clone(),
            "soname" => format!("{}.so.{}", self.base, self.token),
            "perlapi" => format!("{}:{}", self.namespace, self.token),
            _ => format!("{}:{}@{}", self.namespace, self.base, self.token),
        }
    }
}

/// Every ABI capability a manifest **provides** across the namespaces the
/// drift stack tracks (soname + rustlib + perlapi). Sonames keep the
/// `is_soname` shape filter; a rustlib provide carries its metadata hash in
/// `ProvideAttrs.abi` (skipped if absent -- a hashless crate provide cannot
/// drift-match); a perlapi provide carries the version as the capability
/// name, so it needs no attribute.
pub fn classify_provides_caps(m: &Manifest) -> BTreeSet<AbiCap> {
    let mut out = BTreeSet::new();
    for (k, attrs) in &m.deps.provides {
        match k.namespace.as_str() {
            "soname" if is_soname(&k.name) => {
                out.insert(AbiCap::soname(&k.name));
            }
            "rustlib" => {
                if let Some(tok) = attrs.abi.as_deref() {
                    out.insert(AbiCap::rustlib(&k.name, tok));
                }
            }
            "perlapi" => {
                out.insert(AbiCap::perlapi(&k.name));
            }
            _ => {}
        }
    }
    out
}

/// Every ABI capability a manifest **requires**. A rustlib require's token is
/// the exact metadata hash it linked, carried as the require's constraint
/// value (see docs/design/rustlib-capability.md). A perlapi require carries
/// its version in the capability name, mirroring the provide, so its
/// constraint is unused.
pub fn classify_requires_caps(m: &Manifest) -> BTreeSet<AbiCap> {
    let mut out = BTreeSet::new();
    for (k, constraint) in &m.deps.requires {
        match k.namespace.as_str() {
            "soname" if is_soname(&k.name) => {
                out.insert(AbiCap::soname(&k.name));
            }
            "rustlib" => {
                out.insert(AbiCap::rustlib(&k.name, constraint));
            }
            "perlapi" => {
                out.insert(AbiCap::perlapi(&k.name));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use pkg_format::{Capability, ProvideAttrs};

    use super::*;
    use crate::testutil::manifest;

    #[test]
    fn soname_cap_splits_base_and_token_and_reconstructs() {
        let c = AbiCap::soname("libhogweed.so.6");
        assert_eq!(c.namespace, "soname");
        assert_eq!(c.base, "libhogweed");
        assert_eq!(c.token, "6");
        assert_eq!(c.wire(), "libhogweed.so.6");
    }

    proptest::proptest! {
        #[test]
        fn soname_wire_round_trips_every_classified_soname(
            w in "[a-z][a-z0-9_+.-]{0,8}\\.so\\.[0-9]{1,3}(\\.[0-9]{1,3}){0,2}"
        ) {
            proptest::prop_assume!(is_soname(&w));
            proptest::prop_assert_eq!(AbiCap::soname(&w).wire(), w);
        }
    }

    #[test]
    fn unversioned_soname_keeps_its_wire_form() {
        let c = AbiCap::soname("libfoo.so");
        assert_eq!(c.base, "libfoo.so");
        assert_eq!(c.token, "");
        assert_eq!(c.wire(), "libfoo.so");
    }

    #[test]
    fn rustlib_cap_uses_name_as_base_and_hash_as_token() {
        let c = AbiCap::rustlib("serde", "8e10780bb61636e1");
        assert_eq!(c.base, "serde");
        assert_eq!(c.token, "8e10780bb61636e1");
        assert_eq!(c.base_key(), ("rustlib".to_string(), "serde".to_string()));
        assert_eq!(c.wire(), "rustlib:serde@8e10780bb61636e1");
    }

    #[test]
    fn same_crate_different_hash_shares_base_key() {
        let a = AbiCap::rustlib("serde", "aaaa");
        let b = AbiCap::rustlib("serde", "bbbb");
        assert_ne!(a, b, "different hash = different capability");
        assert_eq!(a.base_key(), b.base_key(), "same crate = same base = a bump");
    }

    #[test]
    fn classify_spans_soname_and_rustlib() {
        let m = manifest(
            vec![
                (Capability::soname("libfoo.so.2"), ProvideAttrs::default()),
                (
                    Capability::rustlib("serde"),
                    ProvideAttrs { abi: Some("cafe".into()) },
                ),
                // sonameless / non-abi provides are ignored.
                (Capability::package("x/lib"), ProvideAttrs::default()),
                (Capability::soname("libplugin.so"), ProvideAttrs::default()),
            ],
            vec![
                (Capability::soname("libbar.so.1"), String::new()),
                (Capability::rustlib("cfg-if"), "beef".into()),
                (Capability::soname("libplugin.so"), String::new()),
            ],
        );
        let provides = classify_provides_caps(&m);
        assert!(provides.contains(&AbiCap::soname("libfoo.so.2")));
        assert!(provides.contains(&AbiCap::rustlib("serde", "cafe")));
        assert_eq!(provides.len(), 2, "package cap and unversioned soname excluded");

        let requires = classify_requires_caps(&m);
        assert!(requires.contains(&AbiCap::soname("libbar.so.1")));
        assert!(requires.contains(&AbiCap::rustlib("cfg-if", "beef")));
        assert_eq!(requires.len(), 2, "unversioned soname excluded");
    }

    #[test]
    fn rustlib_provide_without_hash_is_skipped() {
        let m = manifest(
            vec![(Capability::rustlib("serde"), ProvideAttrs::default())],
            vec![],
        );
        assert!(classify_provides_caps(&m).is_empty());
    }

    #[test]
    fn perlapi_cap_has_a_fixed_base_and_renders_as_the_manifest_key() {
        let c = AbiCap::perlapi("5.44.0");
        assert_eq!(c.namespace, "perlapi");
        assert_eq!(c.base, "perl");
        assert_eq!(c.token, "5.44.0");
        // Not the `<ns>:<base>@<token>` fallback -- a fixed base renders as
        // the key that appears in the manifest.
        assert_eq!(c.wire(), "perlapi:5.44.0");
    }

    #[test]
    fn different_perl_versions_share_one_base_key() {
        let a = AbiCap::perlapi("5.42.2");
        let b = AbiCap::perlapi("5.44.0");
        assert_ne!(a, b, "different interpreter = different capability");
        assert_eq!(
            a.base_key(),
            b.base_key(),
            "a fixed base makes every module group against the one provider"
        );
    }

    #[test]
    fn perlapi_classifies_from_the_capability_name_on_both_sides() {
        // Unlike rustlib, the token is the capability NAME, so a provide
        // needs no `abi` attribute and a require ignores its constraint.
        let m = manifest(
            vec![(Capability::perlapi("5.44.0"), ProvideAttrs::default())],
            vec![(Capability::perlapi("5.42.2"), String::new())],
        );
        let provides = classify_provides_caps(&m);
        assert!(provides.contains(&AbiCap::perlapi("5.44.0")));
        assert_eq!(provides.len(), 1);

        let requires = classify_requires_caps(&m);
        assert!(requires.contains(&AbiCap::perlapi("5.42.2")));
        assert_eq!(requires.len(), 1);
    }
}
