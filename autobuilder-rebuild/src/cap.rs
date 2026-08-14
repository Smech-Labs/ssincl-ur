use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use pkg_format::Manifest;

use crate::soname::is_soname;

/// A namespaced ABI capability for drift tracking: a grouping `base` plus a
/// discriminating `token`. Two builds are ABI-compatible for a capability iff
/// both fields match; a same-`(namespace, base)` pair with a *different*
/// `token` is an ABI bump (the definitive rebuild signal).
///
/// This generalizes [`crate::Soname`] (soname-only) to any capability
/// namespace the drift stack understands:
///
/// - **soname**: `libhogweed.so.6` -> namespace `soname`, base `libhogweed`,
///   token `6` (the version after `.so.`). base + token reconstruct the wire
///   soname, so exact-match is unchanged.
/// - **rustlib**: a crate library -> namespace `rustlib`, base = the crate
///   name (`serde`), token = the rustc metadata hash. The crate name is the
///   grouping base and the HASH is the discriminator (contrast soname, where
///   the version is embedded in the name string). A crate rebuilt to a new
///   hash is a same-base, different-token bump -- exactly a soname bump's
///   shape, so the same drift scan flags an obsolete-`.rlib` consumer.
/// - **perlapi**: the interpreter version scoping perl's `@INC` -> namespace
///   `perlapi`, base the constant `perl`, token the version (`5.44.0`). A
///   fixed base means every module groups against the single provider, so a
///   perl bump flags every module still installed under the old `site_perl`
///   tree. See docs/design/abi-rebuild.md.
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
    use std::collections::BTreeMap;

    use pkg_format::{
        Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };

    use super::*;

    fn manifest(
        provides: Vec<(Capability, ProvideAttrs)>,
        requires: Vec<(Capability, String)>,
    ) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "x".into(),
                subpkg: "lib".into(),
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
                requires: requires.into_iter().collect(),
                provides: provides.into_iter().collect(),
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    #[test]
    fn soname_cap_splits_base_and_token_and_reconstructs() {
        let c = AbiCap::soname("libhogweed.so.6");
        assert_eq!(c.namespace, "soname");
        assert_eq!(c.base, "libhogweed");
        assert_eq!(c.token, "6");
        assert_eq!(c.wire(), "libhogweed.so.6");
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
            ],
            vec![
                (Capability::soname("libbar.so.1"), String::new()),
                (Capability::rustlib("cfg-if"), "beef".into()),
            ],
        );
        let provides = classify_provides_caps(&m);
        assert!(provides.contains(&AbiCap::soname("libfoo.so.2")));
        assert!(provides.contains(&AbiCap::rustlib("serde", "cafe")));
        assert_eq!(provides.len(), 2, "package cap excluded");

        let requires = classify_requires_caps(&m);
        assert!(requires.contains(&AbiCap::soname("libbar.so.1")));
        assert!(requires.contains(&AbiCap::rustlib("cfg-if", "beef")));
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
