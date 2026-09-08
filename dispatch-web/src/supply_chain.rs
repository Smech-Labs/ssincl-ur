//! Local rust supply-chain read endpoint.
//!
//! `GET /local/supply-chain` -- not proxied. Three gates over the
//! `rustlib:` graph, each one a check that is run by hand today. This
//! module carries the first: **coherence**.
//!
//! A `rustlib:` require is an exact hash match. There is no compatible
//! fallback the way a lingering `.so.N` gives one, so a require naming a
//! hash nothing provides is a package that can no longer be rebuilt, and
//! at promotion it is a refused flush. The dangling count is therefore
//! the flush predictor, and zero is the only good answer.
//!
//! **The graph comes from `metadata/resolve-index`, never from the
//! manifest tree.** The index is one zstd artifact carrying every current
//! manifest minus the `[[files]]` bulk (2.7 MiB over Common's ~19k
//! manifests), and `pkg_format::index::decode` is its only reader.
//! Walking `pkgs/**/pkg-meta` would be thousands of opens per request for
//! the same answer. It is also the correctness argument: the index is the
//! projection `pkg-resolve` itself consumes, so coherence here cannot
//! disagree with what resolution does at install time. A repo with no
//! index reports unavailable rather than falling back to a walk.
//!
//! Only the current set is in the index, which is exactly the question
//! being asked: superseded builds are not consumers any more.

use std::collections::BTreeMap;
use std::path::Path;

use pkg_format::{Manifest, Namespace};
use serde::Serialize;

/// One stage repo's metadata dir + the logical name to tag rows with.
/// Mirrors `packages::RepoSpec` -- same input, different projection.
pub struct RepoSpec<'a> {
    pub name: &'a str,
    pub metadata_dir: &'a Path,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SupplyChainView {
    pub repos: Vec<RepoCoherenceView>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepoCoherenceView {
    pub repo: String,
    /// False when the repo ships no readable `resolve-index`. The rest of
    /// the row is then zeroed and `reason` says why; a caller must not
    /// read "0 dangling" here as "coherent".
    pub available: bool,
    pub reason: Option<String>,
    pub totals: CoherenceTotals,
    /// Every require naming a hash no current manifest provides.
    pub dangling: Vec<DanglingView>,
    /// Consumer count per provided crate: how many current manifests
    /// would be stranded by re-cutting it. The blast radius of a bump,
    /// which is the number that decides whether a version-up is safe to
    /// let ride or has to be pinned back.
    pub crates: Vec<CrateView>,
}

#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct CoherenceTotals {
    pub manifests: u64,
    /// Distinct `rustlib:` crate names provided.
    pub crates_provided: u64,
    /// Manifests carrying at least one `rustlib:` require.
    pub consumers: u64,
    /// Individual require edges, not packages.
    pub edges: u64,
    pub dangling: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct DanglingView {
    /// `<name>/<subpkg>` -- the unit that carries deps.
    pub package: String,
    pub version: String,
    pub release: u32,
    pub crate_name: String,
    /// The hash the consumer was compiled against.
    pub wants: String,
    /// What the repo does provide for that crate, if anything. Empty
    /// means the crate is gone entirely rather than rehashed, which is a
    /// different repair: file the crate, not a rebuild of the consumer.
    pub provided: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CrateView {
    pub crate_name: String,
    /// One entry per distinct provided hash. More than one means two
    /// coexisting builds of the same crate name are current, which is
    /// how a `--extern` can bind the wrong one.
    pub providers: Vec<ProviderView>,
    pub consumers: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ProviderView {
    pub package: String,
    pub version: String,
    pub release: u32,
    pub abi: String,
}

/// Load + project every repo. A repo that cannot be read is reported as
/// unavailable rather than failing the request: one broken index must not
/// hide the others.
pub fn load_view(repos: &[RepoSpec<'_>]) -> SupplyChainView {
    SupplyChainView {
        repos: repos.iter().map(|s| load_repo(s)).collect(),
    }
}

fn load_repo(spec: &RepoSpec<'_>) -> RepoCoherenceView {
    let path = spec.metadata_dir.join("resolve-index");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return unavailable(spec.name, format!("{}: {e}", path.display())),
    };
    let Some(manifests) = pkg_format::index::decode(&bytes) else {
        // decode() is total: a malformed byte makes the whole blob
        // nothing rather than a partial set, so there is no half-answer
        // to report here.
        return unavailable(
            spec.name,
            format!("{}: not a readable resolution index", path.display()),
        );
    };
    coherence(spec.name, &manifests)
}

fn unavailable(repo: &str, reason: String) -> RepoCoherenceView {
    RepoCoherenceView {
        repo: repo.to_string(),
        available: false,
        reason: Some(reason),
        totals: CoherenceTotals::default(),
        dangling: Vec::new(),
        crates: Vec::new(),
    }
}

/// The projection itself, split out so tests drive it from hand-built
/// manifests without an index artifact.
pub(crate) fn coherence(repo: &str, manifests: &[Manifest]) -> RepoCoherenceView {
    let rustlib = Namespace::rustlib();

    // crate -> abi -> providers. A crate with two current hashes is legal
    // (two coexisting semver lines) and is worth surfacing, so this keeps
    // every provider rather than the last writer.
    let mut provided: BTreeMap<&str, BTreeMap<&str, Vec<ProviderView>>> = BTreeMap::new();
    for m in manifests {
        for (cap, attrs) in &m.deps.provides {
            if cap.namespace != rustlib {
                continue;
            }
            let Some(abi) = attrs.abi.as_deref() else {
                // A rustlib provide with no abi cannot answer an exact
                // hash require. Skipping it keeps such a provider from
                // silently satisfying everything.
                continue;
            };
            provided
                .entry(cap.name.as_str())
                .or_default()
                .entry(abi)
                .or_default()
                .push(provider_of(m, abi));
        }
    }

    let mut consumers_per_crate: BTreeMap<&str, u64> = BTreeMap::new();
    let mut dangling = Vec::new();
    let mut consumers = 0u64;
    let mut edges = 0u64;
    for m in manifests {
        let mut is_consumer = false;
        for (cap, wants) in &m.deps.requires {
            if cap.namespace != rustlib {
                continue;
            }
            is_consumer = true;
            edges += 1;
            *consumers_per_crate.entry(cap.name.as_str()).or_default() += 1;
            let have = provided.get(cap.name.as_str());
            if have.is_some_and(|by_abi| by_abi.contains_key(wants.as_str())) {
                continue;
            }
            dangling.push(DanglingView {
                package: package_of(m),
                version: m.package.version.clone(),
                release: m.package.release,
                crate_name: cap.name.clone(),
                wants: wants.clone(),
                provided: have
                    .map(|by_abi| by_abi.keys().map(|a| a.to_string()).collect())
                    .unwrap_or_default(),
            });
        }
        if is_consumer {
            consumers += 1;
        }
    }

    let crates: Vec<CrateView> = provided
        .into_iter()
        .map(|(name, by_abi)| CrateView {
            crate_name: name.to_string(),
            providers: by_abi.into_values().flatten().collect(),
            consumers: consumers_per_crate.get(name).copied().unwrap_or(0),
        })
        .collect();

    RepoCoherenceView {
        repo: repo.to_string(),
        available: true,
        reason: None,
        totals: CoherenceTotals {
            manifests: manifests.len() as u64,
            crates_provided: crates.len() as u64,
            consumers,
            edges,
            dangling: dangling.len() as u64,
        },
        dangling,
        crates,
    }
}

fn package_of(m: &Manifest) -> String {
    format!("{}/{}", m.package.name, m.package.subpkg)
}

fn provider_of(m: &Manifest, abi: &str) -> ProviderView {
    ProviderView {
        package: package_of(m),
        version: m.package.version.clone(),
        release: m.package.release,
        abi: abi.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Capability, Deps, License, Manifest, Meta, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };

    /// Manifest has no Default (every field is load-bearing in the
    /// format), so the deps-only shape these tests care about is built
    /// out longhand once here.
    fn manifest(name: &str, sub: &str, rel: u32) -> Manifest {
        Manifest {
            package: PackageHeader {
                name: name.to_string(),
                subpkg: sub.to_string(),
                version: "1.0".to_string(),
                release: rel,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "sha256".to_string(),
                sha256: String::new(),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Default::default(),
            license: License {
                spdx: String::new(),
                files: Vec::new(),
            },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: String::new(),
                public_key: String::new(),
                value: String::new(),
            },
        }
    }

    fn provides(m: &mut Manifest, crate_name: &str, abi: Option<&str>) {
        m.deps.provides.insert(
            Capability::new(Namespace::rustlib(), crate_name),
            ProvideAttrs {
                abi: abi.map(|s| s.to_string()),
            },
        );
    }

    fn requires(m: &mut Manifest, crate_name: &str, abi: &str) {
        m.deps
            .requires
            .insert(Capability::new(Namespace::rustlib(), crate_name), abi.to_string());
    }

    #[test]
    fn a_require_matching_a_provided_hash_is_coherent() {
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", Some("aaaa"));
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert!(v.available);
        assert_eq!(v.totals.dangling, 0);
        assert_eq!(v.totals.consumers, 1);
        assert_eq!(v.totals.edges, 1);
        assert!(v.dangling.is_empty());
    }

    #[test]
    fn a_rehashed_provider_strands_its_consumer_and_names_what_is_there() {
        // The exact shape of a mid-wave revert: the provider moved to a
        // new hash, the consumer still links the old one.
        let mut lib = manifest("rust-libc", "rustlib", 9);
        provides(&mut lib, "libc", Some("bbbb"));
        let mut consumer = manifest("rust-errno", "rustlib", 8);
        requires(&mut consumer, "libc", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        let d = &v.dangling[0];
        assert_eq!(d.package, "rust-errno/rustlib");
        assert_eq!(d.crate_name, "libc");
        assert_eq!(d.wants, "aaaa");
        // The diagnostic that matters: not just "missing" but "the repo
        // has this instead".
        assert_eq!(d.provided, vec!["bbbb".to_string()]);
    }

    #[test]
    fn a_crate_absent_entirely_reports_no_alternatives() {
        // Distinct repair from a rehash: the crate has to be filed, not
        // the consumer rebuilt. `provided` empty is how they are told
        // apart.
        let mut consumer = manifest("rust-zerocopy", "rustlib", 11);
        requires(&mut consumer, "zerocopy-derive", "aaaa");

        let v = coherence("Common", &[consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn two_current_hashes_for_one_crate_both_survive() {
        // Coexisting semver lines: rust-syn and rust-syn-3_0 both
        // provide `syn`. Keeping both providers is what lets the view
        // show that a `--extern syn=` has two candidates.
        let mut two = manifest("rust-syn", "rustlib", 9);
        provides(&mut two, "syn", Some("aaaa"));
        let mut three = manifest("rust-syn-3_0", "rustlib", 1);
        provides(&mut three, "syn", Some("bbbb"));
        let mut consumer = manifest("rust-serde_derive", "rustlib", 9);
        requires(&mut consumer, "syn", "bbbb");

        let v = coherence("Common", &[two, three, consumer]);
        assert_eq!(v.totals.dangling, 0);
        let syn = v.crates.iter().find(|c| c.crate_name == "syn").unwrap();
        assert_eq!(syn.providers.len(), 2);
        assert_eq!(syn.consumers, 1);
    }

    #[test]
    fn consumer_counts_are_the_blast_radius_of_a_recut() {
        let mut lib = manifest("rust-bitflags", "rustlib", 9);
        provides(&mut lib, "bitflags", Some("aaaa"));
        let mut a = manifest("rust-rustix", "rustlib", 9);
        requires(&mut a, "bitflags", "aaaa");
        let mut b = manifest("rust-nix", "rustlib", 2);
        requires(&mut b, "bitflags", "aaaa");

        let v = coherence("Common", &[lib, a, b]);
        let bf = v.crates.iter().find(|c| c.crate_name == "bitflags").unwrap();
        assert_eq!(bf.consumers, 2, "both consumers count toward the radius");
    }

    #[test]
    fn a_provide_without_an_abi_satisfies_nothing() {
        // A bare provider must not silently answer an exact-hash
        // require -- that would be a relaxation of resolution, and the
        // consumer would look coherent while linking nothing.
        let mut lib = manifest("rust-serde", "rustlib", 9);
        provides(&mut lib, "serde", None);
        let mut consumer = manifest("rust-thing", "rustlib", 1);
        requires(&mut consumer, "serde", "aaaa");

        let v = coherence("Common", &[lib, consumer]);
        assert_eq!(v.totals.dangling, 1);
        assert!(v.dangling[0].provided.is_empty());
    }

    #[test]
    fn non_rustlib_deps_are_not_counted() {
        let mut m = manifest("openssl", "lib", 1);
        m.deps.requires.insert(
            Capability::new(Namespace::soname(), "libc.so.6"),
            String::new(),
        );
        m.deps.provides.insert(
            Capability::new(Namespace::soname(), "libssl.so.3"),
            ProvideAttrs::default(),
        );

        let v = coherence("Common", &[m]);
        assert_eq!(v.totals.consumers, 0);
        assert_eq!(v.totals.edges, 0);
        assert_eq!(v.totals.crates_provided, 0);
        assert_eq!(v.totals.dangling, 0);
    }

    #[test]
    fn a_missing_index_is_unavailable_not_coherent() {
        // "0 dangling" on an unreadable repo would read as a clean bill
        // of health. It has to be distinguishable.
        let dir = std::env::temp_dir().join("dw-sc-missing-index");
        let v = load_repo(&RepoSpec {
            name: "Common",
            metadata_dir: &dir,
        });
        assert!(!v.available);
        assert_eq!(v.totals.dangling, 0);
        assert!(v.reason.unwrap().contains("resolve-index"));
    }
}
