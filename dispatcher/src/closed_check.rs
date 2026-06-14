//! Closed-subset gate for bootstrap registries.
//!
//! `autobuilder_deps::check_closed` proves a registry is closed under
//! its build-time closure -- every manifest pulled into any recipe's
//! build sandbox is produced by a recipe in the same registry. It needs
//! a [`ClosureResolver`] to expand each build-dep's runtime closure, and
//! deliberately does not link `pkg-resolve` (the trait exists precisely
//! to keep `autobuilder-deps` resolver-free). This module is the
//! production resolver: it reads one stage repo's manifests, indexes
//! them, and answers the resolver contract via `pkg-resolve`.
//!
//! The repo you resolve against decides what the check means -- this is
//! the shared keystone both gates sit on:
//!
//! - **Pre-round (P1):** resolve against the stage0 *seed*. Cheap, runs
//!   before any build. The seed's dependency metadata is Fedora's, not
//!   urlinux's, so it can over-report; callers run it as a non-fatal
//!   warning, not a hard gate.
//! - **Post-stage1 (P2):** resolve against the actual `bootstrap-stage1`
//!   outputs -- urlinux's own metadata. Faithful; the round-driver runs
//!   it as a hard gate before proceeding to stage2.
//!
//! Membership in `check_closed` is by manifest `name`, so resolution
//! only has to surface the right package *names*; version selection
//! (newest-wins, which prefers a registry rebuild over the seed build of
//! the same capability) is `pkg-resolve`'s job.

use std::collections::BTreeSet;
use std::path::Path;

use crate::config::StageRepoConfig;
use autobuilder_deps::{ClosureResolver, ManifestRef, RecipeName, Registry};
use pkg_format::Manifest;
use pkg_resolve::{ConflictReason, Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver};

use crate::error::Error;

/// A [`ClosureResolver`] backed by the manifests of one stage repo.
struct RepoManifestResolver {
    index: RepoIndex,
    /// When true (the faithful native-only model), a build-dep whose
    /// closure cannot be satisfied from this index yields a synthetic
    /// escape naming the unsatisfiable capability -- the thing only the
    /// seed could have provided. When false (the chain model), an
    /// unsatisfiable goal is best-effort-skipped.
    surface_failures: bool,
}

impl RepoManifestResolver {
    fn from_repo_root(root: &Path) -> Result<Self, Error> {
        Self::from_repo_roots(&[root], false)
    }

    /// Build the index from a priority chain of repo roots (highest
    /// priority first, e.g. `[stage-dev, stage0]`). All manifests share
    /// one index; the resolver's newest-(version, release)-wins
    /// selection lets a native rebuild shadow the seed build of the same
    /// capability, matching the layered buildroot a real build sees.
    fn from_repo_roots(roots: &[&Path], surface_failures: bool) -> Result<Self, Error> {
        let mut manifests = Vec::new();
        for root in roots {
            manifests.extend(read_repo_manifests(root)?);
        }
        Ok(Self {
            index: RepoIndex::from_manifests(manifests),
            surface_failures,
        })
    }

    fn release_of(&self, id: &PackageId, version: &str) -> u64 {
        self.index
            .candidates(id)
            .iter()
            .find(|m| m.package.version == version)
            .map(|m| m.package.release as u64)
            .unwrap_or(0)
    }
}

impl ClosureResolver for RepoManifestResolver {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, autobuilder_deps::Error> {
        let resolver = Resolver::from_repo(&self.index);
        let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
        let mut out: Vec<ManifestRef> = Vec::new();
        // One install goal per non-debug subpackage the repo carries for
        // this source name (the worker installs a dep's full subpackage
        // set, minus debug, into the sysroot). Resolution is best-effort
        // per subpackage: a subpackage whose closure is unsatisfiable in
        // this repo is skipped rather than failing the whole check, so a
        // partial buildroot can't spuriously block a round. The
        // fixed-point check is the definitive arbiter regardless.
        for id in self.index.ids() {
            if id.name != name.as_str() || id.subpkg == "debug" || id.subpkg == "debugsrc" {
                continue;
            }
            match resolver.resolve(&[Goal::Install(PackageSpec::any(id.clone()))]) {
                Ok(closure) => {
                    for sel in closure.install {
                        let key = (sel.id.name.clone(), sel.id.subpkg.clone(), sel.version.clone());
                        if !seen.insert(key) {
                            continue;
                        }
                        let release = self.release_of(&sel.id, &sel.version);
                        out.push(ManifestRef {
                            name: sel.id.name,
                            subpackage: sel.id.subpkg,
                            version: sel.version,
                            release,
                        });
                    }
                }
                Err(e) => {
                    // Faithful model: an unsatisfiable closure means the
                    // registry cannot supply this build-dep without the
                    // seed. Surface the missing capability as a synthetic
                    // escape (it names no recipe, so check_closed flags
                    // it). Chain model: best-effort skip.
                    if self.surface_failures {
                        if let Some(missing) = unsatisfiable_capability(&e) {
                            let key = (missing.clone(), "<unresolved>".to_string(), String::new());
                            if seen.insert(key) {
                                out.push(ManifestRef {
                                    name: missing,
                                    subpackage: "<unresolved>".to_string(),
                                    version: String::new(),
                                    release: 0,
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The capability a resolution failure could not satisfy, when the
/// failure is a missing provider (the closed-set-relevant case). Version
/// conflicts and explicit conflicts are different problems and return
/// `None`.
fn unsatisfiable_capability(e: &ResolutionError) -> Option<String> {
    match e {
        ResolutionError::NoCandidate { name, .. } => Some(name.clone()),
        ResolutionError::Conflict(c) => match &c.reason {
            ConflictReason::MissingProvider { missing } => Some(missing.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// Read and parse every `pkg-meta` under `<root>/pkgs/`. A pkg-meta that
/// fails to parse is skipped (best-effort -- one malformed manifest must
/// not blind the whole index), but a missing `pkgs/` dir is an error:
/// the caller pointed the gate at something that is not a populated
/// stage repo.
fn read_repo_manifests(root: &Path) -> Result<Vec<Manifest>, Error> {
    let pkgs = root.join("pkgs");
    if !pkgs.is_dir() {
        return Err(Error::ClosedCheck {
            message: format!("{} is not a populated stage repo (no pkgs/)", root.display()),
        });
    }
    let mut manifests: Vec<Manifest> = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = vec![pkgs];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| Error::ClosedCheck {
            message: format!("read {}: {e}", dir.display()),
        })?;
        for ent in entries {
            let ent = ent.map_err(|e| Error::ClosedCheck {
                message: format!("read {}: {e}", dir.display()),
            })?;
            let ft = ent.file_type().map_err(|e| Error::ClosedCheck {
                message: format!("stat {}: {e}", ent.path().display()),
            })?;
            let path = ent.path();
            if ft.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|n| n == "pkg-meta") {
                let bytes = std::fs::read(&path).map_err(|e| Error::ClosedCheck {
                    message: format!("read {}: {e}", path.display()),
                })?;
                if let Ok(m) = pkg_format::parse(&bytes) {
                    manifests.push(m);
                }
            }
        }
    }
    Ok(manifests)
}

/// Gate: verify `registry` is closed under its build-time closure,
/// resolving each recipe's build-deps against the manifests in
/// `buildroot_root` (the stage0 seed pre-round, or the stage1 outputs
/// post-build).
///
/// Returns `Ok(())` when closed. A non-closed registry surfaces as
/// [`autobuilder_deps::Error::ClosureEscape`] wrapped in
/// [`Error::Deps`], whose message names every `recipe -> escaping
/// manifest` pair. The caller chooses warn-vs-fail: log the error for a
/// pre-round pre-flight, or propagate it to fail a round.
pub fn check_bootstrap_closed(registry: &Registry, buildroot_root: &Path) -> Result<(), Error> {
    let resolver = RepoManifestResolver::from_repo_root(buildroot_root)?;
    autobuilder_deps::check_closed(registry, &resolver)?;
    Ok(())
}

/// Like [`check_bootstrap_closed`] but resolves against a priority chain
/// of repo roots (highest first) -- the layered buildroot a real build
/// sees, e.g. `[stage-dev, stage0]`. This is the faithful form: it
/// resolves each build-dep's closure across the native outputs *and* the
/// seed underneath, so an escape names a package the build actually
/// pulled from the seed and that no registry recipe rebuilds.
pub fn check_bootstrap_closed_chain(registry: &Registry, roots: &[&Path]) -> Result<(), Error> {
    let resolver = RepoManifestResolver::from_repo_roots(roots, false)?;
    autobuilder_deps::check_closed(registry, &resolver)?;
    Ok(())
}

/// The faithful closed-set check: resolve every recipe's declared build
/// closure against the **native output repo alone** (`native_root` --
/// `stage-dev`, or `bootstrap-stage1` once the round runs), with no seed
/// in the index. This models stage2's all-native buildroot, the state
/// the closed-set check exists to prove we can reach.
///
/// Unlike the chain forms, a build-dep whose closure the registry can't
/// satisfy surfaces as an escape naming the missing capability (the
/// resolver's `surface_failures` mode), rather than being shadowed by a
/// newer seed copy. This is the form that does not throw the
/// perl-interpreter-style false positive: our `perl` ships `/usr/bin/perl`,
/// so a native-only resolution of a perl-needing closure succeeds and
/// never reaches for the seed.
pub fn check_native_closed(registry: &Registry, native_root: &Path) -> Result<(), Error> {
    let resolver = RepoManifestResolver::from_repo_roots(&[native_root], true)?;
    autobuilder_deps::check_closed(registry, &resolver)?;
    Ok(())
}

/// Closed-set gate keyed by stage-repo *name* -- the form both call
/// sites use, resolving `repo_name` against the configured
/// `stage_repos`. The repo decides the meaning:
///
/// - **P1 pre-flight (converge loop):** point at the bootstrap
///   registry's `buildroot_repo` (the stage0 seed) and map any `Err`
///   to a non-fatal warning. Cheap and early, but the seed's metadata
///   is the upstream's, so it over-reports.
/// - **P2 round gate (round-driver):** point at the registry's
///   stage1-output repo and `?`-propagate -- a genuine escape against
///   urlinux's own metadata fails the round before stage2.
///
/// Same function, opposite caller policy (warn vs propagate). Returns
/// [`Error::ClosedCheck`] if `repo_name` is not a configured stage repo,
/// or [`Error::Deps`] wrapping `ClosureEscape` when the registry is not
/// closed against it.
pub fn check_round_closed(
    registry: &Registry,
    stage_repos: &[StageRepoConfig],
    repo_name: &str,
) -> Result<(), Error> {
    let repo = stage_repos
        .iter()
        .find(|s| s.name == repo_name)
        .ok_or_else(|| Error::ClosedCheck {
            message: format!("{repo_name} is not a configured stage repo"),
        })?;
    check_bootstrap_closed(registry, &repo.root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use pkg_format::{
        Capability, Deps, Drops, License, Manifest, Meta, MultiInstallable, PackageHeader,
        PayloadRef, ProvideAttrs, Signature,
    };

    fn mani(name: &str, subpkg: &str, requires: &[&str], provides: &[&str]) -> Manifest {
        let mut req: BTreeMap<Capability, String> = BTreeMap::new();
        for s in requires {
            req.insert(Capability::soname(*s), String::new());
        }
        let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
        for s in provides {
            prov.insert(Capability::soname(*s), ProvideAttrs {});
        }
        Manifest {
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: req,
                provides: prov,
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: vec![],
            },
            meta: Meta::default(),
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn write_pkg_meta(root: &Path, m: &Manifest) {
        let p = repo_layout::pkgs_path(
            root,
            &m.package.name,
            &m.package.subpkg,
            &m.package.version,
            m.package.release as u64,
            &m.package.arch,
        );
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, pkg_format::write(m)).unwrap();
    }

    #[test]
    fn resolve_surfaces_transitive_requires() {
        let index = RepoIndex::from_manifests(vec![
            mani("foo", "bin", &["libfoo.so.1"], &[]),
            mani("libfoo", "lib", &[], &["libfoo.so.1"]),
        ]);
        let r = RepoManifestResolver { index, surface_failures: false };
        let mut got: Vec<String> = r
            .resolve(&"foo".into())
            .unwrap()
            .into_iter()
            .map(|m| format!("{}/{}", m.name, m.subpackage))
            .collect();
        got.sort();
        assert_eq!(got, vec!["foo/bin".to_string(), "libfoo/lib".to_string()]);
    }

    #[test]
    fn resolve_skips_debug_subpkg_goals() {
        // foo/debug pulls a debug-only lib. Resolving "foo" must not goal
        // the debug subpkg, so that lib never enters the closure.
        let index = RepoIndex::from_manifests(vec![
            mani("foo", "bin", &[], &[]),
            mani("foo", "debug", &["libdebugonly.so.1"], &[]),
            mani("libdebugonly", "lib", &[], &["libdebugonly.so.1"]),
        ]);
        let r = RepoManifestResolver { index, surface_failures: false };
        let got: Vec<String> = r
            .resolve(&"foo".into())
            .unwrap()
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert!(!got.contains(&"libdebugonly".to_string()), "got {got:?}");
    }

    #[test]
    fn resolve_carries_release_from_index() {
        let mut m = mani("foo", "bin", &[], &[]);
        m.package.release = 7;
        let index = RepoIndex::from_manifests(vec![m]);
        let r = RepoManifestResolver { index, surface_failures: false };
        let out = r.resolve(&"foo".into()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].release, 7);
    }

    #[test]
    fn resolve_unknown_name_is_empty() {
        let index = RepoIndex::from_manifests(vec![mani("foo", "bin", &[], &[])]);
        let r = RepoManifestResolver { index, surface_failures: false };
        assert!(r.resolve(&"ghost".into()).unwrap().is_empty());
    }

    #[test]
    fn read_repo_manifests_roundtrips_pkg_meta() {
        let d = tempfile::tempdir().unwrap();
        write_pkg_meta(d.path(), &mani("foo", "bin", &[], &[]));
        write_pkg_meta(d.path(), &mani("libfoo", "lib", &[], &["libfoo.so.1"]));
        let mut got: Vec<String> = read_repo_manifests(d.path())
            .unwrap()
            .into_iter()
            .map(|m| m.package.name)
            .collect();
        got.sort();
        assert_eq!(got, vec!["foo".to_string(), "libfoo".to_string()]);
    }

    #[test]
    fn read_repo_manifests_errors_when_no_pkgs_dir() {
        let d = tempfile::tempdir().unwrap();
        match read_repo_manifests(d.path()) {
            Err(Error::ClosedCheck { .. }) => {}
            other => panic!("expected ClosedCheck, got {other:?}"),
        }
    }
}
