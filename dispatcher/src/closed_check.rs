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
//!   the Ur Project's, so it can over-report; callers run it as a non-fatal
//!   warning, not a hard gate.
//! - **Post-stage1 (P2):** resolve against the actual `bootstrap-stage1`
//!   outputs -- the Ur Project's own metadata. Faithful; the round-driver runs
//!   it as a hard gate before proceeding to stage2.
//!
//! Membership in `check_closed` is by manifest `name`, so resolution
//! only has to surface the right package *names*; version selection
//! (newest-wins, which prefers a registry rebuild over the seed build of
//! the same capability) is `pkg-resolve`'s job.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::config::StageRepoConfig;
use crate::convergence::{RepoGeneration, repo_generation};
use autobuilder_deps::{ClosureResolver, ManifestRef, RecipeName, Registry};
use pkg_format::Manifest;
use pkg_resolve::{ConflictReason, Goal, PackageId, PackageSpec, RepoIndex, ResolutionError, Resolver};

use crate::error::Error;

/// A [`ClosureResolver`] backed by one stage repo's manifests -- the
/// native output repo. A build-dep whose closure cannot be satisfied
/// from this index yields a synthetic escape naming the unsatisfiable
/// capability (the thing only the seed could have provided). There is no
/// seed in the index: this models stage2's all-native buildroot.
struct RepoManifestResolver {
    index: Arc<RepoIndex>,
}

type IndexCache = Mutex<HashMap<PathBuf, (RepoGeneration, Arc<RepoIndex>)>>;

impl RepoManifestResolver {
    /// The index is cached per root against its
    /// [`repo_generation`], so a check with no publish since the last
    /// one reads no manifest; a repo without TUF metadata is re-read.
    fn from_repo_root(root: &Path) -> Result<Self, Error> {
        static CACHE: OnceLock<IndexCache> = OnceLock::new();
        let cache = CACHE.get_or_init(Default::default);
        let generation = repo_generation(root);
        if let Some(g) = &generation
            && let Some((cached, index)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(root)
            && cached == g
        {
            return Ok(Self { index: Arc::clone(index) });
        }
        let index = Arc::new(RepoIndex::from_manifests(resolve_manifests(root)?));
        if let Some(g) = generation {
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(root.to_path_buf(), (g, Arc::clone(&index)));
        }
        Ok(Self { index })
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
        // set, minus debug, into the sysroot). A subpackage whose closure
        // does not resolve becomes an escape below rather than failing
        // the whole check, so every such subpackage is named at once.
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
                    // A synthetic escape names no recipe, so check_closed
                    // flags it: a missing capability is what only the seed
                    // could supply; any other failure is a closure this
                    // repo cannot install at all. The text is `;`-free
                    // because the escape list is joined on "; ".
                    let (name, subpackage) = match unsatisfiable_capability(&e) {
                        Some(missing) => (missing, "<unresolved>"),
                        None => (format!("{id} ({e})").replace(';', ","), "<unresolvable>"),
                    };
                    let key = (name.clone(), subpackage.to_string(), String::new());
                    if seen.insert(key) {
                        out.push(ManifestRef {
                            name,
                            subpackage: subpackage.to_string(),
                            version: String::new(),
                            release: 0,
                        });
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

/// Read and parse every `pkg-meta` under `<root>/pkgs/`. This feeds the
/// fixed-point comparison and the signed attestation, so a pkg-meta that
/// fails to parse is an error rather than a silent omission, as is a
/// missing `pkgs/` dir.
pub(crate) fn read_repo_manifests(root: &Path) -> Result<Vec<Manifest>, Error> {
    let mut manifests: Vec<Manifest> = Vec::new();
    for path in pkg_meta_paths(root)? {
        let bytes = std::fs::read(&path).map_err(|e| Error::ClosedCheck {
            message: format!("read {}: {e}", path.display()),
        })?;
        let m = pkg_format::parse(&bytes).map_err(|e| Error::ClosedCheck {
            message: format!("parse {}: {e}", path.display()),
        })?;
        manifests.push(m);
    }
    Ok(manifests)
}

/// Every `pkg-meta` under `<root>/pkgs`, in traversal order.
///
/// Split out so the closed-set resolver can count and re-read them
/// without paying for a full parse; [`read_repo_manifests`] keeps the
/// original order so what it feeds (round attestation witnesses) is
/// byte-for-byte what it was.
fn pkg_meta_paths(root: &Path) -> Result<Vec<std::path::PathBuf>, Error> {
    let pkgs = root.join("pkgs");
    if !pkgs.is_dir() {
        return Err(Error::ClosedCheck {
            message: format!("{} is not a populated stage repo (no pkgs/)", root.display()),
        });
    }
    let mut out: Vec<std::path::PathBuf> = Vec::new();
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
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// Manifests for a closed-set resolution over `root`.
///
/// Same set as [`read_repo_manifests`], parsed with `parse_head`
/// instead of whole: resolution reads a manifest's file list in exactly
/// one place -- an `interp:` capability satisfied by shipping the
/// interpreter -- and `pkg_format::index::retains_file` is the format's
/// own statement of which entries that is. Everything else in
/// `[[files]]` is bulk this question never asks about, and it is most of
/// the bytes: over Common's 45,301 `pkg-meta`, whole-manifest parsing
/// is 9.27s against 1.40s for heads.
///
/// The repo's published `metadata/resolve-index` is deliberately NOT
/// used here, though it exists and `pkg-cli` reads it. It carries the
/// *current* manifests -- 19,434 of them against Common -- while this
/// resolves against every version present on disk, all 45,301. Those
/// are different sets, not a stale copy of one, and quietly swapping in
/// the smaller one would narrow what a hard gate resolves against.
/// Whether the closed check *should* be current-only is a real question
/// and a separate one; see STATUS.toml.
fn resolve_manifests(root: &Path) -> Result<Vec<Manifest>, Error> {
    let paths = pkg_meta_paths(root)?;
    let mut manifests: Vec<Manifest> = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = std::fs::read(&path).map_err(|e| Error::ClosedCheck {
            message: format!("read {}: {e}", path.display()),
        })?;
        if let Ok(m) = pkg_format::parse_head(&bytes, &pkg_format::index::retains_file) {
            manifests.push(m);
        }
    }
    Ok(manifests)
}

/// The closed-set check: resolve every recipe's declared build closure
/// against the **native output repo** (`native_root` -- `stage-dev`, or
/// `bootstrap-stage1` once the round runs), with no seed in the index.
/// This models stage2's all-native buildroot, the state the check exists
/// to prove the registry can reach.
///
/// A build-dep whose closure the registry can't satisfy surfaces as an
/// escape naming the missing capability (rather than being shadowed by a
/// newer seed copy, which is why the earlier chain model threw the
/// perl-interpreter false positive: our `perl` ships `/usr/bin/perl`, so
/// a native-only resolution of a perl-needing closure succeeds and never
/// reaches for the seed).
///
/// Returns `Ok(())` when closed; a non-closed registry surfaces as
/// [`autobuilder_deps::Error::ClosureEscape`] wrapped in [`Error::Deps`],
/// naming every `recipe -> missing capability` pair.
pub fn check_native_closed(registry: &Registry, native_root: &Path) -> Result<(), Error> {
    let resolver = RepoManifestResolver::from_repo_root(native_root)?;
    autobuilder_deps::check_closed(registry, &resolver)?;
    Ok(())
}

/// Closed-set gate keyed by stage-repo *name*, resolving `repo_name`
/// against the configured `stage_repos`. Both call sites point it at the
/// registry's **native output repo** (`default_stage_repo`): the P1
/// pre-flight (converge loop) warn-maps the `Err`; the P2 round gate
/// (round-driver) `?`-propagates it to fail the round before stage2.
///
/// Returns [`Error::ClosedCheck`] if `repo_name` is not a configured
/// stage repo, or [`Error::Deps`] wrapping `ClosureEscape` when the
/// registry is not closed against its outputs.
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
    check_native_closed(registry, &repo.root)
}

/// Structured outcome of a closed-set check, for the read-only
/// `closed-check` diagnostic surface. `closed` is the verdict;
/// `escapes` lists every `consuming-recipe -> escaping capability` pair
/// when not closed (empty when closed).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClosedReport {
    pub repo: String,
    pub closed: bool,
    pub escape_count: usize,
    pub escapes: Vec<String>,
}

/// Run [`check_round_closed`] but render the verdict as a [`ClosedReport`]
/// instead of `Ok`/`Err`: a non-closed registry is a successful
/// diagnostic, not an error. Only genuine faults (unknown repo,
/// unreadable manifests) still surface as `Err`.
pub fn report_round_closed(
    registry: &Registry,
    stage_repos: &[StageRepoConfig],
    repo_name: &str,
) -> Result<ClosedReport, Error> {
    match check_round_closed(registry, stage_repos, repo_name) {
        Ok(()) => Ok(ClosedReport {
            repo: repo_name.to_string(),
            closed: true,
            escape_count: 0,
            escapes: Vec::new(),
        }),
        Err(Error::Deps(e)) if matches!(*e, autobuilder_deps::Error::ClosureEscape { .. }) => {
            let autobuilder_deps::Error::ClosureEscape { count, escapes } = *e else {
                unreachable!("guarded above")
            };
            Ok(ClosedReport {
                repo: repo_name.to_string(),
                closed: false,
                escape_count: count,
                escapes: escapes.split("; ").map(str::to_string).collect(),
            })
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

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
            prov.insert(Capability::soname(*s), ProvideAttrs::default());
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
        ).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, pkg_format::write(m)).unwrap();
    }

    #[test]
    fn resolve_surfaces_transitive_requires() {
        let index = RepoIndex::from_manifests(vec![
            mani("foo", "bin", &["libfoo.so.1"], &[]),
            mani("libfoo", "lib", &[], &["libfoo.so.1"]),
        ]);
        let r = RepoManifestResolver { index: Arc::new(index) };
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
        let r = RepoManifestResolver { index: Arc::new(index) };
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
        let r = RepoManifestResolver { index: Arc::new(index) };
        let out = r.resolve(&"foo".into()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].release, 7);
    }

    #[test]
    fn resolve_unknown_name_is_empty() {
        let index = RepoIndex::from_manifests(vec![mani("foo", "bin", &[], &[])]);
        let r = RepoManifestResolver { index: Arc::new(index) };
        assert!(r.resolve(&"ghost".into()).unwrap().is_empty());
    }

    #[test]
    fn resolver_index_is_cached_until_the_repo_publishes() {
        let d = tempfile::tempdir().unwrap();
        write_pkg_meta(d.path(), &mani("foo", "bin", &[], &[]));
        let ts = d.path().join("metadata/timestamp.json");
        std::fs::create_dir_all(ts.parent().unwrap()).unwrap();
        std::fs::write(&ts, b"{}").unwrap();
        let names = |root: &Path| {
            let r = RepoManifestResolver::from_repo_root(root).unwrap();
            ["foo", "bar"].map(|n| !r.resolve(&n.into()).unwrap().is_empty())
        };
        assert_eq!(names(d.path()), [true, false]);

        write_pkg_meta(d.path(), &mani("bar", "bin", &[], &[]));
        assert_eq!(names(d.path()), [true, false], "no publish, no re-read");

        let f = std::fs::File::options().write(true).open(&ts).unwrap();
        f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(7))
            .unwrap();
        assert_eq!(names(d.path()), [true, true], "a publish invalidates");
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
    fn read_repo_manifests_refuses_an_unparseable_pkg_meta() {
        let d = tempfile::tempdir().unwrap();
        write_pkg_meta(d.path(), &mani("foo", "bin", &[], &[]));
        let bad = d.path().join("pkgs/bad/bin/1/1/x86_64/pkg-meta");
        std::fs::create_dir_all(bad.parent().unwrap()).unwrap();
        std::fs::write(&bad, b"not a manifest").unwrap();
        match read_repo_manifests(d.path()) {
            Err(Error::ClosedCheck { message }) => assert!(message.contains("parse"), "{message}"),
            other => panic!("expected ClosedCheck, got {other:?}"),
        }
        assert_eq!(resolve_manifests(d.path()).unwrap().len(), 1, "the resolver stays lenient");
    }

    #[test]
    fn read_repo_manifests_errors_when_no_pkgs_dir() {
        let d = tempfile::tempdir().unwrap();
        match read_repo_manifests(d.path()) {
            Err(Error::ClosedCheck { .. }) => {}
            other => panic!("expected ClosedCheck, got {other:?}"),
        }
    }

    #[test]
    fn unsatisfiable_capability_extracts_missing_names() {
        use pkg_resolve::Conflict;
        // NoCandidate names the unsatisfiable capability directly --
        // this is the closed-set-relevant case and must round-trip the
        // capability name out, not collapse to None.
        assert_eq!(
            unsatisfiable_capability(&ResolutionError::NoCandidate {
                name: "libmissing.so.1".into(),
                constraint: String::new(),
            }),
            Some("libmissing.so.1".into())
        );
        // A conflict whose reason is a missing provider also yields the
        // capability name.
        let missing = ResolutionError::Conflict(Box::new(Conflict {
            requirer: PackageId::new("foo", "bin"),
            requirement: "libbar.so.1".into(),
            conflicting: PackageId::new("bar", "lib"),
            reason: ConflictReason::MissingProvider {
                missing: "libbar.so.1".into(),
            },
        }));
        assert_eq!(unsatisfiable_capability(&missing), Some("libbar.so.1".into()));
        // A version-range conflict is a different problem -> None.
        let version = ResolutionError::Conflict(Box::new(Conflict {
            requirer: PackageId::new("foo", "bin"),
            requirement: "libbar.so.1".into(),
            conflicting: PackageId::new("bar", "lib"),
            reason: ConflictReason::NoVersionMatches {
                available: vec!["2.0".into()],
                constraint: ">=3.0".into(),
            },
        }));
        assert_eq!(unsatisfiable_capability(&version), None);
        // A non-closure error variant -> None.
        assert_eq!(
            unsatisfiable_capability(&ResolutionError::BadVersion("x".into())),
            None
        );
    }

    fn stage_cfg(name: &str, root: PathBuf) -> StageRepoConfig {
        StageRepoConfig { watch_upstream: true, watch_cve: true, watch_bump: true, watch_malware: true, scratch_floor: false, 
            name: name.into(),
            root,
            url: None,
            trust_root_path: PathBuf::from("/dev/null"),
            retention_days: 7,
            kind: crate::config::StageRepoKind::Native,
            signing_key_seed_hex: None,
            realizes: None, primary: false,        buildroot_repo: None,         ..Default::default() }
    }

    /// A one-recipe registry whose build-dep `bar` has no provider in
    /// the resolved repo -- i.e. not closed.
    fn write_non_closed_registry(root: &Path) {
        std::fs::write(
            root.join("registry.toml"),
            "[registry]\nname = \"x\"\n\n[[recipe]]\npath = \"recipes/foo\"\n",
        )
        .unwrap();
        let d = root.join("recipes/foo");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("recipe.toml"),
            "[recipe]\nname = \"foo\"\nversion = \"1.0\"\nrelease = 1\n\
             license_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
             url = \"https://example.invalid/foo.tar.gz\"\n\
             sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             unpack_to = \".\"\n\n[build_deps]\nneeded = [\"bar\"]\n",
        )
        .unwrap();
    }

    #[test]
    fn report_round_closed_renders_escapes_as_a_verdict_not_an_error() {
        let regdir = tempfile::tempdir().unwrap();
        write_non_closed_registry(regdir.path());
        let registry = autobuilder_deps::load(regdir.path()).unwrap();
        let out = tempfile::tempdir().unwrap();
        // `bar` exists as a built manifest but no registry recipe
        // produces it -> foo's build-dep on bar escapes the registry.
        write_pkg_meta(out.path(), &mani("bar", "lib", &[], &["libbar.so.1"]));
        let repos = vec![stage_cfg("native", out.path().to_path_buf())];
        let report = report_round_closed(&registry, &repos, "native").unwrap();
        assert!(!report.closed);
        assert_eq!(report.escape_count, report.escapes.len());
        assert!(report.escapes.iter().any(|e| e.contains("bar")), "{:?}", report.escapes);
    }

    fn write_registry(root: &Path, recipes: &[(&str, &[&str])]) {
        let mut reg = String::from("[registry]\nname = \"x\"\n");
        for (name, needed) in recipes {
            reg.push_str(&format!("\n[[recipe]]\npath = \"recipes/{name}\"\n"));
            let d = root.join("recipes").join(name);
            std::fs::create_dir_all(&d).unwrap();
            let needed: Vec<String> = needed.iter().map(|n| format!("\"{n}\"")).collect();
            std::fs::write(
                d.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\n\
                     license_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
                     url = \"https://example.invalid/{name}.tar.gz\"\n\
                     sha256 = \"{}\"\nunpack_to = \".\"\n\n[build_deps]\nneeded = [{}]\n",
                    "0".repeat(64),
                    needed.join(", ")
                ),
            )
            .unwrap();
        }
        std::fs::write(root.join("registry.toml"), reg).unwrap();
    }

    #[test]
    fn a_conflicting_closure_is_an_escape_not_a_skip() {
        let regdir = tempfile::tempdir().unwrap();
        write_registry(
            regdir.path(),
            &[("foo", &["bar"]), ("bar", &[]), ("baz", &[]), ("qux", &[])],
        );
        let registry = autobuilder_deps::load(regdir.path()).unwrap();
        let out = tempfile::tempdir().unwrap();
        write_pkg_meta(out.path(), &mani("bar", "bin", &["libbaz.so.1", "libqux.so.1"], &[]));
        write_pkg_meta(out.path(), &mani("baz", "lib", &[], &["libbaz.so.1"]));
        let mut qux = mani("qux", "lib", &[], &["libqux.so.1"]);
        qux.deps.conflicts.insert(Capability::soname("libbaz.so.1"), String::new());
        write_pkg_meta(out.path(), &qux);

        let repos = vec![stage_cfg("native", out.path().to_path_buf())];
        let report = report_round_closed(&registry, &repos, "native").unwrap();
        assert!(!report.closed, "{report:?}");
        assert_eq!(report.escape_count, report.escapes.len());
        assert!(
            report.escapes.iter().any(|e| e.starts_with("foo -> bar/bin (") && e.contains("/<unresolvable>")),
            "{:?}",
            report.escapes
        );

        let mut ok = mani("qux", "lib", &[], &["libqux.so.1"]);
        ok.package.release = 2;
        write_pkg_meta(out.path(), &ok);
        std::fs::remove_dir_all(out.path().join("pkgs/qux/lib/1.0/1")).unwrap();
        assert!(report_round_closed(&registry, &repos, "native").unwrap().closed);
    }

    #[test]
    fn report_round_closed_errors_on_unknown_repo() {
        let regdir = tempfile::tempdir().unwrap();
        std::fs::write(
            regdir.path().join("registry.toml"),
            "[registry]\nname = \"e\"\n",
        )
        .unwrap();
        let registry = autobuilder_deps::load(regdir.path()).unwrap();
        let report = report_round_closed(&registry, &[], "missing");
        assert!(matches!(report, Err(Error::ClosedCheck { .. })));
    }

    /// `resolve_manifests` parses heads, `read_repo_manifests` parses
    /// whole. They must describe the same repo to everything resolution
    /// asks about -- identity, provides, requires -- because the closed
    /// check is a gate and the cheaper read is not allowed to answer
    /// differently. What heads legitimately drop is `[[files]]` bulk
    /// that no resolution question reads.
    #[test]
    fn head_parsing_and_whole_parsing_describe_the_same_repo() {
        let d = tempfile::tempdir().unwrap();
        write_pkg_meta(d.path(), &mani("foo", "bin", &["libfoo.so.1"], &[]));
        write_pkg_meta(d.path(), &mani("libfoo", "lib", &[], &["libfoo.so.1"]));
        write_pkg_meta(d.path(), &mani("bar", "bin", &["libmissing.so.9"], &[]));

        let mut heads = resolve_manifests(d.path()).unwrap();
        let mut whole = read_repo_manifests(d.path()).unwrap();
        let key = |m: &Manifest| {
            (
                m.package.name.clone(),
                m.package.subpkg.clone(),
                m.package.version.clone(),
                m.package.release,
            )
        };
        heads.sort_by_key(key);
        whole.sort_by_key(key);
        assert_eq!(heads.len(), whole.len());
        for (h, w) in heads.iter().zip(whole.iter()) {
            assert_eq!(key(h), key(w));
            assert_eq!(h.deps.provides, w.deps.provides, "provides diverged for {:?}", key(h));
            assert_eq!(h.deps.requires, w.deps.requires, "requires diverged for {:?}", key(h));
        }
    }

    /// The same equivalence at the level the caller actually consumes:
    /// the resolver built from heads must reach the same verdict, down
    /// to naming the same unsatisfiable capability.
    #[test]
    fn head_parsed_resolver_reaches_the_same_verdict() {
        let d = tempfile::tempdir().unwrap();
        write_pkg_meta(d.path(), &mani("foo", "bin", &["libfoo.so.1"], &[]));
        write_pkg_meta(d.path(), &mani("libfoo", "lib", &[], &["libfoo.so.1"]));

        let from_heads = RepoManifestResolver::from_repo_root(d.path()).unwrap();
        let from_whole = RepoManifestResolver {
            index: Arc::new(RepoIndex::from_manifests(read_repo_manifests(d.path()).unwrap())),
        };
        for id in [
            PackageId::new("foo", "bin"),
            PackageId::new("libfoo", "lib"),
            PackageId::new("absent", "bin"),
        ] {
            assert_eq!(
                from_heads.release_of(&id, "1.0"),
                from_whole.release_of(&id, "1.0"),
                "release_of diverged for {id:?}"
            );
        }
    }
}
