//! Does every `rustlib:` require in a closure's members resolve against what
//! that closure will actually publish?
//!
//! A `rustlib:` require is an exact metadata-hash match with no compatible
//! fallback, so re-cutting a crate strands every consumer still naming the
//! old hash. The promotion gate asks this question
//! ([`crate::promote`]'s `refuse_on_stranded_rustlib_consumers`), but only at
//! accept time and only for targets still `Proposed` -- so a closure whose
//! members are all accepted reports nothing gated and is blind exactly when
//! the flush is imminent. This is the same question asked over members in any
//! state, as a read.
//!
//! Three kinds, because the repair differs:
//!
//! - `absent` -- nothing in the resolved view provides that crate ident at
//!   all. The crate package is gone, not rehashed: file the crate.
//! - `stale` -- the ident is provided, but no provider offers the exact hash
//!   the consumer linked. The consumer built before its dependency was
//!   re-cut; rebuild the consumer. This is a refused flush.
//! - `wrong-line` -- the hash the consumer linked *is* currently provided,
//!   but by a package other than the one its recipe declared in
//!   `[build_deps]`. Two coexisting semver lines of a crate share an ident,
//!   and a probe that bound the bare line instead of the declared
//!   `-<maj>_<min>` one compiles cleanly, so nothing complains. It resolves;
//!   it is still wrong, and it needs a rebuild on a builder that binds
//!   `--extern` to the declared line.
//!
//! The resolved view is assembled the way the build assembles it: the
//! closure store first, then the closure's own stage repo and its floor
//! chain, with the first root carrying a recipe owning it outright. That
//! masking is not cosmetic -- it is what turns a published repo's older
//! build into a non-provider the moment the store holds a newer one, and it
//! is why unioning the roots (what the gate's overlay scan does) reports a
//! stranded consumer as fine. See
//! `dispatcher::worker_pipeline::build_pinned_candidate_index`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::error::Error;
use crate::model::TargetState;

/// A member whose `rustlib:` require does not resolve against the declared
/// provider's current hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftRow {
    pub package: String,
    pub state: &'static str,
    /// The `rustlib:` capability name -- the crate ident, not a package name.
    pub ident: String,
    /// The exact hash the member's build linked.
    pub requires: String,
    /// The package its recipe declared for this ident, when exactly one
    /// declared `[build_deps]` entry provides it.
    pub declared: Option<String>,
    /// What `declared` currently provides for this ident.
    pub provides: Option<String>,
    pub kind: &'static str,
    /// For `wrong-line`: the package that does provide `requires` today.
    pub bound: Option<String>,
    /// Every provider of `ident` in the resolved view, as (package, hash).
    pub providers: Vec<(String, String)>,
    /// Whether a build would still resolve this edge. False for `stale` and
    /// `absent` -- those are a refused flush; true for `wrong-line`, which
    /// is why it goes unnoticed.
    pub resolves: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub closure: String,
    /// The resolved view's roots, highest precedence first.
    pub roots: Vec<String>,
    /// Non-abandoned members of the closure.
    pub members: usize,
    /// Members with no build in the resolved view yet, so nothing to check.
    pub unbuilt: usize,
    /// `rustlib:` require edges examined, not packages.
    pub checked: usize,
    /// `pkg-meta` heads opened to answer this.
    pub heads_read: usize,
    pub drift: Vec<DriftRow>,
}

const WRONG_LINE: &str = "wrong-line";
const STALE: &str = "stale";
const ABSENT: &str = "absent";

/// Roots for `closure`, highest precedence first: its store, then its target
/// stage repo and that repo's floor chain.
///
/// The store is included only when it has a `pkgs/` tree, matching
/// `assemble_overlay_repos`: an empty store must not shadow the repos.
fn resolved_roots(ctx: &crate::decision::DecisionCtx<'_>, closure: &crate::rows::Closure) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dirs) = ctx.data_dirs {
        let store = dirs.closure_store(&closure.name);
        if store.join("pkgs").is_dir() {
            roots.push(store);
        }
    }
    roots.extend(crate::decision::closure_stage_roots(
        &ctx.registry_set,
        closure.registry.as_deref(),
        ctx.topology.as_ref(),
    ));
    roots
}

/// The `[build_deps]` package names a recipe declares, `needed` and
/// `host_only` alike, with any `/<subpkg>` coordinate stripped. Empty when
/// the recipe cannot be read -- a member whose candidate dir was reaped
/// still gets checked, it just cannot be told `wrong-line` from `stale`.
fn declared_build_deps(recipe_dir: Option<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(dir) = recipe_dir else {
        return out;
    };
    let Ok(text) = std::fs::read_to_string(PathBuf::from(dir).join("recipe.toml")) else {
        return out;
    };
    let Ok(doc) = text.parse::<toml::Value>() else {
        return out;
    };
    let Some(bd) = doc.get("build_deps") else {
        return out;
    };
    for key in ["needed", "host_only"] {
        for entry in bd.get(key).and_then(|v| v.as_array()).into_iter().flatten() {
            if let Some(s) = entry.as_str() {
                out.insert(s.split('/').next().unwrap_or(s).to_string());
            }
        }
    }
    out
}

pub fn check(ctx: &crate::decision::DecisionCtx<'_>, closure_name: &str) -> Result<Report, Error> {
    let Some(closure) = ctx.journal.closure_by_name(closure_name)? else {
        return Err(Error::ConfigInvalid {
            field: "closure",
            reason: format!("no such closure: {closure_name}"),
        });
    };
    let roots = resolved_roots(ctx, &closure);
    let scan = crate::abi_index::resolved_rustlib_scan(&roots);

    // Abandoned members never land, so they are neither consumers nor
    // providers of the set being flushed -- the same exclusion `lands_with`
    // makes.
    let members: Vec<crate::rows::Target> = ctx
        .journal
        .all_targets_in_closure(&closure.id)?
        .into_iter()
        .filter(|t| t.state != TargetState::Abandoned)
        .collect();

    let mut report = Report {
        closure: closure.name.clone(),
        roots: roots.iter().map(|r| r.display().to_string()).collect(),
        members: members.len(),
        unbuilt: 0,
        checked: 0,
        heads_read: scan.heads_read,
        drift: Vec::new(),
    };

    for target in &members {
        let Some(reqs) = scan.requires.get(&target.name) else {
            if !scan.source.contains_key(&target.name) {
                report.unbuilt += 1;
            }
            continue;
        };
        let declared = declared_build_deps(target.recipe_path.as_deref());
        for (ident, want) in reqs {
            report.checked += 1;
            let empty = BTreeMap::new();
            let providers = scan.providers.get(ident).unwrap_or(&empty);
            let offered = providers.iter().find(|(_, tok)| *tok == want).map(|(p, _)| p.clone());
            let mut declaring = providers.keys().filter(|p| declared.contains(*p));
            let line = match (declaring.next(), declaring.next()) {
                (Some(one), None) => Some(one.clone()),
                _ => None,
            };
            let kind = match (&line, &offered) {
                // The declared line still offers exactly what was linked.
                (Some(l), Some(o)) if l == o => continue,
                // Linked a hash some other package provides: it resolves,
                // against the wrong semver line.
                (Some(_), Some(_)) => WRONG_LINE,
                _ if offered.is_some() => continue,
                _ if providers.is_empty() => ABSENT,
                _ => STALE,
            };
            report.drift.push(DriftRow {
                package: target.name.clone(),
                state: target.state.as_str(),
                ident: ident.clone(),
                requires: want.clone(),
                provides: line.as_ref().and_then(|l| providers.get(l).cloned()),
                declared: line,
                kind,
                bound: offered,
                providers: providers.iter().map(|(p, t)| (p.clone(), t.clone())).collect(),
                resolves: kind == WRONG_LINE,
            });
        }
    }
    Ok(report)
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use pkg_format::{
        Capability, Deps, Drops, License, Manifest, MultiInstallable, PackageHeader,
        PayloadRef, ProvideAttrs, Signature,
    };

    fn test_manifest(
        recipe: &str,
        version: &str,
        release: u32,
        requires: BTreeMap<Capability, String>,
        provides: BTreeMap<Capability, ProvideAttrs>,
    ) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.to_string(),
                subpkg: "rustlib".to_string(),
                version: version.to_string(),
                release,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps { requires, provides, conflicts: BTreeMap::new() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".to_string(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".to_string(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    /// `<root>/pkgs/<recipe>/rustlib/<version>/<release>/x86_64/pkg-meta`,
    /// with the crate `rustlib:` requires and provides the test asks for.
    pub(crate) fn write_rustlib_pkg(
        root: &Path,
        recipe: &str,
        version: &str,
        release: u32,
        requires: &[(&str, &str)],
        provides: &[(&str, &str)],
    ) {
        let req = requires
            .iter()
            .map(|(c, t)| (Capability::rustlib(*c), t.to_string()))
            .collect();
        let prov = provides
            .iter()
            .map(|(c, t)| (Capability::rustlib(*c), ProvideAttrs { abi: Some(t.to_string()) }))
            .collect();
        let m = test_manifest(recipe, version, release, req, prov);
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join("rustlib")
            .join(version)
            .join(release.to_string())
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::testutil::write_rustlib_pkg as write_pkg;
    use super::*;
    use crate::journal::Journal;
    use crate::layout::DataDirs;
    use crate::rows::{NewClosure, NewTarget};

    struct Fx {
        _tmp: tempfile::TempDir,
        dirs: DataDirs,
        journal: Journal,
        store: PathBuf,
    }

    /// A closure named `wave` whose store is the only resolved root: no
    /// registry set and no topology, so `closure_stage_roots` adds nothing
    /// and the test controls the whole view.
    fn fixture() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        crate::layout::init_data_dir(&dirs).unwrap();
        let journal = Journal::open_or_init(&dirs.journal_path).unwrap();
        journal
            .insert_closure(&NewClosure { name: "wave".into(), spec_path: String::new() })
            .unwrap();
        let store = dirs.closure_store("wave");
        fs::create_dir_all(store.join("pkgs")).unwrap();
        Fx { _tmp: tmp, dirs, journal, store }
    }

    impl Fx {
        /// A member of `wave` with a candidate recipe declaring `deps`.
        fn member(&self, name: &str, deps: &[&str]) {
            let closure = self.journal.closure_by_name("wave").unwrap().unwrap();
            let cand = self.dirs.candidates.join(name);
            fs::create_dir_all(&cand).unwrap();
            let needed: Vec<String> = deps.iter().map(|d| format!("\"{d}\"")).collect();
            fs::write(
                cand.join("recipe.toml"),
                format!(
                    "[recipe]\nname = \"{name}\"\nversion = \"1.0\"\nrelease = 1\n\
                     [build_deps]\nneeded = [{}]\n",
                    needed.join(", ")
                ),
            )
            .unwrap();
            self.journal
                .insert_target(&NewTarget {
                    closure_id: closure.id,
                    name: name.into(),
                    upstream: "u".into(),
                    topo_rank: 0,
                    recipe_path: Some(cand.to_str().unwrap().into()),
                })
                .unwrap();
        }

        fn run(&self) -> Report {
            let ctx = crate::decision::DecisionCtx {
                journal: &self.journal,
                pid_path: None,
                data_dirs: Some(&self.dirs),
                registry_set: crate::config::RegistrySet::default(),
                topology: None,
                malware_journal_dir: None,
                cve_journal: None,
                commit_as: None,
            };
            check(&ctx, "wave").unwrap()
        }
    }

    #[test]
    fn a_clean_closure_reports_no_drift() {
        let fx = fixture();
        write_pkg(&fx.store, "rust-miniz_oxide-0_7", "0.7.4", 3, &[], &[("miniz_oxide", "aaaa")]);
        write_pkg(&fx.store, "rust-png", "0.17.16", 2, &[("miniz_oxide", "aaaa")], &[("png", "pppp")]);
        fx.member("rust-miniz_oxide-0_7", &[]);
        fx.member("rust-png", &["rust-miniz_oxide-0_7/rustlib"]);

        let r = fx.run();
        assert_eq!(r.drift, Vec::new());
        assert_eq!((r.members, r.checked, r.unbuilt), (2, 1, 0));
    }

    #[test]
    fn a_require_on_the_bare_line_is_wrong_line() {
        let fx = fixture();
        // Both semver lines of one crate are current; the recipe declared
        // the 0_7 line but the build linked the bare line's hash.
        write_pkg(&fx.store, "rust-miniz_oxide-0_7", "0.7.4", 3, &[], &[("miniz_oxide", "aaaa")]);
        write_pkg(&fx.store, "rust-miniz_oxide", "0.8.9", 2, &[], &[("miniz_oxide", "bbbb")]);
        write_pkg(&fx.store, "rust-png", "0.17.16", 2, &[("miniz_oxide", "bbbb")], &[]);
        fx.member("rust-miniz_oxide-0_7", &[]);
        fx.member("rust-miniz_oxide", &[]);
        fx.member("rust-png", &["rust-miniz_oxide-0_7/rustlib"]);

        let r = fx.run();
        assert_eq!(r.drift.len(), 1, "{:?}", r.drift);
        let d = &r.drift[0];
        assert_eq!(d.kind, WRONG_LINE);
        assert_eq!(d.package, "rust-png");
        assert_eq!(d.ident, "miniz_oxide");
        assert_eq!(d.requires, "bbbb");
        assert_eq!(d.declared.as_deref(), Some("rust-miniz_oxide-0_7"));
        assert_eq!(d.provides.as_deref(), Some("aaaa"));
        assert_eq!(d.bound.as_deref(), Some("rust-miniz_oxide"));
        assert!(d.resolves);
    }

    #[test]
    fn a_require_on_an_earlier_release_of_the_declared_line_is_stale() {
        let fx = fixture();
        write_pkg(&fx.store, "rust-adler", "1.0.2", 3, &[], &[("adler", "newtoken")]);
        write_pkg(&fx.store, "rust-miniz_oxide-0_7", "0.7.4", 2, &[("adler", "oldtoken")], &[]);
        fx.member("rust-adler", &[]);
        fx.member("rust-miniz_oxide-0_7", &["rust-adler/rustlib"]);

        let r = fx.run();
        assert_eq!(r.drift.len(), 1, "{:?}", r.drift);
        let d = &r.drift[0];
        assert_eq!(d.kind, STALE);
        assert_eq!(d.package, "rust-miniz_oxide-0_7");
        assert_eq!(d.requires, "oldtoken");
        assert_eq!(d.declared.as_deref(), Some("rust-adler"));
        assert_eq!(d.provides.as_deref(), Some("newtoken"));
        assert_eq!(d.bound, None);
        assert!(!d.resolves);
    }

    #[test]
    fn a_require_on_an_ident_nothing_provides_is_absent() {
        let fx = fixture();
        write_pkg(&fx.store, "rust-exr", "1.73.0", 1, &[("adler", "oldtoken")], &[]);
        fx.member("rust-exr", &["rust-adler/rustlib"]);

        let r = fx.run();
        assert_eq!(r.drift.len(), 1, "{:?}", r.drift);
        let d = &r.drift[0];
        assert_eq!(d.kind, ABSENT);
        assert_eq!(d.ident, "adler");
        assert_eq!(d.declared, None);
        assert_eq!(d.providers, Vec::new());
        assert!(!d.resolves);
    }

    #[test]
    fn the_store_masks_a_published_repo_still_offering_the_old_hash() {
        // The failure the gate's union-of-roots scan cannot see: the repo
        // under the store still provides the hash the consumer linked, but
        // the store owns the recipe, so the build never sees the repo copy.
        let fx = fixture();
        let repo = fx.dirs.root.join("repo");
        fs::create_dir_all(repo.join("pkgs")).unwrap();
        write_pkg(&repo, "rust-adler", "1.0.2", 2, &[], &[("adler", "oldtoken")]);
        write_pkg(&fx.store, "rust-adler", "1.0.2", 3, &[], &[("adler", "newtoken")]);
        write_pkg(&fx.store, "rust-png", "0.17.16", 2, &[("adler", "oldtoken")], &[]);
        fx.member("rust-adler", &[]);
        fx.member("rust-png", &["rust-adler/rustlib"]);

        let scan = crate::abi_index::resolved_rustlib_scan(&[fx.store.clone(), repo.clone()]);
        assert_eq!(scan.providers["adler"].len(), 1);
        assert_eq!(scan.providers["adler"]["rust-adler"], "newtoken");

        let r = fx.run();
        assert_eq!(r.drift.len(), 1, "{:?}", r.drift);
        assert_eq!(r.drift[0].kind, STALE);
    }

    #[test]
    fn an_abandoned_member_is_not_checked() {
        let fx = fixture();
        write_pkg(&fx.store, "rust-exr", "1.73.0", 1, &[("adler", "oldtoken")], &[]);
        fx.member("rust-exr", &[]);
        let t = fx.journal.target_by_name_in_closure(
            &fx.journal.closure_by_name("wave").unwrap().unwrap().id,
            "rust-exr",
        )
        .unwrap()
        .unwrap();
        fx.journal.advance_target_state(&t.id, TargetState::Abandoned).unwrap();

        let r = fx.run();
        assert_eq!((r.members, r.checked), (0, 0));
        assert_eq!(r.drift, Vec::new());
    }

    #[test]
    fn a_member_with_no_build_counts_as_unbuilt() {
        let fx = fixture();
        fx.member("rust-png", &[]);
        let r = fx.run();
        assert_eq!((r.members, r.unbuilt, r.checked), (1, 1, 0));
    }

    #[test]
    fn an_unknown_closure_refuses() {
        let fx = fixture();
        let ctx = crate::decision::DecisionCtx {
            journal: &fx.journal,
            pid_path: None,
            data_dirs: Some(&fx.dirs),
            registry_set: crate::config::RegistrySet::default(),
            topology: None,
            malware_journal_dir: None,
            cve_journal: None,
            commit_as: None,
        };
        let err = check(&ctx, "nope").unwrap_err();
        assert!(format!("{err}").contains("no such closure"), "{err}");
    }
}
