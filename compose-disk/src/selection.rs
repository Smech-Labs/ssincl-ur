//! Turning a human selection into package ids.
//!
//! The grammar is the one an operator types at `pkg install`: `+set` for a
//! published set reference, a bare `name`, or an explicit `name/subpkg`. This
//! is what `[packages].needed` in an `image.toml` deserializes into, so the
//! descriptor never grows selection logic of its own -- see
//! `docs/design/images.md`.
//!
//! The interesting rule is what a *bare* name means. A package ships many
//! subpackages and most of them have no business in a runtime image: `debug`,
//! `source`, `man`, `dev` and friends are build- and inspection-time
//! artifacts. A bare name therefore takes only the runtime subpackages, and
//! anything outside that set has to be asked for by name.
//!
//! `server` is in that exclusion list, which surprises people. Installing
//! `openssh` to get the `ssh` client must not also start a listening daemon,
//! so `openssh/server` is spelled out when a listener is genuinely wanted.
//!
//! Lifted from `tests/live_vm_disk.rs`, with the panics turned into errors so
//! a descriptor-driven build can report a bad selection instead of aborting.

use std::collections::BTreeSet;

use pkg_resolve::{PackageId, RepoIndex};

use crate::error::Error;

/// Subpkg classes a bare name never takes; they are asked for by name. Why server, locale and
/// the interpreter classes are here: docs/design/naming.md.
pub const NON_RUNTIME: &[&str] = &[
    "debug",
    "debugsrc",
    "source",
    "man",
    "doc",
    "info",
    "lang",
    "dev",
    "staticdev",
    "server",
    "locale",
    "python",
    "perl",
    "bash",
    "lua",
];

/// Whether a bare name takes this subpkg; a variant like `lang/de` is judged by its class.
pub fn is_runtime(subpkg: &str) -> bool {
    !NON_RUNTIME.contains(&subpkg.split('/').next().unwrap_or(subpkg))
}

/// Expand a selection against the repo chain and the published sets.
///
/// Order is preserved and duplicates are dropped, so a set that overlaps an
/// explicit entry does not install anything twice or reorder the result.
pub fn expand_selection(
    selection: &[String],
    sets: &pkg_set::MergedSets,
    repo: &RepoIndex,
) -> Result<Vec<PackageId>, Error> {
    // Sets first, so a `+set` reference contributes its members in place.
    let mut specs: Vec<String> = Vec::new();
    for spec in selection {
        match pkg_set::set_ref_name(spec) {
            Some(name) => specs.extend(sets.expand(name).map_err(|e| Error::Selection {
                spec: spec.clone(),
                detail: e.to_string(),
            })?),
            None => specs.push(spec.clone()),
        }
    }

    let mut out: Vec<PackageId> = Vec::new();
    for spec in &specs {
        let (name, subpkg) = pkg_set::split_package_member(spec);
        let present: BTreeSet<&str> = repo
            .ids()
            .filter(|id| id.name == name)
            .map(|id| id.subpkg.as_str())
            .collect();
        if present.is_empty() {
            return Err(Error::Selection {
                spec: spec.clone(),
                detail: format!("no package named {name} in the repo chain"),
            });
        }

        let chosen: Vec<&str> = match subpkg {
            Some(s) => {
                if !present.contains(s) {
                    return Err(Error::Selection {
                        spec: spec.clone(),
                        detail: format!("{name} has no subpackage {s}; it ships {}", joined(&present)),
                    });
                }
                vec![s]
            }
            None => present.iter().copied().filter(|s| is_runtime(s)).collect(),
        };

        if chosen.is_empty() {
            return Err(Error::Selection {
                spec: spec.clone(),
                detail: format!(
                    "{name} expands to no runtime subpackage (ships {}); \
                     name one explicitly as {name}/<subpkg>",
                    joined(&present)
                ),
            });
        }

        for s in chosen {
            let id = PackageId::new(name, s);
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    Ok(out)
}

fn joined(present: &BTreeSet<&str>) -> String {
    present.iter().copied().collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_subpackages_are_the_ones_a_bare_name_takes() {
        for s in ["bin", "lib", "boot", "mod", "data"] {
            assert!(is_runtime(s), "{s} should be runtime");
        }
        for s in NON_RUNTIME {
            assert!(!is_runtime(s), "{s} should not be runtime");
        }
    }

    /// Installing openssh for the client must not also start a listener, so
    /// `server` is opt-in. This one is easy to "fix" by mistake.
    #[test]
    fn server_is_not_taken_by_a_bare_name() {
        assert!(!is_runtime("server"));
    }

    /// Every set names bare glibc; taking each compiled locale with it is 930 MB.
    #[test]
    fn compiled_locales_are_not_taken_by_a_bare_name() {
        assert!(!is_runtime("locale/en_US"));
        assert!(!is_runtime("locale/sr_RS-latin"));
        assert!(is_runtime("locales"));
    }

    /// A nested subpkg name is judged by its first component, so a variant of
    /// an excluded family is still excluded.
    #[test]
    fn nested_subpackage_names_are_judged_by_their_family() {
        assert!(!is_runtime("debug/split"));
        assert!(!is_runtime("lang/de"));
        assert!(is_runtime("bin/extra"));
    }

    /// An empty repo cannot satisfy anything, and the error names the spec
    /// rather than failing anonymously.
    #[test]
    fn an_unknown_name_is_reported_with_the_spec_that_asked_for_it() {
        let repo = RepoIndex::new();
        let sets = pkg_set::MergedSets::default();
        let err = expand_selection(&["nosuchpkg".to_string()], &sets, &repo)
            .expect_err("should not resolve");
        let msg = format!("{err}");
        assert!(msg.contains("nosuchpkg"), "{msg}");
    }

    #[test]
    fn an_empty_selection_expands_to_nothing() {
        let repo = RepoIndex::new();
        let sets = pkg_set::MergedSets::default();
        assert!(expand_selection(&[], &sets, &repo).expect("expand").is_empty());
    }

    fn manifest(name: &str, subpkg: &str) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "11".repeat(32), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn repo() -> RepoIndex {
        RepoIndex::from_manifests([
            manifest("openssh", "bin"),
            manifest("openssh", "server"),
            manifest("openssh", "man"),
            manifest("zlib", "lib"),
            manifest("zlib", "dev"),
            manifest("docs-only", "doc"),
        ])
    }

    fn sets(defs: &[(&str, &[&str])]) -> pkg_set::MergedSets {
        let defs = defs.iter().map(|(name, members)| pkg_set::SetDef {
            name: name.to_string(),
            description: None,
            members: members.iter().map(|m| m.to_string()).collect(),
        });
        pkg_set::MergedSets::union_chain(&[pkg_set::SetsJson::from_defs(defs)])
    }

    fn specs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn ids(v: &[(&str, &str)]) -> Vec<PackageId> {
        v.iter().map(|(n, s)| PackageId::new(*n, *s)).collect()
    }

    #[test]
    fn a_bare_name_takes_only_runtime_subpackages_and_explicit_ones_are_kept() {
        let got = expand_selection(&specs(&["openssh", "openssh/server"]), &sets(&[]), &repo()).expect("expand");
        assert_eq!(got, ids(&[("openssh", "bin"), ("openssh", "server")]));
    }

    #[test]
    fn a_set_contributes_its_members_in_place_without_duplicates() {
        let sets = sets(&[("base", &["zlib", "openssh"])]);
        let got = expand_selection(&specs(&["openssh", "+base", "zlib/lib"]), &sets, &repo()).expect("expand");
        assert_eq!(got, ids(&[("openssh", "bin"), ("zlib", "lib")]));
    }

    #[test]
    fn an_unknown_set_is_reported_with_the_spec() {
        let err = expand_selection(&specs(&["+nosuchset"]), &sets(&[]), &repo()).expect_err("unknown set");
        assert!(matches!(&err, Error::Selection { spec, .. } if spec == "+nosuchset"), "{err}");
    }

    #[test]
    fn a_missing_subpackage_names_what_the_package_ships() {
        let err = expand_selection(&specs(&["zlib/bin"]), &sets(&[]), &repo()).expect_err("no zlib/bin");
        let Error::Selection { spec, detail } = &err else { panic!("{err:?}") };
        assert_eq!(spec, "zlib/bin");
        assert!(detail.contains("has no subpackage bin; it ships dev, lib"), "{detail}");
    }

    #[test]
    fn a_name_with_no_runtime_subpackage_must_be_spelled_out() {
        let err = expand_selection(&specs(&["docs-only"]), &sets(&[]), &repo()).expect_err("nothing runtime");
        let Error::Selection { detail, .. } = &err else { panic!("{err:?}") };
        assert!(detail.contains("no runtime subpackage (ships doc)"), "{detail}");
        assert!(detail.contains("docs-only/<subpkg>"), "{detail}");
        let got = expand_selection(&specs(&["docs-only/doc"]), &sets(&[]), &repo()).expect("explicit");
        assert_eq!(got, ids(&[("docs-only", "doc")]));
    }
}
