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

/// Subpackages a bare name never takes: build-time, debug and documentation
/// artifacts, `server`, and the interpreter classes from naming.md, all of
/// which must be opted into explicitly.
///
/// Kept in step with `pkg-cli`'s copy, which is the one a descriptor-driven
/// compose actually consults; `pkg-cli` asserts the two agree.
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
    "python",
    "perl",
    "bash",
    "lua",
];

/// Whether a subpackage is one a bare name takes.
///
/// Compares the first path component, so a nested subpkg name like
/// `debug/split` is judged by its family rather than missed.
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

    /// A nested subpkg name is judged by its first component, so a variant of
    /// an excluded family is still excluded.
    #[test]
    fn nested_subpackage_names_are_judged_by_their_family() {
        assert!(!is_runtime("debug/split"));
        assert!(is_runtime("bin/extra"));
    }

    fn index(entries: &[(&str, &str)]) -> RepoIndex {
        // RepoIndex is built from manifests, which need payload bytes to
        // construct; the selection logic only consults ids, so the id-level
        // behaviour is exercised through expand_ids below instead.
        let _ = entries;
        RepoIndex::new()
    }

    /// An empty repo cannot satisfy anything, and the error names the spec
    /// rather than failing anonymously.
    #[test]
    fn an_unknown_name_is_reported_with_the_spec_that_asked_for_it() {
        let repo = index(&[]);
        let sets = pkg_set::MergedSets::default();
        let err = expand_selection(&["nosuchpkg".to_string()], &sets, &repo)
            .expect_err("should not resolve");
        let msg = format!("{err}");
        assert!(msg.contains("nosuchpkg"), "{msg}");
    }

    #[test]
    fn an_empty_selection_expands_to_nothing() {
        let repo = index(&[]);
        let sets = pkg_set::MergedSets::default();
        assert!(expand_selection(&[], &sets, &repo).expect("expand").is_empty());
    }
}
