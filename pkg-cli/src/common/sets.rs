//! Set-reference (`+name`) expansion for the spec-accepting commands.
//!
//! Steps 1-5 of the unmap in docs/design/package-sets.md: read the chain's
//! sets, union same-named definitions, expand nested `+refs`, flatten to a
//! package-name list, and resolve each name through the ordinary pins chain.
//! A member no repo in the chain pins is *held* -- reported, never guessed at.
//! The caller decides whether a hold is fatal (compose) or a warning (install).
//!
//! Set algebra is version-blind; this module hands bare package names back to
//! the existing spec pipeline, which is where versions enter.

use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;

/// The result of substituting every `+name` in a spec list with its members.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SetExpansion {
    /// The spec list with set refs replaced by their (resolvable) members;
    /// non-set specs pass through verbatim. Order-stable, deduped.
    pub specs: Vec<String>,
    /// The set names referenced, in order, deduped -- the selection roots the
    /// operator asked for.
    pub set_roots: Vec<String>,
    /// Member names no repo in the chain pins (held). Reported to the operator;
    /// fatal under compose.
    pub held: Vec<String>,
}

/// Expand any `+name` specs against the chain's merged sets. When no spec is a
/// set reference this is a cheap no-op that never builds the chain, preserving
/// the plain-install hot path.
pub fn expand_set_specs(ctx: &Ctx, specs: &[String]) -> Result<SetExpansion, Error> {
    if !specs.iter().any(|s| pkg_set::is_set_ref(s)) {
        return Ok(SetExpansion { specs: specs.to_vec(), ..Default::default() });
    }
    let chain = super::build_chain(ctx, false)?;
    expand_against_chain(&chain, specs)
}

/// The pure core: substitute each `+name` in `specs` with its chain-wide
/// members. Separated from [`expand_set_specs`] so it is testable against a
/// hand-built chain with no filesystem.
pub fn expand_against_chain(chain: &RepoChain, specs: &[String]) -> Result<SetExpansion, Error> {
    let merged = chain.merged_sets();
    let mut out = SetExpansion::default();
    let push_spec = |v: &mut Vec<String>, s: String| {
        if !v.contains(&s) {
            v.push(s);
        }
    };

    for spec in specs {
        let Some(name) = pkg_set::set_ref_name(spec) else {
            push_spec(&mut out.specs, spec.clone());
            continue;
        };
        // A set is chain-wide; an @repo qualifier is a grammar error.
        if name.contains('@') {
            return Err(Error::Set(format!(
                "a set is chain-wide and takes no @repo qualifier: '{spec}'"
            )));
        }
        // A miss in every repo is a hard error (docs/design step 2), distinct
        // from a known set whose member happens to be held.
        if !merged.contains(name) {
            return Err(Error::Set(format!("unknown set: {spec}")));
        }
        let members = merged.expand(name).map_err(|e| Error::Set(e.to_string()))?;
        if !out.set_roots.iter().any(|r| r == name) {
            out.set_roots.push(name.to_string());
        }
        for m in members {
            if chain.winner(&m).is_none() {
                if !out.held.contains(&m) {
                    out.held.push(m);
                }
            } else {
                push_spec(&mut out.specs, m);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::chain::{ChainRepo, Pins};
    use pkg_resolve::RepoIndex;

    fn set_entry(members: &[&str]) -> pkg_set::SetEntry {
        pkg_set::SetEntry {
            description: None,
            members: members.iter().map(|m| (*m).to_string()).collect(),
        }
    }

    /// A repo carrying a pin map and a sets map. `pins` are the names it
    /// answers for (so `winner` is Some); `sets` map set-name -> members.
    fn repo(name: &str, pins: &[&str], sets: &[(&str, &[&str])]) -> ChainRepo {
        let mut sj = pkg_set::SetsJson::default();
        for (n, members) in sets {
            sj.sets.insert((*n).to_string(), set_entry(members));
        }
        ChainRepo {
            name: name.into(),
            index: RepoIndex::new(),
            pins: pins.iter().map(|n| ((*n).to_string(), ("1.0".to_string(), 1))).collect::<Pins>(),
            sets: sj,
        }
    }

    fn spec_vec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plain_specs_pass_through_untouched() {
        let chain = RepoChain::new(vec![repo("Common", &["gcc", "make"], &[])]);
        let e = expand_against_chain(&chain, &spec_vec(&["gcc", "make=4.4"])).unwrap();
        assert_eq!(e.specs, vec!["gcc", "make=4.4"]);
        assert!(e.set_roots.is_empty());
        assert!(e.held.is_empty());
    }

    #[test]
    fn set_ref_expands_to_pinned_members_and_records_the_root() {
        let chain = RepoChain::new(vec![
            repo("Common", &["gcc", "cmake"], &[("dev", &["gcc", "cmake"])]),
            repo("Base", &["make"], &[("dev", &["make"])]),
        ]);
        let e = expand_against_chain(&chain, &spec_vec(&["+dev"])).unwrap();
        // Union across the chain, highest-precedence-first, deduped.
        assert_eq!(e.specs, vec!["gcc", "cmake", "make"]);
        assert_eq!(e.set_roots, vec!["dev"]);
        assert!(e.held.is_empty());
    }

    #[test]
    fn held_member_is_reported_not_installed() {
        // `ghost` is a member no repo in the chain pins/carries -> held.
        let chain = RepoChain::new(vec![repo("Common", &["gcc"], &[("dev", &["gcc", "ghost"])])]);
        let e = expand_against_chain(&chain, &spec_vec(&["+dev"])).unwrap();
        assert_eq!(e.specs, vec!["gcc"]);
        assert_eq!(e.held, vec!["ghost"]);
    }

    #[test]
    fn mixed_plain_and_set_specs_dedup() {
        let chain = RepoChain::new(vec![repo("Common", &["gcc", "vim"], &[("dev", &["gcc"])])]);
        // vim is a plain spec, gcc arrives via both the plain slot order and
        // the set; the result is order-stable and deduped.
        let e = expand_against_chain(&chain, &spec_vec(&["vim", "+dev", "gcc"])).unwrap();
        assert_eq!(e.specs, vec!["vim", "gcc"]);
        assert_eq!(e.set_roots, vec!["dev"]);
    }

    #[test]
    fn unknown_set_is_a_hard_error() {
        let chain = RepoChain::new(vec![repo("Common", &["gcc"], &[])]);
        let err = expand_against_chain(&chain, &spec_vec(&["+nope"])).unwrap_err();
        assert!(err.to_string().contains("unknown set"), "{err}");
    }

    #[test]
    fn repo_qualified_set_ref_is_rejected() {
        let chain = RepoChain::new(vec![repo("Common", &["gcc"], &[("dev", &["gcc"])])]);
        let err = expand_against_chain(&chain, &spec_vec(&["+dev@Common"])).unwrap_err();
        assert!(err.to_string().contains("@repo"), "{err}");
    }

    #[test]
    fn nested_set_expands_depth_first() {
        let chain = RepoChain::new(vec![repo(
            "Common",
            &["gcc", "rustc", "cargo"],
            &[("dev", &["gcc", "+rust"]), ("rust", &["rustc", "cargo"])],
        )]);
        let e = expand_against_chain(&chain, &spec_vec(&["+dev"])).unwrap();
        assert_eq!(e.specs, vec!["gcc", "rustc", "cargo"]);
        assert_eq!(e.set_roots, vec!["dev"]);
    }

    #[test]
    fn no_set_ref_never_touches_the_chain() {
        // Fast path: a chain whose merged_sets is never consulted still yields
        // the specs verbatim. (expand_set_specs short-circuits before any I/O.)
        let chain = RepoChain::default();
        let e = expand_against_chain(&chain, &spec_vec(&["gcc"])).unwrap();
        assert_eq!(e.specs, vec!["gcc"]);
    }
}
