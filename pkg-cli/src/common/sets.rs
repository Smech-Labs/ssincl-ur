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

use std::collections::BTreeSet;

use pkg_resolve::PackageId;

use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;
use crate::common::subpkg::expand_installed;

/// The set name `spec` references, or None for a package spec. A set is
/// chain-wide, so an @repo qualifier on one is a grammar error.
pub fn set_ref(spec: &str) -> Result<Option<&str>, Error> {
    match pkg_set::set_ref_name(spec) {
        Some(name) if name.contains('@') => Err(Error::Set(format!(
            "a set is chain-wide and takes no @repo qualifier: '{spec}'"
        ))),
        other => Ok(other),
    }
}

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
    let chain = super::build_chain(ctx, false, super::repo::Facet::Resolve)?;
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
        let Some(name) = set_ref(spec)? else {
            push_spec(&mut out.specs, spec.clone());
            continue;
        };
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
            if member_resolves(chain, &m) {
                push_spec(&mut out.specs, m);
            } else if !out.held.contains(&m) {
                out.held.push(m);
            }
        }
    }
    Ok(out)
}

/// Does the chain answer this member? A bare name needs a repo that carries
/// it; a `name/subpkg` coordinate needs the winning repo to actually carry
/// that subpkg at the pin it answers with -- a member naming a subpkg no repo
/// ships is a name with no answer, held like any other, not a hard error that
/// would take the whole set down with it.
fn member_resolves(chain: &RepoChain, member: &str) -> bool {
    match pkg_set::split_package_member(member) {
        (name, None) => chain.winner(name).is_some(),
        (name, Some(subpkg)) => chain.subpkgs_of(name).iter().any(|id| id.subpkg == subpkg),
    }
}

/// The installed subpkgs `+set`'s expansion selects, plus a note per member
/// that selects nothing, for the commands that act on installed packages
/// only. A set none of whose members is installed is an error.
/// The installed subpkgs `names` mean, in argument order without repeats,
/// plus a note per set member that is not installed. A plain name goes
/// through [`expand_installed`]; a `+set` is expanded against `chain`, which
/// the caller builds once (and only when some argument is a set). `wrap`
/// turns a name or member problem into the caller's error.
pub fn select_installed(
    installed: &BTreeSet<PackageId>,
    names: &[String],
    chain: Option<&RepoChain>,
    wrap: impl Fn(String) -> Error,
) -> Result<(Vec<PackageId>, Vec<String>), Error> {
    let mut ids: Vec<PackageId> = Vec::new();
    let mut notes = Vec::new();
    let mut push = |id: PackageId| {
        if !ids.contains(&id) {
            ids.push(id);
        }
    };
    for arg in names {
        let Some(set) = set_ref(arg)? else {
            expand_installed(installed, arg).map_err(&wrap)?.into_iter().for_each(&mut push);
            continue;
        };
        let Some(chain) = chain else {
            return Err(Error::Set(format!("{arg}: no repo chain to expand a set against")));
        };
        let exp = expand_against_chain(chain, std::slice::from_ref(arg))?;
        let (hits, skipped) = installed_members(installed, set, &exp).map_err(&wrap)?;
        hits.into_iter().for_each(&mut push);
        notes.extend(skipped);
    }
    Ok((ids, notes))
}

pub fn installed_members(
    installed: &BTreeSet<PackageId>,
    set: &str,
    exp: &SetExpansion,
) -> Result<(Vec<PackageId>, Vec<String>), String> {
    let mut ids = Vec::new();
    let mut skipped = Vec::new();
    for m in &exp.specs {
        match expand_installed(installed, m) {
            Ok(hits) => ids.extend(hits),
            Err(_) => skipped.push(format!("+{set}: {m} is not installed")),
        }
    }
    for m in &exp.held {
        skipped.push(format!("+{set}: {m} is held (no repo carries it)"));
    }
    if ids.is_empty() {
        return Err(format!("+{set}: none of its members is installed"));
    }
    Ok((ids, skipped))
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
        repo_with_subpkgs(name, pins, sets, &[])
    }

    /// The same, plus an index carrying `name/subpkg` ids at the pinned N-V-R
    /// -- what a coordinate member is checked against.
    fn repo_with_subpkgs(
        name: &str,
        pins: &[&str],
        sets: &[(&str, &[&str])],
        ids: &[(&str, &str)],
    ) -> ChainRepo {
        let mut sj = pkg_set::SetsJson::default();
        for (n, members) in sets {
            sj.sets.insert((*n).to_string(), set_entry(members));
        }
        ChainRepo {
            name: name.into(),
            index: RepoIndex::from_manifests(ids.iter().map(|(n, s)| manifest(n, s))),
            pins: pins.iter().map(|n| ((*n).to_string(), ("1.0".to_string(), 1))).collect::<Pins>(),
            sets: sj,
            stream: None,
            incomplete: Default::default(),
            min_pkg: None,
        }
    }

    fn manifest(name: &str, subpkg: &str) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "aa".repeat(32),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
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
    fn coordinate_member_passes_through_as_written() {
        // +lamp wants mariadb/server but not mariadb/client: the coordinate
        // reaches the spec pipeline verbatim, and a bare name beside it still
        // means the package's whole runtime content.
        let chain = RepoChain::new(vec![repo_with_subpkgs(
            "Common",
            &["mariadb", "apache"],
            &[("lamp", &["mariadb/server", "apache"])],
            &[("mariadb", "server"), ("mariadb", "client"), ("apache", "bin")],
        )]);
        let e = expand_against_chain(&chain, &spec_vec(&["+lamp"])).unwrap();
        assert_eq!(e.specs, vec!["mariadb/server", "apache"]);
        assert!(e.held.is_empty());
    }

    #[test]
    fn coordinate_naming_an_absent_subpkg_is_held_not_fatal() {
        // vim is pinned, but the winning repo ships no vim/minimal: the member
        // has no answer, so it is held and the rest of the set proceeds.
        let chain = RepoChain::new(vec![repo_with_subpkgs(
            "Common",
            &["vim", "gcc"],
            &[("dev", &["vim/minimal", "gcc"])],
            &[("vim", "bin"), ("gcc", "bin")],
        )]);
        let e = expand_against_chain(&chain, &spec_vec(&["+dev"])).unwrap();
        assert_eq!(e.specs, vec!["gcc"]);
        assert_eq!(e.held, vec!["vim/minimal"]);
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

    /// P2 (review 2026-10-27): names and sets mixed, a member named twice
    /// once, the caller's wrap on a name that is not installed.
    #[test]
    fn select_installed_dedups_notes_and_wraps() {
        let chain = RepoChain::new(vec![repo("Common", &["gcc", "make", "ghost"], &[("dev", &["gcc", "make", "ghost"])])]);
        let installed: BTreeSet<PackageId> =
            [("gcc", "bin"), ("make", "bin")].into_iter().map(|(n, s)| PackageId::new(n, s)).collect();
        let (ids, notes) =
            select_installed(&installed, &spec_vec(&["make", "+dev", "gcc"]), Some(&chain), Error::Verify).unwrap();
        let got: Vec<String> = ids.iter().map(ToString::to_string).collect();
        assert_eq!(got, ["make/bin", "gcc/bin"]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("ghost"), "{notes:?}");

        let e = select_installed(&installed, &spec_vec(&["nope"]), None, |m| Error::Resolve(format!("{m}; wrapped")))
            .unwrap_err();
        assert!(matches!(&e, Error::Resolve(m) if m.ends_with("; wrapped")), "{e}");
        assert!(select_installed(&installed, &spec_vec(&["+dev"]), None, Error::Verify).is_err());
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
