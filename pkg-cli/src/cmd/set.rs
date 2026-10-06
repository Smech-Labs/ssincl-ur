//! `pkg list-sets` / `pkg set show +name` -- the read side of package sets.
//!
//! Steps 1-4 of the unmap in docs/design/package-sets.md are pure set algebra
//! (union across the chain, expand nested `+refs`); step 5 resolves each member
//! name through the ordinary pins chain. This module wires the two together for
//! inspection; `install` reuses the same seam to actually converge.

use std::collections::{BTreeMap, BTreeSet};

use crate::cli::{ListSetsArgs, SetShowArgs};
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, chain::RepoChain, verbose};

/// How a member resolves through the pins chain.
enum Resolution {
    /// A repo pins the name at this N-V-R.
    Pinned { repo: String, version: String, release: u32 },
    /// A repo carries the name but pins no current N-V-R (ambiguous).
    Unpinned { repo: String },
    /// No repo in the chain carries the name -- held, never guessed at.
    Held,
    /// The name resolves, but the winning repo ships no such subpkg, so the
    /// coordinate names nothing. Held too, and it says which repo was asked.
    NoSubpkg { repo: String, subpkg: String },
}

impl Resolution {
    fn label(&self) -> String {
        match self {
            Resolution::Pinned { repo, version, release } => {
                format!("{version}-{release} @{repo}")
            }
            Resolution::Unpinned { repo } => format!("unpinned @{repo}"),
            Resolution::Held => "held (no pin in chain)".to_string(),
            Resolution::NoSubpkg { repo, subpkg } => {
                format!("held (@{repo} ships no {subpkg} subpackage)")
            }
        }
    }

    /// The member has no answer in this chain, whichever way it failed.
    fn is_held(&self) -> bool {
        matches!(self, Resolution::Held | Resolution::NoSubpkg { .. })
    }
}

/// Resolve one member to its winning repo's pin, the way `install` will. A
/// `name/subpkg` coordinate resolves through the package name -- shadowing is
/// name-level -- and then asks whether that repo actually ships the subpkg.
fn resolve_member(chain: &RepoChain, member: &str) -> Resolution {
    let (name, subpkg) = pkg_set::split_package_member(member);
    let Some(repo) = chain.winner(name) else {
        return Resolution::Held;
    };
    if let Some(s) = subpkg {
        if !chain.subpkgs_of(name).iter().any(|id| id.subpkg == s) {
            return Resolution::NoSubpkg { repo: repo.name.clone(), subpkg: s.to_string() };
        }
    }
    match repo.pins.get(name) {
        Some((version, release)) => Resolution::Pinned {
            repo: repo.name.clone(),
            version: version.clone(),
            release: *release,
        },
        None => Resolution::Unpinned { repo: repo.name.clone() },
    }
}

/// One row of `pkg list-sets`: a set, whether it is a selection root on this
/// machine, and how much of its flattened membership is installed.
struct SetRow {
    name: String,
    description: Option<String>,
    /// The set is a selection root -- the operator asked for it by name.
    /// `None` when the installed state could not be read (`--all` only).
    installed: Option<bool>,
    /// Direct members, before nested `+ref` expansion.
    member_count: usize,
    /// Flattened closure size, and how many of those names are installed. The
    /// total stays 0 when the set does not expand; `unresolved` then says why.
    members_total: usize,
    members_installed: Option<usize>,
    unresolved: Option<String>,
}

/// What pkg-state says: which sets are selection roots, and what is installed
/// -- by package name, and by `name/subpkg` id for coordinate members.
struct Installed {
    roots: BTreeSet<String>,
    packages: BTreeSet<String>,
    ids: BTreeSet<String>,
}

impl Installed {
    fn has(&self, member: &str) -> bool {
        crate::common::subpkg::member_present(member, &self.packages, &self.ids)
    }
}

fn installed_state(ctx: &Ctx) -> Result<Installed, Error> {
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let roots: BTreeSet<String> = state.roots().sets().map(str::to_string).collect();
    let packages: BTreeSet<String> = state.list().map(|(id, _)| id.name.clone()).collect();
    let ids: BTreeSet<String> = state.list().map(|(id, _)| id.to_string()).collect();
    Ok(Installed { roots, packages, ids })
}

fn row(name: &str, merged: &pkg_set::MergedSets, state: Option<&Installed>) -> SetRow {
    let entry = merged.get(name);
    let mut r = SetRow {
        name: name.to_string(),
        description: entry.and_then(|e| e.description.clone()),
        installed: state.map(|s| s.roots.contains(name)),
        member_count: entry.map(|e| e.members.len()).unwrap_or(0),
        members_total: 0,
        members_installed: None,
        unresolved: None,
    };
    if entry.is_none() {
        r.unresolved = Some("not defined by any repo in the current chain".to_string());
        return r;
    }
    match merged.expand(name) {
        Ok(members) => {
            r.members_total = members.len();
            r.members_installed = state.map(|s| members.iter().filter(|m| s.has(m)).count());
        }
        Err(e) => r.unresolved = Some(e.to_string()),
    }
    r
}

/// `pkg list-sets`: the installed sets (selection roots); `--all` adds every
/// set the chain publishes. An installed root the chain no longer defines is
/// listed either way -- a set that vanished upstream is exactly what the
/// operator needs to see, so it is never silently dropped.
pub fn list(ctx: &Ctx, args: ListSetsArgs) -> Result<(), Error> {
    // Listing the installed sets IS a state query, so an unreadable state is
    // fatal there. Under --all the chain is the answer and the state only
    // annotates it, so a missing or corrupt state degrades to "unknown".
    let state = if args.all {
        installed_state(ctx)
            .map_err(|e| eprintln!("warning: cannot read installed state: {e}"))
            .ok()
    } else {
        Some(installed_state(ctx)?)
    };
    let roots: BTreeSet<String> =
        state.as_ref().map(|s| s.roots.clone()).unwrap_or_default();
    // Nothing selected and nothing asked for: answer without building a chain.
    if !args.all && roots.is_empty() {
        verbose::log(1, "list-sets: no set selection roots recorded");
        if ctx.json {
            emit_json(false, &[]);
        } else {
            println!("(no sets installed)");
        }
        return Ok(());
    }
    // The installed view asks only what the sets say, which the cached
    // metadata answers offline; --all lists the chain, so it builds one.
    let merged = if args.all {
        build_chain(ctx, false, crate::common::repo::Facet::Resolve)?.merged_sets()
    } else {
        let per_repo: Vec<pkg_set::SetsJson> =
            crate::common::repo_sets(ctx)?.into_iter().map(|(_, s)| s).collect();
        pkg_set::MergedSets::union_chain(&per_repo)
    };
    let mut names: BTreeSet<String> = roots;
    if args.all {
        names.extend(merged.names().map(str::to_string));
    }
    let rows: Vec<SetRow> =
        names.iter().map(|n| row(n, &merged, state.as_ref())).collect();
    verbose::log(
        1,
        format!("list-sets: {} set(s) from the {} view", rows.len(), if args.all { "chain" } else { "installed" }),
    );
    for r in &rows {
        verbose::log(
            3,
            format!("+{}: {} direct member(s), {} expanded", r.name, r.member_count, r.members_total),
        );
    }
    if ctx.json {
        emit_json(args.all, &rows);
    } else {
        emit_human(args.all, &rows);
    }
    Ok(())
}

/// `installed/total` members -- `total` alone when the installed state is
/// unknown, `-` for a set that does not expand.
fn members_col(r: &SetRow) -> String {
    match (&r.unresolved, r.members_installed) {
        (Some(_), _) => "-".to_string(),
        (None, Some(i)) => format!("{i}/{}", r.members_total),
        (None, None) => r.members_total.to_string(),
    }
}

fn note_col(r: &SetRow) -> String {
    match &r.unresolved {
        Some(why) => format!("({why})"),
        None => r.description.clone().unwrap_or_default(),
    }
}

fn emit_human(all: bool, rows: &[SetRow]) {
    if rows.is_empty() {
        println!("{}", if all { "(no sets published in the chain)" } else { "(no sets installed)" });
        return;
    }
    // The state column only carries information under --all, and only when the
    // installed state was readable.
    let state_col = all && rows.iter().any(|r| r.installed.is_some());
    let name_col = |r: &SetRow| format!("+{}", r.name);
    let nw = rows.iter().map(|r| name_col(r).len()).max().unwrap().max(3);
    let mw = rows.iter().map(|r| members_col(r).len()).max().unwrap().max(7);
    let sw = "available".len();
    let line = |name: &str, state: &str, members: &str, note: &str| {
        let s = if state_col {
            format!("{name:<nw$}  {state:<sw$}  {members:<mw$}  {note}")
        } else {
            format!("{name:<nw$}  {members:<mw$}  {note}")
        };
        println!("{}", s.trim_end());
    };
    line("set", "state", "members", "description");
    for r in rows {
        let state = match r.installed {
            Some(true) => "installed",
            Some(false) => "available",
            None => "?",
        };
        line(&name_col(r), state, &members_col(r), &note_col(r));
    }
}

fn emit_json(all: bool, rows: &[SetRow]) {
    let v = serde_json::json!({
        "ok": true,
        "source": if all { "chain" } else { "installed" },
        "sets": rows.iter().map(|r| serde_json::json!({
            "name":              r.name,
            "description":       r.description,
            "installed":         r.installed,
            "member_count":      r.member_count,
            "members_total":     r.members_total,
            "members_installed": r.members_installed,
            "unresolved":        r.unresolved,
        })).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

pub fn show(ctx: &Ctx, args: SetShowArgs) -> Result<(), Error> {
    // Accept the reference with or without the leading sigil.
    let spec = format!("+{}", args.name.strip_prefix('+').unwrap_or(&args.name));
    let Some(name) = crate::common::sets::set_ref(&spec)? else {
        return Err(Error::Set("empty set name".into()));
    };

    let chain = build_chain(ctx, false, crate::common::repo::Facet::Resolve)?;
    let merged = chain.merged_sets();
    let Some(entry) = merged.get(name) else {
        return Err(Error::Set(format!("unknown set: +{name}")));
    };
    verbose::log(1, format!("set show +{name}: {} direct member(s)", entry.members.len()));

    // Per-member provenance: which repos, in precedence order, directly list
    // each member. Mirrors dispatch-web's accepted union view.
    let mut order: Vec<String> = Vec::new();
    let mut regs_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for repo in &chain.repos {
        if let Some(def) = repo.sets.sets.get(name) {
            for m in &def.members {
                if !order.contains(m) {
                    order.push(m.clone());
                }
                let regs = regs_of.entry(m.clone()).or_default();
                if !regs.contains(&repo.name) {
                    regs.push(repo.name.clone());
                }
            }
        }
    }
    let contributors: Vec<&str> = chain
        .repos
        .iter()
        .filter(|r| r.sets.sets.contains_key(name))
        .map(|r| r.name.as_str())
        .collect();

    // Flat closure (nested +refs expanded) -- what actually installs, and the
    // basis for the held report.
    let expanded = merged.expand(name);

    if ctx.json {
        return show_json(name, entry, &order, &regs_of, &contributors, &expanded, &chain);
    }

    println!("+{name}");
    if let Some(d) = &entry.description {
        println!("  {d}");
    }
    println!("defined in: {}", contributors.join(", "));
    println!();

    // member | from | resolves to
    let from_of = |m: &str| regs_of.get(m).map(|r| r.join(",")).unwrap_or_default();
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for raw in &order {
        // One bad member is a row saying so, as it is under --json, not a
        // failure that hides the rest of the set.
        let member = match pkg_set::parse_member(raw, name) {
            Ok(m) => m,
            Err(e) => {
                rows.push((raw.clone(), from_of(raw), format!("(invalid: {e})")));
                continue;
            }
        };
        match member {
            // The member reads as written, coordinate and all -- that is what
            // the operator curated and what install will ask for.
            pkg_set::Member::Package { .. } => {
                rows.push((raw.clone(), from_of(raw), resolve_member(&chain, raw).label()));
            }
            pkg_set::Member::Set(child) => {
                let sub = merged
                    .expand(&child)
                    .map(|pkgs| format!("(set: {})", pkgs.join(", ")))
                    .unwrap_or_else(|e| format!("(set: {e})"));
                rows.push((format!("+{child}"), from_of(raw), sub));
            }
        }
    }
    let mw = rows.iter().map(|r| r.0.len()).max().unwrap_or(6).max(6);
    let fw = rows.iter().map(|r| r.1.len()).max().unwrap_or(4).max(4);
    println!("{:<mw$}  {:<fw$}  resolves to", "member", "from");
    for (m, f, r) in &rows {
        println!("{m:<mw$}  {f:<fw$}  {r}");
    }

    match &expanded {
        Ok(pkgs) => {
            let held: Vec<&String> =
                pkgs.iter().filter(|p| resolve_member(&chain, p).is_held()).collect();
            if !held.is_empty() {
                println!();
                println!("held (no repo in the chain answers these):");
                for p in held {
                    println!("  {p}");
                }
            }
        }
        Err(e) => {
            println!();
            println!("unresolvable: {e}");
        }
    }
    Ok(())
}

fn show_json(
    name: &str,
    entry: &pkg_set::SetEntry,
    order: &[String],
    regs_of: &BTreeMap<String, Vec<String>>,
    contributors: &[&str],
    expanded: &Result<Vec<String>, pkg_set::Error>,
    chain: &RepoChain,
) -> Result<(), Error> {
    let members: Vec<serde_json::Value> = order
        .iter()
        .map(|raw| {
            let from = regs_of.get(raw).cloned().unwrap_or_default();
            match pkg_set::parse_member(raw, name) {
                Ok(pkg_set::Member::Package { name: pkg, subpkg }) => serde_json::json!({
                    "member": raw, "kind": "package", "from": from,
                    "package": pkg, "subpkg": subpkg,
                    "resolves_to": resolve_json(&resolve_member(chain, raw)),
                }),
                Ok(pkg_set::Member::Set(child)) => serde_json::json!({
                    "member": format!("+{child}"), "kind": "set", "from": from,
                }),
                Err(e) => serde_json::json!({ "member": raw, "error": e.to_string() }),
            }
        })
        .collect();
    let (expanded_json, unresolved) = match expanded {
        Ok(pkgs) => (pkgs.clone(), None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let v = serde_json::json!({
        "ok": true,
        "set": name,
        "description": entry.description,
        "defined_in": contributors,
        "members": members,
        "expanded": expanded_json,
        "unresolved": unresolved,
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
    Ok(())
}

fn resolve_json(r: &Resolution) -> serde_json::Value {
    match r {
        Resolution::Pinned { repo, version, release } => serde_json::json!({
            "state": "pinned", "repo": repo, "version": version, "release": release,
        }),
        Resolution::Unpinned { repo } => serde_json::json!({ "state": "unpinned", "repo": repo }),
        Resolution::Held => serde_json::json!({ "state": "held" }),
        Resolution::NoSubpkg { repo, subpkg } => serde_json::json!({
            "state": "held", "reason": "no_such_subpkg", "repo": repo, "subpkg": subpkg,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::chain::ChainRepo;
    use pkg_resolve::RepoIndex;

    type RepoPins<'a> = (&'a str, &'a [(&'a str, &'a str, u32)]);

    fn chain(repos: &[RepoPins]) -> RepoChain {
        RepoChain::new(
            repos
                .iter()
                .map(|(name, pins)| ChainRepo {
                    name: (*name).into(),
                    index: RepoIndex::new(),
                    pins: pins
                        .iter()
                        .map(|(n, v, r)| ((*n).to_string(), ((*v).to_string(), *r)))
                        .collect(),
                    sets: pkg_set::SetsJson::default(),
                    stream: None,
                    incomplete: Default::default(),
                })
                .collect(),
        )
    }

    #[test]
    fn resolve_member_pinned_reports_winning_repo() {
        let c = chain(&[("Common", &[("gcc", "14.2.0", 3)]), ("Base", &[("gcc", "13.0", 1)])]);
        match resolve_member(&c, "gcc") {
            Resolution::Pinned { repo, version, release } => {
                assert_eq!(repo, "Common"); // position decides, not the higher version
                assert_eq!(version, "14.2.0");
                assert_eq!(release, 3);
            }
            _ => panic!("expected pinned"),
        }
    }

    #[test]
    fn resolve_member_held_when_no_repo_carries_it() {
        let c = chain(&[("Common", &[("gcc", "14.2.0", 3)])]);
        assert!(matches!(resolve_member(&c, "ghost"), Resolution::Held));
    }

    #[test]
    fn resolution_label_forms() {
        assert_eq!(
            Resolution::Pinned { repo: "Base".into(), version: "1.0".into(), release: 2 }.label(),
            "1.0-2 @Base"
        );
        assert_eq!(Resolution::Unpinned { repo: "Base".into() }.label(), "unpinned @Base");
        assert_eq!(Resolution::Held.label(), "held (no pin in chain)");
        assert_eq!(
            Resolution::NoSubpkg { repo: "Common".into(), subpkg: "minimal".into() }.label(),
            "held (@Common ships no minimal subpackage)"
        );
        assert!(!Resolution::Pinned { repo: "B".into(), version: "1".into(), release: 1 }.is_held());
        assert!(Resolution::Held.is_held());
        assert!(Resolution::NoSubpkg { repo: "B".into(), subpkg: "x".into() }.is_held());
    }

    fn merged(sets: &[(&str, &[&str])]) -> pkg_set::MergedSets {
        let mut sj = pkg_set::SetsJson::default();
        for (n, members) in sets {
            sj.sets.insert(
                (*n).to_string(),
                pkg_set::SetEntry {
                    description: Some(format!("the {n} set")),
                    members: members.iter().map(|m| (*m).to_string()).collect(),
                },
            );
        }
        pkg_set::MergedSets::union_chain(&[sj])
    }

    /// Installed ids, `name/subpkg`; the name set is derived from them.
    fn state_of(roots: &[&str], ids: &[&str]) -> Installed {
        Installed {
            roots: roots.iter().map(|s| s.to_string()).collect(),
            packages: ids
                .iter()
                .map(|s| pkg_set::split_package_member(s).0.to_string())
                .collect(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn row_counts_installed_members_of_the_flat_closure() {
        let m = merged(&[("dev", &["gcc", "+rust"]), ("rust", &["rustc", "cargo"])]);
        let st = state_of(&["dev"], &["gcc", "cargo"]);
        let r = row("dev", &m, Some(&st));
        assert_eq!(r.installed, Some(true));
        assert_eq!(r.member_count, 2); // direct members: gcc, +rust
        assert_eq!(r.members_total, 3); // flattened: gcc, rustc, cargo
        assert_eq!(r.members_installed, Some(2));
        assert_eq!(members_col(&r), "2/3");
        assert_eq!(note_col(&r), "the dev set");
    }

    #[test]
    fn row_without_state_leaves_membership_unknown() {
        let m = merged(&[("dev", &["gcc"])]);
        let r = row("dev", &m, None);
        assert_eq!(r.installed, None);
        assert_eq!(r.members_installed, None);
        assert_eq!(members_col(&r), "1");
    }

    #[test]
    fn row_for_a_set_the_chain_no_longer_defines() {
        let st = state_of(&["ghost"], &[]);
        let r = row("ghost", &merged(&[("dev", &["gcc"])]), Some(&st));
        assert_eq!(r.installed, Some(true));
        assert_eq!(r.members_total, 0);
        assert_eq!(members_col(&r), "-");
        assert!(note_col(&r).contains("not defined by any repo"), "{}", note_col(&r));
    }

    #[test]
    fn row_reports_an_expansion_error_as_unresolved() {
        // A dangling nested ref: `dev` names a set no repo defines.
        let m = merged(&[("dev", &["+missing"])]);
        let r = row("dev", &m, Some(&state_of(&[], &[])));
        assert!(r.unresolved.is_some());
        assert_eq!(members_col(&r), "-");
    }

    #[test]
    fn resolve_json_states() {
        let p = resolve_json(&Resolution::Pinned {
            repo: "Base".into(),
            version: "1.0".into(),
            release: 2,
        });
        assert_eq!(p["state"], "pinned");
        assert_eq!(p["release"], 2);
        assert_eq!(resolve_json(&Resolution::Held)["state"], "held");
        assert_eq!(
            resolve_json(&Resolution::Unpinned { repo: "X".into() })["state"],
            "unpinned"
        );
    }
}
