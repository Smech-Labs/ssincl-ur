//! `pkg set list` / `pkg set show +name` -- the read side of package sets.
//!
//! Steps 1-4 of the unmap in docs/design/package-sets.md are pure set algebra
//! (union across the chain, expand nested `+refs`); step 5 resolves each member
//! name through the ordinary pins chain. This module wires the two together for
//! inspection; `install` reuses the same seam to actually converge.

use std::collections::BTreeMap;

use crate::cli::SetShowArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, chain::RepoChain};

/// How a member name resolves through the pins chain.
enum Resolution {
    /// A repo pins the name at this N-V-R.
    Pinned { repo: String, version: String, release: u32 },
    /// A repo carries the name but pins no current N-V-R (ambiguous).
    Unpinned { repo: String },
    /// No repo in the chain carries the name -- held, never guessed at.
    Held,
}

impl Resolution {
    fn label(&self) -> String {
        match self {
            Resolution::Pinned { repo, version, release } => {
                format!("{version}-{release} @{repo}")
            }
            Resolution::Unpinned { repo } => format!("unpinned @{repo}"),
            Resolution::Held => "held (no pin in chain)".to_string(),
        }
    }
}

/// Resolve one package name to its winning repo's pin, the way `install` will.
fn resolve_name(chain: &RepoChain, name: &str) -> Resolution {
    match chain.winner(name) {
        None => Resolution::Held,
        Some(repo) => match repo.pins.get(name) {
            Some((version, release)) => Resolution::Pinned {
                repo: repo.name.clone(),
                version: version.clone(),
                release: *release,
            },
            None => Resolution::Unpinned { repo: repo.name.clone() },
        },
    }
}

pub fn list(ctx: &Ctx) -> Result<(), Error> {
    let chain = build_chain(ctx, false)?;
    let merged = chain.merged_sets();
    let names: Vec<&str> = merged.names().collect();
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "sets": names.iter().map(|n| {
                let e = merged.get(n);
                serde_json::json!({
                    "name": n,
                    "description": e.and_then(|e| e.description.clone()),
                    "member_count": e.map(|e| e.members.len()).unwrap_or(0),
                })
            }).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if names.is_empty() {
        println!("(no sets published in the chain)");
        return Ok(());
    }
    let width = names.iter().map(|n| n.len() + 1).max().unwrap_or(0);
    for n in names {
        let desc = merged.get(n).and_then(|e| e.description.as_deref()).unwrap_or("");
        println!("+{n:<w$}  {desc}", w = width.saturating_sub(1));
    }
    Ok(())
}

pub fn show(ctx: &Ctx, args: SetShowArgs) -> Result<(), Error> {
    // Accept the reference with or without the leading sigil; reject an
    // @repo qualifier, which the grammar forbids on a chain-wide set.
    let name = args.name.strip_prefix('+').unwrap_or(&args.name);
    if name.is_empty() {
        return Err(Error::Set("empty set name".into()));
    }
    if name.contains('@') {
        return Err(Error::Set(format!(
            "a set is chain-wide and takes no @repo qualifier: '{}'",
            args.name
        )));
    }

    let chain = build_chain(ctx, false)?;
    let merged = chain.merged_sets();
    if !merged.contains(name) {
        return Err(Error::Set(format!("unknown set: +{name}")));
    }
    let entry = merged.get(name).expect("contains() was true");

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
        return show_json(&args.name, name, entry, &order, &regs_of, &contributors, &expanded, &chain);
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
        match pkg_set::parse_member(raw, name).map_err(|e| Error::Set(e.to_string()))? {
            pkg_set::Member::Package(p) => {
                rows.push((p.clone(), from_of(raw), resolve_name(&chain, &p).label()));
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
            let held: Vec<&String> = pkgs
                .iter()
                .filter(|p| matches!(resolve_name(&chain, p), Resolution::Held))
                .collect();
            if !held.is_empty() {
                println!();
                println!("held (no repo in the chain pins these):");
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

#[allow(clippy::too_many_arguments)]
fn show_json(
    raw_ref: &str,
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
                Ok(pkg_set::Member::Package(p)) => serde_json::json!({
                    "member": p, "kind": "package", "from": from,
                    "resolves_to": resolve_json(&resolve_name(chain, &p)),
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
        "set": raw_ref.strip_prefix('+').unwrap_or(raw_ref),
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
                })
                .collect(),
        )
    }

    #[test]
    fn resolve_name_pinned_reports_winning_repo() {
        let c = chain(&[("Common", &[("gcc", "14.2.0", 3)]), ("Base", &[("gcc", "13.0", 1)])]);
        match resolve_name(&c, "gcc") {
            Resolution::Pinned { repo, version, release } => {
                assert_eq!(repo, "Common"); // position decides, not the higher version
                assert_eq!(version, "14.2.0");
                assert_eq!(release, 3);
            }
            _ => panic!("expected pinned"),
        }
    }

    #[test]
    fn resolve_name_held_when_no_repo_carries_it() {
        let c = chain(&[("Common", &[("gcc", "14.2.0", 3)])]);
        assert!(matches!(resolve_name(&c, "ghost"), Resolution::Held));
    }

    #[test]
    fn resolution_label_forms() {
        assert_eq!(
            Resolution::Pinned { repo: "Base".into(), version: "1.0".into(), release: 2 }.label(),
            "1.0-2 @Base"
        );
        assert_eq!(Resolution::Unpinned { repo: "Base".into() }.label(), "unpinned @Base");
        assert_eq!(Resolution::Held.label(), "held (no pin in chain)");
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
