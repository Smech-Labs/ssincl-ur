//! `pkg check-update` -- ask whether updates exist, change nothing, by diffing
//! pin maps rather than building the index. Semantics: pkg-check-update(1).

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use pkg_resolve::PackageId;

use crate::cli::CheckUpdateArgs;
use crate::cmd::{Ctx, Error};
use crate::common::pins::{Installed, PinVerdict, classify};
use crate::common::local_pins::{self, Held};
use crate::common::{cache, pin_chain, verbose};

/// Updates are available. Matches `dnf check-update`, so existing timer and
/// monitoring glue works unchanged.
pub const EXIT_UPDATES_AVAILABLE: u8 = 100;

/// One package the operator is told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub installed: String,
    /// The N-V-R the chain names, absent when the name is held.
    pub available: Option<String>,
    pub repo: Option<String>,
}

pub fn run(ctx: &Ctx, args: CheckUpdateArgs) -> Result<ExitCode, Error> {
    let installed = installed_nvrs(ctx, &args.names)?;
    let pins = local_pins::load_quiet(ctx)?;
    let names = Some(installed.keys().map(String::as_str).collect());
    let (mut available, held, by_pin, tier, needs) = if args.exact {
        let (rows, chain) = exact_rows(ctx, &args, &installed)?;
        let by_pin = local_pins::held(&pins, names, local_pins::below_full(&chain));
        (rows, Vec::new(), by_pin, "exact", crate::common::NeedsNewer::of_chain(ctx, &chain))
    } else {
        let (a, h, chain) = pin_rows(ctx, &args, &installed)?;
        let by_pin = local_pins::held(&pins, names, local_pins::below_pins(&chain));
        let needs = crate::common::NeedsNewer {
            names: chain.needs_newer_pkg(),
            repos: chain.needs_newer_repos(),
            pkg_published: a.iter().any(|r| r.name == "pkg"),
            pkg_pinned: pins.get("pkg").is_some(),
            floor: crate::common::Floor::below(chain.min_pkg(), chain.pinned("pkg").map(|(_, (v, _))| v.as_str())),
        };
        (a, h, by_pin, "pins", needs)
    };
    // Applying these takes an operator decision, not an upgrade.
    available.retain(|r| pins.get(&r.name).is_none());
    // While the chain carries what this pkg cannot read, upgrading pkg is the
    // only update that can be applied; reporting the rest as available would
    // promise what `pkg upgrade` refuses.
    if needs.blocks() {
        needs.report(ctx.json);
        available.retain(|r| r.name == "pkg");
        // A pkg below the floor is an update, but not one that unblocks.
        if available.is_empty() || needs.floor.as_ref().is_some_and(|f| !f.published) {
            needs.refuse()?;
        }
    }
    emit(ctx, &available, &held, &by_pin, tier);
    Ok(if available.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_UPDATES_AVAILABLE)
    })
}

/// Installed N-V-Rs by name. A pin names a package name, so every subpkg
/// rides one pointer; a name whose subpkgs disagree carries each N-V-R.
///
/// Opened read-only, so this works as an unprivileged user -- the whole point
/// of a command a desktop applet or an operator's timer can run.
fn installed_nvrs(
    ctx: &Ctx,
    names: &[String],
) -> Result<Installed, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root)?;
    let wanted: BTreeSet<&str> = names.iter().map(|s| s.as_str()).collect();
    let mut out = Installed::new();
    for (id, m) in state.list() {
        if !wanted.is_empty() && !wanted.contains(id.name.as_str()) {
            continue;
        }
        out.entry(m.package.name.clone())
            .or_default()
            .insert((m.package.version.clone(), m.package.release));
    }
    if !wanted.is_empty() {
        // A name the operator asked about that is not installed is a mistake
        // worth surfacing, not an empty answer.
        for w in &wanted {
            if !out.contains_key(*w) {
                return Err(Error::Resolve(format!(
                    "{w} is not installed; check-update reports on installed packages"
                )));
            }
        }
    }
    Ok(out)
}

/// The cheap tier: pin maps vs installed N-V-Rs, no manifests.
fn pin_rows(
    ctx: &Ctx,
    args: &CheckUpdateArgs,
    installed: &Installed,
) -> Result<(Vec<Row>, Vec<Row>, crate::common::pins::PinChain), Error> {
    let store;
    let cache = if args.no_cache {
        None
    } else {
        store = pkg_fetch_blob::MetadataCache::new(cache::metadata_dir());
        Some(&store)
    };
    let chain = pin_chain(ctx, cache, args.provisional)?;
    // A repo that published no pin file cannot be answered for cheaply. Its
    // names would otherwise be reported as held, which reads as "orphaned"
    // rather than "not asked".
    let unbacked = chain.unbacked();
    if !unbacked.is_empty() {
        crate::common::progress::eprint_line(format_args!(
            "warning: {} published no pin file; names only it answers for are \
             reported as held. Use --exact for an authoritative answer.",
            unbacked.join(", ")
        ));
    }

    let mut available = Vec::new();
    let mut held = Vec::new();
    for (name, verdict) in classify(&chain, installed) {
        let installed_nvr = nvrs_of(installed, &name).unwrap_or_default();
        match verdict {
            PinVerdict::Current => {}
            PinVerdict::Moved { repo, from, to } => available.push(Row {
                name,
                installed: from,
                available: Some(to),
                repo: Some(repo),
            }),
            PinVerdict::Held => held.push(Row {
                name,
                installed: installed_nvr,
                available: None,
                repo: None,
            }),
        }
    }
    Ok((available, held, chain))
}

/// The authoritative tier: resolve the plan `pkg upgrade` would apply and
/// report the packages it would actually touch. Costs the full index build.
fn exact_rows(
    ctx: &Ctx,
    args: &CheckUpdateArgs,
    installed: &Installed,
) -> Result<(Vec<Row>, crate::common::chain::RepoChain), Error> {
    let chain = crate::common::build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;
    let state =
        pkg_state::open_readonly(&ctx.state_root)?;
    let mut goals = Vec::new();
    for (id, _) in state.list() {
        let id = PackageId::new(id.name.clone(), id.subpkg.clone());
        if !installed.contains_key(&id.name) {
            continue;
        }
        if let Some(pinned) = chain.pinned(&id) {
            goals.push(pkg_resolve::Goal::Converge(
                pkg_resolve::Selected::from_manifest(pinned),
            ));
        }
    }
    let repo_idx = chain.shadowed_index();
    let view = pkg_resolve::StateView::from_manifests(state.list().map(|(_, m)| m.clone()));
    let closure = pkg_resolve::from_both(&repo_idx, &view)
        .resolve(&goals)
        .map_err(|e| Error::Resolve(e.to_string()))?;

    // Report at package-name granularity so the two tiers are comparable; a
    // closure speaks in subpkgs.
    let mut rows: BTreeMap<String, Row> = BTreeMap::new();
    for (from, to) in &closure.upgrade {
        rows.insert(
            from.id.name.clone(),
            Row {
                name: from.id.name.clone(),
                installed: from.nvr(),
                available: Some(to.nvr()),
                repo: None,
            },
        );
    }
    for sel in &closure.install {
        rows.entry(sel.id.name.clone()).or_insert_with(|| Row {
            name: sel.id.name.clone(),
            installed: nvrs_of(installed, &sel.id.name).unwrap_or_else(|| "-".into()),
            available: Some(sel.nvr()),
            repo: None,
        });
    }
    Ok((rows.into_values().collect(), chain))
}

fn nvrs_of(installed: &Installed, name: &str) -> Option<String> {
    let nvrs = installed.get(name)?;
    Some(nvrs.iter().map(|(v, r)| format!("{v}-{r}")).collect::<Vec<_>>().join(", "))
}

fn emit(ctx: &Ctx, available: &[Row], held: &[Row], by_pin: &[Held], tier: &str) {
    crate::common::progress::clear();
    verbose::log(
        1,
        format!(
            "check-update [{tier}]: {} available, {} held",
            available.len(),
            held.len()
        ),
    );
    if ctx.json {
        let row = |r: &Row| {
            serde_json::json!({
                "name": r.name,
                "installed": r.installed,
                "available": r.available,
                "repo": r.repo,
            })
        };
        let payload = serde_json::json!({
            "ok": true,
            "tier": tier,
            "updates_available": !available.is_empty(),
            "available": available.iter().map(row).collect::<Vec<_>>(),
            "held": held.iter().map(row).collect::<Vec<_>>(),
            "held_by_pin": by_pin,
        });
        println!("{payload}");
        return;
    }
    if available.is_empty() && held.is_empty() && by_pin.is_empty() {
        println!("no updates available");
        return;
    }
    for r in available {
        let to = r.available.as_deref().unwrap_or("-");
        match &r.repo {
            Some(repo) => println!("{} {} -> {} [{}]", r.name, r.installed, to, repo),
            None => println!("{} {} -> {}", r.name, r.installed, to),
        }
    }
    if !held.is_empty() {
        println!();
        println!(
            "{} package(s) held -- no repo in the chain pins them:",
            held.len()
        );
        for r in held {
            println!("  {} {}", r.name, r.installed);
        }
    }
    if !by_pin.is_empty() {
        println!();
        println!("{} package(s) held by a local pin (`pkg unpin` to release):", by_pin.len());
        for h in by_pin {
            println!("  {}", local_pins::describe(h));
        }
    }
    if available.is_empty() {
        println!();
        println!("no updates available");
    }
}
