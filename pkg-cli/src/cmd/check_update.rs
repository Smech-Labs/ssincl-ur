//! `pkg check-update` -- ask whether updates exist, change nothing.
//!
//! The point of this command is what it does NOT do. `pkg upgrade --dry-run`
//! already reports what would change, but it pays the full index build to get
//! there: every repo's manifests, one GET per pkg-meta, tens of MB against a
//! chain the size of Base + Common. That is affordable when an operator is
//! about to upgrade and unaffordable for a question asked on a timer whose
//! answer is usually "no".
//!
//! So the default tier diffs pin maps -- 4 KB for Base, 25 KB for Common --
//! against the installed set, and short-circuits entirely when the repo's
//! `timestamp.json` still names the snapshot the metadata cache last saw. No
//! manifest is parsed and, on the common no-change path, one 475-byte signed
//! GET per repo is the entire cost.
//!
//! ### Three outcomes, not a count
//!
//! - **available** -- the chain pins a different N-V-R than what is installed.
//! - **held** -- no repo in the chain pins the name at all. Reported, never
//!   dropped and never guessed at: a package that merely moved between repos
//!   must not look the same as one that is current.
//! - **current** -- installed N-V-R equals the pin.
//!
//! ### The default tier is advisory
//!
//! Convergence is payload-digest identity, not an N-V-R comparison, so a pin
//! diff cannot see a same-N-V-R rebuild whose bytes changed, nor a subpkg the
//! new build sheds, nor a dependency a package gained. `--exact` resolves the
//! real plan and is the authoritative answer. The two tiers differ in kind,
//! which is why the output says which one produced it.
//!
//! Exit codes follow the `dnf check-update` convention so a timer or a
//! monitoring check can branch without parsing anything: 0 nothing to do, 100
//! updates available, and a normal failure exit for "could not tell".

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use pkg_resolve::PackageId;

use crate::cli::CheckUpdateArgs;
use crate::cmd::{Ctx, Error};
use crate::common::pins::{PinVerdict, classify};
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
    let (available, held, tier) = if args.exact {
        let rows = exact_rows(ctx, &args, &installed)?;
        (rows, Vec::new(), "exact")
    } else {
        let (a, h) = pin_rows(ctx, &args, &installed)?;
        (a, h, "pins")
    };
    emit(ctx, &available, &held, tier);
    Ok(if available.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_UPDATES_AVAILABLE)
    })
}

/// Installed `name -> (version, release)`. A pin names a package name, so
/// every subpkg rides one pointer and the map is keyed by name; the N-V-R is
/// the same across an installed name's subpkgs.
///
/// Opened read-only, so this works as an unprivileged user -- the whole point
/// of a command a desktop applet or an operator's timer can run.
fn installed_nvrs(
    ctx: &Ctx,
    names: &[String],
) -> Result<BTreeMap<String, (String, u32)>, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root)
        .map_err(|e| Error::State(e.to_string()))?;
    let wanted: BTreeSet<&str> = names.iter().map(|s| s.as_str()).collect();
    let mut out = BTreeMap::new();
    for (id, m) in state.list() {
        if !wanted.is_empty() && !wanted.contains(id.name.as_str()) {
            continue;
        }
        out.insert(
            m.package.name.clone(),
            (m.package.version.clone(), m.package.release),
        );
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
    installed: &BTreeMap<String, (String, u32)>,
) -> Result<(Vec<Row>, Vec<Row>), Error> {
    let store;
    let cache = if args.no_cache {
        None
    } else {
        store = pkg_fetch_blob::MetadataCache::new(cache::metadata_dir());
        Some(&store)
    };
    let chain = pin_chain(ctx, cache)?;
    // A repo that published no pin file cannot be answered for cheaply. Its
    // names would otherwise be reported as held, which reads as "orphaned"
    // rather than "not asked".
    let unbacked = chain.unbacked();
    if !unbacked.is_empty() {
        eprintln!(
            "warning: {} published no pin file; names only it answers for are \
             reported as held. Use --exact for an authoritative answer.",
            unbacked.join(", ")
        );
    }
    let _ = args.provisional;

    let mut available = Vec::new();
    let mut held = Vec::new();
    for (name, verdict) in classify(&chain, installed) {
        let installed_nvr = installed
            .get(&name)
            .map(|(v, r)| format!("{v}-{r}"))
            .unwrap_or_default();
        match verdict {
            PinVerdict::Current => {}
            PinVerdict::Moved { repo, to, .. } => available.push(Row {
                name,
                installed: installed_nvr,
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
    Ok((available, held))
}

/// The authoritative tier: resolve the plan `pkg upgrade` would apply and
/// report the packages it would actually touch. Costs the full index build.
fn exact_rows(
    ctx: &Ctx,
    args: &CheckUpdateArgs,
    installed: &BTreeMap<String, (String, u32)>,
) -> Result<Vec<Row>, Error> {
    let chain = crate::common::build_chain(ctx, args.provisional, crate::common::repo::Facet::Resolve)?;
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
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
            installed: installed
                .get(&sel.id.name)
                .map(|(v, r)| format!("{v}-{r}"))
                .unwrap_or_else(|| "-".into()),
            available: Some(sel.nvr()),
            repo: None,
        });
    }
    Ok(rows.into_values().collect())
}

fn emit(ctx: &Ctx, available: &[Row], held: &[Row], tier: &str) {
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
        });
        println!("{payload}");
        return;
    }
    if available.is_empty() && held.is_empty() {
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
    if available.is_empty() {
        println!();
        println!("no updates available");
    }
}
