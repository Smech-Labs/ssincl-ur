//! `pkg repo add|remove|list` -- the drop-in repo config under
//! `/etc/pkg/repos.d`, managed from a base URL alone.
//!
//! Everything derivable from the URL is derived: the repo name, the priority,
//! the anchor path, the `consumes` edge the repo attests about itself. The one
//! thing that cannot be derived is whether the trust anchor served at that URL
//! is the anchor the operator meant to trust -- see [`pin_decision`].

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::cli::{RepoAddArgs, RepoListArgs, RepoRemoveArgs};
use crate::cmd::{Ctx, Error};
use crate::common::{chain, confirm, repos, verbose};

/// What the repo answered when its own anchor was pointed at it.
struct LiveCheck {
    packages: usize,
    pins: bool,
    sets: bool,
    /// The `consumes` edge the repo attests in its pin file, unfiltered.
    attested: Vec<String>,
    /// The name the repo states for itself, if it states one.
    attested_name: Option<String>,
    /// The product line it states, if any.
    attested_stream: Option<String>,
}

/// What `add` keeps beside the anchor: the older roots it authenticated
/// (version, sha256), the directory, whether one is there already, and the
/// clerks (short hex) the pin leaves untrusted.
struct SavedView {
    dir: PathBuf,
    roots: Vec<(u64, String)>,
    replaces: bool,
    refused: Vec<String>,
}

/// How the anchor came to be trusted.
#[derive(Debug)]
enum Pin {
    /// The operator supplied a sha256, from an independent channel, matching
    /// this version of the walked root chain.
    Fingerprint { version: u64 },
    /// Nothing authenticated it; the operator was warned and said yes anyway.
    FirstUse,
}

pub fn add(ctx: &Ctx, args: RepoAddArgs) -> Result<(), Error> {
    let url = normalize_url(&args.url)?;
    let existing = repos::scan_dir(&ctx.repos_dir).map_err(|e| Error::Repo(e.to_string()))?;

    // Shape check only, before any network: a URL with no path segment cannot
    // name a repo if the repo turns out to state no name of its own, and
    // saying so now is more use than a 404 from a host that was never a repo.
    // The derived name is deliberately discarded -- identity comes from the
    // pin file below, and this only rules out a URL that could never work.
    if args.name.is_none() {
        name_from_url(&url)?;
    }

    // The newest root is pinned, never 1.root.json: a machine anchored at an
    // old root trusts whatever a retired root key signs as its successor.
    let p = verbose::phase(format!("walk the root chain from {url}/metadata/1.root.json"));
    let chain = pkg_fetch_blob::fetch_root_chain(&url)
        .map_err(|e| Error::Repo(format!("walk the root chain of {url}: {e}")))?;
    p.done_with(format!("{} root(s)", chain.len()));
    let root_bytes = chain.last().expect("a chain holds at least 1.root.json").clone();

    // Self-verification proves the envelope is internally consistent. It says
    // nothing about identity -- an attacker's anchor self-verifies happily.
    let root = pkg_tuf::verify_root(&root_bytes, None).map_err(|e| {
        Error::Repo(format!("trust anchor does not verify against itself: {e}"))
    })?;
    let walked: Vec<(u64, String)> = chain
        .iter()
        .map(|b| version_and_sha(b))
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Repo(format!("a root in the chain of {url} does not verify: {e}")))?;
    let fingerprint = walked.last().expect("one sha per root").1.clone();
    // A wrong fingerprint first: every later check reads what the repo
    // attests, and under a MITM those errors are the attacker's to choose.
    let pin = pin_decision(args.fingerprint.as_deref(), &walked)?;

    // Check the anchor against the live repo before asking the operator
    // anything: a confirmation spent on a repo that could not have worked is a
    // confirmation wasted, and it teaches the habit of clicking through.
    let live = live_check(&url, &root_bytes)?;

    // Identity comes from the repo's own signed pin file, not from the URL.
    // The last path segment is `Base` for both `/Sandcastle/Base` and a flat
    // `/Base`, so deriving the name from the URL silently mis-names a repo the
    // moment streams exist -- and the wrong name then picks the wrong anchor
    // filename and drops the attested consume edge. An explicit --name still
    // wins, and a repo that states nothing falls back to the URL as before.
    let name = match (&args.name, &live.attested_name) {
        (Some(n), _) => validate_name(n)?,
        (None, Some(n)) => validate_name(n)?,
        (None, None) => name_from_url(&url)?,
    };
    if let Some(d) = existing.iter().find(|d| d.config.name == name) {
        return Err(Error::Repo(format!(
            "repo {name} is already configured at {}; remove it first, or pass \
             --name to add this URL under a different name",
            d.path.display()
        )));
    }

    let configured: Vec<&repos::RepoConfig> =
        existing.iter().filter(|d| d.config.in_chain()).map(|d| &d.config).collect();

    // Refuse a chain that spans two product lines. Here, not at resolve time:
    // a human is standing in front of this command and nothing is broken yet,
    // whereas refusing later would brick a machine mid-migration at exactly
    // the moment it needs pkg to work. A repo in no stream is neutral and
    // never conflicts -- that is every repo shipped before streams existed.
    if !args.allow_mixed_stream
        && let Some(mine) = live.attested_stream.as_deref()
        && let Some(other) = configured
            .iter()
            .find(|c| c.stream.as_deref().is_some_and(|s| s != mine))
    {
        return Err(Error::Repo(format!(
            "{name} is in stream {mine}, but {} is already configured in \
             stream {}. Mixing product lines resolves packages across \
             builds that were never tested together. Remove the other \
             stream's repos first, or pass --allow-mixed-stream if this is \
             a migration window.",
            other.name,
            other.stream.as_deref().unwrap_or("?"),
        )));
    }
    let consumes = resolve_consumes(&args.consumes, &live.attested, &configured)?;
    let priority = match args.priority {
        Some(p) if p < 0 => {
            return Err(Error::Repo(format!("priority must not be negative, got {p}")));
        }
        Some(p) => p,
        None => next_priority(&existing),
    };

    let anchor_path = anchor_dir(ctx).join(format!("{}.root.json", name.to_lowercase()));
    let config_path = ctx
        .repos_dir
        .join(format!("{priority:02}-{}.toml", name.to_lowercase()));
    if config_path.exists() {
        return Err(Error::Repo(format!(
            "{} already exists; pass --priority to pick a different slot",
            config_path.display()
        )));
    }
    // Replacing an existing anchor is a different act from pinning a first
    // one, and only the second is what the confirmation below asks about. The
    // anchor write is an unconditional overwrite, so without this an add whose
    // derived filename collides silently swaps out the trust root another repo
    // is still verifying against -- the exact move an attacker wants, executed
    // by a routine command. Byte-identical is a no-op re-add and is allowed,
    // and so is an older anchor that walks forward to this root: the same
    // trust relationship, rotated since `remove --keep-anchor` left it. That
    // one is kept as it is, since its content keys the rollback floor.
    let keep_anchor = match std::fs::read(&anchor_path) {
        Ok(held) if held != root_bytes => {
            let walks = pkg_fetch_blob::walk_root_chain(&url, held.clone())
                .is_ok_and(|c| c.last() == Some(&root_bytes));
            if !walks {
                return Err(anchor_clash(&existing, &anchor_path, &held));
            }
            true
        }
        _ => false,
    };

    let cfg = repos::RepoConfig {
        name: name.clone(),
        url: Some(url.clone()),
        tuf_root: Some(anchor_path.clone()),
        path: None,
        priority,
        enabled: !args.disabled,
        consumes: consumes.clone(),
        stream: live.attested_stream.clone(),
        provenance_only: false,
        canonical_url: None,
        supplier: None,
    };
    let body = repos::render(&cfg).map_err(|e| Error::Repo(e.to_string()))?;

    let anchor_version = if keep_anchor {
        std::fs::read(&anchor_path)
            .ok()
            .and_then(|b| pkg_tuf::verify_root(&b, None).ok())
            .map_or(root.version, |r| r.version)
    } else {
        root.version
    };
    let range = saved_range(&pin, anchor_version);
    let dropped = dropped_clerks(&chain, range.start);
    let saved_dir = crate::common::chain_keys::saved_roots_dir(&anchor_path);
    let view = SavedView {
        replaces: saved_dir.is_dir(),
        dir: saved_dir,
        roots: walked.iter().filter(|(v, _)| range.contains(v)).cloned().collect(),
        refused: dropped.clone(),
    };
    let saved: Vec<(u64, &Vec<u8>)> = walked
        .iter()
        .map(|(v, _)| *v)
        .zip(chain.iter())
        .filter(|(v, _)| range.contains(v))
        .collect();

    let plan = AddPlan {
        cfg: &cfg,
        url: &url,
        root: &root,
        fingerprint: &fingerprint,
        live: &live,
        pin: &pin,
        config_path: &config_path,
        saved: &view,
    };
    if !ctx.json {
        print_add_plan(&plan);
        if keep_anchor {
            println!("  (the anchor already there walks forward to the root above; kept as it is)");
        }
        if !dropped.is_empty() {
            println!(
                "\nWARNING: packages signed by {} will be refused: the root that enrolled \
                 it is older than\nthe one your fingerprint matched. To keep them \
                 installable, add the repo with the\nfingerprint of an older root from \
                 the published list instead.",
                dropped.join(", ")
            );
        }
    }

    if args.dry_run {
        if ctx.json {
            emit_add_json(&plan, false);
        } else {
            println!("\nDry run -- nothing written.");
        }
        verbose::log(1, "dry run: nothing written");
        return Ok(());
    }

    if matches!(pin, Pin::FirstUse) {
        confirm::ask(
            ctx,
            "Pin this anchor? [y/N]",
            "pinning an anchor fetched from the server it would authenticate is \
             trust-on-first-use and needs an interactive confirmation; pass \
             --fingerprint <sha256> to authenticate it instead (--yes does not \
             substitute)",
        )?;
    }

    if !keep_anchor {
        repo_layout::atomic_write(&anchor_path, &root_bytes)
            .map_err(|source| Error::Io { path: anchor_path.clone(), source })?;
    }
    write_saved_roots(&anchor_path, &saved)?;
    repo_layout::atomic_write(&config_path, body.as_bytes()).map_err(|source| Error::Io {
        path: config_path.clone(),
        source,
    })?;

    verbose::log(1, format!("wrote {} and {}", config_path.display(), anchor_path.display()));
    if ctx.json {
        emit_add_json(&plan, true);
    } else {
        println!("\nAdded repo {name} at priority {priority}.");
    }
    Ok(())
}

/// The versions older than the anchor (at `anchor_version`) that are
/// authenticated too and saved beside it, so packages a retired clerk signed
/// stay installable without asking the mirror about older roots: from the one
/// a fingerprint matched, each later one signed by the one before. None on
/// first use: the operator's check covers only the root printed, the newest,
/// and a mirror can put a forged prefix that still verifies into it below it.
fn saved_range(pin: &Pin, anchor_version: u64) -> std::ops::Range<u64> {
    match pin {
        Pin::Fingerprint { version } => (*version).min(anchor_version)..anchor_version,
        Pin::FirstUse => anchor_version..anchor_version,
    }
}

/// Replace the roots saved beside `anchor` with `saved`, (version, bytes).
fn write_saved_roots(anchor: &Path, saved: &[(u64, &Vec<u8>)]) -> Result<(), Error> {
    let dir = crate::common::chain_keys::saved_roots_dir(anchor);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    if dir.is_dir() {
        std::fs::remove_dir_all(&dir).map_err(io(&dir))?;
    }
    if saved.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(&dir).map_err(io(&dir))?;
    for (version, bytes) in saved {
        let path = dir.join(format!("{version}.root.json"));
        repo_layout::atomic_write(&path, bytes).map_err(io(&path))?;
    }
    Ok(())
}

/// The targets keys (short hex) the root just before `from` enrolled that no
/// root from `from` on does: the clerk an anchor authenticated at `from`
/// refuses, whose packages are most likely still published.
fn dropped_clerks(chain: &[Vec<u8>], from: u64) -> Vec<String> {
    let keys = |r: &pkg_tuf::Root| -> Vec<String> {
        r.role(pkg_tuf::RoleName::Targets)
            .map(|role| {
                role.keyids
                    .iter()
                    .filter_map(|id| r.keys.get(id))
                    .map(|k| k.keyval.public.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    };
    let roots: Vec<pkg_tuf::Root> =
        chain.iter().filter_map(|b| pkg_tuf::verify_root(b, None).ok()).collect();
    let kept: std::collections::BTreeSet<String> =
        roots.iter().filter(|r| r.version >= from).flat_map(keys).collect();
    let mut gone: Vec<String> = roots
        .iter()
        .filter(|r| r.version.checked_add(1) == Some(from))
        .flat_map(keys)
        .filter(|k| !kept.contains(k))
        .map(|k| k[..16.min(k.len())].to_string())
        .collect();
    gone.sort();
    gone.dedup();
    gone
}

/// The refusal for an anchor path holding a root unrelated to this repo's.
fn anchor_clash(existing: &[repos::DropIn], path: &Path, held: &[u8]) -> Error {
    let sha = hex::encode(Sha256::digest(held));
    let owned = existing.iter().any(|d| d.config.tuf_root.as_deref() == Some(path));
    Error::Repo(if owned {
        format!(
            "{} already holds a DIFFERENT trust anchor (sha256 {sha}); this add \
             would replace it, which is a re-pin, not an add. Remove the repo \
             that owns it first (`pkg repo remove <name>`), or pass --name to \
             add this one under a different name.",
            path.display()
        )
    } else {
        format!(
            "{} holds a DIFFERENT trust anchor (sha256 {sha}) that no configured \
             repo uses, left over from a removed one, and it does not walk \
             forward to this repo's newest root. Delete that file if you mean \
             to pin this repo afresh, or pass --name to add it under a \
             different name.",
            path.display()
        )
    })
}

pub fn remove(ctx: &Ctx, args: RepoRemoveArgs) -> Result<(), Error> {
    let all = repos::scan_dir(&ctx.repos_dir).map_err(|e| Error::Repo(e.to_string()))?;
    let target = find_one(ctx, &all, &args.name, "remove the file you mean by hand")?;

    // A consumer left pointing at an absent repo is a dangling edge, and
    // dangling edges refuse *every* later pkg command, not just this one.
    let dependents = dependents(&all, target);
    if !dependents.is_empty() && !args.force {
        return Err(Error::Repo(format!(
            "{} is consumed by {}; removing it leaves dangling edges that refuse \
             every later pkg command. Drop the edge from those repos first, or \
             pass --force.",
            args.name,
            dependents.join(", ")
        )));
    }

    // Only unlink an anchor this repo alone points at -- repos sharing one
    // anchor is unusual but legal, and the shared case must not break others.
    let anchor = target.config.tuf_root.as_ref().filter(|a| {
        !args.keep_anchor
            && a.exists()
            && !all
                .iter()
                .any(|d| d.path != target.path && d.config.tuf_root.as_deref() == Some(a.as_path()))
    });

    if !ctx.json {
        println!("Will remove repo {}:", args.name);
        println!("  {}", target.path.display());
        match anchor {
            Some(a) => println!("  {}", a.display()),
            None => {
                if let Some(a) = &target.config.tuf_root {
                    println!("  (keeping anchor {})", a.display());
                }
            }
        }
        if !dependents.is_empty() {
            println!(
                "\nWARNING: {} still consume(s) it; their edges become dangling.",
                dependents.join(", ")
            );
        }
    }

    if !ctx.assume_yes {
        confirm::ask(
            ctx,
            "Remove it? [y/N]",
            "removing a repo needs a confirmation; re-run with --yes to proceed \
             non-interactively",
        )?;
    }

    // Read before the anchor goes: the floor is keyed on (url, anchor
    // content), so another drop-in with both still verifies against it, and a
    // kept anchor re-added later is the same trust relationship.
    let floor = match (&target.config.url, &target.config.tuf_root) {
        (Some(url), Some(root)) if !args.keep_anchor => std::fs::read(root)
            .ok()
            .filter(|bytes| !shares_floor(&all, target, url, bytes))
            .map(|bytes| (url, crate::common::trust_state::Anchor::new(root, &bytes))),
        _ => None,
    };
    std::fs::remove_file(&target.path)
        .map_err(|source| Error::Io { path: target.path.clone(), source })?;
    if let Some((url, anchor)) = &floor {
        crate::common::trust_state::forget(url, anchor);
    }
    if let Some(a) = anchor {
        std::fs::remove_file(a).map_err(|source| Error::Io { path: a.clone(), source })?;
        let saved = crate::common::chain_keys::saved_roots_dir(a);
        if saved.is_dir() {
            std::fs::remove_dir_all(&saved).map_err(|source| Error::Io { path: saved, source })?;
        }
    }
    verbose::log(1, format!("removed {}", target.path.display()));
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "repo-remove",
            "name": args.name,
            "config_path": target.path.display().to_string(),
            "anchor_removed": anchor.map(|a| a.display().to_string()),
            "dependents": dependents,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("\nRemoved repo {}.", args.name);
    }
    Ok(())
}

/// Whether a drop-in other than `target` has `url` and an anchor holding
/// `bytes`, and so keeps using the floor `target` recorded.
fn shares_floor(all: &[repos::DropIn], target: &repos::DropIn, url: &str, bytes: &[u8]) -> bool {
    all.iter().any(|d| {
        d.path != target.path
            && d.config.url.as_deref() == Some(url)
            && d.config.tuf_root.as_ref().and_then(|a| std::fs::read(a).ok()).as_deref() == Some(bytes)
    })
}

pub fn enable(ctx: &Ctx, args: crate::cli::RepoToggleArgs) -> Result<(), Error> {
    set_enabled(ctx, &args.name, true, args.force)
}

pub fn disable(ctx: &Ctx, args: crate::cli::RepoToggleArgs) -> Result<(), Error> {
    set_enabled(ctx, &args.name, false, args.force)
}

/// Flip one drop-in's `enabled`, leaving url, anchor, priority and consumes
/// exactly as they were -- the point is parking a repo, not re-deriving it.
///
/// The flip is refused when it would produce a chain that every later `pkg`
/// command refuses, because the damage does not show up here: a dangling edge
/// surfaces on the *next* command, far from the change that caused it.
fn set_enabled(ctx: &Ctx, name: &str, want: bool, force: bool) -> Result<(), Error> {
    let all = repos::scan_dir(&ctx.repos_dir).map_err(|e| Error::Repo(e.to_string()))?;
    // Flipping one of several could enable two repos of the same name, which
    // load_dir refuses outright. Make the operator disambiguate.
    let target = find_one(ctx, &all, name, "edit the one you mean")?;

    let verb = if want { "enabled" } else { "disabled" };
    if target.config.enabled == want {
        emit_toggle(ctx, name, want, &target.path, false);
        verbose::log(1, format!("{name} already {verb}; nothing to do"));
        return Ok(());
    }

    if !force {
        preflight(&all, target, want)?;
    }

    let mut cfg = target.config.clone();
    cfg.enabled = want;
    let body = repos::render(&cfg).map_err(|e| Error::Repo(e.to_string()))?;
    repo_layout::atomic_write(&target.path, body.as_bytes()).map_err(|source| Error::Io {
        path: target.path.clone(),
        source,
    })?;

    emit_toggle(ctx, name, want, &target.path, true);
    verbose::log(1, format!("{name} {verb} in {}", target.path.display()));
    Ok(())
}

fn emit_toggle(ctx: &Ctx, name: &str, want: bool, path: &std::path::Path, changed: bool) {
    let verb = if want { "enabled" } else { "disabled" };
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "repo-toggle",
            "name": name,
            "enabled": want,
            "config_path": path.display().to_string(),
            "changed": changed,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else if changed {
        println!("Repo {name} {verb}.");
    } else {
        println!("Repo {name} is already {verb}.");
    }
}

/// The one drop-in carrying `name`. Several may carry it while only one is
/// enabled; acting on whichever `scan_dir` lists first would be a guess.
fn find_one<'a>(
    ctx: &Ctx,
    all: &'a [repos::DropIn],
    name: &str,
    remedy: &str,
) -> Result<&'a repos::DropIn, Error> {
    let matches: Vec<&repos::DropIn> = all.iter().filter(|d| d.config.name == name).collect();
    match matches.as_slice() {
        [] => Err(no_repo_named(ctx, all, name)),
        [one] => Ok(one),
        many => {
            let paths: Vec<String> = many.iter().map(|d| d.path.display().to_string()).collect();
            Err(Error::Repo(format!(
                "{} drop-ins carry the name {name} ({}); {remedy} rather than guessing",
                many.len(),
                paths.join(", ")
            )))
        }
    }
}

fn no_repo_named(ctx: &Ctx, all: &[repos::DropIn], name: &str) -> Error {
    let known: Vec<&str> = all.iter().map(|d| d.config.name.as_str()).collect();
    Error::Repo(format!(
        "no repo named {name} under {}{}",
        ctx.repos_dir.display(),
        if known.is_empty() {
            String::new()
        } else {
            format!("; configured: {}", known.join(", "))
        }
    ))
}

/// What `repo list` leaves out without --all. A provenance-only repo is
/// counted as such even when it is enabled: it is not "disabled".
fn not_shown(hidden: &[(&repos::RepoConfig, String)]) -> String {
    let prov = hidden.iter().filter(|(r, _)| r.provenance_only).count();
    let off = hidden.len() - prov;
    let counts: Vec<String> = [(off, "disabled"), (prov, "provenance-only")]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    format!("{} repo(s) not shown; pass --all.", counts.join(" and "))
}

/// The enabled repos that consume `target`, which removing or disabling it
/// would leave with a dangling edge.
fn dependents<'a>(all: &'a [repos::DropIn], target: &repos::DropIn) -> Vec<&'a str> {
    all.iter()
        .filter(|d| {
            d.config.in_chain()
                && d.path != target.path
                && d.config.consumes.contains(&target.config.name)
        })
        .map(|d| d.config.name.as_str())
        .collect()
}

/// Refuse a flip whose result no later command would load. Simulating the
/// post-flip set and running the real orderer catches dangling edges, cycles
/// and duplicate names together, rather than hand-checking each.
fn preflight(all: &[repos::DropIn], target: &repos::DropIn, want: bool) -> Result<(), Error> {
    // The specific message first: it names the repos to fix, which the
    // orderer's generic dangling-edge error does not.
    if !want {
        let dependents = dependents(all, target);
        if !dependents.is_empty() {
            return Err(Error::Repo(format!(
                "{} is consumed by {}; disabling it hides it from the chain, \
                 leaving those edges dangling, which refuses every later pkg \
                 command. Disable them first, or pass --force.",
                target.config.name,
                dependents.join(", ")
            )));
        }
    }

    let after: Vec<repos::RepoConfig> = all
        .iter()
        .map(|d| {
            let mut c = d.config.clone();
            if d.path == target.path {
                c.enabled = want;
            }
            c
        })
        .filter(|c| c.in_chain())
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    for c in &after {
        if !seen.insert(c.name.clone()) {
            return Err(Error::Repo(format!(
                "enabling {} would make two enabled repos named {}, which is \
                 refused at load; disable the other one first, or pass --force.",
                target.config.name, c.name
            )));
        }
    }
    repos::order(after).map_err(|e| {
        Error::Repo(format!(
            "that would leave a chain no later pkg command accepts: {e}. \
             Fix the other repo first, or pass --force."
        ))
    })?;
    Ok(())
}

pub fn list(ctx: &Ctx, args: RepoListArgs) -> Result<(), Error> {
    let all = repos::scan_dir(&ctx.repos_dir).map_err(|e| Error::Repo(e.to_string()))?;
    let by_path = |name: &str| -> String {
        all.iter()
            .find(|d| d.config.name == name)
            .map(|d| d.path.display().to_string())
            .unwrap_or_default()
    };

    // The in-chain set is the one that has an order; disabled and
    // provenance-only repos have no position, so they are appended rather than
    // woven in.
    let enabled: Vec<repos::RepoConfig> =
        all.iter().filter(|d| d.config.in_chain()).map(|d| d.config.clone()).collect();
    let ordered = repos::order(enabled).map_err(|e| Error::Repo(e.to_string()))?;
    let mut rows: Vec<(&repos::RepoConfig, String)> =
        ordered.iter().map(|r| (r, by_path(&r.name))).collect();
    let disabled: Vec<(&repos::RepoConfig, String)> = all
        .iter()
        .filter(|d| !d.config.in_chain())
        .map(|d| (&d.config, d.path.display().to_string()))
        .collect();
    if args.all {
        rows.extend(disabled.iter().cloned());
    }

    let trust: Vec<Option<Trust>> =
        rows.iter().map(|(r, _)| args.trust.then(|| trust_of(r))).collect();

    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "repo-list",
            "repos_dir": ctx.repos_dir.display().to_string(),
            "repos": rows.iter().zip(&trust).map(|((r, path), t)| serde_json::json!({
                "name": r.name,
                "priority": r.priority,
                "enabled": r.enabled,
                "provenance_only": r.provenance_only,
                "url": r.url,
                "path": r.path.as_ref().map(|p| p.display().to_string()),
                "tuf_root": r.tuf_root.as_ref().map(|p| p.display().to_string()),
                "consumes": r.consumes,
                "stream": r.stream,
                "config_path": path,
                "trust": t.as_ref().map(Trust::to_json),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }

    if rows.is_empty() {
        println!("No repos configured under {}.", ctx.repos_dir.display());
        if !disabled.is_empty() {
            println!("{}", not_shown(&disabled));
        }
        verbose::log(1, "no configured repos");
        return Ok(());
    }

    let w = rows.iter().map(|(r, _)| r.name.len()).max().unwrap_or(4).max(4);
    println!("{:<w$}  {:>4}  {:<7}  SOURCE", "NAME", "PRI", "ENABLED", w = w);
    for ((r, _), t) in rows.iter().zip(&trust) {
        let source = match (&r.url, &r.path) {
            (Some(u), _) => u.clone(),
            (None, Some(p)) => p.display().to_string(),
            (None, None) => "-".to_string(),
        };
        println!(
            "{:<w$}  {:>4}  {:<7}  {}",
            r.name,
            r.priority,
            match (r.provenance_only, r.enabled) {
                (true, _) => "prov",
                (false, true) => "yes",
                (false, false) => "no",
            },
            source,
            w = w
        );
        if let Some(st) = &r.stream {
            println!("{:<w$}  {:>4}  {:<7}  stream {st}", "", "", "", w = w);
        }
        if !r.consumes.is_empty() {
            println!("{:<w$}  {:>4}  {:<7}  consumes {}", "", "", "", r.consumes.join(", "), w = w);
        }
        for line in t.iter().flat_map(Trust::lines) {
            println!("{:<w$}  {:>4}  {:<7}  {line}", "", "", "", w = w);
        }
    }
    if !args.all && !disabled.is_empty() {
        println!("\n{}", not_shown(&disabled));
    }
    println!(
        "\nConfig order. Runtime order can differ: a repo's own attested consumes \
         edge outranks this."
    );
    verbose::log(1, format!("{} repo(s) listed", rows.len()));
    Ok(())
}

/// What one repo's machine-side trust looks like, for `list --trust`.
struct Trust {
    /// The anchor file's root version and sha256, or why it could not be read.
    anchor: Result<(u64, String), String>,
    /// The newest root version this machine has recorded for the repo.
    seen: Option<u64>,
    /// The newest root walked from the anchor, or why the walk failed.
    current: Result<(u64, String), String>,
    /// The older roots saved beside the anchor (version, sha256), and
    /// whether they lead into it, which is when their keys count.
    saved: Vec<(u64, String)>,
    saved_used: bool,
}

fn version_and_sha(bytes: &[u8]) -> Result<(u64, String), String> {
    let root = pkg_tuf::verify_root(bytes, None).map_err(|e| e.to_string())?;
    Ok((root.version, hex::encode(Sha256::digest(bytes))))
}

fn trust_of(r: &repos::RepoConfig) -> Trust {
    let none = |why: &str| Trust {
        anchor: Err(why.to_string()),
        seen: None,
        current: Err(why.to_string()),
        saved: Vec::new(),
        saved_used: false,
    };
    let Some(url) = r.url.as_deref() else {
        return none("local repo, nothing to walk");
    };
    let Some(path) = &r.tuf_root else {
        return none("no tuf_root configured");
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return none(&format!("{}: {e}", path.display())),
    };
    let anchor = version_and_sha(&bytes);
    let older = anchor
        .as_ref()
        .map_or_else(|_| Vec::new(), |(v, _)| crate::common::chain_keys::saved_roots(path, *v));
    // saved_roots is the contiguous run ending just below the anchor.
    let first = anchor.as_ref().map_or(0, |(v, _)| v.saturating_sub(older.len() as u64));
    let saved: Vec<(u64, String)> =
        (first..).zip(older.iter().map(|b| hex::encode(Sha256::digest(b)))).collect();
    let saved_used = !older.is_empty()
        && older
            .iter()
            .chain(std::iter::once(&bytes))
            .try_fold(None, |prev: Option<pkg_tuf::Root>, b| pkg_tuf::verify_root(b, prev.as_ref()).map(Some))
            .is_ok();
    let seen =
        crate::common::trust_state::load(url, &crate::common::trust_state::Anchor::new(path, &bytes))
            .map(|t| t.root);
    let p = verbose::phase(format!("walk {}'s root chain from its anchor", r.name));
    let current = pkg_fetch_blob::walk_root_chain(url, bytes)
        .map_err(|e| e.to_string())
        .and_then(|chain| version_and_sha(chain.last().expect("the walk keeps the anchor")));
    p.done_with(match &current {
        Ok((v, _)) => format!("root version {v}"),
        Err(_) => "failed".to_string(),
    });
    Trust { anchor, seen, current, saved, saved_used }
}

impl Trust {
    fn lines(&self) -> Vec<String> {
        let shown = |r: &Result<(u64, String), String>| match r {
            Ok((v, sha)) => format!("root v{v} sha256 {sha}"),
            Err(e) => format!("unavailable: {e}"),
        };
        vec![
            format!("anchor   {}", shown(&self.anchor)),
            format!(
                "seen     {}",
                self.seen.map_or("nothing recorded yet".to_string(), |v| format!("root v{v}"))
            ),
            format!("current  {}", shown(&self.current)),
        ]
        .into_iter()
        .chain(self.saved.iter().map(|(v, sha)| {
            let note = if self.saved_used { "" } else { " (does not lead into the anchor; ignored)" };
            format!("saved    root v{v} sha256 {sha}{note}")
        }))
        .collect()
    }

    fn to_json(&self) -> serde_json::Value {
        let part = |r: &Result<(u64, String), String>| match r {
            Ok((v, sha)) => serde_json::json!({ "root_version": v, "sha256": sha }),
            Err(e) => serde_json::json!({ "error": e }),
        };
        serde_json::json!({
            "anchor": part(&self.anchor),
            "seen_root_version": self.seen,
            "current": part(&self.current),
            "saved": self
                .saved
                .iter()
                .map(|(v, sha)| serde_json::json!({ "root_version": v, "sha256": sha }))
                .collect::<Vec<_>>(),
            "saved_used": self.saved_used,
        })
    }
}

/// Decide whether the anchor may be pinned, and on what basis.
///
/// A fingerprint supplied out-of-band is the only thing that authenticates
/// these bytes -- they arrived from the very server they would authenticate,
/// over a URL that is routinely plain http. With one, the comparison has
/// already happened and no prompt is owed. Without one, this is
/// trust-on-first-use; the caller must say so and ask.
///
/// It may match any root in `walked` (version, sha256), oldest first: each
/// later root is signed by the one before, so authenticating version k
/// authenticates the newest, and a published fingerprint survives a rotation.
fn pin_decision(want: Option<&str>, walked: &[(u64, String)]) -> Result<Pin, Error> {
    let Some(want) = want else {
        return Ok(Pin::FirstUse);
    };
    let want = want.trim().to_lowercase();
    if let Some((version, _)) = walked.iter().find(|(_, sha)| *sha == want) {
        return Ok(Pin::Fingerprint { version: *version });
    }
    let (newest, got) = walked.last().map_or((0, ""), |(v, s)| (*v, s.as_str()));
    Err(Error::Repo(format!(
        "trust anchor fingerprint mismatch -- nothing written.\n  expected {want}\n  \
         got      {got} (root version {newest}; no earlier root matches either)\n\
         Either the URL serves a different repo than you meant, or the anchor was \
         substituted in transit."
    )))
}

/// Point the candidate anchor at the repo it claims to anchor and run a full
/// TUF refresh. Proves the anchor verifies this repo's live metadata chain --
/// which is a different question from whether it is the *right* anchor.
fn live_check(url: &str, root_bytes: &[u8]) -> Result<LiveCheck, Error> {
    let p = verbose::phase("verify metadata chain against the candidate anchor");
    let client = pkg_fetch_blob::TufClient::with_root_bytes(url.to_string(), root_bytes)
        .map_err(|e| Error::Repo(format!("build tuf client: {e}")))?;
    let view = client.refresh().map_err(|e| {
        Error::Repo(format!(
            "the newest root served at {url} does not verify that repo's own \
             metadata chain: {e}"
        ))
    })?;
    // The current set is current.json's once the repo has rolled under the
    // split, and targets.json then names no pkg-meta at all -- so counting the
    // view's own keys reports a healthy repo as carrying zero packages.
    let packages = match client.fetch_current(&view) {
        Ok(Some(current)) => current.pkg_meta_keys().count(),
        Ok(None) => view.pkg_meta_keys().count(),
        Err(e) => return Err(Error::Repo(format!("fetch {url} metadata/current.json: {e}"))),
    };
    // A transient failure here would write a drop-in with no stream and no
    // consume edge, permanently; only a target the repo does not list is
    // absent.
    let optional = |key: &str| {
        client
            .fetch_optional_target(&view, key)
            .map_err(|e| Error::Repo(format!("{url}: tuf: {key}: {e}")))
    };
    let pins = optional("metadata/provisional_pins.json")?;
    let sets = optional("metadata/sets.json")?.is_some();
    let file = pins.as_deref().map(chain::PinFile::parse).unwrap_or_default();
    p.done_with(format!("{packages} package manifest(s)"));
    Ok(LiveCheck {
        packages,
        pins: pins.is_some(),
        sets,
        attested: file.consumes,
        attested_name: file.name,
        attested_stream: file.stream,
    })
}

/// The edge to write. Operator override wins over what the repo attests; both
/// are filtered to repos that are actually configured, because an edge naming
/// an absent repo is refused at load time and would break every later command.
fn resolve_consumes(
    requested: &[String],
    attested: &[String],
    configured: &[&repos::RepoConfig],
) -> Result<Vec<String>, Error> {
    let known = |n: &String| configured.iter().any(|c| c.name == *n);
    if !requested.is_empty() {
        let unknown: Vec<&str> =
            requested.iter().filter(|n| !known(n)).map(|s| s.as_str()).collect();
        if !unknown.is_empty() {
            return Err(Error::Repo(format!(
                "--consumes names repo(s) that are not configured and enabled: {}. \
                 Add them first; an edge to an absent repo refuses every later \
                 pkg command.",
                unknown.join(", ")
            )));
        }
        return Ok(requested.to_vec());
    }
    let (kept, dropped): (Vec<String>, Vec<String>) =
        attested.iter().cloned().partition(known);
    if !dropped.is_empty() {
        verbose::log(
            1,
            format!("dropped attested consumes edge(s) not configured here: {}", dropped.join(", ")),
        );
    }
    Ok(kept)
}

/// Highest configured priority plus 10, so a repo added later sits above what
/// is already there. Matches the 10/20/30 laddering the image bake writes.
fn next_priority(existing: &[repos::DropIn]) -> i64 {
    existing
        .iter()
        .map(|d| d.config.priority)
        .max()
        .map(|p| p.saturating_add(10))
        .unwrap_or(10)
        .max(10)
}

/// The anchor lives beside the drop-in directory, not inside it -- `repos.d`
/// holds `*.toml` and nothing else. Deriving it from `--repos-dir` rather than
/// hardcoding `/etc/pkg` keeps a redirected config tree self-consistent.
fn anchor_dir(ctx: &Ctx) -> PathBuf {
    match ctx.repos_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => ctx.repos_dir.clone(),
    }
}

fn normalize_url(url: &str) -> Result<String, Error> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::Repo("base URL must not be empty".into()));
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(Error::Repo(format!(
            "base URL must start with http:// or https://, got {url}"
        )));
    }
    Ok(trimmed.to_string())
}

/// The repo name is the last path segment: `http://h:8082/Common/` -> `Common`.
fn name_from_url(url: &str) -> Result<String, Error> {
    let after_scheme = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .trim_end_matches('/');
    let segment = after_scheme.rsplit('/').next().unwrap_or_default();
    if segment.is_empty() || !after_scheme.contains('/') {
        return Err(Error::Repo(format!(
            "cannot derive a repo name from {url} -- it has no path segment. \
             Pass --name, or point at the repo root (e.g. http://host:8082/Common)"
        )));
    }
    validate_name(segment)
}

/// The name becomes a filename component in two places, so it is held to
/// filename rules rather than merely being non-empty.
fn validate_name(name: &str) -> Result<String, Error> {
    let bad = |why: &str| Error::Repo(format!("invalid repo name {name:?}: {why}"));
    if name.is_empty() {
        return Err(bad("must not be empty"));
    }
    if name == "." || name == ".." {
        return Err(bad("must not be . or .."));
    }
    if name.starts_with('.') {
        return Err(bad("must not start with a dot"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(bad("only ASCII letters, digits, dash, underscore and dot are allowed"));
    }
    Ok(name.to_string())
}

/// Everything `add` has decided, for the plan it prints or emits.
struct AddPlan<'a> {
    cfg: &'a repos::RepoConfig,
    url: &'a str,
    root: &'a pkg_tuf::Root,
    fingerprint: &'a str,
    live: &'a LiveCheck,
    pin: &'a Pin,
    config_path: &'a Path,
    saved: &'a SavedView,
}

fn print_add_plan(plan: &AddPlan) {
    let AddPlan { cfg, url, root, fingerprint, live, pin, config_path, saved } = *plan;
    println!("Repo:      {}", cfg.name);
    if live.attested_name.is_none() {
        // Say so plainly: the name was taken from the URL, which is a guess.
        println!("           (name taken from the URL -- this repo states none)");
    }
    println!("Base URL:  {url}");
    println!(
        "Reachable: yes -- {} package manifest(s), pins {}, sets {}",
        live.packages,
        if live.pins { "present" } else { "absent" },
        if live.sets { "present" } else { "absent" }
    );
    let mut attests: Vec<String> = Vec::new();
    if let Some(n) = &live.attested_name {
        attests.push(format!("name {n}"));
    }
    if let Some(st) = &live.attested_stream {
        attests.push(format!("stream {st}"));
    }
    if !live.attested.is_empty() {
        attests.push(format!("consumes {}", live.attested.join(", ")));
    }
    if !attests.is_empty() {
        println!("Attests:   {}", attests.join("; "));
    }

    println!("\nTrust anchor  {url}/metadata/{}.root.json (newest, walked from 1.root.json)", root.version);
    println!("  sha256    {fingerprint}");
    println!("  version   {}", root.version);
    println!("  expires   {}", root.expires);
    for (kid, key) in &root.keys {
        println!("  key       {kid} ({})", key.keytype);
    }
    let roles: Vec<String> = root
        .roles
        .iter()
        .map(|(n, r)| format!("{n} {}/{}", r.threshold, r.keyids.len()))
        .collect();
    println!("  roles     {} (threshold/keys)", roles.join(", "));

    match pin {
        Pin::Fingerprint { version } if *version == root.version => println!(
            "\nThe sha256 above matches the fingerprint you supplied, so this \
             anchor is\nauthenticated against a channel independent of the fetch."
        ),
        Pin::Fingerprint { version } => println!(
            "\nThe fingerprint you supplied matches root version {version}. Each \
             later version is\nsigned by the one before it, so the newest root \
             above is authenticated\nthrough them against a channel independent of \
             the fetch."
        ),
        Pin::FirstUse => println!(
            "\nWARNING: this anchor was fetched from the same server it would \
             authenticate.\nThat is trust-on-first-use, not authentication -- \
             a machine in the middle\nwould have handed back its own anchor, \
             and everything above would still\nhave verified. Confirm the \
             sha256 against a channel you trust, or re-run\nwith --fingerprint \
             <sha256> to have pkg check it for you."
        ),
    }

    println!("\nWill write:");
    println!("  {}", config_path.display());
    if let Some(a) = &cfg.tuf_root {
        println!("  {}", a.display());
    }
    for (version, sha) in &saved.roots {
        println!("  {}/{version}.root.json (sha256 {sha})", saved.dir.display());
    }
    if saved.replaces {
        println!("  (replacing the older roots an earlier add saved in {})", saved.dir.display());
    }
    println!(
        "  priority {}{}{}",
        cfg.priority,
        if cfg.consumes.is_empty() {
            String::new()
        } else {
            format!(", consumes {}", cfg.consumes.join(", "))
        },
        if cfg.enabled { "" } else { ", disabled" }
    );
}

fn emit_add_json(plan: &AddPlan, written: bool) {
    let AddPlan { cfg, root, fingerprint, live, pin, config_path, saved, .. } = *plan;
    let v = serde_json::json!({
        "ok": true,
        "kind": "repo-add",
        "name": cfg.name,
        "url": cfg.url,
        "priority": cfg.priority,
        "enabled": cfg.enabled,
        "consumes": cfg.consumes,
        "attested_consumes": live.attested,
        "attested_name": live.attested_name,
        "attested_stream": live.attested_stream,
        "config_path": config_path.display().to_string(),
        "tuf_root": cfg.tuf_root.as_ref().map(|p| p.display().to_string()),
        "fingerprint": fingerprint,
        "root_version": root.version,
        "authenticated": matches!(pin, Pin::Fingerprint { .. }),
        "matched_version": match pin {
            Pin::Fingerprint { version } => Some(*version),
            Pin::FirstUse => None,
        },
        "packages": live.packages,
        "pins": live.pins,
        "sets": live.sets,
        "saved_roots": saved
            .roots
            .iter()
            .map(|(v, sha)| serde_json::json!({ "root_version": v, "sha256": sha }))
            .collect::<Vec<_>>(),
        "saved_roots_dir": saved.dir.display().to_string(),
        "refused_clerks": saved.refused,
        "written": written,
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(name: &str, priority: i64) -> repos::RepoConfig {
        repos::RepoConfig {
            name: name.into(),
            url: Some(format!("http://h/{name}")),
            tuf_root: Some(PathBuf::from("/t")),
            path: None,
            priority,
            enabled: true,
            consumes: Vec::new(),
            stream: None,
            provenance_only: false,
            canonical_url: None,
            supplier: None,
        }
    }

    fn drop_in(name: &str, priority: i64) -> repos::DropIn {
        repos::DropIn {
            path: PathBuf::from(format!("/etc/pkg/repos.d/{priority}-{name}.toml")),
            config: cfg(name, priority),
        }
    }

    #[test]
    fn name_comes_from_the_last_path_segment() {
        assert_eq!(name_from_url("http://localhost:8082/Common").unwrap(), "Common");
        assert_eq!(name_from_url("http://localhost:8082/Common/").unwrap(), "Common");
        assert_eq!(name_from_url("https://h/a/b/Base").unwrap(), "Base");
    }

    #[test]
    fn a_url_with_no_path_segment_has_no_name() {
        assert!(name_from_url("http://localhost:8082").is_err());
    }

    #[test]
    fn normalize_strips_trailing_slashes_and_demands_http() {
        assert_eq!(normalize_url("http://h/Common///").unwrap(), "http://h/Common");
        assert!(normalize_url("ftp://h/Common").is_err());
        assert!(normalize_url("  ").is_err());
        // A file path is not a base URL, however repo-shaped it looks.
        assert!(normalize_url("/data/repo/Common").is_err());
    }

    #[test]
    fn names_are_held_to_filename_rules() {
        assert!(validate_name("Common").is_ok());
        assert!(validate_name("buildroot-3.4").is_ok());
        // Each of these would escape or hide the drop-in it names.
        assert!(validate_name("../etc").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name(".hidden").is_err());
        for dots in [".", ".."] {
            assert!(validate_name(dots).unwrap_err().to_string().contains("must not be . or .."));
        }
        assert!(validate_name("").is_err());
        assert!(validate_name("na me").is_err());
    }

    #[test]
    fn a_traversing_segment_is_refused_at_the_url_too() {
        assert!(name_from_url("http://h/..").is_err());
    }

    // A provenance-only consumer has no chain edge to leave dangling.
    #[test]
    fn a_provenance_only_consumer_does_not_hold_its_repo() {
        let base = drop_in("Base", 10);
        let mut floor = drop_in("Buildroot-6.4", 0);
        floor.config.consumes = vec!["Base".into()];
        floor.config.provenance_only = true;
        let all = [base.clone(), floor];
        assert!(dependents(&all, &base).is_empty());
        assert!(preflight(&all, &base, false).is_ok());
    }

    #[test]
    fn enabling_a_second_drop_in_of_an_enabled_name_is_refused() {
        let live = drop_in("Common", 10);
        let mut parked = drop_in("Common", 30);
        parked.config.enabled = false;
        let all = [live, parked.clone()];
        let e = preflight(&all, &parked, true).unwrap_err().to_string();
        assert!(e.contains("two enabled repos named Common") && e.contains("--force"), "{e}");
    }

    #[test]
    fn priority_ladders_above_what_is_configured() {
        assert_eq!(next_priority(&[]), 10);
        assert_eq!(next_priority(&[drop_in("Base", 10)]), 20);
        assert_eq!(next_priority(&[drop_in("Base", 10), drop_in("Common", 20)]), 30);
        // A negative floor still lands on the first real slot, not below it.
        assert_eq!(next_priority(&[drop_in("Odd", -50)]), 10);
    }

    #[test]
    fn attested_edges_are_filtered_to_configured_repos() {
        let base = cfg("Base", 10);
        let configured = vec![&base];
        // Base is configured and kept; Ghost is not and would dangle.
        let out = resolve_consumes(
            &[],
            &["Base".to_string(), "Ghost".to_string()],
            &configured,
        )
        .unwrap();
        assert_eq!(out, ["Base"]);
    }

    #[test]
    fn attested_edges_are_dropped_entirely_when_nothing_is_configured() {
        let out = resolve_consumes(&[], &["Base".to_string()], &[]).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn requested_edges_override_attested_and_are_validated() {
        let base = cfg("Base", 10);
        let configured = vec![&base];
        let out = resolve_consumes(
            &["Base".to_string()],
            &["Something".to_string()],
            &configured,
        )
        .unwrap();
        assert_eq!(out, ["Base"]);
        assert!(resolve_consumes(&["Ghost".to_string()], &[], &configured).is_err());
    }

    #[test]
    fn fingerprint_mismatch_refuses_and_match_authenticates() {
        let got = "ab".repeat(32);
        let walked = vec![(1, got.clone())];
        assert!(matches!(
            pin_decision(Some(&got), &walked).unwrap(),
            Pin::Fingerprint { version: 1 }
        ));
        // Case and surrounding whitespace are transcription noise, not a
        // different fingerprint.
        assert!(matches!(
            pin_decision(Some(&format!("  {}  ", got.to_uppercase())), &walked).unwrap(),
            Pin::Fingerprint { version: 1 }
        ));
        let e = pin_decision(Some(&"cd".repeat(32)), &walked).unwrap_err().to_string();
        assert!(e.contains("root version 1"), "{e}");
    }

    #[test]
    fn a_fingerprint_of_an_older_root_in_the_chain_authenticates() {
        let walked = vec![(1, "aa".repeat(32)), (2, "bb".repeat(32)), (3, "cc".repeat(32))];
        assert!(matches!(
            pin_decision(Some(&"bb".repeat(32)), &walked).unwrap(),
            Pin::Fingerprint { version: 2 }
        ));
        assert!(matches!(
            pin_decision(Some(&"cc".repeat(32)), &walked).unwrap(),
            Pin::Fingerprint { version: 3 }
        ));
        let e = pin_decision(Some(&"dd".repeat(32)), &walked).unwrap_err().to_string();
        assert!(e.contains(&format!("got      {} (root version 3", "cc".repeat(32))), "{e}");
    }

    #[test]
    fn no_fingerprint_is_first_use_never_silent_success() {
        assert!(matches!(
            pin_decision(None, &[(1, "ab".repeat(32))]).unwrap(),
            Pin::FirstUse
        ));
    }

    #[test]
    fn first_use_saves_no_older_root_and_a_kept_anchor_bounds_the_range() {
        assert!(saved_range(&Pin::FirstUse, 3).is_empty());
        assert_eq!(saved_range(&Pin::Fingerprint { version: 1 }, 3), 1..3);
        assert!(saved_range(&Pin::Fingerprint { version: 3 }, 3).is_empty());
        // A kept anchor older than the matched root: trust starts at it.
        assert!(saved_range(&Pin::Fingerprint { version: 2 }, 1).is_empty());
        assert_eq!(saved_range(&Pin::Fingerprint { version: 2 }, 1).start, 1);
    }

    #[test]
    fn only_the_clerk_just_before_the_matched_root_is_warned_about() {
        use pkg_tuf::{RoleName, Root, Signer};
        let signer = |b: u8| Signer::new(pkg_sign::PrivateKey::from_bytes([b; 32])).unwrap();
        let root = |v: u64, rk: &Signer, clerk: &Signer, by: &[&Signer]| {
            let mut r = Root::new(v, "2099-01-01T00:00:00Z".into());
            pkg_tuf::enroll(&mut r, RoleName::Root, rk).unwrap();
            for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
                pkg_tuf::enroll(&mut r, role, clerk).unwrap();
            }
            let mut env = by[0].sign_role(r).unwrap();
            for s in &by[1..] {
                env = s.cosign(env).unwrap();
            }
            env.to_json_bytes().unwrap()
        };
        let (rk, a, b, c) = (signer(1), signer(2), signer(3), signer(4));
        let chain = vec![root(1, &rk, &a, &[&rk]), root(2, &rk, &b, &[&rk]), root(3, &rk, &b, &[&rk]), root(4, &rk, &c, &[&rk])];
        let short = |s: &Signer| pkg_sign::encode_pubkey(&s.key().check_ed25519().unwrap())[..16].to_string();
        assert_eq!(dropped_clerks(&chain, 1), Vec::<String>::new());
        assert_eq!(dropped_clerks(&chain, 2), vec![short(&a)]);
        assert_eq!(dropped_clerks(&chain, 3), Vec::<String>::new(), "v2's clerk is v3's");
        assert_eq!(dropped_clerks(&chain, 4), vec![short(&b)]);
    }

    #[test]
    fn anchor_sits_beside_the_repos_dir_not_in_it() {
        let mut ctx = test_ctx();
        ctx.repos_dir = PathBuf::from("/etc/pkg/repos.d");
        assert_eq!(anchor_dir(&ctx), PathBuf::from("/etc/pkg"));
        // A bare relative dir has no usable parent; fall back to itself rather
        // than writing the anchor to the process CWD.
        ctx.repos_dir = PathBuf::from("repos.d");
        assert_eq!(anchor_dir(&ctx), PathBuf::from("repos.d"));
    }

    fn test_ctx() -> Ctx {
        Ctx {
            repos_dir: PathBuf::from("/etc/pkg/repos.d"),
            ..Ctx::for_test(Path::new("/tmp"))
        }
    }
}
