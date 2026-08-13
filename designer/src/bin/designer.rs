//! `designer` -- the autonomous agent binary.
//!
//! Scaffold scope: `designer init <path>` lays out `data/designer/`
//! and creates the journal; `designer status <path>` reports schema
//! version + row counts; `designer run <path>` is a stub that prints
//! "loop not implemented" and exits non-zero. The design loop lands
//! in the implementing phase.

use std::process::ExitCode;

use std::path::{Path, PathBuf};

use designer::{
    ClosureState, Config, DataDirs, DispatcherClient, Journal, NewSeedSuggestion, RegistrySet,
    Runner, RebuildDispatcher, SCHEMA_VERSION, Step, SuggestionConfidence, SuggestionSource, closure,
    format_recipe,
    init_data_dir, lint_recipe, lint_recipe_dir, parse_name_version_from_url,
};
use designer::rows::{NewClosure, NewTarget};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let sub = args.next();
    match sub.as_deref() {
        Some("init") => init(args),
        Some("status") => status(args),
        Some("load-closure") => load_closure(args),
        Some("import-registry") => import_registry(args),
        Some("add-seed") => add_seed(args),
        Some("create") => create(args),
        Some("pause") => set_state(args, "pause", ClosureState::Paused, &[ClosureState::Active]),
        Some("resume") => set_state(args, "resume", ClosureState::Active, &[ClosureState::Paused]),
        Some("abandon") => abandon(args),
        Some("redo") => redo(args),
        Some("reap") => reap(args),
        Some("suggest") => suggest(args),
        Some("notify-version") => notify_version(args),
        Some("retire-rules") => retire_rules(args),
        Some("seed-classification-corpus") => seed_classification_corpus(args),
        Some("rule-export") => rule_export(args),
        Some("rule-import") => rule_import(args),
        Some("license-export") => license_export(args),
        Some("license-import") => license_import(args),
        Some("license-gaps") => license_gaps(args),
        Some("malware-gaps") => malware_gaps(args),
        Some("malware-rules") => malware_rules(args),
        Some("attestation-gaps") => attestation_gaps(args),
        Some("dashboard") => dashboard(args),
        Some("review") => review(args),
        Some("fmt") => fmt(args, false),
        Some("lint") => fmt(args, true),
        Some("run") => run(args),
        Some("version") | Some("--version") => {
            println!("designer {}", version_stamp::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{}", USAGE);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("designer: unknown subcommand {other:?}\n\n{}", USAGE);
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "\
designer -- autonomous recipe-crafting agent for urlinux

The <data-root> argument is the data ROOT (e.g. /data); designer
places itself under <root>/designer -- you never type /designer.
It may be omitted everywhere: it then resolves from
$URLINUX_DATA_ROOT or ~/.config/urlinux/deploy.env (the file the
systemd units read). An explicit <data-root> always wins. Passing
the /designer subdir itself is a hard error (pass its parent).

usage:
    designer init         <data-root>                  lay out <data-root>/, create journal + config.toml
    designer status       <data-root>                  report schema version + row counts
    designer load-closure <data-root> <closure.toml>   load a closure spec into the journal
    designer import-registry <data-root> <closure> <tree-dir> [--note TEXT] [--paused]
                                                      import an exported registry tree (a dir
                                                      holding registry.toml + recipes/<pkg>/,
                                                      e.g. an untarred `make export` slice) as
                                                      a new closure. Every registered recipe is
                                                      cloned into a designer-owned candidate
                                                      with [recipe].release stamped so the
                                                      rebuild lands a distinct N-V-R: one past
                                                      the recipe's release in the canonical
                                                      registry (canonical_recipes_root) if it is
                                                      already there, else 1 (a new package). The
                                                      source tree is never modified. Each recipe
                                                      becomes a Pending target. The closure is
                                                      filed Paused so the runner can't claim a
                                                      half-loaded set, then resumed to Active
                                                      (building) once every target is filed --
                                                      pass --paused to leave it paused for review
                                                      instead. A synthesized closure.toml is
                                                      written under data/designer/closures/<closure>/.
                                                      Refuses if the closure name already exists.
    designer create       <data-root> <closure> [--registry REPO] [--active] [--note TEXT]
                                                      allocate a new, empty closure. --registry
                                                      names the canonical registry every target
                                                      promotes and lands into (must match a
                                                      [[registry]] entry in config.toml); omit
                                                      to use the default. Starts paused so every
                                                      target can be filed (add-seed / redo /
                                                      candidate_submit) before the runner claims
                                                      any; pass --active to start building at
                                                      once. Refuses if the name already exists.
    designer pause        <data-root> <closure> [--note TEXT]
                                                      pause an active closure (Active -> Paused)
                                                      so the runner ignores it. Fails loud if the
                                                      closure is not active. Use to break a
                                                      converger/approve race, then resume.
    designer resume       <data-root> <closure>       resume a paused closure (Paused -> Active)
                                                      so the runner claims its targets again.
    designer abandon      <data-root> <closure> --reason TEXT [--force]
                                                      drive a closure terminal (Active|Paused ->
                                                      Abandoned) so its on-disk artifacts become
                                                      reapable. --reason is recorded on the row;
                                                      stranded pending seed suggestions are
                                                      rejected. Follow with `designer reap`.
                                                      REFUSES while the closure holds staged
                                                      (accepted, unflushed) members -- flush them
                                                      or withdraw them first; --force discards.
    designer add-seed     <data-root> <closure> <name>
                          [--upstream URL] [--recipe-path PATH]
                          [--from-url URL --license SPDX
                                          [--sha256 HEX] [--verify auto|none]
                                          [--version V] [--description TEXT]]
                                                      add a target row directly; creates the
                                                      closure if absent (scratchpad mode).
                                                      --from-url fetches + verifies the source
                                                      via pkg-fetch and writes a stub recipe
                                                      under data/designer/candidates/<name>/<id>/.
                                                      --license is REQUIRED with --from-url
                                                      (SPDX expression; no placeholder accepted).
                                                      --description is one line of END-USER text:
                                                      what does this package do. Functionality
                                                      only -- provenance, GPG/sha verification
                                                      notes, and dep-rationale go in [[source]]
                                                      comments or the commit message, not here.
    designer redo         <data-root> <closure> <name> --recipe-path PATH [--no-release-bump]
                          [--description TEXT] [--homepage URL]
                          [--summary-file PATH]
                                                      re-run designer over an existing
                                                      curated recipe. PATH is the canonical
                                                      recipe directory (e.g.
                                                      data/recipes/<reg>/recipes/<pkg>/);
                                                      the recipe is cloned into a fresh
                                                      candidate dir under
                                                      data/designer/candidates/<name>/ with
                                                      [recipe].release bumped +1 (so the
                                                      rebuild supersedes the already-built
                                                      N-V-R), and a new target row is filed
                                                      under <closure>. Pass --no-release-bump
                                                      to clone verbatim without bumping.
                                                      Output is reviewed via `designer
                                                      review` exactly like a from-scratch
                                                      designer attempt. --description,
                                                      --homepage, and --summary-file fill
                                                      [recipe] metadata: end-user content
                                                      only (what does this package do),
                                                      never provenance or verification
                                                      notes.
    designer reap         <data-root> <closure> [--dry-run]
                                                      reclaim a terminal (abandoned/completed)
                                                      closure's on-disk iteration artifacts
                                                      (per-attempt candidate dirs + build logs)
                                                      and stamp reaped_at. Journal rows are kept
                                                      -- history and the failure corpus survive;
                                                      this frees disk only. Refuses non-terminal
                                                      closures and ones with a building target.
                                                      Idempotent. --dry-run reports the
                                                      reclaimable byte total without deleting.
    designer suggest      <data-root> <name> --closure <closure> [--detail TEXT] [--source operator|...]
                                                      record a seed suggestion for review;
                                                      --closure binds it to an existing
                                                      closure so `designer-mcp
                                                      suggestion_accept` can seed it as a
                                                      target there (without it the accept
                                                      has nowhere to land)
    designer notify-version
                          <data-root> <name> <version> [--detail TEXT]
                                                      record an UpstreamBump seed suggestion
                                                      (upstream-watcher's contribution channel)
    designer retire-rules <data-root>                  run the auto-retire policy once;
                                                      retire curated rules whose failure
                                                      counter has outpaced their success
                                                      counter beyond the configured ratio
    designer seed-classification-corpus
                          <data-root> [<corpus.toml>]   load the bundled (or alternative)
                                                      classification-rule corpus into the
                                                      journal as candidate rules.
                                                      Idempotent over rule slug.
    designer rule-export  <data-root> [--out PATH]
                          [--knowledge-only | --curation-only] [--include-retired]
                                                      write a portable TOML rule bundle. Default
                                                      destination is the shared exchange folder
                                                      data/knowledge/rules.toml (sibling of the
                                                      data dir); --out overrides (use
                                                      /dev/stdout to pipe). Carries knowledge +
                                                      curation rules; drops ids, scores,
                                                      lifecycle state, timestamps. Deterministic
                                                      (sorted by slug) modulo the meta timestamp.
    designer rule-import  <data-root> [bundle.toml | dir]
                          [--knowledge-only | --curation-only]
                                                      load rule bundle(s) into the journal. With
                                                      no path, ingests every *.toml in the shared
                                                      exchange folder data/knowledge/; a path may
                                                      be a single bundle file or a directory of
                                                      them. Knowledge rules land as fresh
                                                      candidates with zeroed scores (trust is
                                                      re-earned locally); curation rules land
                                                      active. Idempotent over slug.
    designer license-export <data-root> [--out PATH] [--include-needs-review]
                                                      write the journal's license-scan verdicts
                                                      as a portable TOML bundle. Default
                                                      destination is the shared exchange folder
                                                      data/knowledge/license-scans.toml; --out
                                                      overrides (use /dev/stdout to pipe).
                                                      Verdicts travel with full provenance
                                                      (status, resolver, timestamps) keyed by
                                                      (recipe, source sha-set), so an importing
                                                      node skips re-scan and re-review for
                                                      unchanged sources. needs_review rows are
                                                      excluded unless --include-needs-review
                                                      (they regenerate on first dispatch).
                                                      Deterministic (sorted by recipe + sha-set)
                                                      modulo the meta timestamp.
    designer license-import <data-root> [bundle.toml | dir]
                                                      load license-scan verdict bundle(s) into the
                                                      journal. With no path, ingests every *.toml in
                                                      the shared exchange folder data/knowledge/
                                                      (run after untarring a `make export`); a path
                                                      may be a single bundle or a directory. A
                                                      carried-in verdict with no local row is
                                                      inserted with its provenance preserved; a
                                                      settled (auto/resolved) verdict for a recipe
                                                      still open locally as needs_review adopts the
                                                      remote decision in place. A local settled row
                                                      is never overwritten. Idempotent.
    designer malware-rules <data-root> [--promote ID | --retire ID --reason R] [--by WHO]
                                                      list the malware detector rules with the
                                                      calibration evidence promotion turns on:
                                                      package SPREAD (not hit count), waive rate,
                                                      and shadow/active status. --promote takes a
                                                      rule out of shadow so it starts gating every
                                                      future package; --retire stops it firing.
                                                      Both stamp an actor.

    designer malware-gaps <data-root> [--registry PATH] [--scan] [--limit N]
                          [--registry-only | --candidates-only]
                                                      walk EVERY declared registry AND every pending
                                                      proposal's candidate, reporting each recipe
                                                      whose current source sha-set has no malware
                                                      scan recorded. --scan runs and records them.
                                                      Needed after enabling the criterion: the
                                                      runner only scans before a FIRST build, so
                                                      anything already built cannot be promoted
                                                      until swept. Candidates matter because the
                                                      gate keys on the CANDIDATE version, which by
                                                      definition is not the registry's -- sweeping
                                                      only the registry leaves every pending
                                                      proposal refused for want of a scan.
                                                      --registry PATH sweeps just that root. --limit
                                                      bounds each registry and the candidate phase
                                                      separately.

    designer license-gaps <data-root> [--registry PATH] [--scan | --rescan-needs-review]
                                                      walk the canonical registry and report
                                                      every recipe whose current source
                                                      sha-set has no completed license scan
                                                      recorded (never scanned, or stale
                                                      after a source change). These recipes
                                                      refuse to promote until scanned. With
                                                      --scan, each gap's sources are fetched
                                                      and run through license-mcp on the
                                                      spot (config.toml license_api_socket +
                                                      dispatcher_token), recording auto /
                                                      needs_review verdicts -- the backfill
                                                      sweep. PATH defaults to config.toml's
                                                      canonical_recipes_root. Exits non-zero
                                                      while gaps remain, so the backfill
                                                      loop terminates cleanly. With
                                                      --scan also scans the sources of every
                                                      pending-proposal candidate (the
                                                      promotion gate hashes the CANDIDATE,
                                                      not the canonical tree, so a path-source
                                                      license fix living in the candidate is
                                                      otherwise uncovered). With
                                                      --rescan-needs-review (exclusive
                                                      mode), every needs_review row whose
                                                      sources are unchanged is re-scanned
                                                      and superseded in place -- run after
                                                      scanner improvements to shrink the
                                                      review queue; auto rows and human
                                                      (resolved) decisions are never
                                                      touched.
    designer attestation-gaps <data-root> [--registry PATH] [--backfill]
                                                      walk the canonical registry and report
                                                      every keyed recipe (carrying
                                                      upstream-key.asc) whose current source
                                                      sha has no journal signature attestation
                                                      -- never recorded, or gone stale after a
                                                      version bump (a bump clones the recipe
                                                      without re-fetching). With --backfill,
                                                      each gap's source is re-fetched and
                                                      re-verified against upstream-key.asc and
                                                      the fact is recorded. PATH defaults to
                                                      config.toml's canonical_recipes_root.
                                                      Exits non-zero while gaps remain (or a
                                                      backfill fails). See
                                                      docs/design/upstream-signature-attestation.md.
    designer dashboard    <data-root>                  print a one-screen progress snapshot
                                                      (per-closure target counts, pending
                                                      proposals, open blocks, pending
                                                      suggestions). journal-only, no
                                                      dispatcher token needed. Compose with
                                                      `watch -n 5 designer dashboard data`.
    designer review       <data-root>                  interactive TUI over pending seed
                                                      suggestions. j/k navigate, a accept,
                                                      r reject, d derive a deny-rule from
                                                      the current row, q quit. ratatui +
                                                      crossterm; writes seed_suggestions +
                                                      curation_rules only.
    designer fmt          <path>... [--check]
                                                      canonicalize recipe.toml files in place per
                                                      the F1-F6 rules in docs/design/recipes.md
                                                      (section + key order, single-space '=',
                                                      one-per-line [*_deps], comments preserved).
                                                      Each <path> is a recipe.toml, a recipe dir,
                                                      or a tree walked recursively for recipe.toml.
                                                      --check writes nothing and exits non-zero if
                                                      any recipe would change (prints a diff).
                                                      Both modes also run the semantic + cross-file
                                                      lint (missing/orphan patch blobs, unknown or
                                                      mis-ordered [stage] pins, version/url drift,
                                                      TODO placeholders, upstream-key.asc hygiene);
                                                      a lint ERROR fails the run, a WARNING does not.
    designer lint         <path>...                   alias for `designer fmt --check`: report
                                                      recipes that deviate from canonical form or
                                                      trip a semantic lint check, and exit non-zero
                                                      (on drift or any lint error), without
                                                      modifying anything.
    designer run          <data-root> [--once | --watch [--poll SECONDS]]
                                                      run the design loop until idle (default),
                                                      one step (--once), or stay resident and
                                                      iterate on every SIGUSR1 wake or every
                                                      --poll seconds (--watch; SIGTERM/SIGINT
                                                      exit cleanly).
    designer version

See docs/components/designer.md for the full architecture.
";

/// Resolve a `<data-root>` argument (explicit `Some`, or implied
/// `None`) to the designer data dir, logging provenance. The argument
/// is the data ROOT; `/designer` is appended via
/// `designer::cli::resolve_data_dir` (the already-suffixed
/// `/data/designer` form hard-errors).
fn resolve_data_dir(explicit_root: Option<String>, ctx: &str) -> Result<String, ExitCode> {
    match designer::cli::resolve_data_dir(explicit_root) {
        Ok((dir, source)) => {
            eprintln!("designer {ctx}: data dir {dir} (from {source})");
            Ok(dir)
        }
        Err(e) => {
            eprintln!("designer {ctx}: {e}");
            Err(ExitCode::from(2))
        }
    }
}

type StackParts = (Option<RegistrySet>, Option<designer::decision::TopologyView>);

/// The two halves a [`designer::decision::RegistryStack`] is built from: the
/// configured registry set, plus a best-effort dispatcher topology snapshot.
/// The topology supplies the closure's floor chain, so a build_dep already
/// registered in a floor registry (base, under a common closure) is filtered
/// out of the auto-seeded `ClosureExpand` suggestions instead of being
/// re-offered to the operator once per closure. Both halves are optional:
/// unreadable config or an unreachable dispatcher means less filtering, never
/// a wrong seed.
fn registry_stack_parts(config_path: &Path) -> StackParts {
    let Ok(cfg) = Config::read(config_path) else {
        return (None, None);
    };
    let topology = DispatcherClient::from_token_source(&cfg.dispatcher_socket, &cfg.dispatcher_token)
        .ok()
        .and_then(|c| c.layout().ok());
    (Some(cfg.registry_set()), topology)
}

/// Leading non-flag tokens, capped at `max` -- the positionals that
/// precede the first `--flag`. One short of a subcommand's full
/// arity means the `<data-root>` positional was omitted.
fn leading_count(args: &[String], max: usize) -> usize {
    args.iter()
        .take(max)
        .take_while(|a| !a.starts_with("--"))
        .count()
}

/// Guard for implied-data-dir forms: closure/seed names never
/// contain `/` and never name an existing directory, so either
/// almost always means the caller intended `<data-root>` and forgot
/// a later positional.
fn reject_pathlike(ctx: &str, what: &str, value: &str) -> Result<(), ExitCode> {
    if value.contains('/') || Path::new(value).is_dir() {
        eprintln!(
            "designer {ctx}: {what} {value:?} looks like a path; with an implied \
             data dir the positionals shift left -- pass <data-root> explicitly \
             if that was one"
        );
        return Err(ExitCode::from(2));
    }
    Ok(())
}

fn init<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match resolve_data_dir(args.next(), "init") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let dirs = DataDirs::at(&data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer init: layout: {e}");
        return ExitCode::FAILURE;
    }
    match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => {
            let v = j.schema_version().unwrap_or(None).unwrap_or(0);
            if !dirs.config_path.exists() {
                // Hand-formatted commented template -- guides a
                // first-time operator on which paths point at the
                // dispatcher tree rather than the designer one.
                // Round-trip parity with Config::default_for_init
                // is locked in by config.rs's
                // init_template_parses_to_default_values test.
                if let Err(e) = std::fs::write(&dirs.config_path, Config::init_template()) {
                    eprintln!("designer init: write config: {e}");
                    return ExitCode::FAILURE;
                }
            }
            println!(
                "designer init: ok\n  data dir:     {}\n  journal:      {} (schema v{v})\n  config:       {}",
                dirs.root.display(),
                dirs.journal_path.display(),
                dirs.config_path.display(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer init: journal: {e}");
            ExitCode::FAILURE
        }
    }
}

fn status<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match resolve_data_dir(args.next(), "status") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer status: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let v = j.schema_version().unwrap_or(None).unwrap_or(0);
    println!("schema_version = {v} (binary supports v{SCHEMA_VERSION})");
    for t in [
        "closures",
        "targets",
        "attempts",
        "proposals",
        "blocks",
        "knowledge_rules",
        "rule_applications",
        "seed_suggestions",
    ] {
        match j.count(t) {
            Ok(n) => println!("  {t:<20} = {n}"),
            Err(e) => println!("  {t:<20} = ? ({e})"),
        }
    }
    ExitCode::SUCCESS
}

fn reap<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let lead = leading_count(&args, 2);
    let (data_dir, closure) = match lead {
        2 => match resolve_data_dir(Some(args[0].clone()), "reap") {
            Ok(d) => (d, args[1].clone()),
            Err(code) => return code,
        },
        1 => {
            if let Err(code) = reject_pathlike("reap", "<closure>", &args[0]) {
                return code;
            }
            match resolve_data_dir(None, "reap") {
                Ok(d) => (d, args[0].clone()),
                Err(code) => return code,
            }
        }
        _ => {
            eprintln!("designer reap: missing <closure> argument");
            return ExitCode::from(2);
        }
    };
    let mut dry_run = false;
    for a in &args[lead..] {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            other => {
                eprintln!("designer reap: unexpected argument {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer reap: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    if dry_run {
        match designer::reap::plan(&dirs, &j, &closure) {
            Ok(p) if p.eligible => {
                println!(
                    "{}: reclaimable {} bytes across {} target(s), {} attempt(s) (state {}); \
                     run without --dry-run to reap",
                    p.closure, p.bytes, p.targets, p.attempts, p.state
                );
                ExitCode::SUCCESS
            }
            Ok(p) => {
                eprintln!(
                    "{}: nothing to reap (state {}, reaped={}); only terminal, un-reaped \
                     closures are eligible",
                    p.closure, p.state, p.reaped
                );
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("designer reap: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        match designer::reap::reap_closure(&dirs, &j, &closure) {
            Ok(o) if o.already_reaped => {
                eprintln!("{}: already reaped; nothing to do", o.closure);
                ExitCode::FAILURE
            }
            Ok(o) => {
                println!(
                    "{}: reaped {} bytes ({} candidate dir(s), {} log(s))",
                    o.closure, o.bytes_freed, o.candidate_dirs_removed, o.logs_removed
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer reap: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

/// Split `[<data-root>] <closure>` off the front of an arg vector,
/// mirroring `reap`'s form: two leading positionals means the data
/// root was given, one means it was implied (guarded by
/// `reject_pathlike`). Returns `(data_dir, closure, consumed)` where
/// `consumed` is the count of positionals eaten, so the caller can
/// parse trailing flags from `args[consumed..]`.
fn split_root_closure(
    args: &[String],
    ctx: &str,
) -> Result<(String, String, usize), ExitCode> {
    match leading_count(args, 2) {
        2 => {
            let dir = resolve_data_dir(Some(args[0].clone()), ctx)?;
            Ok((dir, args[1].clone(), 2))
        }
        1 => {
            reject_pathlike(ctx, "<closure>", &args[0])?;
            let dir = resolve_data_dir(None, ctx)?;
            Ok((dir, args[0].clone(), 1))
        }
        _ => {
            eprintln!("designer {ctx}: missing <closure> argument");
            Err(ExitCode::from(2))
        }
    }
}

/// `designer create [<data-root>] <closure> [--registry REPO]
/// [--active] [--note TEXT]`. Allocate a new, empty closure -- the CLI
/// twin of the `closure_create` MCP tool. `--registry` names the
/// canonical registry every target promotes and lands into (must match
/// a `[[registry]]` in config.toml); omit to use the default. Starts
/// paused so targets can be filed before the runner claims any; pass
/// `--active` to start building immediately. Refuses if the name exists.
fn create<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let (data_dir, closure, consumed) = match split_root_closure(&args, "create") {
        Ok(t) => t,
        Err(code) => return code,
    };
    let mut registry: Option<String> = None;
    let mut note: Option<String> = None;
    let mut active = false;
    let mut it = args[consumed..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--registry" => match it.next() {
                Some(v) => registry = Some(v.clone()),
                None => {
                    eprintln!("designer create: --registry needs a value");
                    return ExitCode::from(2);
                }
            },
            "--note" => match it.next() {
                Some(v) => note = Some(v.clone()),
                None => {
                    eprintln!("designer create: --note needs a value");
                    return ExitCode::from(2);
                }
            },
            "--active" => active = true,
            "--paused" => active = false,
            other => {
                eprintln!("designer create: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer create: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(ref r) = registry {
        let set = Config::read(&dirs.config_path).map(|c| c.registry_set());
        match set {
            Ok(s) if s.contains(r) => {}
            Ok(s) => {
                let known: Vec<&str> = s.roots().map(|(n, _)| n).collect();
                eprintln!(
                    "designer create: registry {r:?} is not configured (known: {known:?}); \
                     add a [[registry]] entry to {} or omit --registry to use the default",
                    dirs.config_path.display()
                );
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!(
                    "designer create: cannot read {} to validate --registry {r:?}: {e}",
                    dirs.config_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }

    match j.closure_by_name(&closure) {
        Ok(Some(_)) => {
            eprintln!("designer create: closure {closure:?} already exists; abandon it first to recreate");
            return ExitCode::FAILURE;
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("designer create: lookup closure: {e}");
            return ExitCode::FAILURE;
        }
    }

    let state = if active { ClosureState::Active } else { ClosureState::Paused };
    match j.insert_closure_with_state(
        &NewClosure { name: closure.clone(), spec_path: String::new() },
        state,
        note.as_deref(),
        registry.as_deref(),
    ) {
        Ok(_) => {
            println!(
                "designer create: ok\n  closure:      {closure}\n  state:        {}\n  registry:     {}",
                state.as_str(),
                registry.as_deref().unwrap_or("(default)"),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer create: insert closure: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Shared body for `designer pause` and `designer resume`: transition a
/// closure by name between Active and Paused. `next` is the target
/// state, `allowed_from` the states the transition is legal from (so a
/// terminal or already-in-state closure fails loud rather than silently
/// no-ops). CLI twin of the `closure_pause` / `closure_resume` MCP tools.
fn set_state<I: Iterator<Item = String>>(
    args: I,
    ctx: &str,
    next: ClosureState,
    allowed_from: &[ClosureState],
) -> ExitCode {
    let args: Vec<String> = args.collect();
    let (data_dir, closure, consumed) = match split_root_closure(&args, ctx) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let mut note: Option<String> = None;
    let mut it = args[consumed..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--note" => match it.next() {
                Some(v) => note = Some(v.clone()),
                None => {
                    eprintln!("designer {ctx}: --note needs a value");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("designer {ctx}: unexpected argument {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer {ctx}: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    match j.set_closure_state(&closure, next, allowed_from, note.as_deref()) {
        Ok(after) => {
            println!(
                "designer {ctx}: ok\n  closure:      {closure}\n  state:        {}",
                after.state.as_str(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer {ctx}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `designer abandon [<data-root>] <closure> --reason TEXT [--force]`.
/// Drive a closure terminal (from Active or Paused) so its disk
/// artifacts become reapable via `designer reap`. CLI twin of the
/// `closure_abandon` MCP tool. `--reason` is required and recorded on
/// the row; stranded pending seed suggestions are reaped to `rejected`.
/// Refuses while the closure holds staged members unless `--force`.
fn abandon<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let (data_dir, closure, consumed) = match split_root_closure(&args, "abandon") {
        Ok(t) => t,
        Err(code) => return code,
    };
    let mut reason: Option<String> = None;
    let mut force = false;
    let mut it = args[consumed..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--reason" => match it.next() {
                Some(v) => reason = Some(v.clone()),
                None => {
                    eprintln!("designer abandon: --reason needs a value");
                    return ExitCode::from(2);
                }
            },
            "--force" => force = true,
            other => {
                eprintln!("designer abandon: unexpected argument {other:?}");
                return ExitCode::from(2);
            }
        }
    }
    let reason = match reason {
        Some(r) => r,
        None => {
            eprintln!("designer abandon: --reason TEXT is required");
            return ExitCode::from(2);
        }
    };

    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer abandon: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    match j.abandon_closure(&closure, &reason, force) {
        Ok(after) => {
            println!(
                "designer abandon: ok\n  closure:      {closure}\n  state:        {}\n  reap with:    designer reap {closure}",
                after.state.as_str(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer abandon: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `designer fmt <path>... [--check]` and `designer lint <path>...`
/// (the latter forces `--check`). Canonicalizes recipe.toml files per
/// recipe_fmt's F1-F6 rules. Reports acted-on counts and fails loud on
/// an empty match or a parse error; `--check` exits 1 on any drift.
fn fmt<I: Iterator<Item = String>>(args: I, force_check: bool) -> ExitCode {
    let cmd = if force_check { "lint" } else { "fmt" };
    let mut check = force_check;
    let mut paths: Vec<String> = Vec::new();
    for a in args {
        match a.as_str() {
            "--check" => check = true,
            s if s.starts_with('-') => {
                eprintln!("designer {cmd}: unknown flag {s:?}");
                return ExitCode::from(2);
            }
            s => paths.push(s.to_string()),
        }
    }
    if paths.is_empty() {
        eprintln!("designer {cmd}: missing <path> (a recipe.toml, a recipe dir, or a tree to walk)");
        return ExitCode::from(2);
    }

    let mut files: Vec<PathBuf> = Vec::new();
    for p in &paths {
        let path = Path::new(p);
        if path.is_file() {
            files.push(path.to_path_buf());
        } else if path.is_dir() {
            if let Err(e) = collect_recipes(path, &mut files) {
                eprintln!("designer {cmd}: walk {p}: {e}");
                return ExitCode::FAILURE;
            }
        } else {
            eprintln!("designer {cmd}: {p}: no such file or directory");
            return ExitCode::FAILURE;
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        eprintln!("designer {cmd}: no recipe.toml found under the given path(s)");
        return ExitCode::from(2);
    }

    let (mut changed, mut clean, mut errors) = (0usize, 0usize, 0usize);
    let (mut diag_errors, mut diag_warns, mut diag_infos) = (0usize, 0usize, 0usize);
    for f in &files {
        let src = match std::fs::read_to_string(f) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("designer {cmd}: read {}: {e}", f.display());
                errors += 1;
                continue;
            }
        };
        // Semantic + cross-file diagnostics (recipe_lint), keyed off the
        // recipe directory. Independent of the lexical format check
        // above: a recipe can be byte-canonical yet still have a missing
        // patch blob or a mis-typed stage pin. Errors gate; warns advise.
        if let Some(dir) = f.parent() {
            match lint_recipe_dir(dir) {
                Ok(diags) => {
                    for d in &diags {
                        match d.severity {
                            designer::Severity::Error => diag_errors += 1,
                            designer::Severity::Warn => diag_warns += 1,
                            designer::Severity::Info => diag_infos += 1,
                        }
                    }
                    if !diags.is_empty() {
                        println!("{}", f.display());
                        for d in &diags {
                            println!("    {d}");
                        }
                    }
                }
                Err(e) => {
                    eprintln!("designer {cmd}: lint {}: {e}", dir.display());
                    errors += 1;
                }
            }
        }
        if check {
            match lint_recipe(&src) {
                Ok(report) if report.clean => clean += 1,
                Ok(report) => {
                    changed += 1;
                    println!("would reformat {}", f.display());
                    for line in report.diff.lines() {
                        println!("    {line}");
                    }
                }
                Err(e) => {
                    eprintln!("designer {cmd}: {}: {e}", f.display());
                    errors += 1;
                }
            }
        } else {
            match format_recipe(&src) {
                Ok(canonical) if canonical == src => clean += 1,
                Ok(canonical) => match atomic_write(f, &canonical) {
                    Ok(()) => {
                        changed += 1;
                        println!("formatted {}", f.display());
                    }
                    Err(e) => {
                        eprintln!("designer {cmd}: write {}: {e}", f.display());
                        errors += 1;
                    }
                },
                Err(e) => {
                    eprintln!("designer {cmd}: {}: {e}", f.display());
                    errors += 1;
                }
            }
        }
    }

    let total = files.len();
    let verb = if check { "would reformat" } else { "formatted" };
    eprintln!(
        "designer {cmd}: {changed} {verb}, {clean} clean, {errors} error(s); \
         lint: {diag_errors} error(s), {diag_warns} warning(s), {diag_infos} info(s) ({total} recipe(s))"
    );
    if errors > 0 {
        return ExitCode::FAILURE;
    }
    // Lint errors gate (errors block, warnings advise); so does any
    // format drift in --check mode.
    if diag_errors > 0 || (check && changed > 0) {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Recursively collect every `recipe.toml` under `dir`. Symlinks are
/// not followed (avoids cycles and escaping the tree).
fn collect_recipes(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() {
            collect_recipes(&path, out)?;
        } else if ft.is_file()
            && path.file_name().and_then(|n| n.to_str()) == Some("recipe.toml")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Write `content` to `path` via a sibling temp file + rename, so a
/// crash mid-write never leaves a truncated recipe.
fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".fmt-tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)
}

fn load_closure<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let (data_dir, spec_arg) = match (args.next(), args.next()) {
        (Some(root), Some(s)) => match resolve_data_dir(Some(root), "load-closure") {
            Ok(d) => (d, s),
            Err(code) => return code,
        },
        (Some(s), None) => match resolve_data_dir(None, "load-closure") {
            Ok(d) => (d, s),
            Err(code) => return code,
        },
        _ => {
            eprintln!("designer load-closure: missing <closure.toml> argument");
            return ExitCode::from(2);
        }
    };
    let spec_path = Path::new(&spec_arg);
    let spec = match closure::ClosureSpec::parse(spec_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("designer load-closure: parse: {e}");
            return ExitCode::FAILURE;
        }
    };
    let dirs = DataDirs::at(&data_dir);
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer load-closure: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (registry_set, topology) = registry_stack_parts(&dirs.config_path);
    let stack = registry_set
        .as_ref()
        .map(|s| designer::decision::RegistryStack::with_topology(s, topology.as_ref()));
    match closure::load_to_journal(&j, &spec, spec_path, &dirs.root, stack.as_ref()) {
        Ok(id) => {
            println!(
                "designer load-closure: ok\n  closure:      {} (id {id})\n  seeds:        {}\n  data dir:     {}",
                spec.closure.name,
                spec.seeds.len(),
                dirs.root.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer load-closure: {e}");
            ExitCode::FAILURE
        }
    }
}

fn import_registry<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    // Forms: <data-root> <closure> <tree-dir> [flags], or with an
    // implied data root: <closure> <tree-dir> [flags].
    match leading_count(&args, 3) {
        3 => match resolve_data_dir(Some(args.remove(0)), "import-registry") {
            Ok(d) => args.insert(0, d),
            Err(code) => return code,
        },
        2 => {
            if let Err(code) = reject_pathlike("import-registry", "<closure>", &args[0]) {
                return code;
            }
            match resolve_data_dir(None, "import-registry") {
                Ok(d) => args.insert(0, d),
                Err(code) => return code,
            }
        }
        _ => {}
    }
    if args.len() < 3 {
        eprintln!("designer import-registry: needs [<data-root>] <closure> <tree-dir>");
        return ExitCode::from(2);
    }
    let data_dir = args[0].clone();
    let closure_name = args[1].clone();
    let tree_dir = args[2].clone();
    let mut note: Option<String> = None;
    let mut activate = true;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--note" => {
                i += 1;
                match args.get(i) {
                    Some(v) => note = Some(v.clone()),
                    None => {
                        eprintln!("designer import-registry: --note needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--paused" => activate = false,
            other => {
                eprintln!("designer import-registry: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let dirs = DataDirs::at(&data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer import-registry: layout: {e}");
        return ExitCode::FAILURE;
    }
    let j = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer import-registry: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The canonical registry sets each imported recipe's release: one
    // past a promoted entry, or 1 for a new package. With no
    // canonical_recipes_root configured there is nothing to compare
    // against, so every recipe gets release 1 -- warn, since that can
    // collide with an already-built artifact.
    let canonical_root = Config::read(&dirs.config_path)
        .ok()
        .and_then(|c| c.canonical_recipes_root.clone())
        .map(PathBuf::from);
    if canonical_root.is_none() {
        eprintln!(
            "designer import-registry: no canonical_recipes_root in {}; every recipe \
             gets release 1 (no registry to bump past)",
            dirs.config_path.display()
        );
    }
    let (registry_set, topology) = registry_stack_parts(&dirs.config_path);
    let stack = registry_set
        .as_ref()
        .map(|s| designer::decision::RegistryStack::with_topology(s, topology.as_ref()));
    match closure::import_registry_tree(
        &j,
        &dirs,
        Path::new(&tree_dir),
        canonical_root.as_deref(),
        &closure_name,
        note.as_deref(),
        activate,
        stack.as_ref(),
    ) {
        Ok(o) => {
            println!(
                "designer import-registry: ok\n  closure:      {} (id {})\n  state:        {}\n  recipes:      {} ({} release-bumped past canonical, {} new at release 1)\n  build_deps:   {} suggestion(s)\n  spec:         {}\n  data dir:     {}",
                o.closure_name,
                o.closure_id,
                if o.activated { "active (building)" } else { "paused" },
                o.recipes,
                o.release_bumped,
                o.recipes - o.release_bumped,
                o.suggestions,
                o.spec_path.display(),
                dirs.root.display(),
            );
            if o.activated {
                eprintln!(
                    "designer import-registry: closure is active; wake a resident \
                     `designer run --watch` with `systemctl --user kill -s USR1 designer-run` \
                     to pick it up immediately"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer import-registry: {e}");
            ExitCode::FAILURE
        }
    }
}

fn add_seed<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    match leading_count(&args, 3) {
        3 => match resolve_data_dir(Some(args.remove(0)), "add-seed") {
            Ok(d) => args.insert(0, d),
            Err(code) => return code,
        },
        2 => {
            for (what, v) in [("<closure>", &args[0]), ("<name>", &args[1])] {
                if let Err(code) = reject_pathlike("add-seed", what, v) {
                    return code;
                }
            }
            match resolve_data_dir(None, "add-seed") {
                Ok(d) => args.insert(0, d),
                Err(code) => return code,
            }
        }
        _ => {}
    }
    if args.len() < 3 {
        eprintln!("designer add-seed: needs [<data-root>] <closure> <name>");
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let closure_name = &args[1];
    let seed_name = &args[2];
    let mut upstream: Option<String> = None;
    let mut recipe_path: Option<String> = None;
    let mut from_url: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut verify_mode: Option<String> = None;
    let mut version: Option<String> = None;
    let mut description: Option<String> = None;
    let mut license_hint: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        let needs_value = |slot: &mut Option<String>, args: &[String], i: usize| -> Result<usize, ExitCode> {
            let v = args.get(i + 1).cloned().ok_or_else(|| {
                eprintln!("designer add-seed: {flag:?} needs a value");
                ExitCode::from(2)
            })?;
            *slot = Some(v);
            Ok(i + 1)
        };
        let result = match flag {
            "--upstream" => needs_value(&mut upstream, &args, i),
            "--recipe-path" => needs_value(&mut recipe_path, &args, i),
            "--from-url" => needs_value(&mut from_url, &args, i),
            "--sha256" => needs_value(&mut sha256, &args, i),
            "--verify" => needs_value(&mut verify_mode, &args, i),
            "--version" => needs_value(&mut version, &args, i),
            "--description" => needs_value(&mut description, &args, i),
            "--license" => needs_value(&mut license_hint, &args, i),
            other => {
                eprintln!("designer add-seed: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        };
        i = match result {
            Ok(n) => n + 1,
            Err(code) => return code,
        };
    }

    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer add-seed: layout: {e}");
        return ExitCode::FAILURE;
    }

    // --from-url path: fetch + verify + write stub recipe + set
    // recipe_path to the candidate dir. --recipe-path is mutually
    // exclusive with --from-url.
    if let Some(url) = from_url.as_deref() {
        if recipe_path.is_some() {
            eprintln!("designer add-seed: --from-url and --recipe-path are mutually exclusive");
            return ExitCode::from(2);
        }
        let license = match license_hint.as_deref() {
            Some(s) if !s.trim().is_empty() => s,
            _ => {
                eprintln!(
                    "designer add-seed: --license is required with --from-url; \
                     supply an SPDX expression (no placeholder accepted). \
                     Example: --license \"GPL-3.0-or-later\""
                );
                return ExitCode::from(2);
            }
        };
        match fetch_and_write_stub(
            &dirs,
            seed_name,
            url,
            sha256.as_deref(),
            verify_mode.as_deref().unwrap_or("auto"),
            version.as_deref(),
            description.as_deref().unwrap_or(""),
            license,
        ) {
            Ok((candidate_dir, sha, size)) => {
                recipe_path = Some(candidate_dir.display().to_string());
                if upstream.is_none() {
                    upstream = Some(url.to_string());
                }
                println!(
                    "designer add-seed: fetched + verified\n  sha256:       {sha}\n  size:         {size} bytes\n  recipe stub:  {}",
                    candidate_dir.display(),
                );
            }
            Err(code) => return code,
        }
    }

    if let Some(p) = recipe_path.as_deref() {
        if !Path::new(p).is_absolute() {
            eprintln!("designer add-seed: --recipe-path must be absolute; got {p:?}");
            return ExitCode::from(2);
        }
    }

    let upstream = upstream.unwrap_or_else(|| "(operator-added; no upstream URL yet)".into());

    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer add-seed: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let closure_id = match journal.closure_by_name(closure_name) {
        Ok(Some(c)) => c.id,
        Ok(None) => match journal.insert_closure(&NewClosure {
            name: closure_name.clone(),
            spec_path: String::new(),
        }) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("designer add-seed: create closure: {e}");
                return ExitCode::FAILURE;
            }
        },
        Err(e) => {
            eprintln!("designer add-seed: lookup closure: {e}");
            return ExitCode::FAILURE;
        }
    };
    let new_target = NewTarget {
        closure_id: closure_id.clone(),
        name: seed_name.clone(),
        upstream,
        topo_rank: 0,
        recipe_path: recipe_path.clone(),
    };
    match journal.insert_target(&new_target) {
        Ok(id) => {
            // Best-effort: scan the recipe's build_deps and emit
            // ClosureExpand suggestions so the operator sees the
            // full transitive surface in one pass instead of having
            // to read recipe.toml by hand.
            let auto_seeded = recipe_path
                .as_deref()
                .map(|p| {
                    let (registry_set, topology) = registry_stack_parts(&dirs.config_path);
                    let stack = registry_set.as_ref().map(|s| {
                        designer::decision::RegistryStack::with_topology(s, topology.as_ref())
                    });
                    closure::seed_build_deps_from_recipe(
                        &journal,
                        &closure_id,
                        Path::new(p),
                        seed_name,
                        stack.as_ref(),
                    )
                    .unwrap_or(0)
                })
                .unwrap_or(0);
            println!(
                "designer add-seed: ok\n  closure:      {closure_name}\n  target:       {seed_name} (id {id})\n  build_deps:   {auto_seeded} suggestion(s)"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer add-seed: insert target: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `designer redo <data-root> <closure> <name> --recipe-path PATH`
/// subcommand body.
///
/// Re-run designer over an existing curated recipe. Clones the
/// canonical recipe into a fresh candidate dir (designer never
/// mutates outside data/designer/), then files a new target in the
/// named closure. The operator iterates as for any other designer
/// target -- `designer run`, review proposals, promote.
fn redo<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    match leading_count(&args, 3) {
        3 => match resolve_data_dir(Some(args.remove(0)), "redo") {
            Ok(d) => args.insert(0, d),
            Err(code) => return code,
        },
        2 => {
            for (what, v) in [("<closure>", &args[0]), ("<name>", &args[1])] {
                if let Err(code) = reject_pathlike("redo", what, v) {
                    return code;
                }
            }
            match resolve_data_dir(None, "redo") {
                Ok(d) => args.insert(0, d),
                Err(code) => return code,
            }
        }
        _ => {}
    }
    if args.len() < 3 {
        eprintln!(
            "designer redo: needs [<data-root>] <closure> <name> --recipe-path PATH"
        );
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let closure_name = &args[1];
    let seed_name = &args[2];
    let mut recipe_path_arg: Option<String> = None;
    let mut upstream: Option<String> = None;
    let mut description: Option<String> = None;
    let mut homepage: Option<String> = None;
    let mut summary_file: Option<String> = None;
    let mut bump_release = true;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        let take_value = |slot: &mut Option<String>, args: &[String], i: usize| -> Result<usize, ExitCode> {
            let v = args.get(i + 1).cloned().ok_or_else(|| {
                eprintln!("designer redo: {flag:?} needs a value");
                ExitCode::from(2)
            })?;
            *slot = Some(v);
            Ok(i + 1)
        };
        let next = match flag {
            "--recipe-path" => take_value(&mut recipe_path_arg, &args, i),
            "--upstream" => take_value(&mut upstream, &args, i),
            "--description" => take_value(&mut description, &args, i),
            "--homepage" => take_value(&mut homepage, &args, i),
            "--summary-file" => take_value(&mut summary_file, &args, i),
            "--no-release-bump" => {
                bump_release = false;
                Ok(i)
            }
            other => {
                eprintln!("designer redo: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        };
        i = match next {
            Ok(n) => n + 1,
            Err(code) => return code,
        };
    }

    let src = match recipe_path_arg.as_deref() {
        Some(s) if !s.is_empty() => Path::new(s).to_path_buf(),
        _ => {
            eprintln!("designer redo: --recipe-path PATH is required");
            return ExitCode::from(2);
        }
    };
    if !src.is_absolute() {
        eprintln!("designer redo: --recipe-path must be absolute; got {:?}", src);
        return ExitCode::from(2);
    }
    if !src.join("recipe.toml").is_file() {
        eprintln!(
            "designer redo: {}/recipe.toml: file not found",
            src.display()
        );
        return ExitCode::from(2);
    }

    let summary = match summary_file.as_deref() {
        None => None,
        Some(f) => match std::fs::read_to_string(f) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("designer redo: --summary-file {f}: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let meta = closure::RedoMeta { description, homepage, summary };

    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer redo: layout: {e}");
        return ExitCode::FAILURE;
    }

    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer redo: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (registry_set, topology) = registry_stack_parts(&dirs.config_path);
    let stack = registry_set
        .as_ref()
        .map(|s| designer::decision::RegistryStack::with_topology(s, topology.as_ref()));
    let outcome = match closure::redo_into_closure(
        &dirs,
        &journal,
        closure_name,
        seed_name,
        &src,
        upstream.as_deref(),
        bump_release,
        &meta,
        &designer::model::Attribution::operator(),
        stack.as_ref(),
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("designer redo: {e}");
            return ExitCode::FAILURE;
        }
    };

    let recipe_path_str = outcome.candidate_dir.display().to_string();
    let release_line = match outcome.bumped {
        Some(r) => format!("release bumped to {r}"),
        None => "release unchanged (--no-release-bump)".to_string(),
    };
    let how = match outcome.prior_state {
        Some(prior) => format!("ok (reopened existing target; was {prior} -> pending)"),
        None => "ok".to_string(),
    };
    let id = outcome.target_id;
    let auto_seeded = outcome.build_deps_seeded;
    println!(
        "designer redo: {how}\n  closure:      {closure_name}\n  target:       {seed_name} (id {id})\n  candidate:    {recipe_path_str}\n  {release_line}\n  build_deps:   {auto_seeded} suggestion(s)"
    );
    ExitCode::SUCCESS
}

/// Fetch the URL via pkg-fetch, verify, and write a stub recipe
/// under `<data-dir>/candidates/<name>/<ulid>/`. Thin wrapper
/// around `designer::fetch_and_write_stub` that maps library
/// errors to operator-facing eprintln + ExitCode and prints the
/// courtesy name-mismatch warning when --version was inferred.
fn fetch_and_write_stub(
    dirs: &DataDirs,
    name: &str,
    url: &str,
    sha256: Option<&str>,
    verify_mode: &str,
    version_cli: Option<&str>,
    description: &str,
    license_hint: &str,
) -> Result<(std::path::PathBuf, String, u64), ExitCode> {
    let verify = match (sha256, verify_mode) {
        (Some(_), _) | (None, "auto") => designer::VerifyMode::Auto,
        (None, "none") => designer::VerifyMode::None,
        (None, other) => {
            eprintln!(
                "designer add-seed: --verify {other:?} not recognized (expected auto|none) and no --sha256 given"
            );
            return Err(ExitCode::from(2));
        }
    };

    // Courtesy: warn when the operator's --name doesn't match the
    // name parse_name_version_from_url sees in the URL and the
    // operator didn't override --version. The library helper
    // doesn't print -- it's surface-agnostic.
    if version_cli.is_none() {
        if let Some((parsed_name, parsed_version)) = parse_name_version_from_url(url) {
            if parsed_name != name {
                eprintln!(
                    "designer add-seed: note -- URL filename suggests name={parsed_name:?}, version={parsed_version:?}; using operator's name={name:?}"
                );
            }
        }
    }

    let outcome = match designer::fetch_and_write_stub(
        dirs,
        &designer::FetchSpec {
            name,
            url,
            sha256,
            verify,
            version: version_cli,
            description,
            license_hint,
        },
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("designer add-seed: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    // GPG (when requested) still verified fail-closed inside
    // fetch_and_write_stub; this CLI path just holds no journal, so
    // outcome.attestation is not persisted here. The MCP/web seed paths
    // record it. See docs/design/upstream-signature-attestation.md.
    Ok((outcome.candidate_dir, outcome.sha256, outcome.size))
}

fn suggest<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    match leading_count(&args, 2) {
        2 => match resolve_data_dir(Some(args.remove(0)), "suggest") {
            Ok(d) => args.insert(0, d),
            Err(code) => return code,
        },
        1 => {
            if let Err(code) = reject_pathlike("suggest", "<name>", &args[0]) {
                return code;
            }
            match resolve_data_dir(None, "suggest") {
                Ok(d) => args.insert(0, d),
                Err(code) => return code,
            }
        }
        _ => {}
    }
    if args.len() < 2 {
        eprintln!("designer suggest: needs [<data-root>] <name>");
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let name = &args[1];
    let mut detail: Option<String> = None;
    let mut source_str: Option<String> = None;
    let mut closure_name: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--detail" => {
                i += 1;
                detail = args.get(i).cloned();
            }
            "--source" => {
                i += 1;
                source_str = args.get(i).cloned();
            }
            "--closure" => {
                i += 1;
                closure_name = args.get(i).cloned();
            }
            other => {
                eprintln!("designer suggest: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(closure_name) = closure_name.filter(|c| !c.trim().is_empty()) else {
        eprintln!(
            "designer suggest: --closure <closure> is required; a suggestion with no closure \
             cannot be seeded as a target on accept (it would land nowhere). \
             Create the closure first with `designer add-seed`."
        );
        return ExitCode::from(2);
    };
    let source_kind = match source_str.as_deref().unwrap_or("operator").parse::<SuggestionSource>() {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("designer suggest: --source: {msg}");
            return ExitCode::from(2);
        }
    };
    let confidence = match source_kind {
        SuggestionSource::Operator
        | SuggestionSource::AttemptDep
        | SuggestionSource::ClosureExpand
        | SuggestionSource::InterceptPkgconfig
        | SuggestionSource::UpstreamBump => SuggestionConfidence::High,
        SuggestionSource::AttemptOptional | SuggestionSource::UpstreamLink => {
            SuggestionConfidence::Low
        }
    };
    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer suggest: layout: {e}");
        return ExitCode::FAILURE;
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer suggest: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let closure_id = match journal.closure_by_name(&closure_name) {
        Ok(Some(c)) => c.id,
        Ok(None) => {
            eprintln!(
                "designer suggest: closure {closure_name:?} does not exist; \
                 create it first with `designer add-seed <data-root> {closure_name} <seed>`"
            );
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("designer suggest: lookup closure: {e}");
            return ExitCode::FAILURE;
        }
    };
    let new = NewSeedSuggestion {
        name: name.clone(),
        detail: detail.unwrap_or_else(|| "(no detail)".into()),
        source_kind,
        source_attempt_id: None,
        confidence,
        version: None,
        closure_id: Some(closure_id),
        derived_from_rule_id: None,
    };
    match journal.insert_suggestion(&new) {
        Ok(id) => {
            println!(
                "designer suggest: ok\n  suggestion:   {name} (id {id})\n  closure:      {closure_name}\n  source:       {}\n  confidence:   {}",
                source_kind.as_str(),
                confidence.as_str(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer suggest: insert: {e}");
            ExitCode::FAILURE
        }
    }
}

fn notify_version<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    match leading_count(&args, 3) {
        3 => match resolve_data_dir(Some(args.remove(0)), "notify-version") {
            Ok(d) => args.insert(0, d),
            Err(code) => return code,
        },
        2 => {
            if let Err(code) = reject_pathlike("notify-version", "<name>", &args[0]) {
                return code;
            }
            match resolve_data_dir(None, "notify-version") {
                Ok(d) => args.insert(0, d),
                Err(code) => return code,
            }
        }
        _ => {}
    }
    if args.len() < 3 {
        eprintln!("designer notify-version: needs [<data-root>] <name> <version>");
        return ExitCode::from(2);
    }
    let data_dir = &args[0];
    let name = &args[1];
    let version = &args[2];
    let mut detail: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--detail" => {
                i += 1;
                detail = args.get(i).cloned();
            }
            other => {
                eprintln!("designer notify-version: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let dirs = DataDirs::at(data_dir);
    if let Err(e) = init_data_dir(&dirs) {
        eprintln!("designer notify-version: layout: {e}");
        return ExitCode::FAILURE;
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer notify-version: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let new = NewSeedSuggestion {
        name: name.clone(),
        detail: detail.unwrap_or_else(|| format!("upstream-watcher noticed {name} {version}")),
        source_kind: SuggestionSource::UpstreamBump,
        source_attempt_id: None,
        confidence: SuggestionConfidence::High,
        version: Some(version.clone()),
        closure_id: None,
        derived_from_rule_id: None,
    };
    match journal.insert_suggestion(&new) {
        Ok(id) => {
            println!(
                "designer notify-version: ok\n  suggestion:   {name} {version} (id {id})\n  source:       upstream_bump\n  confidence:   high"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer notify-version: insert: {e}");
            ExitCode::FAILURE
        }
    }
}

fn retire_rules<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match resolve_data_dir(args.next(), "retire-rules") {
        Ok(d) => d,
        Err(code) => return code,
    };
    // Journal-only: bypass Runner::open so an operator can run
    // retire-rules against an idle data dir without a live
    // dispatcher token (the full Runner needs one).
    let dirs = DataDirs::at(&data_dir);
    let config = match Config::read(&dirs.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("designer retire-rules: read config: {e}");
            return ExitCode::FAILURE;
        }
    };
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer retire-rules: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    match designer::runner::retire_underperforming_rules_against(
        &journal,
        &config.rule_retirement,
    ) {
        Ok(records) => {
            for r in &records {
                println!("retired: {r}");
            }
            println!("designer retire-rules: retired {} rule(s)", records.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer retire-rules: {e}");
            ExitCode::FAILURE
        }
    }
}

fn seed_classification_corpus<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    // Optional trailing positional: an alternative corpus TOML path
    // (the bundled corpus is used without it). With one argument,
    // a .toml / existing-file path is the corpus and the data dir
    // is implied; anything else is the data dir (the pre-deploy-env
    // form).
    let (data_dir, alt_path) = match args.len() {
        0 => match resolve_data_dir(None, "seed-classification-corpus") {
            Ok(d) => (d, None),
            Err(code) => return code,
        },
        1 if args[0].ends_with(".toml") || Path::new(&args[0]).is_file() => {
            match resolve_data_dir(None, "seed-classification-corpus") {
                Ok(d) => (d, Some(args[0].clone())),
                Err(code) => return code,
            }
        }
        1 => match resolve_data_dir(Some(args[0].clone()), "seed-classification-corpus") {
            Ok(d) => (d, None),
            Err(code) => return code,
        },
        2 => match resolve_data_dir(Some(args[0].clone()), "seed-classification-corpus") {
            Ok(d) => (d, Some(args[1].clone())),
            Err(code) => return code,
        },
        _ => {
            eprintln!(
                "designer seed-classification-corpus: too many arguments \
                 (takes [<data-root>] [<corpus.toml>])"
            );
            return ExitCode::from(2);
        }
    };
    let dirs = DataDirs::at(&data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer seed-classification-corpus: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let text = match alt_path.as_deref() {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("designer seed-classification-corpus: read {p}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => designer::BUNDLED_CORPUS.to_string(),
    };
    match designer::seed_classification_corpus(&journal, &text) {
        Ok(outcome) => {
            for (slug, id) in &outcome.inserted {
                println!("inserted: {slug} -> {}", id.as_str());
            }
            for slug in &outcome.skipped {
                println!("skipped (already present): {slug}");
            }
            println!(
                "designer seed-classification-corpus: {} inserted, {} skipped",
                outcome.inserted.len(),
                outcome.skipped.len(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer seed-classification-corpus: {e}");
            ExitCode::FAILURE
        }
    }
}

fn rule_export<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    let explicit_root = if leading_count(&args, 1) == 1 {
        Some(args.remove(0))
    } else {
        None
    };
    match resolve_data_dir(explicit_root, "rule-export") {
        Ok(d) => args.insert(0, d),
        Err(code) => return code,
    }
    let data_dir = &args[0];
    let mut out_path: Option<String> = None;
    let mut knowledge = true;
    let mut curation = true;
    let mut include_retired = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                match args.get(i) {
                    Some(p) => out_path = Some(p.clone()),
                    None => {
                        eprintln!("designer rule-export: --out needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--knowledge-only" => curation = false,
            "--curation-only" => knowledge = false,
            "--include-retired" => include_retired = true,
            other => {
                eprintln!("designer rule-export: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if !knowledge && !curation {
        eprintln!("designer rule-export: --knowledge-only and --curation-only are mutually exclusive");
        return ExitCode::from(2);
    }
    let dirs = DataDirs::at(data_dir);
    // Refuse to conjure an empty journal: a missing one almost always
    // means the wrong data dir was given, and open_or_init would
    // silently create it and export nothing.
    if !dirs.journal_path.exists() {
        eprintln!(
            "designer rule-export: no journal at {} -- wrong data dir? \
             designer's journal usually lives at data/designer (you gave {:?}).",
            dirs.journal_path.display(),
            data_dir
        );
        return ExitCode::from(1);
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer rule-export: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bundle = match designer::build_bundle(
        &journal,
        designer::ExportOptions { knowledge, curation, include_retired },
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("designer rule-export: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (nk, nc) = (bundle.knowledge_rules.len(), bundle.curation_rules.len());
    if bundle.rule_count() == 0 {
        eprintln!(
            "designer rule-export: 0 rules in the journal at {} -- nothing to export.\n  \
             Wrong data dir? designer's journal usually lives at data/designer.\n  \
             (If a family was excluded by --knowledge-only / --curation-only, the other \
             family may still have rules.)",
            dirs.journal_path.display()
        );
        return ExitCode::from(1);
    }
    let text = match bundle.to_toml() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("designer rule-export: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Default destination is the shared exchange folder's snapshot
    // file (data/knowledge/rules.toml). --out overrides with an
    // explicit path; use `--out /dev/stdout` to pipe.
    let out_file = match out_path {
        Some(p) => PathBuf::from(p),
        None => designer::default_bundle_dir(&dirs.root).join(designer::SNAPSHOT_FILE),
    };
    if let Some(parent) = out_file.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("designer rule-export: create {}: {e}", parent.display());
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = std::fs::write(&out_file, &text) {
        eprintln!("designer rule-export: write {}: {e}", out_file.display());
        return ExitCode::FAILURE;
    }
    eprintln!(
        "designer rule-export: wrote {} ({nk} knowledge, {nc} curation)",
        out_file.display()
    );
    ExitCode::SUCCESS
}

fn license_export<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut args: Vec<String> = args.collect();
    let explicit_root = if leading_count(&args, 1) == 1 {
        Some(args.remove(0))
    } else {
        None
    };
    match resolve_data_dir(explicit_root, "license-export") {
        Ok(d) => args.insert(0, d),
        Err(code) => return code,
    }
    let data_dir = &args[0];
    let mut out_path: Option<String> = None;
    let mut include_needs_review = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                match args.get(i) {
                    Some(p) => out_path = Some(p.clone()),
                    None => {
                        eprintln!("designer license-export: --out needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--include-needs-review" => include_needs_review = true,
            other => {
                eprintln!("designer license-export: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let dirs = DataDirs::at(data_dir);
    // Refuse to conjure an empty journal: a missing one almost always
    // means the wrong data dir was given, and open_or_init would
    // silently create it and export nothing.
    if !dirs.journal_path.exists() {
        eprintln!(
            "designer license-export: no journal at {} -- wrong data dir? \
             designer's journal usually lives at data/designer (you gave {:?}).",
            dirs.journal_path.display(),
            data_dir
        );
        return ExitCode::from(1);
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer license-export: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bundle = match designer::build_license_bundle(
        &journal,
        designer::LicenseExportOptions { include_needs_review },
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("designer license-export: {e}");
            return ExitCode::FAILURE;
        }
    };
    if bundle.scan_count() == 0 {
        eprintln!(
            "designer license-export: 0 exportable license scans in the journal at {} -- \
             nothing to export.\n  Wrong data dir? designer's journal usually lives at \
             data/designer.\n  (needs_review rows are excluded by default; \
             --include-needs-review carries them too.)",
            dirs.journal_path.display()
        );
        return ExitCode::from(1);
    }
    let text = match bundle.to_toml() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("designer license-export: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Default destination is the shared exchange folder's snapshot
    // file (data/knowledge/license-scans.toml). --out overrides with
    // an explicit path; use `--out /dev/stdout` to pipe.
    let out_file = match out_path {
        Some(p) => PathBuf::from(p),
        None => designer::default_bundle_dir(&dirs.root)
            .join(designer::license_bundle::SNAPSHOT_FILE),
    };
    if let Some(parent) = out_file.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("designer license-export: create {}: {e}", parent.display());
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = std::fs::write(&out_file, &text) {
        eprintln!("designer license-export: write {}: {e}", out_file.display());
        return ExitCode::FAILURE;
    }
    let resolved = bundle
        .license_scans
        .iter()
        .filter(|e| e.status == "resolved")
        .count();
    eprintln!(
        "designer license-export: wrote {} ({} scan(s), {resolved} curator-resolved)",
        out_file.display(),
        bundle.scan_count(),
    );
    ExitCode::SUCCESS
}

fn rule_import<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    // The first positional may be the data dir (the pre-deploy-env
    // form) or, with an implied data dir, the bundle path itself.
    // Tiebreak for a single leading path: a .toml / existing file is
    // a bundle; a dir holding journal.sqlite is the data dir; beyond
    // that, a resolvable data root makes it a bundle dir, no root
    // makes it the data dir.
    // Decide whether the leading positional is the data ROOT or a
    // bundle path, then resolve the root (explicit or implied) once.
    // `<root>/designer/journal.sqlite` marks a real data root.
    let (explicit_root, rest): (Option<String>, Vec<String>) = match args.first() {
        None => (None, args.clone()),
        Some(a) if a.starts_with("--") => (None, args.clone()),
        Some(a) => {
            let p = Path::new(a);
            if a.ends_with(".toml") || p.is_file() {
                (None, args.clone())
            } else if p.join("designer").join("journal.sqlite").exists() {
                (Some(a.clone()), args[1..].to_vec())
            } else if matches!(deploy_env::data_root(), Ok(Some(_))) {
                (None, args.clone())
            } else {
                (Some(a.clone()), args[1..].to_vec())
            }
        }
    };
    let data_dir = match resolve_data_dir(explicit_root, "rule-import") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let args = rest;
    let data_dir = &data_dir;
    let mut explicit: Option<String> = None;
    let mut knowledge = true;
    let mut curation = true;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--knowledge-only" => curation = false,
            "--curation-only" => knowledge = false,
            flag if flag.starts_with("--") => {
                eprintln!("designer rule-import: unknown flag {flag:?}");
                return ExitCode::from(2);
            }
            positional => {
                if explicit.is_some() {
                    eprintln!("designer rule-import: unexpected extra argument {positional:?}");
                    return ExitCode::from(2);
                }
                explicit = Some(positional.to_string());
            }
        }
        i += 1;
    }
    if !knowledge && !curation {
        eprintln!("designer rule-import: --knowledge-only and --curation-only are mutually exclusive");
        return ExitCode::from(2);
    }
    let dirs = DataDirs::at(data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer rule-import: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opts = designer::ImportOptions { knowledge, curation };
    // No path -> ingest every *.toml in the shared exchange folder
    // (data/knowledge). An explicit path may be a single bundle file
    // or a directory of them.
    let result = match explicit {
        None => designer::import_dir(&journal, &designer::default_bundle_dir(&dirs.root), opts),
        Some(p) => {
            let path = PathBuf::from(&p);
            if path.is_dir() {
                designer::import_dir(&journal, &path, opts)
            } else {
                match std::fs::read_to_string(&path) {
                    Ok(text) => designer::import_rules(&journal, &text, opts),
                    Err(e) => {
                        eprintln!("designer rule-import: read {p}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    };
    match result {
        Ok(out) => {
            for (slug, id) in &out.knowledge_inserted {
                println!("knowledge inserted: {slug} -> {}", id.as_str());
            }
            for slug in &out.knowledge_skipped {
                println!("knowledge skipped (already present): {slug}");
            }
            for (slug, id) in &out.curation_inserted {
                println!("curation inserted: {slug} -> {}", id.as_str());
            }
            for slug in &out.curation_skipped {
                println!("curation skipped (already present): {slug}");
            }
            println!(
                "designer rule-import: knowledge {}+{}, curation {}+{} (inserted+skipped)",
                out.knowledge_inserted.len(),
                out.knowledge_skipped.len(),
                out.curation_inserted.len(),
                out.curation_skipped.len(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer rule-import: {e}");
            ExitCode::FAILURE
        }
    }
}

fn license_import<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    // Same leading-positional tiebreak as rule-import: a .toml /
    // existing file is a bundle; a dir holding journal.sqlite is the
    // data dir; beyond that a resolvable data root makes it a bundle
    // path, no root makes it the data dir.
    // Same leading-positional tiebreak as rule-import, against the
    // arg-is-the-root convention: `<root>/designer/journal.sqlite`
    // marks a data root; otherwise the leading arg is a bundle path.
    let (explicit_root, rest): (Option<String>, Vec<String>) = match args.first() {
        None => (None, args.clone()),
        Some(a) if a.starts_with("--") => (None, args.clone()),
        Some(a) => {
            let p = Path::new(a);
            if a.ends_with(".toml") || p.is_file() {
                (None, args.clone())
            } else if p.join("designer").join("journal.sqlite").exists() {
                (Some(a.clone()), args[1..].to_vec())
            } else if matches!(deploy_env::data_root(), Ok(Some(_))) {
                (None, args.clone())
            } else {
                (Some(a.clone()), args[1..].to_vec())
            }
        }
    };
    let data_dir = match resolve_data_dir(explicit_root, "license-import") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let args = rest;
    let mut explicit: Option<String> = None;
    for a in &args {
        if a.starts_with("--") {
            eprintln!("designer license-import: unknown flag {a:?}");
            return ExitCode::from(2);
        }
        if explicit.is_some() {
            eprintln!("designer license-import: unexpected extra argument {a:?}");
            return ExitCode::from(2);
        }
        explicit = Some(a.clone());
    }
    let dirs = DataDirs::at(&data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer license-import: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    // No path -> ingest every *.toml in the shared exchange folder
    // (data/knowledge); foreign-format bundles like rules.toml are
    // skipped. An explicit path may be a single bundle or a directory.
    let result = match explicit {
        None => designer::import_license_dir(&journal, &designer::default_bundle_dir(&dirs.root)),
        Some(p) => {
            let path = PathBuf::from(&p);
            if path.is_dir() {
                designer::import_license_dir(&journal, &path)
            } else {
                match std::fs::read_to_string(&path) {
                    Ok(text) => designer::import_license_scans(&journal, &text),
                    Err(e) => {
                        eprintln!("designer license-import: read {p}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    };
    match result {
        Ok(out) => {
            for label in &out.inserted {
                println!("inserted: {label}");
            }
            for label in &out.superseded {
                println!("superseded needs_review: {label}");
            }
            for label in &out.skipped {
                println!("skipped (local row settled): {label}");
            }
            println!(
                "designer license-import: {} inserted, {} superseded, {} skipped",
                out.inserted.len(),
                out.superseded.len(),
                out.skipped.len(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("designer license-import: {e}");
            ExitCode::FAILURE
        }
    }
}

fn attestation_gaps<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let lead = leading_count(&args, 1);
    let explicit_root = if lead == 1 { Some(args[0].clone()) } else { None };
    let data_dir = match resolve_data_dir(explicit_root, "attestation-gaps") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let mut registry_arg: Option<String> = None;
    let mut do_backfill = false;
    let mut i = lead;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                match args.get(i) {
                    Some(v) => registry_arg = Some(v.clone()),
                    None => {
                        eprintln!("designer attestation-gaps: --registry needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--backfill" => do_backfill = true,
            other => {
                eprintln!("designer attestation-gaps: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let dirs = DataDirs::at(&data_dir);
    if !dirs.journal_path.is_file() {
        eprintln!(
            "designer attestation-gaps: no journal at {}; run `designer init` first \
             or pass the right <data-root>",
            dirs.journal_path.display()
        );
        return ExitCode::from(2);
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer attestation-gaps: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let registry_root = match registry_arg {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let from_cfg = Config::read(&dirs.config_path)
                .ok()
                .and_then(|c| c.canonical_recipes_root.clone())
                .map(std::path::PathBuf::from);
            match from_cfg {
                Some(p) => p,
                None => {
                    eprintln!(
                        "designer attestation-gaps: no canonical_recipes_root in {} and no \
                         --registry given; pass --registry <canonical-root>",
                        dirs.config_path.display()
                    );
                    return ExitCode::from(2);
                }
            }
        }
    };
    let registry_toml = registry_root.join("registry.toml");
    let names = match designer::reconcile::read_registered_recipe_names(&registry_toml) {
        Ok(Some(n)) if !n.is_empty() => n,
        Ok(_) => {
            eprintln!(
                "designer attestation-gaps: {} lists no recipes (missing or empty); \
                 nothing to check",
                registry_toml.display()
            );
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!(
                "designer attestation-gaps: read {}: {e}",
                registry_toml.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let reports = match designer::attestation_gaps::scan_attestation_gaps(
        &journal,
        &registry_root,
        &names,
        do_backfill,
        &dirs,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer attestation-gaps: {e}");
            return ExitCode::FAILURE;
        }
    };

    use designer::attestation_gaps::GapOutcome;
    let short = |s: &str| s[..s.len().min(12)].to_string();
    let (mut covered, mut gaps, mut backfilled, mut failed) = (0usize, 0usize, 0usize, 0usize);
    for r in &reports {
        match &r.outcome {
            GapOutcome::Covered => covered += 1,
            GapOutcome::Gap { .. } => {
                gaps += 1;
                println!("GAP     {}/{} {}", r.name, r.source_name, short(&r.sha256));
            }
            GapOutcome::Backfilled { key_fpr } => {
                backfilled += 1;
                println!(
                    "RECORD  {}/{} {} <- {key_fpr}",
                    r.name,
                    r.source_name,
                    short(&r.sha256)
                );
            }
            GapOutcome::BackfillFailed { reason } => {
                failed += 1;
                eprintln!(
                    "FAIL    {}/{} {}: {reason}",
                    r.name,
                    r.source_name,
                    short(&r.sha256)
                );
            }
        }
    }

    let keyed_sources = reports.len();
    if keyed_sources == 0 {
        eprintln!(
            "designer attestation-gaps: no keyed recipes (carrying upstream-key.asc) under {}",
            registry_root.display()
        );
        return ExitCode::from(2);
    }
    if do_backfill {
        println!(
            "attestation-gaps: {keyed_sources} keyed source(s) -- {covered} covered, \
             {backfilled} backfilled, {failed} failed"
        );
        if failed > 0 {
            return ExitCode::FAILURE;
        }
    } else {
        println!(
            "attestation-gaps: {keyed_sources} keyed source(s) -- {covered} covered, \
             {gaps} gap(s). Re-run with --backfill to re-verify + record."
        );
        if gaps > 0 {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn malware_rules<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let lead = leading_count(&args, 1);
    let explicit_root = if lead == 1 { Some(args[0].clone()) } else { None };
    if let Err(code) = resolve_data_dir(explicit_root, "malware-rules") {
        return code;
    }
    let (mut promote, mut retire, mut reason, mut by) = (None, None, None, None);
    let mut i = lead;
    while i < args.len() {
        let take = |i: &mut usize| -> Option<String> {
            *i += 1;
            args.get(*i).cloned()
        };
        match args[i].as_str() {
            "--promote" => promote = take(&mut i),
            "--retire" => retire = take(&mut i),
            "--reason" => reason = take(&mut i),
            "--by" => by = take(&mut i),
            other => {
                eprintln!("designer malware-rules: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(journal_dir) = designer::malware_scan::resolve_from_deploy_env() else {
        eprintln!(
            "designer malware-rules: the malware criterion is not enabled on this host \
             (no <data-root>/malware directory)"
        );
        return ExitCode::from(2);
    };
    let conn = match autobuilder_malware::open_or_init(
        &designer::malware_scan::journal_path(&journal_dir),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("designer malware-rules: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };

    if promote.is_some() || retire.is_some() {
        // An anonymous promotion is the one decision in this journal
        // that must never be anonymous: it changes what gates every
        // future package in the distribution.
        let Some(actor) = by.filter(|a| !a.trim().is_empty()) else {
            eprintln!("designer malware-rules: --promote/--retire need --by <who>");
            return ExitCode::from(2);
        };
        if let Some(id) = promote {
            match autobuilder_malware::rule_promote(&conn, &id, &actor) {
                Ok(()) => println!("promoted {id}: it now GATES every future scan"),
                Err(e) => {
                    eprintln!("designer malware-rules: promote {id}: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if let Some(id) = retire {
            let Some(r) = reason.filter(|r| !r.trim().is_empty()) else {
                eprintln!("designer malware-rules: --retire needs --reason");
                return ExitCode::from(2);
            };
            match autobuilder_malware::rule_retire(&conn, &id, &actor, &r) {
                Ok(()) => println!("retired {id}: it no longer fires at all"),
                Err(e) => {
                    eprintln!("designer malware-rules: retire {id}: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let rules = match autobuilder_malware::load_rules(&conn) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer malware-rules: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rs = autobuilder_malware::RULESET_VERSION;
    let scanned = autobuilder_malware::scan_count(&conn, rs).unwrap_or(0);
    let spread: std::collections::BTreeMap<String, (i64, i64)> =
        autobuilder_malware::rule_spread(&conn, rs)
            .unwrap_or_default()
            .into_iter()
            .map(|(id, hits, pkgs)| (id, (hits, pkgs)))
            .collect();

    println!(
        "ruleset {rs}, {scanned} package(s) scanned. Promotion turns on SPREAD, \
         not hit count:\na rule concentrated in a few packages is waivable; one \
         spread across half the\ndistribution is not, and raw counts rank those the \
         wrong way round.\n"
    );
    println!(
        "{:<30} {:>8} {:>7} {:>7}  {:<8} {}",
        "RULE", "HITS", "PKGS", "SPREAD", "STATUS", "SEVERITY"
    );
    let mut rows: Vec<_> = rules
        .iter()
        .map(|r| {
            let (hits, pkgs) = spread.get(&r.rule_id).copied().unwrap_or((0, 0));
            (r, hits, pkgs)
        })
        .collect();
    rows.sort_by_key(|(_, _, pkgs)| *pkgs);
    for (r, hits, pkgs) in rows {
        let pct = if scanned > 0 {
            format!("{:.1}%", 100.0 * pkgs as f64 / scanned as f64)
        } else {
            "-".to_string()
        };
        println!(
            "{:<30} {hits:>8} {pkgs:>7} {pct:>7}  {:<8} {}",
            r.rule_id,
            r.status.as_str(),
            r.severity.as_str()
        );
    }
    ExitCode::SUCCESS
}

/// Running counts for a `malware-gaps` sweep. Shared by both phases so
/// the registry and the pending candidates roll up into one answer --
/// the question being asked is "can the criterion be armed", and it can
/// only be armed when every subject the gate consults is covered.
#[derive(Default)]
struct MalwareSweepTally {
    covered: usize,
    scanned: usize,
    flagged: usize,
    gaps: usize,
}

impl MalwareSweepTally {
    fn sweep(
        &mut self,
        journal_dir: &std::path::Path,
        recipe_dir: &std::path::Path,
        work_dir: &std::path::Path,
        name: &str,
        dry_run: bool,
        cache_root: Option<&std::path::Path>,
    ) {
        let report = designer::malware_scan::backfill_recipe(
            journal_dir,
            recipe_dir,
            work_dir,
            name,
            dry_run,
            cache_root,
        );
        match report.outcome {
            designer::malware_scan::BackfillOutcome::Covered => self.covered += 1,
            designer::malware_scan::BackfillOutcome::Scanned {
                status,
                finding_count,
            } => {
                self.scanned += 1;
                if finding_count > 0 {
                    self.flagged += 1;
                    println!(
                        "  {name:<28} {} ({finding_count} gating finding(s))",
                        status.as_str()
                    );
                }
            }
            designer::malware_scan::BackfillOutcome::Gap { reason } => {
                self.gaps += 1;
                println!("  {name:<28} GAP {reason}");
            }
        }
    }
}

fn malware_gaps<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let lead = leading_count(&args, 1);
    let explicit_root = if lead == 1 { Some(args[0].clone()) } else { None };
    let data_dir = match resolve_data_dir(explicit_root, "malware-gaps") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let mut registry_arg: Option<String> = None;
    let mut do_scan = false;
    let mut limit: Option<usize> = None;
    let mut registry_only = false;
    let mut candidates_only = false;
    let mut i = lead;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                match args.get(i) {
                    Some(v) => registry_arg = Some(v.clone()),
                    None => {
                        eprintln!("designer malware-gaps: --registry needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--scan" => do_scan = true,
            "--registry-only" => registry_only = true,
            "--candidates-only" => candidates_only = true,
            "--limit" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(v) => limit = Some(v),
                    None => {
                        eprintln!("designer malware-gaps: --limit needs a positive integer");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("designer malware-gaps: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if registry_only && candidates_only {
        eprintln!(
            "designer malware-gaps: --registry-only and --candidates-only are mutually \
             exclusive; omit both to sweep everything the gate asks about"
        );
        return ExitCode::from(2);
    }

    let dirs = DataDirs::at(&data_dir);
    // The criterion is inert until its data directory exists, so a
    // sweep against a host that has not enabled it is a no-op rather
    // than a confusing wall of gaps.
    let Some(journal_dir) = designer::malware_scan::resolve_from_deploy_env() else {
        eprintln!(
            "designer malware-gaps: the malware criterion is not enabled on this host \
             (no <data-root>/malware directory); nothing to sweep"
        );
        return ExitCode::from(2);
    };

    // Subjects for the registry phase. Skipped entirely under
    // --candidates-only, which is why resolution lives inside the
    // branch: demanding a canonical_recipes_root to sweep candidates
    // that do not live under one would be gratuitous.
    // Registry roots to sweep. Every declared registry by default: the
    // question this command answers is whether the criterion can be
    // armed, and the gate is not per-registry. Sweeping only the
    // default would report full coverage while a whole registry sat
    // unscanned -- and on a multi-registry deployment
    // canonical_recipes_root is unset entirely, so the old single-root
    // resolution simply failed. `registry_set` synthesizes a one-entry
    // set from the legacy key, so single-registry hosts are unchanged.
    let roots: Vec<(String, PathBuf)> = if candidates_only {
        Vec::new()
    } else if let Some(p) = &registry_arg {
        vec![("--registry".to_string(), PathBuf::from(p))]
    } else {
        let set = std::fs::read_to_string(&dirs.config_path)
            .ok()
            .and_then(|t| toml::from_str::<designer::config::Config>(&t).ok())
            .map(|c| c.registry_set())
            .unwrap_or_default();
        let roots: Vec<(String, PathBuf)> = set
            .roots()
            .map(|(n, r)| (n.to_string(), r.to_path_buf()))
            .collect();
        if roots.is_empty() {
            eprintln!(
                "designer malware-gaps: no [[registries]] and no canonical_recipes_root \
                 in {}, and no --registry given",
                dirs.config_path.display()
            );
            return ExitCode::from(2);
        }
        roots
    };

    let mut registries: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    for (name, root) in roots {
        let registry_toml = root.join("registry.toml");
        match designer::reconcile::read_registered_recipe_names(&registry_toml) {
            Ok(Some(n)) if !n.is_empty() => registries.push((name, root, n)),
            Ok(_) => {
                eprintln!(
                    "designer malware-gaps: {} lists no recipes (missing or empty); \
                     nothing to check",
                    registry_toml.display()
                );
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("designer malware-gaps: read {}: {e}", registry_toml.display());
                return ExitCode::FAILURE;
            }
        }
    }

    // Subjects for the candidate phase: exactly what a pending proposal
    // would promote, at the version the gate will ask about.
    let pending = if registry_only {
        designer::malware_scan::PendingSweep::default()
    } else {
        match Journal::open_or_init(&dirs.journal_path)
            .and_then(|j| designer::malware_scan::pending_candidate_subjects(&j))
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("designer malware-gaps: read pending proposals: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    let candidates = &pending.subjects;

    let cache_root = designer::malware_scan::resolve_cache_root_from_deploy_env();
    match &cache_root {
        Some(c) => eprintln!("designer malware-gaps: reading sources from cache {}", c.display()),
        None => eprintln!("designer malware-gaps: no source cache found; sources will be fetched"),
    }

    let mut tally = MalwareSweepTally::default();
    for (registry_name, registry_root, names) in &registries {
        // --limit bounds each registry separately, so a bounded first
        // run still touches every registry instead of exhausting itself
        // on whichever one happens to be declared first.
        let mut considered = 0usize;
        for name in names {
            if limit.is_some_and(|l| considered >= l) {
                break;
            }
            considered += 1;
            tally.sweep(
                &journal_dir,
                &registry_root.join("recipes").join(name),
                &dirs.work,
                name,
                !do_scan,
                cache_root.as_deref(),
            );
        }
        println!(
            "  {registry_name:<11} {considered}/{} considered",
            names.len()
        );
    }
    if !candidates.is_empty() {
        let mut considered = 0usize;
        for subject in candidates {
            if limit.is_some_and(|l| considered >= l) {
                break;
            }
            considered += 1;
            tally.sweep(
                &journal_dir,
                &subject.recipe_dir,
                &dirs.work,
                &subject.name,
                !do_scan,
                cache_root.as_deref(),
            );
        }
        println!(
            "  candidates: {considered}/{} pending proposal(s) considered",
            candidates.len()
        );
    }
    if !pending.reaped.is_empty() {
        // Not a malware gap and not fixable by --scan: the winning
        // attempt's work dir was reaped, so there is nothing to read.
        // The promotion gate skips these for the same reason. Counted
        // out loud anyway -- a pending proposal that can no longer be
        // promoted is worth someone's attention, just not this
        // command's exit code.
        println!(
            "  {} pending proposal(s) point at a reaped candidate dir and cannot be \
             scanned: {}{}",
            pending.reaped.len(),
            pending.reaped[..pending.reaped.len().min(5)].join(", "),
            if pending.reaped.len() > 5 { ", ..." } else { "" }
        );
    }

    let MalwareSweepTally {
        covered,
        scanned,
        flagged,
        gaps,
    } = tally;
    let total: usize =
        registries.iter().map(|(_, _, n)| n.len()).sum::<usize>() + candidates.len();
    let considered = covered + scanned + gaps;
    println!(
        "malware-gaps: {considered}/{total} considered -- {covered} covered, \
         {scanned} scanned, {flagged} with gating findings, {gaps} gap(s)"
    );
    if flagged > 0 {
        println!(
            "note: gating findings need a curator decision before those recipes \
             can be promoted."
        );
    }
    if gaps > 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn license_gaps<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let args: Vec<String> = args.collect();
    let lead = leading_count(&args, 1);
    let explicit_root = if lead == 1 { Some(args[0].clone()) } else { None };
    let data_dir = match resolve_data_dir(explicit_root, "license-gaps") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let mut registry_arg: Option<String> = None;
    let mut do_scan = false;
    let mut do_rescan = false;
    let mut i = lead;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => {
                i += 1;
                match args.get(i) {
                    Some(v) => registry_arg = Some(v.clone()),
                    None => {
                        eprintln!("designer license-gaps: --registry needs a value");
                        return ExitCode::from(2);
                    }
                }
            }
            "--scan" => do_scan = true,
            "--rescan-needs-review" => do_rescan = true,
            other => {
                eprintln!("designer license-gaps: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let dirs = DataDirs::at(&data_dir);
    // Read path: refuse to conjure an empty journal where none
    // exists -- a typo'd data dir would otherwise report every
    // recipe as a gap.
    if !dirs.journal_path.is_file() {
        eprintln!(
            "designer license-gaps: no journal at {}; run `designer init` first \
             or pass the right <data-root>",
            dirs.journal_path.display()
        );
        return ExitCode::from(2);
    }
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer license-gaps: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let registry_root = match registry_arg {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let from_cfg = Config::read(&dirs.config_path)
                .ok()
                .and_then(|c| c.canonical_recipes_root.clone())
                .map(std::path::PathBuf::from);
            match from_cfg {
                Some(p) => p,
                None => {
                    eprintln!(
                        "designer license-gaps: no canonical_recipes_root in {} and no \
                         --registry given; pass --registry <canonical-root>",
                        dirs.config_path.display()
                    );
                    return ExitCode::from(2);
                }
            }
        }
    };

    // --scan: the daemon-side backfill sweep. Same code path as
    // the runner's pre-build gate -- designer fetches + scans the
    // sources itself and records the verdict; no agent in the
    // chain of custody.
    let scan_client = if do_scan || do_rescan {
        let cfg = match Config::read(&dirs.config_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("designer license-gaps: read {}: {e}", dirs.config_path.display());
                return ExitCode::from(2);
            }
        };
        let Some(socket) = cfg.license_api_socket.as_deref() else {
            eprintln!(
                "designer license-gaps: --scan/--rescan-needs-review need \
                 `license_api_socket` in {}",
                dirs.config_path.display()
            );
            return ExitCode::from(2);
        };
        let token = match designer::dispatcher::resolve_token(&cfg.dispatcher_token) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("designer license-gaps: {e}");
                return ExitCode::from(2);
            }
        };
        Some(designer::license_scan::LicenseScanClient::new(socket, token))
    } else {
        None
    };

    let registry_toml = registry_root.join("registry.toml");
    let names = match designer::reconcile::read_registered_recipe_names(&registry_toml) {
        Ok(Some(n)) if !n.is_empty() => n,
        Ok(_) => {
            eprintln!(
                "designer license-gaps: {} lists no recipes (missing or empty); \
                 nothing to check",
                registry_toml.display()
            );
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("designer license-gaps: read {}: {e}", registry_toml.display());
            return ExitCode::FAILURE;
        }
    };

    // --rescan-needs-review: supersede stale MACHINE verdicts with a
    // fresh daemon scan (the scanner improved between sweeps; the
    // sources did not). Exclusive mode: runs instead of the gap walk.
    // Human-resolved rows are never touched (journal refuses).
    if do_rescan {
        let client = scan_client.as_ref().expect("checked above");
        let rows = match journal.list_license_scans(Some(
            designer::model::LicenseScanStatus::NeedsReview,
        )) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("designer license-gaps: query journal: {e}");
                return ExitCode::FAILURE;
            }
        };
        if rows.is_empty() {
            println!("no needs_review scans; review queue is clear");
            return ExitCode::SUCCESS;
        }
        let (mut now_auto, mut still_review, mut skipped, mut failed) =
            (0usize, 0usize, 0usize, 0usize);
        for row in &rows {
            let name = &row.recipe_name;
            let recipe_dir = registry_root.join("recipes").join(name);
            let recipe_toml = recipe_dir.join("recipe.toml");
            let current_sha = if recipe_toml.is_file() {
                designer::promote::source_sha_set(&recipe_toml).ok()
            } else {
                None
            };
            if current_sha.as_deref() != Some(row.source_sha256s.as_str()) {
                skipped += 1;
                println!(
                    "  {name:<24} skipped (sources changed since this scan; \
                     the normal gap path re-scans the new sha-set)"
                );
                continue;
            }
            match client.scan_recipe_sources(&recipe_dir, &dirs.work) {
                Ok(outcome) => {
                    let (status, review_reason) =
                        designer::license_scan::verdict(&outcome);
                    match journal.supersede_license_scan(
                        &row.id,
                        &designer::rows::SupersedeLicenseScan {
                            scan_id: outcome.scan_id.clone(),
                            aggregate: outcome.aggregate.clone(),
                            unknown_unresolved: outcome.unknowns as i64,
                            attached_by: "license-gaps --rescan".into(),
                            status,
                            review_reason,
                        },
                    ) {
                        Ok(_) => {
                            if status
                                == designer::model::LicenseScanStatus::Auto
                            {
                                now_auto += 1;
                            } else {
                                still_review += 1;
                            }
                            println!(
                                "  {name:<24} {:?} -> {} ({})",
                                row.aggregate,
                                outcome.aggregate,
                                status.as_str(),
                            );
                        }
                        Err(e) => {
                            failed += 1;
                            println!("  {name:<24} supersede ERROR: {e}");
                        }
                    }
                }
                Err(e) => {
                    failed += 1;
                    println!("  {name:<24} re-scan FAILED: {e}");
                }
            }
        }
        println!(
            "re-scanned {} needs_review row(s): {now_auto} now auto, \
             {still_review} still need review, {skipped} skipped, {failed} failed",
            rows.len()
        );
        return if failed > 0 { ExitCode::FAILURE } else { ExitCode::SUCCESS };
    }

    use designer::license_scan::{BackfillOutcome, backfill_canonical_gaps, backfill_pending_candidates};

    let canonical = match backfill_canonical_gaps(
        &journal,
        &registry_root,
        &names,
        scan_client.as_ref(),
        &dirs.work,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer license-gaps: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (mut covered, mut scanned, mut gaps) = (0usize, 0usize, 0usize);
    for r in &canonical {
        match &r.outcome {
            BackfillOutcome::Covered => covered += 1,
            BackfillOutcome::Scanned { aggregate, status } => {
                scanned += 1;
                println!("  {:<24} scanned -> {} ({})", r.name, aggregate, status.as_str());
            }
            BackfillOutcome::Gap { reason } => {
                gaps += 1;
                println!("  {:<24} {reason}", r.name);
            }
        }
    }
    println!(
        "checked {} recipe(s): {covered} covered, {scanned} scanned now, {gaps} gap(s)",
        names.len()
    );

    // Pending-proposal candidates. The promotion gate hashes the
    // CANDIDATE's sources, not the canonical tree, so a path-source
    // license fix living in the candidate awaiting approval is
    // otherwise uncovered (see backfill_pending_candidates). Only
    // under --scan; --rescan-needs-review returned far above.
    let mut cand_gaps = 0usize;
    if let Some(client) = scan_client.as_ref().filter(|_| do_scan) {
        let candidates = match backfill_pending_candidates(&journal, client, &dirs.work) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("designer license-gaps: {e}");
                return ExitCode::FAILURE;
            }
        };
        if !candidates.is_empty() {
            println!("pending-proposal candidates:");
        }
        let (mut cand_covered, mut cand_scanned) = (0usize, 0usize);
        for r in &candidates {
            match &r.outcome {
                BackfillOutcome::Covered => cand_covered += 1,
                BackfillOutcome::Scanned { aggregate, status } => {
                    cand_scanned += 1;
                    println!(
                        "  {:<24} candidate scanned -> {} ({})",
                        r.name,
                        aggregate,
                        status.as_str()
                    );
                }
                BackfillOutcome::Gap { reason } => {
                    cand_gaps += 1;
                    println!("  {:<24} candidate {reason}", r.name);
                }
            }
        }
        if !candidates.is_empty() {
            println!(
                "checked {} pending candidate(s): {cand_covered} covered, \
                 {cand_scanned} scanned now, {cand_gaps} gap(s)",
                candidates.len()
            );
        }
    }

    if gaps + cand_gaps > 0 {
        eprintln!(
            "license-gaps: re-run with --scan to backfill (designer fetches + \
             scans the sources itself; needs license_api_socket in config.toml); \
             promotion refuses unscanned recipes"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn dashboard<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match resolve_data_dir(args.next(), "dashboard") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let dirs = DataDirs::at(&data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer dashboard: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let conn = journal.conn();
    let mut stmt = match conn.prepare(
        "SELECT c.id, c.name, c.state, \
                SUM(CASE WHEN t.state = 'pending'   THEN 1 ELSE 0 END), \
                SUM(CASE WHEN t.state = 'building'  THEN 1 ELSE 0 END), \
                SUM(CASE WHEN t.state = 'proposed'  THEN 1 ELSE 0 END), \
                SUM(CASE WHEN t.state = 'promoted'  THEN 1 ELSE 0 END), \
                SUM(CASE WHEN t.state = 'blocked'   THEN 1 ELSE 0 END), \
                SUM(CASE WHEN t.state = 'abandoned' THEN 1 ELSE 0 END), \
                COUNT(t.id) \
         FROM closures c \
         LEFT JOIN targets t ON t.closure_id = c.id \
         GROUP BY c.id ORDER BY c.name ASC",
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("designer dashboard: sqlite prepare: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?, // name
                row.get::<_, String>(2)?, // state
                row.get::<_, i64>(3)?,    // pending
                row.get::<_, i64>(4)?,    // building
                row.get::<_, i64>(5)?,    // proposed
                row.get::<_, i64>(6)?,    // promoted
                row.get::<_, i64>(7)?,    // blocked
                row.get::<_, i64>(8)?,    // abandoned
                row.get::<_, i64>(9)?,    // total
            ))
        })
        .and_then(|i| i.collect::<Result<Vec<_>, _>>());
    let closures = match rows {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer dashboard: sqlite query: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("== designer dashboard ==");
    if closures.is_empty() {
        println!("  (no closures loaded)");
    } else {
        println!("  closure                                state    pend  bld  prop  prom  blk  abnd  total");
        for (name, state, pe, bu, pr, prm, bl, ab, tot) in &closures {
            println!(
                "  {name:<38} {state:<8} {pe:>4} {bu:>4} {pr:>5} {prm:>5} {bl:>4} {ab:>5} {tot:>6}"
            );
        }
    }

    let pending_proposals: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM proposals WHERE state = 'pending'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    let mut open_block_stmt = match conn.prepare(
        "SELECT kind, COUNT(*) FROM blocks WHERE state = 'open' \
         GROUP BY kind ORDER BY kind",
    ) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("designer dashboard: sqlite prepare (blocks): nope");
            return ExitCode::FAILURE;
        }
    };
    let block_rows: Vec<(String, i64)> = open_block_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .and_then(|i| i.collect())
        .unwrap_or_default();
    let pending_suggestions: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM seed_suggestions WHERE state = 'pending'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);
    let curated_rules: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM knowledge_rules WHERE state = 'curated'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    println!();
    println!("  pending proposals  : {pending_proposals}");
    println!("  pending suggestions: {pending_suggestions}");
    println!("  curated rules      : {curated_rules}");
    if block_rows.is_empty() {
        println!("  open blocks        : 0");
    } else {
        println!("  open blocks:");
        for (kind, n) in &block_rows {
            println!("    {kind:<25} = {n}");
        }
    }
    println!();
    println!("  decide via: designer-mcp serve <data-root> (then proposal_decide / block_resolve / suggestion_accept)");
    println!("  or query : designer status <data-root>");
    ExitCode::SUCCESS
}

fn review<I: Iterator<Item = String>>(mut args: I) -> ExitCode {
    let data_dir = match resolve_data_dir(args.next(), "review") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let dirs = DataDirs::at(&data_dir);
    let journal = match Journal::open_or_init(&dirs.journal_path) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("designer review: open journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Optional: read config to discover canonical_recipes_root
    // (drives promote-on-approve) and scratch_stage_repo_root
    // (drives the `c` contents overlay). Failing to read config
    // is not fatal -- the TUI still works, the optional features
    // just degrade to their not-configured placeholders.
    let cfg = Config::read(&dirs.config_path).ok();
    let registry_set = cfg.as_ref().map(|c| c.registry_set()).unwrap_or_default();
    // Bring target rows back in sync with each registry's
    // registry.toml before the TUI reads its first batch. See
    // `designer::reconcile` for what this catches and why it's
    // safe to run on every TUI start.
    designer::reconcile_and_log(&journal, &registry_set, "designer review");
    let scratch_stage_repo_root = cfg
        .as_ref()
        .and_then(|c| c.scratch_stage_repo_root.clone())
        .map(std::path::PathBuf::from);
    // Optional: rebuild dispatcher for post-promotion fan-out.
    // Built from the same dispatcher socket + token + scratch
    // stage repo the runner uses. A token-load failure is not
    // fatal -- the TUI still works, promote just reports the
    // rebuild list without dispatching.
    let rebuild_dispatcher = cfg.as_ref().and_then(|c| {
        match DispatcherClient::from_token_source(&c.dispatcher_socket, &c.dispatcher_token) {
            Ok(client) => Some(RebuildDispatcher {
                client,
                stage_repo: c.scratch_stage_repo.clone(),
            }),
            Err(e) => {
                eprintln!(
                    "designer review: rebuild dispatcher disabled (token load failed: {e})"
                );
                None
            }
        }
    });
    // Malware promotion gate: explicit config wins, else the deploy-env
    // <data-root>/malware when it exists. Resolved here, at the edge that
    // already loaded config -- resolving inside the gate is what made
    // library code read the real data root.
    let malware_journal_dir = designer::malware_scan::resolve_journal_dir_at_edge(
        cfg.as_ref().and_then(|c| c.malware_journal_dir.as_deref()),
    );
    if let Err(e) = designer::run_review(
        &journal,
        Some(dirs),
        registry_set,
        scratch_stage_repo_root,
        rebuild_dispatcher,
        malware_journal_dir,
    ) {
        eprintln!("designer review: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let mut collected: Vec<String> = args.collect();
    let explicit_root = if leading_count(&collected, 1) == 1 {
        Some(collected.remove(0))
    } else {
        None
    };
    let data_dir = match resolve_data_dir(explicit_root, "run") {
        Ok(d) => d,
        Err(code) => return code,
    };
    let mut once = false;
    let mut watch = false;
    let mut poll_secs: u64 = 30;
    let mut i = 0;
    while i < collected.len() {
        match collected[i].as_str() {
            "--once" => once = true,
            "--watch" => watch = true,
            "--poll" => {
                i += 1;
                let v = match collected.get(i) {
                    Some(s) => s,
                    None => {
                        eprintln!("designer run: --poll needs a value (seconds)");
                        return ExitCode::from(2);
                    }
                };
                match v.parse::<u64>() {
                    Ok(n) if n >= 1 => poll_secs = n,
                    _ => {
                        eprintln!("designer run: --poll must be a positive integer (seconds); got {v:?}");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("designer run: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    if once && watch {
        eprintln!("designer run: --once and --watch are mutually exclusive");
        return ExitCode::from(2);
    }
    // Set up the wake channel BEFORE doing anything that might
    // take a while. --watch needs real handlers (atomic flag set);
    // run-to-idle just needs SIG_IGN so an incoming signal doesn't
    // terminate us.
    let handler_result = if watch {
        designer::wake::install_watch_handlers()
    } else {
        designer::wake::install_sigusr1_handler()
    };
    if let Err(e) = handler_result {
        eprintln!("designer run: install signal handlers: {e}");
    }
    let dirs = DataDirs::at(&data_dir);
    if let Err(e) = designer::wake::write_pidfile(&dirs.pid_path) {
        eprintln!("designer run: write pidfile {}: {e}", dirs.pid_path.display());
    }
    struct PidfileGuard(std::path::PathBuf);
    impl Drop for PidfileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = PidfileGuard(dirs.pid_path.clone());

    let mut runner = match Runner::open(&data_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("designer run: open: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The pre-build malware gate resolves its journal HERE, at the
    // startup edge, because library resolution deliberately ignores the
    // environment. Without this the runner saw None and
    // ensure_malware_scan returned Ok(()) for every target -- the gate
    // never ran, while designer-api's promotion gate was live against
    // the same journal and would refuse those same packages for having
    // no scan. Log the verdict either way: the failure mode was silent.
    runner.config.malware_journal_dir = designer::malware_scan::resolve_journal_dir_at_edge(
        runner.config.malware_journal_dir.as_deref(),
    )
    .map(|d| {
        eprintln!("designer run: malware gate active against {}", d.display());
        d.to_string_lossy().into_owned()
    });
    if runner.config.malware_journal_dir.is_none() {
        eprintln!("designer run: malware gate inactive (no journal directory)");
    }
    if watch {
        // Wire SIGTERM / SIGINT into the runner's wait loops so an
        // operator stop signal interrupts long in-flight polls (not
        // just the watch-loop sleep between iterations).
        runner.params.exit_check = designer::wake::should_exit;
    }
    // Re-attach to any scratch build that was in flight when designer
    // last exited before starting fresh work. See
    // Runner::reconcile_inflight.
    let reconciled = match runner.reconcile_inflight() {
        Ok(r) => {
            if !r.is_empty() {
                eprintln!(
                    "designer run: reconciled {} in-flight target(s) from a prior session",
                    r.len()
                );
            }
            r
        }
        Err(e) => {
            eprintln!("designer run: reconcile: {e}");
            return ExitCode::FAILURE;
        }
    };
    if watch {
        eprintln!(
            "designer run --watch: poll={poll_secs}s, pidfile {}",
            dirs.pid_path.display()
        );
        return match runner.run_watch(
            reconciled,
            std::time::Duration::from_secs(poll_secs),
            std::time::Duration::from_millis(200),
        ) {
            Ok(summary) => {
                println!(
                    "designer run --watch: shutting down -- proposed={} failed={} need-recipe-path={} iterations={}",
                    summary.proposed,
                    summary.failed,
                    summary.need_recipe_path,
                    summary.iterations,
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer run --watch: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if once {
        if let Err(e) = runner.drain_inflight(reconciled) {
            eprintln!("designer run --once: drain reattached builds: {e}");
            return ExitCode::FAILURE;
        }
        match runner.run_once() {
            Ok(step) => {
                println!("{}", describe_step(&step));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer run --once: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        match runner.run_until_idle_seeded(reconciled) {
            Ok(summary) => {
                println!(
                    "designer run: idle after {} iteration(s) -- proposed={} failed={} need-recipe-path={}",
                    summary.iterations,
                    summary.proposed,
                    summary.failed,
                    summary.need_recipe_path,
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("designer run: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

fn describe_step(step: &Step) -> String {
    match step {
        Step::Idle => "designer run: idle (no pending targets)".into(),
        Step::Proposed { target_id, proposal_id } => format!(
            "designer run: proposed (target {target_id} -> proposal {proposal_id})"
        ),
        Step::Failed { target_id, block_id } => format!(
            "designer run: failed (target {target_id} -> block {block_id})"
        ),
        Step::NeedRecipePath { target_id, block_id } => format!(
            "designer run: need-recipe-path (target {target_id} -> block {block_id})"
        ),
        Step::HeldOnPeer { target_id, block_id } => format!(
            "designer run: held-on-peer (target {target_id} -> block {block_id})"
        ),
        Step::RuleApplied { target_id, rule_id, new_recipe_path, .. } => format!(
            "designer run: rule-applied (target {target_id} <- rule {rule_id}; new recipe {})",
            new_recipe_path.display(),
        ),
    }
}
