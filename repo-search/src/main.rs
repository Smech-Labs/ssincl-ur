//! repo-search CLI -- ad-hoc search, manual reindex, and index stats without
//! a running dispatch-web.
//!
//!   repo-search query <text> [--kind K]... [--repo R] [--limit N] [opts]
//!   repo-search reindex [--full] [opts]
//!   repo-search stats [opts]
//!   repo-search version | help
//!
//! Path options (any subcommand):
//!   <data-root>            derive db/repo/recipes under one root
//!   --db PATH              the search.sqlite (default <root>/state/search.sqlite)
//!   --repo-root PATH       published substrate (default <root>/repo)
//!   --recipes-root PATH    recipe substrate  (default <root>/recipes)
//!
//! See docs/components/repo-search.md.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use repo_search::{Kind, Query};

const USAGE: &str = "\
repo-search -- FTS5 search over a host's packages and recipes

usage:
    repo-search query <text> [--kind K]... [--repo R] [--limit N] [paths]
        Search. --kind one of file|provides|requires|source_url|recipe_flag|
        patch|package|recipe_name (repeatable); --repo scopes to one repo.
    repo-search reindex [--full] [paths]
        Reconcile the published substrate and sweep recipes. Incremental by
        default (watermark-gated). --full forces re-indexing of every source
        past the watermark -- the rebuild button after a feeder-code change,
        which leaves content hashes unchanged so the gated sweep would skip.
    repo-search stats [paths]
        Per-kind row counts, distinct packages, and index age.
    repo-search version | help

paths (any subcommand):
    <data-root>          derive all three roots beneath it
    --db PATH            search.sqlite        (default <root>/state/search.sqlite)
    --repo-root PATH     published pkg-meta    (default <root>/repo)
    --recipes-root PATH  recipe tree          (default <root>/recipes)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("version") => {
            println!("repo-search {}", repo_search::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            eprintln!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("query") => cmd_query(&args[1..]),
        Some("reindex") => cmd_reindex(&args[1..]),
        Some("stats") => cmd_stats(&args[1..]),
        Some(other) => {
            eprintln!("repo-search: unknown command {other:?}\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Default)]
struct Paths {
    data_root: Option<PathBuf>,
    db: Option<PathBuf>,
    repo_root: Option<PathBuf>,
    recipes_root: Option<PathBuf>,
}

impl Paths {
    fn db(&self) -> Option<PathBuf> {
        self.db.clone().or_else(|| {
            self.data_root
                .as_ref()
                .map(|r| r.join("state/search.sqlite"))
        })
    }
    fn repo_root(&self) -> Option<PathBuf> {
        self.repo_root
            .clone()
            .or_else(|| self.data_root.as_ref().map(|r| r.join("repo")))
    }
    fn recipes_root(&self) -> Option<PathBuf> {
        self.recipes_root
            .clone()
            .or_else(|| self.data_root.as_ref().map(|r| r.join("recipes")))
    }
}

/// Pull the shared path options out of an argument list, leaving the rest.
fn take_paths(args: &[String]) -> Result<(Paths, Vec<String>), String> {
    let mut paths = Paths::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut want = |target: &mut Option<PathBuf>| -> Result<(), String> {
            i += 1;
            let v = args.get(i).ok_or_else(|| format!("{a} needs a value"))?;
            *target = Some(PathBuf::from(v));
            Ok(())
        };
        match a.as_str() {
            "--db" => want(&mut paths.db)?,
            "--repo-root" => want(&mut paths.repo_root)?,
            "--recipes-root" => want(&mut paths.recipes_root)?,
            _ => rest.push(a.clone()),
        }
        i += 1;
    }
    // A lone non-flag positional that looks like the data-root: only consume it
    // for path resolution if no explicit --db was given. Subcommands decide
    // which leftover positionals are theirs; the data-root is the last bare one
    // when the subcommand has already claimed its own.
    Ok((paths, rest))
}

fn cmd_query(args: &[String]) -> ExitCode {
    let (mut paths, rest) = match take_paths(args) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let mut text: Option<String> = None;
    let mut kinds: Vec<Kind> = Vec::new();
    let mut repo: Option<String> = None;
    let mut limit: usize = 50;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        match a.as_str() {
            "--kind" => {
                i += 1;
                let Some(v) = rest.get(i) else {
                    return fail("--kind needs a value");
                };
                match Kind::from_str(v) {
                    Ok(k) => kinds.push(k),
                    Err(e) => return fail(&e.to_string()),
                }
            }
            "--repo" => {
                i += 1;
                let Some(v) = rest.get(i) else {
                    return fail("--repo needs a value");
                };
                repo = Some(v.clone());
            }
            "--limit" => {
                i += 1;
                match rest.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => limit = n,
                    None => return fail("--limit needs a number"),
                }
            }
            _ => positionals.push(a.clone()),
        }
        i += 1;
    }

    // First positional is the query text; a second is the data-root.
    if let Some(t) = positionals.first() {
        text = Some(t.clone());
    }
    if paths.data_root.is_none() {
        if let Some(root) = positionals.get(1) {
            paths.data_root = Some(PathBuf::from(root));
        }
    }

    let Some(text) = text else {
        return fail("query needs <text>");
    };
    let Some(db_path) = paths.db() else {
        return fail("no index path: pass <data-root> or --db");
    };

    let db = match repo_search::open_read_only(&db_path) {
        Ok(c) => c,
        Err(e) => return fail(&format!("open {}: {e}", db_path.display())),
    };
    let q = Query {
        text,
        kinds,
        repo,
        limit,
        offset: 0,
    };
    let hits = match repo_search::search(&db, &q) {
        Ok(h) => h,
        Err(e) => return fail(&e.to_string()),
    };
    if hits.is_empty() {
        eprintln!("repo-search: 0 hits (try a broader term or a trailing * for prefix)");
        return ExitCode::FAILURE;
    }
    for h in &hits {
        let ns = h
            .namespace
            .as_deref()
            .map(|n| format!("{n}:"))
            .unwrap_or_default();
        println!(
            "{:<11} {} {}\t{ns}{}\t({})",
            h.kind.as_str(),
            h.package,
            h.version,
            h.text,
            h.source_key,
        );
    }
    eprintln!("{} hits", hits.len());
    ExitCode::SUCCESS
}

fn cmd_reindex(args: &[String]) -> ExitCode {
    let (mut paths, rest) = match take_paths(args) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let mut full = false;
    for a in &rest {
        if a == "--full" {
            full = true;
            continue;
        }
        if paths.data_root.is_none() && !a.starts_with("--") {
            paths.data_root = Some(PathBuf::from(a));
        }
    }
    let (Some(db_path), Some(repo_root), Some(recipes_root)) =
        (paths.db(), paths.repo_root(), paths.recipes_root())
    else {
        return fail("no paths: pass <data-root> or --db/--repo-root/--recipes-root");
    };

    if let Some(parent) = db_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return fail(&format!("create {}: {e}", parent.display()));
        }
    }
    let db = match repo_search::open_or_init(&db_path) {
        Ok(c) => c,
        Err(e) => return fail(&format!("open {}: {e}", db_path.display())),
    };
    // <repo-root> is the parent of per-repo roots. A repo sits at
    // <root>/<name> when it belongs to no stream and at <root>/<stream>/<name>
    // when it does, so both depths are reconciled and a streamed repo is named
    // <stream>/<name> -- two streams each carrying a Base would otherwise
    // collide under one label, and walking one level found neither.
    let mut pub_stats = repo_search::SweepStats::default();
    match repo_dirs(&repo_root) {
        Ok(entries) => {
            for (name, path) in entries {
                let r = if full {
                    repo_search::reconcile_forced(&db, &name, &path)
                } else {
                    repo_search::reconcile(&db, &name, &path)
                };
                match r {
                    Ok(s) => {
                        pub_stats.indexed += s.indexed;
                        pub_stats.skipped += s.skipped;
                        pub_stats.pruned += s.pruned;
                    }
                    Err(e) => return fail(&e.to_string()),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return fail(&format!("read {}: {e}", repo_root.display())),
    }
    let sweep = if full {
        repo_search::sweep_recipes_forced(&db, &recipes_root)
    } else {
        repo_search::sweep_recipes(&db, &recipes_root)
    };
    let rec_stats = match sweep {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    println!(
        "published: {} indexed, {} skipped, {} pruned",
        pub_stats.indexed, pub_stats.skipped, pub_stats.pruned
    );
    println!(
        "recipes:   {} indexed, {} skipped, {} pruned",
        rec_stats.indexed, rec_stats.skipped, rec_stats.pruned
    );
    let touched = pub_stats.indexed + pub_stats.skipped + rec_stats.indexed + rec_stats.skipped;
    if touched == 0 {
        eprintln!(
            "repo-search: no sources under {} or {}",
            repo_root.display(),
            recipes_root.display()
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn cmd_stats(args: &[String]) -> ExitCode {
    let (mut paths, rest) = match take_paths(args) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    if paths.data_root.is_none() {
        if let Some(a) = rest.iter().find(|a| !a.starts_with("--")) {
            paths.data_root = Some(PathBuf::from(a));
        }
    }
    let Some(db_path) = paths.db() else {
        return fail("no index path: pass <data-root> or --db");
    };
    let db = match repo_search::open_read_only(&db_path) {
        Ok(c) => c,
        Err(e) => return fail(&format!("open {}: {e}", db_path.display())),
    };
    let s = match repo_search::stats(&db) {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    if s.total_documents == 0 {
        eprintln!("repo-search: empty index (run `repo-search reindex` first)");
        return ExitCode::FAILURE;
    }
    for (k, n) in &s.per_kind {
        println!("{:<11} {n}", k.as_str());
    }
    println!("---");
    println!("documents  {}", s.total_documents);
    println!("packages   {}", s.distinct_packages);
    println!("sources    {}", s.sources);
    match s.newest_indexed_at {
        Some(ts) => println!("index age  {}", age(ts)),
        None => println!("index age  -"),
    }
    ExitCode::SUCCESS
}

fn age(indexed_at: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(indexed_at);
    let secs = (now - indexed_at).max(0);
    if secs < 90 {
        format!("{secs}s")
    } else if secs < 5400 {
        format!("{}m", secs / 60)
    } else if secs < 172800 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}

/// Every repo directory under `root`, as `(name, path)`.
///
/// Two depths: a repo in no stream sits at `<root>/<name>`, one in a stream at
/// `<root>/<stream>/<name>` and is named `<stream>/<name>` so two streams each
/// carrying a `Base` stay distinct in the index. A directory is a repo if it
/// carries `metadata/` or `pkgs/` -- a federated mirror has no metadata of its
/// own -- and anything else is descended into once. `scratch/` is unsigned and
/// in-flight, and is skipped at both depths.
fn repo_dirs(root: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    fn is_repo(p: &Path) -> bool {
        p.join("metadata").is_dir() || p.join("pkgs").is_dir()
    }
    fn children(at: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(at)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "scratch" {
                continue;
            }
            out.push((name, path));
        }
        Ok(out)
    }
    let mut out = Vec::new();
    for (name, path) in children(root)? {
        if is_repo(&path) {
            out.push((name, path));
            continue;
        }
        let nested: Vec<(String, PathBuf)> = children(&path)
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, c)| is_repo(c))
            .map(|(child, c)| (format!("{name}/{child}"), c))
            .collect();
        if nested.is_empty() {
            // Neither a repo nor a stream holding one. Reconcile it anyway:
            // this root is also pointed at trees that are not the canonical
            // layout at all (a bare repo directory, a hand-assembled tree),
            // and the walk has always tolerated those. Contributing nothing
            // is the honest outcome when there is nothing to find.
            out.push((name, path));
        } else {
            out.extend(nested);
        }
    }
    out.sort();
    Ok(out)
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("repo-search: {msg}");
    ExitCode::FAILURE
}
