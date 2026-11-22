//! repo-search CLI -- ad-hoc search, manual reindex, and index stats without
//! a running dispatch-web. See USAGE and docs/components/repo-search.md.

#![forbid(unsafe_code)]

use registry_layout::RegistryLayout;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use repo_search::{Kind, Query, SweepStats};
use serde::Deserialize;

const USAGE: &str = "\
repo-search -- FTS5 search over a host's packages and recipes

usage:
    repo-search query <text> [--kind K]... [--repo R] [--limit N] [paths]
        Search. --kind one of file|provides|requires|source_url|recipe_flag|
        patch|package|recipe_name (repeatable); --repo scopes to one repo.
        Arguments after -- are never options: `query -- --disable-ldap`.
    repo-search reindex [--full] [--topology PATH] [paths]
        Reconcile the published substrate and sweep recipes. Incremental by
        default (watermark-gated). --full forces re-indexing of every source
        past the watermark -- the rebuild button after a feeder-code change,
        which leaves content hashes unchanged so the gated sweep would skip.
        Repos and recipe trees come from the dispatcher's topology.toml
        (--topology, or <data-root>/topology.toml when no root flag is given),
        so repos carry the dispatcher's names. Without one, each repo under
        --repo-root is named after its directory, <stream>-<name> when nested.
    repo-search stats [paths]
        Per-kind row counts, distinct packages, and index age.
    repo-search version | help

paths (any subcommand):
    <data-root>          derive all roots beneath it
    --db PATH            search.sqlite        (default <root>/state/search.sqlite)
    --repo-root PATH     published pkg-meta    (default <root>/repos)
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
    topology: Option<PathBuf>,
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
            .or_else(|| self.data_root.as_ref().map(|r| r.join("repos")))
    }
    fn recipes_root(&self) -> Option<PathBuf> {
        self.recipes_root
            .clone()
            .or_else(|| self.data_root.as_ref().map(|r| r.join("recipes")))
    }
    /// The topology to take repos and recipe trees from, if any. An explicit
    /// root flag means the caller chose the trees by hand.
    fn topology(&self) -> Option<PathBuf> {
        if self.topology.is_some() {
            return self.topology.clone();
        }
        if self.repo_root.is_some() || self.recipes_root.is_some() {
            return None;
        }
        let t = self.data_root.as_ref()?.join("topology.toml");
        t.exists().then_some(t)
    }
}

/// Pull the shared path options out of an argument list, leaving the rest.
/// Everything after a `--` is left as is.
fn take_paths(args: &[String]) -> Result<(Paths, Vec<String>), String> {
    let mut paths = Paths::default();
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            rest.push(a.clone());
            rest.extend(it.cloned());
            break;
        }
        let target = match a.as_str() {
            "--db" => &mut paths.db,
            "--repo-root" => &mut paths.repo_root,
            "--recipes-root" => &mut paths.recipes_root,
            "--topology" => &mut paths.topology,
            _ => {
                rest.push(a.clone());
                continue;
            }
        };
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        *target = Some(PathBuf::from(v));
    }
    Ok((paths, rest))
}

/// Split the leftover arguments into flags the subcommand knows and
/// positionals, failing on an unknown option or more than `max` positionals.
fn split_rest(
    rest: &[String],
    mut flag: impl FnMut(&str, &mut dyn Iterator<Item = &String>) -> Result<bool, String>,
    max: usize,
) -> Result<Vec<String>, String> {
    let mut positionals = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            positionals.extend(it.by_ref().cloned());
        } else if a.starts_with("--") {
            if !flag(a, &mut it)? {
                return Err(format!("unknown option {a:?}"));
            }
        } else {
            positionals.push(a.clone());
        }
    }
    if positionals.len() > max {
        return Err(format!("unexpected argument {:?}", positionals[max]));
    }
    Ok(positionals)
}

fn cmd_query(args: &[String]) -> ExitCode {
    let (mut paths, rest) = match take_paths(args) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let mut kinds: Vec<Kind> = Vec::new();
    let mut repo: Option<String> = None;
    let mut limit: usize = 50;
    let parsed = split_rest(
        &rest,
        |a, it| {
            match a {
                "--kind" => {
                    let v = it.next().ok_or("--kind needs a value")?;
                    kinds.push(Kind::from_str(v).map_err(|e| e.to_string())?);
                }
                "--repo" => {
                    repo = Some(it.next().ok_or("--repo needs a value")?.clone());
                }
                "--limit" => {
                    limit = it
                        .next()
                        .and_then(|v| v.parse::<usize>().ok())
                        .ok_or("--limit needs a number")?;
                }
                _ => return Ok(false),
            }
            Ok(true)
        },
        2,
    );
    let positionals = match parsed {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let Some(text) = positionals.first().cloned() else {
        return fail("query needs <text>");
    };
    if paths.data_root.is_none() {
        paths.data_root = positionals.get(1).map(PathBuf::from);
    }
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
    let parsed = split_rest(
        &rest,
        |a, _| {
            full |= a == "--full";
            Ok(a == "--full")
        },
        1,
    );
    match parsed {
        Ok(p) => {
            if paths.data_root.is_none() {
                paths.data_root = p.first().map(PathBuf::from);
            }
        }
        Err(e) => return fail(&e),
    }
    let (repos, recipe_roots) = match paths.topology() {
        Some(t) => match topology_roots(&t) {
            Ok(v) => v,
            Err(e) => return fail(&e),
        },
        None => {
            let (Some(repo_root), Some(recipes_root)) = (paths.repo_root(), paths.recipes_root())
            else {
                return fail("no paths: pass <data-root> or --db/--repo-root/--recipes-root");
            };
            match repo_dirs(&repo_root) {
                Ok(r) => (r, vec![recipes_root]),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), vec![recipes_root]),
                Err(e) => return fail(&format!("read {}: {e}", repo_root.display())),
            }
        }
    };
    let Some(db_path) = paths.db() else {
        return fail("no index path: pass <data-root> or --db");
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
    let mut pub_stats = SweepStats::default();
    for (name, path) in &repos {
        let r = if full {
            repo_search::reconcile_forced(&db, name, path)
        } else {
            repo_search::reconcile(&db, name, path)
        };
        match r {
            Ok(s) => add(&mut pub_stats, s),
            Err(e) => return fail(&e.to_string()),
        }
    }
    let mut rec_stats = SweepStats::default();
    for root in &recipe_roots {
        let r = if full {
            repo_search::sweep_recipes_forced(&db, root)
        } else {
            repo_search::sweep_recipes(&db, root)
        };
        match r {
            Ok(s) => add(&mut rec_stats, s),
            Err(e) => return fail(&e.to_string()),
        }
    }
    for (label, s) in [("published:", pub_stats), ("recipes:  ", rec_stats)] {
        println!(
            "{label} {} indexed, {} skipped, {} pruned, {} malformed",
            s.indexed, s.skipped, s.pruned, s.malformed
        );
    }
    let touched: u64 = [pub_stats, rec_stats]
        .iter()
        .map(|s| s.indexed + s.skipped + s.malformed)
        .sum();
    if touched == 0 {
        eprintln!(
            "repo-search: no sources in {} repos and {} recipe trees",
            repos.len(),
            recipe_roots.len()
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn add(total: &mut SweepStats, s: SweepStats) {
    total.indexed += s.indexed;
    total.skipped += s.skipped;
    total.pruned += s.pruned;
    total.malformed += s.malformed;
}

/// The dispatcher's (name, root) pairs and recipe trees, read from its
/// topology.toml so the CLI labels every repo exactly as the dispatcher does.
type Roots = (Vec<(String, PathBuf)>, Vec<PathBuf>);

fn topology_roots(path: &Path) -> Result<Roots, String> {
    #[derive(Deserialize)]
    struct Topology {
        #[serde(default)]
        stage_repos: Vec<StageRepo>,
        #[serde(default)]
        registries: Vec<Registry>,
    }
    #[derive(Deserialize)]
    struct StageRepo {
        name: String,
        root: PathBuf,
    }
    #[derive(Deserialize)]
    struct Registry {
        local_path: PathBuf,
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let t: Topology = toml::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok((
        t.stage_repos.into_iter().map(|s| (s.name, s.root)).collect(),
        t.registries
            .into_iter()
            .map(|r| r.local_path.recipes_dir())
            .collect(),
    ))
}

fn cmd_stats(args: &[String]) -> ExitCode {
    let (mut paths, rest) = match take_paths(args) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    match split_rest(&rest, |_, _| Ok(false), 1) {
        Ok(p) => {
            if paths.data_root.is_none() {
                paths.data_root = p.first().map(PathBuf::from);
            }
        }
        Err(e) => return fail(&e),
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

/// Every repo directory under `root`, as `(name, path)`: `<root>/<name>`, or
/// `<root>/<stream>/<name>` named `<stream>-<name>` as the dispatcher's
/// topology names streamed repos. A directory is a repo if it carries
/// `metadata/` or `pkgs/` (a federated mirror has no metadata); `scratch/` is
/// unsigned and in-flight, and skipped at both depths.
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
            .map(|(child, c)| (format!("{name}-{child}"), c))
            .collect();
        if nested.is_empty() {
            // Not the canonical layout (a bare or hand-assembled tree): walk it
            // anyway, as a repo of its own name.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_options_take_their_value_and_leave_the_rest() {
        let args: Vec<String> =
            ["--db", "i.db", "q", "--topology", "t.toml", "--", "--db", "x"].map(String::from).into();
        let (paths, rest) = take_paths(&args).unwrap();
        assert_eq!(paths.db, Some(PathBuf::from("i.db")));
        assert_eq!(paths.topology, Some(PathBuf::from("t.toml")));
        assert_eq!(rest, ["q", "--", "--db", "x"]);
        assert!(take_paths(&["--repo-root".to_string()]).err().unwrap().contains("needs a value"));
    }
}
