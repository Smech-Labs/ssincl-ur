//! Local repo-search read endpoint.
//!
//! `GET /local/search?q=&kind=&repo=&limit=` -- opens the repo-search FTS5
//! index at `<data-dir>/state/search.sqlite` read-only and projects hits
//! grouped by kind for the SPA's faceted search view. The dispatcher is the
//! index's single writer; this is a pure reader and uses the repo-search
//! public API (`open_read_only` + `search` + `stats`) rather than touching
//! the schema. See `docs/components/repo-search.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use repo_search::{Hit, Kind, Query};
use serde::{Deserialize, Serialize};

/// Read-side handle threaded into the server. `db_path` is the absolute path
/// to `<data-dir>/state/search.sqlite`. `None` when dispatch-web was launched
/// without a data-dir, or the index does not exist yet (the dispatcher
/// creates it on startup).
#[derive(Clone, Default)]
pub struct LocalSearch {
    pub db_path: Option<Arc<PathBuf>>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SearchView {
    pub query: String,
    /// True per-facet totals over the whole match set (uncapped), in display
    /// order. Drives the all-kinds summary and a kind-scoped page's "of N".
    pub facets: Vec<FacetCount>,
    /// Materialized hits. Empty for an all-kinds query (summary-only): the
    /// user picks a facet to see rows. One group for a kind-scoped query, the
    /// current `offset..offset+limit` page.
    pub groups: Vec<KindGroup>,
    /// Total hits in scope: sum of `facets` for all-kinds, the one facet's
    /// count for a kind-scoped query.
    pub total: usize,
    /// The page window echoed back so the client can render pager controls.
    pub offset: usize,
    pub limit: usize,
    /// Indexed sources (packages + recipes) for the header freshness
    /// indicator. A cheap count from `indexed_sources` -- deliberately not a
    /// `documents` row count, which is O(rows) on FTS5 and too slow per
    /// request.
    pub index_sources: u64,
    /// Unix seconds of the most recent index write, `None` on an empty index.
    pub index_newest_at: Option<i64>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct FacetCount {
    /// Wire kind (`file`, `provides`, ...), the `kind=` link target.
    pub kind: String,
    /// Human label for the facet.
    pub label: String,
    /// Rows this facet lists: documents folded per N-V-R, owner-name-only
    /// matches dropped.
    pub count: u64,
    /// The kind matched more than `FOLD_CAP` documents, so `count` is a floor.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub capped: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct KindGroup {
    /// Wire kind (`file`, `provides`, ...), matched against the `kind` facet.
    pub kind: String,
    /// Human label for the facet tab.
    pub label: String,
    pub hits: Vec<HitView>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HitView {
    pub package: String,
    pub version: String,
    pub release: String,
    pub repo: String,
    pub arch: String,
    pub namespace: Option<String>,
    /// The matched atom: path / cap-name / url / flag / patch text.
    pub text: String,
    /// Back-link: the pkg-meta or recipe.toml path the document came from.
    pub source_key: String,
    /// Package facet only: every subpackage folded into this N-V-R row.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subpkgs: Vec<String>,
    /// Package facet only: this N-V-R is in its repo's current targets.json.
    pub pinned: bool,
}

/// Kind display order + (wire key, human label) for the faceted UI.
// Intent-tiered: identity facets (what is named X) lead, then capability
// reverse-lookups and files, then metadata. A bare-token query wants the
// recipe/package named X first; empty sections are dropped, so a path query
// still surfaces Files as its first non-empty section.
const KINDS: &[(Kind, &str, &str)] = &[
    (Kind::RecipeName, "recipe_name", "Recipe names"),
    (Kind::Package, "package", "Packages"),
    (Kind::Provides, "provides", "Provides"),
    (Kind::Requires, "requires", "Requires"),
    (Kind::File, "file", "Files"),
    (Kind::SourceUrl, "source_url", "Source URLs"),
    (Kind::RecipeFlag, "recipe_flag", "Recipe flags"),
    (Kind::Patch, "patch", "Patches"),
];

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;
/// Hits shown per facet in the all-kinds summary before the "see all" link --
/// enough to surface the most-relevant of each type at a glance without one
/// large facet burying the rest.
const PREVIEW_PER_KIND: usize = 5;
/// Ceiling on raw documents folded per kind per query. A bare-prefix query
/// can match millions of file rows; past this the best-ranked slice is folded
/// and the facet is flagged `capped` rather than the request going slow.
const FOLD_CAP: usize = 20_000;

/// The interactive box is search-as-you-type: a bare term should partial-match
/// (`harfb` -> `harfbuzz`), so unless the user already typed a trailing `*` we
/// append one, turning the final token into a repo-search prefix query. The
/// user's original text is still echoed back verbatim in `SearchView.query`.
fn prefix_match_text(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.ends_with('*') {
        return trimmed.to_string();
    }
    format!("{trimmed}*")
}

/// Outcome of a failed search, mapped to an HTTP status by the handler.
#[derive(Debug)]
pub enum SearchError {
    /// The query tokenized to nothing (whitespace / punctuation only).
    EmptyQuery,
    /// `kind=` was not one of the eight document kinds.
    BadKind(String),
    /// Open / query / stats failure against the index.
    Backend(String),
}

/// Open the index read-only and project a faceted view.
///
/// `kind == None` is the all-kinds summary: `facets` carries the true per-kind
/// totals and `groups` is empty (the user drills into a facet to see rows).
/// `kind == Some` is a scoped page: `groups` holds the one facet's
/// `offset..offset+limit` window and `facets` still carries every kind's total
/// so the UI can render the sibling counts and this page's "of N".
///
/// `limit`/`offset` page the scoped view (clamped to `MAX_LIMIT`); they are
/// inert for the summary, which never materializes hits.
pub fn load_search_view(
    db_path: &Path,
    query: &str,
    kind: Option<&str>,
    repo: Option<&str>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> Result<SearchView, SearchError> {
    let scoped_kind = match kind {
        Some(k) => Some(Kind::from_str(k).map_err(|_| SearchError::BadKind(k.to_string()))?),
        None => None,
    };
    let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let offset = offset.unwrap_or(0);
    let match_text = prefix_match_text(query);

    let conn = repo_search::open_read_only(db_path)
        .map_err(|e| SearchError::Backend(format!("open {}: {e}", db_path.display())))?;

    // Raw per-kind document counts, which tell us which kinds to fetch and
    // whether the fetch below hit its cap.
    let facet_q = Query {
        text: match_text.clone(),
        kinds: Vec::new(),
        repo: repo.map(str::to_string),
        limit,
        offset: 0,
    };
    let raw_counts = match repo_search::count_by_kind(&conn, &facet_q) {
        Ok(c) => c,
        Err(repo_search::Error::EmptyQuery) => return Err(SearchError::EmptyQuery),
        Err(e) => return Err(SearchError::Backend(e.to_string())),
    };

    // A published document exists once per subpackage per arch, so every
    // kind is folded to what the page lists before it is counted or paged.
    let mut pins = PinCache::default();
    let mut facets: Vec<FacetCount> = Vec::new();
    let mut folded: Vec<(Kind, Vec<HitView>)> = Vec::new();
    for (k, key, label) in KINDS {
        let Some(raw) = raw_counts.iter().find(|(rk, _)| rk == k).map(|(_, n)| *n) else {
            continue;
        };
        let q = Query {
            text: match_text.clone(),
            kinds: vec![*k],
            repo: repo.map(str::to_string),
            limit: FOLD_CAP,
            offset: 0,
        };
        let hits = match repo_search::search(&conn, &q) {
            Ok(h) => h,
            Err(repo_search::Error::EmptyQuery) => return Err(SearchError::EmptyQuery),
            Err(e) => return Err(SearchError::Backend(e.to_string())),
        };
        let rows = fold_hits(*k, &hits, &match_text, query, &mut pins);
        if rows.is_empty() {
            continue;
        }
        facets.push(FacetCount {
            kind: key.to_string(),
            label: label.to_string(),
            count: rows.len() as u64,
            capped: capped(raw),
        });
        folded.push((*k, rows));
    }

    let (groups, total) = match scoped_kind {
        None => {
            // Summary: a short preview of every non-empty kind so no single
            // facet buries the others; the UI links each to its paged page.
            let groups = folded
                .iter()
                .zip(&facets)
                .map(|((_, rows), f)| KindGroup {
                    kind: f.kind.clone(),
                    label: f.label.clone(),
                    hits: rows.iter().take(PREVIEW_PER_KIND).cloned().collect(),
                })
                .collect();
            (groups, facets.iter().map(|f| f.count as usize).sum())
        }
        Some(k) => {
            let (key, label) = KINDS
                .iter()
                .find(|(kk, _, _)| kk == &k)
                .map(|(_, key, label)| (*key, *label))
                .unwrap_or((k.as_str(), k.as_str()));
            let rows = folded.iter().find(|(fk, _)| *fk == k).map(|(_, r)| r.as_slice()).unwrap_or(&[]);
            let group_hits: Vec<HitView> = rows.iter().skip(offset).take(limit).cloned().collect();
            let groups = if group_hits.is_empty() {
                Vec::new()
            } else {
                vec![KindGroup {
                    kind: key.to_string(),
                    label: label.to_string(),
                    hits: group_hits,
                }]
            };
            (groups, rows.len())
        }
    };

    // Freshness for the header only -- the cheap indexed_sources read, NOT
    // stats() (which scans the documents FTS table ~9x and made a search take
    // seconds on a large corpus).
    let (index_sources, index_newest_at) =
        repo_search::index_freshness(&conn).map_err(|e| SearchError::Backend(e.to_string()))?;

    Ok(SearchView {
        query: query.to_string(),
        facets,
        groups,
        total,
        offset,
        limit,
        index_sources,
        index_newest_at,
    })
}

/// The per-search timing log, beside the index at
/// `<data-dir>/state/search-timings.log`.
fn capped(raw: u64) -> bool {
    raw as usize > FOLD_CAP
}

pub fn timing_log_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("search-timings.log")
}

/// The query is caller-supplied and unauthenticated, so both it and the log
/// are bounded: a request loop cannot fill the state volume.
const TIMING_QUERY_MAX_CHARS: usize = 200;
const TIMING_LOG_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Append one space-separated timing record for a served search. Best-effort:
/// any I/O failure is swallowed, exactly like `deploy_env::perf_log` -- a
/// timing-log hiccup must never affect the response. Newlines in the query are
/// flattened so a record stays one line.
pub fn append_timing(
    db_path: &Path,
    query: &str,
    kind: Option<&str>,
    repo: Option<&str>,
    hits: usize,
    sources: u64,
    elapsed: Duration,
) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let q: String = query
        .chars()
        .take(TIMING_QUERY_MAX_CHARS)
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let line = format!(
        "{ts} elapsed_us={} hits={hits} sources={sources} kind={} repo={} q={q}\n",
        elapsed.as_micros(),
        kind.unwrap_or("*"),
        repo.unwrap_or("*"),
    );
    append_bounded(&timing_log_path(db_path), &line, TIMING_LOG_MAX_BYTES);
}

fn append_bounded(path: &Path, line: &str, cap: u64) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() >= cap) {
        return;
    }
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(line.as_bytes()));
}

fn to_hit_view(h: &Hit) -> HitView {
    HitView {
        package: h.package.clone(),
        version: h.version.clone(),
        release: h.release.clone(),
        repo: h.repo.clone(),
        arch: h.arch.clone(),
        namespace: h.namespace.clone(),
        text: h.text.clone(),
        source_key: h.source_key.clone(),
        subpkgs: Vec::new(),
        pinned: false,
    }
}

/// Fold documents to one row per (repo, name, version, release, atom),
/// listing the subpackages it covers. Order: a package named exactly the
/// query first, then by name; within a package the pinned N-V-R leads and
/// the rest follow newest first.
///
/// `package` is a searchable column, so an atom kind also matches every
/// document its owner carries -- accountsservice's own requires under a
/// "requires accountsservice" query. Those rows are dropped: an atom facet
/// answers what matches the atom.
fn fold_hits(
    kind: Kind,
    hits: &[Hit],
    match_text: &str,
    query: &str,
    pins: &mut PinCache,
) -> Vec<HitView> {
    let atom = !matches!(kind, Kind::Package | Kind::RecipeName);
    type Row = (String, String, String, String, String, Option<String>, String);
    let mut rows: BTreeMap<Row, (HitView, BTreeSet<String>)> = BTreeMap::new();
    for h in hits {
        if atom && !atom_matches(match_text, &h.text) {
            continue;
        }
        let target = pkgs_target_of(&h.source_key);
        // A recipe document has no N-V-R tree to fold; keep it per source.
        let owner = if target.is_some() { String::new() } else { h.source_key.clone() };
        let key = (
            h.repo.clone(),
            h.package.clone(),
            h.version.clone(),
            h.release.clone(),
            owner,
            h.namespace.clone(),
            if atom { h.text.clone() } else { String::new() },
        );
        let entry = rows.entry(key).or_insert_with(|| {
            let mut v = to_hit_view(h);
            v.pinned = pins.is_pinned(&h.source_key);
            (v, BTreeSet::new())
        });
        if let Some(t) = target {
            entry.1.insert(t.subpkg);
        }
    }
    let exact = query.trim().trim_end_matches('*').to_lowercase();
    let mut out: Vec<HitView> = rows
        .into_values()
        .map(|(mut v, subs)| {
            v.subpkgs = subs.into_iter().collect();
            v
        })
        .collect();
    out.sort_by(|a, b| {
        (a.package.to_lowercase() != exact)
            .cmp(&(b.package.to_lowercase() != exact))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| b.pinned.cmp(&a.pinned))
            .then_with(|| {
                pkg_resolve::cmp_nvr(
                    &b.version,
                    pkg_resolve::parse_release(&b.release),
                    &a.version,
                    pkg_resolve::parse_release(&a.release),
                )
            })
            .then_with(|| a.repo.cmp(&b.repo))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.text.cmp(&b.text))
    });
    out
}

/// Whether the atom text alone satisfies the query, tokenized the way the
/// index does (every non-alphanumeric is a separator, case folded), with a
/// trailing `*` making the last token a prefix.
fn atom_matches(match_text: &str, text: &str) -> bool {
    let prefix = match_text.trim_end().ends_with('*');
    let split = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let want = split(match_text);
    let have = split(text);
    want.iter().enumerate().all(|(i, w)| {
        if prefix && i == want.len() - 1 {
            have.iter().any(|t| t.starts_with(w.as_str()))
        } else {
            have.iter().any(|t| t == w)
        }
    })
}

/// Split a published pkg-meta source key into its stage root and the
/// `pkgs/...` target key under it.
fn split_source_key(source_key: &str) -> Option<(&str, &str)> {
    let i = source_key.rfind("/pkgs/")?;
    Some((&source_key[..i], &source_key[i + 1..]))
}

fn pkgs_target_of(source_key: &str) -> Option<repo_layout::PkgsTarget> {
    repo_layout::parse_pkgs_target_key(split_source_key(source_key)?.1)
}

#[derive(Deserialize)]
struct PinTargets {
    signed: PinSigned,
}

#[derive(Deserialize)]
struct PinSigned {
    #[serde(default)]
    targets: HashMap<String, serde::de::IgnoredAny>,
}

/// Per-request cache of each stage root's pinned (name, version, release)
/// set, read from `<root>/metadata/targets.json` -- which carries only the
/// current pinned targets; history lives in archive.json. An unreadable
/// targets.json pins nothing.
#[derive(Default)]
struct PinCache {
    roots: HashMap<String, HashSet<(String, String, String)>>,
}

impl PinCache {
    fn is_pinned(&mut self, source_key: &str) -> bool {
        let Some((root, key)) = split_source_key(source_key) else {
            return false;
        };
        let Some(t) = repo_layout::parse_pkgs_target_key(key) else {
            return false;
        };
        let set = self
            .roots
            .entry(root.to_string())
            .or_insert_with(|| read_pins(Path::new(root)));
        set.contains(&(t.name, t.version, t.release))
    }
}

fn read_pins(root: &Path) -> HashSet<(String, String, String)> {
    let Ok(bytes) = std::fs::read(root.join("metadata/targets.json")) else {
        return HashSet::new();
    };
    let Ok(file) = serde_json::from_slice::<PinTargets>(&bytes) else {
        return HashSet::new();
    };
    file.signed
        .targets
        .keys()
        .filter_map(|k| repo_layout::parse_pkgs_target_key(k))
        .map(|t| (t.name, t.version, t.release))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aa94b0819ec774ecf2d2e05b9760aa5b55e506c97e2a4933aac793204f337721";

    /// Build a search.sqlite under `state/` of a fresh tempdir, indexing one
    /// package (file + provides) and one recipe (source url). Returns the
    /// tempdir (kept alive) and the index path.
    fn write_pkg_meta(stage_root: &Path, name: &str, sub: &str, version: &str, release: u32) {
        write_pkg_meta_requiring(stage_root, name, sub, version, release, "");
    }

    fn write_pkg_meta_requiring(
        stage_root: &Path,
        name: &str,
        sub: &str,
        version: &str,
        release: u32,
        requires: &str,
    ) {
        let pkg_dir = stage_root.join(format!("pkgs/{name}/{sub}/{version}/{release}/x86_64"));
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("pkg-meta"),
            format!(
                "[package]\nname = \"{name}\"\nsubpkg = \"{sub}\"\nversion = \"{version}\"\n\
                 release = {release}\narch = \"x86_64\"\n\n\
                 [payload]\nsha256 = \"{SHA}\"\nsize = 1\nalgorithm = \"tar.zst\"\n\n\
                 [deps.requires]\n{requires}\n[deps.provides]\n[deps.provides.soname]\n\
                 \"libz.so.1\" = {{}}\n\n[deps.conflicts]\n\n\
                 [multi-installable]\nenabled = false\n\n\
                 [drops.sysusers]\n\n[drops.tmpfiles]\n\n[drops.preset]\n\n\
                 [license]\nspdx = \"Zlib\"\nfiles = []\n\n\
                 [[files]]\npath = \"/usr/lib64/libz.so.1\"\ntype = \"regular\"\n\
                 mode = \"0755\"\nsha256 = \"{SHA}\"\nsize = 1\n\n\
                 [signature]\nalgorithm = \"ed25519\"\n\
                 public_key = \"d1d5bd4756e54ca8be0238abe8c929af8e7577ca8438b369a474fe9235f761d9\"\n\
                 value = \"60ca1a37865f78b44a696c1b032abd5268024ef71e6bd64c66461c55ad408ecfc4e09c5d7f14a9f7f1a52ca469a1f0b60e533462d80c47426b521280adf9a508\"\n"
            ),
        )
        .unwrap();
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let stage_root = dir.path().join("repo/stage0");
        write_pkg_meta(&stage_root, "zlib", "main", "1.3", 1);
        let recipe_dir = dir.path().join("recipes/local/recipes/zlib");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            "[recipe]\nname = \"zlib\"\nversion = \"1.3\"\nrelease = 1\n\n\
             [[source]]\nurl = \"https://zlib.net/zlib-1.3.tar.gz\"\n",
        )
        .unwrap();

        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let db_path = state.join("search.sqlite");
        let db = repo_search::open_or_init(&db_path).unwrap();
        repo_search::reconcile(&db, "stage0", &stage_root).unwrap();
        repo_search::sweep_recipes(&db, &dir.path().join("recipes")).unwrap();
        (dir, db_path)
    }

    fn group<'a>(v: &'a SearchView, kind: &str) -> Option<&'a KindGroup> {
        v.groups.iter().find(|g| g.kind == kind)
    }

    fn facet<'a>(v: &'a SearchView, kind: &str) -> Option<&'a FacetCount> {
        v.facets.iter().find(|f| f.kind == kind)
    }

    #[test]
    fn all_kinds_summary_previews_every_nonempty_facet() {
        let (_d, db) = fixture();
        let v = load_search_view(&db, "zlib", None, None, None, None).unwrap();
        assert!(facet(&v, "package").is_some());
        assert!(facet(&v, "source_url").is_some());
        // /usr/lib64/libz.so.1 carries no "zlib" token; the index matches it
        // only through its owner's name, which an atom facet drops.
        assert!(facet(&v, "file").is_none());
        // every non-empty facet gets a preview group, capped per kind.
        assert_eq!(v.groups.len(), v.facets.len());
        for g in &v.groups {
            assert!(!g.hits.is_empty());
            assert!(g.hits.len() <= PREVIEW_PER_KIND);
            // preview never exceeds the facet's true total.
            assert!(g.hits.len() <= facet(&v, &g.kind).unwrap().count as usize);
        }
        // total is the sum of the facet counts, not the previewed rows.
        assert_eq!(v.total, v.facets.iter().map(|f| f.count as usize).sum::<usize>());
        assert!(v.total > 0);
        assert!(v.index_sources > 0);
        assert!(v.index_newest_at.is_some());
        // groups + facets follow the declared display order.
        let order: Vec<&str> = v.facets.iter().map(|f| f.kind.as_str()).collect();
        assert!(order.windows(2).all(|w| kind_rank(w[0]) < kind_rank(w[1])));
        let gorder: Vec<&str> = v.groups.iter().map(|g| g.kind.as_str()).collect();
        assert!(gorder.windows(2).all(|w| kind_rank(w[0]) < kind_rank(w[1])));
    }

    fn kind_rank(k: &str) -> usize {
        KINDS.iter().position(|(_, key, _)| *key == k).unwrap()
    }

    #[test]
    fn bare_term_partial_matches_by_prefix() {
        let (_d, db) = fixture();
        // "zli" is not a whole token, but search-as-you-type prefixes it, so
        // the package "zlib" surfaces without the user typing a trailing '*'.
        let v = load_search_view(&db, "zli", None, None, None, None).unwrap();
        assert!(facet(&v, "package").is_some());
        assert_eq!(group(&v, "package").unwrap().hits[0].package, "zlib");
        // the echoed query stays exactly what the user typed.
        assert_eq!(v.query, "zli");
    }

    #[test]
    fn prefix_match_text_appends_star_once() {
        assert_eq!(prefix_match_text("zli"), "zli*");
        assert_eq!(prefix_match_text("  zli  "), "zli*");
        assert_eq!(prefix_match_text("zli*"), "zli*");
        assert_eq!(prefix_match_text(""), "");
        assert_eq!(prefix_match_text("   "), "");
    }

    #[test]
    fn kind_scoped_materializes_one_facet_and_keeps_all_totals() {
        let (_d, db) = fixture();
        let v = load_search_view(&db, "libz.so.1", Some("provides"), None, None, None).unwrap();
        assert_eq!(v.groups.len(), 1);
        let g = group(&v, "provides").unwrap();
        assert_eq!(g.hits[0].package, "zlib");
        assert_eq!(g.hits[0].namespace.as_deref(), Some("soname"));
        // scoped total is this facet's uncapped count, not the cross-facet sum.
        assert_eq!(v.total, facet(&v, "provides").unwrap().count as usize);
        // sibling facet totals still come back so the summary chips render.
        assert!(facet(&v, "file").is_some());
    }

    #[test]
    fn offset_past_the_end_yields_no_rows_but_keeps_the_total() {
        let (_d, db) = fixture();
        let v = load_search_view(&db, "libz.so.1", Some("provides"), None, Some(1), Some(50)).unwrap();
        assert!(v.groups.is_empty());
        assert!(v.total > 0);
        assert_eq!(v.offset, 50);
    }

    #[test]
    fn repo_filter_scopes_results() {
        let (_d, db) = fixture();
        let hit = load_search_view(&db, "libz.so.1", None, Some("stage0"), None, None).unwrap();
        assert!(hit.total > 0);
        let miss = load_search_view(&db, "libz.so.1", None, Some("nonsuch"), None, None).unwrap();
        assert_eq!(miss.total, 0);
        assert!(miss.facets.is_empty());
        assert!(miss.groups.is_empty());
    }

    #[test]
    fn empty_query_and_bad_kind_error() {
        let (_d, db) = fixture();
        assert!(matches!(
            load_search_view(&db, "   ", None, None, None, None),
            Err(SearchError::EmptyQuery)
        ));
        assert!(matches!(
            load_search_view(&db, "zlib", Some("bogus"), None, None, None),
            Err(SearchError::BadKind(_))
        ));
    }

    #[test]
    fn timing_log_appends_one_line_per_call() {
        let (_d, db) = fixture();
        append_timing(&db, "libz.so.1", Some("provides"), None, 3, 42, Duration::from_micros(1234));
        let log = timing_log_path(&db);
        assert_eq!(log.file_name().unwrap(), "search-timings.log");
        let body = std::fs::read_to_string(&log).unwrap();
        assert!(body.contains("elapsed_us=1234"), "{body}");
        assert!(body.contains("hits=3 sources=42"), "{body}");
        assert!(body.contains("kind=provides repo=*"), "{body}");
        assert!(body.trim_end().ends_with("q=libz.so.1"));
        assert!(body.ends_with('\n'));
        // a newline in the query is flattened to keep one record per line.
        append_timing(&db, "a\nb", None, None, 0, 42, Duration::from_micros(5));
        let body = std::fs::read_to_string(&log).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(body.contains("q=a b"));
    }

    #[test]
    fn timing_log_truncates_a_long_query() {
        let (_d, db) = fixture();
        append_timing(&db, &"x".repeat(10_000), None, None, 0, 0, Duration::from_micros(1));
        let body = std::fs::read_to_string(timing_log_path(&db)).unwrap();
        let q = body.trim_end().rsplit_once("q=").unwrap().1;
        assert_eq!(q.len(), TIMING_QUERY_MAX_CHARS);
    }

    #[test]
    fn timing_log_stops_growing_at_its_cap() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("search-timings.log");
        for _ in 0..10 {
            append_bounded(&log, "0123456789\n", 25);
        }
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 33);
    }

    #[test]
    fn the_timing_log_cap_is_sixteen_mebibytes() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("search.sqlite");
        let log = timing_log_path(&db);
        let f = std::fs::File::create(&log).unwrap();
        f.set_len(2 << 20).unwrap();
        append_timing(&db, "q", None, None, 0, 0, Duration::from_micros(1));
        assert!(std::fs::metadata(&log).unwrap().len() > 2 << 20);
        f.set_len(16 << 20).unwrap();
        append_timing(&db, "q", None, None, 0, 0, Duration::from_micros(1));
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 16 << 20);
    }

    #[test]
    fn a_kind_is_capped_only_past_the_fold_cap() {
        assert!(!capped(FOLD_CAP as u64 - 1));
        assert!(!capped(FOLD_CAP as u64));
        assert!(capped(FOLD_CAP as u64 + 1));
    }

    #[test]
    fn missing_index_is_a_backend_error() {
        assert!(matches!(
            load_search_view(Path::new("/no/such/search.sqlite"), "zlib", None, None, None, None),
            Err(SearchError::Backend(_))
        ));
    }

    #[test]
    fn package_facet_folds_subpackages_and_leads_with_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let stage_root = dir.path().join("repo/stage0");
        for (v, r) in [("1.2", 9), ("1.3", 1), ("1.3", 2)] {
            for sub in ["lib", "data", "lang/de"] {
                write_pkg_meta(&stage_root, "zlib", sub, v, r);
            }
        }
        write_pkg_meta(&stage_root, "zlib-ng", "lib", "2.0", 1);
        std::fs::create_dir_all(stage_root.join("metadata")).unwrap();
        std::fs::write(
            stage_root.join("metadata/targets.json"),
            r#"{"signed":{"targets":{"pkgs/zlib/lib/1.3/1/x86_64/pkg-meta":{}}}}"#,
        )
        .unwrap();
        let db_path = dir.path().join("search.sqlite");
        let db = repo_search::open_or_init(&db_path).unwrap();
        repo_search::reconcile(&db, "stage0", &stage_root).unwrap();

        let v = load_search_view(&db_path, "zlib", Some("package"), None, None, None).unwrap();
        assert_eq!(facet(&v, "package").unwrap().count, 4);
        assert_eq!(v.total, 4);
        let rows: Vec<(&str, &str, &str, bool)> = group(&v, "package")
            .unwrap()
            .hits
            .iter()
            .map(|h| (h.package.as_str(), h.version.as_str(), h.release.as_str(), h.pinned))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("zlib", "1.3", "1", true),
                ("zlib", "1.3", "2", false),
                ("zlib", "1.2", "9", false),
                ("zlib-ng", "2.0", "1", false),
            ]
        );
        assert_eq!(group(&v, "package").unwrap().hits[0].subpkgs, vec!["data", "lang/de", "lib"]);

        let summary = load_search_view(&db_path, "zlib", None, None, None, None).unwrap();
        assert_eq!(group(&summary, "package").unwrap().hits[0].release, "1");
        let page = load_search_view(&db_path, "zlib", Some("package"), None, Some(2), Some(1)).unwrap();
        let hits = &group(&page, "package").unwrap().hits;
        assert_eq!((hits[0].release.as_str(), hits[1].version.as_str()), ("2", "1.2"));
    }

    #[test]
    fn requires_facet_folds_consumers_and_drops_the_owners_own_requires() {
        let dir = tempfile::tempdir().unwrap();
        let stage_root = dir.path().join("repo/stage0");
        let req = "[deps.requires.package]\n\"accountsservice/bin\" = \"\"\n";
        for r in [1, 2] {
            for sub in ["bin", "lang/de", "lang/fr"] {
                write_pkg_meta_requiring(&stage_root, "gnome-control-center", sub, "48.7", r, req);
            }
        }
        let own = "[deps.requires.soname]\n\"libc.so.6\" = {}\n";
        write_pkg_meta_requiring(&stage_root, "accountsservice", "bin", "23.13.9", 1, own);
        std::fs::create_dir_all(stage_root.join("metadata")).unwrap();
        std::fs::write(
            stage_root.join("metadata/targets.json"),
            r#"{"signed":{"targets":{"pkgs/gnome-control-center/bin/48.7/1/x86_64/pkg-meta":{}}}}"#,
        )
        .unwrap();
        let db_path = dir.path().join("search.sqlite");
        let db = repo_search::open_or_init(&db_path).unwrap();
        repo_search::reconcile(&db, "stage0", &stage_root).unwrap();

        let v = load_search_view(&db_path, "accountsservice", Some("requires"), None, None, None)
            .unwrap();
        assert_eq!(facet(&v, "requires").unwrap().count, 2);
        let hits = &group(&v, "requires").unwrap().hits;
        let rows: Vec<(&str, &str, bool, &str)> = hits
            .iter()
            .map(|h| (h.package.as_str(), h.release.as_str(), h.pinned, h.text.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("gnome-control-center", "1", true, "accountsservice/bin"),
                ("gnome-control-center", "2", false, "accountsservice/bin"),
            ]
        );
        assert_eq!(hits[0].subpkgs, vec!["bin", "lang/de", "lang/fr"]);
    }

    #[test]
    fn atom_matches_tokenizes_like_the_index() {
        assert!(atom_matches("accountsservice*", "accountsservice/bin"));
        assert!(atom_matches("libz.so.1", "/usr/lib64/libz.so.1"));
        assert!(atom_matches("acc*", "accountsservice/bin"));
        assert!(!atom_matches("acc", "accountsservice/bin"));
        assert!(!atom_matches("zlib*", "/usr/lib64/libz.so.1"));
        assert!(!atom_matches("accountsservice*", "libc.so.6"));
    }
}
