//! Local repo-search read endpoint.
//!
//! `GET /local/search?q=&kind=&repo=&limit=` -- opens the repo-search FTS5
//! index at `<data-dir>/state/search.sqlite` read-only and projects hits
//! grouped by kind for the SPA's faceted search view. The dispatcher is the
//! index's single writer; this is a pure reader and uses the repo-search
//! public API (`open_read_only` + `search` + `stats`) rather than touching
//! the schema. See `docs/components/repo-search.md`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use repo_search::{Hit, Kind, Query};
use serde::Serialize;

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
    /// Uncapped total hits of this kind for the query.
    pub count: u64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct KindGroup {
    /// Wire kind (`file`, `provides`, ...), matched against the `kind` facet.
    pub kind: String,
    /// Human label for the facet tab.
    pub label: String,
    pub hits: Vec<HitView>,
}

#[derive(Debug, Serialize, PartialEq)]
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
    /// `kind=` was not one of the seven document kinds.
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

    // Facet totals: one GROUP BY over the whole match set, uncapped, always
    // for every kind (the scoped `kind` filter is deliberately not passed).
    let facet_q = Query {
        text: match_text.clone(),
        kinds: Vec::new(),
        repo: repo.map(str::to_string),
        limit,
        offset: 0,
    };
    let facet_counts = match repo_search::count_by_kind(&conn, &facet_q) {
        Ok(c) => c,
        Err(repo_search::Error::EmptyQuery) => return Err(SearchError::EmptyQuery),
        Err(e) => return Err(SearchError::Backend(e.to_string())),
    };
    let facets: Vec<FacetCount> = KINDS
        .iter()
        .filter_map(|(k, key, label)| {
            facet_counts.iter().find(|(fk, _)| fk == k).map(|(_, n)| FacetCount {
                kind: key.to_string(),
                label: label.to_string(),
                count: *n,
            })
        })
        .collect();

    let (groups, total) = match scoped_kind {
        None => {
            // Summary: a short, per-facet relevance preview of every non-empty
            // kind (one scoped LIMIT PREVIEW_PER_KIND query each, so no single
            // facet buries the others). The uncapped totals live in `facets`;
            // the UI links each group to its paged page for the full set.
            let mut groups = Vec::new();
            for f in &facets {
                let k = Kind::from_str(&f.kind).map_err(|_| SearchError::BadKind(f.kind.clone()))?;
                let q = Query {
                    text: match_text.clone(),
                    kinds: vec![k],
                    repo: repo.map(str::to_string),
                    limit: PREVIEW_PER_KIND,
                    offset: 0,
                };
                let hits = match repo_search::search(&conn, &q) {
                    Ok(h) => h,
                    Err(repo_search::Error::EmptyQuery) => return Err(SearchError::EmptyQuery),
                    Err(e) => return Err(SearchError::Backend(e.to_string())),
                };
                let group_hits: Vec<HitView> = hits.iter().map(to_hit_view).collect();
                if !group_hits.is_empty() {
                    groups.push(KindGroup {
                        kind: f.kind.clone(),
                        label: f.label.clone(),
                        hits: group_hits,
                    });
                }
            }
            (groups, facets.iter().map(|f| f.count as usize).sum())
        }
        Some(k) => {
            let q = Query {
                text: match_text.clone(),
                kinds: vec![k],
                repo: repo.map(str::to_string),
                limit,
                offset,
            };
            let hits = match repo_search::search(&conn, &q) {
                Ok(h) => h,
                Err(repo_search::Error::EmptyQuery) => return Err(SearchError::EmptyQuery),
                Err(e) => return Err(SearchError::Backend(e.to_string())),
            };
            let (key, label) = KINDS
                .iter()
                .find(|(kk, _, _)| kk == &k)
                .map(|(_, key, label)| (*key, *label))
                .unwrap_or((k.as_str(), k.as_str()));
            let total = facets.iter().find(|f| f.kind == key).map_or(0, |f| f.count as usize);
            let group_hits: Vec<HitView> = hits.iter().map(to_hit_view).collect();
            let groups = if group_hits.is_empty() {
                Vec::new()
            } else {
                vec![KindGroup {
                    kind: key.to_string(),
                    label: label.to_string(),
                    hits: group_hits,
                }]
            };
            (groups, total)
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
pub fn timing_log_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("search-timings.log")
}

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
    let q = query.replace(['\n', '\r'], " ");
    let line = format!(
        "{ts} elapsed_us={} hits={hits} sources={sources} kind={} repo={} q={q}\n",
        elapsed.as_micros(),
        kind.unwrap_or("*"),
        repo.unwrap_or("*"),
    );
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(timing_log_path(db_path))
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aa94b0819ec774ecf2d2e05b9760aa5b55e506c97e2a4933aac793204f337721";

    /// Build a search.sqlite under `state/` of a fresh tempdir, indexing one
    /// package (file + provides) and one recipe (source url). Returns the
    /// tempdir (kept alive) and the index path.
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let stage_root = dir.path().join("repo/stage0");
        let pkg_dir = stage_root.join("pkgs/zlib/main/1.3/1/x86_64");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("pkg-meta"),
            format!(
                "[package]\nname = \"zlib\"\nsubpkg = \"main\"\nversion = \"1.3\"\n\
                 release = 1\narch = \"x86_64\"\n\n\
                 [payload]\nsha256 = \"{SHA}\"\nsize = 1\nalgorithm = \"tar.zst\"\n\n\
                 [deps.requires]\n\n[deps.provides]\n[deps.provides.soname]\n\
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
        // package + file + provides + recipe source url all carry "zlib".
        assert!(facet(&v, "package").is_some());
        assert!(facet(&v, "file").is_some());
        assert!(facet(&v, "source_url").is_some());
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
    fn missing_index_is_a_backend_error() {
        assert!(matches!(
            load_search_view(Path::new("/no/such/search.sqlite"), "zlib", None, None, None, None),
            Err(SearchError::Backend(_))
        ));
    }
}
