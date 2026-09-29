//! Schema open helpers, recipe-feeder edge cases, and writer error paths.

mod common;

use std::fs;

use common::{fixture, write_recipe};
use repo_search::{
    Kind, Query, count_by_kind, documents_from_recipe, index_target, open_in_memory, open_or_init,
    open_read_only, reconcile, search, sweep_recipes,
};

#[test]
fn open_or_init_creates_then_reopens_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state/search.sqlite");
    fs::create_dir_all(path.parent().unwrap()).unwrap();

    {
        let db = open_or_init(&path).unwrap();
        let v: i64 = db
            .query_row("SELECT max(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, repo_search::SCHEMA_VERSION);
    }
    // reopen: migrations are a no-op, table still there.
    let db = open_or_init(&path).unwrap();
    let n: i64 = db
        .query_row("SELECT count(*) FROM documents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn read_only_open_sees_writer_rows() {
    let dir = fixture();
    let path = dir.0.path().join("search.sqlite");
    {
        let db = open_or_init(&path).unwrap();
        reconcile(&db, "stage0", &dir.1).unwrap();
    }
    let ro = open_read_only(&path).unwrap();
    let mut q = Query::new("/usr/bin/foo");
    q.kinds = vec![Kind::File];
    assert_eq!(search(&ro, &q).unwrap().len(), 1);
    // a read-only handle cannot write.
    assert!(ro.execute("DELETE FROM documents", []).is_err());
}

#[test]
fn count_by_kind_totals_every_facet_ignoring_kind_and_limit() {
    let dir = fixture();
    let path = dir.0.path().join("search.sqlite");
    {
        let db = open_or_init(&path).unwrap();
        reconcile(&db, "stage0", &dir.1).unwrap();
    }
    let ro = open_read_only(&path).unwrap();
    // "libfoo.so.1" lands libfoo's file + provides and both requires rows
    // (bar requires libfoo.so.1 directly; libfoo's requires-libcrypt row also
    // matches since MATCH spans the package="libfoo"+version="1.0" columns).
    // The kind filter and limit are ignored: every facet is counted.
    let mut q = Query::new("libfoo.so.1");
    q.kinds = vec![Kind::File];
    q.limit = 1;
    let counts = count_by_kind(&ro, &q).unwrap();
    assert_eq!(counts, vec![(Kind::File, 1), (Kind::Provides, 1), (Kind::Requires, 2)]);
}

#[test]
fn count_by_kind_scopes_to_repo() {
    let dir = fixture();
    let path = dir.0.path().join("search.sqlite");
    {
        let db = open_or_init(&path).unwrap();
        reconcile(&db, "stage0", &dir.1).unwrap();
    }
    let ro = open_read_only(&path).unwrap();
    let mut q = Query::new("libcrypt.so.1");
    assert_eq!(count_by_kind(&ro, &q).unwrap(), vec![(Kind::Requires, 2)]);
    q.repo = Some("nonsuch".to_string());
    assert!(count_by_kind(&ro, &q).unwrap().is_empty());
}

#[test]
fn offset_pages_through_hits_without_overlap() {
    let dir = fixture();
    let path = dir.0.path().join("search.sqlite");
    {
        let db = open_or_init(&path).unwrap();
        reconcile(&db, "stage0", &dir.1).unwrap();
    }
    let ro = open_read_only(&path).unwrap();
    // libcrypt.so.1 is required by both libfoo and bar: two Requires hits.
    let mut q = Query::new("libcrypt.so.1");
    q.kinds = vec![Kind::Requires];
    q.limit = 1;
    q.offset = 0;
    let page0 = search(&ro, &q).unwrap();
    assert_eq!(page0.len(), 1);
    q.offset = 1;
    let page1 = search(&ro, &q).unwrap();
    assert_eq!(page1.len(), 1);
    assert_ne!(page0[0].package, page1[0].package);
    q.offset = 2;
    assert!(search(&ro, &q).unwrap().is_empty());
}

#[test]
fn read_only_open_missing_file_errors() {
    assert!(open_read_only(std::path::Path::new("/no/such/search.sqlite")).is_err());
}

#[test]
fn recipe_build_array_knob_indexes_each_string() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n\
         [build]\nmake_targets = [\"all\", \"install\"]\njobs = 8\nverbose = true\n",
    )
    .unwrap();
    let docs = documents_from_recipe(dir.path(), "k").unwrap();
    let flags: Vec<_> = docs
        .iter()
        .filter(|d| d.kind == Kind::RecipeFlag && d.namespace.as_deref() == Some("build"))
        .map(|d| d.text.as_str())
        .collect();
    assert!(flags.contains(&"make_targets=all"));
    assert!(flags.contains(&"make_targets=install"));
    // non-string knobs (jobs=8, verbose=true) are not searchable text.
    assert_eq!(flags.len(), 2);
}

#[test]
fn recipe_unmodeled_sections_are_indexed_generically() {
    // [check], [package], and [deps] have no bespoke feeder code, yet a
    // generic walk indexes every string leaf -- the whole point of the walker
    // is that a section nobody hand-wired is still searchable.
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n\
         [check]\ncommand = \"make installcheck\"\nargs = [\"-k\"]\n\n\
         [package]\nexclude = [\"**/*.la\"]\n\n\
         [deps]\nextra_requires = [\"zlib\"]\n\n\
         [deps.subpackage_requires]\nbin = [\"data\"]\n",
    )
    .unwrap();
    let docs = documents_from_recipe(dir.path(), "k").unwrap();
    let flag = |ns: &str, text: &str| {
        docs.iter().any(|d| {
            d.kind == Kind::RecipeFlag
                && d.namespace.as_deref() == Some(ns)
                && d.text == text
        })
    };
    assert!(flag("check", "command=make installcheck"));
    assert!(flag("check", "args=-k"));
    assert!(flag("package", "exclude=**/*.la"));
    assert!(flag("deps", "extra_requires=zlib"));
    assert!(flag("deps", "subpackage_requires.bin=data"));
    // the [recipe] header rides the same walk -- identity is searchable too.
    assert!(flag("recipe", "name=x"));
}

#[test]
fn recipe_env_ops_table_form_is_indexed() {
    // [env] ops tables (erase/prepend/append) are nested tables -- the old
    // string-or-array feeder skipped them entirely; the walk reaches them.
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "[recipe]\nname = \"x\"\nversion = \"1\"\nrelease = 1\n\n\
         [env]\nLDFLAGS = { append = \"-Wl,--as-needed\" }\n",
    )
    .unwrap();
    let docs = documents_from_recipe(dir.path(), "k").unwrap();
    assert!(docs.iter().any(|d| {
        d.kind == Kind::RecipeFlag
            && d.namespace.as_deref() == Some("env")
            && d.text == "LDFLAGS.append=-Wl,--as-needed"
    }));
}

#[test]
fn recipe_env_flags_are_indexed_under_env_namespace() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "[recipe]\nname = \"gmp\"\nversion = \"6.3.0\"\nrelease = 1\n\n\
         [env]\nCFLAGS = \"-std=gnu17 -g -O2\"\nCXXFLAGS = \"-std=gnu++17\"\n",
    )
    .unwrap();
    let docs = documents_from_recipe(dir.path(), "k").unwrap();
    let env: Vec<_> = docs
        .iter()
        .filter(|d| d.kind == Kind::RecipeFlag && d.namespace.as_deref() == Some("env"))
        .map(|d| d.text.as_str())
        .collect();
    assert!(env.contains(&"CFLAGS=-std=gnu17 -g -O2"));
    assert!(env.contains(&"CXXFLAGS=-std=gnu++17"));
    assert_eq!(env.len(), 2);
}

#[test]
fn recipe_parse_error_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "this is not = = valid toml\n",
    )
    .unwrap();
    let err = documents_from_recipe(dir.path(), "k").unwrap_err();
    assert!(matches!(err, repo_search::Error::Recipe { .. }));
}

#[test]
fn index_target_on_garbage_pkg_meta_errors() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("pkg-meta");
    fs::write(&p, "not a manifest").unwrap();
    let db = open_in_memory().unwrap();
    let err = index_target(&db, "stage0", &p).unwrap_err();
    assert!(matches!(err, repo_search::Error::PkgMeta { .. }));
}

#[test]
fn index_target_missing_file_errors() {
    let db = open_in_memory().unwrap();
    let err = index_target(&db, "stage0", std::path::Path::new("/no/pkg-meta")).unwrap_err();
    assert!(matches!(err, repo_search::Error::Io { .. }));
}

#[test]
fn reconcile_on_a_non_directory_root_errors() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("not-a-dir");
    fs::write(&f, "x").unwrap();
    let db = open_in_memory().unwrap();
    assert!(matches!(
        reconcile(&db, "stage0", &f).unwrap_err(),
        repo_search::Error::Io { .. }
    ));
}

#[test]
fn forced_sweep_reindexes_unchanged_recipes() {
    // The reindex --full path: an unchanged recipe is SKIPPED by the gated
    // sweep but RE-INDEXED by the forced sweep -- the backfill mechanism after
    // a feeder change (content hash unchanged, so gating alone never fires).
    let dir = tempfile::tempdir().unwrap();
    let recipes_root = dir.path().join("recipes");
    write_recipe(
        &recipes_root,
        "z",
        "[recipe]\nname = \"z\"\nversion = \"1\"\nrelease = 1\n\n\
         [[source]]\nurl = \"https://example.com/z-1.tar.gz\"\n",
        &[],
    );
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);
    // gated: unchanged -> skip.
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().skipped, 1);
    // forced: unchanged -> re-index anyway.
    let s = repo_search::sweep_recipes_forced(&db, &recipes_root).unwrap();
    assert_eq!(s.indexed, 1);
    assert_eq!(s.skipped, 0);
}

#[test]
fn sweep_prunes_removed_recipe() {
    let dir = tempfile::tempdir().unwrap();
    let recipes_root = dir.path().join("recipes");
    write_recipe(
        &recipes_root,
        "gone",
        "[recipe]\nname = \"gone\"\nversion = \"1\"\nrelease = 1\n\n\
         [[source]]\nurl = \"https://example.com/gone-1.tar.gz\"\n",
        &[],
    );
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);

    fs::remove_dir_all(recipes_root.join("local/recipes/gone")).unwrap();
    let s = sweep_recipes(&db, &recipes_root).unwrap();
    assert_eq!(s.pruned, 1);

    let mut q = Query::new("example.com");
    q.kinds = vec![Kind::SourceUrl];
    assert!(search(&db, &q).unwrap().is_empty());
}

/// The `doc_rowids` side index is what makes a re-index cheap (migration
/// 0002), but only if it stays in lockstep with `documents`: a stale mapping
/// row would leave a document undeletable, and a missing one would leak
/// documents on the next replace. Assert the two agree exactly across an
/// index, a re-index with changed content, and a prune.
#[test]
fn doc_rowids_tracks_documents_through_reindex_and_prune() {
    let dir = tempfile::tempdir().unwrap();
    let recipes_root = dir.path().join("recipes");
    let body = |url: &str| {
        format!(
            "[recipe]\nname = \"r\"\nversion = \"1\"\nrelease = 1\n\n\
             [[source]]\nurl = \"{url}\"\n"
        )
    };
    write_recipe(&recipes_root, "r", &body("https://a.example.com/r-1.tar.gz"), &[]);
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);
    assert_rowid_map_consistent(&db);
    let after_first = doc_count(&db);
    assert!(after_first > 0);

    // Re-index with changed content: the old docs must go, not accumulate.
    write_recipe(&recipes_root, "r", &body("https://b.example.com/r-1.tar.gz"), &[]);
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);
    assert_rowid_map_consistent(&db);
    assert_eq!(doc_count(&db), after_first);
    let mut q = Query::new("a.example.com");
    q.kinds = vec![Kind::SourceUrl];
    assert!(search(&db, &q).unwrap().is_empty(), "stale doc survived re-index");

    // Prune: both tables must end empty.
    fs::remove_dir_all(recipes_root.join("local/recipes/r")).unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().pruned, 1);
    assert_rowid_map_consistent(&db);
    assert_eq!(doc_count(&db), 0);
    assert_eq!(rowid_map_count(&db), 0);
}

/// An index created at schema v1 (no `doc_rowids`) must gain the side index
/// with a row per existing document when a v2 binary opens it -- otherwise the
/// first post-upgrade replace silently leaves the old documents behind.
#[test]
fn migration_backfills_doc_rowids_for_a_v1_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("search.sqlite");
    {
        // Build a v1 index by hand: migration 0001 only, stamped as version 1.
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(include_str!("../migrations/0001_initial.sql")).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (
                 version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);
             INSERT INTO schema_version (version, applied_at) VALUES (1, 0);",
        )
        .unwrap();
        for i in 0..3 {
            db.execute(
                "INSERT INTO documents (kind, repo, package, subpkg, version, release, arch, \
                 namespace, text, source_key) \
                 VALUES ('source_url','stage0','r','main','1','1','x86_64','', ?1, ?2)",
                rusqlite::params![format!("https://example.com/{i}"), "/repo/r/recipe.toml"],
            )
            .unwrap();
        }
    }

    let db = open_or_init(&path).unwrap();
    let v: i64 = db
        .query_row("SELECT max(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, repo_search::SCHEMA_VERSION);
    assert_eq!(rowid_map_count(&db), 3, "v1 rows were not backfilled");
    assert_rowid_map_consistent(&db);
}

#[test]
fn failed_replace_leaves_old_rows_and_watermark() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    assert_eq!(reconcile(&db, "stage0", &repo_root).unwrap().indexed, 2);
    let docs_before = doc_count(&db);
    let map_before = rowid_map_count(&db);

    let bar = repo_root.join("pkgs/bar/main/2.0/1/x86_64/pkg-meta");
    fs::write(
        &bar,
        common::pkg_meta("bar", "2.0", &["/usr/bin/newbar", "/usr/bin/bar2"], &[], &[]),
    )
    .unwrap();
    // Fail the second mapping insert, after the delete and one insert ran.
    db.execute_batch(
        "CREATE TEMP TRIGGER boom BEFORE INSERT ON doc_rowids \
         WHEN (SELECT count(*) FROM doc_rowids WHERE source_key = NEW.source_key) >= 1 \
         BEGIN SELECT RAISE(ABORT, 'boom'); END;",
    )
    .unwrap();
    assert!(reconcile(&db, "stage0", &repo_root).is_err());

    assert_eq!(doc_count(&db), docs_before);
    assert_eq!(rowid_map_count(&db), map_before);
    assert_rowid_map_consistent(&db);
    let mut q = Query::new("/usr/bin/bar");
    q.kinds = vec![Kind::File];
    assert_eq!(search(&db, &q).unwrap().len(), 1);

    // The old watermark survived, so the next pass retries the changed file.
    db.execute_batch("DROP TRIGGER boom").unwrap();
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!((s.indexed, s.skipped), (1, 1));
}

#[test]
fn a_row_of_an_unknown_kind_is_skipped() {
    let db = open_in_memory().unwrap();
    for kind in ["zzz", "file"] {
        db.execute(
            "INSERT INTO documents (kind, repo, package, subpkg, version, release, arch, \
             namespace, text, source_key) \
             VALUES (?1, 'stage0', 'p', 'main', '1', '1', 'x86_64', NULL, 'newkindtext', 'k')",
            [kind],
        )
        .unwrap();
    }
    let hits = search(&db, &Query::new("newkindtext")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, Kind::File);
}

#[test]
fn facet_counts_sum_to_the_hits_shown() {
    let (_d, repo_root, recipes_root) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();
    sweep_recipes(&db, &recipes_root).unwrap();
    for repo in [None, Some("stage0")] {
        let mut q = Query::new("libcrypt.so.1");
        q.repo = repo.map(String::from);
        q.limit = 1000;
        let total: u64 = count_by_kind(&db, &q).unwrap().iter().map(|(_, n)| n).sum();
        assert_eq!(total as usize, search(&db, &q).unwrap().len());
        assert!(total > 0);
    }
}

/// fts_match must never hand FTS5 a syntax error, whatever the web caller sends.
#[test]
fn hostile_query_text_is_never_an_fts_syntax_error() {
    let db = open_in_memory().unwrap();
    for text in [
        "\"", "*", "**", "a\"b", "NEAR(a b)", "col:term", "AND", "a OR b", "NOT x", "^a",
        "\u{1d400}bc", "", "   ", "(", "a*b*", "-x", "{a b}", "a + b",
    ] {
        assert_fts_safe(&db, text);
    }
}

fn assert_fts_safe(db: &rusqlite::Connection, text: &str) {
    let q = Query::new(text);
    for r in [search(db, &q).map(|_| ()), count_by_kind(db, &q).map(|_| ())] {
        match r {
            Ok(()) | Err(repo_search::Error::EmptyQuery) => {}
            Err(e) => panic!("{text:?}: {e}"),
        }
    }
}

proptest::proptest! {
    #[test]
    fn any_query_text_is_never_an_fts_syntax_error(text in "\\PC{0,40}") {
        assert_fts_safe(&open_in_memory().unwrap(), &text);
    }
}

#[test]
fn scores_are_higher_is_better() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();
    let hits = search(&db, &Query::new("libcrypt.so.1")).unwrap();
    assert!(hits.len() > 1);
    assert!(hits.iter().all(|h| h.score > 0.0), "{hits:?}");
    assert!(hits.windows(2).all(|w| w[0].score >= w[1].score));
}

#[test]
fn stats_omits_kinds_with_no_rows() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();
    let s = repo_search::stats(&db).unwrap();
    assert!(s.per_kind.iter().all(|&(_, n)| n > 0), "{:?}", s.per_kind);
    assert!(!s.per_kind.iter().any(|&(k, _)| k == Kind::RecipeName));
}

fn doc_count(db: &rusqlite::Connection) -> i64 {
    db.query_row("SELECT count(*) FROM documents", [], |r| r.get(0)).unwrap()
}

fn rowid_map_count(db: &rusqlite::Connection) -> i64 {
    db.query_row("SELECT count(*) FROM doc_rowids", [], |r| r.get(0)).unwrap()
}

/// Every document has exactly one mapping row carrying its own source_key, and
/// no mapping row points at a document that is gone.
fn assert_rowid_map_consistent(db: &rusqlite::Connection) {
    let orphan_docs: i64 = db
        .query_row(
            "SELECT count(*) FROM documents d \
             LEFT JOIN doc_rowids m ON m.doc_rowid = d.rowid WHERE m.doc_rowid IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphan_docs, 0, "documents with no doc_rowids row");

    let orphan_map: i64 = db
        .query_row(
            "SELECT count(*) FROM doc_rowids m \
             LEFT JOIN documents d ON m.doc_rowid = d.rowid WHERE d.rowid IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphan_map, 0, "doc_rowids rows pointing at deleted documents");

    let mismatched: i64 = db
        .query_row(
            "SELECT count(*) FROM documents d \
             JOIN doc_rowids m ON m.doc_rowid = d.rowid WHERE m.source_key <> d.source_key",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mismatched, 0, "doc_rowids source_key disagrees with the document");
}
