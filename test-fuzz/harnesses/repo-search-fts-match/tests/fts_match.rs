// Fuzz target: repo_search::fts_match, the one parser of untrusted input
// (dispatch-web's /local/search), driven through search and count_by_kind.
//
// Input: the query text, lossily decoded. It is also indexed as a document
// in its own repo. No text may reach FTS5 as a syntax error; the MATCH
// expression must be quoted alphanumeric tokens; facet totals must equal the
// hits shown; and ASCII text must find its own document.

use std::cell::RefCell;

use repo_search::{Error, Query};

const MAX: usize = 1024;

thread_local! {
    static DB: RefCell<rusqlite::Connection> = RefCell::new(fixture());
}

fn fixture() -> rusqlite::Connection {
    let db = repo_search::open_in_memory().unwrap();
    for text in ["/usr/lib64/libdw.so.1", "-DCMAKE_BUILD_TYPE=Release", "https://github.com/llvm/x.tar.gz"] {
        insert(&db, "stage0", text);
    }
    db
}

fn insert(db: &rusqlite::Connection, repo: &str, text: &str) {
    db.execute(
        "INSERT INTO documents (kind, repo, package, subpkg, version, release, arch, \
         namespace, text, source_key) \
         VALUES ('file', ?1, 'p', 'main', '1', '1', 'x86_64', NULL, ?2, 'k')",
        [repo, text],
    )
    .unwrap();
}

fn well_formed(expr: &str) -> bool {
    expr.split(' ').all(|t| {
        let t = t.strip_suffix('*').unwrap_or(t);
        t.len() >= 3
            && t.starts_with('"')
            && t.ends_with('"')
            && t[1..t.len() - 1].chars().all(char::is_alphanumeric)
    })
}

#[test]
fn fts_match() {
    bolero::check!().for_each(|input: &[u8]| {
        if input.len() > MAX {
            return;
        }
        let text = String::from_utf8_lossy(input);
        let expr = repo_search::fts_match(&text);
        assert!(expr.is_empty() || well_formed(&expr), "{text:?} -> {expr:?}");

        DB.with(|db| {
            let mut db = db.borrow_mut();
            let tx = db.transaction().unwrap();
            insert(&tx, "fuzz", &text);
            let mut q = Query::new(text.as_ref());
            q.repo = Some("fuzz".into());
            match (repo_search::search(&tx, &q), repo_search::count_by_kind(&tx, &q)) {
                (Ok(hits), Ok(counts)) => {
                    assert!(!expr.is_empty());
                    let total: u64 = counts.iter().map(|(_, n)| n).sum();
                    assert_eq!(total as usize, hits.len(), "{text:?}");
                    if text.is_ascii() {
                        assert_eq!(hits.len(), 1, "{text:?} misses its own document");
                    }
                }
                (Err(Error::EmptyQuery), Err(Error::EmptyQuery)) => assert!(expr.is_empty()),
                (a, b) => panic!("{text:?}: {:?} / {:?}", a.err(), b.err()),
            }
            tx.rollback().unwrap();
        });
    });
}
