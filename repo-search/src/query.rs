//! The read side: turn a `Query` into an FTS5 MATCH and map rows to `Hit`s,
//! plus the `stats` summary the CLI and dispatch-web header surface.

use std::str::FromStr;

use rusqlite::{Connection, ToSql, params_from_iter};

use crate::error::Error;
use crate::model::{Hit, Kind, Query};

/// Run a read-only query. The caller passes an open connection (read-only is
/// fine). Empty/whitespace-only text is a hard error, not an empty result.
pub fn search(db: &Connection, q: &Query) -> Result<Vec<Hit>, Error> {
    let match_expr = fts_match(&q.text);
    if match_expr.is_empty() {
        return Err(Error::EmptyQuery);
    }

    let mut sql = String::from(
        "SELECT kind, repo, package, version, release, arch, namespace, text, source_key, rank \
         FROM documents WHERE documents MATCH ?1",
    );
    let mut binds: Vec<Box<dyn ToSql>> = vec![Box::new(match_expr)];

    if !q.kinds.is_empty() {
        let ph: Vec<String> = (0..q.kinds.len())
            .map(|i| format!("?{}", binds.len() + 1 + i))
            .collect();
        sql.push_str(&format!(" AND kind IN ({})", ph.join(",")));
        for k in &q.kinds {
            binds.push(Box::new(k.as_str().to_string()));
        }
    }
    if let Some(repo) = &q.repo {
        sql.push_str(&format!(" AND repo = ?{}", binds.len() + 1));
        binds.push(Box::new(repo.clone()));
    }
    sql.push_str(&format!(
        " ORDER BY rank LIMIT ?{} OFFSET ?{}",
        binds.len() + 1,
        binds.len() + 2,
    ));
    binds.push(Box::new(q.limit as i64));
    binds.push(Box::new(q.offset as i64));

    let mut stmt = db.prepare(&sql)?;
    let hits = stmt
        .query_map(params_from_iter(binds.iter().map(|b| b.as_ref())), |r| {
            let kind_s: String = r.get(0)?;
            let rank: f64 = r.get(9)?;
            Ok(Hit {
                kind: Kind::from_str(&kind_s).unwrap_or(Kind::Package),
                repo: r.get(1)?,
                package: r.get(2)?,
                version: r.get(3)?,
                release: r.get(4)?,
                arch: r.get(5)?,
                namespace: r.get(6)?,
                text: r.get(7)?,
                source_key: r.get(8)?,
                // bm25 rank is ascending (more negative == better); flip so
                // higher == better as the public contract promises.
                score: -rank as f32,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(hits)
}

/// Per-facet hit counts for a query -- the faceted-search summary. Runs one
/// `GROUP BY kind` over the MATCH set (and the optional repo scope), returning
/// `(kind, count)` in [`Kind`] display order, kinds with zero hits omitted.
/// `q.kinds`, `q.limit`, and `q.offset` are ignored: a facet summary is over
/// the whole match set, every kind. Cost is bounded by the matched rows, not
/// the full `documents` table (unlike [`stats`], which counts the whole index).
pub fn count_by_kind(db: &Connection, q: &Query) -> Result<Vec<(Kind, u64)>, Error> {
    let match_expr = fts_match(&q.text);
    if match_expr.is_empty() {
        return Err(Error::EmptyQuery);
    }

    let mut sql = String::from(
        "SELECT kind, count(*) FROM documents WHERE documents MATCH ?1",
    );
    let mut binds: Vec<Box<dyn ToSql>> = vec![Box::new(match_expr)];
    if let Some(repo) = &q.repo {
        sql.push_str(&format!(" AND repo = ?{}", binds.len() + 1));
        binds.push(Box::new(repo.clone()));
    }
    sql.push_str(" GROUP BY kind");

    let mut stmt = db.prepare(&sql)?;
    let mut counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let rows = stmt.query_map(params_from_iter(binds.iter().map(|b| b.as_ref())), |r| {
        let kind: String = r.get(0)?;
        let n: i64 = r.get(1)?;
        Ok((kind, n as u64))
    })?;
    for row in rows {
        let (kind, n) = row?;
        counts.insert(kind, n);
    }

    const KINDS: &[Kind] = &[
        Kind::File,
        Kind::Provides,
        Kind::Requires,
        Kind::SourceUrl,
        Kind::RecipeFlag,
        Kind::Patch,
        Kind::Package,
        Kind::RecipeName,
    ];
    Ok(KINDS
        .iter()
        .filter_map(|k| counts.get(k.as_str()).map(|&n| (*k, n)))
        .collect())
}

/// Index summary for `repo-search stats` and the dispatch-web header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    /// (kind, document count), kind order stable.
    pub per_kind: Vec<(Kind, u64)>,
    pub distinct_packages: u64,
    pub total_documents: u64,
    pub sources: u64,
    /// Unix seconds of the most recent index write, None on an empty index.
    pub newest_indexed_at: Option<i64>,
}

/// Cheap index-freshness read for a header: the indexed-source count and the
/// most recent write time, both from the small `indexed_sources` table.
/// Unlike [`stats`], this never scans the `documents` FTS5 table (FTS5 has no
/// fast row count, so a `count(*)`/`count(DISTINCT ...)` over it is O(rows) --
/// far too slow for a per-request search hot path on a large corpus).
pub fn index_freshness(db: &Connection) -> Result<(u64, Option<i64>), Error> {
    // SQLite's INTEGER affinity is i64; rusqlite's FromSql no longer offers a
    // blanket u64 impl (u64 can't losslessly round-trip every i64), so a
    // count(*)/max() read comes back as i64 and gets cast at the boundary --
    // always non-negative in practice (a row count, a unix timestamp).
    let sources: i64 = db.query_row("SELECT count(*) FROM indexed_sources", [], |r| r.get(0))?;
    let newest_at: Option<i64> =
        db.query_row("SELECT max(indexed_at) FROM indexed_sources", [], |r| r.get(0))?;
    Ok((sources as u64, newest_at))
}

pub fn stats(db: &Connection) -> Result<Stats, Error> {
    const KINDS: &[Kind] = &[
        Kind::File,
        Kind::Provides,
        Kind::Requires,
        Kind::SourceUrl,
        Kind::RecipeFlag,
        Kind::Patch,
        Kind::Package,
        Kind::RecipeName,
    ];
    let mut per_kind = Vec::new();
    for &k in KINDS {
        let n: i64 = db.query_row(
            "SELECT count(*) FROM documents WHERE kind = ?1",
            [k.as_str()],
            |r| r.get(0),
        )?;
        let n = n as u64;
        if n > 0 {
            per_kind.push((k, n));
        }
    }
    let total_documents: i64 = db.query_row("SELECT count(*) FROM documents", [], |r| r.get(0))?;
    let distinct_packages: i64 =
        db.query_row("SELECT count(DISTINCT package) FROM documents", [], |r| {
            r.get(0)
        })?;
    let sources: i64 = db.query_row("SELECT count(*) FROM indexed_sources", [], |r| r.get(0))?;
    let newest_indexed_at: Option<i64> =
        db.query_row("SELECT max(indexed_at) FROM indexed_sources", [], |r| {
            r.get(0)
        })?;
    Ok(Stats {
        per_kind,
        distinct_packages: distinct_packages as u64,
        total_documents: total_documents as u64,
        sources: sources as u64,
        newest_indexed_at,
    })
}

/// Build an FTS5 MATCH expression from free-text. The index tokenizer (unicode61
/// plus the `./-` separators) splits on every non-alphanumeric character, so the
/// query is split the same way and rejoined as an AND of quoted tokens --
/// `/usr/lib64/libdw.so.1` becomes `"usr" "lib64" "libdw" "so" "1"`, which lands
/// the path; `-DCMAKE_BUILD_TYPE` becomes `"DCMAKE" "BUILD" "TYPE"`. A trailing
/// `*` on the input becomes an FTS prefix on the final token (`libdw*`). Returns
/// "" for a query with no usable tokens (the caller fails loud).
pub fn fts_match(input: &str) -> String {
    let trimmed = input.trim();
    let prefix = trimmed.ends_with('*');
    let core = trimmed.trim_end_matches('*');
    let tokens: Vec<String> = core
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();
    if tokens.is_empty() {
        return String::new();
    }
    let last = tokens.len() - 1;
    tokens
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if prefix && i == last {
                format!("\"{t}\"*")
            } else {
                format!("\"{t}\"")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
