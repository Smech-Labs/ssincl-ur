//! The writer side: watermark-gated indexing of both substrates. Dispatcher-
//! hosted in production, but the logic lives here so a standalone indexer can
//! re-host the writer role without a rewrite.

use std::collections::HashSet;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::model::{Document, SweepStats};
use crate::{pkgmeta, recipe};

const FILE_CAP: u64 = 64 << 20;
pub(crate) const PATCH_CAP: u64 = 16 << 20;

/// Re-index a single published target's pkg-meta, a no-op if its content hash
/// is unchanged. For a per-publish hook; nothing calls it in production yet.
/// The source_key is the pkg-meta path, as [`reconcile`] keys it.
pub fn index_target(db: &Connection, repo: &str, pkg_meta_path: &Path) -> Result<(), Error> {
    let source_key = pkg_meta_path.to_string_lossy();
    let Some((bytes, hash)) = read_gated(db, pkg_meta_path, &source_key, false)? else {
        return Ok(());
    };
    let bytes = bytes.ok_or_else(|| Error::Unindexable {
        path: pkg_meta_path.display().to_string(),
        cap: FILE_CAP,
    })?;
    let manifest = pkg_format::parse(&bytes).map_err(|source| Error::PkgMeta {
        path: pkg_meta_path.display().to_string(),
        source,
    })?;
    let docs = pkgmeta::documents_from_manifest(repo, &source_key, &manifest);
    replace_source(db, &source_key, &docs, &hash)?;
    Ok(())
}

/// Hash-gated sweep of the recipe tree. Called on the converge tick. Indexes
/// new/changed recipes, skips unchanged, and prunes recipes that vanished.
pub fn sweep_recipes(db: &Connection, recipes_root: &Path) -> Result<SweepStats, Error> {
    sweep_recipes_inner(db, recipes_root, false)
}

/// [`sweep_recipes`] past the watermark: `reindex --full`, for a feeder change
/// that leaves every content hash as it was.
pub fn sweep_recipes_forced(db: &Connection, recipes_root: &Path) -> Result<SweepStats, Error> {
    sweep_recipes_inner(db, recipes_root, true)
}

fn sweep_recipes_inner(
    db: &Connection,
    recipes_root: &Path,
    force: bool,
) -> Result<SweepStats, Error> {
    let mut stats = SweepStats::default();
    let mut seen = Vec::new();

    for toml_path in find_files(recipes_root, "recipe.toml")? {
        let source_key = toml_path.to_string_lossy().into_owned();
        seen.push(source_key.clone());
        let recipe_dir = toml_path.parent().unwrap_or(recipes_root);
        let read_and_hash = read_indexed(&toml_path, FILE_CAP)
            .and_then(|bytes| Ok((hash_recipe(recipe_dir, bytes.as_deref())?, bytes)));
        let (hash, bytes) = match read_and_hash {
            Ok(v) => v,
            Err(e) => {
                // No watermark: retried next pass. A vanished recipe is pruned
                // by this one; any other I/O error keeps its old rows.
                if matches!(&e, Error::Io { source, .. } if source.kind() == ErrorKind::NotFound) {
                    seen.pop();
                }
                eprintln!("search-index: sweep: skipping {e}");
                continue;
            }
        };
        if !force && unchanged(db, &source_key, &hash)? {
            stats.skipped += 1;
            continue;
        }
        let docs = match &bytes {
            Some(b) => recipe::documents_from_bytes(recipe_dir, &toml_path, b, &source_key),
            None => Err(Error::Unindexable {
                path: toml_path.display().to_string(),
                cap: FILE_CAP,
            }),
        };
        match docs {
            Ok(docs) => {
                replace_source(db, &source_key, &docs, &hash)?;
                stats.indexed += 1;
            }
            Err(e @ (Error::Recipe { .. } | Error::Unindexable { .. })) => {
                // Watermarked empty, like a malformed pkg-meta: logged once,
                // then skipped until the file changes. The TOML message quotes
                // the offending line after its first, so keep only that.
                let msg = e.to_string();
                eprintln!(
                    "search-index: sweep: skipping malformed {}",
                    msg.lines().next().unwrap_or_default()
                );
                replace_source(db, &source_key, &[], &hash)?;
                stats.malformed += 1;
            }
            Err(e) => {
                eprintln!("search-index: sweep: skipping {e}");
            }
        }
    }

    // Component-wise, so sweeping reg never prunes reg-dev's rows.
    stats.pruned += prune_missing(
        db,
        |k| Path::new(k).starts_with(recipes_root) && k.ends_with("recipe.toml"),
        &seen,
    )?;
    Ok(stats)
}

/// Diff the watermark against one published repo on disk: backfill missing
/// targets, re-index changed, prune removed. Called on startup and on the
/// converge tick. Walks `repo_root` (a single repo's root, e.g.
/// `<data>/repo/stage0`) for pkg-meta files; `repo` is that repo's name,
/// carried into every document's `repo` column. The source_key is the
/// pkg-meta's own path, matching what [`index_target`] writes.
pub fn reconcile(db: &Connection, repo: &str, repo_root: &Path) -> Result<SweepStats, Error> {
    reconcile_inner(db, repo, repo_root, false)
}

/// Like [`reconcile`] but re-indexes every target regardless of its watermark.
/// The published-substrate half of `reindex --full`.
pub fn reconcile_forced(db: &Connection, repo: &str, repo_root: &Path) -> Result<SweepStats, Error> {
    reconcile_inner(db, repo, repo_root, true)
}

fn reconcile_inner(
    db: &Connection,
    repo: &str,
    repo_root: &Path,
    force: bool,
) -> Result<SweepStats, Error> {
    let mut stats = SweepStats::default();
    let mut seen = Vec::new();

    for path in find_files(repo_root, "pkg-meta")? {
        let source_key = path.to_string_lossy().into_owned();
        seen.push(source_key.clone());

        let Some((bytes, hash)) = read_gated(db, &path, &source_key, force)? else {
            stats.skipped += 1;
            continue;
        };
        let parsed = match &bytes {
            Some(b) => pkg_format::parse(b).map_err(|source| Error::PkgMeta {
                path: path.display().to_string(),
                source,
            }),
            None => Err(Error::Unindexable {
                path: path.display().to_string(),
                cap: FILE_CAP,
            }),
        };
        let manifest = match parsed {
            Ok(m) => m,
            Err(err) => {
                // A single malformed published artifact must not abort the
                // whole repo reconcile, nor re-log every tick. Watermark this
                // exact content (clearing any stale docs) so it is surfaced
                // once, then skipped until the on-disk file changes.
                eprintln!("search-index: reconcile {repo}: skipping malformed {err}");
                replace_source(db, &source_key, &[], &hash)?;
                stats.malformed += 1;
                continue;
            }
        };
        let docs = pkgmeta::documents_from_manifest(repo, &source_key, &manifest);
        replace_source(db, &source_key, &docs, &hash)?;
        stats.indexed += 1;
    }

    // Component-wise, so reconciling stage0 never prunes stage0-dev's rows.
    stats.pruned += prune_missing(
        db,
        |k| Path::new(k).starts_with(repo_root) && k.ends_with("pkg-meta"),
        &seen,
    )?;
    Ok(stats)
}

// -- internals --

fn replace_source(
    db: &Connection,
    source_key: &str,
    docs: &[Document],
    hash: &str,
) -> Result<(), Error> {
    // One transaction per source: a kill mid-replace must leave the old rows
    // and watermark, never a documents row without its doc_rowids entry.
    let tx = db.unchecked_transaction()?;
    delete_source_docs(&tx, source_key)?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO documents \
             (kind, repo, package, subpkg, version, release, arch, namespace, text, source_key) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        let mut map = tx
            .prepare_cached("INSERT INTO doc_rowids (doc_rowid, source_key) VALUES (?1, ?2)")?;
        for d in docs {
            stmt.execute(params![
                d.kind.as_str(),
                d.repo,
                d.package,
                d.subpkg,
                d.version,
                d.release,
                d.arch,
                d.namespace,
                d.text,
                d.source_key,
            ])?;
            let rowid = tx.last_insert_rowid();
            map.execute(params![rowid, source_key])?;
        }
    }
    tx.execute(
        "INSERT INTO indexed_sources (source_key, content_hash, indexed_at) \
         VALUES (?1, ?2, strftime('%s','now')) \
         ON CONFLICT(source_key) DO UPDATE SET \
         content_hash = excluded.content_hash, indexed_at = excluded.indexed_at",
        params![source_key, hash],
    )?;
    tx.commit()?;
    Ok(())
}

/// Drop every document owned by `source_key`, via the `doc_rowids` side index.
///
/// `documents` is FTS5, whose UNINDEXED columns carry no b-tree, so matching
/// `source_key` directly is a full scan of the entire index -- O(table) per
/// source, which is hours of CPU once the index is millions of rows. Deleting
/// by rowid is a point lookup FTS5 does support. See migration 0002.
fn delete_source_docs(db: &Connection, source_key: &str) -> Result<(), Error> {
    db.execute(
        "DELETE FROM documents WHERE rowid IN \
         (SELECT doc_rowid FROM doc_rowids WHERE source_key = ?1)",
        params![source_key],
    )?;
    db.execute(
        "DELETE FROM doc_rowids WHERE source_key = ?1",
        params![source_key],
    )?;
    Ok(())
}

/// Drop documents + watermarks for sources that match `belongs` but are no
/// longer present in `seen` (the current on-disk set for that substrate).
fn prune_missing(
    db: &Connection,
    belongs: impl Fn(&str) -> bool,
    seen: &[String],
) -> Result<u64, Error> {
    let known: Vec<String> = {
        let mut stmt = db.prepare("SELECT source_key FROM indexed_sources")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    // A set: both sides are >100k sources on a real host.
    let seen: HashSet<&str> = seen.iter().map(String::as_str).collect();
    let mut pruned = 0;
    for key in known {
        if belongs(&key) && !seen.contains(key.as_str()) {
            let tx = db.unchecked_transaction()?;
            delete_source_docs(&tx, &key)?;
            tx.execute(
                "DELETE FROM indexed_sources WHERE source_key = ?1",
                params![key],
            )?;
            tx.commit()?;
            pruned += 1;
        }
    }
    Ok(pruned)
}

/// A source's bytes (None if [`read_indexed`] refused it) and its gate hash.
type Gated = (Option<Vec<u8>>, String);

/// Read and hash one pkg-meta; None when its watermark already matches.
fn read_gated(
    db: &Connection,
    path: &Path,
    source_key: &str,
    force: bool,
) -> Result<Option<Gated>, Error> {
    let bytes = read_indexed(path, FILE_CAP)?;
    let hash = gate_hash(bytes.as_deref());
    if !force && unchanged(db, source_key, &hash)? {
        return Ok(None);
    }
    Ok(Some((bytes, hash)))
}

fn unchanged(db: &Connection, source_key: &str, hash: &str) -> Result<bool, Error> {
    let h = db
        .query_row(
            "SELECT content_hash FROM indexed_sources WHERE source_key = ?1",
            params![source_key],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    Ok(h.as_deref() == Some(hash))
}

/// Recipe watermark covers recipe.toml plus the body of each referenced patch,
/// so a patch edit that leaves recipe.toml untouched is still detected.
fn hash_recipe(recipe_dir: &Path, toml_bytes: Option<&[u8]>) -> Result<String, Error> {
    let Some(toml_bytes) = toml_bytes else {
        return Ok(gate_hash(None));
    };
    let mut hasher = Sha256::new();
    hasher.update(toml_bytes);
    for file in patch_files(&String::from_utf8_lossy(toml_bytes)) {
        let Some(p) = recipe::patch_path(recipe_dir, &file) else {
            continue;
        };
        match read_indexed(&p, PATCH_CAP) {
            Ok(Some(b)) => {
                hasher.update(b"\0patch\0");
                hasher.update(file.as_bytes());
                hasher.update(b);
            }
            Ok(None) => {}
            Err(Error::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Cheap extraction of `[[patch]] file = "..."` names for the watermark,
/// without re-deriving the full recipe parse. Tolerant: a non-patch toml just
/// yields no names.
fn patch_files(toml_text: &str) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Probe {
        #[serde(default)]
        patch: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        file: String,
    }
    toml::from_str::<Probe>(toml_text)
        .map(|p| p.patch.into_iter().map(|e| e.file).collect())
        .unwrap_or_default()
}

fn find_files(root: &Path, filename: &str) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            // A root that does not exist yet yields an empty set, not an error
            // -- a fresh instance may have no repo or no recipes.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::io(&dir)(e)),
        };
        for entry in entries {
            let entry = entry.map_err(Error::io(&dir))?;
            let path = entry.path();
            let ft = entry.file_type().map_err(Error::io(&path))?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else if entry.file_name() == filename {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// Read a file the walk found, or None when it is not a regular file (a
/// symlink, a fifo, a device) or is larger than `cap`: the swept trees are
/// dispatch-owned, but a planted link must not index a secret or OOM the
/// dispatcher.
pub(crate) fn read_indexed(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, Error> {
    let meta = std::fs::symlink_metadata(path).map_err(Error::io(path))?;
    if !meta.file_type().is_file() || meta.len() > cap {
        return Ok(None);
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap + 1).read_to_end(&mut buf))
        .map_err(Error::io(path))?;
    Ok((buf.len() as u64 <= cap).then_some(buf))
}

/// The watermark of a file [`read_indexed`] refused, so it is logged once and
/// then skipped like any other unchanged source.
fn gate_hash(bytes: Option<&[u8]>) -> String {
    bytes.map_or_else(|| "unindexable".to_string(), sha256_hex)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_outgrows_its_stat_is_refused() {
        let status = Path::new("/proc/self/status");
        assert_eq!(std::fs::symlink_metadata(status).unwrap().len(), 0);
        assert_eq!(read_indexed(status, 16).unwrap(), None);
    }

    #[test]
    fn a_missing_patch_is_skipped_and_an_unreadable_one_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let toml = b"[[patch]]\nfile = \"a.patch\"\n";
        hash_recipe(tmp.path(), Some(toml)).unwrap();
        let patches = tmp.path().join("patches");
        std::fs::create_dir(&patches).unwrap();
        std::fs::set_permissions(&patches, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = hash_recipe(tmp.path(), Some(toml));
        std::fs::set_permissions(&patches, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(&r, Err(Error::Io { .. })), "{r:?}");
    }
}
