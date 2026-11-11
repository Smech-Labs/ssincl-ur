//! Fetch-on-demand: provenance inputs pulled into a content-addressed cache
//! as a verify or rebuild first reads them.

use std::io::Write;

use super::*;

// Provenance reads a `/data/repo`-shaped tree: the target pkg-meta, its stub,
// the signed record, and every pinned input's pkg-meta + payload blob in its
// (possibly internal `Buildroot-*`) repo. A thin client has none of that
// locally. A `Fetcher` mirrors the server tree on demand: any path under
// `tree_root` maps to `<base_url>/<path relative to tree_root>` and is fetched
// over plain HTTP into the local cache on a read miss. Plain HTTP is sound here
// because trust never comes from the transport: the target pkg-meta must be the
// installed build (or signed by a trusted key), the record must be signed by the
// same key, and every other byte is hash-checked against the record. The
// fetcher is a per-command thread-local so the many free-function read sites
// need no signature churn.

pub(super) struct Fetcher {
    pub(super) tree_root: PathBuf,
    pub(super) base_url: String,
    /// Repo NAME -> that repo's base URL, from the configured drop-ins.
    ///
    /// A record names its inputs by repo name (`Sandcastle-Base`), which is
    /// not the same string as the URL's last path segment (`.../Sandcastle/
    /// Base`). Appending the name to the target's base URL therefore builds
    /// `.../Sandcastle/Sandcastle-Base/...` and 404s on every input a record
    /// pins -- which is what made whole-archive verification look impossible
    /// when it was one string away. The map resolves the name the record
    /// actually uses.
    ///
    /// Fetching these over plain HTTP is safe without TUF: every byte is
    /// checked against a hash in the record, and the record itself is
    /// signature-verified and output-bound before any input is read.
    pub(super) repo_urls: BTreeMap<String, String>,
}

/// Why a fetch did not land a file. `NotFound` (a 404) means the repo simply
/// does not carry it -- a probe moves to the next repo. `Other` is a real
/// failure (network down, or an unwritable cache dir when running non-root)
/// that must surface, never be reported as "not found".
pub(super) enum FetchError {
    NotFound,
    Other(String),
}

impl Fetcher {
    pub(super) fn url_for(&self, path: &Path) -> Result<String, FetchError> {
        let rel = path.strip_prefix(&self.tree_root).map_err(|_| {
            FetchError::Other(format!("path {} is outside the provenance cache root", path.display()))
        })?;
        if !only_normal_components(rel) {
            return Err(FetchError::Other(format!(
                "path {} climbs out of the provenance cache root",
                path.display()
            )));
        }
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        // `<cache>/<repo-name>/<rest...>`: a configured repo of that name
        // knows its own URL, whatever path segment it is served under. Only
        // when the name is unknown does this fall back to appending it to the
        // target's base, which is right for a repo served as a sibling under
        // the same base and wrong for one that is not -- see `repo_urls`.
        if let Some((repo, rest)) = parts.split_first() {
            if let Some(base) = self.repo_urls.get(repo) {
                return Ok(format!("{}/{}", base.trim_end_matches('/'), repo_layout::url_path(&rest.join("/"))));
            }
        }
        Ok(format!("{}/{}", self.base_url.trim_end_matches('/'), repo_layout::url_path(&parts.join("/"))))
    }

    /// GET `path`'s URL into the cache; the temp copy is renamed in only after
    /// its hash matches a digest name, so a torn transfer fails here, not at zstd.
    pub(super) fn fetch(&self, path: &Path) -> Result<(), FetchError> {
        let url = self.url_for(path)?;
        crate::common::verbose::log(3, format!("GET {url}"));
        let agent = pkg_fetch_blob::http_agent(&url).map_err(|e| FetchError::Other(e.to_string()))?;
        let resp = match agent.get(&url).call() {
            Ok(resp) => resp,
            Err(ureq::Error::Status(404, _)) => return Err(FetchError::NotFound),
            Err(e) => return Err(FetchError::Other(format!("GET {url}: {e}"))),
        };
        // A rebuild pulls source tarballs and payloads, which are the large
        // fetches in this command; Content-Length is what turns the line into a
        // percentage rather than a rising number.
        let size = resp
            .header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let label = url.rsplit('/').next().unwrap_or("").to_string();
        let (tmp, mut file) = crate::common::cache::temp_beside(path)
            .map_err(|e| FetchError::Other(format!("cache write beside {}: {e}", path.display())))?;
        let result = (|| {
            let mut body = crate::common::progress::named_reader(label, size, resp.into_reader());
            let mut hasher = Sha256::new();
            let mut len: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match body.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(FetchError::Other(format!("read body {url}: {e}"))),
                };
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n])
                    .map_err(|e| FetchError::Other(format!("cache write {}: {e}", tmp.display())))?;
                len += n as u64;
            }
            if let Some(expected) = sha_named(path) {
                let got = hex::encode(hasher.finalize());
                if got != expected {
                    return Err(FetchError::Other(format!(
                        "{url}: fetched {len} bytes hashing to {} but the store names it {} \
                         (truncated or corrupt transfer)",
                        abbrev(&got),
                        abbrev(&expected)
                    )));
                }
            }
            std::fs::rename(&tmp, path)
                .map_err(|e| FetchError::Other(format!("cache commit {}: {e}", path.display())))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

/// The sha256 a store path is content-addressed by, if its filename is a bare
/// 64-hex digest (data/provenance/sources/recipes blobs). `None` for
/// name-addressed files (pkg-meta, provenance.toml).
pub(super) fn sha_named(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    (name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())).then(|| name.to_string())
}

/// Where on-demand provenance fetches are cached.
pub(super) fn provenance_cache_dir() -> PathBuf {
    crate::common::cache::base().join("provenance")
}

/// Default rebuild scratch (sysroot + build tree + source cache) for record
/// `record_sha`. Disk-backed under [`crate::common::cache::base`], never `/tmp`; overridden
/// by `--work`.
pub(super) fn default_work_dir(record_sha: &str) -> PathBuf {
    crate::common::cache::base().join("rebuild").join(&record_sha[..16.min(record_sha.len())])
}

thread_local! {
    static FETCHER: std::cell::RefCell<Option<Fetcher>> = const { std::cell::RefCell::new(None) };
}

/// Install a fetcher for the current command; the returned guard clears it on
/// drop so the thread-local never leaks past one invocation.
pub(super) struct FetcherGuard;

pub(super) fn set_fetcher(f: Fetcher) -> FetcherGuard {
    FETCHER.with(|slot| *slot.borrow_mut() = Some(f));
    FetcherGuard
}

impl Drop for FetcherGuard {
    fn drop(&mut self) {
        FETCHER.with(|slot| *slot.borrow_mut() = None);
    }
}

/// Make sure the cache-tree file at `path` is present and verified, fetching
/// it if not. Paths outside the tree (scratch sysroot, work dir), or any path
/// with no fetcher installed, are left to the natural filesystem read.
pub(super) fn ensure_fetched(path: &Path) -> Result<(), Error> {
    open_fetched(path).map(|_| ())
}

pub(super) fn only_normal_components(rel: &Path) -> bool {
    rel.components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Run `f` for a path under the installed fetcher's cache tree; `None` when
/// there is no fetcher or the path lies outside it.
fn in_cache_tree<T>(path: &Path, f: impl FnOnce(&Fetcher) -> Result<T, Error>) -> Result<Option<T>, Error> {
    FETCHER.with(|slot| {
        let borrow = slot.borrow();
        let Some(fetcher) = borrow.as_ref().filter(|f| path.starts_with(&f.tree_root)) else {
            return Ok(None);
        };
        if !path.strip_prefix(&fetcher.tree_root).is_ok_and(only_normal_components) {
            return Err(prov(format!(
                "path {} climbs out of the provenance cache root",
                path.display()
            )));
        }
        f(fetcher).map(Some)
    })
}

/// Fetch `path` and open what landed. The fetch verified the bytes as they
/// streamed; callers hash them again on read, since the file is reopened.
fn fetch_and_open(f: &Fetcher, path: &Path) -> Result<std::fs::File, Error> {
    f.fetch(path).map_err(|e| match e {
        FetchError::NotFound => Error::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "not on repo server"),
        },
        FetchError::Other(m) => prov(m),
    })?;
    crate::common::cache::open_entry(path)
        .ok_or_else(|| prov(format!("{} is not a regular file after its fetch", path.display())))
}

/// `file` rewound, if it is what `path` names: a content-addressed name must
/// hash to itself; a named file (pkg-meta, provenance.toml) is checked by its
/// reader against the signed record instead.
fn verified(mut file: std::fs::File, path: &Path) -> Option<std::fs::File> {
    use std::io::Seek;
    if let Some(expected) = sha_named(path) {
        let mut h = Sha256::new();
        std::io::copy(&mut file, &mut h).ok()?;
        if hex::encode(h.finalize()) != expected {
            return None;
        }
        file.rewind().ok()?;
    }
    Some(file)
}

/// The cache-tree file at `path`, opened, verified and marked used, fetching
/// it on a miss. Only a regular file at `path` itself is ever read: a symlink
/// is never followed and a FIFO or device never opened, since either could
/// block or never end. Anything else there -- a truncated blob from an older
/// client, a link, a special file -- is a miss, and the fetch renames a real
/// file over it, so a poisoned cache self-heals rather than failing every run.
///
/// `None` means "not ours, open it yourself": no fetcher, or a path outside
/// the cache tree.
pub(super) fn open_fetched(path: &Path) -> Result<Option<std::fs::File>, Error> {
    in_cache_tree(path, |f| {
        if let Some(file) = crate::common::cache::open_entry(path).and_then(|file| verified(file, path)) {
            crate::common::cache::mark_used(&file);
            return Ok(file);
        }
        let file = fetch_and_open(f, path)?;
        verified(file, path).ok_or_else(|| prov(format!("{} changed after its fetch", path.display())))
    })
}

/// [`open_fetched`], read whole. The digest is checked on the bytes in hand
/// rather than by a second pass over the file: on a package whose pinned
/// inputs run to gigabytes, reading every entry twice is the difference
/// between seconds and minutes.
pub(super) fn ensure_fetched_bytes(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    let read_whole = |mut file: std::fs::File| -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        sha_named(path)
            .is_none_or(|expected| sha256_hex(&bytes) == expected)
            .then_some(bytes)
    };
    in_cache_tree(path, |f| {
        if let Some(file) = crate::common::cache::open_entry(path) {
            crate::common::cache::mark_used(&file);
            if let Some(bytes) = read_whole(file) {
                return Ok(bytes);
            }
        }
        read_whole(fetch_and_open(f, path)?)
            .ok_or_else(|| prov(format!("{} changed after its fetch", path.display())))
    })
}

/// Copy source `sha` from the sources/ store at `blob` to `dst`, streamed and
/// hashed on the way: a source tarball is often the largest file a command
/// here reads, and is never held in memory. `dst` appears only once it matched.
pub(super) fn copy_source(blob: &Path, sha: &str, dst: &Path) -> Result<(), Error> {
    // MISSING is the archive's fault and ur-test files it as a finding; a
    // local failure (a full disk under the cache) must not read as one.
    let unreadable = |e: Error| {
        let absent = matches!(&e, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound);
        let what = if absent { "MISSING from" } else { "unreadable from" };
        prov(format!("source {} {what} sources/ ({}): {e}", abbrev(sha), blob.display()))
    };
    let mut src = match open_fetched(blob) {
        Ok(Some(f)) => f,
        Ok(None) => std::fs::File::open(blob)
            .map_err(|source| unreadable(Error::Io { path: blob.to_path_buf(), source }))?,
        Err(e) => return Err(unreadable(e)),
    };
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    let (tmp, mut out) = crate::common::cache::temp_beside(dst).map_err(io(dst))?;
    let result = (|| {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(blob)(e)),
            };
            h.update(&buf[..n]);
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(io(&tmp))?;
        }
        let got = hex::encode(h.finalize());
        if got != sha {
            return Err(prov(format!(
                "source {} in sources/ hashes to {} (corrupt)",
                abbrev(sha),
                abbrev(&got)
            )));
        }
        std::fs::rename(&tmp, dst).map_err(io(dst))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The sha256 of the file at `path`, streamed, fetching a cache-tree miss. A
/// digest-named cache-tree file was just hashed to its own name by
/// [`open_fetched`], so that name is the answer rather than a second pass.
pub(super) fn sha256_of(path: &Path) -> Result<String, Error> {
    let mut f = match open_fetched(path)? {
        Some(f) => match sha_named(path) {
            Some(sha) => return Ok(sha),
            None => f,
        },
        None => std::fs::File::open(path).map_err(|source| Error::Io { path: path.to_path_buf(), source })?,
    };
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).map_err(|source| Error::Io { path: path.to_path_buf(), source })?;
    Ok(hex::encode(h.finalize()))
}

/// Run a provenance subcommand, then trim the fetch cache it filled to
/// `budget`, whether it succeeded or not.
pub(super) fn with_cache_trim<T>(budget: u64, run: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    let result = run();
    let (n, freed) = crate::common::cache::trim_tree_to_budget(&[&provenance_cache_dir()], budget);
    if n > 0 {
        crate::common::verbose::log(
            1,
            format!("provenance cache: dropped {n} file(s) ({})", crate::common::units::human_bytes(freed)),
        );
    }
    result
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, Error> {
    if let Some(bytes) = ensure_fetched_bytes(path)? {
        return Ok(bytes);
    }
    std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn read_to_string(path: &Path) -> Result<String, Error> {
    // Through `read` so a re-hashed blob is not read a third time. The
    // invalid-UTF-8 error keeps the shape `fs::read_to_string` gave it.
    let bytes = read(path)?;
    String::from_utf8(bytes).map_err(|_| Error::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ),
    })
}

/// Fetching manifest read: like [`read_manifest`](crate::common::repo::read_manifest) but pulls the pkg-meta
/// from the repo server first when a fetcher is installed and the file is
/// absent.
pub(super) fn read_manifest(path: &Path) -> Result<pkg_format::Manifest, Error> {
    let bytes = read(path)?;
    pkg_format::parse(&bytes).map_err(|e| {
        schema_refusal(&path.display().to_string(), &e).unwrap_or_else(|| Error::Manifest {
            path: path.to_path_buf(),
            source: Box::new(e),
        })
    })
}
