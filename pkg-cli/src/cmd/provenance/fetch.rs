//! Fetch-on-demand: provenance inputs pulled into a content-addressed cache
//! as a verify or rebuild first reads them.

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

    pub(super) fn fetch(&self, path: &Path) -> Result<(), FetchError> {
        let url = self.url_for(path)?;
        crate::common::verbose::log(3, format!("GET {url}"));
        let agent = pkg_fetch_blob::http_agent(&url).map_err(|e| FetchError::Other(e.to_string()))?;
        let bytes = match agent.get(&url).call() {
            Ok(resp) => {
                // A rebuild pulls source tarballs and payloads, which are the
                // large fetches in this command; Content-Length is what turns
                // the line into a percentage rather than a rising number.
                let size = resp
                    .header("Content-Length")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let label = url.rsplit('/').next().unwrap_or("").to_string();
                let mut buf = Vec::new();
                crate::common::progress::named_reader(label, size, resp.into_reader())
                    .read_to_end(&mut buf)
                    .map_err(|e| FetchError::Other(format!("read body {url}: {e}")))?;
                buf
            }
            Err(ureq::Error::Status(404, _)) => return Err(FetchError::NotFound),
            Err(e) => return Err(FetchError::Other(format!("GET {url}: {e}"))),
        };
        // A content-addressed store file (data/, provenance/, sources/,
        // recipes/) is named by its sha256; verify the fetched bytes hash to it
        // so a truncated or corrupt transfer fails HERE with a clear message
        // instead of a downstream "incomplete frame" at zstd time -- and never
        // gets cached as a poisoned blob.
        if let Some(expected) = sha_named(path) {
            let got = sha256_hex(&bytes);
            if got != expected {
                return Err(FetchError::Other(format!(
                    "{url}: fetched {} bytes hashing to {} but the store names it {} \
                     (truncated or corrupt transfer)",
                    bytes.len(),
                    abbrev(&got),
                    abbrev(&expected)
                )));
            }
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                FetchError::Other(format!("cache dir {}: {e}", parent.display()))
            })?;
        }
        // Atomic: write a sibling temp then rename, so an interrupted fetch
        // never leaves a partial file a later run would trust.
        let tmp = path.with_extension("fetch-tmp");
        std::fs::write(&tmp, &bytes)
            .map_err(|e| FetchError::Other(format!("cache write {}: {e}", tmp.display())))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| FetchError::Other(format!("cache commit {}: {e}", path.display())))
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

/// If a fetcher is installed and `path` is an absent file UNDER the cache tree,
/// fetch it. Paths outside the tree (scratch sysroot, work dir) are left to the
/// natural filesystem read, so rebuild's non-repo reads are unaffected. A
/// content-addressed cache entry that no longer hashes to its name (a
/// truncated blob left by an older client) is dropped and re-fetched, so a
/// poisoned cache self-heals rather than failing every run.
pub(super) fn ensure_fetched(path: &Path) -> Result<(), Error> {
    ensure_fetched_bytes(path).map(|_| ())
}

/// The body of [`ensure_fetched`], handing back the bytes when the integrity
/// check had to read them anyway.
///
/// A content-addressed cache entry is re-hashed on every read, which means
/// reading it; the caller then read it a second time. That doubles the I/O of
/// every verify, and on a package whose pinned inputs run to gigabytes --
/// anything floored on clang or llvm -- it is the difference between seconds
/// and minutes. Returning the bytes costs an allocation the caller was about
/// to make regardless.
///
/// `None` means "not read here, read it yourself": no fetcher, a path outside
/// the cache tree, a name that is not a content address (a pkg-meta), or a
/// blob that was just fetched.
pub(super) fn only_normal_components(rel: &Path) -> bool {
    rel.components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

pub(super) fn ensure_fetched_bytes(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    FETCHER.with(|slot| {
        let borrow = slot.borrow();
        let Some(f) = borrow.as_ref().filter(|f| path.starts_with(&f.tree_root)) else {
            return Ok(None);
        };
        if !path.strip_prefix(&f.tree_root).is_ok_and(only_normal_components) {
            return Err(prov(format!(
                "path {} climbs out of the provenance cache root",
                path.display()
            )));
        }
        if path.exists() {
            match sha_named(path) {
                Some(expected) => match std::fs::read(path) {
                    Ok(bytes) if sha256_hex(&bytes) == expected => return Ok(Some(bytes)),
                    // Unreadable or no longer hashing to its own name: a
                    // truncated blob from an older client. Drop it and refetch
                    // rather than failing every run from here on.
                    _ => {
                        let _ = std::fs::remove_file(path);
                    }
                },
                None => return Ok(None),
            }
        }
        f.fetch(path).map_err(|e| match e {
            FetchError::NotFound => Error::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "not on repo server"),
            },
            FetchError::Other(m) => prov(m),
        })?;
        Ok(None)
    })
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
    pkg_format::parse(&bytes).map_err(|e| Error::Manifest {
        path: path.to_path_buf(),
        source: Box::new(e),
    })
}
