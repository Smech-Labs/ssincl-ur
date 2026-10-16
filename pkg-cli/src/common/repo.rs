use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_resolve::{PackageId, RepoIndex};

use crate::cmd::Error;
use crate::common::index_cache;

/// How much of each manifest an index build needs to read.
///
/// A published manifest is almost entirely its `[[files]]` table -- 108 MiB
/// of Common's 113 MiB current set -- and resolution reads almost none of it.
/// Every loader here takes a facet so the choice is made by the command, at
/// the call site, rather than being a property of the repo.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Facet {
    /// Every file entry, fully validated. Required to lay files down, to
    /// answer a `--file` query, and to hash a manifest's canonical bytes.
    /// Anything that writes to `pkg-state` needs this.
    Full,
    /// What planning reads: the header, payload ref, deps, license and meta,
    /// plus only the file entries resolution itself inspects. Cheap, and
    /// never grounds to install -- see [`pkg_format::parse_head`].
    Resolve,
}

/// The file entries a resolve-facet index keeps, which is now a *published*
/// contract rather than a client choice -- see
/// [`pkg_format::index::retains_file`], and the module docs there for why.
///
/// An absolute `interp:` key naming something outside those dirs would not be
/// answerable from this set; [`interp_beyond_bindirs`] catches that case and
/// the caller rebuilds at [`Facet::Full`]. No such key exists in the published
/// chain today -- all 135 interp requires in Common name a `/usr/bin` path or
/// a bare basename.
fn resolution_relevant(path: &str) -> bool {
    pkg_format::index::retains_file(path)
}

/// Absolute `interp:` requires in `idx` that a [`Facet::Resolve`] index cannot
/// answer, because the file that would satisfy them was elided. Empty in
/// practice; the fallback exists so a future shebang pointing at, say,
/// `/opt/thing/bin/lua` degrades to a slow correct answer rather than a wrong
/// fast one.
pub fn interp_beyond_bindirs(idx: &RepoIndex) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for m in idx.manifests() {
        for cap in m.deps.requires.keys() {
            if cap.namespace.as_str() == "interp"
                && cap.name.starts_with('/')
                && !resolution_relevant(&cap.name)
            {
                out.insert(cap.name.clone());
            }
        }
    }
    out.into_iter().collect()
}

/// Build a [`RepoIndex`] by walking `repo_dir`.
///
/// Two layouts are accepted in the same call:
///
/// - **Canonical** (per `docs/design/repo.md`): manifests live at
///   `<repo_dir>/pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
///   This is what dispatcher's `FilesystemPublisher` writes, so
///   pointing `pkg --repo` at a published stage-repo root just
///   works.
///
/// - **Flat dev layout**: manifests live directly under `<repo_dir>`
///   as `*.toml` / `*.pkg-meta` files. Used by existing pkg-cli
///   tests and ad-hoc local fixtures.
///
/// Both are scanned in the same call; a missing `<repo_dir>/pkgs/`
/// makes the canonical walk a no-op, an empty flat layer means the
/// canonical walk is the sole contributor.
pub fn load(repo_dir: &Path, facet: Facet) -> Result<RepoIndex, Error> {
    load_walk(repo_dir, facet, false)
}

/// Walk the whole tree the way [`load`] does, but for a current set: without
/// a pointer every build on disk is a candidate, so an unreadable one is an
/// error rather than a build quietly left out of sole-or-refuse.
fn load_walk(repo_dir: &Path, facet: Facet, strict: bool) -> Result<RepoIndex, Error> {
    let mut idx = RepoIndex::new();
    if !repo_dir.exists() {
        return Ok(idx);
    }
    load_flat(repo_dir, &mut idx, facet)?;
    let pkgs_root = repo_dir.join("pkgs");
    if pkgs_root.is_dir() {
        if strict {
            for m in read_manifests_strict(&pkg_metas_under(&pkgs_root)?, facet)? {
                idx.insert(m);
            }
        } else {
            load_canonical(&pkgs_root, &mut idx, facet)?;
        }
    }
    Ok(idx)
}

/// A current-only index plus the packages a pointerless repo refused to
/// resolve. `index` carries at most the current N-V-R per package id; any
/// id a signer-less repo holds at several coexisting N-V-Rs is absent from
/// it and recorded in `ambiguous` (id -> the version-release strings on
/// disk) so a command that needs one can refuse loudly instead of guessing.
pub struct CurrentLoad {
    pub index: RepoIndex,
    pub ambiguous: BTreeMap<PackageId, Vec<String>>,
    /// The pin file the current set was built from, if one was.
    pub pin_source: Option<PathBuf>,
}

/// Build a current-only [`RepoIndex`] honoring the named-pointer discipline
/// (`docs/design/downgrades.md`): current is the pointer, never a max over
/// the content store.
///
/// - `<repo_dir>/metadata/targets.json` present -> index only the pkg-meta
///   paths that signed pointer names (the current set), mirroring the TUF
///   remote path's `targets.json` handling.
/// - absent (a signer-less scratch/closure/dev/bootstrap repo, or the flat
///   dev layout) -> no pointer exists, so resolve per name by sole-or-refuse:
///   a package present at exactly one N-V-R is indexed; one present at several
///   coexisting N-V-Rs is refused (recorded in `ambiguous`, absent from
///   `index`), never picked by comparison. Mirrors the dispatcher's
///   `sole_unpinned_nvr` rule.
pub fn load_current(repo_dir: &Path, facet: Facet) -> Result<CurrentLoad, Error> {
    let targets_path = repo_dir.join("metadata").join("targets.json");
    if targets_path.is_file() {
        return Ok(CurrentLoad {
            index: load_pointer(repo_dir, &targets_path, facet)?,
            ambiguous: BTreeMap::new(),
            pin_source: None,
        });
    }
    let full = load_walk(repo_dir, facet, true)?;
    let mut index = RepoIndex::new();
    let mut ambiguous: BTreeMap<PackageId, Vec<String>> = BTreeMap::new();
    for id in full.ids() {
        let candidates = full.candidates(id);
        let nvrs: BTreeSet<(String, u32)> = candidates
            .iter()
            .map(|m| (m.package.version.clone(), m.package.release))
            .collect();
        if nvrs.len() <= 1 {
            for m in candidates {
                index.insert(m.clone());
            }
        } else {
            ambiguous.insert(
                id.clone(),
                nvrs.iter().map(|(v, r)| format!("{v}-{r}")).collect(),
            );
        }
    }
    Ok(CurrentLoad {
        index,
        ambiguous,
        pin_source: None,
    })
}

/// Tiered current-pointer resolution for `pkg upgrade`, honoring the
/// documented client order (`docs/design/repo.md`): the blessed,
/// release-signed `metadata/pins.json` wins, then the stage-signed
/// `metadata/provisional_pins.json`, then the `metadata/targets.json` TUF
/// pointer, then sole-or-refuse (see [`load_current`]).
///
/// `provisional = true` skips the blessed tier so the caller deliberately
/// converges onto the staged leading edge (`provisional_pins.json`), matching
/// `pkg upgrade --provisional`.
///
/// A pin file (`{ "pins": { name: { version, release } } }`) names one current
/// N-V-R per package *name*; every subpkg of that name at that N-V-R is the
/// current set. Pins carry no ambiguity -- they are the authoritative pointer.
pub fn load_current_tiered(
    repo_dir: &Path,
    provisional: bool,
    facet: Facet,
) -> Result<CurrentLoad, Error> {
    match pin_tier(repo_dir, provisional)? {
        Some(pins) => Ok(CurrentLoad {
            index: load_from_pins(repo_dir, &pins, facet)?,
            ambiguous: BTreeMap::new(),
            pin_source: Some(pins),
        }),
        None => load_current(repo_dir, facet),
    }
}

/// Which pin file a local repo's current set comes from: the blessed
/// `metadata/pins.json` unless `provisional`, else the staged
/// `metadata/provisional_pins.json`. A file that exists but cannot be read is
/// still chosen, so reading it fails rather than silently falling a tier.
pub fn pin_tier(repo_dir: &Path, provisional: bool) -> Result<Option<PathBuf>, Error> {
    let meta = repo_dir.join("metadata");
    let blessed = (!provisional).then(|| meta.join("pins.json"));
    for path in blessed.into_iter().chain([meta.join("provisional_pins.json")]) {
        match std::fs::metadata(&path) {
            Ok(_) => return Ok(Some(path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(Error::Io { path, source }),
        }
    }
    Ok(None)
}

/// Build a current-only [`RepoIndex`] from a pin file. Each pin names a current
/// N-V-R for a package *name*; every subpkg of that name at that N-V-R is the
/// current set. A pinned name with no matching build on disk is omitted (the
/// repo lags -- the pin will resolve once the build lands), never errored,
/// since a pin is name-level rather than a concrete target key.
///
/// Only the pinned builds are read. Walking the whole tree and filtering
/// afterwards parses every superseded N-V-R to answer a question about the
/// current ones -- on the live Base repo that is 19,029 manifests (350 MiB) to
/// select 1,862, about 10s of pure TOML parsing. It also makes one unparseable
/// manifest anywhere in history fail every command, which is how a typo in a
/// long-superseded ca-trust build took out the whole local path.
fn load_from_pins(repo_dir: &Path, pins_path: &Path, facet: Facet) -> Result<RepoIndex, Error> {
    // Flat dev layout (no pkgs/): no canonical paths to resolve against, and
    // such fixtures are tiny, so the walk-and-filter shape is fine there.
    let pkgs_root = repo_dir.join("pkgs");
    if !pkgs_root.is_dir() {
        let pins = read_pin_file(pins_path)?;
        let full = load(repo_dir, facet)?;
        let mut idx = RepoIndex::new();
        for id in full.ids() {
            let Some(pin) = pins.get(&id.name) else {
                continue;
            };
            for m in full.candidates(id) {
                if m.package.version == pin.0 && m.package.release == pin.1 {
                    idx.insert(m.clone());
                }
            }
        }
        return Ok(idx);
    }

    cached(repo_dir, pins_path, facet, "pins", || {
        let pins = read_pin_file(pins_path)?;
        let mut wanted = Vec::new();
        for (name, (version, release)) in &pins {
            // The pin file is unsigned local input, and each name becomes a path.
            if !repo_layout::is_safe_path_component(name) {
                return Err(Error::Manifest {
                    path: pins_path.to_path_buf(),
                    source: format!("pin names an unsafe package name {name:?}").into(),
                });
            }
            let name_dir = pkgs_root.join(name);
            if !name_dir.is_dir() {
                continue;
            }
            for path in pkg_metas_under(&name_dir)? {
                // The subpkg is variable-depth, so anchor version/release/arch off
                // the pkg-meta leaf -- repo-layout owns that parse.
                let Some(rel) = path.strip_prefix(repo_dir).ok().and_then(Path::to_str) else {
                    continue;
                };
                let Some(t) = repo_layout::parse_pkgs_target_key(rel) else {
                    continue;
                };
                if t.version == *version && t.release == release.to_string() {
                    wanted.push(path);
                }
            }
        }
        // Worth its own line: on a cache miss the walk is about half the build,
        // and it is the half a hit skips entirely.
        crate::common::verbose::log(
            2,
            format!(
                "pins {}: {} current manifest(s) selected",
                repo_dir.display(),
                wanted.len()
            ),
        );
        Ok(wanted)
    })
}

fn read_pin_file(pins_path: &Path) -> Result<BTreeMap<String, (String, u32)>, Error> {
    #[derive(serde::Deserialize)]
    struct PinFile {
        pins: BTreeMap<String, PinEntry>,
    }
    #[derive(serde::Deserialize)]
    struct PinEntry {
        version: String,
        release: u32,
    }
    let bytes = std::fs::read(pins_path).map_err(|e| Error::Io {
        path: pins_path.to_path_buf(),
        source: e,
    })?;
    let pf: PinFile = serde_json::from_slice(&bytes).map_err(|e| Error::Manifest {
        path: pins_path.to_path_buf(),
        source: Box::new(e),
    })?;
    Ok(pf
        .pins
        .into_iter()
        .map(|(n, e)| (n, (e.version, e.release)))
        .collect())
}

/// Every `pkg-meta` at any depth under `dir`. Paths only -- nothing is parsed
/// here, so an unreadable manifest costs nothing unless it is actually wanted.
fn pkg_metas_under(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| Error::Io {
            path: d.clone(),
            source: e,
        })? {
            let entry = entry.map_err(|e| Error::Io {
                path: d.clone(),
                source: e,
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|e| Error::Io {
                path: path.clone(),
                source: e,
            })?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() && path.file_name().is_some_and(|s| s == "pkg-meta") {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// Read `metadata/targets.json` (a signed TUF `targets` envelope) and index
/// only the pkg-meta paths it names -- the current set. A named pkg-meta
/// missing from disk is a repo inconsistency and errors loudly rather than
/// being skipped.
fn load_pointer(repo_dir: &Path, targets_path: &Path, facet: Facet) -> Result<RepoIndex, Error> {
    cached(repo_dir, targets_path, facet, "targets", || select_pointer(repo_dir, targets_path))
}

/// The pkg-meta paths the signed pointer names as current.
fn select_pointer(repo_dir: &Path, targets_path: &Path) -> Result<Vec<PathBuf>, Error> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        signed: pkg_tuf::Targets,
    }
    let bytes = std::fs::read(targets_path).map_err(|e| Error::Io {
        path: targets_path.to_path_buf(),
        source: e,
    })?;
    let env: Envelope = serde_json::from_slice(&bytes).map_err(|e| Error::Manifest {
        path: targets_path.to_path_buf(),
        source: Box::new(e),
    })?;
    // current.json holds the set once the repo has rolled under the split;
    // before that targets.json still carries the keys. Reading only
    // targets.json indexes an empty repo rather than reporting anything.
    let current_path = repo_dir.join(pkg_tuf::CURRENT_TARGET_KEY);
    let current_json = match std::fs::read(&current_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => return Err(Error::Io { path: current_path, source }),
    };
    let current = pkg_tuf::current_set(&env.signed, current_json.as_deref()).map_err(|e| {
        Error::Manifest {
            path: repo_dir.join(pkg_tuf::CURRENT_TARGET_KEY),
            source: Box::new(e),
        }
    })?;
    Ok(current
        .keys()
        .filter(|k| pkg_tuf::is_pkg_meta_key(k))
        .map(|k| repo_dir.join(k))
        .collect())
}

/// The index of the manifests a pointer names, through the index cache. A
/// whole hit never calls `select`; otherwise its paths are parsed, reusing
/// what the cache still holds, and stored when the set is worth caching.
fn cached(
    repo_dir: &Path,
    pointer: &Path,
    facet: Facet,
    label: &str,
    select: impl FnOnce() -> Result<Vec<PathBuf>, Error>,
) -> Result<RepoIndex, Error> {
    let lookup = published_key(repo_dir, pointer, facet);
    let reusable = match lookup.as_ref().and_then(|l| index_cache::load(l, label)) {
        Some(index_cache::Hit::Whole(manifests, _)) => {
            return Ok(RepoIndex::from_manifests(manifests))
        }
        Some(index_cache::Hit::Reusable(map)) => Some(map),
        None => None,
    };
    let wanted = select()?;
    let (tokens, manifests) = read_or_reuse(&wanted, facet, reusable, label)?;
    if manifests.len() >= index_cache::MIN_MANIFESTS {
        if let Some(lookup) = lookup {
            index_cache::store(&lookup, &tokens, &[], &manifests, label);
        }
    }
    // Insertion order is preserved by the cache encoding, so a hit
    // reproduces the candidate ordering the parse produced.
    Ok(RepoIndex::from_manifests(manifests))
}

fn load_flat(dir: &Path, idx: &mut RepoIndex, facet: Facet) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir).map_err(|e| Error::Io {
        path: dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| Error::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "toml" && ext != "pkg-meta" {
            continue;
        }
        idx.insert(read_manifest_facet(&path, facet)?);
    }
    Ok(())
}

fn load_canonical(pkgs_root: &Path, idx: &mut RepoIndex, facet: Facet) -> Result<(), Error> {
    let paths = pkg_metas_under(pkgs_root)?;
    for (path, m) in paths.iter().zip(read_manifests(&paths, facet)) {
        // A single malformed manifest must not brick every command that walks
        // history: a long-superseded ca-trust build with a typo'd homepage
        // took out the whole local path this way. Current-set loads never
        // come through here, and a superseded bad build is what to skip.
        match m {
            Ok(m) => idx.insert(m),
            Err(e) => {
                crate::common::progress::clear();
                eprintln!(
                    "warning: skipping unreadable manifest {}: {e}",
                    path.display()
                )
            }
        }
    }
    Ok(())
}

/// Parse `paths` into manifests, **in input order**, across a small thread
/// pool. Order is load-bearing: `RepoIndex::candidates` hands back its
/// `Vec<Manifest>` in insertion order, so a reordered parse is a reordered
/// candidate list.
///
/// Parsing is essentially the whole cost of building an index -- Common is
/// 113 MiB of TOML across 19,189 current manifests, and TOML parses at
/// roughly 20 MiB/s -- and each file is independent, so this is the one place
/// where spending cores buys seconds. It scales sub-linearly (allocator
/// contention, not CPU): on 16 cores a Common+Base chain index goes 6.8s ->
/// 2.3s. At [`Facet::Resolve`] most of those bytes are never parsed at all,
/// which is the larger factor and the one that keeps scaling.
///
/// Results come back one per input path so the caller owns the failure
/// policy: the current-set loaders propagate the first error, the history
/// walk skips a bad manifest with a warning.
fn read_manifests(paths: &[PathBuf], facet: Facet) -> Vec<Result<Manifest, Error>> {
    let n = paths.len();
    let workers = std::thread::available_parallelism()
        .map_or(1, |w| w.get())
        .min(n);
    // Below these the thread setup costs more than the parse it saves.
    if n < PARALLEL_PARSE_MIN || workers < 2 {
        return paths
            .iter()
            .map(|p| read_manifest_facet(p, facet))
            .collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    // Work-stealing off one counter rather than fixed chunks: manifests differ
    // in size by two orders of magnitude, so a static split leaves the thread
    // that drew the big ones running alone at the end.
    let per_worker: Vec<Vec<(usize, Result<Manifest, Error>)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= n {
                            return mine;
                        }
                        mine.push((i, read_manifest_facet(&paths[i], facet)));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("manifest parse worker panicked"))
            .collect()
    });
    let mut out: Vec<Option<Result<Manifest, Error>>> = (0..n).map(|_| None).collect();
    for (i, r) in per_worker.into_iter().flatten() {
        out[i] = Some(r);
    }
    out.into_iter()
        .map(|r| r.expect("every index was assigned exactly once"))
        .collect()
}

/// [`read_manifests`], failing on the first unreadable manifest in input
/// order. What every current-set loader wants: the pointer named these, so
/// one that will not parse is a broken repo, not a skippable oddity.
fn read_manifests_strict(paths: &[PathBuf], facet: Facet) -> Result<Vec<Manifest>, Error> {
    read_manifests(paths, facet).into_iter().collect()
}

/// The index-cache key for a *published* local repo, or `None` for one that
/// cannot be keyed safely.
///
/// It has to be answerable without walking `pkgs/`, because on Common that
/// walk is the expensive half -- 0.56s of a 0.66s index build once the parse
/// is cached, since selecting the current set means enumerating every
/// superseded N-V-R too. So the key is the repo's own metadata: the pointer
/// file the caller resolved through, plus `targets.json`, which the publisher
/// re-rolls on every publish and which enumerates the current set with a
/// hash per manifest.
///
/// That trusts a published repo to move its metadata when its content moves,
/// which is the contract `docs/design/repo.md` states (a pkg-meta is
/// immutable once published, and a roll rewrites the pointer). A repo with no
/// `targets.json` -- a signer-less scratch tree, a dev fixture, anything
/// hand-assembled -- gets `None` and is walked and parsed every time, which
/// is the right answer for a tree somebody edits in place.
fn published_key(repo_dir: &Path, pointer: &Path, facet: Facet) -> Option<index_cache::Lookup> {
    let targets = std::fs::read(repo_dir.join("metadata").join("targets.json")).ok()?;
    // The slot: one per repo per pointer tier per facet, so a roll overwrites
    // rather than accumulating an entry per publish.
    let mut lineage = index_cache::Key::new("local-published", facet);
    lineage.push(repo_dir.as_os_str().as_encoded_bytes());
    lineage.push(pointer.file_name()?.as_encoded_bytes());
    // What it was built from.
    let mut exact = index_cache::Key::new("local-published-exact", facet);
    exact.push(repo_dir.as_os_str().as_encoded_bytes());
    exact.push(&std::fs::read(pointer).ok()?);
    exact.push(&targets);
    Some(index_cache::Lookup {
        lineage,
        exact: exact.hex(),
    })
}

/// A source file's reuse token: its path with the length and mtime the walk
/// already stat'd. A published pkg-meta is immutable, so this changes exactly
/// when the file is a different file.
fn file_token(path: &Path) -> String {
    let (len, mtime) = std::fs::metadata(path)
        .map(|m| {
            let t = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            (m.len(), t)
        })
        .unwrap_or((0, 0));
    format!("{}\0{len}\0{mtime}", path.display())
}

/// Parse `paths`, taking whatever `reusable` already holds by token. Returns
/// the manifests in input order alongside their tokens, ready to store.
fn read_or_reuse(
    paths: &[PathBuf],
    facet: Facet,
    reusable: Option<std::collections::HashMap<String, Manifest>>,
    label: &str,
) -> Result<(Vec<String>, Vec<Manifest>), Error> {
    let tokens: Vec<String> = paths.iter().map(|p| file_token(p)).collect();
    let Some(mut reusable) = reusable else {
        return Ok((tokens, read_manifests_strict(paths, facet)?));
    };
    // Parse only what moved. On a repo that published one package that is one
    // manifest instead of nineteen thousand.
    let fresh: Vec<PathBuf> = paths
        .iter()
        .zip(&tokens)
        .filter(|(_, t)| !reusable.contains_key(*t))
        .map(|(p, _)| p.clone())
        .collect();
    crate::common::verbose::log(
        2,
        format!(
            "index cache {label}: reusing {} manifest(s), parsing {}",
            paths.len() - fresh.len(),
            fresh.len()
        ),
    );
    let mut parsed = read_manifests_strict(&fresh, facet)?.into_iter();
    let mut out = Vec::with_capacity(paths.len());
    for t in &tokens {
        match reusable.remove(t) {
            Some(m) => out.push(m),
            None => out.push(parsed.next().expect("one parse per token not reused")),
        }
    }
    Ok((tokens, out))
}

/// Manifest count below which parsing stays on the calling thread.
const PARALLEL_PARSE_MIN: usize = 64;

/// Parse manifest bytes at `facet`. The single crossing from raw bytes to a
/// `Manifest` in this crate, so the choice is made in exactly one place.
pub fn parse_facet(bytes: &[u8], facet: Facet) -> Result<Manifest, pkg_format::Error> {
    match facet {
        Facet::Full => pkg_format::parse(bytes),
        // The published resolution index is built from exactly this, so a
        // client that parses locally and one that downloads an index get the
        // same entries. `facet` IS parse_head with `retains_file`.
        Facet::Resolve => pkg_format::index::facet(bytes),
    }
}

/// Read + parse one whole manifest.
pub fn read_manifest(path: &Path) -> Result<Manifest, Error> {
    read_manifest_facet(path, Facet::Full)
}

/// [`read_manifest`] at a chosen [`Facet`]. Every local index path funnels
/// through here, so it is where the `-vvv` per-manifest waterfall lives.
pub fn read_manifest_facet(path: &Path, facet: Facet) -> Result<Manifest, Error> {
    // Gated, not just discarded: this runs tens of thousands of times per
    // cold index build, and `format!` runs before `log` gets to drop it --
    // so an ungated call formatted 19,000 waterfall lines nobody asked for.
    let waterfall = crate::common::verbose::enabled(3);
    let t = waterfall.then(std::time::Instant::now);
    let bytes = std::fs::read(path).map_err(|e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let m = parse_facet(&bytes, facet).map_err(|e| Error::Manifest {
        path: path.to_path_buf(),
        source: Box::new(e),
    })?;
    if let Some(t) = t {
        crate::common::verbose::log(
            3,
            format!(
                "read {} ({} byte(s), {:.4}s)",
                path.display(),
                bytes.len(),
                t.elapsed().as_secs_f64()
            ),
        );
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature,
    };

    fn fixture(name: &str, ver: &str) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: ver.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: Vec::new(),
            },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/share/{}/marker", name),
                mode: 0o644,
                sha256: "11".repeat(32),
                size: 0,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn write_canonical(root: &Path, m: &Manifest) -> PathBuf {
        let dir = root
            .join("pkgs")
            .join(&m.package.name)
            .join(&m.package.subpkg)
            .join(&m.package.version)
            .join(m.package.release.to_string())
            .join(&m.package.arch);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pkg-meta");
        std::fs::write(&p, pkg_format::canonical_bytes(m)).unwrap();
        p
    }

    /// The predicate is the contract between this crate and pkg-resolve's
    /// `provides_interp`: exactly the paths that function can match.
    #[test]
    fn resolution_relevant_is_the_canonical_path_dirs_only() {
        assert!(resolution_relevant("/usr/bin/python3"));
        assert!(resolution_relevant("/usr/sbin/nologin"));
        assert!(!resolution_relevant("/usr/bin/nested/thing"));
        assert!(!resolution_relevant("/usr/libexec/helper"));
        assert!(!resolution_relevant("/usr/share/doc/README"));
        assert!(!resolution_relevant("/opt/thing/bin/lua"));
    }

    fn with_interp_require(name: &str, key: &str) -> Manifest {
        let mut m = fixture(name, "1.0.0");
        m.deps
            .requires
            .insert(pkg_format::Capability::interp(key), String::new());
        m
    }

    #[test]
    fn interp_beyond_bindirs_ignores_what_a_head_index_can_answer() {
        let mut idx = RepoIndex::new();
        idx.insert(with_interp_require("a", "/usr/bin/sh"));
        idx.insert(with_interp_require("b", "/usr/sbin/nologin"));
        // A bare key is matched by basename under the bindirs, which the head
        // index retains, so it is answerable too.
        idx.insert(with_interp_require("c", "python3"));
        assert!(interp_beyond_bindirs(&idx).is_empty());
    }

    #[test]
    fn interp_beyond_bindirs_names_an_absolute_key_outside_them() {
        let mut idx = RepoIndex::new();
        idx.insert(with_interp_require("a", "/usr/bin/sh"));
        idx.insert(with_interp_require("d", "/opt/thing/bin/lua"));
        assert_eq!(
            interp_beyond_bindirs(&idx),
            vec!["/opt/thing/bin/lua".to_string()]
        );
    }

    /// The end-to-end property the facet rests on: resolution reaches the same
    /// answer whether the index kept every file entry or only the ones it
    /// reads. Interp (satisfied by shipping the interpreter) and a soname
    /// floor (satisfied by the realname in the file list) are the two ways
    /// a file entry can change a resolution outcome.
    #[test]
    fn resolve_facet_resolves_identically_to_full() {
        let tmp = tempfile::tempdir().unwrap();

        let mut interpreter = fixture("python3", "3.14.0");
        interpreter.files = vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/python3".into(),
                mode: 0o755,
                sha256: "22".repeat(32),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/share/python3/bulk".into(),
                mode: 0o644,
                sha256: "33".repeat(32),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
        ];

        let mut lib = fixture("libfoo", "1.0.0");
        lib.deps.provides.insert(
            pkg_format::Capability::soname("libfoo.so.1"),
            Default::default(),
        );
        lib.files = vec![FileEntry::Regular(RegularFile {
            path: "/usr/lib64/libfoo.so.1.2.3".into(),
            mode: 0o755,
            sha256: "44".repeat(32),
            size: 1,
            uid: 0,
            gid: 0,
            build_id: None,
        })];

        let mut app = fixture("app", "2.0.0");
        app.deps
            .requires
            .insert(pkg_format::Capability::interp("python3"), String::new());
        app.deps.requires.insert(
            pkg_format::Capability::interp("/usr/bin/python3"),
            String::new(),
        );
        app.deps.requires.insert(
            pkg_format::Capability::soname("libfoo.so.1"),
            ">=1.2".into(),
        );

        for m in [&interpreter, &lib, &app] {
            write_canonical(tmp.path(), m);
        }

        let goal = pkg_resolve::Goal::Install(pkg_resolve::PackageSpec::any(
            pkg_resolve::PackageId::new("app", "bin"),
        ));
        let solve = |facet| {
            let idx = load(tmp.path(), facet).unwrap();
            pkg_resolve::from_repo(&idx)
                .resolve(std::slice::from_ref(&goal))
                .map(|c| {
                    let mut ids: Vec<String> = c
                        .install
                        .iter()
                        .map(|s| format!("{}-{}", s.id, s.version))
                        .collect();
                    ids.sort();
                    ids
                })
                .map_err(|e| e.to_string())
        };
        let full = solve(Facet::Full);
        assert!(full.is_ok(), "full-facet resolution failed: {full:?}");
        assert_eq!(full, solve(Facet::Resolve));

        // And the elision really happened, or the assertion above is vacuous.
        let head = load(tmp.path(), Facet::Resolve).unwrap();
        let bulk = head
            .manifests()
            .flat_map(|m| m.files.iter().map(FileEntry::path))
            .any(|p| p == "/usr/share/python3/bulk");
        assert!(
            !bulk,
            "resolve facet kept a file entry resolution never reads"
        );
    }

    /// A soname floor met only by the realname in the file list. Eliding it
    /// would make the provider look bare, and a bare provider satisfies any
    /// floor -- so the failure mode is a silent yes, not a loud no.
    #[test]
    fn resolve_facet_keeps_an_unmet_soname_floor_unmet() {
        let tmp = tempfile::tempdir().unwrap();
        let mut lib = fixture("libfoo", "1.0.0");
        lib.deps.provides.insert(
            pkg_format::Capability::soname("libfoo.so.1"),
            Default::default(),
        );
        lib.files = vec![FileEntry::Regular(RegularFile {
            path: "/usr/lib64/libfoo.so.1.0.0".into(),
            mode: 0o755,
            sha256: "44".repeat(32),
            size: 1,
            uid: 0,
            gid: 0,
            build_id: None,
        })];
        let mut app = fixture("app", "2.0.0");
        app.deps.requires.insert(
            pkg_format::Capability::soname("libfoo.so.1"),
            ">=9.9".into(),
        );
        for m in [&lib, &app] {
            write_canonical(tmp.path(), m);
        }
        let goal = pkg_resolve::Goal::Install(pkg_resolve::PackageSpec::any(
            pkg_resolve::PackageId::new("app", "bin"),
        ));
        for facet in [Facet::Full, Facet::Resolve] {
            let idx = load(tmp.path(), facet).unwrap();
            assert!(
                pkg_resolve::from_repo(&idx)
                    .resolve(std::slice::from_ref(&goal))
                    .is_err(),
                "{facet:?}: a 1.0.0 realname must not satisfy a >=9.9 floor"
            );
        }
    }

    #[test]
    fn load_walks_canonical_pkgs_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libfoo", "1.0.0");
        write_canonical(tmp.path(), &m);

        let idx = load(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx
            .candidates(&id)
            .iter()
            .any(|m| m.package.version == "1.0.0"));
    }

    #[test]
    fn load_skips_a_malformed_manifest_and_indexes_the_rest() {
        // One long-superseded build has a typo'd homepage (the ca-trust class);
        // it must not brick the whole history walk. The valid build stays
        // visible; the bad one is skipped, and load() still succeeds.
        let tmp = tempfile::tempdir().unwrap();
        let good = fixture("libfoo", "1.2.0");
        write_canonical(tmp.path(), &good);
        // A malformed pkg-meta at a plausible canonical path.
        let bad_dir = tmp.path().join("pkgs/libfoo/bin/1.1.0/4/x86_64");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("pkg-meta"), b"this is not valid toml : : :").unwrap();

        let idx = load(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        let versions: Vec<&str> = idx
            .candidates(&id)
            .iter()
            .map(|m| m.package.version.as_str())
            .collect();
        assert_eq!(
            versions,
            ["1.2.0"],
            "good build indexed, malformed one skipped"
        );
    }

    #[test]
    fn a_pointerless_current_load_refuses_a_malformed_build() {
        // Without a pointer both builds are candidates; skipping the bad one
        // would make 1.2.0 look sole and install it instead of refusing.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.2.0"));
        let bad_dir = tmp.path().join("pkgs/libfoo/bin/1.3.0/1/x86_64");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("pkg-meta"), b"truncated = ").unwrap();
        for tiered in [false, true] {
            let r = if tiered {
                load_current_tiered(tmp.path(), false, Facet::Full)
            } else {
                load_current(tmp.path(), Facet::Full)
            };
            let err = r.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains("pkgs/libfoo/bin/1.3.0/1/x86_64/pkg-meta"), "tiered={tiered}: {err}");
        }
    }

    #[test]
    fn a_pin_naming_an_unsafe_package_name_is_refused() {
        for bad in ["/", "", "..", "a/b"] {
            let tmp = tempfile::tempdir().unwrap();
            write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
            let meta = tmp.path().join("metadata");
            std::fs::create_dir_all(&meta).unwrap();
            std::fs::write(
                meta.join("pins.json"),
                format!("{{\"pins\":{{\"{bad}\":{{\"version\":\"1.0.0\",\"release\":1}}}}}}"),
            )
            .unwrap();
            let err = load_current_tiered(tmp.path(), false, Facet::Full)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("pins.json") && err.contains("unsafe"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn load_finds_flat_and_canonical_in_one_call() {
        let tmp = tempfile::tempdir().unwrap();
        // Flat under root, canonical under pkgs/.
        let flat = fixture("libflat", "0.1.0");
        std::fs::write(
            tmp.path().join("libflat-0.1.0.toml"),
            pkg_format::canonical_bytes(&flat),
        )
        .unwrap();
        let canonical = fixture("libcanonical", "0.2.0");
        write_canonical(tmp.path(), &canonical);

        let idx = load(tmp.path(), Facet::Full).unwrap();
        let flat_id = pkg_resolve::PackageId::new("libflat", "bin");
        let canon_id = pkg_resolve::PackageId::new("libcanonical", "bin");
        assert!(idx
            .candidates(&flat_id)
            .iter()
            .any(|m| m.package.version == "0.1.0"));
        assert!(idx
            .candidates(&canon_id)
            .iter()
            .any(|m| m.package.version == "0.2.0"));
    }

    #[test]
    fn load_handles_missing_pkgs_subdir() {
        let tmp = tempfile::tempdir().unwrap();
        // Flat only; no pkgs/ subdir.
        let m = fixture("libfoo", "1.0.0");
        std::fs::write(
            tmp.path().join("libfoo.toml"),
            pkg_format::canonical_bytes(&m),
        )
        .unwrap();

        let idx = load(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx
            .candidates(&id)
            .iter()
            .any(|m| m.package.version == "1.0.0"));
    }

    #[test]
    fn load_flat_accepts_pkg_meta_extension() {
        // The flat scanner accepts both `.toml` and `.pkg-meta`. The
        // `.pkg-meta` case is the one published-stage-repo files use, and
        // it must be loaded, not skipped -- a regression that drops the
        // `.pkg-meta` arm of the extension filter would silently ignore
        // every dispatcher-published flat manifest.
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libmeta", "1.0.0");
        std::fs::write(
            tmp.path().join("libmeta.pkg-meta"),
            pkg_format::canonical_bytes(&m),
        )
        .unwrap();

        let idx = load(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libmeta", "bin");
        assert!(
            idx.candidates(&id)
                .iter()
                .any(|m| m.package.version == "1.0.0"),
            "a flat .pkg-meta manifest must be indexed"
        );
    }

    /// Write a signed-targets envelope naming exactly `keys` as current.
    /// Only the `.signed.targets` keys are read by the loader; the
    /// signatures array and TargetFile bodies are inert filler.
    fn write_targets_pointer(root: &Path, keys: &[&str]) {
        let entries: Vec<String> = keys
            .iter()
            .map(|k| format!("\"{k}\":{{\"length\":0,\"hashes\":{{}}}}"))
            .collect();
        let json = format!(
            "{{\"signed\":{{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\
             \"version\":1,\"expires\":\"2099-01-01T00:00:00Z\",\"targets\":{{{}}}}},\
             \"signatures\":[]}}",
            entries.join(",")
        );
        let meta = root.join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("targets.json"), json).unwrap();
    }

    #[test]
    fn load_current_honors_targets_pointer_over_higher_nvr() {
        // The openssl-3.5.6-vs-4.0.1 incident shape: both builds on disk, the
        // pointer names the LOWER one as current. The current index must carry
        // only the pointed N-V-R, never the max.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        write_targets_pointer(tmp.path(), &["pkgs/openssl/bin/3.5.6/1/x86_64/pkg-meta"]);

        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("openssl", "bin");
        let cands = loaded.index.candidates(&id);
        assert_eq!(cands.len(), 1, "pointer names exactly one current build");
        assert_eq!(cands[0].package.version, "3.5.6");
        assert!(loaded.ambiguous.is_empty());
    }

    #[test]
    fn load_current_pointer_skips_non_pkg_meta_keys() {
        // targets.json also carries metadata/archive.json (and provisional
        // pins) keys; only pkgs/.../pkg-meta targets are manifests.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        write_targets_pointer(
            tmp.path(),
            &[
                "pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta",
                "metadata/archive.json",
            ],
        );
        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert_eq!(loaded.index.candidates(&id).len(), 1);
    }

    /// A repo rolled under the split: targets.json pins only current.json,
    /// which names the current pkg-metas.
    fn write_split_pointer(root: &Path, current: &str) {
        write_targets_pointer(root, &["metadata/current.json"]);
        std::fs::write(root.join("metadata/current.json"), current).unwrap();
    }

    #[test]
    fn a_split_repo_takes_its_current_set_from_current_json() {
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        write_canonical(tmp.path(), &fixture("libfoo", "2.0.0"));
        write_split_pointer(
            tmp.path(),
            r#"{"schema":1,"targets":{"pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta":{"length":0,"hashes":{}}}}"#,
        );
        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let cands = loaded.index.candidates(&pkg_resolve::PackageId::new("libfoo", "bin"));
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].package.version, "1.0.0");

        write_split_pointer(tmp.path(), "{not json");
        match load_current(tmp.path(), Facet::Full) {
            Err(Error::Manifest { path, .. }) => assert!(path.ends_with("metadata/current.json")),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn a_flat_repo_with_pins_indexes_exactly_the_pinned_release() {
        let tmp = tempfile::tempdir().unwrap();
        for release in [1, 2] {
            let mut m = fixture("libfoo", "1.0");
            m.package.release = release;
            std::fs::write(
                tmp.path().join(format!("libfoo-{release}.toml")),
                pkg_format::canonical_bytes(&m),
            )
            .unwrap();
        }
        write_pins(tmp.path(), "pins.json", &[("libfoo", "1.0", 2)]);
        let loaded = load_current_tiered(tmp.path(), false, Facet::Full).unwrap();
        let cands = loaded.index.candidates(&pkg_resolve::PackageId::new("libfoo", "bin"));
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].package.release, 2);
    }

    #[test]
    fn an_unreadable_current_json_is_an_io_error_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        write_targets_pointer(tmp.path(), &["metadata/current.json"]);
        std::fs::create_dir_all(tmp.path().join("metadata/current.json")).unwrap();
        match load_current(tmp.path(), Facet::Full) {
            Err(Error::Io { path, .. }) => assert!(path.ends_with("metadata/current.json")),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn load_current_errors_when_pointer_names_missing_manifest() {
        // A pointer naming a pkg-meta absent from disk is a repo
        // inconsistency: fail loud, do not silently drop it.
        let tmp = tempfile::tempdir().unwrap();
        write_targets_pointer(tmp.path(), &["pkgs/ghost/bin/1.0.0/1/x86_64/pkg-meta"]);
        assert!(load_current(tmp.path(), Facet::Full).is_err());
    }

    #[test]
    fn load_current_indexes_sole_nvr_without_pointer() {
        // No metadata/ (signer-less repo). A single build on disk is
        // unambiguous -> indexed, no refusal.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert_eq!(loaded.index.candidates(&id).len(), 1);
        assert!(loaded.ambiguous.is_empty());
    }

    #[test]
    fn load_current_refuses_ambiguous_without_pointer() {
        // Two coexisting N-V-Rs, no pointer -> sole-or-refuse: the id is kept
        // out of the index and recorded as ambiguous, never picked by max.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("openssl", "bin");
        assert!(
            loaded.index.candidates(&id).is_empty(),
            "an ambiguous id must not be indexed"
        );
        let versions = loaded.ambiguous.get(&id).expect("ambiguity recorded");
        assert_eq!(versions.len(), 2);
        assert!(versions.contains(&"3.5.6-1".to_string()));
        assert!(versions.contains(&"4.0.1-1".to_string()));
    }

    #[test]
    fn load_current_ambiguity_is_per_name() {
        // An unambiguous package is still resolvable even when a *different*
        // package in the same pointerless repo is ambiguous.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("openssl", "3.5.6"));
        write_canonical(tmp.path(), &fixture("openssl", "4.0.1"));
        write_canonical(tmp.path(), &fixture("zlib", "1.3.1"));
        let loaded = load_current(tmp.path(), Facet::Full).unwrap();
        let zlib = pkg_resolve::PackageId::new("zlib", "bin");
        assert_eq!(loaded.index.candidates(&zlib).len(), 1);
        assert!(loaded
            .ambiguous
            .contains_key(&pkg_resolve::PackageId::new("openssl", "bin")));
    }

    fn write_pins(root: &Path, file: &str, pins: &[(&str, &str, u32)]) {
        let entries: Vec<String> = pins
            .iter()
            .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
            .collect();
        let json = format!("{{\"pins\":{{{}}}}}", entries.join(","));
        let meta = root.join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join(file), json).unwrap();
    }

    fn at_rel(name: &str, ver: &str, release: u32) -> Manifest {
        let mut m = fixture(name, ver);
        m.package.release = release;
        m
    }

    #[test]
    fn load_from_pins_keeps_only_pinned_nvr_per_name() {
        // Two builds of openssl on disk; the pin names the lower one. The
        // pin-file loader keeps exactly the pinned N-V-R, mirroring the
        // targets.json pointer discipline -- release included.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &at_rel("openssl", "3.5.6", 14));
        write_canonical(tmp.path(), &at_rel("openssl", "4.0.1", 1));
        write_pins(
            tmp.path(),
            "provisional_pins.json",
            &[("openssl", "3.5.6", 14)],
        );

        let loaded = load_current_tiered(tmp.path(), true, Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("openssl", "bin");
        let cands = loaded.index.candidates(&id);
        assert_eq!(cands.len(), 1, "only the pinned N-V-R is current");
        assert_eq!(cands[0].package.version, "3.5.6");
        assert_eq!(cands[0].package.release, 14);
        assert!(loaded.ambiguous.is_empty());
    }

    #[test]
    fn load_from_pins_matches_release_not_just_version() {
        // Same version, two releases on disk; the pin names release 17. A
        // version-only match would wrongly keep both -- the loader must key on
        // the full (version, release).
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &at_rel("audit", "4.1.4", 16));
        write_canonical(tmp.path(), &at_rel("audit", "4.1.4", 17));
        write_pins(
            tmp.path(),
            "provisional_pins.json",
            &[("audit", "4.1.4", 17)],
        );

        let loaded = load_current_tiered(tmp.path(), false, Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("audit", "bin");
        let cands = loaded.index.candidates(&id);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].package.release, 17);
    }

    #[test]
    fn tiered_prefers_blessed_pins_over_provisional() {
        // Both pin files present; the default (blessed) tier follows pins.json,
        // and --provisional follows provisional_pins.json.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &at_rel("curl", "8.20.0", 1));
        write_canonical(tmp.path(), &at_rel("curl", "8.21.0", 5));
        write_pins(tmp.path(), "pins.json", &[("curl", "8.20.0", 1)]);
        write_pins(
            tmp.path(),
            "provisional_pins.json",
            &[("curl", "8.21.0", 5)],
        );
        let id = pkg_resolve::PackageId::new("curl", "bin");

        let blessed = load_current_tiered(tmp.path(), false, Facet::Full).unwrap();
        assert_eq!(blessed.index.candidates(&id)[0].package.version, "8.20.0");

        let staged = load_current_tiered(tmp.path(), true, Facet::Full).unwrap();
        assert_eq!(staged.index.candidates(&id)[0].package.version, "8.21.0");
    }

    #[test]
    fn tiered_falls_back_to_targets_pointer_without_pin_files() {
        // No pin files -> the tiered loader defers to load_current, which reads
        // the targets.json pointer.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &fixture("libfoo", "1.0.0"));
        write_targets_pointer(tmp.path(), &["pkgs/libfoo/bin/1.0.0/1/x86_64/pkg-meta"]);
        let loaded = load_current_tiered(tmp.path(), false, Facet::Full).unwrap();
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert_eq!(loaded.index.candidates(&id).len(), 1);
    }

    #[test]
    fn load_from_pins_omits_unbuilt_pinned_name() {
        // A pin naming a name with no matching build on disk is skipped (the
        // repo lags the registry), not errored -- unlike a targets.json target
        // key, a name-level pin tolerates a not-yet-landed build.
        let tmp = tempfile::tempdir().unwrap();
        write_canonical(tmp.path(), &at_rel("bash", "5.3", 13));
        write_pins(
            tmp.path(),
            "provisional_pins.json",
            &[("bash", "5.3", 13), ("ghost", "9.9", 1)],
        );
        let loaded = load_current_tiered(tmp.path(), true, Facet::Full).unwrap();
        assert_eq!(
            loaded
                .index
                .candidates(&pkg_resolve::PackageId::new("bash", "bin"))
                .len(),
            1
        );
        assert!(
            loaded
                .index
                .candidates(&pkg_resolve::PackageId::new("ghost", "bin"))
                .is_empty(),
            "an unbuilt pinned name is omitted, not errored"
        );
    }

    #[test]
    fn load_canonical_ignores_non_pkg_meta_files() {
        // The canonical walk inserts a manifest only for files actually
        // named `pkg-meta`. A stray non-manifest file in the tree (a
        // README, a checksum sidecar) must be skipped, not parsed -- if
        // the name guard were loosened to "any file", load() would try to
        // parse the stray and fail the whole index build.
        let tmp = tempfile::tempdir().unwrap();
        let m = fixture("libfoo", "1.0.0");
        write_canonical(tmp.path(), &m);
        // Drop a stray file right where the walk will encounter it.
        std::fs::write(tmp.path().join("pkgs").join("README"), b"not a manifest").unwrap();

        let idx =
            load(tmp.path(), Facet::Full).expect("stray non-pkg-meta file must not fail the walk");
        let id = pkg_resolve::PackageId::new("libfoo", "bin");
        assert!(idx
            .candidates(&id)
            .iter()
            .any(|m| m.package.version == "1.0.0"));
    }
    /// Enough manifests to cross PARALLEL_PARSE_MIN, so the threaded arm is
    /// what these exercise. Below it the function is a plain sequential map
    /// and proves nothing about ordering.
    fn many_paths(root: &Path, n: usize) -> Vec<PathBuf> {
        (0..n)
            .map(|i| write_canonical(root, &fixture(&format!("p{i:04}"), "1.0.0")))
            .collect()
    }

    #[test]
    fn parallel_parse_preserves_input_order() {
        // RepoIndex::candidates hands back its Vec in insertion order, so a
        // parse that returned results in completion order would silently
        // reorder candidate lists.
        let tmp = tempfile::tempdir().unwrap();
        let n = PARALLEL_PARSE_MIN * 3;
        let paths = many_paths(tmp.path(), n);
        let got = read_manifests_strict(&paths, Facet::Full).unwrap();
        assert_eq!(got.len(), n);
        for (i, m) in got.iter().enumerate() {
            assert_eq!(m.package.name, format!("p{i:04}"), "position {i}");
        }
    }

    #[test]
    fn parallel_parse_blames_the_first_bad_manifest_in_input_order() {
        // Two unreadable manifests; whichever thread finishes first must not
        // decide which one the error names, or the failure is unreproducible.
        let tmp = tempfile::tempdir().unwrap();
        let mut paths = many_paths(tmp.path(), PARALLEL_PARSE_MIN * 3);
        std::fs::write(&paths[7], b"not a manifest").unwrap();
        std::fs::write(&paths[90], b"also not a manifest").unwrap();
        let blamed = paths[7].clone();
        for _ in 0..8 {
            let err = read_manifests_strict(&paths, Facet::Full).unwrap_err();
            assert!(
                err.to_string().contains(blamed.to_str().unwrap()),
                "expected the first bad path in input order, got: {err}"
            );
        }
        // And a good run after a bad one is still clean.
        paths.remove(90);
        paths.remove(7);
        assert!(read_manifests_strict(&paths, Facet::Full).is_ok());
    }

    #[test]
    fn the_history_walk_skips_a_bad_manifest_rather_than_failing() {
        // Same tolerance as before parallelism: load_canonical warns and
        // indexes the rest. Sized past PARALLEL_PARSE_MIN so the threaded
        // arm is the one carrying the failure policy.
        let tmp = tempfile::tempdir().unwrap();
        let paths = many_paths(tmp.path(), PARALLEL_PARSE_MIN * 2);
        std::fs::write(&paths[3], b"not a manifest").unwrap();
        let idx = load(tmp.path(), Facet::Full).expect("one bad manifest must not fail the walk");
        assert!(idx.candidates(&PackageId::new("p0003", "bin")).is_empty());
        assert_eq!(idx.candidates(&PackageId::new("p0004", "bin")).len(), 1);
        assert_eq!(idx.manifests().count(), paths.len() - 1);
    }
}
