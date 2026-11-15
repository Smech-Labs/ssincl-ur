//! A concrete [`ReverseDepIndex`] over a stage repo's `pkgs/` tree,
//! plus the previous-build manifest lookup the ABI cascade diffs
//! against. This is the live backing for `autobuilder_rebuild::propagate`
//! (the crate ships only the trait + an in-memory test stub).
//!
//! The repo layout is `pkgs/<recipe>/<subpkg>/<version>/<release>/<arch>/pkg-meta`
//! (see repo-layout). A recipe's top-level `pkgs/<recipe>` directory name
//! equals its `package.name`, so package and recipe collapse to one
//! identifier here. Soname provides/requires are per-subpackage, so the
//! index unions them across every subpackage of a recipe's *latest* N-V-R.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use autobuilder_rebuild::{
    AbiCap, PackageName, RecipeName, ReverseDepIndex, classify_provides_caps,
    classify_requires_caps,
};
use pkg_format::Manifest;

/// Reverse-dependency index built from a stage repo's `pkgs/` tree.
/// Holds, per recipe, the union of ABI capabilities it requires (soname +
/// rustlib) at its latest N-V-R -- enough to answer "who links this soname /
/// links this crate hash?".
pub struct StageRepoIndex {
    requires: BTreeMap<String, BTreeSet<AbiCap>>,
}

impl StageRepoIndex {
    /// Walk `<stage_root>/pkgs` and index each recipe's latest build.
    /// A missing or unreadable tree yields an empty index (no consumers),
    /// which is the safe-but-conservative direction: the gate only ever
    /// under-reports when the repo is absent, never invents consumers.
    pub fn load(stage_root: &Path) -> Self {
        Self::load_all(std::slice::from_ref(&stage_root.to_path_buf()))
    }

    /// One index over several stage repos: a provider's consumers live in its
    /// own repo and in every repo layered over it.
    pub fn load_all(stage_roots: &[PathBuf]) -> Self {
        let mut requires: BTreeMap<String, BTreeSet<AbiCap>> = BTreeMap::new();
        for root in stage_roots {
            walk_root_heads(root, |recipe, _path, head| {
                let set = requires.entry(recipe.to_string()).or_default();
                for cap in classify_requires_caps(&head.manifest) {
                    set.insert(cap);
                }
            });
        }
        Self { requires }
    }
}

impl ReverseDepIndex for StageRepoIndex {
    fn consumers_of(&self, cap: &AbiCap) -> Vec<(PackageName, RecipeName)> {
        // pkgs/<recipe> dir name == package.name, so the recipe is the key.
        self.requires
            .iter()
            .filter(|(_, caps)| caps.contains(cap))
            .map(|(recipe, _)| (PackageName::from(recipe.as_str()), RecipeName::from(recipe.as_str())))
            .collect()
    }
}

/// Synthesize a provides-only [`Manifest`] for `recipe` at its latest
/// N-V-R under `<stage_root>/pkgs`, carrying the union of soname
/// provides across all its subpackages. `None` when the recipe has no
/// build present. The result is shaped only for `diff_abi` (which reads
/// `package.name` + provides-soname keys); other fields are stubbed.
pub fn latest_provides_manifest(stage_root: &Path, recipe: &str) -> Option<Manifest> {
    let recipe_dir = stage_root.join("pkgs").join(recipe);
    let pins = repo_pins(stage_root);
    let pin = pins.current(recipe)?;
    let manifests = latest_nvr_manifests(&recipe_dir, pin);
    if manifests.is_empty() {
        return None;
    }
    let mut provides: BTreeSet<AbiCap> = BTreeSet::new();
    let mut version = String::new();
    for m in &manifests {
        version = m.package.version.clone();
        for cap in classify_provides_caps(m) {
            provides.insert(cap);
        }
    }
    Some(provides_only_manifest(recipe, &version, &provides))
}

/// One recipe's winning-N-V-R manifests under `<root>/pkgs`.
///
/// The gate chain asks five questions of the same recipe (floors, provides,
/// rustlib provides, requires, and what it satisfies), and reading the tree
/// once per question is what the per-candidate half of a sweep costs. Read
/// here, folded by the `*_of` functions below.
pub fn latest_manifests(root: &Path, recipe: &str) -> Vec<Manifest> {
    let pins = repo_pins(root);
    let Some(pin) = pins.current(recipe) else {
        return Vec::new();
    };
    latest_nvr_manifests(&root.join("pkgs").join(recipe), pin)
}

/// Whether `recipe` has any pkg-meta under `<root>/pkgs` at all, parseable or
/// not. Paired with an empty [`latest_manifests`] this is "present but
/// unreadable" -- the one case a gate may not read as "nothing here".
pub fn manifests_present(root: &Path, recipe: &str) -> bool {
    let dir = root.join("pkgs").join(recipe);
    repo_layout::pkg_meta_paths(&dir).filter_map(Result::ok).next().is_some()
}

/// The soname floors `manifests` carry: `>=<token>` requires in the `soname`
/// namespace, highest token per soname.
pub fn soname_floors_of(manifests: &[Manifest]) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for m in manifests {
        for (cap, constraint) in &m.deps.requires {
            if cap.namespace.as_str() != "soname" {
                continue;
            }
            let Some(tok) = constraint.strip_prefix(">=") else {
                continue;
            };
            if tok.is_empty() {
                continue;
            }
            out.entry(cap.name.clone())
                .and_modify(|cur| {
                    if abi_gt(tok, cur) {
                        *cur = tok.to_string();
                    }
                })
                .or_insert_with(|| tok.to_string());
        }
    }
    out
}

/// Fold each manifest's soname provides into `out` as soname -> interface
/// token. The token comes from the `abi` attr, else is recovered from the
/// realname in the file manifest -- so a library built before the attr
/// existed still reports its interface. A bare soname (no realname suffix)
/// yields `None`: the soname is its whole ABI contract. On collision the
/// highest token wins (a bare `None` never displaces a real token).
fn merge_soname_provides(out: &mut BTreeMap<String, Option<String>>, manifests: &[Manifest]) {
    for m in manifests {
        for cap in m.deps.provides.keys() {
            if cap.namespace.as_str() != "soname" {
                continue;
            }
            let token = pkg_format::provided_abi_token(m, &cap.name);
            let slot = out.entry(cap.name.clone()).or_insert(None);
            match (slot.as_deref(), token.as_deref()) {
                (None, Some(_)) => *slot = token,
                (Some(cur), Some(new)) if abi_gt(new, cur) => *slot = token,
                _ => {}
            }
        }
    }
}

/// The interface each of the `wanted` sonames is offered at across a
/// build-input stage-repo *overlay* stack -- the consumer's own stage repo
/// first, then the ones it consumes underneath. Each root is indexed with
/// [`dev_soname_abi`]; the per-root results merge with satisfies-best
/// precedence: a bare provider (`Some(None)`, soname == realname, whole ABI
/// contract) in any root wins over a versioned token, and among tokens the
/// highest wins. A soname absent from every root is absent from the result
/// (no provider anywhere in the stack). This closes the blind spot where a
/// `common` target floors on a `common`-provided library: reading only the
/// single global stage repo (Base) would report "no provider" even though
/// Common ships it. Passing a single root reduces to [`dev_soname_abi`].
pub fn overlay_soname_abi(
    roots: &[PathBuf],
    wanted: &BTreeSet<String>,
) -> BTreeMap<String, Option<String>> {
    overlay_soname_abi_indexed(&overlay_soname_index(roots), wanted)
}

/// [`overlay_soname_abi`] against an already-built [`SonameOverlay`], for a
/// caller answering many `wanted` sets against one overlay stack. The walk
/// happens when the index is built; this is the in-memory half.
pub fn overlay_soname_abi_indexed(
    index: &SonameOverlay,
    wanted: &BTreeSet<String>,
) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    if wanted.is_empty() {
        return out;
    }
    for providers in &index.roots {
        for (soname, val) in dev_soname_abi_indexed(providers, wanted) {
            match out.entry(soname) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(val);
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let merged = match (e.get().as_deref(), val.as_deref()) {
                        // A bare provider anywhere satisfies any floor.
                        (None, _) | (_, None) => None,
                        (Some(cur), Some(new)) if abi_gt(new, cur) => val,
                        _ => e.get().clone(),
                    };
                    *e.get_mut() = merged;
                }
            }
        }
    }
    out
}

/// The interface token `dev` offers for each of the `wanted` sonames,
/// taken from the latest-NVR build that provides it under `<root>/pkgs`.
/// `wanted` is the candidate's floored soname set; only those keys are
/// ever consulted by the promotion gate, so the rest are never computed.
///
/// Two-phase to stay cheap on a large stage repo. Phase one
/// ([`overlay_soname_index`]) reads a truncated *head* of each winning-N-V-R
/// pkg-meta (everything up to the `[[files]]` table) to learn, without
/// parsing the often-huge file manifest, which sonames each build declares.
/// The kernel's `source` subpackage alone is a ~20MB / 700k-line manifest
/// whose file list we must not feed to the TOML parser. Phase two does a full
/// parse of only the handful of builds that actually declare a wanted soname
/// -- the full parse is required because `provided_abi_token` recovers the
/// interface token from the realname in the file manifest when the provide
/// carries no `abi` attr.
///
/// This walks for one `wanted` set. A caller with many sets against the same
/// roots holds phase one as a [`SonameOverlay`] and queries it with
/// [`overlay_soname_abi_indexed`] instead.
pub fn dev_soname_abi(root: &Path, wanted: &BTreeSet<String>) -> BTreeMap<String, Option<String>> {
    if wanted.is_empty() {
        return BTreeMap::new();
    }
    dev_soname_abi_indexed(&root_soname_providers(root), wanted)
}

/// Phase two alone: full-parse the indexed providers that declare a `wanted`
/// soname and fold their interface tokens together.
fn dev_soname_abi_indexed(
    providers: &[SonameProvider],
    wanted: &BTreeSet<String>,
) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    let manifests: Vec<Manifest> = providers
        .iter()
        .filter(|p| p.sonames.iter().any(|s| wanted.contains(s)))
        .filter_map(|p| std::fs::read(&p.path).ok().and_then(|b| pkg_format::parse(&b).ok()))
        .collect();
    merge_soname_provides(&mut out, &manifests);
    out
}

/// One winning-N-V-R pkg-meta and the soname keys its head declares.
pub struct SonameProvider {
    path: PathBuf,
    sonames: BTreeSet<String>,
}

/// Phase one of [`dev_soname_abi`] over a whole overlay stack, kept as a value
/// so many candidates can be answered from one walk.
///
/// Phase one is the expensive half and it does not depend on `wanted`: which
/// builds win their recipe's N-V-R, and which sonames each declares, is a
/// property of the repo. Rebuilding it per candidate is what made a
/// closure-wide gate preview take tens of seconds. Same contract as
/// [`RustlibScan`]: a cache of a walk, so it must be built from the same roots
/// it is later queried against.
pub struct SonameOverlay {
    roots: Vec<Vec<SonameProvider>>,
}

/// Walk each root's `pkgs/` tree once and index its winning-N-V-R soname
/// providers, in the roots' own precedence order.
pub fn overlay_soname_index(roots: &[PathBuf]) -> SonameOverlay {
    SonameOverlay {
        roots: roots.iter().map(|r| root_soname_providers(r)).collect(),
    }
}

/// Every index a promotion gate reads, from one pass over the overlay stack.
///
/// The three used to walk separately: rustlib and resolution each read every
/// winning pkg-meta and soname read every head, so previewing a closure paid
/// for the tree two and a half times over. They are folds over the same
/// stream of heads, so one walk feeds all of them.
///
/// Any gate added later that wants a stage-repo answer belongs in this fold.
/// A fourth walk beside it is how the preview got slow twice.
pub struct OverlayIndexes {
    pub rustlib: RustlibScan,
    pub soname: SonameOverlay,
    pub resolution: ResolutionIndex,
}

pub fn overlay_indexes(roots: &[PathBuf]) -> OverlayIndexes {
    let mut rustlib = RustlibAcc::default();
    let mut resolution = ResolutionIndex::default();
    let mut soname = Vec::with_capacity(roots.len());
    for root in roots {
        let mut providers = Vec::new();
        walk_root_heads(root, |recipe, path, head| {
            rustlib.absorb(recipe, &head.manifest, None);
            resolution.absorb_head(head);
            let sonames = soname_provide_keys(&head.manifest);
            if !sonames.is_empty() {
                providers.push(SonameProvider { path: path.to_path_buf(), sonames });
            }
        });
        soname.push(providers);
    }
    OverlayIndexes {
        rustlib: rustlib.finish(),
        soname: SonameOverlay { roots: soname },
        resolution,
    }
}

/// Every winning-N-V-R pkg-meta under `<root>/pkgs` that declares at least one
/// soname provide, with those soname keys.
fn root_soname_providers(root: &Path) -> Vec<SonameProvider> {
    let mut out = Vec::new();
    walk_root_heads(root, |_recipe, path, head| {
        let sonames = soname_provide_keys(&head.manifest);
        if !sonames.is_empty() {
            out.push(SonameProvider { path: path.to_path_buf(), sonames });
        }
    });
    out
}

fn soname_provide_keys(m: &Manifest) -> BTreeSet<String> {
    m.deps
        .provides
        .keys()
        .filter(|c| c.namespace.as_str() == "soname")
        .map(|c| c.name.clone())
        .collect()
}

/// The soname interface tokens a single recipe provides at its latest NVR
/// under `<root>/pkgs` (unioned across its subpackages). Used to let a
/// promotion candidate satisfy the floors on sonames it ships itself -- a
/// version-bumped library whose own tools link it must not be refused
/// against dev's older copy of the same library.
pub fn latest_soname_provides(root: &Path, recipe: &str) -> BTreeMap<String, Option<String>> {
    soname_provides_of(&latest_manifests(root, recipe))
}

/// The soname interfaces `manifests` provide, as soname -> interface token.
pub fn soname_provides_of(manifests: &[Manifest]) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    merge_soname_provides(&mut out, manifests);
    out
}

/// The rustlib capabilities a single recipe provides at its latest NVR under
/// `<root>/pkgs`, as crate -> metadata-hash token. A crate provide without a
/// hash is skipped, matching [`classify_provides_caps`] -- a hashless provide
/// cannot drift-match, so it can neither strand nor be stranded.
pub fn latest_rustlib_provides(root: &Path, recipe: &str) -> BTreeMap<String, String> {
    rustlib_provides_of(&latest_manifests(root, recipe))
}

/// The rustlib capabilities `manifests` provide, as crate -> metadata hash.
pub fn rustlib_provides_of(manifests: &[Manifest]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for m in manifests {
        for cap in classify_provides_caps(m) {
            if cap.namespace == "rustlib" {
                out.insert(cap.base, cap.token);
            }
        }
    }
    out
}

/// What one pass over a stage-repo overlay knows about `rustlib`: every link
/// (who compiled against what hash), and per `(crate, exact hash)` the recipes
/// still providing it.
pub type RustlibScan = (Vec<RustlibLink>, BTreeMap<(String, String), BTreeSet<String>>);

/// Per soname in `sonames`: the recipes whose winning build requires it, and
/// the recipes whose winning build still provides it, across `roots`. The
/// "who would I strand?" query for a dropped soname. One walk answers both,
/// and callers only pay it when a candidate actually drops something.
pub type SonameLinks = (BTreeMap<String, BTreeSet<String>>, BTreeMap<String, BTreeSet<String>>);

pub fn soname_links(roots: &[PathBuf], sonames: &BTreeSet<String>) -> SonameLinks {
    let mut consumers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut providers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for root in roots {
        walk_root_heads(root, |recipe, _path, head| {
            let deps = &head.manifest.deps;
            for cap in deps.requires.keys() {
                if cap.namespace.as_str() == "soname" && sonames.contains(&cap.name) {
                    consumers.entry(cap.name.clone()).or_default().insert(recipe.to_string());
                }
            }
            for cap in deps.provides.keys() {
                if cap.namespace.as_str() == "soname" && sonames.contains(&cap.name) {
                    providers.entry(cap.name.clone()).or_default().insert(recipe.to_string());
                }
            }
        });
    }
    (consumers, providers)
}

/// One `rustlib` link in a stage repo: `consumer` was compiled against
/// `crate_name` at metadata hash `token`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustlibLink {
    pub crate_name: String,
    pub consumer: String,
    pub token: String,
}

/// Links ordered and deduped by (crate, consumer, token) and providers per `(base, exact hash)`
/// for `bases`; unreadable roots contribute nothing.
pub fn overlay_rustlib_scan(roots: &[PathBuf], bases: &BTreeSet<String>) -> RustlibScan {
    scan_overlay_rustlib(roots, Some(bases))
}

/// The same walk with no base filter: every `rustlib` link and provide in the
/// overlay stack.
///
/// The walk reads every package directory in every stage root and is by far
/// the most expensive thing in the promotion gate -- and it does not depend on
/// which crate is being asked about, only the filtering does. A caller with
/// many candidates to check (the gate preview, which answers for a whole
/// closure at once) builds this once and filters it per candidate with
/// [`filter_rustlib_scan`], turning N repo walks into one. The single-candidate
/// accept path has nothing to amortize and still calls
/// [`overlay_rustlib_scan`] directly.
pub fn overlay_rustlib_index(roots: &[PathBuf]) -> RustlibScan {
    scan_overlay_rustlib(roots, None)
}

/// Narrow a full [`overlay_rustlib_index`] to one candidate's bases, yielding
/// exactly what [`overlay_rustlib_scan`] would have returned for them.
pub fn filter_rustlib_scan(index: &RustlibScan, bases: &BTreeSet<String>) -> RustlibScan {
    let (links, provides) = index;
    (
        links
            .iter()
            .filter(|l| bases.contains(&l.crate_name))
            .cloned()
            .collect(),
        provides
            .iter()
            .filter(|((base, _), _)| bases.contains(base))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

/// Per recipe, the `rustlib` requires and provides of the winning build in
/// the *first* root of `roots` that carries that recipe at all.
///
/// First-root-wins is the whole difference from [`overlay_rustlib_index`],
/// which unions every root: there, a token a lower published repo still
/// provides reads as live even after a higher root (a closure store) has
/// republished the same recipe at a new hash. A build resolves the other way
/// -- `build_pinned_candidate_index` inserts only the pinned N-V-R from the
/// first chain repo carrying a name and then stops -- so the union hides
/// exactly the masking that strands a consumer mid-wave. The gate can afford
/// the union because it only ever asks "is this token still offered
/// somewhere"; a drift report cannot.
#[derive(Default)]
pub struct ResolvedRustlib {
    /// recipe -> crate ident -> the exact metadata hash its build linked.
    pub requires: BTreeMap<String, BTreeMap<String, String>>,
    /// crate ident -> recipe -> the hash that recipe currently provides.
    pub providers: BTreeMap<String, BTreeMap<String, String>>,
    /// recipe -> the root its winning build was read from.
    pub source: BTreeMap<String, PathBuf>,
    /// `pkg-meta` heads opened, so a caller can report what the sweep cost.
    pub heads_read: usize,
}

pub fn resolved_rustlib_scan(roots: &[PathBuf]) -> ResolvedRustlib {
    let mut out = ResolvedRustlib::default();
    for root in roots {
        let owned: BTreeSet<String> = out.source.keys().cloned().collect();
        walk_root_heads(root, |recipe, _path, head| {
            out.heads_read += 1;
            if owned.contains(recipe) {
                return;
            }
            out.source.entry(recipe.to_string()).or_insert_with(|| root.clone());
            for cap in classify_requires_caps(&head.manifest) {
                if cap.namespace == "rustlib" {
                    out.requires.entry(recipe.to_string()).or_default().insert(cap.base, cap.token);
                }
            }
            for cap in classify_provides_caps(&head.manifest) {
                if cap.namespace == "rustlib" {
                    out.providers
                        .entry(cap.base)
                        .or_default()
                        .insert(recipe.to_string(), cap.token);
                }
            }
        });
    }
    out
}

fn scan_overlay_rustlib(roots: &[PathBuf], bases: Option<&BTreeSet<String>>) -> RustlibScan {
    let mut acc = RustlibAcc::default();
    for root in roots {
        walk_root_heads(root, |recipe, _path, head| acc.absorb(recipe, &head.manifest, bases));
    }
    acc.finish()
}

/// The rustlib half of a stage-repo walk, as a fold -- so the shared walk in
/// [`overlay_indexes`] and the filtered single-candidate scan build it the
/// same way.
#[derive(Default)]
struct RustlibAcc {
    links: BTreeSet<RustlibLink>,
    provides: BTreeMap<(String, String), BTreeSet<String>>,
}

impl RustlibAcc {
    fn absorb(&mut self, recipe: &str, m: &Manifest, bases: Option<&BTreeSet<String>>) {
        let keep = |base: &str| bases.is_none_or(|b| b.contains(base));
        for cap in classify_requires_caps(m) {
            if cap.namespace == "rustlib" && keep(&cap.base) {
                self.links.insert(RustlibLink {
                    crate_name: cap.base,
                    consumer: recipe.to_string(),
                    token: cap.token,
                });
            }
        }
        for cap in classify_provides_caps(m) {
            if cap.namespace == "rustlib" && keep(&cap.base) {
                self.provides.entry((cap.base, cap.token)).or_default().insert(recipe.to_string());
            }
        }
    }

    fn finish(self) -> RustlibScan {
        (self.links.into_iter().collect(), self.provides)
    }
}

/// Numeric-dotted interface-token components, reusing the N-V-R ordering
/// shape (numeric parts sort before non-numeric, value-then-raw). A libtool
/// token like `42.1` is purely numeric, so this is a plain numeric compare.
fn abi_components(token: &str) -> Vec<(u64, u64, String)> {
    token
        .split('.')
        .map(|c| match c.parse::<u64>() {
            Ok(n) => (0u64, n, String::new()),
            Err(_) => (1u64, 0u64, c.to_string()),
        })
        .collect()
}

/// `provided >= floor` on interface tokens (libtool age.revision).
pub fn abi_ge(provided: &str, floor: &str) -> bool {
    abi_components(provided) >= abi_components(floor)
}

fn abi_gt(a: &str, b: &str) -> bool {
    abi_components(a) > abi_components(b)
}

/// Current-N-V-R pointer per recipe for a repo root, read from its named
/// pointer file: `metadata/targets.json` for a signed stage repo (the
/// current set repo-server rolled from the registry pins), else `pins.toml`
/// for a closure store (the overlay `write_closure_pins` stamped). Empty
/// when neither exists (an unsigned bootstrap root), so callers fall back to
/// newest-on-disk. This is what keeps a promoted-away higher N-V-R lingering
/// in the additive store from shadowing the named current one -- the
/// max-over-store defect docs/design/closure-resolution.md names.
///
/// Memoized per root and revalidated by stat on every call: Common's pin map
/// is a 4 MB `current.json`, and the gate chain asks once per candidate, so a
/// closure-wide preview parsed it hundreds of times per request.
fn repo_pins(root: &Path) -> Arc<Pins> {
    static CACHE: LazyLock<Mutex<HashMap<PathBuf, CachedPins>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = cache.get(root) {
        if hit.inputs.iter().all(|(p, s)| file_stamp(p) == *s) {
            return Arc::clone(&hit.pins);
        }
    }
    let mut inputs = Vec::new();
    let pins = Arc::new(read_repo_pins(root, &mut inputs));
    if cache.len() >= MAX_CACHED_PINS {
        cache.clear();
    }
    cache.insert(root.to_path_buf(), CachedPins { inputs, pins: Arc::clone(&pins) });
    pins
}

struct Pins {
    map: BTreeMap<String, (String, i64)>,
    /// Read from a signed `targets.json`, which pins every live package.
    /// `pins.toml` names only a closure's overlay, so it is not.
    complete: bool,
}

impl Pins {
    fn get(&self, recipe: &str) -> Option<&(String, i64)> {
        self.map.get(recipe)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The pin to select `recipe`'s current build by: `None` when a complete
    /// map leaves it out, so it has no current build at all. A retired recipe
    /// keeps its published pkg-meta, and the newest-on-disk fallback used to
    /// count it as a live consumer (docs/design/abi-rebuild.md).
    fn current(&self, recipe: &str) -> Option<Option<&(String, i64)>> {
        match self.map.get(recipe) {
            Some(pin) => Some(Some(pin)),
            None if self.complete => None,
            None => Some(None),
        }
    }
}

const MAX_CACHED_PINS: usize = 256;

struct CachedPins {
    /// Every file the answer was read from, or probed for and found absent,
    /// stamped before it was read.
    inputs: Vec<(PathBuf, Option<FileStamp>)>,
    pins: Arc<Pins>,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    mtime: std::time::SystemTime,
    len: u64,
    ino: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path).ok()?;
    Some(FileStamp { mtime: md.modified().ok()?, len: md.len(), ino: md.ino() })
}

fn stamped(path: PathBuf, inputs: &mut Vec<(PathBuf, Option<FileStamp>)>) -> bool {
    let stamp = file_stamp(&path);
    let present = stamp.as_ref().is_some_and(|_| path.is_file());
    inputs.push((path, stamp));
    present
}

fn read_repo_pins(root: &Path, inputs: &mut Vec<(PathBuf, Option<FileStamp>)>) -> Pins {
    let targets = root.join("metadata").join("targets.json");
    if stamped(targets.clone(), inputs) {
        if let Some(map) = pins_from_targets(&targets, inputs) {
            return Pins { map, complete: true };
        }
    }
    let pins_toml = root.join("pins.toml");
    if stamped(pins_toml.clone(), inputs) {
        if let Some(map) = pins_from_pins_toml(&pins_toml) {
            return Pins { map, complete: false };
        }
    }
    Pins { map: BTreeMap::new(), complete: false }
}

/// The current N-V-R `root`'s named pointer gives `recipe`, if it names one.
pub fn current_pin(root: &Path, recipe: &str) -> Option<(String, i64)> {
    repo_pins(root).get(recipe).cloned()
}

/// Whether `root`'s named pointer names exactly `version`-`release` as the
/// current build of `recipe`. Presence on disk is not enough: reverted and
/// superseded builds linger in the additive store.
pub fn is_current_nvr(root: &Path, recipe: &str, version: &str, release: i64) -> bool {
    repo_pins(root)
        .get(recipe)
        .is_some_and(|(v, r)| v == version && *r == release)
}

/// Parse the current N-V-R per recipe out of a signed `targets.json`
/// envelope (`.signed.targets` keys are
/// `pkgs/<recipe>/<subpkg>/<version>/<release>/<arch>/pkg-meta`). Only the
/// keys are read; signatures and target bodies are ignored.
///
/// Past the current.json split `targets.json` lists no pkg-meta at all and
/// pins `metadata/current.json` instead, so the keys come from that map. A
/// pinned map that cannot be read is `None`, never an empty pin set: empty
/// reads as "nothing pinned" and every caller would fall back to max-on-disk.
fn pins_from_targets(
    path: &Path,
    inputs: &mut Vec<(PathBuf, Option<FileStamp>)>,
) -> Option<BTreeMap<String, (String, i64)>> {
    let bytes = std::fs::read(path).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let targets = json.get("signed")?.get("targets")?.as_object()?;
    match targets.get("metadata/current.json") {
        Some(pin) => {
            let meta = path.parent()?;
            let hashed = pin
                .pointer("/hashes/sha256")
                .and_then(|v| v.as_str())
                .map(|sha| meta.join(format!("{sha}.current.json")))
                .filter(|p| stamped(p.clone(), inputs));
            let map_path = hashed.unwrap_or_else(|| meta.join("current.json"));
            stamped(map_path.clone(), inputs);
            let map: serde_json::Value =
                serde_json::from_slice(&std::fs::read(map_path).ok()?).ok()?;
            Some(pins_from_keys(map.get("targets")?.as_object()?.keys()))
        }
        None => Some(pins_from_keys(targets.keys())),
    }
}

fn pins_from_keys<'a>(keys: impl Iterator<Item = &'a String>) -> BTreeMap<String, (String, i64)> {
    let mut out = BTreeMap::new();
    for key in keys {
        let parts: Vec<&str> = key.split('/').collect();
        if parts.len() != 7 || parts[0] != "pkgs" || parts[6] != "pkg-meta" {
            continue;
        }
        let Ok(release) = parts[4].parse::<i64>() else {
            continue;
        };
        out.insert(parts[1].to_string(), (parts[3].to_string(), release));
    }
    out
}

/// Parse a closure store's `pins.toml` (`[pins]` table of `name = "v-r"`)
/// into the current N-V-R per recipe.
fn pins_from_pins_toml(path: &Path) -> Option<BTreeMap<String, (String, i64)>> {
    #[derive(serde::Deserialize)]
    struct PinsFile {
        #[serde(default)]
        pins: BTreeMap<String, String>,
    }
    let text = std::fs::read_to_string(path).ok()?;
    let pf: PinsFile = toml::from_str(&text).ok()?;
    let mut out = BTreeMap::new();
    for (name, vr) in pf.pins {
        if let Some((v, r)) = vr.rsplit_once('-') {
            if let Ok(release) = r.parse::<i64>() {
                out.insert(name, (v.to_string(), release));
            }
        }
    }
    Some(out)
}

/// Manifests at `recipe_dir`'s current N-V-R. `pin` is the recipe's current
/// build from the repo's named pointer (see [`repo_pins`]): when it matches
/// an N-V-R present here, exactly those manifests are returned, so a
/// promoted-away higher build lingering in the additive store never shadows
/// the named one. Unpinned, or a pin absent from this repo, falls back to
/// newest-on-disk -- the soft-pin bootstrap fallback
/// (docs/design/closure-resolution.md). Unreadable files are skipped.
fn latest_nvr_manifests(recipe_dir: &Path, pin: Option<&(String, i64)>) -> Vec<Manifest> {
    match latest_nvr_manifest_paths(recipe_dir, pin) {
        Some(paths) => paths.iter().filter_map(read_manifest).collect(),
        None => {
            let mut all: Vec<Manifest> = Vec::new();
            collect_pkg_metas(recipe_dir, &mut all);
            pick_latest(all, pin)
        }
    }
}

/// The `pkg-meta` paths of `recipe_dir`'s winning N-V-R, chosen from the paths
/// alone. `None` when the layout does not yield an N-V-R, so the caller must
/// fall back to parsing to decide.
///
/// Selecting by path is what keeps a stage-repo walk cheap: a real repo holds
/// ~32k manifests across every build ever made, and all but the newest are
/// discarded. Parsing them first made that walk seconds long.
fn latest_nvr_manifest_paths(recipe_dir: &Path, pin: Option<&(String, i64)>) -> Option<Vec<PathBuf>> {
    let paths: Vec<PathBuf> =
        repo_layout::pkg_meta_paths(recipe_dir).filter_map(Result::ok).collect();
    let keyed: Option<Vec<(String, u32, PathBuf)>> = paths
        .into_iter()
        .map(|p| nvr_from_path(recipe_dir, &p).map(|(v, r)| (v, r, p)))
        .collect();
    let keyed = keyed?;
    if let Some((pv, pr)) = pin {
        let pinned: Vec<PathBuf> = keyed
            .iter()
            .filter(|(v, r, _)| v == pv && i64::from(*r) == *pr)
            .map(|(_, _, p)| p.clone())
            .collect();
        if !pinned.is_empty() {
            return Some(pinned);
        }
    }
    let best = keyed.iter().map(|(v, r, _)| NvrKey::new(v, *r)).max()?;
    Some(
        keyed
            .into_iter()
            .filter(|(v, r, _)| NvrKey::new(v, *r) == best)
            .map(|(_, _, p)| p)
            .collect(),
    )
}

/// `(version, release)` from a `<subpkg>[/<locale>]/<version>/<release>/<arch>/pkg-meta`
/// path under `recipe_dir`. `None` if the shape does not match or the release
/// is not numeric -- the caller then falls back to reading the manifests.
///
/// Counted from the END, because the leading segment count varies: a plain
/// subpackage is `bin/2.3.2/2/x86_64/pkg-meta` but a localized one carries the
/// locale too, `lang/de/2.3.2/2/noarch/pkg-meta`. Two thirds of a real repo's
/// manifests are the longer shape.
fn nvr_from_path(recipe_dir: &Path, path: &Path) -> Option<(String, u32)> {
    let rel = path.strip_prefix(recipe_dir).ok()?;
    let parts: Vec<_> = rel.components().map(|c| c.as_os_str().to_string_lossy()).collect();
    let n = parts.len();
    if n < 5 || parts[n - 1] != "pkg-meta" {
        return None;
    }
    Some((parts[n - 4].to_string(), parts[n - 3].parse().ok()?))
}

fn read_manifest(path: &PathBuf) -> Option<Manifest> {
    pkg_format::parse(&std::fs::read(path).ok()?).ok()
}

fn pick_latest(all: Vec<Manifest>, pin: Option<&(String, i64)>) -> Vec<Manifest> {
    if let Some((pv, pr)) = pin {
        let pinned: Vec<Manifest> = all
            .iter()
            .filter(|m| &m.package.version == pv && i64::from(m.package.release) == *pr)
            .cloned()
            .collect();
        if !pinned.is_empty() {
            return pinned;
        }
    }
    let Some(best) = all
        .iter()
        .map(|m| NvrKey::new(&m.package.version, m.package.release))
        .max()
    else {
        return Vec::new();
    };
    all.into_iter()
        .filter(|m| NvrKey::new(&m.package.version, m.package.release) == best)
        .collect()
}

fn collect_pkg_metas(dir: &Path, out: &mut Vec<Manifest>) {
    for path in repo_layout::pkg_meta_paths(dir).filter_map(Result::ok) {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(m) = pkg_format::parse(&bytes) {
                out.push(m);
            }
        }
    }
}

/// One pkg-meta read the cheap way: everything outside the `[[files]]` table
/// parsed by the canonical parser, plus the bindir paths the resolution gate
/// needs, lifted from the file table by a byte scan.
///
/// A stage-repo walk touches every winning-N-V-R pkg-meta in every root, and
/// roughly three quarters of those bytes are the file manifest -- 127MB of it
/// in Common alone. Handing that to `pkg_format::parse` builds a `FileEntry`
/// per file, several `String`s each, only for the walks to drop all but the
/// `/usr/bin` and `/usr/sbin` entries. That allocation storm, not the I/O, is
/// what put a closure-wide gate preview back at ten seconds.
pub(crate) struct MetaHead {
    manifest: Manifest,
    /// Non-directory paths a shebang could name: everything under `/usr/bin`
    /// or `/usr/sbin`, plus every executable file and every symlink
    /// elsewhere. See [`ResolutionIndex`] for why the second half is worth
    /// its bytes.
    exec_paths: Vec<String>,
}

impl MetaHead {
    fn nvr(&self) -> NvrKey {
        NvrKey::new(&self.manifest.package.version, self.manifest.package.release)
    }
}

/// The canonical writer emits `[[files]]` after `[meta]` and `[signature]`
/// after the files, so head + signature is a complete manifest minus its file
/// list and goes through `pkg_format::parse` unchanged -- there is no second
/// schema here to drift from the real one. `None` if the file is unreadable or
/// the reassembled manifest will not parse.
fn read_meta_head(path: &Path) -> Option<MetaHead> {
    let bytes = std::fs::read(path).ok()?;
    let Some(files_at) = section_start(&bytes, b"[[files]]") else {
        return Some(MetaHead { manifest: pkg_format::parse(&bytes).ok()?, exec_paths: Vec::new() });
    };
    let (exec_paths, sig_at) = scan_file_table(&bytes[files_at..]);
    let mut head = Vec::with_capacity(files_at + 512);
    head.extend_from_slice(&bytes[..files_at]);
    if let Some(sig) = sig_at {
        head.extend_from_slice(&bytes[files_at + sig..]);
    }
    Some(MetaHead { manifest: pkg_format::parse(&head).ok()?, exec_paths })
}

/// Byte offset of the line that is exactly `header`.
fn section_start(bytes: &[u8], header: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    for line in bytes.split(|&b| b == b'\n') {
        if trim_cr(line) == header {
            return Some(at);
        }
        at += line.len() + 1;
    }
    None
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// The shebang-reachable paths in a `[[files]]` region, and the offset of
/// the `[signature]` line that ends it.
///
/// One byte of lookahead settles the overwhelming majority of lines: only
/// `mode`, `path`, `type` and a section header can matter, and the canonical
/// writer emits them in that order within every entry shape. `mode` is
/// absent from a symlink entry, so it is reset at the `[[files]]` line that
/// opens each one rather than carried over from the entry before.
fn scan_file_table(tail: &[u8]) -> (Vec<String>, Option<usize>) {
    let mut out = Vec::new();
    let mut pending: Option<String> = None;
    let mut executable = false;
    let mut at = 0usize;
    for raw in tail.split(|&b| b == b'\n') {
        let line = trim_cr(raw);
        match line.first() {
            Some(b'm') => {
                if let Some(v) = line.strip_prefix(b"mode = ") {
                    executable = mode_is_executable(v);
                }
            }
            Some(b'p') => {
                if let Some(v) = line.strip_prefix(b"path = ") {
                    pending = toml_string(v);
                }
            }
            Some(b't') => {
                if let Some(v) = line.strip_prefix(b"type = ") {
                    let keep = match v {
                        b"\"directory\"" => false,
                        b"\"symlink\"" => true,
                        _ => executable || pending.as_deref().is_some_and(is_bindir_path),
                    };
                    if keep {
                        out.extend(pending.take());
                    }
                    pending = None;
                }
            }
            Some(b'[') => {
                if line == b"[signature]" {
                    return (out, Some(at));
                }
                pending = None;
                executable = false;
            }
            _ => {}
        }
        at += raw.len() + 1;
    }
    (out, None)
}

/// A TOML octal-string `mode` value (`"0755"`) carrying any exec bit. The
/// kernel will not exec a file without one, so a shebang naming it is not
/// satisfied by its presence.
fn mode_is_executable(value: &[u8]) -> bool {
    std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.strip_prefix('"')?.strip_suffix('"'))
        .and_then(|inner| u32::from_str_radix(inner, 8).ok())
        .is_some_and(|mode| mode & 0o111 != 0)
}

fn is_bindir_path(path: &str) -> bool {
    matches!(path.rsplit_once('/').map(|(d, _)| d), Some("/usr/bin") | Some("/usr/sbin"))
}

/// A TOML basic string value. The fast path is the unescaped one, which is
/// every path in a real repo; anything carrying an escape goes back through
/// the real parser rather than a hand-rolled unescape.
fn toml_string(value: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(value).ok()?;
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    if !inner.contains('\\') {
        return Some(inner.to_string());
    }
    toml::from_str::<BTreeMap<String, String>>(&format!("v = {s}"))
        .ok()?
        .into_values()
        .next()
}

/// Every pkg-meta of `recipe_dir`'s winning N-V-R, read as a head. Same
/// selection as [`latest_nvr_manifests`] -- named pointer first, else
/// newest-on-disk -- and the same path-derived shortcut, so only a layout the
/// path parser cannot key reads more than one build's worth of files.
fn winning_heads(recipe_dir: &Path, pin: Option<&(String, i64)>) -> Vec<(PathBuf, MetaHead)> {
    if let Some(paths) = latest_nvr_manifest_paths(recipe_dir, pin) {
        return paths
            .into_iter()
            .filter_map(|path| {
                let head = read_meta_head(&path)?;
                Some((path, head))
            })
            .collect();
    }
    let mut all: Vec<(PathBuf, MetaHead)> = repo_layout::pkg_meta_paths(recipe_dir)
        .filter_map(Result::ok)
        .filter_map(|path| {
            let head = read_meta_head(&path)?;
            Some((path, head))
        })
        .collect();
    let pinned = pin
        .and_then(|(pv, pr)| u32::try_from(*pr).ok().map(|r| NvrKey::new(pv, r)))
        .filter(|want| all.iter().any(|(_, h)| h.nvr() == *want));
    let Some(best) = pinned.or_else(|| all.iter().map(|(_, h)| h.nvr()).max()) else {
        return Vec::new();
    };
    all.retain(|(_, h)| h.nvr() == best);
    all
}

/// Call `f` once per pkg-meta of every recipe's winning N-V-R under
/// `<root>/pkgs`. Every stage-repo walk goes through here, so a repo is read
/// once per walk and the walks cannot drift apart in which build they picked.
fn walk_root_heads(root: &Path, mut f: impl FnMut(&str, &Path, &MetaHead)) {
    let pins = repo_pins(root);
    let Ok(entries) = std::fs::read_dir(root.join("pkgs")) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let recipe = entry.file_name().to_string_lossy().into_owned();
        let Some(pin) = pins.current(&recipe) else {
            continue;
        };
        for (path, head) in winning_heads(&entry.path(), pin) {
            f(&recipe, &path, &head);
        }
    }
}

/// Order key for an N-V-R: version compared via the canonical rpmvercmp
/// (pkg-resolve), then release. Routing version through `vercmp` -- not a
/// local `.`-only tuple split -- handles pre-releases (`1.0~rc1` < `1.0`)
/// and `-`/`_` separators, and keeps this latest-N-V-R selection identical
/// to the resolver's. `Eq`/`Ord` agree (both via `vercmp`), so the
/// `== best` filter selects every manifest at the winning N-V-R.
#[derive(Clone)]
struct NvrKey {
    version: String,
    release: u32,
}

impl NvrKey {
    fn new(version: &str, release: u32) -> Self {
        NvrKey { version: version.to_string(), release }
    }
}

impl Ord for NvrKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        pkg_resolve::cmp_nvr(&self.version, self.release.into(), &other.version, other.release.into())
    }
}

impl PartialOrd for NvrKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for NvrKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for NvrKey {}

/// A provides-only [`Manifest`] carrying `provides` as ABI capabilities (soname
/// or rustlib). Shaped only for `diff_abi`, which round-trips it through
/// `classify_provides_caps` -- so each cap is written back as the wire
/// capability it classified from (a soname keeps its `.so.<v>` wire; a rustlib
/// carries its metadata hash in `abi`). Callers union a build's per-subpackage
/// provides into one set and pass it here as the cascade's "candidate".
pub fn provides_only_manifest(name: &str, version: &str, provides: &BTreeSet<AbiCap>) -> Manifest {
    use pkg_format::{
        Capability, Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for cap in provides {
        match cap.namespace.as_str() {
            "soname" => {
                prov.insert(Capability::soname(cap.wire()), ProvideAttrs::default());
            }
            "rustlib" => {
                prov.insert(
                    Capability::rustlib(&cap.base),
                    ProvideAttrs { abi: Some(cap.token.clone()) },
                );
            }
            _ => {}
        }
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.to_string(),
            subpkg: "lib".to_string(),
            version: version.to_string(),
            release: 0,
            arch: "x86_64".to_string(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256: "0".repeat(64),
            size: 0,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides: prov,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License {
            spdx: "MIT".to_string(),
            files: Vec::new(),
        },
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".to_string(),
            public_key: "0".repeat(64),
            value: "0".repeat(128),
        },
    }
}

/// What a stack of stage repos (plus a candidate's own build and its
/// accepted siblings) can satisfy, indexed once so the resolution gate does
/// not re-walk the tree per candidate.
///
/// Resolution semantics mirror `pkg-resolve`'s, because a gate that judges
/// differently from the resolver is worse than no gate:
///
/// - `interp` is requires-only and satisfied by *shipping* the interpreter.
///   A bare name matches a basename directly under `/usr/bin` or
///   `/usr/sbin`; an absolute path matches a path exactly.
/// - `package` is a `<name>/<subpkg>` coordinate, satisfied by that
///   subpackage existing.
/// - everything else is a virtual capability matched against provides.
///
/// Indexed paths are the ones a shebang can name: everything under
/// `/usr/bin` or `/usr/sbin`, plus every executable file and every symlink
/// elsewhere in the tree. The bindir half carries the bare-name lookups and
/// covers every `interp` require in the repo today; the rest exists so an
/// absolute interpreter *outside* a bindir -- a venv's
/// `/opt/x/venv/bin/python3`, a private `/usr/libexec` helper -- gets a real
/// answer instead of a shrug. Answering "unknown" there let a package that
/// nothing can satisfy through the gate and fail at install instead, which
/// is the one outcome the gate exists to prevent. It costs about 38k paths
/// across Base and Common, against the 460k the file tables hold.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResolutionIndex {
    caps: BTreeSet<(String, String)>,
    coords: BTreeSet<String>,
    exec_paths: BTreeSet<String>,
    bin_names: BTreeSet<String>,
}

/// Whether the index can satisfy a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Satisfaction {
    Yes,
    No,
}

impl ResolutionIndex {
    /// Index every recipe's latest build under each root's `pkgs/`.
    pub fn load(roots: &[PathBuf]) -> Self {
        let mut out = Self::default();
        for root in roots {
            out.absorb_root(root);
        }
        out
    }

    /// Fold in one recipe's latest build from `root` -- the candidate's own
    /// output in the closure store, or an accepted sibling's.
    pub fn absorb_recipe(&mut self, root: &Path, recipe: &str) {
        let pins = repo_pins(root);
        let Some(pin) = pins.current(recipe) else {
            return;
        };
        let dir = root.join("pkgs").join(recipe);
        for (_, head) in winning_heads(&dir, pin) {
            self.absorb_head(&head);
        }
    }

    fn absorb_root(&mut self, root: &Path) {
        walk_root_heads(root, |_recipe, _path, head| self.absorb_head(head));
    }

    fn absorb_head(&mut self, head: &MetaHead) {
        self.absorb_caps(&head.manifest);
        for path in &head.exec_paths {
            self.absorb_path(path);
        }
    }

    pub fn absorb_manifest(&mut self, m: &Manifest) {
        self.absorb_caps(m);
        for f in &m.files {
            let shebangable = match f {
                pkg_format::FileEntry::Directory(_) => false,
                pkg_format::FileEntry::Symlink(_) => true,
                pkg_format::FileEntry::Regular(r) => {
                    r.mode & 0o111 != 0 || is_bindir_path(&r.path)
                }
            };
            if shebangable {
                self.absorb_path(f.path());
            }
        }
    }

    fn absorb_path(&mut self, path: &str) {
        if is_bindir_path(path) {
            if let Some((_, base)) = path.rsplit_once('/') {
                self.bin_names.insert(base.to_string());
            }
        }
        self.exec_paths.insert(path.to_string());
    }

    fn absorb_caps(&mut self, m: &Manifest) {
        for cap in m.deps.provides.keys() {
            self.caps.insert((cap.namespace.as_str().to_string(), cap.name.clone()));
        }
        if !m.package.subpkg.is_empty() {
            self.coords.insert(format!("{}/{}", m.package.name, m.package.subpkg));
        }
    }

    pub fn satisfies(&self, namespace: &str, name: &str) -> Satisfaction {
        let yes = |b: bool| if b { Satisfaction::Yes } else { Satisfaction::No };
        match namespace {
            "interp" if name.starts_with('/') => yes(self.exec_paths.contains(name)),
            "interp" => yes(self.bin_names.contains(name)),
            "package" => yes(self.coords.contains(name)),
            _ => yes(self.caps.contains(&(namespace.to_string(), name.to_string()))),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty() && self.coords.is_empty() && self.exec_paths.is_empty()
    }
}

/// Whether `recipe` has pkg-meta files under `root` although `latest` (its
/// [`latest_manifests`]) parsed none: "unreadable", which a gate must refuse
/// on, as opposed to "no build", which it may pass.
pub fn manifests_unreadable(root: &Path, recipe: &str, latest: &[Manifest]) -> bool {
    latest.is_empty() && manifests_present(root, recipe)
}

/// The capability requires of `recipe`'s latest build under `root`, as
/// `(namespace, name)`, minus the build-provenance namespaces the resolver
/// itself skips outside a build closure (`rustlib`, `pkgconfig`, `perlapi`).
pub fn latest_resolvable_requires(root: &Path, recipe: &str) -> BTreeSet<(String, String)> {
    resolvable_requires_of(&latest_manifests(root, recipe))
}

/// The same, folded over manifests already read.
pub fn resolvable_requires_of(manifests: &[Manifest]) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for m in manifests {
        for cap in m.deps.requires.keys() {
            let ns = cap.namespace.as_str();
            if matches!(ns, "rustlib" | "pkgconfig" | "perlapi") {
                continue;
            }
            out.insert((ns.to_string(), cap.name.clone()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use pkg_format::{
        Capability, Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, RegularFile, Signature,
    };

    /// Build a `Manifest` with the constant filler the fixtures don't vary
    /// (payload, license, signature, arch), so each writer supplies only the
    /// fields under test.
    fn test_manifest(
        recipe: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        requires: BTreeMap<Capability, String>,
        provides: BTreeMap<Capability, ProvideAttrs>,
        files: Vec<pkg_format::FileEntry>,
    ) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.to_string(),
                subpkg: subpkg.to_string(),
                version: version.to_string(),
                release,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires,
                provides,
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".to_string(),
                files: Vec::new(),
            },
            files,
            signature: Signature {
                algorithm: "ed25519".to_string(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    fn write_meta_at(
        root: &Path,
        recipe: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        m: &Manifest,
    ) {
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join(subpkg)
            .join(version)
            .join(release.to_string())
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(m)).unwrap();
    }

    fn write_meta(
        root: &Path,
        recipe: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        requires: &[&str],
        provides: &[&str],
    ) {
        let req = requires
            .iter()
            .map(|r| (Capability::soname(*r), String::new()))
            .collect();
        let prov = provides
            .iter()
            .map(|p| (Capability::soname(*p), ProvideAttrs::default()))
            .collect();
        let m = test_manifest(recipe, subpkg, version, release, req, prov, Vec::new());
        write_meta_at(root, recipe, subpkg, version, release, &m);
    }

    fn fixture() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        // libxcrypt latest provides so.2 (older release provided so.1).
        write_meta(r, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_meta(r, "libxcrypt", "lib", "4.5.2", 11, &[], &["libcrypt.so.2"]);
        // Consumers still linking so.1.
        write_meta(r, "perl", "bin", "5.40.4", 9, &["libcrypt.so.1", "libc.so.6"], &[]);
        write_meta(r, "shadow", "bin", "4.17", 2, &["libcrypt.so.1"], &[]);
        // A recipe linking the new so.2 -- not a consumer of so.1.
        write_meta(r, "newthing", "bin", "1.0", 1, &["libcrypt.so.2"], &[]);
        tmp
    }

    #[test]
    fn consumers_of_returns_only_so1_linkers() {
        let tmp = fixture();
        let idx = StageRepoIndex::load(tmp.path());
        let mut got: Vec<String> = idx
            .consumers_of(&AbiCap::soname("libcrypt.so.1"))
            .iter()
            .map(|(p, _)| p.as_str().to_string())
            .collect();
        got.sort();
        assert_eq!(got, vec!["perl".to_string(), "shadow".to_string()]);
        // so.2 consumer is distinct.
        let two: Vec<String> = idx
            .consumers_of(&AbiCap::soname("libcrypt.so.2"))
            .iter()
            .map(|(p, _)| p.as_str().to_string())
            .collect();
        assert_eq!(two, vec!["newthing".to_string()]);
    }

    #[test]
    fn rustlib_cascade_finds_crate_consumers_and_diffs_token() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        // rust-sha2's rustlib subpkg provides rustlib:sha2 at hashA (rel 1),
        // then a rebuild bumps it to hashB (rel 2) -- e.g. a version bump or a
        // rustc epoch flipping the metadata hash.
        let prov = |tok: &str| -> BTreeMap<Capability, ProvideAttrs> {
            std::iter::once((Capability::rustlib("sha2"), ProvideAttrs { abi: Some(tok.into()) }))
                .collect()
        };
        write_meta_at(r, "rust-sha2", "rustlib", "0.10.9", 1,
            &test_manifest("rust-sha2", "rustlib", "0.10.9", 1, BTreeMap::new(), prov("hashA"), Vec::new()));
        write_meta_at(r, "rust-sha2", "rustlib", "0.10.9", 2,
            &test_manifest("rust-sha2", "rustlib", "0.10.9", 2, BTreeMap::new(), prov("hashB"), Vec::new()));
        // A consumer whose build linked the OLD hash.
        let req: BTreeMap<Capability, String> =
            std::iter::once((Capability::rustlib("sha2"), "hashA".to_string())).collect();
        write_meta_at(r, "myapp", "bin", "1.0", 1,
            &test_manifest("myapp", "bin", "1.0", 1, req, BTreeMap::new(), Vec::new()));

        let idx = StageRepoIndex::load(r);
        // The reverse index matches on the EXACT hash (rustlib is exact-match,
        // not a floor): the old-hash consumer is found, the new hash has none.
        let consumers: Vec<String> = idx
            .consumers_of(&AbiCap::rustlib("sha2", "hashA"))
            .iter()
            .map(|(p, _)| p.as_str().to_string())
            .collect();
        assert_eq!(consumers, vec!["myapp"]);
        assert!(idx.consumers_of(&AbiCap::rustlib("sha2", "hashB")).is_empty());

        // latest_provides_manifest picks rel 2 (hashB); diffing it against the
        // old hashA provide reports the old hash removed -> a rustlib ABI break.
        let latest = latest_provides_manifest(r, "rust-sha2").unwrap();
        let prev = provides_only_manifest(
            "rust-sha2",
            "0.10.9",
            &std::iter::once(AbiCap::rustlib("sha2", "hashA")).collect(),
        );
        let diff = autobuilder_rebuild::diff_abi(
            Some(&prev),
            &latest,
            autobuilder_rebuild::RecipeName::from("rust-sha2"),
        )
        .unwrap();
        assert!(autobuilder_rebuild::is_abi_break(&diff));
        assert_eq!(diff.caps_removed, vec![AbiCap::rustlib("sha2", "hashA")]);
    }

    #[test]
    fn latest_provides_manifest_picks_highest_release() {
        let tmp = fixture();
        let m = latest_provides_manifest(tmp.path(), "libxcrypt").unwrap();
        let caps = classify_provides_caps(&m);
        // Release 11 wins -> so.2, not so.1.
        assert_eq!(
            caps.iter().map(|s| s.wire()).collect::<Vec<_>>(),
            vec!["libcrypt.so.2"]
        );
    }

    #[test]
    fn latest_provides_manifest_none_when_absent() {
        let tmp = fixture();
        assert!(latest_provides_manifest(tmp.path(), "ghost").is_none());
    }

    #[test]
    fn empty_index_when_no_pkgs_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let idx = StageRepoIndex::load(tmp.path());
        assert!(idx.consumers_of(&AbiCap::soname("libcrypt.so.1")).is_empty());
    }

    #[test]
    fn nvr_key_orders_via_vercmp() {
        let k = NvrKey::new;
        assert!(k("1.10", 1) > k("1.9", 1));
        assert!(k("4.5.2", 11) > k("4.5.2", 9));
        assert!(k("2.0", 1) > k("1.99", 9));
        // vercmp-backed: pre-release sorts below its release, and `-`/`_`
        // separators are handled (a `.`-only split could not).
        assert!(k("1.0", 1) > k("1.0~rc1", 1));
        assert!(k("1.0-2", 1) > k("1.0-1", 1));
    }

    /// Write a manifest carrying abi-bearing provides and floored requires.
    fn write_meta_abi(
        root: &Path,
        recipe: &str,
        version: &str,
        release: u32,
        requires: &[(&str, &str)],
        provides: &[(&str, Option<&str>)],
    ) {
        let req = requires
            .iter()
            .map(|(s, c)| (Capability::soname(*s), (*c).to_string()))
            .collect();
        let prov = provides
            .iter()
            .map(|(s, abi)| {
                (
                    Capability::soname(*s),
                    ProvideAttrs {
                        abi: abi.map(str::to_string),
                    },
                )
            })
            .collect();
        let m = test_manifest(recipe, "lib", version, release, req, prov, Vec::new());
        write_meta_at(root, recipe, "lib", version, release, &m);
    }

    /// Like `write_meta_abi` but the provide carries no `abi` attr; the
    /// interface token is recoverable only from the `realname` regular
    /// file in the `[[files]]` manifest.
    fn write_meta_realname(
        root: &Path,
        recipe: &str,
        version: &str,
        release: u32,
        soname: &str,
        realname: &str,
    ) {
        let prov = std::iter::once((Capability::soname(soname), ProvideAttrs { abi: None }))
            .collect();
        let files = vec![pkg_format::FileEntry::Regular(RegularFile {
            path: format!("/usr/lib64/{realname}"),
            mode: 0o755,
            sha256: "0".repeat(64),
            ..Default::default()
        })];
        let m = test_manifest(recipe, "lib", version, release, BTreeMap::new(), prov, files);
        write_meta_at(root, recipe, "lib", version, release, &m);
    }

    /// A canonical manifest carrying one file of each shape in and around a
    /// bindir, so the byte scan is checked against every case it filters on.
    fn bindir_fixture() -> Manifest {
        use pkg_format::{DirectoryEntry, SymlinkEntry};
        let files = vec![
            pkg_format::FileEntry::Directory(DirectoryEntry {
                path: "/usr/bin".into(),
                mode: 0o755,
                ..Default::default()
            }),
            pkg_format::FileEntry::Regular(RegularFile {
                path: "/usr/bin/nano".into(),
                mode: 0o755,
                sha256: "0".repeat(64),
                ..Default::default()
            }),
            pkg_format::FileEntry::Symlink(SymlinkEntry {
                path: "/usr/bin/rnano".into(),
                target: "nano".into(),
                ..Default::default()
            }),
            pkg_format::FileEntry::Directory(DirectoryEntry {
                path: "/usr/bin/wrappers".into(),
                mode: 0o755,
                ..Default::default()
            }),
            pkg_format::FileEntry::Regular(RegularFile {
                path: "/usr/bin/wrappers/deep".into(),
                mode: 0o755,
                sha256: "0".repeat(64),
                ..Default::default()
            }),
            pkg_format::FileEntry::Regular(RegularFile {
                path: "/usr/sbin/nologin".into(),
                mode: 0o755,
                sha256: "0".repeat(64),
                ..Default::default()
            }),
            pkg_format::FileEntry::Regular(RegularFile {
                path: "/usr/lib64/libnano.so".into(),
                mode: 0o755,
                sha256: "0".repeat(64),
                ..Default::default()
            }),
        ];
        let requires = std::iter::once((Capability::soname("libc.so.6"), String::new())).collect();
        let provides =
            std::iter::once((Capability::soname("libnano.so.1"), ProvideAttrs { abi: None }))
                .collect();
        test_manifest("nano", "bin", "9.1", 3, requires, provides, files)
    }

    #[test]
    fn head_read_agrees_with_a_full_parse_outside_the_file_table() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        let m = bindir_fixture();
        fs::write(&path, pkg_format::write(&m)).unwrap();

        let head = read_meta_head(&path).unwrap();
        let full = pkg_format::parse(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(head.manifest.package, full.package);
        assert_eq!(head.manifest.deps, full.deps);
        assert_eq!(head.manifest.license, full.license);
        assert_eq!(head.manifest.meta, full.meta);
        assert_eq!(head.manifest.signature, full.signature);
        assert!(head.manifest.files.is_empty());
    }

    #[test]
    fn head_read_keeps_every_path_a_shebang_could_name() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        fs::write(&path, pkg_format::write(&bindir_fixture())).unwrap();

        let mut got = read_meta_head(&path).unwrap().exec_paths;
        got.sort();
        // Directories are out; a nested bindir file and an executable
        // outside any bindir are in -- an absolute shebang can name either.
        assert_eq!(
            got,
            [
                "/usr/bin/nano",
                "/usr/bin/rnano",
                "/usr/bin/wrappers/deep",
                "/usr/lib64/libnano.so",
                "/usr/sbin/nologin",
            ]
        );
    }

    #[test]
    fn head_read_skips_non_executable_files_outside_a_bindir() {
        use pkg_format::SymlinkEntry;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        let files = vec![
            pkg_format::FileEntry::Regular(RegularFile {
                path: "/usr/share/doc/README".into(),
                mode: 0o644,
                sha256: "0".repeat(64),
                ..Default::default()
            }),
            // No mode line of its own: the 0644 above must not carry over,
            // and a symlink is reachable whatever it points at.
            pkg_format::FileEntry::Symlink(SymlinkEntry {
                path: "/opt/venv/bin/python3".into(),
                target: "/usr/bin/python3".into(),
                ..Default::default()
            }),
        ];
        let m = test_manifest("v", "bin", "1.0", 1, BTreeMap::new(), BTreeMap::new(), files);
        fs::write(&path, pkg_format::write(&m)).unwrap();

        assert_eq!(read_meta_head(&path).unwrap().exec_paths, ["/opt/venv/bin/python3"]);
    }

    #[test]
    fn the_head_scan_and_the_full_parse_index_the_same_paths() {
        // Two readers, one rule. A drift here is invisible until a gate
        // decides differently depending on which path loaded the manifest.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        let m = bindir_fixture();
        fs::write(&path, pkg_format::write(&m)).unwrap();

        let mut from_head = ResolutionIndex::default();
        from_head.absorb_head(&read_meta_head(&path).unwrap());
        let mut from_full = ResolutionIndex::default();
        from_full.absorb_manifest(&m);

        assert_eq!(from_head, from_full);
    }

    #[test]
    fn absolute_interp_outside_a_bindir_is_answered_not_shrugged() {
        let mut index = ResolutionIndex::default();
        index.absorb_manifest(&bindir_fixture());

        // Shipped and executable: satisfied, exactly as pkg-resolve reads it.
        assert_eq!(
            index.satisfies("interp", "/usr/bin/wrappers/deep"),
            Satisfaction::Yes
        );
        // Nothing ships it. Answering "unknown" here is what let a venv
        // shebang land uninstallable.
        assert_eq!(
            index.satisfies("interp", "/opt/venv/bin/python3"),
            Satisfaction::No
        );
        // Bare names still resolve by basename, bindir-only.
        assert_eq!(index.satisfies("interp", "nano"), Satisfaction::Yes);
        assert_eq!(index.satisfies("interp", "deep"), Satisfaction::No);
    }

    #[test]
    fn head_read_handles_a_manifest_with_no_files_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        let m = test_manifest(
            "empty",
            "data",
            "1.0",
            1,
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
        );
        fs::write(&path, pkg_format::write(&m)).unwrap();

        let head = read_meta_head(&path).unwrap();
        assert_eq!(head.manifest.package.name, "empty");
        assert!(head.exec_paths.is_empty());
    }

    #[test]
    fn head_read_decodes_an_escaped_path_through_the_real_parser() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pkg-meta");
        let files = vec![pkg_format::FileEntry::Regular(RegularFile {
            path: r"/usr/bin/od\dity".into(),
            mode: 0o755,
            sha256: "0".repeat(64),
            ..Default::default()
        })];
        let m = test_manifest(
            "odd",
            "bin",
            "1.0",
            1,
            BTreeMap::new(),
            BTreeMap::new(),
            files,
        );
        fs::write(&path, pkg_format::write(&m)).unwrap();

        assert_eq!(read_meta_head(&path).unwrap().exec_paths, [r"/usr/bin/od\dity"]);
    }

    #[test]
    fn a_shared_overlay_walk_matches_the_three_separate_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Base");
        write_meta_at(&root, "nano", "bin", "9.1", 3, &bindir_fixture());
        let roots = vec![root];

        let shared = overlay_indexes(&roots);
        assert_eq!(shared.rustlib, overlay_rustlib_index(&roots));
        assert_eq!(
            shared.soname.roots[0].iter().map(|p| p.sonames.clone()).collect::<Vec<_>>(),
            overlay_soname_index(&roots).roots[0]
                .iter()
                .map(|p| p.sonames.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(shared.resolution.satisfies("interp", "nano"), Satisfaction::Yes);
        assert_eq!(shared.resolution.satisfies("interp", "/usr/bin/nano"), Satisfaction::Yes);
        assert_eq!(shared.resolution.satisfies("interp", "deep"), Satisfaction::No);
        assert_eq!(shared.resolution.satisfies("package", "nano/bin"), Satisfaction::Yes);
    }

    #[test]
    fn abi_ge_is_numeric_dotted() {
        assert!(abi_ge("42.1", "42.1"));
        assert!(abi_ge("42.1", "38.0"));
        assert!(abi_ge("42.2", "42.1"));
        assert!(abi_ge("42.10", "42.9")); // numeric, not lexical
        assert!(!abi_ge("38.0", "42.1"));
        assert!(!abi_ge("42.0", "42.1"));
    }

    #[test]
    fn dev_soname_abi_reports_highest_provider_token() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(r, "libgpg-error", "1.51", 4, &[], &[("libgpg-error.so.0", Some("38.0"))]);
        write_meta_abi(r, "libgpg-error", "1.61", 1, &[], &[("libgpg-error.so.0", Some("42.1"))]);
        // A tokenless provider (pre-abi build) of a different soname.
        write_meta_abi(r, "libc", "2.42", 1, &[], &[("libc.so.6", None)]);
        let wanted = ["libgpg-error.so.0", "libc.so.6", "libnope.so.0"]
            .into_iter()
            .map(String::from)
            .collect();
        let dev = dev_soname_abi(r, &wanted);
        // Latest NVR (1.61) wins -> 42.1.
        assert_eq!(dev.get("libgpg-error.so.0"), Some(&Some("42.1".to_string())));
        assert_eq!(dev.get("libc.so.6"), Some(&None));
        assert_eq!(dev.get("libnope.so.0"), None);
    }

    #[test]
    fn dev_soname_abi_skips_recipes_providing_no_wanted_soname() {
        // A recipe that only *requires* a wanted soname (never provides it)
        // must not appear in the result, and a soname outside `wanted` is
        // never reported even when a recipe provides it.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(r, "openssl", "3.5", 1, &[], &[("libcrypto.so.3", Some("5.4"))]);
        write_meta_abi(r, "consumer", "1.0", 1, &[("libcrypto.so.3", ">=5.4")], &[]);
        write_meta_abi(r, "zlib", "1.3", 1, &[], &[("libz.so.1", Some("1.3"))]);
        let wanted = std::iter::once("libcrypto.so.3".to_string()).collect();
        let dev = dev_soname_abi(r, &wanted);
        assert_eq!(dev.get("libcrypto.so.3"), Some(&Some("5.4".to_string())));
        // libz.so.1 is provided but not wanted -- not computed.
        assert_eq!(dev.get("libz.so.1"), None);
    }

    #[test]
    fn overlay_soname_abi_reads_across_roots() {
        // The consumer's own stage repo (root A) ships the soname at 42.1; the
        // consumed repo underneath (root B) has an older 38.0 build of it and a
        // bare-provider libc. The merge takes the highest token per soname and
        // unions across roots -- neither root alone sees the whole picture.
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("Common");
        let b = tmp.path().join("Base");
        write_meta_abi(&a, "libgpg-error", "1.61", 1, &[], &[("libgpg-error.so.0", Some("42.1"))]);
        write_meta_abi(&b, "libgpg-error", "1.51", 4, &[], &[("libgpg-error.so.0", Some("38.0"))]);
        write_meta_abi(&b, "libc", "2.42", 1, &[], &[("libc.so.6", None)]);
        let wanted = ["libgpg-error.so.0", "libc.so.6"].into_iter().map(String::from).collect();
        let dev = overlay_soname_abi(&[a, b], &wanted);
        assert_eq!(dev.get("libgpg-error.so.0"), Some(&Some("42.1".to_string())));
        assert_eq!(dev.get("libc.so.6"), Some(&None));
    }

    #[test]
    fn overlay_soname_index_answers_every_wanted_set_like_a_fresh_walk() {
        // The cached index is built once with no `wanted` in hand, so it must
        // answer any later set exactly as the walking form would -- including
        // the sets it was never asked about and one naming nothing here.
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("Common");
        let b = tmp.path().join("Base");
        write_meta_abi(&a, "libgpg-error", "1.61", 1, &[], &[("libgpg-error.so.0", Some("42.1"))]);
        write_meta_abi(&b, "libgpg-error", "1.51", 4, &[], &[("libgpg-error.so.0", Some("38.0"))]);
        write_meta_abi(&b, "libc", "2.42", 1, &[], &[("libc.so.6", None)]);
        write_meta_abi(&b, "zlib", "1.3", 1, &[], &[("libz.so.1", Some("1.3"))]);
        let roots = vec![a, b];
        let index = overlay_soname_index(&roots);
        for wanted in [
            vec!["libgpg-error.so.0"],
            vec!["libc.so.6"],
            vec!["libz.so.1"],
            vec!["libgpg-error.so.0", "libc.so.6", "libz.so.1"],
            vec!["libnope.so.9"],
            vec![],
        ] {
            let wanted: BTreeSet<String> = wanted.into_iter().map(String::from).collect();
            assert_eq!(
                overlay_soname_abi_indexed(&index, &wanted),
                overlay_soname_abi(&roots, &wanted),
                "wanted {wanted:?}"
            );
        }
    }

    #[test]
    fn overlay_soname_index_honors_pointer_over_higher_nvr() {
        // The index picks each recipe's winning N-V-R from the paths, so the
        // named pointer must still beat a lingering higher build -- the same
        // contract dev_soname_abi_honors_pointer_over_higher_nvr asserts for
        // the walking form.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path().to_path_buf();
        write_meta_abi(&r, "libgpg-error", "1.51", 4, &[], &[("libgpg-error.so.0", Some("38.0"))]);
        write_meta_abi(&r, "libgpg-error", "1.61", 1, &[], &[("libgpg-error.so.0", Some("42.1"))]);
        write_targets(&r, &[("libgpg-error", "lib", "1.51", 4)]);
        let wanted: BTreeSet<String> =
            std::iter::once("libgpg-error.so.0".to_string()).collect();
        let index = overlay_soname_index(std::slice::from_ref(&r));
        assert_eq!(
            overlay_soname_abi_indexed(&index, &wanted).get("libgpg-error.so.0"),
            Some(&Some("38.0".to_string()))
        );
    }

    #[test]
    fn overlay_soname_abi_bare_provider_wins_over_token() {
        // A bare provider (soname == realname, whole ABI contract) in one root
        // must dominate a versioned token in another: the bare one satisfies
        // any floor, so the merged slot is `None` regardless of root order.
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare");
        let tok = tmp.path().join("tok");
        write_meta_abi(&bare, "openssl", "3.5", 1, &[], &[("libssl.so.3", None)]);
        write_meta_abi(&tok, "openssl-old", "3.0", 1, &[], &[("libssl.so.3", Some("1.0"))]);
        let wanted = std::iter::once("libssl.so.3".to_string()).collect();
        assert_eq!(overlay_soname_abi(&[bare.clone(), tok.clone()], &wanted).get("libssl.so.3"), Some(&None));
        assert_eq!(overlay_soname_abi(&[tok, bare], &wanted).get("libssl.so.3"), Some(&None));
    }

    #[test]
    fn dev_soname_abi_recovers_token_from_realname_past_truncated_files() {
        // The token comes from the file-manifest realname (no `abi` attr),
        // and the manifest carries a `[[files]]` table the head-slice skips
        // -- the phase-two full parse must still recover `0.42.1`.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_realname(r, "libgpg-error", "1.55", 2, "libgpg-error.so.0", "libgpg-error.so.0.42.1");
        let wanted = std::iter::once("libgpg-error.so.0".to_string()).collect();
        let dev = dev_soname_abi(r, &wanted);
        assert_eq!(dev.get("libgpg-error.so.0"), Some(&Some("42.1".to_string())));
    }

    #[test]
    fn latest_soname_provides_unions_recipe_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(r, "pcre2", "10.45", 1, &[], &[("libpcre2-8.so.0", Some("15.0"))]);
        // Older NVR is ignored.
        write_meta_abi(r, "pcre2", "10.44", 1, &[], &[("libpcre2-8.so.0", Some("14.0"))]);
        let prov = latest_soname_provides(r, "pcre2");
        assert_eq!(prov.get("libpcre2-8.so.0"), Some(&Some("15.0".to_string())));
        assert!(latest_soname_provides(r, "ghost").is_empty());
    }

    #[test]
    fn latest_soname_floors_collects_ge_constraints_only() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(
            r,
            "gnupg",
            "2.5.20",
            1,
            &[("libgpg-error.so.0", ">=42.1"), ("libc.so.6", "")],
            &[],
        );
        let floors = soname_floors_of(&latest_manifests(r, "gnupg"));
        assert_eq!(floors.get("libgpg-error.so.0"), Some(&"42.1".to_string()));
        // An empty (un-floored) soname require is not a floor.
        assert!(!floors.contains_key("libc.so.6"));
    }

    #[test]
    fn unions_requires_across_subpackages() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        // Same recipe+NVR, two subpkgs each linking a different soname.
        write_meta(r, "thing", "bin", "1.0", 1, &["libcrypt.so.1"], &[]);
        write_meta(r, "thing", "lib", "1.0", 1, &["libssl.so.3"], &[]);
        let idx = StageRepoIndex::load(r);
        assert_eq!(
            idx.consumers_of(&AbiCap::soname("libcrypt.so.1"))
                .iter()
                .map(|(p, _)| p.as_str().to_string())
                .collect::<Vec<_>>(),
            vec!["thing".to_string()]
        );
        assert_eq!(
            idx.consumers_of(&AbiCap::soname("libssl.so.3"))
                .iter()
                .map(|(p, _)| p.as_str().to_string())
                .collect::<Vec<_>>(),
            vec!["thing".to_string()]
        );
    }

    /// Write a signed `targets.json` naming exactly `entries`
    /// (recipe, subpkg, version, release) as the current set. Only the
    /// `.signed.targets` keys are read, so target bodies are empty.
    fn write_targets(root: &Path, entries: &[(&str, &str, &str, u32)]) {
        let keys: Vec<String> = entries
            .iter()
            .map(|(recipe, sub, ver, rel)| {
                format!("\"pkgs/{recipe}/{sub}/{ver}/{rel}/x86_64/pkg-meta\":{{}}")
            })
            .collect();
        let json = format!("{{\"signed\":{{\"targets\":{{{}}}}}}}", keys.join(","));
        let meta = root.join("metadata");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("targets.json"), json).unwrap();
    }

    /// Write a closure-store `pins.toml` naming `entries` (name, version,
    /// release) as current, in `write_closure_pins`'s format.
    fn write_pins_toml(root: &Path, entries: &[(&str, &str, u32)]) {
        let mut body = String::from("[pins]\n");
        for (name, v, r) in entries {
            body.push_str(&format!("{name} = \"{v}-{r}\"\n"));
        }
        fs::write(root.join("pins.toml"), body).unwrap();
    }

    #[test]
    fn repo_pins_prefers_targets_then_pins_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_pins_toml(r, &[("foo", "1.2", 3)]);
        assert_eq!(repo_pins(r).get("foo"), Some(&("1.2".to_string(), 3)));
        // targets.json is authoritative when both exist.
        write_targets(r, &[("foo", "bin", "2.0", 1)]);
        assert_eq!(repo_pins(r).get("foo"), Some(&("2.0".to_string(), 1)));
        // A root with neither pointer yields no pins (max fallback territory).
        let empty = tempfile::tempdir().unwrap();
        assert!(repo_pins(empty.path()).is_empty());
    }

    /// Past the current.json split, targets.json pins the map and lists no
    /// pkg-meta. The gnome-desktop shape: a reverted 51.0-2 lingers on disk
    /// while current.json names 44.5-13, so reading targets.json alone left
    /// the pin set empty and every gate read 51.0.
    #[test]
    fn repo_pins_follow_the_current_json_pinned_by_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        fs::create_dir_all(&meta).unwrap();
        let sha = "ab".repeat(32);
        fs::write(
            meta.join("targets.json"),
            format!(
                "{{\"signed\":{{\"targets\":{{\"metadata/current.json\":\
                 {{\"length\":1,\"hashes\":{{\"sha256\":\"{sha}\"}}}}}}}}}}"
            ),
        )
        .unwrap();
        let map = |v: &str, r: u32| {
            format!(
                "{{\"schema\":1,\"targets\":{{\"pkgs/gnome-desktop/lib/{v}/{r}/x86_64/pkg-meta\":{{}}}}}}"
            )
        };
        fs::write(meta.join(format!("{sha}.current.json")), map("44.5", 13)).unwrap();
        fs::write(meta.join("current.json"), map("51.0", 2)).unwrap();
        // The hashed file is the one targets.json signs, so it wins over the
        // plain name repo-server may already have rolled ahead.
        assert_eq!(repo_pins(tmp.path()).get("gnome-desktop"), Some(&("44.5".to_string(), 13)));

        fs::remove_file(meta.join(format!("{sha}.current.json"))).unwrap();
        assert_eq!(repo_pins(tmp.path()).get("gnome-desktop"), Some(&("51.0".to_string(), 2)));
    }

    /// The rust-loupe / repo-server shape: retired, unpinned, yet their
    /// published pkg-meta still sits in the store. A signed map pins every
    /// live package, so a name it leaves out is neither consumer nor provider.
    #[test]
    fn a_signed_repo_skips_a_name_it_does_not_pin() {
        let tmp = fixture();
        let r = tmp.path();
        write_targets(r, &[("libxcrypt", "lib", "4.5.2", 11), ("perl", "bin", "5.40.4", 9)]);
        let idx = StageRepoIndex::load(r);
        let got: Vec<String> = idx
            .consumers_of(&AbiCap::soname("libcrypt.so.1"))
            .iter()
            .map(|(p, _)| p.as_str().to_string())
            .collect();
        assert_eq!(got, vec!["perl".to_string()], "unpinned shadow is no consumer");
        assert!(latest_manifests(r, "shadow").is_empty());
        assert!(latest_provides_manifest(r, "newthing").is_none());
        assert!(latest_provides_manifest(r, "libxcrypt").is_some());

        // A closure store's pins.toml names only its overlay: the rest keep
        // the newest-on-disk fallback.
        let store = fixture();
        write_pins_toml(store.path(), &[("libxcrypt", "4.5.2", 11)]);
        let idx = StageRepoIndex::load(store.path());
        assert_eq!(idx.consumers_of(&AbiCap::soname("libcrypt.so.1")).len(), 2);
    }

    #[test]
    fn repo_pins_are_memoized_until_a_publish_renames_the_map() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        fs::create_dir_all(&meta).unwrap();
        fs::write(
            meta.join("targets.json"),
            "{\"signed\":{\"targets\":{\"metadata/current.json\":{\"length\":1}}}}",
        )
        .unwrap();
        let publish = |v: &str| {
            let body = format!(
                "{{\"targets\":{{\"pkgs/foo/lib/{v}/1/x86_64/pkg-meta\":{{}}}}}}"
            );
            fs::write(meta.join("current.json.tmp"), body).unwrap();
            fs::rename(meta.join("current.json.tmp"), meta.join("current.json")).unwrap();
        };
        publish("1.0");
        let first = repo_pins(tmp.path());
        assert!(Arc::ptr_eq(&first, &repo_pins(tmp.path())));

        publish("2.0");
        assert_eq!(repo_pins(tmp.path()).get("foo"), Some(&("2.0".to_string(), 1)));
    }

    #[test]
    fn latest_provides_manifest_honors_targets_pointer_over_higher_release() {
        // The openssl-incident shape for the ABI gate: libxcrypt's
        // promoted-away so.2 (rel 11) still sits in the additive store while
        // the signed pointer names rel 9 (so.1) as current. The provides
        // manifest must follow the pointer, not the max.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta(r, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_meta(r, "libxcrypt", "lib", "4.5.2", 11, &[], &["libcrypt.so.2"]);
        write_targets(r, &[("libxcrypt", "lib", "4.5.2", 9)]);
        let m = latest_provides_manifest(r, "libxcrypt").unwrap();
        assert_eq!(
            classify_provides_caps(&m).iter().map(|s| s.wire()).collect::<Vec<_>>(),
            vec!["libcrypt.so.1"],
            "pointer names rel 9 (so.1); the lingering rel 11 (so.2) must not win"
        );
    }

    #[test]
    fn latest_provides_manifest_pin_absent_falls_back_to_max() {
        // Soft-pin: a pointer naming an N-V-R not built here yet (bootstrap)
        // falls back to newest-on-disk rather than reporting nothing.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta(r, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_meta(r, "libxcrypt", "lib", "4.5.2", 11, &[], &["libcrypt.so.2"]);
        write_targets(r, &[("libxcrypt", "lib", "9.9.9", 1)]);
        let m = latest_provides_manifest(r, "libxcrypt").unwrap();
        assert_eq!(
            classify_provides_caps(&m).iter().map(|s| s.wire()).collect::<Vec<_>>(),
            vec!["libcrypt.so.2"]
        );
    }

    #[test]
    fn stage_index_consumers_follow_pointer_not_max() {
        // A consumer's ABI requires changed between releases: rel 1 linked
        // so.1, a lingering promoted-away rel 2 linked so.2. The pointer names
        // rel 1 current, so the reverse index reports the so.1 linkage only.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta(r, "app", "bin", "1.0", 1, &["libcrypt.so.1"], &[]);
        write_meta(r, "app", "bin", "1.0", 2, &["libcrypt.so.2"], &[]);
        write_targets(r, &[("app", "bin", "1.0", 1)]);
        let idx = StageRepoIndex::load(r);
        assert_eq!(
            idx.consumers_of(&AbiCap::soname("libcrypt.so.1"))
                .iter()
                .map(|(p, _)| p.as_str().to_string())
                .collect::<Vec<_>>(),
            vec!["app".to_string()]
        );
        assert!(idx.consumers_of(&AbiCap::soname("libcrypt.so.2")).is_empty());
    }

    #[test]
    fn dev_soname_abi_honors_pointer_over_higher_nvr() {
        // A provider's interface bumped 38.0 -> 42.1 across N-V-Rs, but the
        // pointer still names the lower 1.51 build current. The gate must see
        // 38.0 (what current offers), not 42.1 from the lingering higher one.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(r, "libgpg-error", "1.51", 4, &[], &[("libgpg-error.so.0", Some("38.0"))]);
        write_meta_abi(r, "libgpg-error", "1.61", 1, &[], &[("libgpg-error.so.0", Some("42.1"))]);
        write_targets(r, &[("libgpg-error", "lib", "1.51", 4)]);
        let wanted = std::iter::once("libgpg-error.so.0".to_string()).collect();
        let dev = dev_soname_abi(r, &wanted);
        assert_eq!(dev.get("libgpg-error.so.0"), Some(&Some("38.0".to_string())));
    }

    #[test]
    fn latest_soname_floors_honors_pins_toml_in_closure_store() {
        // The closure-store side of the gate: gnupg's current build (rel 1)
        // floors >=42.1; a lingering rel 2 floors >=99.9. pins.toml names
        // rel 1, so the floor read is 42.1, not the stale 99.9.
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        write_meta_abi(r, "gnupg", "2.5.20", 1, &[("libgpg-error.so.0", ">=42.1")], &[]);
        write_meta_abi(r, "gnupg", "2.5.20", 2, &[("libgpg-error.so.0", ">=99.9")], &[]);
        write_pins_toml(r, &[("gnupg", "2.5.20", 1)]);
        let floors = soname_floors_of(&latest_manifests(r, "gnupg"));
        assert_eq!(floors.get("libgpg-error.so.0"), Some(&"42.1".to_string()));
    }

    #[test]
    fn unreadable_is_present_but_unparsed_never_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(!manifests_unreadable(root, "zlib", &latest_manifests(root, "zlib")), "no build");
        let dir = root.join("pkgs/zlib/lib/1.3/1/x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), "not a pkg-meta\n").unwrap();
        assert!(manifests_unreadable(root, "zlib", &latest_manifests(root, "zlib")));
    }
}

#[cfg(test)]
mod resolution_index_probe {
    use super::*;
    #[test]
    fn probe_requires_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        use pkg_format::{
            Capability, Deps, Drops, License, Manifest, MultiInstallable, Namespace, PackageHeader,
            PayloadRef, Signature,
        };
        let mut req = BTreeMap::new();
        req.insert(
            Capability { namespace: Namespace::new("perl").unwrap(), name: "Git::I18N".into() },
            String::new(),
        );
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "gnupg".into(), subpkg: "bin".into(), version: "2.5.20".into(),
                release: 1, arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
            deps: Deps { requires: req, provides: Default::default(), conflicts: Default::default() },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(), public_key: "0".repeat(64), value: "0".repeat(128),
            },
        };
        let dir = r.join("pkgs/gnupg/bin/2.5.20/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
        let got = latest_resolvable_requires(r, "gnupg");
        println!("PROBE requires = {got:?}");
        assert!(!got.is_empty(), "requires came back empty");
    }
}
