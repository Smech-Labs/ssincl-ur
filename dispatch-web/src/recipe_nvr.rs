//! `GET /local/recipe-nvr?path=<dir>` -- read `<dir>/recipe.toml`
//! and return its `[recipe] name / version / release`.
//!
//! Companion to the dispatcher's `GET /api/v1/runs/{id}`: the Run
//! record's `recipe_path` points at a directory on the dispatcher
//! host containing `recipe.toml`, but the dispatcher API itself
//! doesn't read that file. The SPA can't open files from the
//! browser, so this endpoint sits in dispatch-web as a thin
//! filesystem reader. Single dispatch-host assumption (already
//! true elsewhere -- see how `Job.log_path` is consumed).
//!
//! The endpoint is unauthenticated like every other `/local/*`
//! route. The path is provided by the caller, so [`RecipeRoots`]
//! confines it to the recipe trees this host keeps.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// Wire shape: the three fields the SPA needs to render
/// `name-version-release` on the build-detail page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecipeNvr {
    pub name: String,
    pub version: String,
    pub release: u32,
}

/// Read `<dir>/recipe.toml` and project `[recipe] name / version
/// / release`. Returns `Err(reason)` when the directory or file
/// is missing, when the file doesn't parse, or when the path
/// fails the safety check.
pub fn load_nvr(recipe_dir: &Path) -> Result<RecipeNvr, String> {
    let recipe_toml = checked_recipe_toml_path(recipe_dir)?;
    let bytes = std::fs::read_to_string(&recipe_toml).map_err(|e| {
        format!("read {}: {e}", recipe_toml.display())
    })?;

    #[derive(Deserialize)]
    struct RecipeShell {
        recipe: RecipeFields,
    }
    #[derive(Deserialize)]
    struct RecipeFields {
        name: String,
        version: String,
        release: u32,
    }
    let parsed: RecipeShell = toml::from_str(&bytes).map_err(|e| {
        format!("parse {}: {e}", recipe_toml.display())
    })?;
    Ok(RecipeNvr {
        name: parsed.recipe.name,
        version: parsed.recipe.version,
        release: parsed.recipe.release,
    })
}

/// Read the raw `<dir>/recipe.toml` text, unparsed, for display in
/// the SPA's recipe inspector. Same path-safety rules as
/// `load_nvr`: absolute, no parent-dir component, read restricted
/// to `recipe.toml` under the directory. Scratch and designer
/// dispatches live outside any registry, so this is the only way
/// the build-detail page can surface the recipe the operator
/// actually built from.
pub fn load_recipe_toml(recipe_dir: &Path) -> Result<String, String> {
    let recipe_toml = checked_recipe_toml_path(recipe_dir)?;
    std::fs::read_to_string(&recipe_toml)
        .map_err(|e| format!("read {}: {e}", recipe_toml.display()))
}

/// The directories a `?path=` may resolve under: designer candidates,
/// the recipe registries, and the documented scratch staging dir.
/// Empty (every request refused) when dispatch-web runs without a layout.
#[derive(Debug, Clone, Default)]
pub struct RecipeRoots {
    pub roots: Arc<Vec<PathBuf>>,
}

/// Why a `?path=` was refused; maps to 422 / 404 / 403.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Invalid(String),
    Missing(String),
    Outside(String),
}

impl RecipeRoots {
    pub fn new(layout: Option<&deploy_env::Layout>, designer_journal: Option<&Path>) -> Self {
        let mut roots = Vec::new();
        if let Some(dir) = designer_journal.and_then(Path::parent) {
            roots.push(dir.join("candidates"));
        }
        if let Some(layout) = layout {
            roots.push(layout.recipes());
            roots.push(layout.state().join("scratch"));
        }
        Self { roots: Arc::new(roots) }
    }

    /// Canonical `path` when it resolves strictly below a root. Symlinks
    /// are resolved first, so a link inside a root cannot point out of it.
    pub fn confine(&self, path: &Path) -> Result<PathBuf, Refusal> {
        check_recipe_dir(path).map_err(Refusal::Invalid)?;
        let outside = || Refusal::Outside(format!("{} is not under a recipe root", path.display()));
        let Ok(real) = path.canonicalize() else {
            // Only a path lexically inside a root may learn it is missing.
            return if self.roots.iter().any(|r| path.starts_with(r) && path != r) {
                Err(Refusal::Missing(format!("{} does not exist", path.display())))
            } else {
                Err(outside())
            };
        };
        let inside = self
            .roots
            .iter()
            .filter_map(|r| r.canonicalize().ok())
            .any(|r| real != r && real.starts_with(&r));
        if inside { Ok(real) } else { Err(outside()) }
    }

    /// Confine `recipe_dir`, then its `recipe.toml`, so a symlinked
    /// recipe file cannot read outside the roots either.
    pub fn confine_recipe_toml(&self, recipe_dir: &Path) -> Result<PathBuf, Refusal> {
        let dir = self.confine(recipe_dir)?;
        let file = dir.join("recipe.toml");
        if file.symlink_metadata().is_err() {
            return Ok(dir);
        }
        self.confine(&file).map(|_| dir)
    }
}

/// Validate `recipe_dir`: reject relative paths and any `..`
/// component before touching the filesystem. Shared by the
/// single-file readers and the whole-directory bundle reader.
fn check_recipe_dir(recipe_dir: &Path) -> Result<(), String> {
    if !recipe_dir.is_absolute() {
        return Err(format!(
            "recipe_dir {} is not absolute",
            recipe_dir.display()
        ));
    }
    if recipe_dir.components().any(|c| {
        matches!(c, std::path::Component::ParentDir)
    }) {
        return Err(format!(
            "recipe_dir {} contains a parent-dir component",
            recipe_dir.display()
        ));
    }
    Ok(())
}

/// Validate `recipe_dir` and project it to `<dir>/recipe.toml`.
fn checked_recipe_toml_path(recipe_dir: &Path) -> Result<PathBuf, String> {
    check_recipe_dir(recipe_dir)?;
    Ok(recipe_dir.join("recipe.toml"))
}

/// Per-file display cap. A recipe's largest text artifact in
/// practice is a patch; an upstream-key.asc or a stray binary
/// should not be slurped into a JSON response, so anything past
/// this is reported by size with no `text`.
const MAX_RECIPE_FILE_BYTES: u64 = 256 * 1024;

/// Walk limits, so a large tree beside recipe.toml cannot stall a worker.
const MAX_RECIPE_FILES: usize = 512;
const MAX_RECIPE_DEPTH: usize = 8;
const MAX_RECIPE_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

/// One file inside a recipe / candidate directory, projected for
/// the SPA's proposal inspector. `text` carries the content when
/// the file is UTF-8 and within [`MAX_RECIPE_FILE_BYTES`];
/// otherwise `text` is None and `note` says why.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecipeFile {
    /// Path relative to the recipe directory, e.g. `recipe.toml`
    /// or `patches/0002-foo.patch`. Forward-slash separated.
    pub name: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Every readable file under a recipe directory, for the proposal
/// reviewer. Sorted with `recipe.toml` first, then the rest
/// alphabetically (patch blobs under `patches/`, `upstream-key.asc`,
/// in-tree source dirs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecipeBundle {
    pub dir: String,
    pub files: Vec<RecipeFile>,
    /// Set when a walk limit stopped the listing early.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Read every regular file under `recipe_dir` (recursing into
/// subdirectories such as `patches/`) and return their contents.
/// Same path-safety rules as the single-file readers: absolute,
/// no `..`. Symlinks are skipped (a `DirEntry` file_type reports
/// the link itself, so neither is_file nor is_dir holds), which
/// keeps the walk inside the directory the caller named.
pub fn load_recipe_bundle(recipe_dir: &Path) -> Result<RecipeBundle, String> {
    check_recipe_dir(recipe_dir)?;
    if !recipe_dir.is_dir() {
        return Err(format!(
            "recipe_dir {} is not a directory",
            recipe_dir.display()
        ));
    }
    let mut walk = Walk::default();
    collect_recipe_files(recipe_dir, recipe_dir, 0, &mut walk)?;
    let Walk { mut files, truncated, .. } = walk;
    files.sort_by(|a, b| {
        recipe_file_rank(&a.name)
            .cmp(&recipe_file_rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(RecipeBundle {
        dir: recipe_dir.display().to_string(),
        files,
        truncated,
    })
}

fn recipe_file_rank(name: &str) -> u8 {
    match name {
        "recipe.toml" => 0,
        _ => 1,
    }
}

#[derive(Default)]
struct Walk {
    files: Vec<RecipeFile>,
    inlined: u64,
    truncated: bool,
}

fn collect_recipe_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    walk: &mut Walk,
) -> Result<(), String> {
    if depth > MAX_RECIPE_DEPTH {
        walk.truncated = true;
        return Ok(());
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries {
        if walk.files.len() >= MAX_RECIPE_FILES {
            walk.truncated = true;
            return Ok(());
        }
        let entry = entry.map_err(|e| format!("read entry under {}: {e}", dir.display()))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        let path = entry.path();
        if kind.is_dir() {
            collect_recipe_files(root, &path, depth + 1, walk)?;
        } else if kind.is_file() {
            let budget = MAX_RECIPE_TOTAL_BYTES.saturating_sub(walk.inlined);
            let file = read_recipe_file(root, &path, budget.min(MAX_RECIPE_FILE_BYTES));
            if let Some(t) = &file.text {
                walk.inlined += t.len() as u64;
            }
            walk.files.push(file);
        }
        // Symlinks / specials are intentionally skipped.
    }
    Ok(())
}

fn read_recipe_file(root: &Path, path: &Path, cap: u64) -> RecipeFile {
    use std::io::Read;
    let name = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let unreadable = |name: String, e: std::io::Error| RecipeFile {
        name,
        bytes: 0,
        text: None,
        note: Some(format!("unreadable: {e}")),
    };
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return unreadable(name, e),
    };
    let len = match f.metadata() {
        Ok(m) => m.len(),
        Err(e) => return unreadable(name, e),
    };
    if len > cap {
        return RecipeFile {
            name,
            bytes: len,
            text: None,
            note: Some(format!("{len} bytes; too large to display inline")),
        };
    }
    let mut bytes = Vec::with_capacity(len as usize);
    if let Err(e) = (&mut f).take(cap + 1).read_to_end(&mut bytes) {
        return unreadable(name, e);
    }
    let len = bytes.len() as u64;
    if len > cap {
        return RecipeFile {
            name,
            bytes: len,
            text: None,
            note: Some(format!("{len} bytes; too large to display inline")),
        };
    }
    match String::from_utf8(bytes) {
        Ok(text) => RecipeFile {
            name,
            bytes: len,
            text: Some(text),
            note: None,
        },
        Err(_) => RecipeFile {
            name,
            bytes: len,
            text: None,
            note: Some(format!("binary file ({len} bytes)")),
        },
    }
}

/// Inner helper used by `designer.rs` to enrich TargetView /
/// BlockView with v/r when a target carries a recipe_path. Same
/// parsing rules as `load_nvr`; callers don't care about the
/// name field there, only v/r.
pub fn read_recipe_vr(recipe_path: &str) -> Option<(String, u32)> {
    let p = PathBuf::from(recipe_path);
    let recipe_toml = checked_recipe_toml_path(&p).ok()?;
    let md = std::fs::metadata(&recipe_toml).ok()?;
    let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let len = md.len();
    if let Ok(cache) = VR_CACHE.lock() {
        if let Some(e) = cache.get(&p) {
            if e.mtime == mtime && e.len == len {
                return Some(e.vr.clone());
            }
        }
    }
    let nvr = load_nvr(&p).ok()?;
    let vr = (nvr.version, nvr.release);
    if let Ok(mut cache) = VR_CACHE.lock() {
        if cache.len() >= VR_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(p, VrCacheEntry { mtime, len, vr: vr.clone() });
    }
    Some(vr)
}

/// Cache for [`read_recipe_vr`], keyed by recipe directory.
///
/// The closures list enriches every target of every un-reaped closure
/// with its recipe's v/r, so one `GET /local/designer` opened, read and
/// TOML-parsed a recipe.toml per target: the 2026-09-07 profile counted
/// 3,089 such targets and ~6,400 opens per request. Candidate recipes
/// are immutable once written (a new candidate gets a new ULID
/// directory), so (mtime, len) is a safe validity key -- the same one
/// `packages::payload_sizes` uses.
///
/// A path that cannot be read is not cached, so one that materializes
/// later is picked up rather than pinned to the miss.
struct VrCacheEntry {
    mtime: SystemTime,
    len: u64,
    vr: (String, u32),
}

/// Entries are small and the target corpus is bounded by the journal;
/// the cap only exists so reaped closures' paths cannot grow the map
/// without bound across a long-lived server.
const VR_CACHE_MAX_ENTRIES: usize = 100_000;

static VR_CACHE: LazyLock<Mutex<HashMap<PathBuf, VrCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
mod tests {
    use super::*;

    fn write_recipe(dir: &Path, name: &str, version: &str, release: u32) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!(
                "[recipe]\nname    = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n",
            ),
        )
        .unwrap();
    }

    #[test]
    fn load_nvr_reads_full_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tar");
        write_recipe(&dir, "tar", "1.35", 2);
        let got = load_nvr(&dir).unwrap();
        assert_eq!(got.name, "tar");
        assert_eq!(got.version, "1.35");
        assert_eq!(got.release, 2);
    }

    #[test]
    fn load_nvr_rejects_relative_path() {
        let err = load_nvr(Path::new("relative/dir")).unwrap_err();
        assert!(err.contains("not absolute"), "{err}");
    }

    #[test]
    fn load_nvr_rejects_parent_dir_traversal() {
        let err = load_nvr(Path::new("/etc/../etc")).unwrap_err();
        assert!(err.contains("parent-dir"), "{err}");
    }

    #[test]
    fn load_nvr_propagates_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("empty-recipe-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let err = load_nvr(&dir).unwrap_err();
        assert!(err.contains("read"), "{err}");
    }

    #[test]
    fn load_nvr_propagates_malformed_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bad-recipe-dir");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), "this is not toml [ [").unwrap();
        let err = load_nvr(&dir).unwrap_err();
        assert!(err.contains("parse"), "{err}");
    }

    #[test]
    fn load_recipe_toml_returns_raw_text() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("zlib");
        write_recipe(&dir, "zlib", "1.3.1", 1);
        let raw = load_recipe_toml(&dir).unwrap();
        assert!(raw.contains("[recipe]"), "{raw}");
        assert!(raw.contains("name    = \"zlib\""), "{raw}");
    }

    #[test]
    fn load_recipe_toml_rejects_relative_path() {
        let err = load_recipe_toml(Path::new("relative/dir")).unwrap_err();
        assert!(err.contains("not absolute"), "{err}");
    }

    #[test]
    fn load_recipe_toml_rejects_parent_dir_traversal() {
        let err = load_recipe_toml(Path::new("/etc/../etc")).unwrap_err();
        assert!(err.contains("parent-dir"), "{err}");
    }

    #[test]
    fn load_recipe_toml_propagates_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("empty");
        std::fs::create_dir_all(&dir).unwrap();
        let err = load_recipe_toml(&dir).unwrap_err();
        assert!(err.contains("read"), "{err}");
    }

    #[test]
    fn read_recipe_vr_returns_version_and_release() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("m4");
        write_recipe(&dir, "m4", "1.4.21", 7);
        let (v, r) = read_recipe_vr(dir.to_str().unwrap()).unwrap();
        assert_eq!(v, "1.4.21");
        assert_eq!(r, 7);
    }

    #[test]
    fn read_recipe_vr_none_when_file_missing() {
        assert!(read_recipe_vr("/does/not/exist/anywhere").is_none());
    }

    #[test]
    fn load_recipe_bundle_reads_all_files_well_known_first() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bzip2");
        std::fs::create_dir_all(dir.join("patches")).unwrap();
        write_recipe(&dir, "bzip2", "1.0.8", 1);
        std::fs::write(dir.join("upstream-key.asc"), "-----BEGIN PGP-----\n").unwrap();
        std::fs::write(dir.join("patches").join("0001-x.patch"), "--- a\n+++ b\n").unwrap();

        let bundle = load_recipe_bundle(&dir).unwrap();
        let names: Vec<&str> = bundle.files.iter().map(|f| f.name.as_str()).collect();
        // recipe.toml first, then the rest alphabetically.
        assert_eq!(
            names,
            vec!["recipe.toml", "patches/0001-x.patch", "upstream-key.asc"]
        );
        let recipe = &bundle.files[0];
        assert!(recipe.text.as_deref().unwrap().contains("[recipe]"));
        assert!(recipe.note.is_none());
    }

    #[test]
    fn load_recipe_bundle_marks_binary_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&dir).unwrap();
        write_recipe(&dir, "pkg", "1.0", 1);
        std::fs::write(dir.join("blob.bin"), [0xff, 0xfe, 0x00, 0x01]).unwrap();

        let bundle = load_recipe_bundle(&dir).unwrap();
        let blob = bundle.files.iter().find(|f| f.name == "blob.bin").unwrap();
        assert!(blob.text.is_none());
        assert!(blob.note.as_deref().unwrap().contains("binary"));
        assert_eq!(blob.bytes, 4);
    }

    #[test]
    fn load_recipe_bundle_rejects_relative_and_parent_dir() {
        assert!(load_recipe_bundle(Path::new("relative/dir"))
            .unwrap_err()
            .contains("not absolute"));
        assert!(load_recipe_bundle(Path::new("/etc/../etc"))
            .unwrap_err()
            .contains("parent-dir"));
    }

    #[test]
    fn load_recipe_bundle_errors_when_not_a_directory() {
        let err = load_recipe_bundle(Path::new("/does/not/exist/anywhere")).unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[test]
    fn max_recipe_file_bytes_is_256_kib() {
        assert_eq!(MAX_RECIPE_FILE_BYTES, 256 * 1024);
        assert_eq!(MAX_RECIPE_FILE_BYTES, 262_144);
    }

    #[test]
    fn recipe_file_inlines_at_the_cap_and_truncates_one_byte_over() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&dir).unwrap();
        write_recipe(&dir, "pkg", "1.0", 1);
        let cap = MAX_RECIPE_FILE_BYTES as usize;
        std::fs::write(dir.join("at-cap.txt"), "a".repeat(cap)).unwrap();
        std::fs::write(dir.join("over-cap.txt"), "a".repeat(cap + 1)).unwrap();

        let bundle = load_recipe_bundle(&dir).unwrap();
        let at = bundle.files.iter().find(|f| f.name == "at-cap.txt").unwrap();
        assert_eq!(at.bytes, cap as u64);
        assert!(at.text.is_some(), "a file exactly at the cap must inline");
        assert!(at.note.is_none());

        let over = bundle.files.iter().find(|f| f.name == "over-cap.txt").unwrap();
        assert_eq!(over.bytes, cap as u64 + 1);
        assert!(over.text.is_none(), "one byte over the cap must not inline");
        assert!(over.note.as_deref().unwrap().contains("too large"));
    }

    #[test]
    fn a_sparse_huge_file_is_reported_by_size_unread() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        let f = std::fs::File::create(dir.join("huge.img")).unwrap();
        f.set_len(8 << 30).unwrap();

        let bundle = load_recipe_bundle(&dir).unwrap();
        let huge = bundle.files.iter().find(|f| f.name == "huge.img").unwrap();
        assert_eq!(huge.bytes, 8 << 30);
        assert!(huge.text.is_none());
        assert!(huge.note.as_deref().unwrap().contains("too large"));
    }

    #[test]
    fn a_tree_past_the_file_cap_is_truncated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        for i in 0..MAX_RECIPE_FILES + 5 {
            std::fs::write(dir.join(format!("f{i}")), "x").unwrap();
        }
        let bundle = load_recipe_bundle(&dir).unwrap();
        assert_eq!(bundle.files.len(), MAX_RECIPE_FILES);
        assert!(bundle.truncated);
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(json.contains("\"truncated\":true"), "{json}");
    }

    #[test]
    fn a_tree_past_the_depth_cap_is_truncated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        let mut deep = dir.clone();
        for i in 0..MAX_RECIPE_DEPTH + 2 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("leaf"), "x").unwrap();
        let mut at_cap = dir.clone();
        for i in 0..MAX_RECIPE_DEPTH {
            at_cap = at_cap.join(format!("d{i}"));
        }
        std::fs::write(at_cap.join("mid"), "x").unwrap();
        let bundle = load_recipe_bundle(&dir).unwrap();
        assert!(bundle.truncated);
        assert!(bundle.files.iter().all(|f| !f.name.ends_with("leaf")));
        assert!(bundle.files.iter().any(|f| f.name.ends_with("d7/mid")), "{:?}", bundle.files);
    }

    #[test]
    fn a_small_tree_is_not_truncated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        let bundle = load_recipe_bundle(&dir).unwrap();
        assert!(!bundle.truncated);
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(!json.contains("truncated"), "{json}");
    }

    #[test]
    fn inline_text_stops_at_the_total_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        let n = (MAX_RECIPE_TOTAL_BYTES / MAX_RECIPE_FILE_BYTES) as usize + 2;
        for i in 0..n {
            std::fs::write(dir.join(format!("p{i}")), "a".repeat(MAX_RECIPE_FILE_BYTES as usize))
                .unwrap();
        }
        let bundle = load_recipe_bundle(&dir).unwrap();
        let inlined: u64 = bundle
            .files
            .iter()
            .filter_map(|f| f.text.as_ref())
            .map(|t| t.len() as u64)
            .sum();
        assert!(inlined <= MAX_RECIPE_TOTAL_BYTES, "{inlined}");
        assert!(bundle.files.iter().any(|f| f.text.is_none()));
    }

    #[test]
    fn the_total_budget_is_eight_mebibytes() {
        assert_eq!(MAX_RECIPE_TOTAL_BYTES, 8 << 20);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        std::fs::write(dir.join("big.patch"), "a".repeat(64 * 1024)).unwrap();
        let bundle = load_recipe_bundle(&dir).unwrap();
        let f = bundle.files.iter().find(|f| f.name == "big.patch").unwrap();
        assert_eq!(f.text.as_ref().map(String::len), Some(64 * 1024), "{:?}", f.note);
    }

    #[test]
    fn a_file_longer_than_its_stat_says_is_not_shown_cut_short() {
        let f = read_recipe_file(Path::new("/proc/self"), Path::new("/proc/self/status"), 4);
        assert_eq!(f.text, None);
        assert_eq!(f.bytes, 5);
        assert!(f.note.as_deref().unwrap().contains("too large"), "{f:?}");
    }

    #[test]
    fn an_unreadable_file_is_noted_not_fatal() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        let locked = dir.join("locked");
        std::fs::write(&locked, "x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&locked).is_ok() {
            return;
        }
        let bundle = load_recipe_bundle(&dir).unwrap();
        let f = bundle.files.iter().find(|f| f.name == "locked").unwrap();
        assert!(f.note.as_deref().unwrap().starts_with("unreadable"), "{f:?}");
        assert!(bundle.files.iter().any(|f| f.name == "recipe.toml"));
    }

    #[test]
    fn load_recipe_bundle_skips_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&dir).unwrap();
        write_recipe(&dir, "pkg", "1.0", 1);
        // A symlink pointing outside the dir must not be followed or
        // listed -- the walk stays inside the named directory.
        std::os::unix::fs::symlink("/etc/hostname", dir.join("escape")).unwrap();

        let bundle = load_recipe_bundle(&dir).unwrap();
        let names: Vec<&str> = bundle.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["recipe.toml"]);
    }

    #[test]
    fn read_recipe_vr_reparses_when_the_recipe_is_rewritten() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("zlib");
        write_recipe(&dir, "zlib", "1.3.1", 1);
        let p = dir.to_str().unwrap();
        assert_eq!(read_recipe_vr(p), Some(("1.3.1".into(), 1)));

        // A bumped recipe changes the file length, so the identity key
        // moves and the cached pair must not be served.
        write_recipe(&dir, "zlib", "1.3.10", 2);
        assert_eq!(read_recipe_vr(p), Some(("1.3.10".into(), 2)));
        // Unchanged file: the cached pair answers.
        assert_eq!(read_recipe_vr(p), Some(("1.3.10".into(), 2)));
    }

    fn stamp(dir: &Path, secs: u64) {
        let f = std::fs::File::options().write(true).open(dir.join("recipe.toml")).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs)).unwrap();
    }

    #[test]
    fn read_recipe_vr_keys_its_cache_on_mtime_and_length() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("acl");
        let p = dir.to_str().unwrap();
        write_recipe(&dir, "acl", "1.0", 1);
        stamp(&dir, 1_000_000);
        assert_eq!(read_recipe_vr(p), Some(("1.0".into(), 1)));
        let other = tmp.path().join("attr");
        write_recipe(&other, "attr", "2.5", 1);
        assert_eq!(read_recipe_vr(other.to_str().unwrap()), Some(("2.5".into(), 1)));

        write_recipe(&dir, "acl", "2.0", 1);
        stamp(&dir, 1_000_000);
        assert_eq!(read_recipe_vr(p), Some(("1.0".into(), 1)));
        write_recipe(&dir, "acl", "2.0.1", 1);
        stamp(&dir, 1_000_000);
        assert_eq!(read_recipe_vr(p), Some(("2.0.1".into(), 1)));
        write_recipe(&dir, "acl", "3.0.1", 1);
        stamp(&dir, 2_000_000);
        assert_eq!(read_recipe_vr(p), Some(("3.0.1".into(), 1)));
    }

    #[test]
    fn read_recipe_vr_does_not_pin_a_missing_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("later");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.to_str().unwrap();
        assert_eq!(read_recipe_vr(p), None);

        // The miss is not cached, so a recipe written afterwards is
        // picked up rather than reported missing forever.
        write_recipe(&dir, "later", "2.0", 3);
        assert_eq!(read_recipe_vr(p), Some(("2.0".into(), 3)));
    }

    fn roots_under(tmp: &Path) -> (deploy_env::Layout, RecipeRoots) {
        let layout = deploy_env::Layout::under(tmp);
        let journal = layout.component("designer").join("journal.sqlite");
        let roots = RecipeRoots::new(Some(&layout), Some(&journal));
        (layout, roots)
    }

    #[test]
    fn confine_accepts_dirs_below_each_root() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        for dir in [
            layout.component("designer").join("candidates/zlib/01J"),
            layout.recipes().join("dev/zlib"),
            layout.state().join("scratch/rust-plan/pkg-cli"),
        ] {
            write_recipe(&dir, "zlib", "1.3.1", 1);
            assert_eq!(roots.confine(&dir), Ok(dir.canonicalize().unwrap()));
            assert!(roots.confine_recipe_toml(&dir).is_ok());
        }
    }

    #[test]
    fn confine_refuses_the_keys_dir_and_etc() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        std::fs::create_dir_all(layout.keys()).unwrap();
        assert!(matches!(roots.confine(&layout.keys()), Err(Refusal::Outside(_))));
        assert!(matches!(roots.confine(Path::new("/etc")), Err(Refusal::Outside(_))));
        assert!(matches!(roots.confine(&layout.statedir()), Err(Refusal::Outside(_))));
    }

    #[test]
    fn confine_refuses_a_root_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        std::fs::create_dir_all(layout.recipes()).unwrap();
        assert!(matches!(roots.confine(&layout.recipes()), Err(Refusal::Outside(_))));
    }

    #[test]
    fn confine_refuses_everything_without_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pkg");
        write_recipe(&dir, "pkg", "1.0", 1);
        assert!(matches!(RecipeRoots::default().confine(&dir), Err(Refusal::Outside(_))));
    }

    #[test]
    fn confine_refuses_a_symlinked_dir_escaping_a_root() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        std::fs::create_dir_all(layout.keys()).unwrap();
        std::fs::create_dir_all(layout.recipes().join("dev")).unwrap();
        let link = layout.recipes().join("dev/escape");
        std::os::unix::fs::symlink(layout.keys(), &link).unwrap();
        assert!(matches!(roots.confine(&link), Err(Refusal::Outside(_))));
    }

    #[test]
    fn confine_recipe_toml_refuses_a_symlinked_recipe_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        let dir = layout.recipes().join("dev/evil");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(layout.keys()).unwrap();
        std::fs::write(layout.key_file("auth.seed"), "secret").unwrap();
        std::os::unix::fs::symlink(layout.key_file("auth.seed"), dir.join("recipe.toml")).unwrap();
        assert!(matches!(roots.confine_recipe_toml(&dir), Err(Refusal::Outside(_))));
    }

    #[test]
    fn confine_recipe_toml_lets_a_missing_recipe_file_through() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        let dir = layout.recipes().join("dev/empty");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(roots.confine_recipe_toml(&dir).is_ok());
    }

    #[test]
    fn confine_reports_missing_only_inside_a_root() {
        let tmp = tempfile::tempdir().unwrap();
        let (layout, roots) = roots_under(tmp.path());
        assert!(matches!(
            roots.confine(&layout.recipes().join("dev/gone")),
            Err(Refusal::Missing(_))
        ));
        assert!(matches!(
            roots.confine(Path::new("/does/not/exist/anywhere")),
            Err(Refusal::Outside(_))
        ));
        assert!(matches!(roots.confine(Path::new("relative")), Err(Refusal::Invalid(_))));
    }

    #[test]
    fn read_recipe_vr_rejects_a_parent_dir_escape() {
        assert_eq!(read_recipe_vr("/var/lib/dispatcher/../etc"), None);
    }
}
