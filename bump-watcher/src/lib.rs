//! Level-triggered ABI-drift reconciler: finds winners requiring a capability
//! no winner provides any more, which designer's edge-triggered cascade can
//! miss. See docs/design/abi-rebuild.md.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autobuilder_rebuild::{AbiCap, classify_provides_caps, classify_requires_caps};
use pkg_format::Manifest;

pub mod config;
pub mod db;
pub mod seed;
pub mod watch;

/// A recipe's ABI-capability surface at its latest N-V-R in a repo: the union
/// of provides and requires (soname + rustlib) across every subpackage of that
/// build.
#[derive(Debug, Clone)]
pub struct RecipeAbi {
    pub recipe: String,
    pub version: String,
    pub release: u32,
    pub provides: BTreeSet<AbiCap>,
    pub requires: BTreeSet<AbiCap>,
}

impl RecipeAbi {
    pub fn nvr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }
}

/// The soname surface of every recipe's winner in a repo's `pkgs/` tree.
#[derive(Debug, Default)]
pub struct RepoAbi {
    pub recipes: BTreeMap<String, RecipeAbi>,
}

/// Named-pointer winner set: recipe name -> its current `(version,
/// release)`. This is the build resolver's ground truth -- the dispatcher's
/// `pins.toml`, one candidate per coordinate -- NOT the max N-V-R on disk.
/// Superseded and reverted-away builds linger in the repo (their pkg-meta
/// is never deleted) but are not winners; selecting by disk-max would treat
/// a reverted openssl 4.0.1 as current when the pin is back at 3.5.6.
pub type Pins = BTreeMap<String, (String, u32)>;

/// Parse a `pins.toml` (`[pins]` table of `name = "version-release"`, as
/// written by designer and read by the dispatcher). An Ur Project version
/// carries no dash, so the last `-` splits version from release. Malformed
/// entries are dropped and their names returned beside the pins.
pub fn parse_pins(text: &str) -> Result<(Pins, Vec<String>), String> {
    #[derive(serde::Deserialize)]
    struct PinsFile {
        #[serde(default)]
        pins: BTreeMap<String, String>,
    }
    let parsed = toml::from_str::<PinsFile>(text).map_err(|e| e.to_string())?;
    let mut pins = Pins::new();
    let mut dropped = Vec::new();
    for (name, nvr) in parsed.pins {
        match nvr.rsplit_once('-').and_then(|(v, r)| Some((v, r.parse::<u32>().ok()?))) {
            Some((v, rel)) => {
                pins.insert(name, (v.to_string(), rel));
            }
            None => dropped.push(name),
        }
    }
    Ok((pins, dropped))
}

/// Where a published repo records its current pointer. Mirrors
/// `repo_server::PROVISIONAL_PINS_FILE`.
pub const PUBLISHED_PINS_FILE: &str = "metadata/provisional_pins.json";

/// The pointer the dispatcher last published into a repo: one N-V-R per
/// name, from `<repo>/metadata/provisional_pins.json`. This, not a
/// registry's recipe.toml, is the published winner set -- a promoted recipe
/// whose build has not landed is still current at its previous N-V-R.
/// Absent -> empty; unreadable or unparsable -> an error naming the file.
pub fn published_pins(repo_root: &Path) -> Result<Pins, String> {
    #[derive(serde::Deserialize)]
    struct Entry {
        version: String,
        release: u32,
    }
    #[derive(serde::Deserialize)]
    struct PinsFile {
        #[serde(default)]
        pins: BTreeMap<String, Entry>,
    }
    let path = repo_root.join(PUBLISHED_PINS_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Pins::new()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let doc = serde_json::from_slice::<PinsFile>(&bytes)
        .map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok(doc.pins.into_iter().map(|(n, e)| (n, (e.version, e.release))).collect())
}

/// Registered recipe names from a `registry.toml`: the last component of
/// each `[[recipe]] path`, whatever the directory structure
/// (`rolling/<name>`, `recipes/<name>`, `kde/plasma/<name>`, `<name>`).
pub(crate) fn read_registry_names(registry_toml: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(registry_toml) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
        return Vec::new();
    };
    let Some(arr) = doc.get("recipe").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|e| e.get("path").and_then(|v| v.as_str()))
        .filter_map(registry_layout::entry_name)
        .map(str::to_string)
        .collect()
}

impl RepoAbi {
    /// Winner set from the named pointers, resolved across a repo `chain`
    /// (published repos in priority order, e.g. `[Base, Common]`). For each
    /// pinned recipe:
    ///
    /// - Read exactly its pinned N-V-R's subpackages; the first chain repo
    ///   carrying that build wins (the resolver's discipline).
    /// - If no chain repo has the pinned N-V-R (the pin points at an
    ///   in-flight build not yet published -- e.g. a mass release-bump whose
    ///   builds have not landed), fall back to the newest published *release
    ///   of the pinned version*. A release bump is soname-stable, so this
    ///   yields the right provides; the fallback never crosses to a different
    ///   version, which could carry an unpromoted soname (a reverted-away or
    ///   never-promoted higher build left on disk).
    /// - If the pinned version is published at no release, the recipe is
    ///   treated as absent -- a note flags any non-pinned on-disk orphan.
    ///   Selecting that orphan would invent a phantom soname bump (the
    ///   openssl 3.5.6-pin / on-disk 4.0.1 cascade).
    ///
    /// Returns the winner ABI plus human-readable notes (fallbacks and
    /// recipes absent from the chain entirely).
    pub fn load_pinned_chain(chain: &[&Path], pins: &Pins) -> (Self, Vec<String>) {
        let mut recipes = BTreeMap::new();
        let mut notes = Vec::new();
        for (name, (version, release)) in pins {
            let mut hit = None;
            for repo in chain {
                let metas = read_pinned_metas(&repo.join("pkgs").join(name), version, *release);
                if !metas.is_empty() {
                    hit = Some((version.clone(), *release, metas));
                    break;
                }
            }
            let (v, r, metas) = match hit
                .or_else(|| newest_release_of_version(chain, name, version))
            {
                Some(found) => {
                    if found.1 != *release {
                        notes.push(format!(
                            "{name}: pinned {version}-{release} not in chain, using published {version}-{}",
                            found.1
                        ));
                    }
                    found
                }
                None => {
                    // The pinned version is published at no release. A higher
                    // (or otherwise different) version may sit on disk -- a
                    // reverted-away or never-promoted build. It is NOT a
                    // winner; crossing to it invents a phantom soname bump.
                    // Flag the orphan and treat the recipe as absent.
                    match newest_in_chain(chain, name) {
                        Some((ov, orr)) => notes.push(format!(
                            "{name}: pinned {version}-{release} absent from chain; \
                             ignoring non-pinned on-disk {ov}-{orr}"
                        )),
                        None => notes
                            .push(format!("{name}: pinned {version}-{release} absent from chain")),
                    }
                    continue;
                }
            };
            recipes.insert(name.clone(), union_abi(name, &v, r, &metas));
        }
        (Self { recipes }, notes)
    }

    /// Disk-max winner selection: for each recipe under `<stage_root>/pkgs`,
    /// pick its highest N-V-R present on disk. WRONG for a live repo (ignores
    /// reverts/pins) -- retained only for the floor, whose curated single
    /// build makes disk-max and pinned agree, and as a last-resort fallback.
    pub fn load_disk_max(stage_root: &Path) -> Self {
        let mut recipes = BTreeMap::new();
        let pkgs = stage_root.join("pkgs");
        let Ok(entries) = std::fs::read_dir(&pkgs) else {
            return Self { recipes };
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let recipe = entry.file_name().to_string_lossy().into_owned();
            let metas = latest_nvr_manifests(&entry.path());
            if let Some(first) = metas.first() {
                let (v, r) = (first.package.version.clone(), first.package.release);
                recipes.insert(recipe.clone(), union_abi(&recipe, &v, r, &metas));
            }
        }
        Self { recipes }
    }

    /// Union of every ABI capability provided by any winner in this repo.
    pub fn provided_caps(&self) -> BTreeSet<AbiCap> {
        self.recipes
            .values()
            .flat_map(|r| r.provides.iter().cloned())
            .collect()
    }
}

/// Every pkg-meta under `dir` (a `pkgs/<recipe>` tree) at exactly `(version,
/// release)`. Empty when that build is not present.
///
/// The N-V-R is encoded in the path
/// (`pkgs/<recipe>/<subpkg>/<version>/<release>/<arch>/pkg-meta`), so this
/// descends straight into each subpackage's pinned `<version>/<release>`
/// directory instead of walking -- and parsing -- the recipe's entire build
/// history. A live Base carries thousands of superseded pkg-meta per recipe;
/// reading only the pinned N-V-R keeps a reconcile pass proportional to the
/// winner set, not to accumulated disk history. The manifest-field check is
/// kept as the source of truth for the returned set.
fn read_pinned_metas(dir: &Path, version: &str, release: u32) -> Vec<Manifest> {
    let release_dir = release.to_string();
    let Ok(subpkgs) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sub in subpkgs.flatten() {
        let nvr_dir = sub.path().join(version).join(&release_dir);
        for path in repo_layout::pkg_meta_paths(&nvr_dir).filter_map(Result::ok) {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(m) = pkg_format::parse(&bytes) {
                    if m.package.version == version && m.package.release == release {
                        out.push(m);
                    }
                }
            }
        }
    }
    out
}

/// Every pkg-meta for `recipe` across the whole `chain`, unfiltered.
fn collect_chain_metas(chain: &[&Path], recipe: &str) -> Vec<Manifest> {
    let mut all: Vec<Manifest> = Vec::new();
    for repo in chain {
        let dir = repo.join("pkgs").join(recipe);
        for path in repo_layout::pkg_meta_paths(&dir).filter_map(Result::ok) {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(m) = pkg_format::parse(&bytes) {
                    all.push(m);
                }
            }
        }
    }
    all
}

/// The newest published *release* of `recipe` at exactly `version` across the
/// chain, with its subpackage manifests. An Ur Project release bump is
/// soname-stable, so this is the publish-lag fallback when the pin's exact
/// release has not yet landed: it yields the pinned version's provides
/// without ever crossing to a different version. Crossing versions is the bug
/// this replaces -- a higher on-disk version (a revert left behind, or a
/// never-promoted candidate) carries a different, unpromoted soname.
fn newest_release_of_version(
    chain: &[&Path],
    recipe: &str,
    version: &str,
) -> Option<(String, u32, Vec<Manifest>)> {
    let matching: Vec<Manifest> = collect_chain_metas(chain, recipe)
        .into_iter()
        .filter(|m| m.package.version == version)
        .collect();
    let best_rel = matching.iter().map(|m| m.package.release).max()?;
    let metas = matching
        .into_iter()
        .filter(|m| m.package.release == best_rel)
        .collect();
    Some((version.to_string(), best_rel, metas))
}

/// The newest N-V-R of `recipe` present anywhere in the `chain`, across all
/// versions. Used only to describe an ignored non-pinned orphan in a note --
/// never as a winner.
fn newest_in_chain(chain: &[&Path], recipe: &str) -> Option<(String, u32)> {
    collect_chain_metas(chain, recipe)
        .iter()
        .map(nvr_of)
        .max_by(cmp_nvr)
}

fn union_abi(recipe: &str, version: &str, release: u32, metas: &[Manifest]) -> RecipeAbi {
    let mut provides = BTreeSet::new();
    let mut requires = BTreeSet::new();
    for m in metas {
        provides.extend(classify_provides_caps(m));
        requires.extend(classify_requires_caps(m));
    }
    RecipeAbi {
        recipe: recipe.to_string(),
        version: version.to_string(),
        release,
        provides,
        requires,
    }
}

/// Every pkg-meta at the recipe's newest N-V-R. Version is compared via the
/// resolver's rpmvercmp, then release -- identical to designer's abi_index
/// so the two agree on which build is the winner.
fn latest_nvr_manifests(recipe_dir: &Path) -> Vec<Manifest> {
    let mut all: Vec<Manifest> = Vec::new();
    for path in repo_layout::pkg_meta_paths(recipe_dir).filter_map(Result::ok) {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(m) = pkg_format::parse(&bytes) {
                all.push(m);
            }
        }
    }
    let Some(best) = all.iter().map(nvr_of).max_by(cmp_nvr) else {
        return Vec::new();
    };
    all.iter()
        .filter(|m| cmp_nvr(&nvr_of(m), &best) == std::cmp::Ordering::Equal)
        .cloned()
        .collect()
}

fn nvr_of(m: &Manifest) -> (String, u32) {
    (m.package.version.clone(), m.package.release)
}

fn cmp_nvr(a: &(String, u32), b: &(String, u32)) -> std::cmp::Ordering {
    pkg_resolve::cmp_nvr(&a.0, a.1 as u64, &b.0, b.1 as u64)
}

/// Why a required ABI capability is unsatisfied by the repo winner set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// A pinned winner provides a same-base capability at a *different* token
    /// than the consumer requires -- the dependency's soname was bumped, or a
    /// crate was rebuilt to a new metadata hash (a rustlib bump / rustc
    /// epoch), and the old token is gone from the winner set. This is the
    /// actionable signal: rebuild the consumer (release bump) against the new
    /// ABI. It takes precedence over floor-satisfaction, because the frozen
    /// floor can still list the pre-bump provider that the pin has superseded.
    Stale,
    /// No winner provides the capability, no winner provides a same-base
    /// bumped one, and the floor does not provide it either. The provider is
    /// either genuinely missing/broken or lives in a repo not scanned here
    /// (e.g. a toolchain runtime lib outside the given --repo). Informational,
    /// not rebuild-due -- widen the scanned chain or the floor to resolve it.
    Missing,
}

/// One unsatisfied ABI-capability requirement of one repo winner.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Drift {
    pub recipe: String,
    pub nvr: String,
    pub cap: AbiCap,
    pub kind: DriftKind,
    /// A repo winner providing a same-base capability at a *different* token
    /// (e.g. `nettle` provides `libhogweed.so.7` when the unsatisfied require
    /// is `libhogweed.so.6`; or a crate rebuilt to a new hash) -- the likely
    /// rebuild-ABI source.
    pub bumped_provider: Option<String>,
    /// The current N-V-R of `bumped_provider` in the winner set (the bump
    /// that stranded this consumer) -- the dedup key a seeder rebuilds
    /// against, so a consumer is re-seeded only when the provider bumps
    /// again.
    pub provider_nvr: Option<String>,
    /// The same-base capability the winner set provides *instead* of
    /// `cap` (`libhogweed.so.8` where `cap` is `libhogweed.so.6`).
    /// Together with `cap` this is the ABI vector a seeded rebuild is
    /// filed under, so the designer's promotion rationale can say what
    /// moved rather than only what went missing. `None` for a MISSING
    /// drift, where nothing replaced the capability.
    pub provided_cap: Option<AbiCap>,
}

/// Compute ABI drift over the pinned winner set. For each winner's required
/// capability `C` (soname or rustlib) not provided by any winner:
///
/// 1. If a winner provides a same-base capability at a different token, `C`
///    was bumped out -> STALE (rebuild-due). Checked first, so a floor that
///    still lists the pre-bump provider cannot mask a real bump. For a
///    soname this is a `.so.` major move; for a rustlib it is a crate rebuilt
///    to a new metadata hash (a crate bump, a dep-hash ripple, or a rustc
///    epoch) -- the obsolete-`.rlib` signal.
/// 2. Else if the floor provides `C`, it is satisfied at build time by an
///    unbumped toolchain/floor library -> not drift (skipped).
/// 3. Else -> MISSING (provider absent from the scanned winners and floor).
///
/// Result is sorted for determinism.
pub fn compute_drift(repo: &RepoAbi, floor: &RepoAbi) -> Vec<Drift> {
    let repo_provides = repo.provided_caps();
    let floor_provides = floor.provided_caps();

    let mut providers_by_base: BTreeMap<(String, String), BTreeSet<&str>> = BTreeMap::new();
    for r in repo.recipes.values() {
        for c in &r.provides {
            providers_by_base
                .entry(c.base_key())
                .or_default()
                .insert(r.recipe.as_str());
        }
    }

    let mut out = Vec::new();
    for r in repo.recipes.values() {
        for c in &r.requires {
            if repo_provides.contains(c) {
                continue;
            }
            // A same-base provider at a different token means the base
            // capability exists but its ABI moved -- the definitive bump
            // signal. A self-provide (the recipe providing C's base in
            // another subpackage) was already excluded by repo_provides.
            let bumped_provider = providers_by_base
                .get(&c.base_key())
                .and_then(|set| set.iter().next().map(|p| p.to_string()));
            let provided_cap = bumped_provider
                .as_deref()
                .and_then(|p| repo.recipes.get(p))
                .and_then(|r| {
                    r.provides
                        .iter()
                        .find(|p| p.base_key() == c.base_key())
                        .cloned()
                });
            let kind = if bumped_provider.is_some() {
                DriftKind::Stale
            } else if floor_provides.contains(c) {
                continue; // satisfied by an unbumped floor/toolchain library
            } else {
                DriftKind::Missing
            };
            let provider_nvr = bumped_provider
                .as_deref()
                .and_then(|p| repo.recipes.get(p))
                .map(RecipeAbi::nvr);
            out.push(Drift {
                recipe: r.recipe.clone(),
                nvr: r.nvr(),
                cap: c.clone(),
                kind,
                bumped_provider,
                provider_nvr,
                provided_cap,
            });
        }
    }
    out.sort_by(|a, b| {
        a.recipe
            .cmp(&b.recipe)
            .then_with(|| a.cap.wire().cmp(&b.cap.wire()))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abi(
        recipe: &str,
        version: &str,
        release: u32,
        provides: &[&str],
        requires: &[&str],
    ) -> RecipeAbi {
        RecipeAbi {
            recipe: recipe.into(),
            version: version.into(),
            release,
            provides: provides.iter().map(|s| AbiCap::soname(s)).collect(),
            requires: requires.iter().map(|s| AbiCap::soname(s)).collect(),
        }
    }

    /// A recipe whose ABI surface is rustlib crate capabilities: `(crate,
    /// hash)` pairs for provides and requires.
    fn abi_rustlib(
        recipe: &str,
        version: &str,
        release: u32,
        provides: &[(&str, &str)],
        requires: &[(&str, &str)],
    ) -> RecipeAbi {
        RecipeAbi {
            recipe: recipe.into(),
            version: version.into(),
            release,
            provides: provides.iter().map(|(n, h)| AbiCap::rustlib(n, h)).collect(),
            requires: requires.iter().map(|(n, h)| AbiCap::rustlib(n, h)).collect(),
        }
    }

    fn repo(recipes: Vec<RecipeAbi>) -> RepoAbi {
        RepoAbi {
            recipes: recipes.into_iter().map(|r| (r.recipe.clone(), r)).collect(),
        }
    }

    #[test]
    fn soname_bump_flags_stale_consumer() {
        // nettle bumped libhogweed.so.6 -> .so.7; gnutls still wants .so.6.
        let base = repo(vec![
            abi("nettle", "4.0", 2, &["libhogweed.so.7"], &[]),
            abi("gnutls", "3.8.13", 9, &[], &["libhogweed.so.6"]),
        ]);
        let floor = repo(vec![abi("nettle", "3.10.1", 8, &["libhogweed.so.6"], &[])]);
        let drift = compute_drift(&base, &floor);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].recipe, "gnutls");
        assert_eq!(drift[0].cap.wire(), "libhogweed.so.6");
        assert_eq!(drift[0].kind, DriftKind::Stale);
        assert_eq!(drift[0].bumped_provider.as_deref(), Some("nettle"));
        // Both halves of the vector: what gnutls wants and what the
        // winner set ships instead. A seeded rebuild is filed under it.
        assert_eq!(
            drift[0].provided_cap.as_ref().map(|c| c.wire()).as_deref(),
            Some("libhogweed.so.7")
        );
    }

    #[test]
    fn missing_requirement_has_no_replacement_capability() {
        let base = repo(vec![abi("gnutls", "3.8.13", 9, &[], &["libnowhere.so.1"])]);
        let drift = compute_drift(&base, &RepoAbi::default());
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].kind, DriftKind::Missing);
        assert!(drift[0].provided_cap.is_none());
    }

    #[test]
    fn satisfied_requirement_is_not_drift() {
        let base = repo(vec![
            abi("nettle", "3.10.1", 8, &["libhogweed.so.6"], &[]),
            abi("gnutls", "3.8.13", 9, &[], &["libhogweed.so.6"]),
        ]);
        assert!(compute_drift(&base, &RepoAbi::default()).is_empty());
    }

    #[test]
    fn same_base_bump_is_stale_even_without_floor() {
        let base = repo(vec![
            abi("nettle", "4.0", 2, &["libhogweed.so.7"], &[]),
            abi("gnutls", "3.8.13", 9, &[], &["libhogweed.so.6"]),
        ]);
        let drift = compute_drift(&base, &RepoAbi::default());
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].kind, DriftKind::Stale);
    }

    #[test]
    fn floor_satisfied_unbumped_soname_is_not_drift() {
        // gnutls links libgcc_s.so.1; no winner provides libgcc_s.* (gcc's
        // build lives outside this repo), but the floor provides it at the
        // same soname -> satisfied at build time, not drift.
        let base = repo(vec![abi("gnutls", "3.8.13", 9, &[], &["libgcc_s.so.1"])]);
        let floor = repo(vec![abi("gcc", "16.1.0", 3, &["libgcc_s.so.1"], &[])]);
        assert!(compute_drift(&base, &floor).is_empty());
    }

    #[test]
    fn bump_takes_precedence_over_stale_floor() {
        // The frozen floor still lists pre-bump nettle (.so.6); the winner
        // set has nettle 4.0 (.so.7). The bump must win over floor-satisfy.
        let base = repo(vec![
            abi("nettle", "4.0", 2, &["libhogweed.so.7"], &[]),
            abi("gnutls", "3.8.13", 9, &[], &["libhogweed.so.6"]),
        ]);
        let floor = repo(vec![abi("nettle", "3.10.1", 8, &["libhogweed.so.6"], &[])]);
        let drift = compute_drift(&base, &floor);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].kind, DriftKind::Stale);
        assert_eq!(drift[0].bumped_provider.as_deref(), Some("nettle"));
    }

    #[test]
    fn no_provider_and_no_floor_is_missing() {
        let base = repo(vec![abi("app", "1.0", 1, &[], &["libghost.so.1"])]);
        let drift = compute_drift(&base, &RepoAbi::default());
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].kind, DriftKind::Missing);
        assert!(drift[0].bumped_provider.is_none());
    }

    #[test]
    fn self_provided_soname_is_not_drift() {
        // A recipe that both provides and requires its own soname across
        // subpackages must not flag itself.
        let base = repo(vec![abi(
            "systemd",
            "257",
            1,
            &["libsystemd.so.0"],
            &["libsystemd.so.0"],
        )]);
        assert!(compute_drift(&base, &RepoAbi::default()).is_empty());
    }

    #[test]
    fn rustlib_hash_bump_flags_stale_consumer() {
        // serde was rebuilt to a new metadata hash (a crate bump, a dep-hash
        // ripple, or a rustc epoch); the app still links the old hash. Same
        // (rustlib, serde) base, different token -> STALE, exactly like a
        // soname bump. This is the obsolete-.rlib detector.
        let base = repo(vec![
            abi_rustlib("serde", "1.0.200", 2, &[("serde", "bbbb")], &[]),
            abi_rustlib("app", "1.0", 1, &[], &[("serde", "aaaa")]),
        ]);
        let drift = compute_drift(&base, &RepoAbi::default());
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].recipe, "app");
        assert_eq!(drift[0].cap.wire(), "rustlib:serde@aaaa");
        assert_eq!(drift[0].kind, DriftKind::Stale);
        assert_eq!(drift[0].bumped_provider.as_deref(), Some("serde"));
    }

    #[test]
    fn rustlib_exact_hash_match_is_not_drift() {
        // The app links exactly the hash serde currently provides -> clean.
        let base = repo(vec![
            abi_rustlib("serde", "1.0.200", 2, &[("serde", "aaaa")], &[]),
            abi_rustlib("app", "1.0", 1, &[], &[("serde", "aaaa")]),
        ]);
        assert!(compute_drift(&base, &RepoAbi::default()).is_empty());
    }

    #[test]
    fn rustlib_and_soname_drift_coexist() {
        // A mixed graph: one soname bump and one rustlib hash bump both flag.
        let base = repo(vec![
            abi("nettle", "4.0", 2, &["libhogweed.so.7"], &[]),
            abi("gnutls", "3.8.13", 9, &[], &["libhogweed.so.6"]),
            abi_rustlib("serde", "1.0.200", 2, &[("serde", "bbbb")], &[]),
            abi_rustlib("app", "1.0", 1, &[], &[("serde", "aaaa")]),
        ]);
        let drift = compute_drift(&base, &RepoAbi::default());
        let stale: Vec<&str> = drift
            .iter()
            .filter(|d| d.kind == DriftKind::Stale)
            .map(|d| d.recipe.as_str())
            .collect();
        assert_eq!(stale, vec!["app", "gnutls"]);
    }

    #[test]
    fn registry_names_come_from_any_directory_structure() {
        let reg = tempfile::tempdir().unwrap();
        let toml = reg.path().join("registry.toml");
        std::fs::write(
            &toml,
            "[[recipe]]\npath = \"rolling/zlib\"\n[[recipe]]\npath = \"rolling/a/b\"\n\
             [[recipe]]\npath = \"rolling/\"\n[[recipe]]\npath = \"other/x\"\n",
        )
        .unwrap();
        // The name is the last path component, whatever the structure.
        assert_eq!(read_registry_names(&toml), vec!["zlib", "b", "rolling", "x"]);
    }

    #[test]
    fn published_pins_read_the_repo_pointer_and_tolerate_its_absence() {
        let repo = tempfile::tempdir().unwrap();
        assert!(published_pins(repo.path()).unwrap().is_empty());
        std::fs::create_dir_all(repo.path().join("metadata")).unwrap();
        std::fs::write(repo.path().join(PUBLISHED_PINS_FILE), "not json").unwrap();
        let err = published_pins(repo.path()).unwrap_err();
        assert!(err.contains(PUBLISHED_PINS_FILE), "{err}");
        std::fs::write(
            repo.path().join(PUBLISHED_PINS_FILE),
            r#"{"name":"Base","consumes":[],"pins":{"zlib":{"version":"1.3.1","release":5}}}"#,
        )
        .unwrap();
        let p = published_pins(repo.path()).unwrap();
        assert_eq!(p.keys().collect::<Vec<_>>(), vec!["zlib"]);
        assert_eq!(p["zlib"], ("1.3.1".to_string(), 5));
    }
}
