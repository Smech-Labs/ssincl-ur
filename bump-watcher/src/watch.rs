//! The reconcile loop: derive the promoted-baseline winner set, compute ABI
//! drift, and seed a release-bumped rebuild of each stranded consumer --
//! once per (consumer, provider, provider-nvr) signature. Level-triggered:
//! every pass recomputes drift from repo state, so it heals whatever the
//! edge-triggered in-process cascade missed, regardless of how the bump
//! landed.

use registry_layout::RegistryLayout;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Pins;

use crate::config::LayerSource;
use crate::db::{Db, SeedRecord};
use crate::seed::{Designer, RedoReceipt};
use crate::{Drift, DriftKind, RepoAbi, compute_drift, published_pins, read_registry_names};

/// The designer seam. `Designer` is the real client; tests supply a stub.
pub trait Seeder {
    /// `Ok(Some(note))` when the closure exists but will not build.
    fn ensure_closure(&self, closure: &str, registry: Option<&str>, note: &str) -> Result<Option<String>, String>;
    fn redo(
        &self,
        recipe: &str,
        registry: &str,
        closure: &str,
        cause: &str,
    ) -> Result<RedoReceipt, String>;
    /// The designer state of a seeded target. `None` means unknown, and an
    /// unknown seed is never reported stuck.
    fn target_state(&self, _target_id: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// The seeder a dry run uses: it contacts no designer, and every call
/// that would is refused, so a dry run cannot file anything by accident.
pub struct DryRunSeeder;

impl Seeder for DryRunSeeder {
    fn ensure_closure(&self, _: &str, _: Option<&str>, _: &str) -> Result<Option<String>, String> {
        Err("dry run: no designer contact".into())
    }
    fn redo(&self, _: &str, _: &str, _: &str, _: &str) -> Result<RedoReceipt, String> {
        Err("dry run: no designer contact".into())
    }
}

impl Seeder for Designer {
    fn ensure_closure(&self, closure: &str, registry: Option<&str>, note: &str) -> Result<Option<String>, String> {
        Designer::ensure_closure(self, closure, registry, note)
    }
    fn redo(
        &self,
        recipe: &str,
        registry: &str,
        closure: &str,
        cause: &str,
    ) -> Result<RedoReceipt, String> {
        Designer::redo(self, recipe, registry, closure, cause)
    }
    fn target_state(&self, target_id: &str) -> Result<Option<String>, String> {
        Designer::target_state(self, target_id).map(Some)
    }
}

/// How long a seeded rebuild may sit before a pass asks designer whether it
/// is stuck. Shorter than a large build, so a slow one is not flagged.
const STUCK_AFTER_SECS: i64 = 6 * 3600;

/// A dry run cannot ask designer, so an old seed it would have checked is
/// reported as unknown rather than silently passed over.
fn unknown_seed_note(db: &Db, consumer: &str, closure: &str, now: i64) -> Result<Option<String>, String> {
    let Some((target_id, seeded_at)) = db.latest_seed(consumer, closure)? else {
        return Ok(None);
    };
    if now - seeded_at < STUCK_AFTER_SECS {
        return Ok(None);
    }
    Ok(Some(format!(
        "{consumer}: still stale; the rebuild seeded {}h ago into {closure} (target {target_id}) \
         is of unknown state (dry run: designer not asked)",
        (now - seeded_at) / 3600,
    )))
}

/// Dedup never re-seeds a blocked or abandoned seed, so without this note its drift goes quiet.
fn stuck_note(
    seeder: &dyn Seeder,
    db: &Db,
    consumer: &str,
    closure: &str,
    now: i64,
) -> Result<Option<String>, String> {
    let Some((target_id, seeded_at)) = db.latest_seed(consumer, closure)? else {
        return Ok(None);
    };
    if now - seeded_at < STUCK_AFTER_SECS {
        return Ok(None);
    }
    // A designer outage is not evidence of a stuck seed; the next pass asks again.
    let Ok(Some(state)) = seeder.target_state(&target_id) else {
        return Ok(None);
    };
    if !matches!(state.as_str(), "blocked" | "abandoned") {
        return Ok(None);
    }
    Ok(Some(format!(
        "STUCK: {consumer} is still stale, and the rebuild seeded {}h ago into {closure} \
         (target {target_id}) is {state}; it will not be re-seeded. Unblock or retry that \
         target, or rebuild {consumer} in another closure.",
        (now - seeded_at) / 3600,
    )))
}

/// The ABI vector a seeded rebuild is filed under, in the shape the
/// designer's promotion rationale prints after its origin token:
/// `libhogweed.so.6 -> libhogweed.so.8 from nettle`. A MISSING drift has
/// no replacement capability and no provider to name, so it reports the
/// requirement that went unsatisfied.
fn drift_cause(d: &Drift) -> String {
    let vector = match &d.provided_cap {
        Some(new) => format!("{} -> {}", d.cap.wire(), new.wire()),
        None => format!("{} unsatisfied", d.cap.wire()),
    };
    match &d.bumped_provider {
        Some(p) => format!("{vector} from {p}"),
        None => vector,
    }
}

/// One watched layer: a canonical registry paired with its published repo
/// and the closure its ABI rebuilds are filed into. A recipe's home registry
/// determines both its baseline pin and where a `redo` clones + lands it, so
/// each layer owns its own registry-scoped closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// Canonical registry root (registry.toml + rolling/) -- which recipes
    /// this layer owns.
    pub registry_root: PathBuf,
    /// Registry name passed to designer-mcp redo/closure_create (must match
    /// the server's configured registry).
    pub registry_name: String,
    /// This layer's published repo: its pointer is the pin set, its pkgs/ the
    /// provider sonames (priority by order).
    pub repo: PathBuf,
    /// Closure this layer's seeded rebuilds are filed into.
    pub closure: String,
}

/// Static reconcile inputs: the watched layers plus an optional floor.
pub struct Reconciler {
    /// Layers in resolve-priority order (e.g. [base/Base, common/Common]).
    /// Their repos form the provider chain; their registries the pin set.
    pub layers: Vec<Layer>,
    /// Optional buildroot floor (suppresses toolchain sonames not in chain).
    pub floor: Option<PathBuf>,
}

/// The registry recipe's `[recipe]` version-release, or `None` when it cannot
/// be read (the published pin then stands alone, as before).
fn registry_nvr(registry_root: &Path, name: &str) -> Option<(String, u32)> {
    let dir = registry_root.recipe_dir(name);
    let doc = if dir.join("recipe.toml").exists() || !dir.join("spk").is_dir() {
        let text = std::fs::read_to_string(dir.join("recipe.toml")).ok()?;
        toml::from_str::<toml::Value>(&text).ok()?
    } else {
        // Debian-shaped recipe (SPK-DIR.md): the version-release comes from spk/changelog.
        toml::Value::Table(spk_dir::read(&dir.join("spk")).ok()?)
    };
    let recipe = doc.get("recipe")?;
    let version = recipe.get("version")?.as_str()?.to_string();
    let release = u32::try_from(recipe.get("release")?.as_integer()?).ok()?;
    Some((version, release))
}

/// `rustlib:` only reports: its hashes ripple transitively, so the repair is a lock
/// re-plan, not per-edge seeds (docs/design/abi-rebuild.md, "Rust: detect, do not auto-seed").
fn seeds_rebuild(cap: &crate::AbiCap) -> bool {
    matches!(cap.namespace.as_str(), "soname" | "perlapi")
}

/// Group report-only drift into one note per stranding provider, so a wide
/// rustlib ripple costs a handful of lines rather than one per consumer.
fn report_only_notes(drift: &[&Drift]) -> Vec<String> {
    let mut by_provider: BTreeMap<(String, String), Vec<&str>> = BTreeMap::new();
    for d in drift {
        let key = (
            d.bumped_provider.clone().unwrap_or_default(),
            d.provider_nvr.clone().unwrap_or_default(),
        );
        by_provider.entry(key).or_default().push(d.recipe.as_str());
    }
    by_provider
        .into_iter()
        .map(|((provider, nvr), mut consumers)| {
            consumers.sort_unstable();
            consumers.dedup();
            let shown: Vec<&str> = consumers.iter().copied().take(5).collect();
            let more = consumers.len().saturating_sub(shown.len());
            format!(
                "rustlib drift, report-only (no rebuild seeded): {} consumer(s) stale against {provider} {nvr} -- {}{}. Repair by re-planning the lock closure, not per-edge.",
                consumers.len(),
                shown.join(", "),
                if more > 0 { format!(", +{more} more") } else { String::new() },
            )
        })
        .collect()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub winners: usize,
    /// Rebuild-due drift in a seeding namespace (`soname:`, `perlapi:`) -- what
    /// this pass acts on.
    pub stale: usize,
    /// Rebuild-due drift in a report-only namespace (`rustlib:`) -- detected
    /// and surfaced in `notes`, never seeded. See [`seeds_rebuild`].
    pub report_only: usize,
    pub seeded: usize,
    pub skipped: usize,
    /// Stale consumers left alone because their registry recipe is already
    /// ahead of the published pin: convergence will rebuild them against the
    /// published provider, so a seed would only duplicate that build.
    pub pending: usize,
    /// Skipped consumers whose seeded rebuild is blocked or abandoned; each
    /// has a `STUCK:` note.
    pub stuck: usize,
    /// Redos or seed records that failed this pass; each has a note.
    pub failed: usize,
    pub notes: Vec<String>,
}

impl Reconciler {
    /// One reconcile pass. In `dry_run`, computes and reports what it would
    /// seed but issues no designer calls and records nothing.
    pub fn reconcile_once(
        &self,
        seeder: &dyn Seeder,
        db: &Db,
        dry_run: bool,
    ) -> Result<Summary, String> {
        // Merged winner set across every layer's published pointer; the
        // first layer whose registry owns a recipe wins, and owns its seeding
        // (which registry to clone from, which closure to land in). A
        // registered recipe its repo has never published has no winner.
        let mut pins = Pins::new();
        let mut owner: BTreeMap<String, usize> = BTreeMap::new();
        let mut converging: HashSet<String> = HashSet::new();
        for (i, layer) in self.layers.iter().enumerate() {
            let mut published = published_pins(&layer.repo)?;
            for name in read_registry_names(&layer.registry_root.join("registry.toml")) {
                if owner.contains_key(&name) {
                    continue;
                }
                owner.insert(name.clone(), i);
                if let Some(nvr) = published.remove(&name) {
                    if registry_nvr(&layer.registry_root, &name).is_some_and(|r| r != nvr) {
                        converging.insert(name.clone());
                    }
                    pins.insert(name, nvr);
                }
            }
        }
        if pins.is_empty() {
            // A freshly created registry has nothing pinned yet; that is a
            // quiet pass, not an error to repeat every interval.
            let names: Vec<&str> = self.layers.iter().map(|l| l.registry_name.as_str()).collect();
            return Ok(Summary {
                notes: vec![format!("no pinned recipes yet in {}", names.join(", "))],
                ..Summary::default()
            });
        }
        let chain: Vec<&Path> = self.layers.iter().map(|l| l.repo.as_path()).collect();
        let (winners, notes) = RepoAbi::load_pinned_chain(&chain, &pins);
        let floor = self.floor.as_deref().map(RepoAbi::load_disk_max).unwrap_or_default();
        let drift = compute_drift(&winners, &floor);

        // Only bumped-provider drift is rebuild-actionable, and of that only
        // a seeding namespace is ours to repair; the rest is reported.
        let (stale, report_only): (Vec<_>, Vec<_>) = drift
            .iter()
            .filter(|d| d.kind == DriftKind::Stale)
            .partition(|d| seeds_rebuild(&d.cap));

        let mut notes = notes;
        notes.extend(report_only_notes(&report_only));
        let mut summary = Summary {
            winners: winners.recipes.len(),
            stale: stale.len(),
            report_only: report_only.len(),
            notes,
            ..Default::default()
        };
        if stale.is_empty() {
            return Ok(summary);
        }

        let mut ensured: HashSet<usize> = HashSet::new();
        let mut redone: HashSet<&str> = HashSet::new();
        let mut checked: HashSet<&str> = HashSet::new();
        let mut deferred: HashSet<&str> = HashSet::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        for d in &stale {
            let (Some(provider), Some(provider_nvr)) = (d.bumped_provider.as_deref(), d.provider_nvr.as_deref())
            else {
                continue;
            };
            // Resolve the owning layer first: its closure is part of the
            // dedup key, so a consumer that moved registries (base ->
            // common) re-seeds into the new registry's closure instead of
            // being suppressed by its pre-move record.
            let Some(&li) = owner.get(d.recipe.as_str()) else {
                summary.notes.push(format!("{}: no owning layer, cannot seed", d.recipe));
                continue;
            };
            let layer = &self.layers[li];
            // Not recorded: once the converging release publishes, the next
            // pass judges it afresh and seeds only if it is still stale.
            if converging.contains(d.recipe.as_str()) {
                if deferred.insert(d.recipe.as_str()) {
                    summary.pending += 1;
                }
                continue;
            }
            if db.already_seeded(&d.recipe, provider, provider_nvr, &layer.closure)? {
                summary.skipped += 1;
                if checked.insert(d.recipe.as_str()) {
                    if dry_run {
                        summary.notes.extend(unknown_seed_note(db, &d.recipe, &layer.closure, now)?);
                    } else if let Some(note) = stuck_note(seeder, db, &d.recipe, &layer.closure, now)? {
                        summary.stuck += 1;
                        summary.notes.push(note);
                    }
                }
                continue;
            }
            if dry_run {
                if redone.insert(d.recipe.as_str()) {
                    summary.seeded += 1;
                }
                continue;
            }
            // Create the owning layer's closure once, lazily (only layers
            // that actually have drift get a closure).
            if ensured.insert(li) {
                if let Some(note) = seeder.ensure_closure(
                    &layer.closure,
                    Some(&layer.registry_name),
                    "bump-watcher: automatic ABI-drift rebuilds",
                )? {
                    summary.notes.push(note);
                }
            }
            // Redo the consumer at most once per pass; a second stale soname
            // (or a second provider) of the same consumer piggybacks on it,
            // recording its own signature so future passes skip it.
            let mut receipt = None;
            if !redone.contains(d.recipe.as_str()) {
                match seeder.redo(
                    &d.recipe,
                    &layer.registry_name,
                    &layer.closure,
                    &drift_cause(d),
                ) {
                    Ok(r) => {
                        redone.insert(d.recipe.as_str());
                        summary.seeded += 1;
                        receipt = Some(r);
                    }
                    Err(e) => {
                        summary.failed += 1;
                        summary.notes.push(format!("seed {} failed: {e}", d.recipe));
                        continue;
                    }
                }
            }
            let cap_wire = d.cap.wire();
            if let Err(e) = db.record(&SeedRecord {
                consumer: &d.recipe,
                provider,
                provider_nvr,
                soname: &cap_wire,
                closure: &layer.closure,
                target_id: receipt.as_ref().map(|r| r.target_id.as_str()).unwrap_or(""),
                release_bumped_to: receipt.as_ref().and_then(|r| r.release_bumped_to),
            }) {
                summary.failed += 1;
                summary.notes.push(format!("seeded {} but could not record it: {e}", d.recipe));
            }
        }
        Ok(summary)
    }
}

/// The `watch` service loop, forever at `interval` or once when `once`.
/// Every pass re-reads the layer source, so an empty watched set idles and
/// picks up a registry enabled later; what was skipped and why is logged
/// only when it changes. A reconcile error is logged and the loop continues.
/// Under `once`, returns whether the pass failed: a discovery or reconcile
/// error, or any seed that could not be filed or recorded.
pub fn watch(
    source: &LayerSource,
    floor: Option<PathBuf>,
    seeder: &dyn Seeder,
    db: &Db,
    interval: Duration,
    once: bool,
    dry_run: bool,
) -> bool {
    let mut last_status: Option<Vec<String>> = None;
    loop {
        let mut status = Vec::new();
        let mut reconciler = None;
        let mut failed = false;
        match source.discover() {
            Err(e) => {
                failed = true;
                status.push(e);
            }
            Ok(d) => {
                status = d.skipped;
                if d.layers.is_empty() {
                    status.push(format!(
                        "no registry is watched -- idle, re-reading every {}s",
                        interval.as_secs()
                    ));
                } else {
                    reconciler = Some(Reconciler { layers: d.layers, floor: floor.clone() });
                }
            }
        }
        if last_status.as_ref() != Some(&status) {
            for line in &status {
                eprintln!("bump-watcher watch: {line}");
            }
            last_status = Some(status);
        }
        if let Some(r) = reconciler {
            match r.reconcile_once(seeder, db, dry_run) {
                Ok(s) => {
                    failed |= s.failed > 0;
                    eprintln!(
                    "bump-watcher: {} winners, {} stale, {} report-only, {} seeded, {} skipped, {} converging, {} stuck{}{}",
                    s.winners,
                    s.stale,
                    s.report_only,
                    s.seeded,
                    s.skipped,
                    s.pending,
                    s.stuck,
                    if dry_run { " (dry-run)" } else { "" },
                    s.notes
                        .iter()
                        .map(|n| format!("\n  note: {n}"))
                        .collect::<String>(),
                    )
                }
                Err(e) => {
                    failed = true;
                    eprintln!("bump-watcher: reconcile error: {e}");
                }
            }
        }
        if once {
            return failed;
        }
        std::thread::sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    struct StubSeeder {
        redos: RefCell<Vec<String>>,
        causes: RefCell<Vec<String>>,
        closures: RefCell<Vec<String>>,
        states: RefCell<BTreeMap<String, String>>,
        inspected: RefCell<Vec<String>>,
        fail_redo: RefCell<BTreeSet<String>>,
        fail_closure: std::cell::Cell<bool>,
        closure_note: RefCell<Option<String>>,
    }
    impl StubSeeder {
        fn new() -> Self {
            Self {
                redos: RefCell::new(Vec::new()),
                causes: RefCell::new(Vec::new()),
                closures: RefCell::new(Vec::new()),
                states: RefCell::new(BTreeMap::new()),
                inspected: RefCell::new(Vec::new()),
                fail_redo: RefCell::new(BTreeSet::new()),
                fail_closure: std::cell::Cell::new(false),
                closure_note: RefCell::new(None),
            }
        }
    }
    impl Seeder for StubSeeder {
        fn ensure_closure(&self, closure: &str, _r: Option<&str>, _n: &str) -> Result<Option<String>, String> {
            self.closures.borrow_mut().push(closure.to_string());
            if self.fail_closure.get() {
                return Err("closure_create: journal locked".into());
            }
            Ok(self.closure_note.borrow().clone())
        }
        fn redo(
            &self,
            recipe: &str,
            _reg: &str,
            _closure: &str,
            cause: &str,
        ) -> Result<RedoReceipt, String> {
            self.redos.borrow_mut().push(recipe.to_string());
            self.causes.borrow_mut().push(cause.to_string());
            if self.fail_redo.borrow().contains(recipe) {
                return Err("redo: designer unreachable".into());
            }
            Ok(RedoReceipt {
                target_id: format!("T-{recipe}"),
                release_bumped_to: Some(99),
                reopened: false,
            })
        }
        fn target_state(&self, target_id: &str) -> Result<Option<String>, String> {
            self.inspected.borrow_mut().push(target_id.to_string());
            Ok(self.states.borrow().get(target_id).cloned())
        }
    }

    // Record `name` at `version-release` in the repo's published pointer, as
    // a dispatcher publish would.
    fn publish_pin(repo: &std::path::Path, name: &str, version: &str, release: u32) {
        let path = repo.join(crate::PUBLISHED_PINS_FILE);
        let mut doc: serde_json::Value = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| serde_json::json!({"pins": {}}));
        doc["pins"][name] = serde_json::json!({"version": version, "release": release});
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    }

    // A registry + repo whose winners carry BOTH a soname drift
    // (nettle bumped libhogweed.so.6 -> .7, stranding gnutls) and a rustlib
    // drift (rust-serde rebuilt to a new metadata hash, stranding
    // rust-serde_json + rust-toml).
    fn mixed_fixture() -> (tempfile::TempDir, tempfile::TempDir, Reconciler) {
        use pkg_format::*;
        use std::collections::BTreeMap;

        let reg = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();

        let names = ["nettle", "gnutls", "rust-serde", "rust-serde_json", "rust-toml"];
        std::fs::write(
            reg.path().join("registry.toml"),
            names
                .iter()
                .map(|n| format!("[[recipe]]\npath = \"rolling/{n}\"\n"))
                .collect::<String>(),
        )
        .unwrap();
        let write_recipe = |name: &str, version: &str, release: u32| {
            let dir = reg.path().join("rolling").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"),
            )
            .unwrap();
            publish_pin(repo.path(), name, version, release);
        };
        write_recipe("nettle", "4.0", 2);
        write_recipe("gnutls", "3.8.13", 9);
        write_recipe("rust-serde", "1.0.228", 5);
        write_recipe("rust-serde_json", "1.0.149", 4);
        write_recipe("rust-toml", "0.9.2", 4);

        let mk = |name: &str,
                  subpkg: &str,
                  v: &str,
                  r: u32,
                  prov: BTreeMap<Capability, ProvideAttrs>,
                  rq: BTreeMap<Capability, String>| {
            let m = Manifest {
                meta: Meta::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: subpkg.into(),
                    version: v.into(),
                    release: r,
                    arch: "x86_64".into(),
                },
                payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
                deps: Deps { requires: rq, provides: prov, conflicts: BTreeMap::new() },
                multi_installable: MultiInstallable::default(),
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: Vec::new() },
                files: Vec::new(),
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "9c8084eb4024ab2dc503a3d5b2098095a76fd2093df045dc20ca3073b16ef704".into(),
                    value: "84e9f0fdae5a416ccb00c1856d68a2436d1851b2a4d1e0c14a33900fe3786170\
                            db2441e91e635797b2ea41152de5f502fce378bf46eaeef8968335a2e94dbe09".into(),
                },
            };
            let dir = repo
                .path()
                .join("pkgs")
                .join(name)
                .join(subpkg)
                .join(v)
                .join(r.to_string())
                .join("x86_64");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
        };
        let soname_p = |s: &str| {
            BTreeMap::from([(Capability::soname(s), ProvideAttrs::default())])
        };
        let soname_r = |s: &str| BTreeMap::from([(Capability::soname(s), String::new())]);
        let rustlib_p = |c: &str, h: &str| {
            BTreeMap::from([(
                Capability::rustlib(c),
                ProvideAttrs { abi: Some(h.to_string()) },
            )])
        };
        let rustlib_r = |c: &str, h: &str| {
            BTreeMap::from([(Capability::rustlib(c), h.to_string())])
        };

        mk("nettle", "lib", "4.0", 2, soname_p("libhogweed.so.7"), BTreeMap::new());
        mk("gnutls", "bin", "3.8.13", 9, BTreeMap::new(), soname_r("libhogweed.so.6"));
        // serde now provides hash "bbbb"; both consumers linked "aaaa".
        mk("rust-serde", "rustlib", "1.0.228", 5, rustlib_p("serde", "bbbb"), BTreeMap::new());
        mk(
            "rust-serde_json",
            "rustlib",
            "1.0.149",
            4,
            rustlib_p("serde_json", "cccc"),
            rustlib_r("serde", "aaaa"),
        );
        mk("rust-toml", "rustlib", "0.9.2", 4, rustlib_p("toml", "dddd"), rustlib_r("serde", "aaaa"));

        let recon = Reconciler {
            layers: vec![Layer {
                registry_root: reg.path().to_path_buf(),
                registry_name: "native".into(),
                repo: repo.path().to_path_buf(),
                closure: "abi-rebuilds".into(),
            }],
            floor: None,
        };
        (reg, repo, recon)
    }

    // Build a registry (registry.toml + rolling/<name>/recipe.toml) and a
    // repo whose winners produce a nettle->gnutls drift.
    fn fixture() -> (tempfile::TempDir, tempfile::TempDir, Reconciler) {
        use pkg_format::*;
        use std::collections::BTreeMap;

        let reg = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();

        // registry.toml lists nettle + gnutls; recipe.toml carries the pins.
        std::fs::write(
            reg.path().join("registry.toml"),
            "[[recipe]]\npath = \"rolling/nettle\"\n[[recipe]]\npath = \"rolling/gnutls\"\n",
        )
        .unwrap();
        let write_recipe = |name: &str, version: &str, release: u32| {
            let dir = reg.path().join("rolling").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"),
            )
            .unwrap();
            publish_pin(repo.path(), name, version, release);
        };
        write_recipe("nettle", "4.0", 2);
        write_recipe("gnutls", "3.8.13", 9);

        let mk = |name: &str, subpkg: &str, v: &str, r: u32, prov: &[&str], req: &[&str]| {
            let mut p: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
            for s in prov {
                p.insert(Capability::soname(*s), ProvideAttrs::default());
            }
            let mut rq: BTreeMap<Capability, String> = BTreeMap::new();
            for s in req {
                rq.insert(Capability::soname(*s), String::new());
            }
            let m = Manifest {
                meta: Meta::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: subpkg.into(),
                    version: v.into(),
                    release: r,
                    arch: "x86_64".into(),
                },
                payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
                deps: Deps { requires: rq, provides: p, conflicts: BTreeMap::new() },
                multi_installable: MultiInstallable::default(),
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: Vec::new() },
                files: Vec::new(),
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "9c8084eb4024ab2dc503a3d5b2098095a76fd2093df045dc20ca3073b16ef704".into(),
                    value: "84e9f0fdae5a416ccb00c1856d68a2436d1851b2a4d1e0c14a33900fe3786170\
                            db2441e91e635797b2ea41152de5f502fce378bf46eaeef8968335a2e94dbe09".into(),
                },
            };
            let dir = repo
                .path()
                .join("pkgs")
                .join(name)
                .join(subpkg)
                .join(v)
                .join(r.to_string())
                .join("x86_64");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
        };
        mk("nettle", "lib", "4.0", 2, &["libhogweed.so.7"], &[]);
        mk("gnutls", "bin", "3.8.13", 9, &[], &["libhogweed.so.6"]);

        let recon = Reconciler {
            layers: vec![Layer {
                registry_root: reg.path().to_path_buf(),
                registry_name: "native".into(),
                repo: repo.path().to_path_buf(),
                closure: "abi-rebuilds".into(),
            }],
            floor: None,
        };
        (reg, repo, recon)
    }

    #[test]
    fn drift_cause_reports_an_unsatisfied_requirement_without_a_provider() {
        let d = Drift {
            recipe: "gnutls".into(),
            nvr: "3.8.13-9".into(),
            cap: crate::AbiCap::soname("libnowhere.so.1"),
            kind: DriftKind::Missing,
            bumped_provider: None,
            provider_nvr: None,
            provided_cap: None,
        };
        assert_eq!(drift_cause(&d), "libnowhere.so.1 unsatisfied");
    }

    #[test]
    fn a_promoted_but_unbuilt_recipe_stays_at_its_published_nvr() {
        let (reg, _repo, recon) = fixture();
        std::fs::write(
            reg.path().join("rolling/nettle/recipe.toml"),
            "[recipe]\nname = \"nettle\"\nversion = \"4.1\"\nrelease = 1\n",
        )
        .unwrap();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let s = recon.reconcile_once(&seeder, &db, true).unwrap();
        assert_eq!(s.winners, 2, "{:?}", s.notes);
        assert_eq!(s.stale, 1, "{:?}", s.notes);
        assert!(!s.notes.iter().any(|n| n.contains("absent from chain")), "{:?}", s.notes);
    }

    #[test]
    fn a_corrupt_published_pointer_fails_the_pass_naming_the_file() {
        let (_reg, repo, recon) = fixture();
        std::fs::write(repo.path().join(crate::PUBLISHED_PINS_FILE), r#"{"pins":{"nettle":"#).unwrap();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let err = recon.reconcile_once(&seeder, &db, true).unwrap_err();
        assert!(err.contains(crate::PUBLISHED_PINS_FILE), "{err}");
    }

    #[test]
    fn a_registered_but_unpublished_recipe_has_no_winner() {
        let (_reg, repo, recon) = fixture();
        std::fs::write(
            repo.path().join(crate::PUBLISHED_PINS_FILE),
            r#"{"pins":{"nettle":{"version":"4.0","release":2}}}"#,
        )
        .unwrap();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let s = recon.reconcile_once(&seeder, &db, true).unwrap();
        assert_eq!(s.winners, 1, "{:?}", s.notes);
        assert_eq!(s.stale, 0);
    }

    #[test]
    fn rustlib_drift_is_reported_never_seeded() {
        let (_reg, _repo, recon) = mixed_fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        // The soname drift seeds; both rustlib consumers only report.
        assert_eq!(s.stale, 1, "only the soname drift is seedable");
        assert_eq!(s.report_only, 2, "both rustlib consumers are stale");
        assert_eq!(s.seeded, 1);
        assert_eq!(
            *seeder.redos.borrow(),
            vec!["gnutls"],
            "no rust-* recipe may be redone by the ABI vector"
        );

        // One grouped note naming the stranding provider and both consumers.
        let note = s
            .notes
            .iter()
            .find(|n| n.starts_with("rustlib drift"))
            .expect("report-only drift must surface a note");
        assert!(note.contains("2 consumer(s)"), "{note}");
        assert!(note.contains("rust-serde 1.0.228-5"), "{note}");
        assert!(note.contains("rust-serde_json"), "{note}");
        assert!(note.contains("rust-toml"), "{note}");
    }

    #[test]
    fn report_only_drift_is_not_recorded_so_it_keeps_reporting() {
        // Reporting is level-triggered: nothing is written to the seed DB, so
        // the same drift is surfaced again every pass until a re-plan lands.
        let (_reg, _repo, recon) = mixed_fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        let s1 = recon.reconcile_once(&seeder, &db, false).unwrap();
        let s2 = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s1.report_only, 2);
        assert_eq!(s2.report_only, 2, "still reported after the soname seed deduped");
        assert_eq!(s2.seeded, 0, "soname seed deduped");
        assert_eq!(seeder.redos.borrow().len(), 1, "still no rust-* redo");
    }

    #[test]
    fn seeds_rebuild_gates_on_namespace() {
        assert!(seeds_rebuild(&crate::AbiCap::soname("libhogweed.so.6")));
        assert!(!seeds_rebuild(&crate::AbiCap::rustlib("serde", "aaaa")));
        // perlapi seeds: depth 1, converges in one pass, per-edge is the
        // right unit of repair. See docs/design/abi-rebuild.md.
        assert!(seeds_rebuild(&crate::AbiCap::perlapi("5.42.2")));
    }

    // The live perl topology: the interpreter is a `base` recipe, its modules
    // are `common` recipes, so the provider and the consumers sit in different
    // layers. perl bumped 5.42.2 -> 5.44.0; perl-XML-Parser was rebuilt for it
    // and perl-Parse-Yapp was not.
    fn perl_fixture() -> (Vec<tempfile::TempDir>, Reconciler) {
        use pkg_format::*;
        use std::collections::BTreeMap;

        let base_reg = tempfile::tempdir().unwrap();
        let base_repo = tempfile::tempdir().unwrap();
        let common_reg = tempfile::tempdir().unwrap();
        let common_repo = tempfile::tempdir().unwrap();

        let write_registry = |root: &std::path::Path,
                              repo: &std::path::Path,
                              names: &[(&str, &str, u32)]| {
            std::fs::write(
                root.join("registry.toml"),
                names
                    .iter()
                    .map(|(n, _, _)| format!("[[recipe]]\npath = \"rolling/{n}\"\n"))
                    .collect::<String>(),
            )
            .unwrap();
            for (name, version, release) in names {
                let dir = root.join("rolling").join(name);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(
                    dir.join("recipe.toml"),
                    format!(
                        "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"
                    ),
                )
                .unwrap();
                publish_pin(repo, name, version, *release);
            }
        };
        write_registry(base_reg.path(), base_repo.path(), &[("perl", "5.44.0", 3)]);
        write_registry(
            common_reg.path(),
            common_repo.path(),
            &[("perl-XML-Parser", "2.59", 3), ("perl-Parse-Yapp", "1.21", 2)],
        );

        let mk = |repo: &std::path::Path,
                  name: &str,
                  v: &str,
                  r: u32,
                  prov: BTreeMap<Capability, ProvideAttrs>,
                  rq: BTreeMap<Capability, String>| {
            let m = Manifest {
                meta: Meta::default(),
                package: PackageHeader {
                    name: name.into(),
                    subpkg: "data".into(),
                    version: v.into(),
                    release: r,
                    arch: "noarch".into(),
                },
                payload: PayloadRef { algorithm: "tar.zst".into(), sha256: "0".repeat(64), size: 0 },
                deps: Deps { requires: rq, provides: prov, conflicts: BTreeMap::new() },
                multi_installable: MultiInstallable::default(),
                drops: Drops::default(),
                license: License { spdx: "MIT".into(), files: Vec::new() },
                files: Vec::new(),
                signature: Signature {
                    algorithm: "ed25519".into(),
                    public_key: "9c8084eb4024ab2dc503a3d5b2098095a76fd2093df045dc20ca3073b16ef704".into(),
                    value: "84e9f0fdae5a416ccb00c1856d68a2436d1851b2a4d1e0c14a33900fe3786170\
                            db2441e91e635797b2ea41152de5f502fce378bf46eaeef8968335a2e94dbe09".into(),
                },
            };
            let dir = repo
                .join("pkgs")
                .join(name)
                .join("data")
                .join(v)
                .join(r.to_string())
                .join("noarch");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
        };
        let perlapi_p =
            |v: &str| BTreeMap::from([(Capability::perlapi(v), ProvideAttrs::default())]);
        let perlapi_r = |v: &str| BTreeMap::from([(Capability::perlapi(v), String::new())]);

        mk(base_repo.path(), "perl", "5.44.0", 3, perlapi_p("5.44.0"), BTreeMap::new());
        mk(
            common_repo.path(),
            "perl-XML-Parser",
            "2.59",
            3,
            BTreeMap::new(),
            perlapi_r("5.44.0"),
        );
        mk(
            common_repo.path(),
            "perl-Parse-Yapp",
            "1.21",
            2,
            BTreeMap::new(),
            perlapi_r("5.42.2"),
        );

        let recon = Reconciler {
            layers: vec![
                Layer {
                    registry_root: base_reg.path().to_path_buf(),
                    registry_name: "base".into(),
                    repo: base_repo.path().to_path_buf(),
                    closure: "abi-rebuilds-base".into(),
                },
                Layer {
                    registry_root: common_reg.path().to_path_buf(),
                    registry_name: "common".into(),
                    repo: common_repo.path().to_path_buf(),
                    closure: "abi-rebuilds-common".into(),
                },
            ],
            floor: None,
        };
        (vec![base_reg, base_repo, common_reg, common_repo], recon)
    }

    #[test]
    fn a_module_stranded_by_a_perl_bump_is_seeded_into_its_own_layer() {
        let (_dirs, recon) = perl_fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s.stale, 1, "only the module still under site_perl/5.42.2");
        assert_eq!(s.report_only, 0, "perlapi drift is actionable, not a report");
        assert_eq!(s.seeded, 1);
        assert_eq!(
            *seeder.redos.borrow(),
            vec!["perl-Parse-Yapp"],
            "the module rebuilt for the new perl is clean"
        );
        // The provider is a `base` recipe and the consumer a `common` one; the
        // consumer is redone into ITS layer's closure, not the provider's.
        assert_eq!(*seeder.closures.borrow(), vec!["abi-rebuilds-common"]);
    }

    #[test]
    fn a_seed_left_blocked_past_the_grace_window_is_reported_stuck() {
        let (_r, _p, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        assert_eq!(recon.reconcile_once(&seeder, &db, false).unwrap().seeded, 1);
        seeder.states.borrow_mut().insert("T-gnutls".into(), "blocked".into());

        // Fresh seed: skipped without asking designer.
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!((s.skipped, s.stuck), (1, 0));
        assert!(seeder.inspected.borrow().is_empty(), "no lookup inside the grace window");

        db.backdate("gnutls", STUCK_AFTER_SECS + 3600);
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!((s.seeded, s.skipped, s.stuck), (0, 1, 1), "reported, never re-seeded");
        let note = s.notes.iter().find(|n| n.starts_with("STUCK:")).expect("a STUCK note");
        assert!(note.contains("gnutls") && note.contains("T-gnutls") && note.contains("blocked"), "{note}");
        assert_eq!(*seeder.redos.borrow(), vec!["gnutls"]);
    }

    /// A dry run cannot ask designer: an old seed is named as unknown, never
    /// silently passed over, and the dry-run seeder refuses every write.
    #[test]
    fn a_dry_run_reports_an_old_seed_as_unknown() {
        let (_r, _p, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        recon.reconcile_once(&seeder, &db, false).unwrap();
        db.backdate("gnutls", STUCK_AFTER_SECS + 3600);

        let s = recon.reconcile_once(&DryRunSeeder, &db, true).unwrap();
        assert_eq!(s.stuck, 0);
        let note = s.notes.iter().find(|n| n.starts_with("gnutls:")).expect("an unknown-state note");
        assert!(note.contains("T-gnutls") && note.contains("dry run"), "{note}");

        assert!(DryRunSeeder.redo("a", "b", "c", "d").is_err());
        assert!(DryRunSeeder.ensure_closure("c", None, "n").is_err());
        assert_eq!(DryRunSeeder.target_state("T").unwrap(), None);
    }

    #[test]
    fn an_old_seed_still_moving_or_of_unknown_state_is_not_stuck() {
        let (_r, _p, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        recon.reconcile_once(&seeder, &db, false).unwrap();
        db.backdate("gnutls", STUCK_AFTER_SECS + 3600);

        // Unknown (designer could not answer).
        assert_eq!(recon.reconcile_once(&seeder, &db, false).unwrap().stuck, 0);
        for state in ["building", "proposed", "promoted"] {
            seeder.states.borrow_mut().insert("T-gnutls".into(), state.into());
            assert_eq!(recon.reconcile_once(&seeder, &db, false).unwrap().stuck, 0, "{state}");
        }
        seeder.states.borrow_mut().insert("T-gnutls".into(), "abandoned".into());
        assert_eq!(recon.reconcile_once(&seeder, &db, false).unwrap().stuck, 1);
    }

    #[test]
    fn one_pass_converges_a_perl_bump() {
        // Depth 1: rebuilding a module changes no other module's token, so a
        // second pass finds nothing new. This is the property that makes
        // perlapi seedable where rustlib is not.
        let (_dirs, recon) = perl_fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        recon.reconcile_once(&seeder, &db, false).unwrap();
        let s2 = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s2.seeded, 0, "already seeded");
        assert_eq!(s2.skipped, 1, "deduped, not re-seeded");
        assert_eq!(seeder.redos.borrow().len(), 1);
    }

    #[test]
    fn a_consumer_already_converging_is_not_seeded_until_its_release_publishes() {
        let (reg, repo, recon) = fixture();
        std::fs::write(
            reg.path().join("rolling/gnutls/recipe.toml"),
            "[recipe]\nname = \"gnutls\"\nversion = \"3.8.13\"\nrelease = 10\n",
        )
        .unwrap();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!((s.stale, s.pending, s.seeded, s.skipped), (1, 1, 0, 0));
        assert!(seeder.redos.borrow().is_empty(), "convergence already rebuilds gnutls");

        // The converging release published yet still requires the dropped
        // soname: now it is drift the reconciler owns.
        publish_pin(repo.path(), "gnutls", "3.8.13", 10);
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!((s.pending, s.seeded), (0, 1));
        assert_eq!(*seeder.redos.borrow(), vec!["gnutls"]);
    }

    #[test]
    fn seeds_once_then_dedups_across_passes() {
        let (_reg, _repo, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();

        let s1 = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s1.stale, 1);
        assert_eq!(s1.seeded, 1);
        assert_eq!(*seeder.redos.borrow(), vec!["gnutls"]);
        // The seeded rebuild is attributed with the ABI move that caused
        // it, not filed as an anonymous operator recipe.
        assert_eq!(
            *seeder.causes.borrow(),
            vec!["libhogweed.so.6 -> libhogweed.so.7 from nettle"]
        );
        assert_eq!(seeder.closures.borrow().len(), 1);

        // Second pass: same drift, already seeded -> no new redo.
        let s2 = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s2.stale, 1);
        assert_eq!(s2.seeded, 0);
        assert_eq!(s2.skipped, 1);
        assert_eq!(seeder.redos.borrow().len(), 1, "gnutls must not be re-seeded");
    }

    #[test]
    fn a_failed_redo_is_noted_not_recorded_and_retried_next_pass() {
        let (_reg, _repo, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        seeder.fail_redo.borrow_mut().insert("gnutls".into());

        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!((s.seeded, s.skipped, s.failed), (0, 0, 1));
        assert!(s.notes.iter().any(|n| n.starts_with("seed gnutls failed:")), "{:?}", s.notes);
        assert!(!db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds").unwrap());

        seeder.fail_redo.borrow_mut().clear();
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s.seeded, 1, "the failed seed is retried");
        assert!(db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds").unwrap());
        assert_eq!(*seeder.redos.borrow(), vec!["gnutls", "gnutls"]);
    }

    #[test]
    fn an_inactive_closure_note_reaches_the_summary_and_seeding_goes_on() {
        let (_reg, _repo, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        *seeder.closure_note.borrow_mut() = Some("closure abi-rebuilds is paused".into());
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s.seeded, 1);
        assert!(s.notes.contains(&"closure abi-rebuilds is paused".to_string()), "{:?}", s.notes);
    }

    #[test]
    fn an_ensure_closure_error_aborts_the_pass_with_nothing_recorded() {
        let (_reg, _repo, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        seeder.fail_closure.set(true);

        let e = recon.reconcile_once(&seeder, &db, false).unwrap_err();
        assert!(e.contains("journal locked"), "{e}");
        assert!(seeder.redos.borrow().is_empty());
        assert!(!db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds").unwrap());
    }

    #[test]
    fn a_record_failure_after_a_redo_is_noted_and_the_pass_continues() {
        let (_dirs, recon) = perl_fixture();
        let yapp = recon.layers[1].registry_root.join("rolling/perl-Yapp-Two");
        std::fs::create_dir_all(&yapp).unwrap();
        std::fs::write(
            yapp.join("recipe.toml"),
            "[recipe]\nname = \"perl-Yapp-Two\"\nversion = \"1.0\"\nrelease = 1\n",
        )
        .unwrap();
        let reg = recon.layers[1].registry_root.join("registry.toml");
        let text = std::fs::read_to_string(&reg).unwrap();
        std::fs::write(&reg, format!("{text}[[recipe]]\npath = \"rolling/perl-Yapp-Two\"\n")).unwrap();
        publish_pin(&recon.layers[1].repo, "perl-Yapp-Two", "1.0", 1);
        let src = recon.layers[1].repo.join("pkgs/perl-Parse-Yapp/data/1.21/2/noarch/pkg-meta");
        let meta = std::fs::read_to_string(&src).unwrap();
        let meta = meta.replace("perl-Parse-Yapp", "perl-Yapp-Two").replace("1.21", "1.0");
        let meta = meta.replace("release = 2", "release = 1");
        let dst = recon.layers[1].repo.join("pkgs/perl-Yapp-Two/data/1.0/1/noarch");
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("pkg-meta"), meta).unwrap();

        let db = Db::open_in_memory().unwrap();
        db.fail_writes();
        let seeder = StubSeeder::new();
        let s = recon.reconcile_once(&seeder, &db, false).unwrap();
        assert_eq!(s.stale, 2, "{:?}", s.notes);
        assert_eq!(s.seeded, 2, "the second consumer is still seeded");
        assert_eq!(*seeder.redos.borrow(), vec!["perl-Parse-Yapp", "perl-Yapp-Two"]);
        let unrecorded = s.notes.iter().filter(|n| n.contains("could not record")).count();
        assert_eq!(unrecorded, 2, "{:?}", s.notes);
        assert_eq!(s.failed, 2);
    }

    #[test]
    fn dry_run_seeds_nothing() {
        let (_reg, _repo, recon) = fixture();
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let s = recon.reconcile_once(&seeder, &db, true).unwrap();
        assert_eq!(s.stale, 1);
        assert_eq!(s.seeded, 1); // reported as would-seed
        assert!(seeder.redos.borrow().is_empty());
        assert!(seeder.closures.borrow().is_empty());
        // Nothing recorded, so a real pass would still seed.
        assert!(!db.already_seeded("gnutls", "nettle", "4.0-2", "abi-rebuilds").unwrap());
    }

    #[test]
    fn an_empty_registry_is_a_quiet_pass_not_an_error() {
        let reg = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        std::fs::write(reg.path().join("registry.toml"), "").unwrap();
        let recon = Reconciler {
            layers: vec![Layer {
                registry_root: reg.path().to_path_buf(),
                registry_name: "opensource".into(),
                repo: repo.path().to_path_buf(),
                closure: "opensource-bumps".into(),
            }],
            floor: None,
        };
        let db = Db::open_in_memory().unwrap();
        let s = recon.reconcile_once(&StubSeeder::new(), &db, false).unwrap();
        assert_eq!(s.winners, 0);
        assert_eq!(s.notes, vec!["no pinned recipes yet in opensource".to_string()]);
    }

    #[test]
    fn watch_with_nothing_to_watch_idles_instead_of_seeding() {
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let source = LayerSource::Fixed(Vec::new());
        assert!(!watch(&source, None, &seeder, &db, Duration::from_secs(1), true, false));
        assert!(seeder.redos.borrow().is_empty());
        assert!(seeder.closures.borrow().is_empty());
    }

    #[test]
    fn watch_once_reports_a_failed_pass() {
        let db = Db::open_in_memory().unwrap();
        let seeder = StubSeeder::new();
        let tick = Duration::from_secs(1);
        let missing = LayerSource::Topology {
            path: PathBuf::from("/nonexistent/topology.toml"),
            root: PathBuf::from("/nonexistent"),
        };
        assert!(watch(&missing, None, &seeder, &db, tick, true, false), "discovery error");

        let (_reg, _repo, recon) = fixture();
        let layers = LayerSource::Fixed(recon.layers.clone());
        seeder.fail_closure.set(true);
        assert!(watch(&layers, None, &seeder, &db, tick, true, false), "reconcile error");
        seeder.fail_closure.set(false);
        seeder.fail_redo.borrow_mut().insert("gnutls".into());
        assert!(watch(&layers, None, &seeder, &db, tick, true, false), "seed failure");
        seeder.fail_redo.borrow_mut().clear();
        assert!(!watch(&layers, None, &seeder, &db, tick, true, false), "clean pass");
    }

    fn seeded_at(db: &Db) -> i64 {
        db.record(&SeedRecord {
            consumer: "gnutls",
            provider: "nettle",
            provider_nvr: "4.0-2",
            soname: "soname:libhogweed.so.6",
            closure: "base-bumps",
            target_id: "T-gnutls",
            release_bumped_to: Some(10),
        })
        .unwrap();
        db.latest_seed("gnutls", "base-bumps").unwrap().unwrap().1
    }

    #[test]
    fn an_unknown_seed_note_starts_at_six_hours() {
        let db = Db::open_in_memory().unwrap();
        let at = seeded_at(&db);
        assert_eq!(unknown_seed_note(&db, "gnutls", "base-bumps", at + 6 * 3600 - 1).unwrap(), None);
        let note = unknown_seed_note(&db, "gnutls", "base-bumps", at + 6 * 3600).unwrap().unwrap();
        assert!(note.contains("seeded 6h ago") && note.contains("T-gnutls"), "{note}");
    }

    #[test]
    fn a_stuck_note_starts_at_six_hours() {
        let db = Db::open_in_memory().unwrap();
        let at = seeded_at(&db);
        let seeder = StubSeeder::new();
        seeder.states.borrow_mut().insert("T-gnutls".into(), "blocked".into());
        assert_eq!(stuck_note(&seeder, &db, "gnutls", "base-bumps", at + 6 * 3600 - 1).unwrap(), None);
        assert!(seeder.inspected.borrow().is_empty(), "no lookup inside the grace window");
        let note = stuck_note(&seeder, &db, "gnutls", "base-bumps", at + 6 * 3600).unwrap().unwrap();
        assert!(note.starts_with("STUCK: gnutls") && note.contains("seeded 6h ago"), "{note}");
    }
}
