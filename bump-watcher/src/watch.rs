//! The reconcile loop: derive the promoted-baseline winner set, compute ABI
//! drift, and seed a release-bumped rebuild of each stranded consumer --
//! once per (consumer, provider, provider-nvr) signature. Level-triggered:
//! every pass recomputes drift from repo state, so it heals whatever the
//! edge-triggered in-process cascade missed, regardless of how the bump
//! landed.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Pins;

use crate::db::{Db, SeedRecord};
use crate::seed::{Designer, RedoReceipt};
use crate::{Drift, DriftKind, RepoAbi, compute_drift, registry_pins};

/// The designer seam. `Designer` is the real client; tests supply a stub.
pub trait Seeder {
    fn ensure_closure(&self, closure: &str, registry: Option<&str>, note: &str) -> Result<(), String>;
    fn redo(
        &self,
        recipe: &str,
        registry: &str,
        closure: &str,
        cause: &str,
    ) -> Result<RedoReceipt, String>;
}

impl Seeder for Designer {
    fn ensure_closure(&self, closure: &str, registry: Option<&str>, note: &str) -> Result<(), String> {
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
pub struct Layer {
    /// Canonical registry root (registry.toml + recipes/) -- pins source.
    pub registry_root: PathBuf,
    /// Registry name passed to designer-mcp redo/closure_create (must match
    /// the server's configured registry).
    pub registry_name: String,
    /// This layer's published repo (provider sonames, priority by order).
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub winners: usize,
    pub stale: usize,
    pub seeded: usize,
    pub skipped: usize,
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
        // Merged winner set across every layer's registry pointers; the
        // first layer that owns a recipe wins, and owns its seeding (which
        // registry to clone from, which closure to land in).
        let mut pins = Pins::new();
        let mut owner: BTreeMap<String, usize> = BTreeMap::new();
        for (i, layer) in self.layers.iter().enumerate() {
            for (name, nvr) in registry_pins(&layer.registry_root) {
                if let std::collections::btree_map::Entry::Vacant(slot) = pins.entry(name.clone()) {
                    owner.insert(name, i);
                    slot.insert(nvr);
                }
            }
        }
        if pins.is_empty() {
            return Err("no registry pins across layers -- wrong data root / config?".to_string());
        }
        let chain: Vec<&Path> = self.layers.iter().map(|l| l.repo.as_path()).collect();
        let (winners, notes) = RepoAbi::load_pinned_chain(&chain, &pins);
        let floor = self.floor.as_deref().map(RepoAbi::load_disk_max).unwrap_or_default();
        let drift = compute_drift(&winners, &floor);

        // Only bumped-provider drift is rebuild-actionable.
        let stale: Vec<_> = drift
            .iter()
            .filter(|d| d.kind == DriftKind::Stale && d.bumped_provider.is_some())
            .collect();

        let mut summary = Summary {
            winners: winners.recipes.len(),
            stale: stale.len(),
            notes,
            ..Default::default()
        };
        if stale.is_empty() {
            return Ok(summary);
        }

        let mut ensured: HashSet<usize> = HashSet::new();
        let mut redone: HashSet<&str> = HashSet::new();
        for d in &stale {
            let provider = d.bumped_provider.as_deref().unwrap_or("");
            let provider_nvr = d.provider_nvr.as_deref().unwrap_or("");
            // Resolve the owning layer first: its closure is part of the
            // dedup key, so a consumer that moved registries (base ->
            // common) re-seeds into the new registry's closure instead of
            // being suppressed by its pre-move record.
            let Some(&li) = owner.get(d.recipe.as_str()) else {
                summary.notes.push(format!("{}: no owning layer, cannot seed", d.recipe));
                continue;
            };
            let layer = &self.layers[li];
            if db.already_seeded(&d.recipe, provider, provider_nvr, &layer.closure)? {
                summary.skipped += 1;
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
                seeder.ensure_closure(
                    &layer.closure,
                    Some(&layer.registry_name),
                    "bump-watcher: automatic ABI-drift rebuilds",
                )?;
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
                        summary.notes.push(format!("seed {} failed: {e}", d.recipe));
                        continue;
                    }
                }
            }
            let cap_wire = d.cap.wire();
            db.record(&SeedRecord {
                consumer: &d.recipe,
                provider,
                provider_nvr,
                soname: &cap_wire,
                closure: &layer.closure,
                target_id: receipt.as_ref().map(|r| r.target_id.as_str()).unwrap_or(""),
                release_bumped_to: receipt.as_ref().and_then(|r| r.release_bumped_to),
            })?;
        }
        Ok(summary)
    }

    /// Reconcile forever at `interval`, or once when `once`. A reconcile
    /// error is logged and the loop continues (transient designer outages
    /// must not kill the service).
    pub fn watch(
        &self,
        seeder: &dyn Seeder,
        db: &Db,
        interval: Duration,
        once: bool,
        dry_run: bool,
    ) {
        loop {
            match self.reconcile_once(seeder, db, dry_run) {
                Ok(s) => eprintln!(
                    "bump-watcher: {} winners, {} stale, {} seeded, {} skipped{}{}",
                    s.winners,
                    s.stale,
                    s.seeded,
                    s.skipped,
                    if dry_run { " (dry-run)" } else { "" },
                    s.notes
                        .iter()
                        .map(|n| format!("\n  note: {n}"))
                        .collect::<String>(),
                ),
                Err(e) => eprintln!("bump-watcher: reconcile error: {e}"),
            }
            if once {
                break;
            }
            std::thread::sleep(interval);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct StubSeeder {
        redos: RefCell<Vec<String>>,
        causes: RefCell<Vec<String>>,
        closures: RefCell<Vec<String>>,
    }
    impl StubSeeder {
        fn new() -> Self {
            Self {
                redos: RefCell::new(Vec::new()),
                causes: RefCell::new(Vec::new()),
                closures: RefCell::new(Vec::new()),
            }
        }
    }
    impl Seeder for StubSeeder {
        fn ensure_closure(&self, closure: &str, _r: Option<&str>, _n: &str) -> Result<(), String> {
            self.closures.borrow_mut().push(closure.to_string());
            Ok(())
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
            Ok(RedoReceipt {
                target_id: format!("T-{recipe}"),
                release_bumped_to: Some(99),
                reopened: false,
            })
        }
    }

    // Build a registry (registry.toml + recipes/<name>/recipe.toml) and a
    // repo whose winners produce a nettle->gnutls drift.
    fn fixture() -> (tempfile::TempDir, tempfile::TempDir, Reconciler) {
        use pkg_format::*;
        use std::collections::BTreeMap;

        let reg = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();

        // registry.toml lists nettle + gnutls; recipe.toml carries the pins.
        std::fs::write(
            reg.path().join("registry.toml"),
            "[[recipe]]\npath = \"recipes/nettle\"\n[[recipe]]\npath = \"recipes/gnutls\"\n",
        )
        .unwrap();
        let write_recipe = |name: &str, version: &str, release: u32| {
            let dir = reg.path().join("recipes").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!("[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"),
            )
            .unwrap();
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
}
