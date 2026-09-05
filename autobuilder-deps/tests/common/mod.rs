//! Shared test helpers across autobuilder-deps integration tests.
//!
//! Each test binary compiles this module separately, so helpers used by
//! only some of them would otherwise warn as dead code.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use autobuilder_core::{
    Abi, BuildDeps, BuildSection, ExtraDeps, OverridesToml, PatchSeriesRaw, Probes, RecipeHeader,
    RecipeToml, SourcesToml, StageRange, UpstreamTree,
};
use autobuilder_deps::{
    ClosureResolver, Error, ManifestRef, RecipeName, RecipeRef, Registry, RegistryHeader,
    RegistryToml, Stage,
};
use autobuilder_patch::PatchSeries;

/// Build an `UpstreamTree` with empty sidecars and a `RecipeToml`
/// stub keyed on `name`. The tree never gets handed to a real
/// build; these helpers exist so the DAG tests can construct
/// `RecipeRef::tree` without touching disk.
pub fn stub_tree(root: &str, name: &str) -> UpstreamTree {
    let header = RecipeHeader {
        name: name.to_string(),
        version: "1.0".to_string(),
        release: 0,
        description: String::new(),
        homepage: String::new(),
        license_hint: "MIT".to_string(),
        summary: String::new(),
        arch: None,
    };
    let recipe = RecipeToml {
        recipe: header,
        sources: SourcesToml::default(),
        patches: PatchSeriesRaw::default(),
        build_deps: BuildDeps::default(),
        stage: StageRange::default(),
        abi: Abi::default(),
        rust: Default::default(),
        deps: ExtraDeps::default(),
        probes: Probes {
            disabled: BTreeSet::new(),
            ..Default::default()
        },
        probe_args: BTreeMap::new(),
        build: BuildSection::default(),
        check: Default::default(),
        classify: Default::default(),
        env: BTreeMap::new(),
        exclude: Vec::new(),
        permissions: Vec::new(),
    };
    UpstreamTree {
        root: PathBuf::from(root),
        recipe,
        sources: SourcesToml::default(),
        overrides: OverridesToml::default(),
        patches: PatchSeries { patches: Vec::new() },
        lua: None,
    }
}

/// A `RecipeRef` with the DAG-relevant fields set and the rest stubbed.
/// The struct literal lives here so a new field on `RecipeRef` is a
/// one-file edit rather than the five-file sweep STATUS.toml records
/// for `release`, `abi` and `required_in_closure`.
pub fn recipe_staged(
    name: &str,
    needed: &[&str],
    host_only: &[&str],
    stage_min: Stage,
    stage_max: Stage,
) -> RecipeRef {
    RecipeRef {
        name: name.into(),
        version: "1.0".into(),
        release: 0,
        sha256: "0".repeat(64),
        tree: stub_tree(&format!("/tmp/{name}"), name),
        build_deps_needed: needed.iter().map(|s| (*s).into()).collect(),
        build_deps_host_only: host_only.iter().map(|s| (*s).into()).collect(),
        stage_min,
        stage_max,
        abi: Default::default(),
    }
}

pub fn recipe(name: &str, needed: &[&str], host_only: &[&str]) -> RecipeRef {
    recipe_staged(
        name,
        needed,
        host_only,
        Stage::MIN_DEFAULT,
        Stage::MAX_DEFAULT,
    )
}

/// In-memory `Registry` over `recipes`. Same reason as `recipe_staged`:
/// one `RegistryHeader` literal instead of five. No test asserts on the
/// header fields, so they are fixed stubs.
pub fn registry(recipes: Vec<RecipeRef>) -> Registry {
    let mut map: BTreeMap<RecipeName, RecipeRef> = BTreeMap::new();
    for r in recipes {
        map.insert(r.name.clone(), r);
    }
    Registry {
        root: PathBuf::from("/tmp/reg"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "test".into(),
                description: String::new(),
                seed: "stub".into(),
                stage_max: None,
                require_pins: false,
                required_in_closure: None,
            },
            recipes: Vec::new(),
        },
        recipes: map,
    }
}

pub fn manifest(name: &str, sub: &str, version: &str, release: u64) -> ManifestRef {
    ManifestRef {
        name: name.into(),
        subpackage: sub.into(),
        version: version.into(),
        release,
    }
}

/// Table-driven `ClosureResolver` double. Records every name it was
/// asked for, so tests can assert on call counts as well as output.
pub struct StubResolver {
    table: BTreeMap<RecipeName, Vec<ManifestRef>>,
    pub calls: RefCell<Vec<RecipeName>>,
}

impl StubResolver {
    pub fn new(table: Vec<(&str, Vec<ManifestRef>)>) -> Self {
        let mut map: BTreeMap<RecipeName, Vec<ManifestRef>> = BTreeMap::new();
        for (k, v) in table {
            map.insert(k.into(), v);
        }
        Self {
            table: map,
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl ClosureResolver for StubResolver {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, Error> {
        self.calls.borrow_mut().push(name.clone());
        match self.table.get(name) {
            Some(v) => Ok(v.clone()),
            None => Err(Error::RecipeUnknown {
                name: name.as_str().to_string(),
            }),
        }
    }
}
