//! Shared test helpers across autobuilder-deps integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use autobuilder_core::{
    Abi, BuildDeps, BuildSection, ExtraDeps, OverridesToml, PatchSeriesRaw, Probes, RecipeHeader,
    RecipeToml, SourcesToml, StageRange, UpstreamTree,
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
