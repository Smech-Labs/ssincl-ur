//! End-to-end test for the bootstrap closed-set gate: a real loaded
//! `Registry` + an on-disk seed repo, through `check_bootstrap_closed`.
//! The resolver + manifest-reading internals are unit-tested inside the
//! module; this proves the glue (read repo -> index -> resolve -> escape
//! attribution) against the real `autobuilder_deps::check_closed`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use autobuilder_core::{
    Abi, BuildDeps, BuildSection, ExtraDeps, OverridesToml, PatchSeriesRaw, Probes, RecipeHeader,
    RecipeToml, SourcesToml, StageRange, UpstreamTree,
};
use autobuilder_deps::{
    RecipeName, RecipeRef, Registry, RegistryHeader, RegistryToml, Stage,
};
use autobuilder_patch::PatchSeries;
use pkg_format::{
    Capability, Deps, Drops, License, Manifest, Meta, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};

fn stub_tree(name: &str) -> UpstreamTree {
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
        deps: ExtraDeps::default(),
        probes: Probes {
            disabled: BTreeSet::new(),
            ..Default::default()
        },
        probe_args: BTreeMap::new(),
        build: BuildSection::default(),
        classify: Default::default(),
        env: BTreeMap::new(),
        exclude: Vec::new(),
    };
    UpstreamTree {
        root: PathBuf::from(format!("/tmp/{name}")),
        recipe,
        sources: SourcesToml::default(),
        overrides: OverridesToml::default(),
        patches: PatchSeries { patches: Vec::new() },
        lua: None,
    }
}

fn recipe(name: &str, needed: &[&str]) -> RecipeRef {
    RecipeRef {
        name: RecipeName::from(name),
        version: "1.0".into(),
        release: 0,
        sha256: "0".repeat(64),
        tree: stub_tree(name),
        build_deps_needed: needed.iter().map(|s| RecipeName::from(*s)).collect(),
        build_deps_host_only: Vec::new(),
        stage_min: Stage::MIN_DEFAULT,
        stage_max: Stage::MAX_DEFAULT,
        abi: Default::default(),
    }
}

fn registry(recipes: Vec<RecipeRef>) -> Registry {
    let mut map = BTreeMap::new();
    for r in recipes {
        map.insert(r.name.clone(), r);
    }
    Registry {
        root: PathBuf::from("/tmp/reg"),
        manifest: RegistryToml {
            registry: RegistryHeader {
                name: "bootstrap".into(),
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

fn mani(name: &str, subpkg: &str, requires: &[&str], provides: &[&str]) -> Manifest {
    let mut req: BTreeMap<Capability, String> = BTreeMap::new();
    for s in requires {
        req.insert(Capability::soname(*s), String::new());
    }
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for s in provides {
        prov.insert(Capability::soname(*s), ProvideAttrs {});
    }
    Manifest {
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps {
            requires: req,
            provides: prov,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        meta: Meta::default(),
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn write_pkg_meta(root: &Path, m: &Manifest) {
    let p = repo_layout::pkgs_path(
        root,
        &m.package.name,
        &m.package.subpkg,
        &m.package.version,
        m.package.release as u64,
        &m.package.arch,
    );
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, pkg_format::write(m)).unwrap();
}

#[test]
fn escape_via_seed_only_runtime_dep_is_attributed_to_consuming_recipe() {
    // Registry: `app` build-depends on `tool`; both are registry recipes.
    // In the seed, `tool` requires `libseed.so.1`, provided by `libseed`
    // -- which has NO registry recipe. So app's build closure escapes.
    let reg = registry(vec![recipe("app", &["tool"]), recipe("tool", &[])]);

    let seed = tempfile::tempdir().unwrap();
    write_pkg_meta(seed.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(seed.path(), &mani("tool", "bin", &["libseed.so.1"], &[]));
    write_pkg_meta(seed.path(), &mani("libseed", "lib", &[], &["libseed.so.1"]));

    match dispatcher::check_bootstrap_closed(&reg, seed.path()) {
        Err(dispatcher::Error::Deps(autobuilder_deps::Error::ClosureEscape { escapes, .. })) => {
            assert!(escapes.contains("app -> libseed"), "got {escapes}");
        }
        other => panic!("expected a ClosureEscape, got {other:?}"),
    }
}

#[test]
fn registry_that_produces_its_whole_closure_is_closed() {
    // Same shape, but now `libseed`'s role is played by `libtool`, which
    // IS a registry recipe -- so nothing escapes.
    let reg = registry(vec![
        recipe("app", &["tool"]),
        recipe("tool", &["libtool"]),
        recipe("libtool", &[]),
    ]);

    let seed = tempfile::tempdir().unwrap();
    write_pkg_meta(seed.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(seed.path(), &mani("tool", "bin", &["libtool.so.1"], &[]));
    write_pkg_meta(seed.path(), &mani("libtool", "lib", &[], &["libtool.so.1"]));

    assert!(dispatcher::check_bootstrap_closed(&reg, seed.path()).is_ok());
}

#[test]
fn missing_seed_repo_is_an_error_not_a_silent_pass() {
    let reg = registry(vec![recipe("app", &[])]);
    let empty = tempfile::tempdir().unwrap();
    match dispatcher::check_bootstrap_closed(&reg, empty.path()) {
        Err(dispatcher::Error::ClosedCheck { .. }) => {}
        other => panic!("expected ClosedCheck, got {other:?}"),
    }
}

fn stage_cfg(name: &str, root: PathBuf) -> dispatcher::StageRepoConfig {
    dispatcher::StageRepoConfig {
        name: name.into(),
        root,
        trust_root_path: PathBuf::from("/tmp/trust"),
        retention_days: 30,
        signing_key_seed_hex: None,
    }
}

#[test]
fn round_gate_errors_when_repo_name_is_unconfigured() {
    let reg = registry(vec![recipe("app", &[])]);
    match dispatcher::check_round_closed(&reg, &[], "bootstrap-stage1") {
        Err(dispatcher::Error::ClosedCheck { message }) => {
            assert!(message.contains("not a configured stage repo"), "got {message}");
        }
        other => panic!("expected ClosedCheck, got {other:?}"),
    }
}

#[test]
fn round_gate_hard_fails_on_escape_against_stage1_outputs() {
    // The P2 contract: resolved by repo NAME against the stage1 output
    // repo, an escape is propagated as an Err -- the round-driver `?`s
    // this and fails the round before dispatching stage2.
    let reg = registry(vec![recipe("app", &["tool"]), recipe("tool", &[])]);
    let s1 = tempfile::tempdir().unwrap();
    write_pkg_meta(s1.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(s1.path(), &mani("tool", "bin", &["libseed.so.1"], &[]));
    write_pkg_meta(s1.path(), &mani("libseed", "lib", &[], &["libseed.so.1"]));
    let repos = vec![stage_cfg("bootstrap-stage1", s1.path().to_path_buf())];

    match dispatcher::check_round_closed(&reg, &repos, "bootstrap-stage1") {
        Err(dispatcher::Error::Deps(autobuilder_deps::Error::ClosureEscape { escapes, .. })) => {
            assert!(escapes.contains("app -> libseed"), "got {escapes}");
        }
        other => panic!("expected a propagated ClosureEscape, got {other:?}"),
    }
}

#[test]
fn chain_resolution_surfaces_seed_leak_that_single_repo_hides() {
    // The faithful buildroot is the native outputs layered over the
    // seed. Resolving against the native repo ALONE makes a seed-only
    // requirement unsatisfiable -> best-effort skip -> false "closed".
    // Resolving against [native, seed] surfaces the real leak.
    let reg = registry(vec![recipe("app", &["tool"]), recipe("tool", &[])]);

    let native = tempfile::tempdir().unwrap();
    write_pkg_meta(native.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(native.path(), &mani("tool", "bin", &["libseed.so.1"], &[]));

    let seed = tempfile::tempdir().unwrap();
    write_pkg_meta(seed.path(), &mani("libseed", "lib", &[], &["libseed.so.1"]));

    // Native only: the libseed requirement can't resolve, so nothing is
    // flagged -- the false negative.
    assert!(dispatcher::check_bootstrap_closed(&reg, native.path()).is_ok());

    // Native over seed: libseed resolves, and it has no recipe -> escape.
    match dispatcher::check_bootstrap_closed_chain(&reg, &[native.path(), seed.path()]) {
        Err(dispatcher::Error::Deps(autobuilder_deps::Error::ClosureEscape { escapes, .. })) => {
            assert!(escapes.contains("app -> libseed"), "got {escapes}");
        }
        other => panic!("expected a ClosureEscape, got {other:?}"),
    }
}

#[test]
fn native_check_flags_capability_no_recipe_provides() {
    // Faithful native-only model: `tool`'s closure needs a soname no
    // native package provides -> resolution fails -> the missing
    // capability is the escape (not a shadowed seed manifest).
    let reg = registry(vec![recipe("app", &["tool"]), recipe("tool", &[])]);
    let native = tempfile::tempdir().unwrap();
    write_pkg_meta(native.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(native.path(), &mani("tool", "bin", &["libgone.so.1"], &[]));

    match dispatcher::check_native_closed(&reg, native.path()) {
        Err(dispatcher::Error::Deps(autobuilder_deps::Error::ClosureEscape { escapes, .. })) => {
            assert!(escapes.contains("libgone.so.1"), "got {escapes}");
        }
        other => panic!("expected a ClosureEscape, got {other:?}"),
    }
}

#[test]
fn native_check_passes_when_provider_is_native() {
    // Same shape, but a native recipe provides the soname -> the closure
    // resolves entirely within the registry -> closed. No seed needed.
    let reg = registry(vec![
        recipe("app", &["tool"]),
        recipe("tool", &["libgone"]),
        recipe("libgone", &[]),
    ]);
    let native = tempfile::tempdir().unwrap();
    write_pkg_meta(native.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(native.path(), &mani("tool", "bin", &["libgone.so.1"], &[]));
    write_pkg_meta(native.path(), &mani("libgone", "lib", &[], &["libgone.so.1"]));

    assert!(dispatcher::check_native_closed(&reg, native.path()).is_ok());
}

#[test]
fn round_gate_passes_for_closed_registry() {
    let reg = registry(vec![
        recipe("app", &["tool"]),
        recipe("tool", &["libtool"]),
        recipe("libtool", &[]),
    ]);
    let s1 = tempfile::tempdir().unwrap();
    write_pkg_meta(s1.path(), &mani("app", "bin", &[], &[]));
    write_pkg_meta(s1.path(), &mani("tool", "bin", &["libtool.so.1"], &[]));
    write_pkg_meta(s1.path(), &mani("libtool", "lib", &[], &["libtool.so.1"]));
    let repos = vec![stage_cfg("bootstrap-stage1", s1.path().to_path_buf())];

    assert!(dispatcher::check_round_closed(&reg, &repos, "bootstrap-stage1").is_ok());
}
