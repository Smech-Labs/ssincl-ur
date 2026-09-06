//! Compile-time pin on the whole exported surface.
//!
//! `catalog` is `api_stable = true` and `dispatch-web` constructs
//! `Catalog` by struct literal, so an added field is a breaking change
//! that no behavioural test would catch. Every item below fails to
//! compile if its shape moves: field sets are pinned by exhaustive
//! destructuring (no `..`), signatures by fn-pointer coercion, derives
//! by trait-bound witnesses.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use catalog::{
    Arch, Catalog, Error, ImageRegistryDecl, KeyFingerprint, RecipeRegistryDecl, RegistryName,
    RegistryShape, ReleaseRepoDecl, RepoName, RepoSnapshotRef, SigningDecl, Stage, StageRepoDecl,
    TrustRoot,
};

const _LOAD: fn(&Path, &pkg_sign::PublicKey, u32) -> Result<Catalog, Error> = catalog::load;

const _KEY_FINGERPRINT_PARSE: fn(&str) -> Option<KeyFingerprint> = KeyFingerprint::parse;
const _KEY_FINGERPRINT_FROM_PUBKEY: fn(&pkg_sign::PublicKey) -> KeyFingerprint =
    KeyFingerprint::from_pubkey;
const _KEY_FINGERPRINT_AS_STR: fn(&KeyFingerprint) -> &str = KeyFingerprint::as_str;

const _ARCH_PARSE: fn(&str) -> Option<Arch> = Arch::parse;
const _ARCH_AS_STR: fn(&Arch) -> &str = Arch::as_str;

const _STAGE_PARSE: fn(&str) -> Option<Stage> = Stage::parse;
const _STAGE_AS_STR: fn(&Stage) -> &str = Stage::as_str;

const _SHAPE_PARSE: fn(&str) -> Option<RegistryShape> = RegistryShape::parse;
const _SHAPE_AS_STR: fn(&RegistryShape) -> &str = RegistryShape::as_str;

const _REPO_NAME_NEW: fn(String) -> RepoName = RepoName::new;
const _REPO_NAME_AS_STR: fn(&RepoName) -> &str = RepoName::as_str;

const _REGISTRY_NAME_NEW: fn(String) -> RegistryName = RegistryName::new;
const _REGISTRY_NAME_AS_STR: fn(&RegistryName) -> &str = RegistryName::as_str;

const _SNAPSHOT_NEW: fn(String) -> RepoSnapshotRef = RepoSnapshotRef::new;
const _SNAPSHOT_AS_STR: fn(&RepoSnapshotRef) -> &str = RepoSnapshotRef::as_str;
const _SNAPSHOT_REPO_NAME: fn(&RepoSnapshotRef) -> Option<&str> = RepoSnapshotRef::repo_name;
const _SNAPSHOT_ID: fn(&RepoSnapshotRef) -> Option<&str> = RepoSnapshotRef::snapshot_id;
const _SNAPSHOT_ID_VALID: fn(&RepoSnapshotRef) -> bool = RepoSnapshotRef::snapshot_id_valid;

fn pin_generic_new_bounds() {
    let _: RepoName = RepoName::new("a");
    let _: RepoName = RepoName::new(String::from("a"));
    let _: RegistryName = RegistryName::new("a");
    let _: RegistryName = RegistryName::new(String::from("a"));
    let _: RepoSnapshotRef = RepoSnapshotRef::new("a");
    let _: RepoSnapshotRef = RepoSnapshotRef::new(String::from("a"));
}

fn assert_clone<T: Clone>() {}
fn assert_copy<T: Copy>() {}
fn assert_debug<T: std::fmt::Debug>() {}
fn assert_eq_traits<T: PartialEq + Eq>() {}
fn assert_hash<T: std::hash::Hash>() {}
fn assert_ord<T: PartialOrd + Ord>() {}
fn assert_display<T: std::fmt::Display>() {}
fn assert_error<T: std::error::Error>() {}

#[test]
fn derives_are_pinned() {
    assert_clone::<Catalog>();
    assert_debug::<Catalog>();
    assert_eq_traits::<Catalog>();

    assert_clone::<StageRepoDecl>();
    assert_debug::<StageRepoDecl>();
    assert_eq_traits::<StageRepoDecl>();
    assert_clone::<ReleaseRepoDecl>();
    assert_debug::<ReleaseRepoDecl>();
    assert_eq_traits::<ReleaseRepoDecl>();
    assert_clone::<RecipeRegistryDecl>();
    assert_debug::<RecipeRegistryDecl>();
    assert_eq_traits::<RecipeRegistryDecl>();
    assert_clone::<ImageRegistryDecl>();
    assert_debug::<ImageRegistryDecl>();
    assert_eq_traits::<ImageRegistryDecl>();
    assert_clone::<TrustRoot>();
    assert_debug::<TrustRoot>();
    assert_eq_traits::<TrustRoot>();
    assert_clone::<SigningDecl>();
    assert_debug::<SigningDecl>();
    assert_eq_traits::<SigningDecl>();

    assert_clone::<KeyFingerprint>();
    assert_debug::<KeyFingerprint>();
    assert_eq_traits::<KeyFingerprint>();
    assert_display::<KeyFingerprint>();

    assert_clone::<Arch>();
    assert_copy::<Arch>();
    assert_debug::<Arch>();
    assert_eq_traits::<Arch>();
    assert_hash::<Arch>();
    assert_display::<Arch>();

    assert_clone::<RepoName>();
    assert_debug::<RepoName>();
    assert_eq_traits::<RepoName>();
    assert_hash::<RepoName>();
    assert_ord::<RepoName>();
    assert_display::<RepoName>();

    assert_clone::<RegistryName>();
    assert_debug::<RegistryName>();
    assert_eq_traits::<RegistryName>();
    assert_hash::<RegistryName>();
    assert_ord::<RegistryName>();
    assert_display::<RegistryName>();

    assert_clone::<Stage>();
    assert_copy::<Stage>();
    assert_debug::<Stage>();
    assert_eq_traits::<Stage>();
    assert_display::<Stage>();

    assert_clone::<RegistryShape>();
    assert_copy::<RegistryShape>();
    assert_debug::<RegistryShape>();
    assert_eq_traits::<RegistryShape>();
    assert_display::<RegistryShape>();

    assert_clone::<RepoSnapshotRef>();
    assert_debug::<RepoSnapshotRef>();
    assert_eq_traits::<RepoSnapshotRef>();
    assert_hash::<RepoSnapshotRef>();
    assert_display::<RepoSnapshotRef>();

    assert_debug::<Error>();
    assert_display::<Error>();
    assert_error::<Error>();
}

fn pin_catalog_fields(c: &Catalog) {
    let Catalog {
        schema,
        name,
        revision,
        generated_at,
        arches,
        owner_key,
        stage_repos,
        release_repos,
        recipe_registries,
        image_registries,
        signing,
    } = c;
    let _: &u32 = schema;
    let _: &String = name;
    let _: &u64 = revision;
    let _: &String = generated_at;
    let _: &Vec<Arch> = arches;
    let _: &KeyFingerprint = owner_key;
    let _: &BTreeMap<RepoName, StageRepoDecl> = stage_repos;
    let _: &BTreeMap<RepoName, ReleaseRepoDecl> = release_repos;
    let _: &BTreeMap<RegistryName, RecipeRegistryDecl> = recipe_registries;
    let _: &BTreeMap<RegistryName, ImageRegistryDecl> = image_registries;
    let _: &SigningDecl = signing;
}

fn pin_stage_repo_fields(d: &StageRepoDecl) {
    let StageRepoDecl {
        name,
        tuf_root,
        retention_runs,
        retention_days,
    } = d;
    let _: &RepoName = name;
    let _: &TrustRoot = tuf_root;
    let _: &u32 = retention_runs;
    let _: &u32 = retention_days;
}

fn pin_release_repo_fields(d: &ReleaseRepoDecl) {
    let ReleaseRepoDecl {
        name,
        url,
        tuf_root,
    } = d;
    let _: &RepoName = name;
    let _: &String = url;
    let _: &TrustRoot = tuf_root;
}

fn pin_recipe_registry_fields(d: &RecipeRegistryDecl) {
    let RecipeRegistryDecl {
        name,
        git_url,
        git_ref,
        shape,
        publishes_to,
        stage_max,
    } = d;
    let _: &RegistryName = name;
    let _: &String = git_url;
    let _: &String = git_ref;
    let _: &RegistryShape = shape;
    let _: &RepoName = publishes_to;
    let _: &Stage = stage_max;
}

fn pin_image_registry_fields(d: &ImageRegistryDecl) {
    let ImageRegistryDecl {
        name,
        git_url,
        git_ref,
        shape,
        consumes,
    } = d;
    let _: &RegistryName = name;
    let _: &String = git_url;
    let _: &String = git_ref;
    let _: &RegistryShape = shape;
    let _: &RepoSnapshotRef = consumes;
}

fn pin_trust_root_fields(d: &TrustRoot) {
    let TrustRoot {
        path,
        sha256,
        root_json,
    } = d;
    let _: &PathBuf = path;
    let _: &String = sha256;
    let _: &pkg_tuf::Root = root_json;
}

fn pin_signing_fields(d: &SigningDecl) {
    let SigningDecl { farm_url } = d;
    let _: &String = farm_url;
}

fn pin_error_variants(e: &Error) {
    match e {
        Error::Io(_) => {}
        Error::Toml(_) => {}
        Error::SignatureMissing => {}
        Error::SignatureUntrusted => {}
        Error::SignatureInvalid(_) => {}
        Error::OwnerFingerprintMismatch { declared, expected } => {
            let _: &KeyFingerprint = declared;
            let _: &KeyFingerprint = expected;
        }
        Error::SchemaMismatch { expected, found } => {
            let _: &u32 = expected;
            let _: &u32 = found;
        }
        Error::TrustRootMissing(p) => {
            let _: &PathBuf = p;
        }
        Error::TrustRootHashMismatch {
            path,
            expected,
            found,
        } => {
            let _: &PathBuf = path;
            let _: &String = expected;
            let _: &String = found;
        }
        Error::TrustRootInvalid { path, reason } => {
            let _: &PathBuf = path;
            let _: &String = reason;
        }
        Error::TrustRootOutsideTrustDir(p) => {
            let _: &PathBuf = p;
        }
        Error::DuplicateTrustRootPath { path, sha_a, sha_b } => {
            let _: &PathBuf = path;
            let _: &String = sha_a;
            let _: &String = sha_b;
        }
        Error::DanglingPublishesTo { registry, target } => {
            let _: &RegistryName = registry;
            let _: &RepoName = target;
        }
        Error::DanglingConsumes { registry, target } => {
            let _: &RegistryName = registry;
            let _: &RepoSnapshotRef = target;
        }
        Error::InvalidConsumesSnapshot { registry, target } => {
            let _: &RegistryName = registry;
            let _: &RepoSnapshotRef = target;
        }
        Error::DuplicateName { kind, name } => {
            let _: &&'static str = kind;
            let _: &String = name;
        }
        Error::DuplicatePublishTarget { repo, registries } => {
            let _: &RepoName = repo;
            let _: &Vec<RegistryName> = registries;
        }
        Error::ArchUnsupported(a) => {
            let _: &Arch = a;
        }
    }
}

fn pin_arch_variants(a: Arch) {
    match a {
        Arch::X86_64 => {}
    }
}

fn pin_stage_variants(s: Stage) {
    match s {
        Stage::Stage0 => {}
        Stage::Stage1 => {}
        Stage::Stage2 => {}
        Stage::Native => {}
    }
}

fn pin_shape_variants(s: RegistryShape) {
    match s {
        RegistryShape::Local => {}
        RegistryShape::Federated => {}
    }
}

#[test]
fn error_is_convertible_from_io_and_toml() {
    let io_err: Error = std::io::Error::other("x").into();
    assert!(matches!(io_err, Error::Io(_)));
    let toml_err: Error = toml::from_str::<toml::Value>("= bad").unwrap_err().into();
    assert!(matches!(toml_err, Error::Toml(_)));
}
