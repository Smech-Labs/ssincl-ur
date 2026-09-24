//! Serde-derived raw types matching the on-disk catalog.toml schema
//! verbatim, plus the conversion path from raw -> typed Decl values.
//!
//! Custom deserializers fold value-shape validation (arch / stage /
//! shape / fingerprint format) into serde, so `convert()` only has
//! to handle cross-reference and uniqueness checks. That keeps the
//! `Error` enum aligned with the spec.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer};

use crate::decl::{
    Catalog, ImageRegistryDecl, RecipeRegistryDecl, ReleaseRepoDecl, SigningDecl,
    StageRepoDecl, TrustRoot,
};
use crate::error::Error;
use crate::types::{
    Arch, KeyFingerprint, RegistryName, RegistryShape, RepoName, RepoSnapshotRef, Stage,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCatalog {
    pub catalog: RawIdentity,
    #[serde(rename = "stage_repo", default)]
    pub stage_repos: Vec<RawStageRepo>,
    #[serde(rename = "release_repo", default)]
    pub release_repos: Vec<RawReleaseRepo>,
    #[serde(rename = "recipe_registry", default)]
    pub recipe_registries: Vec<RawRecipeRegistry>,
    #[serde(rename = "image_registry", default)]
    pub image_registries: Vec<RawImageRegistry>,
    pub signing: RawSigning,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawIdentity {
    pub name: String,
    pub schema: u32,
    pub revision: u64,
    pub generated_at: String,
    #[serde(deserialize_with = "deserialize_arches")]
    pub arches: Vec<Arch>,
    pub signing: RawIdentitySigning,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawIdentitySigning {
    #[serde(deserialize_with = "deserialize_fingerprint")]
    pub owner_key_fingerprint: KeyFingerprint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawStageRepo {
    pub name: String,
    pub tuf_root_path: String,
    pub tuf_root_sha256: String,
    #[serde(default = "default_retention_runs")]
    pub retention_runs: u32,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

fn default_retention_runs() -> u32 {
    10
}
fn default_retention_days() -> u32 {
    30
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawReleaseRepo {
    pub name: String,
    pub url: String,
    pub tuf_root_path: String,
    pub tuf_root_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawRecipeRegistry {
    pub name: String,
    pub git_url: String,
    #[serde(rename = "ref")]
    pub git_ref: String,
    #[serde(deserialize_with = "deserialize_shape")]
    pub shape: RegistryShape,
    pub publishes_to: String,
    #[serde(deserialize_with = "deserialize_stage")]
    pub stage_max: Stage,
    // Parsed only to refuse it: dropping a declared shadow stack would
    // load a catalog that does not mean what it says.
    #[serde(default, deserialize_with = "deserialize_unimplemented_consumes")]
    #[allow(dead_code)]
    pub consumes: (),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawImageRegistry {
    pub name: String,
    pub git_url: String,
    #[serde(rename = "ref")]
    pub git_ref: String,
    #[serde(deserialize_with = "deserialize_shape")]
    pub shape: RegistryShape,
    pub consumes: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSigning {
    pub farm_url: String,
}

fn deserialize_arches<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Arch>, D::Error> {
    let raw = Vec::<String>::deserialize(d)?;
    raw.into_iter()
        .map(|s| {
            Arch::parse(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("unsupported arch: {s}")))
        })
        .collect()
}

fn deserialize_fingerprint<'de, D: Deserializer<'de>>(d: D) -> Result<KeyFingerprint, D::Error> {
    let s = String::deserialize(d)?;
    KeyFingerprint::parse(&s)
        .ok_or_else(|| serde::de::Error::custom(format!("malformed key fingerprint: {s}")))
}

fn deserialize_shape<'de, D: Deserializer<'de>>(d: D) -> Result<RegistryShape, D::Error> {
    let s = String::deserialize(d)?;
    RegistryShape::parse(&s)
        .ok_or_else(|| serde::de::Error::custom(format!("unknown registry shape: {s}")))
}

fn deserialize_stage<'de, D: Deserializer<'de>>(d: D) -> Result<Stage, D::Error> {
    let s = String::deserialize(d)?;
    Stage::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("unknown stage: {s}")))
}

fn deserialize_unimplemented_consumes<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
    let refs = Vec::<String>::deserialize(d)?;
    if refs.is_empty() {
        Ok(())
    } else {
        Err(serde::de::Error::custom(format!(
            "recipe_registry consumes is not implemented; declared {refs:?}"
        )))
    }
}

/// Convert a parsed raw catalog into the typed `Catalog`. Performs
/// schema + owner-fingerprint + cross-reference + uniqueness
/// validation. Trust-root loading is the caller's responsibility:
/// it passes a map from declared `tuf_root_path` -> already-loaded
/// `TrustRoot` so this step is pure (no I/O).
pub(crate) fn convert(
    raw: RawCatalog,
    owner_key: &pkg_sign::PublicKey,
    expected_schema: u32,
    trust_roots: BTreeMap<String, TrustRoot>,
) -> Result<Catalog, Error> {
    if raw.catalog.schema != expected_schema {
        return Err(Error::SchemaMismatch {
            expected: expected_schema,
            found: raw.catalog.schema,
        });
    }

    let declared_fp = raw.catalog.signing.owner_key_fingerprint;
    let expected_fp = KeyFingerprint::from_pubkey(owner_key);
    if declared_fp != expected_fp {
        return Err(Error::OwnerFingerprintMismatch {
            declared: declared_fp,
            expected: expected_fp,
        });
    }

    let mut stage_repos: BTreeMap<RepoName, StageRepoDecl> = BTreeMap::new();
    for sr in raw.stage_repos {
        let name = RepoName::new(&sr.name);
        let tuf_root = trust_roots
            .get(&sr.tuf_root_path)
            .cloned()
            .ok_or_else(|| Error::TrustRootMissing(sr.tuf_root_path.clone().into()))?;
        let decl = StageRepoDecl {
            name: name.clone(),
            tuf_root,
            retention_runs: sr.retention_runs,
            retention_days: sr.retention_days,
        };
        if stage_repos.insert(name, decl).is_some() {
            return Err(Error::DuplicateName {
                kind: "stage_repo",
                name: sr.name,
            });
        }
    }

    let mut release_repos: BTreeMap<RepoName, ReleaseRepoDecl> = BTreeMap::new();
    for rr in raw.release_repos {
        let name = RepoName::new(&rr.name);
        let tuf_root = trust_roots
            .get(&rr.tuf_root_path)
            .cloned()
            .ok_or_else(|| Error::TrustRootMissing(rr.tuf_root_path.clone().into()))?;
        let decl = ReleaseRepoDecl {
            name: name.clone(),
            url: rr.url,
            tuf_root,
        };
        if release_repos.insert(name, decl).is_some() {
            return Err(Error::DuplicateName {
                kind: "release_repo",
                name: rr.name,
            });
        }
    }

    let mut recipe_registries: BTreeMap<RegistryName, RecipeRegistryDecl> = BTreeMap::new();
    let mut publish_targets: BTreeMap<RepoName, Vec<RegistryName>> = BTreeMap::new();
    for rr in raw.recipe_registries {
        let name = RegistryName::new(&rr.name);
        let publishes_to = RepoName::new(&rr.publishes_to);
        if !stage_repos.contains_key(&publishes_to) {
            return Err(Error::DanglingPublishesTo {
                registry: name.clone(),
                target: publishes_to,
            });
        }
        publish_targets
            .entry(publishes_to.clone())
            .or_default()
            .push(name.clone());
        let decl = RecipeRegistryDecl {
            name: name.clone(),
            git_url: rr.git_url,
            git_ref: rr.git_ref,
            shape: rr.shape,
            publishes_to,
            stage_max: rr.stage_max,
        };
        if recipe_registries.insert(name, decl).is_some() {
            return Err(Error::DuplicateName {
                kind: "recipe_registry",
                name: rr.name,
            });
        }
    }

    for (repo, regs) in &publish_targets {
        if regs.len() > 1 {
            return Err(Error::DuplicatePublishTarget {
                repo: repo.clone(),
                registries: regs.clone(),
            });
        }
    }

    let mut image_registries: BTreeMap<RegistryName, ImageRegistryDecl> = BTreeMap::new();
    for ir in raw.image_registries {
        let name = RegistryName::new(&ir.name);
        let consumes = RepoSnapshotRef::new(&ir.consumes);
        if !ir.consumes.contains('@') {
            return Err(Error::DanglingConsumes {
                registry: name.clone(),
                target: consumes,
            });
        }
        let referenced = consumes.repo_name().ok_or_else(|| Error::DanglingConsumes {
            registry: name.clone(),
            target: consumes.clone(),
        })?;
        let referenced_name = RepoName::new(referenced);
        if !stage_repos.contains_key(&referenced_name)
            && !release_repos.contains_key(&referenced_name)
        {
            return Err(Error::DanglingConsumes {
                registry: name.clone(),
                target: consumes,
            });
        }
        if !consumes.snapshot_id_valid() {
            return Err(Error::InvalidConsumesSnapshot {
                registry: name.clone(),
                target: consumes,
            });
        }
        let decl = ImageRegistryDecl {
            name: name.clone(),
            git_url: ir.git_url,
            git_ref: ir.git_ref,
            shape: ir.shape,
            consumes,
        };
        if image_registries.insert(name, decl).is_some() {
            return Err(Error::DuplicateName {
                kind: "image_registry",
                name: ir.name,
            });
        }
    }

    Ok(Catalog {
        schema: raw.catalog.schema,
        name: raw.catalog.name,
        revision: raw.catalog.revision,
        generated_at: raw.catalog.generated_at,
        arches: raw.catalog.arches,
        owner_key: declared_fp,
        stage_repos,
        release_repos,
        recipe_registries,
        image_registries,
        signing: SigningDecl {
            farm_url: raw.signing.farm_url,
        },
    })
}
