//! Local-catalog read endpoint.
//!
//! `GET /local/catalog` -- not proxied; dispatch-web parses + validates
//! the on-disk catalog under `<data-dir>/catalog/` using the `catalog`
//! crate, then projects the validated [`catalog::Catalog`] into a
//! flat, Serialize-friendly wire shape. The catalog crate's `Decl`
//! types are deliberately not Serialize (see `catalog`'s CLAUDE.md);
//! this projection lives here rather than dragging serde into that
//! crate.
//!
//! Only enabled when dispatch-web was launched in trivial-startup
//! mode (`dispatch-web serve <data-dir>`). In explicit-config mode
//! the endpoint returns 404 with an explanatory message -- the
//! explicit-config flow has no notion of a data tree to read.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;

const EXPECTED_SCHEMA: u32 = 1;

/// Read-side handle threaded into the server. `catalog_root` and
/// `owner_key_path` are derived from the data tree at startup; both
/// `None` when running in explicit-config mode.
#[derive(Clone, Default)]
pub struct LocalCatalog {
    pub catalog_root: Option<Arc<PathBuf>>,
    pub owner_key_path: Option<Arc<PathBuf>>,
}

/// Flat wire shape for the dashboard. Owns its data so it can be
/// returned by handlers without lifetime gymnastics.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogView {
    pub name: String,
    pub schema: u32,
    pub revision: u64,
    pub generated_at: String,
    pub arches: Vec<String>,
    pub owner_key_fingerprint: String,
    pub stage_repos: Vec<StageRepoView>,
    pub release_repos: Vec<ReleaseRepoView>,
    pub recipe_registries: Vec<RecipeRegistryView>,
    pub image_registries: Vec<ImageRegistryView>,
    pub signing: SigningView,
    pub source: CatalogSource,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct StageRepoView {
    pub name: String,
    pub tuf_root_path: String,
    pub tuf_root_sha256: String,
    pub retention_runs: u32,
    pub retention_days: u32,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ReleaseRepoView {
    pub name: String,
    pub url: String,
    pub tuf_root_path: String,
    pub tuf_root_sha256: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RecipeRegistryView {
    pub name: String,
    pub git_url: String,
    pub git_ref: String,
    pub shape: String,
    pub publishes_to: String,
    pub stage_max: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ImageRegistryView {
    pub name: String,
    pub git_url: String,
    pub git_ref: String,
    pub shape: String,
    pub consumes: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SigningView {
    pub farm_url: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogSource {
    pub catalog_root: String,
    pub owner_key_path: String,
    pub expected_schema: u32,
}

/// Load + validate + project. Returns a typed problem string suitable
/// for surfacing in the SPA's error panel when validation fails.
pub fn load_view(
    catalog_root: &std::path::Path,
    owner_key_path: &std::path::Path,
) -> Result<CatalogView, String> {
    let key_hex = std::fs::read_to_string(owner_key_path)
        .map_err(|e| format!("read owner key {}: {e}", owner_key_path.display()))?;
    let owner_key = pkg_sign::decode_pubkey(key_hex.trim())
        .map_err(|e| format!("decode owner key {}: {e:?}", owner_key_path.display()))?;
    let catalog = catalog::load(catalog_root, &owner_key, EXPECTED_SCHEMA)
        .map_err(|e| format!("catalog validation: {e}"))?;
    Ok(project(&catalog, catalog_root, owner_key_path))
}

fn project(
    c: &catalog::Catalog,
    catalog_root: &std::path::Path,
    owner_key_path: &std::path::Path,
) -> CatalogView {
    CatalogView {
        name: c.name.clone(),
        schema: c.schema,
        revision: c.revision,
        generated_at: c.generated_at.clone(),
        arches: c.arches.iter().map(|a| a.as_str().to_string()).collect(),
        owner_key_fingerprint: c.owner_key.as_str().to_string(),
        stage_repos: c
            .stage_repos
            .values()
            .map(|s| StageRepoView {
                name: s.name.as_str().to_string(),
                tuf_root_path: s.tuf_root.path.display().to_string(),
                tuf_root_sha256: s.tuf_root.sha256.clone(),
                retention_runs: s.retention_runs,
                retention_days: s.retention_days,
            })
            .collect(),
        release_repos: c
            .release_repos
            .values()
            .map(|r| ReleaseRepoView {
                name: r.name.as_str().to_string(),
                url: r.url.clone(),
                tuf_root_path: r.tuf_root.path.display().to_string(),
                tuf_root_sha256: r.tuf_root.sha256.clone(),
            })
            .collect(),
        recipe_registries: c
            .recipe_registries
            .values()
            .map(|r| RecipeRegistryView {
                name: r.name.as_str().to_string(),
                git_url: r.git_url.clone(),
                git_ref: r.git_ref.clone(),
                shape: r.shape.as_str().to_string(),
                publishes_to: r.publishes_to.as_str().to_string(),
                stage_max: r.stage_max.as_str().to_string(),
            })
            .collect(),
        image_registries: c
            .image_registries
            .values()
            .map(|r| ImageRegistryView {
                name: r.name.as_str().to_string(),
                git_url: r.git_url.clone(),
                git_ref: r.git_ref.clone(),
                shape: r.shape.as_str().to_string(),
                consumes: r.consumes.as_str().to_string(),
            })
            .collect(),
        signing: SigningView {
            farm_url: c.signing.farm_url.clone(),
        },
        source: CatalogSource {
            catalog_root: catalog_root.display().to_string(),
            owner_key_path: owner_key_path.display().to_string(),
            expected_schema: EXPECTED_SCHEMA,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn stub_catalog() -> catalog::Catalog {
        // Construct a Catalog by parsing a small synthetic input
        // through the real loader. The catalog crate forbids direct
        // construction; we route through a tempdir + load().
        // For unit-test scope this is overkill -- just test the
        // wire shape via project(...) on a hand-built struct.
        // Since the catalog::Catalog fields are pub, we can build
        // it field-by-field for this isolated projection test.
        catalog::Catalog {
            schema: 1,
            name: "test".into(),
            revision: 42,
            generated_at: "2026-05-18T00:00:00Z".into(),
            arches: vec![catalog::Arch::X86_64],
            owner_key: catalog::KeyFingerprint::parse(
                "ed25519:0000000000000000000000000000000000000000000000000000000000000000",
            )
            .unwrap(),
            stage_repos: BTreeMap::new(),
            release_repos: BTreeMap::new(),
            recipe_registries: BTreeMap::new(),
            image_registries: BTreeMap::new(),
            signing: catalog::SigningDecl {
                farm_url: "https://signing.invalid/api".into(),
            },
        }
    }

    #[test]
    fn project_carries_top_level_fields() {
        let c = stub_catalog();
        let v = project(&c, std::path::Path::new("/tmp/cat"), std::path::Path::new("/tmp/key"));
        assert_eq!(v.name, "test");
        assert_eq!(v.revision, 42);
        assert_eq!(v.schema, 1);
        assert_eq!(v.arches, vec!["x86_64".to_string()]);
        assert_eq!(v.signing.farm_url, "https://signing.invalid/api");
        assert_eq!(v.source.catalog_root, "/tmp/cat");
        assert_eq!(v.source.expected_schema, EXPECTED_SCHEMA);
    }

    #[test]
    fn project_empties_lists_when_catalog_declares_none() {
        let c = stub_catalog();
        let v = project(&c, std::path::Path::new("/tmp/cat"), std::path::Path::new("/tmp/key"));
        assert!(v.stage_repos.is_empty());
        assert!(v.release_repos.is_empty());
        assert!(v.recipe_registries.is_empty());
        assert!(v.image_registries.is_empty());
    }

    #[test]
    fn load_view_rejects_nonexistent_owner_key() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load_view(tmp.path(), std::path::Path::new("/nonexistent/owner.pub.hex"))
            .unwrap_err();
        assert!(err.contains("read owner key"), "got: {err}");
    }

    #[test]
    fn load_view_rejects_malformed_owner_key() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("bad.pub.hex");
        std::fs::write(&key_path, "not-hex\n").unwrap();
        let err = load_view(tmp.path(), &key_path).unwrap_err();
        assert!(err.contains("decode owner key"), "got: {err}");
    }
}
