//! End-to-end load tests: happy path, schema, owner-fingerprint
//! match, cross-reference and uniqueness validation. Signature and
//! trust-root paths live in their own test files.

mod common;

use catalog::{Error, RegistryName, RepoName};
use common::Fixture;

#[test]
fn happy_path_loads_fully_populated_catalog() {
    let fx = Fixture::build();
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1).expect("happy-path catalog should load");
    assert_eq!(cat.schema, 1);
    assert_eq!(cat.name, "ur-test");
    assert_eq!(cat.revision, 1);
    assert_eq!(cat.arches, vec![catalog::Arch::X86_64]);
    assert_eq!(cat.stage_repos.len(), 1);
    assert_eq!(cat.release_repos.len(), 1);
    assert_eq!(cat.recipe_registries.len(), 1);
    assert_eq!(cat.image_registries.len(), 1);
    assert_eq!(cat.signing.farm_url, "https://sign.example.com");

    let bootstrap = cat.stage_repos.get(&RepoName::new("bootstrap")).unwrap();
    assert_eq!(bootstrap.retention_runs, 10);
    assert_eq!(bootstrap.retention_days, 30);
    assert_eq!(bootstrap.tuf_root.path, std::path::PathBuf::from("trust/stage-bootstrap.root.json"));

    let recipes = cat
        .recipe_registries
        .get(&RegistryName::new("bootstrap-recipes"))
        .unwrap();
    assert_eq!(recipes.publishes_to, RepoName::new("bootstrap"));
    assert_eq!(recipes.stage_max, catalog::Stage::Stage2);
    assert_eq!(recipes.shape, catalog::RegistryShape::Local);

    let gnome = cat
        .image_registries
        .get(&RegistryName::new("gnome"))
        .unwrap();
    assert_eq!(gnome.consumes.as_str(), "release@2026-05-15");
}

#[test]
fn schema_mismatch_higher() {
    let fx = Fixture::build();
    let err = catalog::load(fx.root(), &fx.owner_pk, 2).expect_err("schema 2 != 1");
    assert!(matches!(err, Error::SchemaMismatch { expected: 2, found: 1 }), "{err:?}");
}

#[test]
fn schema_mismatch_lower() {
    let fx = Fixture::build();
    let err = catalog::load(fx.root(), &fx.owner_pk, 0).expect_err("schema 0 != 1");
    assert!(matches!(err, Error::SchemaMismatch { expected: 0, found: 1 }), "{err:?}");
}

#[test]
fn malformed_toml_returns_toml_error() {
    let mut fx = Fixture::build();
    fx.replace_catalog("not valid toml {{{".to_string());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("garbage toml");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn non_utf8_catalog_returns_toml_error() {
    let fx = Fixture::build();
    fx.replace_catalog_bytes(b"\xff\xfe[catalog]\n");
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("non-UTF-8 catalog");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
    assert!(err.to_string().contains("not valid UTF-8"), "{err}");
}

#[test]
fn missing_required_field_returns_toml_error() {
    let mut fx = Fixture::build();
    let stripped = fx.catalog_toml.replace("schema = 1\n", "");
    fx.replace_catalog(stripped);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("missing schema");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn owner_fingerprint_mismatch_when_declared_differs_from_supplied() {
    let mut fx = Fixture::build();
    let other_fp = "ed25519:0000000000000000000000000000000000000000000000000000000000000000";
    let original_fp_line = {
        let needle = "owner_key_fingerprint = \"ed25519:";
        let pos = fx.catalog_toml.find(needle).unwrap();
        let end = fx.catalog_toml[pos..].find('"').unwrap() + pos;
        let end2 = fx.catalog_toml[end + 1..].find('"').unwrap() + end + 1;
        fx.catalog_toml[pos..=end2].to_string()
    };
    let replaced = fx.catalog_toml.replace(
        &original_fp_line,
        &format!("owner_key_fingerprint = \"{other_fp}\""),
    );
    fx.replace_catalog(replaced);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("fingerprint should mismatch");
    assert!(
        matches!(err, Error::OwnerFingerprintMismatch { .. }),
        "{err:?}",
    );
}

#[test]
fn malformed_owner_fingerprint_returns_toml_error() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replacen(
        "owner_key_fingerprint = \"ed25519:",
        "owner_key_fingerprint = \"rsa:",
        1,
    );
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("bad fingerprint prefix");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn unknown_arch_returns_toml_error() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace("arches = [\"x86_64\"]", "arches = [\"riscv64\"]");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("unknown arch");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn unknown_stage_max_returns_toml_error() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replace("stage_max = \"stage2\"", "stage_max = \"stage9\"");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("unknown stage");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn unknown_registry_shape_returns_toml_error() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replacen("shape = \"local\"", "shape = \"hybrid\"", 1);
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("unknown shape");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}

#[test]
fn dangling_publishes_to_when_target_stage_repo_undeclared() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replace("publishes_to = \"bootstrap\"", "publishes_to = \"undeclared\"");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("dangling publishes_to");
    assert!(matches!(err, Error::DanglingPublishesTo { .. }), "{err:?}");
}

#[test]
fn dangling_consumes_when_repo_undeclared() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace(
        "consumes = \"release@2026-05-15\"",
        "consumes = \"phantom@2026-05-15\"",
    );
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("dangling consumes");
    assert!(matches!(err, Error::DanglingConsumes { .. }), "{err:?}");
}

#[test]
fn dangling_consumes_when_at_missing() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replace("consumes = \"release@2026-05-15\"", "consumes = \"release\"");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("missing @ in consumes");
    assert!(matches!(err, Error::DanglingConsumes { .. }), "{err:?}");
}

#[test]
fn dangling_consumes_when_repo_name_empty() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replace("consumes = \"release@2026-05-15\"", "consumes = \"@2026-05-15\"");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("bare @ in consumes");
    assert!(matches!(err, Error::DanglingConsumes { .. }), "{err:?}");
}

#[test]
fn invalid_consumes_snapshot_empty_id() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replace("consumes = \"release@2026-05-15\"", "consumes = \"release@\"");
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("empty snapshot id");
    assert!(matches!(err, Error::InvalidConsumesSnapshot { .. }), "{err:?}");
}

#[test]
fn invalid_consumes_snapshot_double_at() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace(
        "consumes = \"release@2026-05-15\"",
        "consumes = \"release@@2026-05-15\"",
    );
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("double @ in consumes");
    assert!(matches!(err, Error::InvalidConsumesSnapshot { .. }), "{err:?}");
}

#[test]
fn invalid_consumes_snapshot_garbage_chars() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace(
        "consumes = \"release@2026-05-15\"",
        "consumes = \"release@not a snapshot\"",
    );
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("garbage snapshot id");
    assert!(matches!(err, Error::InvalidConsumesSnapshot { .. }), "{err:?}");
}

#[test]
fn consumes_against_stage_repo_resolves() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace(
        "consumes = \"release@2026-05-15\"",
        "consumes = \"stage:bootstrap@01J6XYZ\"",
    );
    fx.replace_catalog(bad);
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1)
        .expect("stage:<name>@<id> against declared stage_repo should resolve");
    let gnome = cat
        .image_registries
        .get(&RegistryName::new("gnome"))
        .unwrap();
    assert_eq!(gnome.consumes.as_str(), "stage:bootstrap@01J6XYZ");
}

#[test]
fn duplicate_stage_repo_name_rejected() {
    let mut fx = Fixture::build();
    let extra = "\n[[stage_repo]]\n\
                 name = \"bootstrap\"\n\
                 tuf_root_path = \"trust/stage-bootstrap.root.json\"\n\
                 tuf_root_sha256 = \"".to_string()
        + &fx.trust_root_sha
        + "\"\n";
    let bad = fx.catalog_toml.clone() + &extra;
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("duplicate stage_repo");
    assert!(
        matches!(err, Error::DuplicateName { kind: "stage_repo", .. }),
        "{err:?}",
    );
}

#[test]
fn duplicate_release_repo_name_rejected() {
    let mut fx = Fixture::build();
    let extra = "\n[[release_repo]]\n\
                 name = \"release\"\n\
                 url = \"https://example.com/r\"\n\
                 tuf_root_path = \"trust/release.root.json\"\n\
                 tuf_root_sha256 = \"".to_string()
        + &fx.trust_root_sha
        + "\"\n";
    let bad = fx.catalog_toml.clone() + &extra;
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("duplicate release_repo");
    assert!(
        matches!(err, Error::DuplicateName { kind: "release_repo", .. }),
        "{err:?}",
    );
}

#[test]
fn duplicate_recipe_registry_name_rejected() {
    let mut fx = Fixture::build();
    let extra = "\n[[recipe_registry]]\n\
                 name = \"bootstrap-recipes\"\n\
                 git_url = \"https://example.com/r2.git\"\n\
                 ref = \"refs/heads/main\"\n\
                 shape = \"local\"\n\
                 publishes_to = \"bootstrap\"\n\
                 stage_max = \"native\"\n";
    let bad = fx.catalog_toml.clone() + extra;
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("duplicate recipe registry");
    // Duplicate publish target hits first (both registries publish
    // to bootstrap); either error is acceptable -- both are real.
    assert!(
        matches!(
            err,
            Error::DuplicateName { kind: "recipe_registry", .. }
                | Error::DuplicatePublishTarget { .. }
        ),
        "{err:?}",
    );
}

#[test]
fn duplicate_publish_target_when_two_registries_share_stage_repo() {
    let mut fx = Fixture::build();
    let extra = "\n[[recipe_registry]]\n\
                 name = \"second-recipes\"\n\
                 git_url = \"https://example.com/r2.git\"\n\
                 ref = \"refs/heads/main\"\n\
                 shape = \"federated\"\n\
                 publishes_to = \"bootstrap\"\n\
                 stage_max = \"native\"\n";
    let bad = fx.catalog_toml.clone() + extra;
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("duplicate publish target");
    assert!(matches!(err, Error::DuplicatePublishTarget { .. }), "{err:?}");
}

#[test]
fn duplicate_image_registry_name_rejected() {
    let mut fx = Fixture::build();
    let extra = "\n[[image_registry]]\n\
                 name = \"gnome\"\n\
                 git_url = \"https://example.com/g2.git\"\n\
                 ref = \"refs/heads/main\"\n\
                 shape = \"federated\"\n\
                 consumes = \"release@2026-06-01\"\n";
    let bad = fx.catalog_toml.clone() + extra;
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("duplicate image registry");
    assert!(
        matches!(err, Error::DuplicateName { kind: "image_registry", .. }),
        "{err:?}",
    );
}

#[test]
fn retention_overrides_persist() {
    let mut fx = Fixture::build();
    let anchor =
        "tuf_root_path = \"trust/stage-bootstrap.root.json\"\ntuf_root_sha256 = \"";
    let replacement = "tuf_root_path = \"trust/stage-bootstrap.root.json\"\n\
                       retention_runs = 99\n\
                       retention_days = 7\n\
                       tuf_root_sha256 = \"";
    let bad = fx.catalog_toml.replacen(anchor, replacement, 1);
    fx.replace_catalog(bad);
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1).expect("retention overrides");
    let bootstrap = cat.stage_repos.get(&RepoName::new("bootstrap")).unwrap();
    assert_eq!(bootstrap.retention_runs, 99);
    assert_eq!(bootstrap.retention_days, 7);
}

#[test]
fn empty_arches_loads() {
    let mut fx = Fixture::build();
    let bad = fx.catalog_toml.replace("arches = [\"x86_64\"]", "arches = []");
    fx.replace_catalog(bad);
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1).expect("empty arches is parsable");
    assert!(cat.arches.is_empty());
}

#[test]
fn omit_optional_sections_loads() {
    let mut fx = Fixture::build();
    // Strip the image_registry block; recipe_registry still references
    // bootstrap stage repo so cross-refs remain valid.
    let pos = fx.catalog_toml.find("[[image_registry]]").unwrap();
    let mut stripped = fx.catalog_toml[..pos].to_string();
    let signing_pos = fx.catalog_toml.find("[signing]").unwrap();
    stripped.push_str(&fx.catalog_toml[signing_pos..]);
    fx.replace_catalog(stripped);
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1)
        .expect("optional image_registry omitted");
    assert!(cat.image_registries.is_empty());
}

fn with_recipe_registry_line(fx: &mut Fixture, line: &str) {
    let patched = fx.catalog_toml.replace(
        "stage_max = \"stage2\"\n",
        &format!("stage_max = \"stage2\"\n{line}\n"),
    );
    assert_ne!(patched, fx.catalog_toml);
    fx.replace_catalog(patched);
}

#[test]
fn recipe_registry_nonempty_consumes_is_refused() {
    let mut fx = Fixture::build();
    with_recipe_registry_line(&mut fx, "consumes = [\"bootstrap\"]");
    let err = catalog::load(fx.root(), &fx.owner_pk, 1)
        .expect_err("an unimplemented shadow stack must not be dropped silently");
    assert!(matches!(&err, Error::Toml(m) if m.message().contains("consumes")), "{err:?}");
}

#[test]
fn recipe_registry_empty_consumes_loads() {
    let mut fx = Fixture::build();
    with_recipe_registry_line(&mut fx, "consumes = []");
    catalog::load(fx.root(), &fx.owner_pk, 1).expect("consumes = [] is the root-registry default");
}

#[test]
fn unknown_field_is_refused() {
    let mut fx = Fixture::build();
    with_recipe_registry_line(&mut fx, "publish_to = \"bootstrap\"");
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("typo'd key");
    assert!(matches!(&err, Error::Toml(m) if m.message().contains("publish_to")), "{err:?}");
}

#[test]
fn unknown_section_is_refused() {
    let mut fx = Fixture::build();
    let patched = format!("{}\n[mirrors]\nurl = \"x\"\n", fx.catalog_toml);
    fx.replace_catalog(patched);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("unknown section");
    assert!(matches!(err, Error::Toml(_)), "{err:?}");
}
