//! Fixtures shared by the integration tests: a recipe registry writer,
//! the registry / stage-repo / Config literals every test file needs.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use dispatcher::{BuildMode, Config, RegistryConfig, StageRepoConfig, WorkerMode};

pub const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// m4 alone.
pub const M4: &[(&str, &str, &[&str])] = &[("m4", "1.4.21", &[])];

/// m4, and make which needs m4.
pub const M4_MAKE: &[(&str, &str, &[&str])] = &[("m4", "1.4.21", &[]), ("make", "4.4.1", &["m4"])];

pub fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

/// A registry named "test" holding one recipe per `(name, version,
/// build_deps.needed)`, each fetching a tarball from example.invalid.
pub fn write_registry(root: &Path, recipes: &[(&str, &str, &[&str])]) {
    let mut manifest = String::from("[registry]\nname = \"test\"\n");
    for (name, _, _) in recipes {
        manifest.push_str(&format!("\n[[recipe]]\npath = \"recipes/{name}\"\n"));
    }
    write(&root.join("registry.toml"), &manifest);
    for (name, version, deps) in recipes {
        let needed = deps.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
        write(
            &root.join("recipes").join(name).join("recipe.toml"),
            &format!(
                r#"[recipe]
name = "{name}"
version = "{version}"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://example.invalid/{name}.tar.gz"
sha256 = "{SHA}"
unpack_to = "."

[build_deps]
needed = [{needed}]
"#
            ),
        );
    }
}

pub fn registry(name: &str, local_path: PathBuf) -> RegistryConfig {
    RegistryConfig {
        name: name.into(),
        git_url: format!("https://example.invalid/{name}"),
        local_path,
        default_mode: BuildMode::Release,
        closure: None,
    }
}

pub fn stage_repo(name: &str, root: PathBuf) -> StageRepoConfig {
    StageRepoConfig {
        name: name.into(),
        trust_root_path: root.join("metadata/1.root.json"),
        root,
        ..Default::default()
    }
}

/// A stage repo realizing `realizes`; `primary` marks it the registry's
/// primary target (what a dispatch with no named repo resolves to).
pub fn realizing(name: &str, root: PathBuf, realizes: &str, primary: bool) -> StageRepoConfig {
    StageRepoConfig {
        realizes: Some(realizes.into()),
        primary,
        ..stage_repo(name, root)
    }
}

/// A Noop-worker config with one "test" registry and one "test" stage
/// repo, both pointing nowhere.
pub fn sample_config(state_dir: PathBuf, socket_path: PathBuf) -> Config {
    Config {
        socket_path,
        cache_dir: state_dir.join("cache"),
        state_dir,
        max_parallel_builds: 2,
        compose: Default::default(),
        worker_mode: WorkerMode::Noop,
        auth_verify_key_hex: "ab".repeat(32),
        worker_run_pipeline: false,
        registries: vec![registry("test", PathBuf::from("/nonexistent"))],
        stage_repos: vec![stage_repo("test", PathBuf::from("/nonexistent/stage"))],
        scratch_buildroot_repo: "stage0".into(),
        attestation_key_seed_hex: None,
        scratch_repo_root: None,
        license_reference_dir: None,
        seccomp_deny_action: pkg_build::SeccompDenyAction::Fatal,
        gc: Default::default(),
        interrupt_retry_cap: 3,
        trust: Default::default(),
        alerts: Default::default(),
        repro_tests: Default::default(),
        package_tests: Default::default(),
        retention: Default::default(),
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    }
}

// -- Publish fixtures ----------------------------------------------

pub fn sample_payload() -> Vec<u8> {
    b"PAYLOAD-BYTES-v1".to_vec()
}

/// A stable on-disk file holding `sample_payload()`, written once.
/// `PublishItem` now references its payload by path.
pub fn sample_payload_file() -> PathBuf {
    use std::sync::OnceLock;
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let p = std::env::temp_dir()
            .join(format!("ur-pubfs-sample-{}.pkg-data", std::process::id()));
        fs::write(&p, sample_payload()).unwrap();
        p
    })
    .clone()
}

/// SHA-256 of `sample_payload()` precomputed below; tests reuse so
/// the fixture sha is stable across runs.
pub const SAMPLE_PAYLOAD_SHA: &str = "a4504217b439e8e7ffa02674edec3d4ecc779290689dbdf2ca92afb6b5c4b01a";

pub fn sample_artifact(name: &str, subpkg: &str, ver: &str, rel: u64) -> dispatcher::ArtifactRef {
    dispatcher::ArtifactRef {
        name: name.into(),
        subpkg: subpkg.into(),
        version: ver.into(),
        release: rel,
        arch: "x86_64".into(),
        sha256: SAMPLE_PAYLOAD_SHA.into(),
    }
}

/// Canonical manifest bytes for the coordinates; `tag` names its one file,
/// so two tags at one path are two different manifests.
pub fn manifest(name: &str, subpkg: &str, ver: &str, rel: u64, tag: &[u8]) -> Vec<u8> {
    use pkg_format::{FileEntry, Manifest, PackageHeader, PayloadRef, RegularFile};
    let m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: ver.into(),
            release: rel.try_into().unwrap(),
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: SAMPLE_PAYLOAD_SHA.into(),
            size: sample_payload().len() as u64,
        },
        deps: Default::default(),
        multi_installable: pkg_format::MultiInstallable { enabled: false },
        drops: Default::default(),
        license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/{}", String::from_utf8_lossy(tag)),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: pkg_format::Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    pkg_format::canonical_bytes(&m)
}

pub fn item(name: &str, subpkg: &str, ver: &str, rel: u64, tag: &[u8]) -> dispatcher::PublishItem {
    dispatcher::PublishItem {
        manifest_bytes: manifest(name, subpkg, ver, rel, tag),
        payload_path: sample_payload_file(),
        artifact: sample_artifact(name, subpkg, ver, rel),
    }
}

pub fn make_signer(seed: u8) -> pkg_tuf::Signer {
    let priv_bytes = [seed; 32];
    let privkey = pkg_sign::PrivateKey::from_bytes(priv_bytes);
    pkg_tuf::Signer::new(privkey).expect("signer")
}
