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
        converge: Default::default(),
        federation: Default::default(),
        trust_key_dir: None,
    }
}
