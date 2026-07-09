#![forbid(unsafe_code)]

//! Rust library-crate build-system probe.
//!
//! Under the compiled-crate packaging model (docs/design/rust-packaging.md) a
//! crate package is one crate compiled to `.rlib`/`.rmeta` and *linked* by its
//! dependents -- not `cargo build`. This probe drives `rustc` directly against
//! the dependency crates already staged in the build sysroot, using the
//! `autobuilder-crate` single-crate planner to compute the token, the `rustc`
//! argv, and the `rustlib:` capabilities.
//!
//! Scope: **library** crates (the crate packages). It deliberately does NOT
//! apply to a tree that produces a binary -- the `cargo` probe owns those, and
//! the Rust *tool* (bin) case is WS3. A crate with both a lib and a bin is
//! left to the cargo probe.
//!
//! UNVALIDATED against a live build: `applies()` and the emitted plan shape are
//! unit-tested, but the actual `rustc` invocation (out-dir semantics, the
//! crate-root path beyond `src/lib.rs`, sysroot rust availability, `build.rs`
//! and proc-macro edges) needs a real sandbox build to confirm. See the crate
//! STATUS.

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_crate::{
    PlanOptions, insandbox_rustlib_lib_dir, parse_manifest, plan_single_crate, rustlib_lib_dir,
    scan_staged_deps, target_triple,
};
use pkg_build::{BuildPlan, Command, NetMode, Phase};

/// rustc-version ingredient for the metadata token. v0 placeholder: a rustc
/// upgrade (epoch) is handled by `[abi] force_rebuild_consumers` on the `rust`
/// recipe (see docs/design/abi-rebuild.md), so a stable value here is
/// consistent. Thread the real toolchain version when the pipeline wiring
/// lands, if hash-level epoch differentiation is wanted in addition.
const RUSTC_TOKEN_VERSION: &str = "";

#[derive(Debug, Clone, Copy)]
pub struct RustcrateProbe;

pub fn probe() -> RustcrateProbe {
    RustcrateProbe
}

fn has_package_block(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("[package]"))
}

fn has_lib_target(source_tree: &Path, text: &str) -> bool {
    source_tree.join("src/lib.rs").is_file()
        || text.lines().any(|l| l.trim_start().starts_with("[lib]"))
}

/// Mirrors the cargo probe's binary detection: a tree producing a binary is
/// the cargo probe's (or WS3's), not ours.
fn produces_binary(source_tree: &Path, text: &str) -> bool {
    if source_tree.join("src/main.rs").is_file() {
        return true;
    }
    if let Ok(mut entries) = fs::read_dir(source_tree.join("src/bin")) {
        if entries.any(|e| e.is_ok()) {
            return true;
        }
    }
    text.lines().any(|l| l.trim_start().starts_with("[[bin]]"))
}

/// A plan that fails loudly in the build phase -- used when `applies()` passed
/// but the manifest cannot be parsed or planned (rare: `applies` already
/// checked `[package]`), so the failure surfaces at build time with context.
fn failing_plan(source_tree: &Path, env: &BuildEnv, message: String) -> BuildPlan {
    BuildPlan {
        source_tree: source_tree.to_path_buf(),
        phases: vec![Phase::Build(
            Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("echo 'rustcrate probe: {message}' >&2; exit 1")),
        )],
        env: canonical_env(env),
        net: NetMode::None,
        sysroot: env.sysroot.clone(),
        work_dir: None,
    }
}

/// Single-quote a shell word (wrap in `'...'`, escaping embedded quotes) so a
/// `sh -c` script passes rustc args -- including `--cfg feature="std"` -- verbatim.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The plan env: SOURCE_DATE_EPOCH (a required reproducibility invariant the
/// runner enforces) plus any recipe `[env]` extras.
fn canonical_env(env: &BuildEnv) -> Vec<(String, String)> {
    let mut out = vec![(
        "SOURCE_DATE_EPOCH".to_string(),
        env.source_date_epoch.to_string(),
    )];
    out.extend(env.extra_env.iter().cloned());
    out
}

impl Probe for RustcrateProbe {
    fn name(&self) -> &str {
        "rustcrate"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let manifest = source_tree.join("Cargo.toml");
        let Ok(text) = fs::read_to_string(&manifest) else {
            return false;
        };
        has_package_block(&text)
            && has_lib_target(source_tree, &text)
            && !produces_binary(source_tree, &text)
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![PathPattern::new("/usr/lib/rustlib/**")]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        // `source_tree` is the in-sandbox path (/build), correct for baking
        // into the rustc command but not readable on the host at plan time.
        // Read Cargo.toml from the host source tree instead.
        let host_src = env.host_source_tree.as_deref().unwrap_or(source_tree);
        let manifest_path = host_src.join("Cargo.toml");
        let text = match fs::read_to_string(&manifest_path) {
            Ok(t) => t,
            Err(e) => return failing_plan(source_tree, env, format!("read Cargo.toml: {e}")),
        };
        let manifest = match parse_manifest(&text) {
            Ok(m) => m,
            Err(e) => return failing_plan(source_tree, env, format!("parse Cargo.toml: {e}")),
        };

        let triple = target_triple(&env.arch);
        // Available deps: scan the sysroot's rustlib dir on the host (plan
        // time); rustc reads them at the in-sandbox path.
        let available = match &env.sysroot {
            Some(root) => scan_staged_deps(&rustlib_lib_dir(root, &triple)),
            None => Default::default(),
        };
        let opts = PlanOptions {
            lib_dir: insandbox_rustlib_lib_dir(&triple),
            remap_prefix: "/build=.".to_string(),
        };
        // Features: v0 builds the default (empty) set; cargo-metadata feature
        // unification is a documented follow-on.
        let plan = match plan_single_crate(
            &manifest,
            &available,
            RUSTC_TOKEN_VERSION,
            None,
            &[],
            &opts,
        ) {
            Ok(p) => p,
            Err(e) => return failing_plan(source_tree, env, format!("plan crate: {e}")),
        };

        // Outputs land in staging under the rustlib tree so the `rustlib`
        // classify rule packages them. work_dir is None, so the in-sandbox
        // staging path equals the host path the pipeline handed us.
        let out_dir = env
            .staging
            .join("usr/lib/rustlib")
            .join(&triple)
            .join("lib")
            .display()
            .to_string();
        // v0 crate root: src/lib.rs (cargo's default lib target). A `[lib]
        // path = ` override is a follow-on.
        let crate_root = source_tree.join("src/lib.rs").display().to_string();

        let mkdir = Command::new("/usr/bin/mkdir").arg("-p").arg(out_dir.clone());
        let rustc = Command::new("/usr/bin/rustc")
            .args(plan.args)
            .arg("--out-dir")
            .arg(out_dir)
            .arg(crate_root);

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Configure(mkdir), Phase::Build(rustc)],
            env: canonical_env(env),
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }

    fn check_command(&self, source_tree: &Path, env: &BuildEnv) -> Option<Command> {
        // The check (post-gate, non-fatal): compile the crate's own test
        // harness with `rustc --test` -- same edition/deps/features as the
        // build -- then run it. There is no cargo here, so `cargo test` is not
        // an option; this is the rustc-driven equivalent.
        let host_src = env.host_source_tree.as_deref().unwrap_or(source_tree);
        let text = fs::read_to_string(host_src.join("Cargo.toml")).ok()?;
        let manifest = parse_manifest(&text).ok()?;
        let triple = target_triple(&env.arch);
        let available = match &env.sysroot {
            Some(root) => scan_staged_deps(&rustlib_lib_dir(root, &triple)),
            None => Default::default(),
        };
        let libdir = insandbox_rustlib_lib_dir(&triple);
        let opts = PlanOptions {
            lib_dir: libdir.clone(),
            remap_prefix: "/build=.".to_string(),
        };
        let plan =
            plan_single_crate(&manifest, &available, RUSTC_TOKEN_VERSION, None, &[], &opts).ok()?;

        let testbin = source_tree.join("rustcrate-check-testbin").display().to_string();
        let crate_root = source_tree.join("src/lib.rs").display().to_string();
        // rustc --test <args> -o <bin> <root>; then run <bin> (libstd.so lives
        // in the rustlib dir, so point the loader there).
        let mut compile: Vec<String> = vec!["/usr/bin/rustc".to_string()];
        compile.extend(plan.test_args);
        compile.push("-o".into());
        compile.push(testbin.clone());
        compile.push(crate_root);
        let compile_str = compile.iter().map(|a| shq(a)).collect::<Vec<_>>().join(" ");
        let script = format!(
            "{compile_str} && LD_LIBRARY_PATH={} {}",
            shq(&libdir),
            shq(&testbin)
        );
        Some(Command::new("/bin/sh").arg("-c").arg(script))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn write(p: &Path, s: &str) {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, s).unwrap();
    }

    /// A minimal library crate tree.
    fn lib_crate(deps: &str) -> TempDir {
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            &format!(
                "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}"
            ),
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        td
    }

    fn env_with_sysroot(sysroot: &Path, staging: &Path) -> BuildEnv {
        BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.to_path_buf(),
            sysroot: Some(sysroot.to_path_buf()),
            libdir: "lib64".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn applies_to_a_library_crate() {
        let td = lib_crate("");
        assert!(RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn does_not_apply_to_a_binary_crate() {
        let td = TempDir::new().unwrap();
        write(&td.path().join("Cargo.toml"), "[package]\nname=\"t\"\nversion=\"1\"\n");
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert!(!RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn does_not_apply_to_lib_plus_bin() {
        let td = lib_crate("");
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert!(!RustcrateProbe.applies(td.path()), "lib+bin is the cargo probe's");
    }

    #[test]
    fn does_not_apply_without_cargo_toml() {
        let td = TempDir::new().unwrap();
        assert!(!RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn build_plan_emits_mkdir_then_rustc_with_extern() {
        // Stage one dependency crate in the sysroot.
        let sysroot = TempDir::new().unwrap();
        let rustlib = sysroot.path().join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        fs::create_dir_all(&rustlib).unwrap();
        fs::write(rustlib.join("libserde-cafebabecafebabe.rlib"), b"").unwrap();

        let staging = TempDir::new().unwrap();
        let crate_td = lib_crate("serde = \"1\"\n");
        let env = env_with_sysroot(sysroot.path(), staging.path());

        let plan = RustcrateProbe.build_plan(crate_td.path(), &env);
        assert_eq!(plan.phases.len(), 2);
        // Configure = mkdir -p <staging>/.../rustlib/.../lib
        match &plan.phases[0] {
            Phase::Configure(c) => {
                assert!(c.program.ends_with("mkdir"));
                assert!(c.args.iter().any(|a| a.contains("rustlib/x86_64-unknown-linux-gnu/lib")));
            }
            other => panic!("expected Configure(mkdir), got {other:?}"),
        }
        // Build = rustc with --crate-name demo, -C metadata, and the extern
        // linking the staged serde by its token.
        match &plan.phases[1] {
            Phase::Build(c) => {
                assert!(c.program.ends_with("rustc"));
                let joined = c.args.join(" ");
                assert!(joined.contains("--crate-name demo"), "{joined}");
                assert!(joined.contains("metadata="), "{joined}");
                assert!(
                    c.args.iter().any(|a| a
                        == "serde=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-cafebabecafebabe.rlib"),
                    "{joined}"
                );
                assert!(c.args.last().unwrap().ends_with("src/lib.rs"));
            }
            other => panic!("expected Build(rustc), got {other:?}"),
        }
        assert_eq!(plan.net, NetMode::None);
        assert_eq!(plan.sysroot, Some(sysroot.path().to_path_buf()));
        // SOURCE_DATE_EPOCH is a required plan.env reproducibility invariant.
        assert!(plan.env.iter().any(|(k, _)| k == "SOURCE_DATE_EPOCH"), "{:?}", plan.env);
    }

    #[test]
    fn missing_nonoptional_dep_yields_a_failing_plan() {
        // No sysroot -> the required dep is unavailable -> a failing plan
        // (not a panic), so the build surfaces the error.
        let staging = TempDir::new().unwrap();
        let crate_td = lib_crate("serde = \"1\"\n");
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(crate_td.path(), &env);
        assert_eq!(plan.phases.len(), 1);
        match &plan.phases[0] {
            Phase::Build(c) => {
                assert!(c.program.ends_with("sh"));
                assert!(c.args.iter().any(|a| a.contains("exit 1")));
            }
            other => panic!("expected a failing Build, got {other:?}"),
        }
    }

    #[test]
    fn owned_files_claims_the_rustlib_tree() {
        assert_eq!(
            RustcrateProbe.owned_files(&PathBuf::from("/x")),
            vec![PathPattern::new("/usr/lib/rustlib/**")]
        );
    }
}
