#![forbid(unsafe_code)]

//! Rust crate build-system probe: drives `rustc` directly to build library
//! rlibs, bins (Model R, via `preferred = rustcrate` or `[rust] crate_type`)
//! and cdylibs. See docs/design/rust-packaging.md.

use std::fs;
use std::path::Path;

use autobuilder_core::{
    BuildEnv, Probe, ProbePolicy, RustCrateType, cargo_package_manifest, intree_content_digest, read_manifest,
};
use autobuilder_crate::{
    CargoManifest, PlanOptions, StagedDeps, find_workspace_package, insandbox_rustlib_lib_dir,
    parse_manifest_in_workspace, plan_bin_crate_with_externs, plan_single_crate_with_externs,
    rustlib_lib_dir, scan_staged_deps, target_triple,
};
use pkg_build::{BuildPlan, Command, NetMode, Phase};

#[derive(Debug, Clone, Copy)]
pub struct RustcrateProbe;

pub fn probe() -> RustcrateProbe {
    RustcrateProbe
}

fn has_lib_target(source_tree: &Path, text: &str) -> bool {
    source_tree.join("src/lib.rs").is_file()
        || text.lines().any(|l| l.trim_start().starts_with("[lib]"))
}

/// The bin target's crate-root path relative to the crate dir, detected on the
/// host tree, for a declared `[[bin]]` without a path (discovered bins carry
/// theirs). The per-name file wins over `src/main.rs`, or several bin targets
/// would all compile that one root; anything else lands on `src/main.rs` so a
/// missing target fails loudly in rustc.
fn bin_crate_root_rel(host_src: &Path, bin_name: &str) -> String {
    for named in [format!("src/bin/{bin_name}.rs"), format!("src/bin/{bin_name}/main.rs")] {
        if host_src.join(&named).is_file() {
            return named;
        }
    }
    "src/main.rs".to_string()
}

/// Cargo's auto-discovered bin roots: `src/bin/*.rs` and `src/bin/*/main.rs`.
fn src_bin_roots(source_tree: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(source_tree.join("src/bin")) else {
        return Vec::new();
    };
    let mut roots: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if path.is_file() && path.extension().is_some_and(|x| x == "rs") {
                Some(format!("src/bin/{name}"))
            } else if path.join("main.rs").is_file() {
                Some(format!("src/bin/{name}/main.rs"))
            } else {
                None
            }
        })
        .collect();
    roots.sort();
    roots
}

/// Mirrors the cargo probe's binary detection.
fn produces_binary(source_tree: &Path, text: &str) -> bool {
    if source_tree.join("src/main.rs").is_file() {
        return true;
    }
    if !src_bin_roots(source_tree).is_empty() {
        return true;
    }
    text.lines().any(|l| l.trim_start().starts_with("[[bin]]"))
}

/// Whether the tree builds as a bin: a recipe's `[rust] crate_type` wins over
/// auto-detection, so a lib+bin package (zopfli) can publish its lib half.
fn is_bin(env: &BuildEnv, host_src: &Path, text: &str) -> bool {
    match env.rust_crate_type {
        Some(RustCrateType::Bin) => true,
        Some(RustCrateType::Lib) | Some(RustCrateType::Cdylib) => false,
        None => produces_binary(host_src, text),
    }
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
                .arg(format!("echo {} >&2; exit 1", shq(&format!("rustcrate probe: {message}")))),
        )],
        env: canonical_env(env),
        net: NetMode::None,
        sysroot: env.sysroot.clone(),
        work_dir: None,
    }
}

/// Append the policy's Rust link-flag prepend to a rustc arg vector.
///
/// This probe drives `rustc` directly, and rustc -- unlike cargo -- never
/// reads `RUSTFLAGS`, so the tokens the cargo probe gets through that variable
/// have to be spelled onto the command line here. Applied only to plans that
/// actually link (a bin, a cdylib): `-C link-arg` is silently ignored on an
/// rlib compile, and adding it there would churn every rustlib package's
/// recorded build command for nothing.
///
/// The list lives in `[env.repro] rustflags_prepend`, so the build-id contract
/// has one home for both routes.
fn push_rust_link_flags(args: &mut Vec<String>) {
    args.extend(ProbePolicy::active().rustflags_prepend().iter().cloned());
}

/// Rewrite every `<flag> <from>` occurrence in a rustc arg vector to
/// `<flag> <to>`, accepting both the separate-token (`--emit x`) and equals
/// (`--emit=x`) spellings. Returns how many were rewritten.
fn rewrite_flag_value(args: &mut [String], flag: &str, from: &str, to: &str) -> usize {
    let eq_prefix = format!("{flag}=");
    let mut n = 0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if args.get(i + 1).is_some_and(|v| v == from) {
                args[i + 1] = to.to_string();
                n += 1;
            }
            i += 2;
            continue;
        }
        if args[i].strip_prefix(&eq_prefix) == Some(from) {
            args[i] = format!("{flag}={to}");
            n += 1;
        }
        i += 1;
    }
    n
}

/// Retarget an rlib rustc arg vector to a C shared object: `--crate-type lib`
/// -> `cdylib`, and `--emit metadata,link` -> `link` (a cdylib ships no rmeta).
/// Errs unless each rewrite matched exactly once. Failing closed matters: the
/// caller names the output `<name>.so.<version>` regardless, so a rewrite that
/// quietly matched nothing (a proc-macro crate, or an upstream arg-shape
/// change) would emit an rlib under a `.so` name and ship it as a library.
fn retarget_to_cdylib(args: &mut [String]) -> Result<(), String> {
    for (flag, from, to) in [
        ("--crate-type", "lib", "cdylib"),
        ("--emit", "metadata,link", "link"),
    ] {
        let n = rewrite_flag_value(args, flag, from, to);
        if n != 1 {
            return Err(format!(
                "cdylib retarget: expected exactly one `{flag} {from}` in the rustc args, found {n}"
            ));
        }
    }
    Ok(())
}

/// Single-quote a shell word (wrap in `'...'`, escaping embedded quotes) so a
/// `sh -c` script passes rustc args -- including `--cfg feature="std"` -- verbatim.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The build-script path relative to the crate root, or `None` if the crate has
/// none: an explicit `[package].build`, else the default `build.rs` when it
/// exists on disk (checked against the host source tree at plan time).
fn build_script_rel(
    manifest: &CargoManifest,
    host_src: &Path,
) -> Option<String> {
    if let Some(p) = &manifest.build_script {
        return Some(p.clone());
    }
    if host_src.join("build.rs").is_file() {
        return Some("build.rs".to_string());
    }
    None
}

/// The crate's source identity for `compute_token`. Without it the token
/// ignores source content, so a crate rebuilt at a static version reuses its
/// `.rlib` filename with a new rustc SVH and every built consumer wedges on
/// `E0463`. The member dir, not the recipe's `[[source]] sha256` -- the
/// self-hosted crates share one workspace tarball. `edition` rides along: it
/// changes how the same bytes compile and is inherited from outside the dir.
fn source_identity(host_src: &Path, manifest: &CargoManifest) -> Result<String, String> {
    let tree = intree_content_digest(host_src).map_err(|e| e.to_string())?;
    Ok(format!(
        "{tree}+edition={}",
        manifest.edition.as_deref().unwrap_or("")
    ))
}

/// The cargo environment a build script reads. v0 targets x86_64-linux-gnu
/// (aarch64 deferred); `arch` comes from the build env, the rest of the target
/// triple's facets are the linux-gnu constants. `RUSTC` is required -- some
/// scripts (libc) run `$RUSTC --version` and panic without it.
fn cargo_build_env(
    manifest: &CargoManifest,
    arch: &str,
    triple: &str,
    manifest_dir: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = [
        ("RUSTC", "/usr/bin/rustc".into()),
        ("RUSTDOC", "/usr/bin/rustdoc".into()),
        ("TARGET", triple.to_string()),
        ("HOST", triple.to_string()),
        ("CARGO_CFG_TARGET_ARCH", arch.to_string()),
        ("CARGO_CFG_TARGET_OS", "linux".into()),
        ("CARGO_CFG_TARGET_ENV", "gnu".into()),
        ("CARGO_CFG_TARGET_FAMILY", "unix".into()),
        ("CARGO_CFG_UNIX", String::new()),
        ("CARGO_CFG_TARGET_POINTER_WIDTH", "64".into()),
        ("CARGO_CFG_TARGET_ENDIAN", "little".into()),
        ("CARGO_CFG_TARGET_VENDOR", "unknown".into()),
        ("CARGO_MANIFEST_DIR", manifest_dir.to_string()),
        ("CARGO_PKG_NAME", manifest.name.clone()),
        ("CARGO_PKG_VERSION", manifest.version.clone()),
        ("OPT_LEVEL", "3".into()),
        ("PROFILE", "release".into()),
        ("DEBUG", "false".into()),
        ("NUM_JOBS", "1".into()),
        // The buildroot is the sysroot; a PKG_CONFIG_SYSROOT_DIR would double-prefix.
        (
            "PKG_CONFIG_PATH",
            "/usr/lib/pkgconfig:/usr/share/pkgconfig".into(),
        ),
        ("PKG_CONFIG_ALLOW_SYSTEM_LIBS", "1".into()),
        ("PKG_CONFIG_ALLOW_SYSTEM_CFLAGS", "1".into()),
        // Always link the distro library, never system-deps' vendored build.
        ("SYSTEM_DEPS_BUILD_INTERNAL", "never".into()),
    ]
    .into_iter()
    .map(|(k, val)| (k.to_string(), val))
    .collect();
    // Cargo always sets PRE, empty when absent; ring's build.rs unwraps it.
    let version = manifest
        .version
        .split_once('+')
        .map_or(manifest.version.as_str(), |(v, _)| v);
    let (core, pre) = version.split_once('-').unwrap_or((version, ""));
    let mut parts = core.split('.');
    for key in [
        "CARGO_PKG_VERSION_MAJOR",
        "CARGO_PKG_VERSION_MINOR",
        "CARGO_PKG_VERSION_PATCH",
    ] {
        out.push((key.to_string(), parts.next().unwrap_or("0").to_string()));
    }
    out.push(("CARGO_PKG_VERSION_PRE".to_string(), pre.to_string()));
    // Cargo leaves it unset, not empty, without `[package].links`.
    if let Some(links) = &manifest.links {
        out.push(("CARGO_MANIFEST_LINKS".to_string(), links.clone()));
    }
    out
}

/// Enabled cargo feature names, recovered from a compile plan's
/// `--cfg feature="NAME"` pairs. Cargo hands a crate's features to its build
/// script two ways -- `--cfg feature="NAME"` on the script's OWN compile (for
/// `cfg!(feature = ...)`) and `CARGO_FEATURE_<NAME>` in the run env (for
/// `env::var`) -- and a feature-selecting build.rs takes a wrong branch if
/// either is absent (libsqlite3-sys picks its bindgen file this way, falling
/// back to stale pre-generated bindings when the features are not visible).
fn features_from_args(base_args: &[String]) -> Vec<String> {
    let mut feats = Vec::new();
    let mut it = base_args.iter();
    while let Some(a) = it.next() {
        if a == "--cfg" {
            if let Some(name) = it
                .next()
                .and_then(|v| v.strip_prefix("feature=\""))
                .and_then(|r| r.strip_suffix('"'))
            {
                feats.push(name.to_string());
            }
        }
    }
    feats
}

/// A feature name as cargo's `CARGO_FEATURE_<NAME>` env var: upper-cased with
/// every non-alphanumeric byte mapped to `_` (so `pkg-config` ->
/// `CARGO_FEATURE_PKG_CONFIG`).
fn cargo_feature_var(name: &str) -> String {
    let norm: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("CARGO_FEATURE_{norm}")
}

/// What a compile links, which decides the build-script link-arg directives
/// that reach it -- cargo's mapping. An rlib does not link, so it takes none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Linked {
    Rlib,
    Bin,
    Cdylib,
    TestHarness,
}

fn link_arg_directives(linked: Linked) -> Option<&'static str> {
    match linked {
        Linked::Rlib => None,
        Linked::Bin => Some("rustc-link-arg(-bins)?"),
        Linked::Cdylib => Some("(rustc-link-arg|rustc-cdylib-link-arg)"),
        Linked::TestHarness => Some("rustc-link-arg"),
    }
}

fn link_arg_awk(directives: &str) -> String {
    format!(
        "awk '{{ v=$0; if (sub(/^cargo::?{directives}=/,\"\",v)) {{ print \"-C\"; print \"link-arg=\" v }} }}' \"$BS/stdout\" >> \"$BS/cfg.args\"\n"
    )
}

/// `rustc-link-arg-bin=<name>=<flag>` for one bin, into its own argfile.
fn single_bin_link_arg_awk(name: &str, argfile: &str) -> String {
    format!(
        "awk -v n={} '{{ v=$0; if (sub(/^cargo::?rustc-link-arg-bin=/,\"\",v) && index(v, n \"=\") == 1) {{ print \"-C\"; print \"link-arg=\" substr(v, length(n) + 2) }} }}' \"$BS/stdout\" > {argfile}\n",
        shq(name)
    )
}

/// The build.rs prologue: compile the build script, run it (cargo env, cwd =
/// manifest dir) capturing its `cargo:` directives, turn `rustc-cfg` and the
/// native `rustc-link-search`/`-link-lib` into the `$BS/cfg.args` argfile and
/// `rustc-env` into exports -- leaving both ready for a following rustc compile.
/// The link-arg directives `linked` takes land in the same argfile. Shared by the lib build ([`buildrs_script`]) and the post-build check, so a
/// `-sys`/vendored crate's test harness links the C library its build.rs names
/// just like the lib build does. rustc-check-cfg is ignored -- `--cap-lints=
/// allow` silences unexpected-cfg. v0: `base_args` supplies the feature set the
/// script is compiled with; `build_script_args` its [build-dependencies].
#[allow(clippy::too_many_arguments)]
fn buildrs_prologue(
    base_args: &[String],
    build_script_args: &[String],
    manifest: &CargoManifest,
    arch: &str,
    triple: &str,
    bs_path: &str,
    manifest_dir: &str,
    linked: Linked,
) -> String {
    let edition = manifest.edition.as_deref().unwrap_or("2015");
    let mut s = String::new();
    s.push_str("set -eux\n");
    // A `[build] subdir` build gets landlock RW only on /build/<subdir> and staging.
    s.push_str(&format!(
        "BS={}\n",
        shq(&format!("{manifest_dir}/rustcrate-buildrs"))
    ));
    s.push_str("mkdir -p \"$BS/out\"\n");
    let bs_deps = build_script_args
        .iter()
        .map(|a| shq(a))
        .collect::<Vec<_>>()
        .join(" ");
    // Cargo compiles the build script with the crate's features.
    let feats = features_from_args(base_args);
    let feat_cfgs = feats
        .iter()
        .map(|f| format!("--cfg {}", shq(&format!("feature=\"{f}\""))))
        .collect::<Vec<_>>()
        .join(" ");
    s.push_str(&format!(
        "/usr/bin/rustc --edition {} --crate-name build_script_build {} {} -o \"$BS/script\" {}\n",
        shq(edition),
        bs_deps,
        feat_cfgs,
        shq(bs_path),
    ));
    for (k, val) in cargo_build_env(manifest, arch, triple, manifest_dir) {
        s.push_str(&format!("export {}={}\n", k, shq(&val)));
    }
    s.push_str("export OUT_DIR=\"$BS/out\"\n");
    for f in &feats {
        s.push_str(&format!("export {}=1\n", cargo_feature_var(f)));
    }
    s.push_str(&format!("cd {}\n", shq(manifest_dir)));
    s.push_str("\"$BS/script\" > \"$BS/stdout\"\n");
    s.push_str("echo '--- build.rs output (cargo directives) ---' >&2\n");
    s.push_str("cat \"$BS/stdout\" >&2\n");
    s.push_str(": > \"$BS/cfg.args\"\n");
    s.push_str("awk '/^cargo::?rustc-cfg=/ { v=$0; sub(/^cargo::?rustc-cfg=/,\"\",v); print \"--cfg\"; print v }' \"$BS/stdout\" >> \"$BS/cfg.args\"\n");
    s.push_str("echo '--- build.rs applied rustc-cfg ---' >&2\n");
    s.push_str("cat \"$BS/cfg.args\" >&2\n");
    // rustc bundles a static lib into the rlib and records a dynamic one for the final link.
    s.push_str("awk '/^cargo::?rustc-link-search=/ { v=$0; sub(/^cargo::?rustc-link-search=/,\"\",v); print \"-L\"; print v }' \"$BS/stdout\" >> \"$BS/cfg.args\"\n");
    s.push_str("awk '/^cargo::?rustc-link-lib=/ { v=$0; sub(/^cargo::?rustc-link-lib=/,\"\",v); print \"-l\"; print v }' \"$BS/stdout\" >> \"$BS/cfg.args\"\n");
    if let Some(directives) = link_arg_directives(linked) {
        s.push_str(&link_arg_awk(directives));
    }
    s.push_str("awk '/^cargo::?rustc-env=/ { v=$0; sub(/^cargo::?rustc-env=/,\"\",v); print v }' \"$BS/stdout\" > \"$BS/env.list\"\n");
    s.push_str("while IFS= read -r kv; do export \"$kv\"; done < \"$BS/env.list\"\n");
    s
}

/// The full `sh -c` orchestration for a build with a build script: the
/// [`buildrs_prologue`] (compile + run build.rs, capture cfg/link/env) then one
/// crate compile per output with the base args plus the captured `@cfg.args`.
/// `out_flag` is the output spec's flag, which is what differs between the two
/// consumers: `--out-dir <rustlib dir>` for a library, `-o
/// <staging>/usr/bin/<name>` for a binary. `outs` pairs each output value with
/// the crate root that produces it -- one entry for a library, one per
/// `[[bin]]` target for a binary, with the bin name that selects its
/// `rustc-link-arg-bin=` flags. The build script runs ONCE and its captured
/// cfg/link/env apply to every compile, exactly as cargo does it.
#[allow(clippy::too_many_arguments)]
fn buildrs_script(
    base_args: &[String],
    build_script_args: &[String],
    manifest: &CargoManifest,
    arch: &str,
    triple: &str,
    bs_path: &str,
    out_flag: &str,
    outs: &[(String, String, Option<String>)],
    manifest_dir: &str,
    linked: Linked,
) -> String {
    let mut s = buildrs_prologue(
        base_args,
        build_script_args,
        manifest,
        arch,
        triple,
        bs_path,
        manifest_dir,
        linked,
    );
    // Compile the crate with the base args + the captured cfgs/link flags.
    let base = base_args
        .iter()
        .map(|a| shq(a))
        .collect::<Vec<_>>()
        .join(" ");
    for (i, (out_value, crate_root, bin)) in outs.iter().enumerate() {
        let bin_args = match bin {
            Some(name) => {
                let argfile = format!("\"$BS/bin{i}.args\"");
                s.push_str(&single_bin_link_arg_awk(name, &argfile));
                format!(" @{argfile}")
            }
            None => String::new(),
        };
        s.push_str(&format!(
            "/usr/bin/rustc {} @\"$BS/cfg.args\"{} {} {} {}\n",
            base,
            bin_args,
            out_flag,
            shq(out_value),
            shq(crate_root),
        ));
    }
    s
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

impl RustcrateProbe {
    /// Build plan for a binary crate: compile `--crate-type bin` linking the
    /// staged dependency crates, output the executable to `/usr/bin/<name>`.
    /// A `build.rs` is driven exactly as the library path drives it -- same
    /// prologue, same captured cfg/link/env -- differing only in the output
    /// spec (`-o <binpath>` rather than `--out-dir`). pkg-cli is the first bin
    /// consumer with one: it bakes the release version into `pkg --version`.
    #[allow(clippy::too_many_arguments)]
    fn bin_build_plan(
        &self,
        source_tree: &Path,
        env: &BuildEnv,
        manifest: &CargoManifest,
        available: &StagedDeps,
        triple: &str,
        opts: &PlanOptions,
        host_src: &Path,
    ) -> BuildPlan {
        let mut plan = match plan_bin_crate_with_externs(
            manifest,
            available,
            &env.rust_features,
            !env.rust_no_default_features,
            opts,
            &env.rust_dep_externs,
        ) {
            Ok(p) => p,
            Err(e) => return failing_plan(source_tree, env, format!("plan bin crate: {e}")),
        };
        // A bin links, so it gets the build-id the debug tree is keyed on.
        push_rust_link_flags(&mut plan.args);
        let bindir = env.staging.join("usr/bin");
        let mkdir = Command::new("/usr/bin/mkdir")
            .arg("-p")
            .arg(bindir.display().to_string());
        // One (output, crate root) pair per bin target, declared or discovered.
        // Detected on the host tree, baked as the in-sandbox path.
        let outs: Vec<(String, String, Option<String>)> = plan
            .bins
            .iter()
            .map(|b| {
                let binpath = bindir.join(&b.name).display().to_string();
                let rel = b
                    .path
                    .clone()
                    .unwrap_or_else(|| bin_crate_root_rel(host_src, &b.name));
                (
                    binpath,
                    source_tree.join(&rel).display().to_string(),
                    Some(b.name.clone()),
                )
            })
            .collect();
        // The in-sandbox crate dir: build.rs cwd + CARGO_MANIFEST_DIR + the
        // build-script scratch root. Under `[build] subdir` this is
        // /build/<subdir>, not the /build mount root.
        let manifest_dir = source_tree.display().to_string();
        // A build script must be compiled and run before the crate compile so
        // its rustc-cfg/link/env directives reach rustc. Static phases cannot
        // pipe between commands, so that becomes one sh orchestration -- the
        // same one the library path uses, and the one place every bin target
        // shares a single build.rs run.
        //
        // Without a build script each bin is its own static phase: the plain
        // rustc Command keeps the single-bin invocation byte-identical to what
        // it was before multi-bin support, and the phase log names each
        // executable as it is compiled.
        let builds: Vec<Phase> = match build_script_rel(manifest, host_src) {
            Some(bs_rel) => {
                let bs_path = source_tree.join(&bs_rel).display().to_string();
                let script = buildrs_script(
                    &plan.args,
                    &plan.build_script_args,
                    manifest,
                    &env.arch,
                    triple,
                    &bs_path,
                    "-o",
                    &outs,
                    &manifest_dir,
                    Linked::Bin,
                );
                vec![Phase::Build(Command::new("/bin/sh").arg("-c").arg(script))]
            }
            None => outs
                .iter()
                .map(|(binpath, crate_root, _)| {
                    Phase::Build(
                        Command::new("/usr/bin/rustc")
                            .args(plan.args.clone())
                            .arg("-o")
                            .arg(binpath)
                            .arg(crate_root),
                    )
                })
                .collect(),
        };
        // CARGO_PKG_*/CARGO_CFG_*/etc. ride in the plan-level env for the same
        // reason the library path puts them there: the build script's OWN
        // compile reads env!() at compile time, which a later export inside the
        // orchestration cannot retroactively supply.
        let mut plan_env = canonical_env(env);
        plan_env.extend(cargo_build_env(manifest, &env.arch, triple, &manifest_dir));
        let mut phases = vec![Phase::Configure(mkdir)];
        phases.extend(builds);
        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases,
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            work_dir: None,
        }
    }
}

impl Probe for RustcrateProbe {
    fn name(&self) -> &str {
        "rustcrate"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let Some(text) = read_manifest(source_tree, "Cargo.toml") else {
            return false;
        };
        // Any cargo crate: a pure library (rustcrate is the sole applicant, so
        // it wins) or a binary (the cargo probe also applies and wins by
        // precedence, unless a recipe prefers rustcrate -- the Model R opt-in).
        cargo_package_manifest(&text).is_some()
            && (has_lib_target(source_tree, &text) || produces_binary(source_tree, &text))
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        // `source_tree` is the in-sandbox path, unreadable at plan time.
        let host_src = env.host_source_tree.as_deref().unwrap_or(source_tree);
        let Some(text) = read_manifest(host_src, "Cargo.toml") else {
            return failing_plan(
                source_tree,
                env,
                "read Cargo.toml: missing, not a regular file, or over the size cap".to_string(),
            );
        };
        let ws = find_workspace_package(host_src);
        let manifest = match parse_manifest_in_workspace(&text, ws.as_ref()) {
            Ok(m) => m.resolve_target(&env.arch).discover_bins(host_src),
            Err(e) => return failing_plan(source_tree, env, format!("parse Cargo.toml: {e}")),
        };

        let triple = target_triple(&env.arch);
        // `rust_declared_deps` is what picks the right artifact when a crate
        // ident has two staged semver lines; without it the ranking's top wins.
        let available = match &env.sysroot {
            Some(root) => scan_staged_deps(&rustlib_lib_dir(root, &triple))
                .with_declared(env.rust_declared_deps.clone()),
            None => Default::default(),
        };
        let opts = PlanOptions {
            lib_dir: insandbox_rustlib_lib_dir(&triple),
            remap_prefix: "/build=.".to_string(),
        };
        if is_bin(env, host_src, &text) {
            return self.bin_build_plan(
                source_tree,
                env,
                &manifest,
                &available,
                &triple,
                &opts,
                host_src,
            );
        }
        let is_cdylib = matches!(env.rust_crate_type, Some(RustCrateType::Cdylib));
        let identity = match source_identity(host_src, &manifest) {
            Ok(id) => id,
            Err(e) => return failing_plan(source_tree, env, format!("source digest: {e}")),
        };
        let mut plan = match plan_single_crate_with_externs(
            &manifest,
            &available,
            &env.rustc_version,
            Some(identity.as_str()),
            &env.rust_features,
            !env.rust_no_default_features,
            &opts,
            &env.rust_dep_externs,
        ) {
            Ok(p) => p,
            Err(e) => return failing_plan(source_tree, env, format!("plan crate: {e}")),
        };
        if is_cdylib {
            if let Err(e) = retarget_to_cdylib(&mut plan.args) {
                return failing_plan(source_tree, env, e);
            }
            push_rust_link_flags(&mut plan.args);
            if let Some(cd) = &env.rust_cdylib {
                plan.args.push("-C".into());
                plan.args.push(format!(
                    "link-arg=-Wl,-soname,{}.so.{}",
                    cd.name, cd.soversion
                ));
            }
        }

        // work_dir is None, so the in-sandbox staging path is the host path.
        let out_dir = if is_cdylib {
            env.staging.join("usr/lib").display().to_string()
        } else {
            env.staging
                .join("usr/lib/rustlib")
                .join(&triple)
                .join("lib")
                .display()
                .to_string()
        };
        let cdylib_naming = if is_cdylib {
            env.rust_cdylib.clone()
        } else {
            None
        };
        let versioned_so = cdylib_naming
            .as_ref()
            .map(|cd| format!("{}.so.{}", cd.name, manifest.version));
        let (out_flag, out_value) = match &versioned_so {
            Some(file) => ("-o".to_string(), format!("{out_dir}/{file}")),
            None => ("--out-dir".to_string(), out_dir.clone()),
        };
        let crate_root = source_tree
            .join(manifest.crate_root_rel())
            .display()
            .to_string();
        let manifest_dir = source_tree.display().to_string();

        let mkdir = Command::new("/usr/bin/mkdir")
            .arg("-p")
            .arg(&out_dir);

        // Static phases cannot pipe build.rs output into rustc, so one sh script.
        let build_phase = match build_script_rel(&manifest, host_src) {
            Some(bs_rel) => {
                let bs_path = source_tree.join(&bs_rel).display().to_string();
                let script = buildrs_script(
                    &plan.args,
                    &plan.build_script_args,
                    &manifest,
                    &env.arch,
                    &triple,
                    &bs_path,
                    &out_flag,
                    &[(out_value.clone(), crate_root.clone(), None)],
                    &manifest_dir,
                    if is_cdylib { Linked::Cdylib } else { Linked::Rlib },
                );
                Phase::Build(Command::new("/bin/sh").arg("-c").arg(script))
            }
            None => Phase::Build(
                Command::new("/usr/bin/rustc")
                    .args(plan.args)
                    .arg(&out_flag)
                    .arg(&out_value)
                    .arg(crate_root),
            ),
        };

        let mut phases = vec![Phase::Configure(mkdir), build_phase];
        // `<name>.so -> <name>.so.<soversion> -> <name>.so.<crate-version>`.
        if let (Some(cd), Some(file)) = (&cdylib_naming, &versioned_so) {
            let soname = format!("{}.so.{}", cd.name, cd.soversion);
            let dev = format!("{}.so", cd.name);
            let links = format!(
                "cd {} && ln -sf {} {} && ln -sf {} {}",
                shq(&out_dir),
                shq(file),
                shq(&soname),
                shq(&soname),
                shq(&dev)
            );
            phases.push(Phase::Build(Command::new("/bin/sh").arg("-c").arg(links)));
        }

        // Plan-level, so env!() in build.rs's own compile and in a direct compile sees it.
        let mut plan_env = canonical_env(env);
        plan_env.extend(cargo_build_env(
            &manifest,
            &env.arch,
            &triple,
            &manifest_dir,
        ));

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases,
            env: plan_env,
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
        let text = read_manifest(host_src, "Cargo.toml")?;
        // A bin crate has no `rustc --test` lib target here (its tests live in
        // integration files needing the built binary + fixtures); skip the
        // check rather than fail it. Library crates get the harness below.
        if is_bin(env, host_src, &text) {
            return None;
        }
        let ws = find_workspace_package(host_src);
        let manifest = parse_manifest_in_workspace(&text, ws.as_ref())
            .ok()?
            .resolve_target(&env.arch);
        let triple = target_triple(&env.arch);
        // `rust_declared_deps` is what picks the right artifact when a crate
        // ident has two staged semver lines; without it the ranking's top wins.
        let available = match &env.sysroot {
            Some(root) => scan_staged_deps(&rustlib_lib_dir(root, &triple))
                .with_declared(env.rust_declared_deps.clone()),
            None => Default::default(),
        };
        let identity = source_identity(host_src, &manifest).ok()?;
        let libdir = insandbox_rustlib_lib_dir(&triple);
        let opts = PlanOptions {
            lib_dir: libdir.clone(),
            remap_prefix: "/build=.".to_string(),
        };
        let plan = plan_single_crate_with_externs(
            &manifest,
            &available,
            &env.rustc_version,
            Some(identity.as_str()),
            &env.rust_features,
            !env.rust_no_default_features,
            &opts,
            &env.rust_dep_externs,
        )
        .ok()?;

        let testbin = source_tree
            .join("rustcrate-check-testbin")
            .display()
            .to_string();
        let crate_root = source_tree
            .join(manifest.crate_root_rel())
            .display()
            .to_string();
        // rustc --test <args> [@cfg.args] -o <bin> <root>; then run <bin>
        // (libstd.so lives in the rustlib dir, so point the loader there).
        let compile_str = std::iter::once("/usr/bin/rustc".to_string())
            .chain(plan.test_args.iter().cloned())
            .map(|a| shq(&a))
            .collect::<Vec<_>>()
            .join(" ");
        let run = format!("LD_LIBRARY_PATH={} {}", shq(&libdir), shq(&testbin));
        // A build.rs crate's test harness links the same C libraries as the lib
        // build (pkg-lua's vendored lua, the -sys statics). Run build.rs first
        // and feed its captured cfg/link flags (@cfg.args) into the --test
        // compile, exactly like the build; otherwise the harness fails to link
        // and the tests silently do not run (check failed_to_run, 0 passed).
        let script = match build_script_rel(&manifest, host_src) {
            Some(bs_rel) => {
                let bs_path = source_tree.join(&bs_rel).display().to_string();
                let manifest_dir = source_tree.display().to_string();
                let prologue = buildrs_prologue(
                    &plan.test_args,
                    &plan.build_script_args,
                    &manifest,
                    &env.arch,
                    &triple,
                    &bs_path,
                    &manifest_dir,
                    Linked::TestHarness,
                );
                format!(
                    "{prologue}{compile_str} @\"$BS/cfg.args\" -o {} {} && {run}",
                    shq(&testbin),
                    shq(&crate_root)
                )
            }
            None => format!(
                "{compile_str} -o {} {} && {run}",
                shq(&testbin),
                shq(&crate_root)
            ),
        };
        Some(Command::new("/bin/sh").arg("-c").arg(script))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            libdir: "lib".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn applies_to_a_library_crate() {
        let td = lib_crate("");
        assert!(RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn applies_to_a_bin_only_crate() {
        // rustcrate now applies to a bin (the cargo probe still wins by
        // precedence; a recipe opts into Model R by preferring rustcrate).
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname=\"t\"\nversion=\"1\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert!(RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn applies_to_a_spaced_package_header_and_one_behind_a_bom() {
        for toml in ["[ package ]\nname = \"t\"\nversion = \"1\"\n", "\u{feff}[package]\nname = \"t\"\nversion = \"1\"\n"] {
            let td = TempDir::new().unwrap();
            write(&td.path().join("Cargo.toml"), toml);
            write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
            assert!(RustcrateProbe.applies(td.path()), "{toml:?}");
        }
    }

    #[test]
    fn declines_a_manifest_linked_to_a_device_or_a_fifo_without_reading_it() {
        let zero = TempDir::new().unwrap();
        write(&zero.path().join("src/lib.rs"), "pub fn f() {}\n");
        std::os::unix::fs::symlink("/dev/zero", zero.path().join("Cargo.toml")).unwrap();
        let fifo = TempDir::new().unwrap();
        write(&fifo.path().join("src/lib.rs"), "pub fn f() {}\n");
        let st = std::process::Command::new("mkfifo").arg(fifo.path().join("Cargo.toml")).status().unwrap();
        assert!(st.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let trees = [zero.path().to_path_buf(), fifo.path().to_path_buf()];
        std::thread::spawn(move || {
            tx.send(trees.map(|t| RustcrateProbe.applies(&t))).unwrap();
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("applies blocked");
        assert_eq!(got, [false, false]);
    }

    #[test]
    fn rejects_package_only_in_a_comment_or_string() {
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "# [package]\n[workspace]\nmembers = [\"a\"]\nnote = \"\"\"\n[package]\n\"\"\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        assert!(!RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn applies_to_lib_plus_bin() {
        let td = lib_crate("");
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert!(RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn crate_type_lib_override_wins_over_bin_auto_detection() {
        // zopfli's real shape: [lib] name="zopfli" AND [[bin]] name="zopfli"
        // both present. Auto-detection always picks bin (produces_binary
        // wins); the `rust-zopfli` sibling recipe that publishes the
        // library half needs `[rust] crate_type = "lib"` to force the lib
        // path despite the [[bin]] target sitting right there in the same
        // Cargo.toml.
        let td = lib_crate("");
        write(
            &td.path().join("src/main.rs"),
            "fn main() { zopfli_placeholder(); }\n",
        );
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Lib);
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let build = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .expect("a build phase");
        let joined = build.args.join(" ");
        assert!(
            joined.contains("--emit"),
            "lib path emits rlib/rmeta: {joined}"
        );
        assert!(
            !joined.contains("--crate-type bin"),
            "override must skip the bin route: {joined}"
        );
    }

    #[test]
    fn retarget_to_cdylib_rewrites_both_flags() {
        let mut args: Vec<String> = ["--crate-type", "lib", "--emit", "metadata,link", "-C", "x"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(retarget_to_cdylib(&mut args).is_ok());
        assert_eq!(args.join(" "), "--crate-type cdylib --emit link -C x");
    }

    #[test]
    fn retarget_to_cdylib_accepts_equals_form() {
        let mut args: Vec<String> = ["--crate-type=lib", "--emit=metadata,link"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(retarget_to_cdylib(&mut args).is_ok());
        assert_eq!(args.join(" "), "--crate-type=cdylib --emit=link");
    }

    #[test]
    fn retarget_to_cdylib_fails_closed_when_nothing_matches() {
        // A proc-macro crate: --crate-type is `proc-macro`, so the rewrite
        // matches nothing. Must error, not silently emit an rlib named .so.
        let mut args: Vec<String> = ["--crate-type", "proc-macro", "--emit", "metadata,link"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let err = retarget_to_cdylib(&mut args).unwrap_err();
        assert!(err.contains("--crate-type lib"), "{err}");
        assert!(err.contains("found 0"), "{err}");
    }

    #[test]
    fn cdylib_retarget_failure_surfaces_as_failing_plan() {
        // End-to-end: a proc-macro crate forced to cdylib yields a plan that
        // fails loudly at build time rather than shipping a mislabelled rlib.
        let td = lib_crate("[lib]\nproc-macro = true\n");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Cdylib);
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let joined = plan
            .phases
            .iter()
            .filter_map(|p| match p {
                Phase::Build(c) => Some(c.args.join(" ")),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        assert!(joined.contains("cdylib retarget"), "{joined}");
        assert!(joined.contains("exit 1"), "{joined}");
    }

    #[test]
    fn cdylib_naming_emits_versioned_output_soname_and_symlinks() {
        // demo 1.0.0 -> librsvg-2.so.1.0.0, soname librsvg-2.so.2, dev librsvg-2.so.
        let td = lib_crate("");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Cdylib);
        env.rust_cdylib = Some(autobuilder_core::CdylibNaming {
            name: "librsvg-2".to_string(),
            soversion: "2".to_string(),
        });
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let builds: Vec<&Command> = plan
            .phases
            .iter()
            .filter_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .collect();
        // First build phase is the rustc compile: cdylib, soname, versioned -o.
        let compile = builds[0].args.join(" ");
        assert!(compile.contains("--crate-type cdylib"), "{compile}");
        assert!(
            compile.contains("--emit link"),
            "cdylib ships no rmeta: {compile}"
        );
        assert!(
            compile.contains("link-arg=-Wl,-soname,librsvg-2.so.2"),
            "DT_SONAME set at link time: {compile}"
        );
        assert!(
            compile.contains("-o") && compile.contains("usr/lib/librsvg-2.so.1.0.0"),
            "versioned output via -o: {compile}"
        );
        assert!(
            !compile.contains("--out-dir"),
            "named cdylib uses -o, not --out-dir: {compile}"
        );
        // Second build phase lays the soname + dev symlink chain.
        let links = builds[1].args.join(" ");
        assert!(
            links.contains("ln -sf 'librsvg-2.so.1.0.0' 'librsvg-2.so.2'"),
            "{links}"
        );
        assert!(
            links.contains("ln -sf 'librsvg-2.so.2' 'librsvg-2.so'"),
            "{links}"
        );
    }

    fn run_sh(script: &str) -> std::process::Output {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap()
    }

    #[test]
    fn shq_escapes_quotes_and_survives_one_shell_word_split() {
        assert_eq!(shq("a'b"), "'a'\\''b'");
        assert_eq!(shq(""), "''");
        for word in ["a'b", "$(id)", "`id`", "a b\tc", "line1\nline2", "$HOME \\ \"q\"", "''"] {
            let out = run_sh(&format!("printf %s {}", shq(word)));
            assert!(out.status.success(), "{word:?}: {out:?}");
            assert_eq!(String::from_utf8_lossy(&out.stdout), word);
        }
    }

    #[test]
    fn cargo_feature_var_uppercases_and_maps_non_alphanumerics() {
        assert_eq!(cargo_feature_var("std"), "CARGO_FEATURE_STD");
        assert_eq!(cargo_feature_var("pkg-config"), "CARGO_FEATURE_PKG_CONFIG");
        assert_eq!(cargo_feature_var("v1_2"), "CARGO_FEATURE_V1_2");
        assert_eq!(cargo_feature_var("caf\u{e9}"), "CARGO_FEATURE_CAF_");
    }

    #[test]
    fn features_from_args_takes_only_quoted_feature_cfgs() {
        let args: Vec<String> = [
            "--cfg",
            "feature=\"std\"",
            "--cfg",
            "foo",
            "--cfg",
            "feature=bare",
            "--edition",
            "feature=\"notacfg\"",
            "--cfg",
            "feature=\"pkg-config\"",
            "--cfg",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(features_from_args(&args), vec!["std", "pkg-config"]);
        assert!(features_from_args(&[]).is_empty());
    }

    #[test]
    fn failing_plan_passes_a_quoted_message_through_verbatim() {
        let message = "bad 'dep' name; echo pwned $(id) `x`".to_string();
        let plan = failing_plan(Path::new("/build"), &BuildEnv::default(), message.clone());
        let Phase::Build(c) = &plan.phases[0] else {
            panic!("expected a Build phase")
        };
        let out = run_sh(c.args.last().unwrap());
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("rustcrate probe: {message}\n")
        );
    }

    #[test]
    fn cdylib_symlink_phase_quotes_a_name_with_a_quote() {
        let td = lib_crate("");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Cdylib);
        env.rust_cdylib = Some(autobuilder_core::CdylibNaming {
            name: "lib'q".to_string(),
            soversion: "2".to_string(),
        });
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let Some(Phase::Build(links)) = plan.phases.last() else {
            panic!("expected the symlink phase")
        };
        let libdir = staging.path().join("usr/lib");
        fs::create_dir_all(&libdir).unwrap();
        let out = run_sh(links.args.last().unwrap());
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            fs::read_link(libdir.join("lib'q.so.2")).unwrap(),
            Path::new("lib'q.so.1.0.0")
        );
        assert_eq!(
            fs::read_link(libdir.join("lib'q.so")).unwrap(),
            Path::new("lib'q.so.2")
        );
    }

    #[test]
    fn crate_type_bin_override_wins_over_lib_auto_detection() {
        // Symmetric case: a pure-lib-shaped tree (no [[bin]], no src/main.rs)
        // forced to the bin route. Not a real-world shape by itself, but
        // proves the override's Bin arm actually takes effect rather than
        // silently falling through to auto-detection.
        let td = lib_crate("");
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Bin);
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let build = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .expect("a build phase");
        let joined = build.args.join(" ");
        assert!(
            joined.contains("--crate-type bin"),
            "override must force the bin route: {joined}"
        );
    }

    #[test]
    fn bin_crate_root_prefers_the_named_src_bin_file_then_src_main() {
        let td = TempDir::new().unwrap();
        write(&td.path().join("src/bin/boot-tool.rs"), "fn main() {}\n");
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert_eq!(bin_crate_root_rel(td.path(), "boot-tool"), "src/bin/boot-tool.rs");
        assert_eq!(bin_crate_root_rel(td.path(), "other-tool"), "src/main.rs");
    }

    #[test]
    fn bin_crate_root_finds_src_bin_name_main_rs() {
        let td = TempDir::new().unwrap();
        write(&td.path().join("src/bin/foo/main.rs"), "fn main() {}\n");
        write(&td.path().join("src/bin/bar.rs"), "fn main() {}\n");
        assert_eq!(bin_crate_root_rel(td.path(), "foo"), "src/bin/foo/main.rs");
        assert_eq!(bin_crate_root_rel(td.path(), "baz"), "src/main.rs");
    }

    #[test]
    fn discovered_bins_join_a_declared_bin() {
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"tool\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"tool2\"\npath = \"src/tool2.rs\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        write(&td.path().join("src/tool2.rs"), "fn main() {}\n");
        write(&td.path().join("src/bin/helper.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv { staging: staging.path().to_path_buf(), ..Default::default() };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let compiles: Vec<String> = plan
            .phases
            .iter()
            .filter_map(|p| match p {
                Phase::Build(c) => Some(c.args.join(" ")),
                _ => None,
            })
            .collect();
        assert_eq!(compiles.len(), 3, "{compiles:?}");
        for (bin, root) in [("tool2", "src/tool2.rs"), ("tool", "src/main.rs"), ("helper", "src/bin/helper.rs")] {
            assert!(
                compiles.iter().any(|c| c.contains(&format!("usr/bin/{bin} ")) && c.ends_with(root)),
                "{bin}: {compiles:?}"
            );
        }
    }

    #[test]
    fn src_bin_without_a_bin_root_is_not_a_bin_tree() {
        let td = lib_crate("");
        let text = fs::read_to_string(td.path().join("Cargo.toml")).unwrap();
        write(&td.path().join("src/bin/README"), "notes\n");
        fs::create_dir_all(td.path().join("src/bin/empty")).unwrap();
        assert!(!produces_binary(td.path(), &text));
        write(&td.path().join("src/bin/tool/main.rs"), "fn main() {}\n");
        assert!(produces_binary(td.path(), &text));
    }

    #[test]
    fn lib_plus_src_bin_bin_route_targets_the_src_bin_file() {
        // boot-manager's shape: src/lib.rs + src/bin/<pkg>.rs, no src/main.rs.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname=\"boot-manager\"\nversion=\"0.0.1\"\n[lib]\nname=\"boot_manager\"\npath=\"src/lib.rs\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("src/bin/boot-manager.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let build = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .expect("a build phase");
        assert!(
            build
                .args
                .iter()
                .any(|a| a.ends_with("src/bin/boot-manager.rs")),
            "{:?}",
            build.args
        );
        assert!(
            !build.args.iter().any(|a| a.ends_with("src/main.rs")),
            "{:?}",
            build.args
        );
    }

    #[test]
    fn does_not_apply_without_cargo_toml() {
        let td = TempDir::new().unwrap();
        assert!(!RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn rustc_version_flows_into_the_metadata_token() {
        // The staged toolchain version (env.rustc_version) folds into the
        // crate's -C metadata token: a rust bump (epoch) flips every crate.
        let staging = TempDir::new().unwrap();
        let crate_td = lib_crate("");

        let meta_for = |ver: &str| -> String {
            let env = BuildEnv {
                arch: "x86_64".to_string(),
                staging: staging.path().to_path_buf(),
                sysroot: None,
                libdir: "lib".to_string(),
                rustc_version: ver.to_string(),
                ..Default::default()
            };
            let plan = RustcrateProbe.build_plan(crate_td.path(), &env);
            let Phase::Build(c) = plan.phases.last().unwrap() else {
                panic!("no build phase")
            };
            metadata_of(&c.args)
        };

        let a = meta_for("1.96.1-3");
        let b = meta_for("1.97.0-1");
        assert_ne!(a, b, "a rustc epoch must flip the metadata token");
    }

    /// The `-C metadata=` token baked into a crate's build phase.
    fn metadata_token(src: &Path, staging: &Path) -> String {
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            rustc_version: "1.97.0-1".to_string(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(src, &env);
        let Phase::Build(c) = plan.phases.last().unwrap() else {
            panic!("no build phase")
        };
        metadata_of(&c.args)
    }

    /// The `-C metadata=` value. Scans for the codegen option by name rather
    /// than assuming it is the first `-C`: several are passed now (opt-level
    /// among them) and their order is not part of the contract.
    fn metadata_of(args: &[String]) -> String {
        args.iter()
            .filter_map(|a| a.strip_prefix("metadata="))
            .next()
            .expect("build args carry -C metadata=")
            .to_string()
    }

    #[test]
    fn source_content_flows_into_the_metadata_token() {
        // The wedge this guards against: name/version/features/deps/rustc were
        // the whole token, so a crate built from a mutable tree at a static
        // version kept one token across source edits. The rebuilt .rlib reused
        // the filename with a new rustc SVH, already-built consumers still
        // resolved it by name, and rustc rejected it as E0463 -- while
        // existence-only convergence never rebuilt them.
        let staging = TempDir::new().unwrap();
        let tok = |td: &TempDir| metadata_token(td.path(), staging.path());

        let base_td = lib_crate("");
        let base = tok(&base_td);

        // An identity, not a nonce: identical inputs must reproduce it, or
        // every build would be a spurious ABI break.
        assert_eq!(
            base,
            tok(&lib_crate("")),
            "identical source must reproduce the token"
        );

        let edited = lib_crate("");
        write(
            &edited.path().join("src/lib.rs"),
            "pub fn f() {}\npub fn g() {}\n",
        );
        assert_ne!(
            base,
            tok(&edited),
            "an edited source file must flip the token"
        );

        let added = lib_crate("");
        write(&added.path().join("src/extra.rs"), "pub mod extra;\n");
        assert_ne!(
            base,
            tok(&added),
            "an added source file must flip the token"
        );
    }

    #[test]
    fn an_unreadable_source_tree_fails_the_plan_instead_of_dropping_the_identity() {
        use std::os::unix::fs::PermissionsExt;
        let td = lib_crate("");
        let locked = td.path().join("src/locked");
        write(&locked.join("x.rs"), "pub fn x() {}\n");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&locked).is_ok() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let check = RustcrateProbe.check_command(td.path(), &env);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(plan.phases.len(), 1);
        let script = first_build(&plan);
        assert!(script.contains("source digest"), "{script}");
        assert!(script.contains("exit 1"), "{script}");
        assert!(check.is_none());
    }

    #[test]
    fn workspace_inherited_edition_flows_into_the_metadata_token() {
        // edition changes how the same bytes compile, and a workspace member
        // inherits it from the root manifest -- which sits OUTSIDE the member
        // dir the content digest walks. Without folding it in, two crates with
        // byte-identical sources but different editions would collide.
        let staging = TempDir::new().unwrap();

        let ws_member = |edition: &str| -> TempDir {
            let td = TempDir::new().unwrap();
            write(
                &td.path().join("Cargo.toml"),
                &format!("[workspace.package]\nversion = \"1.0.0\"\nedition = \"{edition}\"\n"),
            );
            write(
                &td.path().join("member/Cargo.toml"),
                "[package]\nname = \"demo\"\nversion.workspace = true\nedition.workspace = true\n",
            );
            write(&td.path().join("member/src/lib.rs"), "pub fn f() {}\n");
            td
        };

        let a = ws_member("2021");
        let b = ws_member("2024");
        // Member dirs are byte-identical; only the root manifest differs.
        assert_ne!(
            metadata_token(&a.path().join("member"), staging.path()),
            metadata_token(&b.path().join("member"), staging.path()),
            "an inherited edition change must flip the metadata token"
        );
    }

    #[test]
    fn a_declared_dep_binds_its_own_line_not_the_first_sorted_rlib() {
        // The rust-mozim shape: the recipe declared nix 0.30 (rust-nix-0_30),
        // while rtnetlink's rustlib require staged nix 0.29 beside it. The
        // 0.29 token sorts first, so before the recipe's declaration reached
        // the probe the extern bound 0.29 and the compile failed on a feature
        // only 0.30 enables.
        let sysroot = TempDir::new().unwrap();
        let rustlib = sysroot
            .path()
            .join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        fs::create_dir_all(&rustlib).unwrap();
        for token in ["209876a8bc3ae8fe", "b7e0f5c1a2d34e60"] {
            fs::write(rustlib.join(format!("libnix-{token}.rlib")), b"").unwrap();
        }
        let staging = TempDir::new().unwrap();
        let crate_td = lib_crate("nix = \"0.30\"\n");
        let mut env = env_with_sysroot(sysroot.path(), staging.path());
        let unbound = first_build(&RustcrateProbe.build_plan(crate_td.path(), &env));
        assert!(unbound.contains("libnix-209876a8bc3ae8fe.rlib"), "{unbound}");

        env.rust_declared_deps = [(
            "nix".to_string(),
            autobuilder_crate::DeclaredDep {
                token: "b7e0f5c1a2d34e60".to_string(),
                package: "rust-nix-0_30".to_string(),
                version: "0.30.1".to_string(),
            },
        )]
        .into();
        let bound = first_build(&RustcrateProbe.build_plan(crate_td.path(), &env));
        assert!(
            bound.contains(
                "--extern nix=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libnix-b7e0f5c1a2d34e60.rlib"
            ),
            "{bound}"
        );
    }

    #[test]
    fn build_plan_emits_mkdir_then_rustc_with_extern() {
        // Stage one dependency crate in the sysroot.
        let sysroot = TempDir::new().unwrap();
        let rustlib = sysroot
            .path()
            .join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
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
                assert!(
                    c.args
                        .iter()
                        .any(|a| a.contains("rustlib/x86_64-unknown-linux-gnu/lib"))
                );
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
        assert!(
            plan.env.iter().any(|(k, _)| k == "SOURCE_DATE_EPOCH"),
            "{:?}",
            plan.env
        );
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
    fn manifest_read_parse_and_bin_plan_errors_yield_failing_plans() {
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let fails_with = |src: &Path, needle: &str| {
            let plan = RustcrateProbe.build_plan(src, &env);
            assert_eq!(plan.phases.len(), 1);
            let script = first_build(&plan);
            assert!(script.contains(needle), "{script}");
            assert!(script.contains("exit 1"), "{script}");
        };

        let unreadable = TempDir::new().unwrap();
        fs::create_dir_all(unreadable.path().join("Cargo.toml")).unwrap();
        fails_with(unreadable.path(), "read Cargo.toml");

        let malformed = TempDir::new().unwrap();
        write(&malformed.path().join("Cargo.toml"), "[package\nname = \"x\"\n");
        write(&malformed.path().join("src/lib.rs"), "pub fn f() {}\n");
        fails_with(malformed.path(), "parse Cargo.toml");
        assert!(RustcrateProbe.check_command(malformed.path(), &env).is_none());

        let bin = TempDir::new().unwrap();
        write(
            &bin.path().join("Cargo.toml"),
            "[package]\nname = \"tool\"\nversion = \"1.0.0\"\n\n[dependencies]\nserde = \"1\"\n",
        );
        write(&bin.path().join("src/main.rs"), "fn main() {}\n");
        fails_with(bin.path(), "plan bin crate");
    }

    #[test]
    fn check_command_compiles_and_runs_a_plain_lib_harness() {
        let td = lib_crate("");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let cmd = RustcrateProbe
            .check_command(td.path(), &env)
            .expect("a lib crate gets a check");
        assert_eq!(cmd.program, Path::new("/bin/sh"));
        let script = cmd.args.last().unwrap();
        let testbin = td.path().join("rustcrate-check-testbin").display().to_string();
        assert!(script.starts_with("'/usr/bin/rustc' "), "{script}");
        assert!(script.contains("'--test'"), "{script}");
        assert!(script.contains(&format!("-o '{testbin}'")), "{script}");
        assert!(script.contains("&& LD_LIBRARY_PATH="), "{script}");
        assert!(script.ends_with(&format!("'{testbin}'")), "{script}");
        assert!(!script.contains("cfg.args"), "{script}");
        assert!(!script.contains("build_script_build"), "{script}");
    }

    #[test]
    fn check_command_follows_the_recipe_crate_type() {
        let staging = TempDir::new().unwrap();
        let env_for = |t: Option<RustCrateType>| BuildEnv {
            staging: staging.path().to_path_buf(),
            rust_crate_type: t,
            ..Default::default()
        };
        let has_test = |src: &Path, t: Option<RustCrateType>| {
            RustcrateProbe
                .check_command(src, &env_for(t))
                .map(|c| c.args.last().unwrap().contains("'--test'"))
        };

        let lib_and_bin = lib_crate("");
        write(&lib_and_bin.path().join("src/main.rs"), "fn main() {}\n");
        assert_eq!(has_test(lib_and_bin.path(), None), None);
        assert_eq!(has_test(lib_and_bin.path(), Some(RustCrateType::Lib)), Some(true));
        assert_eq!(has_test(lib_and_bin.path(), Some(RustCrateType::Cdylib)), Some(true));

        let lib_only = lib_crate("");
        assert_eq!(has_test(lib_only.path(), None), Some(true));
        assert_eq!(has_test(lib_only.path(), Some(RustCrateType::Bin)), None);

        let bin_only = TempDir::new().unwrap();
        write(
            &bin_only.path().join("Cargo.toml"),
            "[package]\nname = \"tool\"\nversion = \"1.0.0\"\n",
        );
        write(&bin_only.path().join("src/main.rs"), "fn main() {}\n");
        assert_eq!(has_test(bin_only.path(), None), None);
        assert_eq!(has_test(bin_only.path(), Some(RustCrateType::Bin)), None);
    }

    #[test]
    fn build_rs_with_build_deps_links_the_script_against_the_dep() {
        // A crate whose build.rs itself links a [build-dependencies] crate
        // (num-traits' build.rs -> autocfg). The staged build-dep must appear
        // on the build-script compile line, not the crate compile.
        let sysroot = TempDir::new().unwrap();
        let rustlib = sysroot
            .path()
            .join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        fs::create_dir_all(&rustlib).unwrap();
        fs::write(rustlib.join("libautocfg-0badcafe0badcafe.rlib"), b"").unwrap();

        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n[build-dependencies]\nautocfg = \"1\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");

        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let plan = RustcrateProbe.build_plan(td.path(), &env);

        // The orchestrated build phase is `sh -c <script>`; the script's
        // build_script_build rustc line links autocfg via --extern.
        let build = plan.phases.iter().find_map(|p| match p {
            Phase::Build(c) => Some(c),
            _ => None,
        });
        let script = build
            .and_then(|c| c.args.last())
            .cloned()
            .unwrap_or_default();
        assert!(
            script.contains("build_script_build"),
            "not a build.rs plan: {script}"
        );
        assert!(
            script.contains("autocfg=/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libautocfg-0badcafe0badcafe.rlib"),
            "build script must link the build-dep: {script}"
        );
    }

    #[test]
    fn build_script_gets_feature_cfgs_and_cargo_feature_env() {
        // Cargo compiles a build script WITH the crate's features
        // (--cfg feature="x") and runs it with CARGO_FEATURE_<X>=1.
        // libsqlite3-sys's build.rs picks its bindgen file from exactly this;
        // without it the script fell back to stale 3.34.1 pre-generated
        // bindings (no sqlite3_changes64), stranding rusqlite's modern_sqlite.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n[features]\nbundled = []\n\"pkg-config\" = []\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            rust_features: vec!["bundled".to_string(), "pkg-config".to_string()],
            rust_no_default_features: true,
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let script = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => c.args.last().cloned(),
                _ => None,
            })
            .unwrap_or_default();
        let bs_line = script
            .lines()
            .find(|l| l.contains("build_script_build"))
            .unwrap_or_else(|| panic!("not a build.rs plan: {script}"));
        // The build-script compile carries the feature cfgs (shq single-quoted).
        assert!(
            bs_line.contains(r#"--cfg 'feature="bundled"'"#),
            "build.rs compile missing feature cfg: {bs_line}"
        );
        assert!(
            bs_line.contains(r#"--cfg 'feature="pkg-config"'"#),
            "build.rs compile missing feature cfg: {bs_line}"
        );
        // The run env exports CARGO_FEATURE_* (normalized: '-' -> '_', upper).
        assert!(
            script.contains("export CARGO_FEATURE_BUNDLED=1"),
            "missing CARGO_FEATURE env: {script}"
        );
        assert!(
            script.contains("export CARGO_FEATURE_PKG_CONFIG=1"),
            "missing normalized CARGO_FEATURE env: {script}"
        );
    }

    #[test]
    fn build_script_feeds_native_link_directives_to_the_crate_compile() {
        // A build script's cargo:rustc-link-lib / -link-search must reach the
        // crate's OWN rustc compile as -l / -L (appended to the same cfg.args
        // fed to it), mirroring rustc-cfg -- so rustc bundles a build-produced
        // static into the rlib and records a dynamic lib in metadata, both
        // reaching the final binary link. Dropping them stranded pkg's link on
        // undefined ZSTD_*/ring_core symbols. Verified on the generated script:
        // the awk runs in-sandbox against the real build.rs output.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        let script = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => c.args.last().cloned(),
                _ => None,
            })
            .unwrap_or_default();
        assert!(
            script.contains("build_script_build"),
            "not a build.rs plan: {script}"
        );
        // rustc-link-search -> -L, appended to the cfg argfile fed to the compile.
        assert!(
            script.contains("rustc-link-search=") && script.contains("print \"-L\""),
            "link-search must become -L: {script}"
        );
        // rustc-link-lib -> -l (covers `static=`/`dylib=` specs verbatim).
        assert!(
            script.contains("rustc-link-lib=") && script.contains("print \"-l\""),
            "link-lib must become -l: {script}"
        );
        // Both stream into the same @argfile the crate compile already consumes.
        assert!(
            script.contains(">> \"$BS/cfg.args\""),
            "link flags must feed cfg.args: {script}"
        );
    }

    const LINK_ARG_STDOUT: &str = "cargo:rustc-link-arg=-Wl,--all\n\
cargo::rustc-link-arg=-Wl,--two words\n\
cargo:rustc-link-arg-bins=-Wl,--bins\n\
cargo:rustc-link-arg-bin=tool=-Wl,--tool\n\
cargo::rustc-link-arg-bin=toolx=-Wl,--toolx\n\
cargo:rustc-cdylib-link-arg=-Wl,--version-script=v.map\n\
cargo:rustc-link-arg-tests=-Wl,--tests\n\
cargo:rustc-link-arg-examples=-Wl,--examples\n\
cargo:rustc-link-search=/x\n\
cargo:warning=rustc-link-arg=-Wl,--not-a-directive\n";

    fn run_link_arg_awk(line: &str, argfile: &str) -> Vec<String> {
        let bs = TempDir::new().unwrap();
        fs::write(bs.path().join("stdout"), LINK_ARG_STDOUT).unwrap();
        let out = run_sh(&format!("BS={}\n{line}", shq(&bs.path().display().to_string())));
        assert!(out.status.success(), "{out:?}");
        fs::read_to_string(bs.path().join(argfile))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn link_args(flags: &[&str]) -> Vec<String> {
        flags.iter().flat_map(|f| ["-C".to_string(), format!("link-arg={f}")]).collect()
    }

    #[test]
    fn link_arg_directives_map_per_linked_kind_like_cargo() {
        assert_eq!(link_arg_directives(Linked::Rlib), None);
        let ran = |linked| run_link_arg_awk(&link_arg_awk(link_arg_directives(linked).unwrap()), "cfg.args");
        assert_eq!(
            ran(Linked::Bin),
            link_args(&["-Wl,--all", "-Wl,--two words", "-Wl,--bins"])
        );
        assert_eq!(
            ran(Linked::Cdylib),
            link_args(&["-Wl,--all", "-Wl,--two words", "-Wl,--version-script=v.map"])
        );
        assert_eq!(ran(Linked::TestHarness), link_args(&["-Wl,--all", "-Wl,--two words"]));
    }

    #[test]
    fn single_bin_link_arg_takes_only_its_own_bin() {
        let tool = run_link_arg_awk(&single_bin_link_arg_awk("tool", "\"$BS/bin0.args\""), "bin0.args");
        assert_eq!(tool, link_args(&["-Wl,--tool"]));
        let toolx = run_link_arg_awk(&single_bin_link_arg_awk("toolx", "\"$BS/bin0.args\""), "bin0.args");
        assert_eq!(toolx, link_args(&["-Wl,--toolx"]));
        let none = run_link_arg_awk(&single_bin_link_arg_awk("other", "\"$BS/bin0.args\""), "bin0.args");
        assert!(none.is_empty(), "{none:?}");
    }

    fn buildrs_crate(extra_toml: &str) -> TempDir {
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            &format!("[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n{extra_toml}"),
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        td
    }

    #[test]
    fn an_rlib_build_takes_no_link_arg_directive() {
        let td = buildrs_crate("");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let script = first_build(&RustcrateProbe.build_plan(td.path(), &env));
        assert!(script.contains("build_script_build"), "{script}");
        assert!(!script.contains("link-arg"), "{script}");
    }

    #[test]
    fn a_cdylib_build_takes_link_arg_and_cdylib_link_arg() {
        let td = buildrs_crate("");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Cdylib);
        let script = first_build(&RustcrateProbe.build_plan(td.path(), &env));
        assert!(script.contains(&link_arg_awk(link_arg_directives(Linked::Cdylib).unwrap())), "{script}");
        assert!(!script.contains("rustc-link-arg-bin"), "{script}");
    }

    #[test]
    fn each_bin_compile_takes_link_arg_bins_and_its_own_link_arg_bin() {
        let td = buildrs_crate("\n[[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n\n[[bin]]\nname = \"two\"\npath = \"src/two.rs\"\n");
        fs::remove_file(td.path().join("src/lib.rs")).unwrap();
        write(&td.path().join("src/one.rs"), "fn main() {}\n");
        write(&td.path().join("src/two.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Bin);
        let script = first_build(&RustcrateProbe.build_plan(td.path(), &env));
        assert!(script.contains(&link_arg_awk(link_arg_directives(Linked::Bin).unwrap())), "{script}");
        assert!(script.contains(&single_bin_link_arg_awk("one", "\"$BS/bin0.args\"")), "{script}");
        assert!(script.contains(&single_bin_link_arg_awk("two", "\"$BS/bin1.args\"")), "{script}");
        let compiles: Vec<&str> = script.lines().filter(|l| l.starts_with("/usr/bin/rustc") && !l.contains("build_script_build")).collect();
        assert_eq!(compiles.len(), 2, "{script}");
        assert!(compiles[0].contains("@\"$BS/cfg.args\" @\"$BS/bin0.args\"") && compiles[0].contains("/one'"), "{script}");
        assert!(compiles[1].contains("@\"$BS/cfg.args\" @\"$BS/bin1.args\"") && compiles[1].contains("/two'"), "{script}");
    }

    #[test]
    fn the_check_harness_takes_only_the_all_targets_link_arg() {
        let td = buildrs_crate("");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let check = RustcrateProbe.check_command(td.path(), &env).expect("a check");
        let script = check.args.last().unwrap();
        assert!(script.contains(&link_arg_awk(link_arg_directives(Linked::TestHarness).unwrap())), "{script}");
        assert!(!script.contains("-bins"), "{script}");
        assert!(!script.contains("cdylib-link-arg"), "{script}");
    }

    #[test]
    fn cargo_pkg_env_is_set_at_the_plan_level_not_only_inside_the_script() {
        // env!("CARGO_PKG_*") is resolved by rustc at COMPILE time by reading
        // its own process env. That must be true for: (a) the build.rs
        // compile step itself (crossbeam-utils's bug -- the script used to
        // `export` these only AFTER compiling build_script_build), and (b) a
        // crate with NO build.rs whose own lib.rs still uses env!() directly
        // (thiserror-impl's bug -- a plain rustc Command has no shell to
        // `export` into at all). Setting them on BuildPlan.env, inherited by
        // every phase's process from the start, fixes both at once.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_NAME" && v == "demo"),
            "plan.env must carry CARGO_PKG_NAME from the start: {:?}",
            plan.env
        );
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_VERSION_PATCH" && v == "3")
        );

        // No build.rs: still needs the same env for a direct rustc Command
        // (there's no shell script to `export` into for this path at all).
        let td2 = TempDir::new().unwrap();
        write(
            &td2.path().join("Cargo.toml"),
            "[package]\nname = \"plain\"\nversion = \"9.0.0\"\n",
        );
        write(&td2.path().join("src/lib.rs"), "pub fn f() {}\n");
        let plan2 = RustcrateProbe.build_plan(td2.path(), &env);
        assert!(
            plan2
                .env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_NAME" && v == "plain")
        );
    }

    #[test]
    fn cargo_pkg_version_pre_is_always_set_and_manifest_links_only_when_declared() {
        // ring's build.rs unconditionally unwraps CARGO_PKG_VERSION_PRE (cargo
        // always sets it, empty string when there's no `-prerelease` suffix)
        // and, if `links` is declared, CARGO_MANIFEST_LINKS. Neither was ever
        // emitted before -- this is what actually panicked ring's build.rs.
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            ..Default::default()
        };

        // A normal release version + a declared `links` key.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"ring\"\nversion = \"0.17.14\"\nedition = \"2021\"\nbuild = \"build.rs\"\nlinks = \"ring_core_0_17_14_\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_VERSION_PRE" && v.is_empty()),
            "a normal release version must still set PRE, as empty string: {:?}",
            plan.env
        );
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CARGO_MANIFEST_LINKS" && v == "ring_core_0_17_14_"),
            "declared [package].links must set CARGO_MANIFEST_LINKS: {:?}",
            plan.env
        );

        // A prerelease version: PRE must carry the suffix, and MAJOR/MINOR/
        // PATCH must not be corrupted by it (a plain '.'-split on the whole
        // version string would put "0-beta" in PATCH here).
        let td2 = TempDir::new().unwrap();
        write(
            &td2.path().join("Cargo.toml"),
            "[package]\nname = \"pre\"\nversion = \"1.0.0-beta.1\"\n",
        );
        write(&td2.path().join("src/lib.rs"), "pub fn f() {}\n");
        let plan2 = RustcrateProbe.build_plan(td2.path(), &env);
        assert!(
            plan2
                .env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_VERSION_PATCH" && v == "0")
        );
        assert!(
            plan2
                .env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_VERSION_PRE" && v == "beta.1")
        );
        // No `links` declared: CARGO_MANIFEST_LINKS must be absent entirely,
        // not an empty string (cargo doesn't set it at all in that case).
        assert!(!plan2.env.iter().any(|(k, _)| k == "CARGO_MANIFEST_LINKS"));
    }

    #[test]
    fn lib_path_override_sets_the_crate_root() {
        // A crate whose [lib].path points away from src/lib.rs -- the rustc
        // compile must use that root, and applies() must still recognize it.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[lib]\npath = \"lib/entry.rs\"\n",
        );
        write(&td.path().join("lib/entry.rs"), "pub fn f() {}\n");
        assert!(
            RustcrateProbe.applies(td.path()),
            "[lib] block marks a lib crate"
        );

        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            arch: "x86_64".to_string(),
            staging: staging.path().to_path_buf(),
            sysroot: None,
            libdir: "lib".to_string(),
            ..Default::default()
        };
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        match plan.phases.last().unwrap() {
            Phase::Build(c) => {
                assert!(
                    c.args.last().unwrap().ends_with("lib/entry.rs"),
                    "crate root must honor [lib].path: {:?}",
                    c.args.last()
                );
            }
            other => panic!("expected Build(rustc), got {other:?}"),
        }
    }

    #[test]
    fn applies_to_a_binary_crate_too() {
        // rustcrate now applies to bins as well (the cargo probe wins by
        // precedence unless a recipe prefers rustcrate).
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname=\"tool\"\nversion=\"1\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        assert!(RustcrateProbe.applies(td.path()));
    }

    #[test]
    fn bin_build_plan_compiles_to_usr_bin_linking_deps() {
        // Stage a dependency crate, build a bin that links it.
        let sysroot = TempDir::new().unwrap();
        let rustlib = sysroot
            .path()
            .join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib");
        fs::create_dir_all(&rustlib).unwrap();
        fs::write(rustlib.join("libcfg_if-deadbeefdeadbeef.rlib"), b"").unwrap();

        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"my-tool\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[dependencies]\ncfg-if = \"1\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");

        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let plan = RustcrateProbe.build_plan(td.path(), &env);
        assert_eq!(plan.phases.len(), 2);
        // Configure = mkdir -p <staging>/usr/bin
        match &plan.phases[0] {
            Phase::Configure(c) => assert!(c.args.iter().any(|a| a.ends_with("usr/bin"))),
            other => panic!("expected Configure(mkdir), got {other:?}"),
        }
        // Build = rustc --crate-type bin ... -o <staging>/usr/bin/my-tool <root>
        match &plan.phases[1] {
            Phase::Build(c) => {
                assert!(c.program.ends_with("rustc"));
                let joined = c.args.join(" ");
                assert!(joined.contains("--crate-type bin"), "{joined}");
                assert!(
                    c.args.iter().any(|a| a.ends_with("usr/bin/my-tool")),
                    "{joined}"
                );
                assert!(c.args.iter().any(|a| a.ends_with("src/main.rs")));
                // Output goes to /usr/bin, not the rustlib staging dir.
                assert!(
                    !c.args.iter().any(|a| a == "--out-dir"),
                    "a bin uses -o, not --out-dir: {joined}"
                );
                assert!(
                    !joined.contains("--emit"),
                    "a bin emits no rlib/rmeta: {joined}"
                );
            }
            other => panic!("expected Build(rustc), got {other:?}"),
        }
        // A bin gets no rustc --test check harness.
        assert!(RustcrateProbe.check_command(td.path(), &env).is_none());
    }

    /// The joined argv of a plan's first Build phase.
    fn first_build(plan: &BuildPlan) -> String {
        plan.phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c.args.join(" ")),
                _ => None,
            })
            .expect("a build phase")
    }

    #[test]
    fn a_bin_links_with_a_content_derived_build_id() {
        // rustc passes no --build-id of its own, so without this a Rust bin
        // ships with no .note.gnu.build-id: no /usr/lib/debug/.build-id/
        // symlink and gdb's build-id lookup path dead for the package. sha1 is
        // content-derived and survives the reproducibility gate; uuid is not
        // and must never appear.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"my-tool\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let compile = first_build(&RustcrateProbe.build_plan(td.path(), &env));
        assert!(
            compile.contains("-C link-arg=-Wl,--build-id=sha1"),
            "{compile}"
        );
        assert!(!compile.contains("uuid"), "{compile}");
    }

    #[test]
    fn a_cdylib_links_with_a_build_id_and_an_rlib_does_not_carry_the_flag() {
        // A cdylib links, so it takes the build-id alongside its soname. An
        // rlib never reaches the linker -- `-C link-arg` would be inert there
        // and would only churn the recorded build command.
        let staging = TempDir::new().unwrap();
        let mut env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        env.rust_crate_type = Some(RustCrateType::Cdylib);
        let cdylib = first_build(&RustcrateProbe.build_plan(lib_crate("").path(), &env));
        assert!(
            cdylib.contains("-C link-arg=-Wl,--build-id=sha1"),
            "{cdylib}"
        );

        let rlib_env = BuildEnv {
            staging: staging.path().to_path_buf(),
            ..Default::default()
        };
        let rlib = first_build(&RustcrateProbe.build_plan(lib_crate("").path(), &rlib_env));
        assert!(!rlib.contains("--build-id"), "{rlib}");
    }

    #[test]
    fn check_runs_build_rs_and_feeds_its_link_flags_to_the_harness() {
        // A `-sys`/vendored lib crate's test harness links the same C library
        // as the lib build (pkg-lua's vendored lua). The check must run build.rs
        // and feed the captured cfg/link flags (@cfg.args) into the --test
        // compile; otherwise the harness fails to link and the tests silently
        // do not run (check failed_to_run, 0 passed).
        let sysroot = TempDir::new().unwrap();
        fs::create_dir_all(
            sysroot
                .path()
                .join("usr/lib/rustlib/x86_64-unknown-linux-gnu/lib"),
        )
        .unwrap();
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");
        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let cmd = RustcrateProbe
            .check_command(td.path(), &env)
            .expect("a lib crate gets a check");
        let script = cmd.args.last().cloned().unwrap_or_default();
        // build.rs is compiled + run before the harness...
        assert!(
            script.contains("--crate-name build_script_build"),
            "check must run build.rs: {script}"
        );
        // ...and the --test compile consumes the captured cfg/link argfile.
        assert!(
            script.contains("--test") && script.contains("@\"$BS/cfg.args\""),
            "harness must consume @cfg.args: {script}"
        );
    }

    #[test]
    fn bin_crate_with_a_build_rs_is_orchestrated_like_a_lib() {
        // pkg-cli (Ur Project 0.0.4) is the first bin consumer with a build.rs:
        // it bakes the release version into `pkg --version`. This used to
        // return a failing plan ("bin crate with a build.rs is not yet
        // supported"), which blocked the whole Model R chain on its last
        // target. The bin path now runs the same prologue as the lib path and
        // differs only in the output spec.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");

        let sysroot = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let plan = RustcrateProbe.build_plan(td.path(), &env);

        let build = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .expect("a build phase");
        let script = build.args.last().cloned().unwrap_or_default();

        // Not a failing plan, and genuinely the build.rs orchestration.
        assert!(
            !script.contains("not yet supported"),
            "still refused: {script}"
        );
        assert!(
            script.contains("build_script_build"),
            "no build.rs prologue: {script}"
        );
        // The captured directives feed the crate compile...
        assert!(
            script.contains("@\"$BS/cfg.args\""),
            "cfg.args not applied: {script}"
        );
        // ...which emits a binary, not a rustlib dir.
        // shq single-quotes the path, so match the quoted form the script emits.
        let binpath = staging.path().join("usr/bin/demo").display().to_string();
        assert!(
            script.contains(&format!("-o '{binpath}'")),
            "wrong output spec: {script}"
        );
        assert!(
            !script.contains("--out-dir"),
            "bin must not use --out-dir: {script}"
        );

        // CARGO_PKG_* must be plan-level: the build script's own compile reads
        // env!() at compile time, before any export inside the orchestration.
        assert!(
            plan.env
                .iter()
                .any(|(k, v)| k == "CARGO_PKG_NAME" && v == "demo"),
            "CARGO_PKG_NAME missing from plan env: {:?}",
            plan.env
        );
    }

    #[test]
    fn bin_crate_without_a_build_rs_still_compiles_directly() {
        // The no-build.rs bin path must stay a plain rustc invocation -- no
        // shell orchestration, no regression for ca-trust / boot-manager.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        );
        write(&td.path().join("src/main.rs"), "fn main() {}\n");

        let sysroot = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let plan = RustcrateProbe.build_plan(td.path(), &env);

        let build = plan
            .phases
            .iter()
            .find_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .expect("a build phase");
        assert_eq!(
            build.program,
            Path::new("/usr/bin/rustc"),
            "should be a direct rustc call"
        );
        assert!(build.args.iter().any(|a| a == "-o"));
    }

    #[test]
    fn every_bin_target_gets_its_own_compile() {
        // designer's shape: one crate, three executables under src/bin/. Only
        // the first `[[bin]]` used to be built, which left designer-mcp and
        // designer-api unbuildable at any recipe name -- a recipe named for
        // either one still emitted /usr/bin/designer and collided with the
        // designer package.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"designer\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[lib]\n\n[[bin]]\nname = \"designer\"\npath = \"src/bin/designer.rs\"\n\n[[bin]]\nname = \"designer-mcp\"\npath = \"src/bin/designer-mcp.rs\"\n\n[[bin]]\nname = \"designer-api\"\npath = \"src/bin/designer-api.rs\"\n",
        );
        write(&td.path().join("src/lib.rs"), "pub fn f() {}\n");
        for b in ["designer", "designer-mcp", "designer-api"] {
            write(
                &td.path().join(format!("src/bin/{b}.rs")),
                "fn main() {}\n",
            );
        }

        let sysroot = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let mut env = env_with_sysroot(sysroot.path(), staging.path());
        // [lib] + [[bin]] auto-detects as a bin; be explicit anyway.
        env.rust_crate_type = Some(RustCrateType::Bin);
        let plan = RustcrateProbe.build_plan(td.path(), &env);

        let builds: Vec<&Command> = plan
            .phases
            .iter()
            .filter_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(builds.len(), 3, "one compile per bin target");
        for (i, b) in ["designer", "designer-mcp", "designer-api"].iter().enumerate() {
            let joined = builds[i].args.join(" ");
            assert!(
                builds[i]
                    .args
                    .iter()
                    .any(|a| a.ends_with(&format!("usr/bin/{b}"))),
                "bin {b} not emitted: {joined}"
            );
            assert!(
                builds[i]
                    .args
                    .iter()
                    .any(|a| a.ends_with(&format!("src/bin/{b}.rs"))),
                "bin {b} compiled from the wrong crate root: {joined}"
            );
        }
    }

    #[test]
    fn a_multi_bin_crate_runs_its_build_rs_once_for_all_bins() {
        // The build script's captured cfg/link/env apply to every bin, exactly
        // as cargo does it -- so the orchestration stays one phase with one
        // prologue and N rustc lines, not N prologues.
        let td = TempDir::new().unwrap();
        write(
            &td.path().join("Cargo.toml"),
            "[package]\nname = \"two\"\nversion = \"1.0.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n\n[[bin]]\nname = \"one\"\npath = \"src/bin/one.rs\"\n\n[[bin]]\nname = \"two\"\npath = \"src/bin/two.rs\"\n",
        );
        write(&td.path().join("src/bin/one.rs"), "fn main() {}\n");
        write(&td.path().join("src/bin/two.rs"), "fn main() {}\n");
        write(&td.path().join("build.rs"), "fn main() {}\n");

        let sysroot = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let env = env_with_sysroot(sysroot.path(), staging.path());
        let plan = RustcrateProbe.build_plan(td.path(), &env);

        let builds: Vec<&Command> = plan
            .phases
            .iter()
            .filter_map(|p| match p {
                Phase::Build(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(builds.len(), 1, "one sh orchestration, not one per bin");
        let script = builds[0].args.last().cloned().unwrap_or_default();
        assert_eq!(
            script.matches("build_script_build").count(),
            1,
            "build.rs compiled more than once: {script}"
        );
        for b in ["one", "two"] {
            let binpath = staging.path().join("usr/bin").join(b).display().to_string();
            assert!(
                script.contains(&format!("-o '{binpath}'")),
                "bin {b} not emitted: {script}"
            );
        }
    }

    #[test]
    fn cargo_pkg_version_parts_ignore_build_metadata() {
        let parts = |ver: &str| {
            let m = autobuilder_crate::parse_manifest(&format!(
                "[package]\nname=\"v\"\nversion=\"{ver}\"\n"
            ))
            .unwrap();
            let env = cargo_build_env(&m, "x86_64", "x86_64-unknown-linux-gnu", "/build");
            [
                "CARGO_PKG_VERSION_MAJOR",
                "CARGO_PKG_VERSION_MINOR",
                "CARGO_PKG_VERSION_PATCH",
                "CARGO_PKG_VERSION_PRE",
                "CARGO_PKG_VERSION",
            ]
            .map(|k| env.iter().find(|(kk, _)| kk == k).unwrap().1.clone())
        };
        assert_eq!(parts("1.0.0+meta"), ["1", "0", "0", "", "1.0.0+meta"]);
        assert_eq!(parts("1.0.0-rc1"), ["1", "0", "0", "rc1", "1.0.0-rc1"]);
        assert_eq!(
            parts("0.14.2+wasi-0.2.4"),
            ["0", "14", "2", "", "0.14.2+wasi-0.2.4"]
        );
        assert_eq!(
            parts("2.1.0-beta.2+build.5"),
            ["2", "1", "0", "beta.2", "2.1.0-beta.2+build.5"]
        );
    }

    #[test]
    fn build_env_sets_pkgconfig_discovery() {
        // A `-sys` crate's build.rs (system-deps / pkg_config) must find the
        // staged `.pc` files: PKG_CONFIG_PATH + the system-libs allow flags.
        let m =
            autobuilder_crate::parse_manifest("[package]\nname=\"glib-sys\"\nversion=\"0.22.0\"\n")
                .unwrap();
        let env = cargo_build_env(&m, "x86_64", "x86_64-unknown-linux-gnu", "/build");
        let get = |k: &str| env.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str());
        assert_eq!(
            get("PKG_CONFIG_PATH"),
            Some("/usr/lib/pkgconfig:/usr/share/pkgconfig")
        );
        assert_eq!(get("PKG_CONFIG_ALLOW_SYSTEM_LIBS"), Some("1"));
        assert_eq!(get("PKG_CONFIG_ALLOW_SYSTEM_CFLAGS"), Some("1"));
        assert_eq!(get("SYSTEM_DEPS_BUILD_INTERNAL"), Some("never"));
        // PKG_CONFIG_SYSROOT_DIR must NOT be set (would double-prefix paths).
        assert_eq!(get("PKG_CONFIG_SYSROOT_DIR"), None);
    }
}

#[cfg(test)]
mod props {
    use super::*;
    use proptest::prelude::*;
    use tempfile::TempDir;

    fn manifest_text() -> impl Strategy<Value = String> {
        prop_oneof![
            ".{0,200}",
            (
                "[a-z][a-z0-9_-]{0,12}",
                "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}([-+][a-z0-9.-]{0,8})?",
                prop::collection::vec("\\[\\[bin\\]\\]\nname = \"[a-z]{1,6}\"\n|\\[lib\\]\n|build = \"build.rs\"\n|.{0,30}\n", 0..4),
            )
                .prop_map(|(n, v, extra)| format!(
                    "[package]\nname = \"{n}\"\nversion = \"{v}\"\n{}",
                    extra.concat()
                )),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn arbitrary_manifests_and_layouts_never_panic(
            text in manifest_text(),
            files in prop::collection::vec(
                "src/(lib\\.rs|main\\.rs|bin/[a-z]{1,4}(\\.rs|/main\\.rs|/x|\\.txt))|build\\.rs",
                0..5,
            ),
            crate_type in prop::option::of(prop_oneof![
                Just(RustCrateType::Lib),
                Just(RustCrateType::Bin),
                Just(RustCrateType::Cdylib),
            ]),
        ) {
            let td = TempDir::new().unwrap();
            fs::write(td.path().join("Cargo.toml"), &text).unwrap();
            for f in &files {
                let p = td.path().join(f);
                if let Some(parent) = p.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&p, "fn main() {}\n");
            }
            let staging = TempDir::new().unwrap();
            let env = BuildEnv {
                arch: "x86_64".to_string(),
                staging: staging.path().to_path_buf(),
                rust_crate_type: crate_type,
                ..Default::default()
            };
            let _ = RustcrateProbe.applies(td.path());
            let plan = RustcrateProbe.build_plan(td.path(), &env);
            prop_assert!(plan.phases.iter().any(|p| matches!(p, Phase::Build(_))));
            let _ = RustcrateProbe.check_command(td.path(), &env);
        }
    }
}
