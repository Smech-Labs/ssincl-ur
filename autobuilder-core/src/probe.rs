use std::path::{Path, PathBuf};

use pkg_build::{BuildPlan, Command};

/// A glob-shaped owned-file claim. Pattern shape mirrors the
/// `autobuilder-classify` glob alphabet (`*`, `**`, literal segments)
/// so probe claims and classify rules are written in the same
/// language. autobuilder-core uses these only for non-overlap checks
/// across applying probes -- it does not classify with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern(pub String);

impl PathPattern {
    pub fn new<S: Into<String>>(p: S) -> Self {
        PathPattern(p.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Environment a probe gets to inspect when it builds its plan.
///
/// Intentionally small. autobuilder-core fills this from the
/// `UpstreamTree` (overrides supply extra env / extra deps) and the
/// host toolchain inventory. Probes treat it as read-only.
#[derive(Debug, Clone, Default)]
pub struct BuildEnv {
    /// Extra environment variables the overrides asked for. Layered
    /// after probe defaults; reproducibility-reserved keys (pkg-build's
    /// runner-owned set plus SOURCE_DATE_EPOCH -- see
    /// `recipe::is_reserved_env_key`) are rejected at override-parse
    /// time, not here.
    pub extra_env: Vec<(String, String)>,

    /// Ops-table `[env]` entries (the `KEY = { erase/prepend/append }`
    /// form). Unlike `extra_env`, these edit the inherited value rather
    /// than replacing it; resolved in `probe_policy::compose_env`
    /// against the probe default (or, for the flag triplet, the repro
    /// default tail). Floors are appended after and always win.
    pub env_ops: Vec<(String, crate::recipe::EnvOps)>,

    /// Source-date-epoch the autobuilder pins for this run. Probes
    /// must propagate this verbatim into their `BuildPlan::env`.
    pub source_date_epoch: u64,

    /// The resolved `[recipe]` identity this build is for, rendered as
    /// `$pkg_name` / `$pkg_version` / `$pkg_release` and exported by
    /// `[env.always]`. `source_date_epoch` above is a hash of exactly
    /// these three, so a build that needs the release *itself* -- not
    /// merely something that moves with it -- reads it here.
    ///
    /// Flat strings rather than `pipeline::PackageIdentity`: that type
    /// also carries an `arch`, and `BuildEnv::arch` below is the
    /// authoritative one. `pkg_release` is a string because it is only
    /// ever substituted into a template.
    pub pkg_name: String,
    pub pkg_version: String,
    pub pkg_release: String,

    /// Target architecture (e.g. `"x86_64"`). Authoritative; probes
    /// must not infer from the host.
    pub arch: String,

    /// Absolute path to the staging root that the install phase
    /// populates (`DESTDIR=<staging>`). The pipeline owns the
    /// directory; probes only need to know the path to emit
    /// install-phase commands.
    pub staging: PathBuf,

    /// Optional pre-assembled sysroot. When `Some(path)`, probes
    /// thread it into the `BuildPlan::sysroot` field they emit so
    /// `pkg-sandbox` bind-mounts `<sysroot>/usr` and `<sysroot>/etc`
    /// into the sandbox. `None` means "use the host's toolchain"
    /// (only valid in stage0 / dev / scratch contexts).
    pub sysroot: Option<PathBuf>,

    /// Probe-specific extra arguments from recipe.toml
    /// `[probe_args].<this-probe>`. Already filtered to this
    /// probe's name by the pipeline. Probes append these verbatim
    /// to their Configure phase command (cmake: `-D...`,
    /// autotools: `--enable-...`, meson: `-D...`, etc.) so
    /// real-world packages can be tuned without forking the probe
    /// crate. Empty by default.
    pub probe_args: Vec<String>,

    /// Library directory name for the assembled sysroot (typically
    /// `"lib"`, or `"lib64"` for a legacy multilib filesystem).
    /// Probes thread this into their `--libdir` /
    /// `-DCMAKE_INSTALL_LIBDIR` / equivalent flags so installed files
    /// land in the directory the `filesystem` recipe declared.
    ///
    /// Populated by the pipeline via [`detect_libdir`] from
    /// [`Self::sysroot`]; defaults to `"lib"` (the canonical libdir)
    /// when no sysroot is present. Test fixtures that don't care can
    /// use `"lib"`.
    pub libdir: String,

    /// When true, probes invoke the underlying build system
    /// serially (no `-jN`). Off by default: probes pick a
    /// parallelism level appropriate for the tier (autotools
    /// defaults to `-j4`). Designer flips this to true on a
    /// `FailRepro` verdict via the `repro-retry-serial`
    /// curated mutation rule and retries; if the retry still
    /// races, parallel make wasn't the cause.
    pub serial: bool,

    /// When true (the default), probes that opt into the floor
    /// (`inject_floor` in the policy: autotools, cmake, meson) append
    /// the `toolchain-flags.md` SECURITY set (FORTIFY, stack/CF
    /// protection, relro/now) to CFLAGS/CXXFLAGS/LDFLAGS. A recipe sets
    /// `[build] hardening = false` to opt out -- the escape hatch for
    /// the bootstrap toolchain core (glibc/gcc, which cannot FORTIFY/CET
    /// themselves). The ISA/opt baseline is unaffected. The pipeline
    /// fills this from the recipe; it defaults to off only for bare
    /// `BuildEnv` literals that predate the field.
    pub hardening: bool,

    /// The **host** path to the unpacked source tree. `source_tree` passed to
    /// `build_plan` is the *in-sandbox* view (`/build`), correct for baking
    /// into build commands but not readable on the host at plan time. A probe
    /// that must READ source content while planning (the rustcrate probe reads
    /// `Cargo.toml`) uses this host path instead. `None` for bare `BuildEnv`
    /// literals and detect-only contexts. Data read here (crate name, deps)
    /// must not leak host paths into the emitted plan.
    pub host_source_tree: Option<PathBuf>,

    /// Recipe `[rust].features` -- crate features the rustcrate probe enables
    /// on top of the default set. Empty for non-Rust recipes.
    pub rust_features: Vec<String>,

    /// Recipe `[rust].default_features` INVERTED, so a bare `BuildEnv` literal
    /// (all-`Default`) keeps cargo's default-features-on behavior. `true` only
    /// when a recipe set `[rust] default_features = false`.
    pub rust_no_default_features: bool,

    /// The staged Rust toolchain's `version-release`, folded into every crate's
    /// metadata token so a `rust` bump (rustc epoch) flips every crate's ABI.
    /// Empty for non-Rust builds and bare `BuildEnv` literals.
    pub rustc_version: String,

    /// Recipe `[rust].crate_type` -- see [`crate::recipe::RustCrateType`].
    /// `None` for non-Rust recipes and Rust recipes that leave lib-vs-bin
    /// routing to the rustcrate probe's own auto-detection.
    pub rust_crate_type: Option<crate::recipe::RustCrateType>,

    /// Recipe `[rust.cdylib]` -- versioned shared-object naming for a cdylib
    /// build. `Some` emits `lib<name>.so.<version>` + soname + symlink chain;
    /// `None` leaves the bare `lib<crate>.so`.
    pub rust_cdylib: Option<crate::recipe::CdylibNaming>,

    /// Recipe `[rust].dep_externs` -- per-dependency `--extern` import-name
    /// overrides (`<dep package ident> -> <import ident>`) for deps whose crate
    /// (lib) name differs from the package name. Empty for non-Rust recipes and
    /// the common case where every dependency's lib name matches its package
    /// name.
    pub rust_dep_externs: std::collections::BTreeMap<String, String>,
}

/// Decide the libdir name for the assembled sysroot, by reading the
/// shape the `filesystem` recipe materialized. The Ur Project is lib-only:
/// the filesystem ships `/usr/lib` as the single real libdir and
/// `/usr/lib64` as a symlink into it, so this returns `"lib"`. A
/// legacy multilib filesystem that shipped a real `/usr/lib64` (with
/// `/usr/lib` absent or a symlink) would still get `"lib64"`. The
/// mechanism doesn't decide; it reads what the recipe declared.
///
/// Rule:
/// 1. `<sysroot>/usr/lib` is a real directory (not a symlink)   -> `"lib"`.
/// 2. `<sysroot>/usr/lib64` is a real directory (not a symlink) -> `"lib64"`.
/// 3. Otherwise (no sysroot, neither dir exists, both symlinks)  -> `"lib"`.
///
/// The fallback is `lib` because no current package installs to
/// `lib64`; lib is the canonical libdir. Callers who want stricter
/// behaviour (error on missing sysroot, error when both are
/// symlinks) can layer that on top.
pub fn detect_libdir(sysroot: Option<&Path>) -> String {
    let Some(root) = sysroot else {
        return "lib".to_string();
    };
    if is_real_dir(&root.join("usr/lib")) {
        return "lib".to_string();
    }
    if is_real_dir(&root.join("usr/lib64")) {
        return "lib64".to_string();
    }
    "lib".to_string()
}

fn is_real_dir(p: &Path) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(m) => m.file_type().is_dir(),
        Err(_) => false,
    }
}

/// Build-system detector. Each `autobuilder-probe-*` crate exposes
/// `pub fn probe() -> impl Probe`. Implementors hand back a value
/// (typically a unit struct or small config struct) that the
/// pipeline keeps for the duration of one autobuilder run.
pub trait Probe: Send + Sync {
    /// Stable identifier (e.g. `"autotools"`). Appears in error
    /// messages, manifest provenance, and overlap diagnostics.
    fn name(&self) -> &str;

    /// Does this probe apply to the unpacked source tree?
    /// Implementations MUST be precise: returning `true` is a
    /// commitment that `build_plan` will succeed (modulo upstream
    /// bugs).
    fn applies(&self, source_tree: &Path) -> bool;

    /// Files this probe claims responsibility for in the staging
    /// tree after `build_plan` runs. Used for the cross-probe
    /// non-overlap check; the pipeline rejects multi-probe overlap
    /// unless an override resolves it.
    fn owned_files(&self, source_tree: &Path) -> Vec<PathPattern>;

    /// Build plan for this source tree under the given environment.
    /// Must be deterministic: identical inputs -> identical output
    /// bytes when serialized.
    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan;

    /// A post-gate, non-fatal check command for a probe whose test harness is
    /// dynamic and cannot be expressed as static `[probe.<name>.check]` config
    /// -- the rustcrate probe's `rustc --test`, which needs the same computed
    /// `--extern` links as the build. Default `None`; config-driven probes
    /// keep using their config table. The pipeline consults this only when
    /// neither a recipe `[check].command` nor a config check applies.
    fn check_command(&self, _source_tree: &Path, _env: &BuildEnv) -> Option<Command> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn detect_libdir_none_sysroot_falls_back_to_lib() {
        assert_eq!(detect_libdir(None), "lib");
    }

    #[test]
    fn path_pattern_as_str_round_trips() {
        assert_eq!(PathPattern::new("usr/lib/*.so").as_str(), "usr/lib/*.so");
    }

    #[test]
    fn detect_libdir_returns_lib64_when_only_usr_lib64_is_real_dir() {
        // Legacy multilib filesystem: real /usr/lib64, no real /usr/lib.
        let td = TempDir::new().unwrap();
        std::fs::create_dir_all(td.path().join("usr/lib64")).unwrap();
        assert_eq!(detect_libdir(Some(td.path())), "lib64");
    }

    #[test]
    fn detect_libdir_returns_lib_when_usr_lib64_is_symlink_and_usr_lib_is_real() {
        // The Ur Project lib-only layout: real /usr/lib, /usr/lib64 -> lib.
        let td = TempDir::new().unwrap();
        std::fs::create_dir_all(td.path().join("usr/lib")).unwrap();
        symlink("lib", td.path().join("usr/lib64")).unwrap();
        assert_eq!(detect_libdir(Some(td.path())), "lib");
    }

    #[test]
    fn detect_libdir_falls_back_to_lib_when_neither_dir_present() {
        let td = TempDir::new().unwrap();
        std::fs::create_dir_all(td.path().join("usr")).unwrap();
        assert_eq!(detect_libdir(Some(td.path())), "lib");
    }

    #[test]
    fn detect_libdir_falls_back_to_lib_when_both_are_symlinks() {
        // Degenerate layout (no filesystem recipe yet): nothing to
        // decide from. Default to the canonical lib.
        let td = TempDir::new().unwrap();
        std::fs::create_dir_all(td.path().join("usr")).unwrap();
        // Both symlinks point at nonexistent targets -- still symlinks,
        // still not real dirs.
        symlink("nowhere", td.path().join("usr/lib")).unwrap();
        symlink("nowhere", td.path().join("usr/lib64")).unwrap();
        assert_eq!(detect_libdir(Some(td.path())), "lib");
    }

    #[test]
    fn detect_libdir_prefers_lib_when_both_are_real_dirs() {
        // lib is canonical; the detector checks lib first.
        let td = TempDir::new().unwrap();
        std::fs::create_dir_all(td.path().join("usr/lib")).unwrap();
        std::fs::create_dir_all(td.path().join("usr/lib64")).unwrap();
        assert_eq!(detect_libdir(Some(td.path())), "lib");
    }
}
