use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("spk {path}: {source}")]
    Spk {
        path: PathBuf,
        #[source]
        source: spk_dir::Error,
    },

    #[error("{root}: has both recipe.toml and spk/; a recipe uses exactly one")]
    RecipeBothFormats { root: PathBuf },

    #[error("{root}: spk/ migration would change the recipe ({detail}); nothing was changed")]
    SpkMigrateMismatch { root: PathBuf, detail: String },

    #[error("upstream tree {root}: required file {path} not found")]
    TreeMissingRequired { root: PathBuf, path: PathBuf },

    #[error("recipe.toml: [recipe].name must be non-empty")]
    RecipeNameEmpty,

    #[error("recipe.toml: [recipe].version must be non-empty")]
    RecipeVersionEmpty,

    #[error("recipe.toml: [recipe].name {name:?} must be [A-Za-z0-9_+-]")]
    RecipeNameInvalid { name: String },

    #[error("recipe.toml: [recipe].version {version:?} must not contain whitespace, control characters or '/'")]
    RecipeVersionInvalid { version: String },

    #[error("recipe.toml: [recipe].arch, when set, must be non-empty")]
    RecipeArchEmpty,

    #[error("recipe {name:?}: [recipe].license_hint is required (empty or absent)")]
    RecipeLicenseHintMissing { name: String },

    #[error("recipe.toml: at least one [[source]] entry is required")]
    SourcesEmpty,

    #[error("recipe.toml: [[source]] name {name:?} is duplicated")]
    SourcesDuplicateName { name: String },

    #[error("recipe.toml: [[source]] name must be non-empty")]
    SourcesNameEmpty,

    #[error("recipe.toml: [[source]] {name:?} url must be a non-empty http(s) URL")]
    SourcesUrlInvalid { name: String },

    #[error("recipe.toml: [[source]] {name:?} sha256 must be 64 lowercase hex characters")]
    SourcesShaInvalid { name: String },

    #[error("recipe.toml: [[source]] {name:?} has an invalid rolling spec: {reason}")]
    SourcesRollingInvalid { name: String, reason: String },

    #[error("rolling source: cannot resolve the newest release from {url}: {reason}")]
    RollingUnresolved { url: String, reason: String },

    #[error(
        "recipe.toml: [[source]] {name:?} unpack_to {path:?} must be a relative path with no parent components"
    )]
    SourcesUnpackToInvalid { name: String, path: String },

    #[error(
        "recipe.toml: [build] subdir {path:?} must be a relative path with no parent components"
    )]
    BuildSubdirInvalid { path: String },

    #[error(
        "recipe.toml: [[source]] {name:?} sets both an in-tree path and a remote url/sha256; pick one"
    )]
    SourcesLocAmbiguous { name: String },

    #[error(
        "recipe.toml: [[source]] {name:?} must declare either path (in-tree) or url+sha256 (remote)"
    )]
    SourcesLocIncomplete { name: String },

    #[error(
        "recipe.toml: [[source]] {name:?} path {path:?} must be a relative path with no parent components"
    )]
    SourcesPathInvalid { name: String, path: String },

    #[error("recipe.toml: in-tree source dir {path} not found")]
    IntreeSourceMissing { path: PathBuf },

    #[error("recipe.toml: [[patch]] file must be non-empty")]
    PatchFileEmpty,

    #[error(
        "recipe.toml: [[patch]] file {file:?} must be a relative path with no parent components"
    )]
    PatchFileInvalid { file: String },

    #[error("recipe.toml: [env] key {key:?} contains '=' or NUL")]
    EnvKeyInvalid { key: String },

    #[error(
        "recipe.toml: [env] key {key:?} is reproducibility-reserved (LC_ALL/LANG/TZ/PATH/HOME/DESTDIR/RANLIB/SOURCE_DATE_EPOCH)"
    )]
    EnvKeyReserved { key: String },

    #[error("recipe.toml: [env] key {key:?} ops table is empty (set at least one of erase/prepend/append)")]
    EnvOpsEmpty { key: String },

    #[error("recipe.toml: [classify] rule pattern is empty")]
    ClassifyPatternEmpty,

    #[error("recipe.toml: [classify] rule target is empty")]
    ClassifyTargetEmpty,

    #[error("recipe.toml: [classify].arch_neutral entry must be a non-empty glob")]
    ArchNeutralPatternEmpty,

    #[error("recipe.toml: [classify].arch_neutral pattern {pattern:?} matched no staged regular file")]
    ArchNeutralUnmatched { pattern: String },

    #[error("recipe.toml: [classify].arch_specific entry must be a non-empty glob")]
    ArchSpecificPatternEmpty,

    #[error("recipe.toml: [classify].arch_specific pattern {pattern:?} matched no staged regular file")]
    ArchSpecificUnmatched { pattern: String },

    #[error("recipe.toml: [package].exclude entry must be a non-empty glob")]
    PackageExcludeEmpty,

    #[error("recipe.toml: [build].strip_exclude entry must be a non-empty glob")]
    BuildStripExcludeEmpty,

    #[error("recipe.toml: [build].strip_exclude pattern {pattern:?} matched no ELF file the strip pass saw")]
    StripExcludeUnmatched { pattern: String },

    #[error("recipe.toml: [probe_args] key (probe name) must be non-empty")]
    ProbeArgsProbeEmpty,

    #[error("recipe.toml: [probe_args].{probe:?} contains an empty argument string")]
    ProbeArgsArgEmpty { probe: String },

    #[error("recipe.toml: [probes].disabled entry must be a non-empty probe name")]
    ProbesDisabledNameEmpty,

    #[error("recipe.toml: [probes].preferred must be a non-empty probe name")]
    ProbesPreferredEmpty,

    #[error(
        "recipe.toml: [probes].preferred names {probe:?}, which does not apply to this source tree (not detected, or disabled)"
    )]
    PreferredProbeNotApplying { probe: String },

    #[error("recipe.toml: [build_deps] entry is empty")]
    BuildDepsNameEmpty,

    #[error("recipe.toml: [build].timeout_secs must be greater than zero")]
    BuildTimeoutZero,

    #[error("recipe.toml: [[permissions]] path must be a non-empty absolute path, got {path:?}")]
    PermissionPathInvalid { path: String },

    #[error("recipe.toml: [[permissions]] mode {mode:?} for {path} must be octal in 0..=7777")]
    PermissionModeInvalid { path: String, mode: String },

    #[error("recipe.toml: [[permissions]] path {path} is listed more than once")]
    PermissionPathDuplicated { path: String },

    #[error("recipe.toml: [[permissions]] path {path} matched no staged file")]
    PermissionPathNotStaged { path: String },

    #[error("recipe.toml: [build].makefile must be a non-empty filename")]
    BuildMakefileEmpty,

    #[error("recipe.toml: [build].post_install entries must be non-empty shell snippets")]
    BuildPostInstallEmpty,

    #[error("recipe.toml: [rust.cdylib] requires [rust].crate_type = \"cdylib\"")]
    RustCdylibWithoutCrateType,

    #[error("recipe.toml: [rust.cdylib].{field} must be non-empty")]
    RustCdylibFieldEmpty { field: &'static str },

    #[error("recipe.toml: [check].command must be a non-empty program path")]
    CheckCommandEmpty,

    #[error("recipe.toml: [check].required = true contradicts enabled = false")]
    CheckRequiredButDisabled,

    #[error("recipe.toml: [check].cwd must be a non-empty path")]
    CheckCwdEmpty,

    #[error("recipe.toml: [check].cwd has no effect without [check].command")]
    CheckCwdWithoutCommand,

    #[error("recipe.toml: [check].runner '{0}' is not a known runner")]
    CheckRunnerUnknown(String),

    #[error("patches: {0}")]
    Patches(#[from] autobuilder_patch::Error),

    #[error("two probes share the name {name:?}")]
    ProbeDuplicateName { name: String },

    #[error("sha256 mismatch for {path}: expected {expected}, got {actual}")]
    Sha256Mismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

    #[error("cache path: {sha256:?} is not a 64-char lowercase-hex sha256")]
    CacheShaInvalid { sha256: String },

    #[error("fetch {url}: {message}")]
    FetchHttp { url: String, message: String },

    #[error("fetch {url}: response body exceeds the {limit}-byte cap")]
    FetchTooLarge { url: String, limit: u64 },

    #[error("unpack {path}: unknown archive format (no recognized magic bytes)")]
    UnpackUnknownFormat { path: PathBuf },

    #[error("unpack {path}: decompression failed: {message}")]
    UnpackDecompress { path: PathBuf, message: String },

    #[error("unpack {path}: decompressed size exceeds the {limit}-byte cap (compression bomb?)")]
    UnpackTooLarge { path: PathBuf, limit: u64 },

    #[error("unpack {archive}: unsafe entry path {entry:?}")]
    UnpackUnsafePath { archive: PathBuf, entry: PathBuf },

    #[error("build failed for probe {probe:?}: {message}")]
    BuildFailed { probe: String, message: String },

    #[error(
        "empty install: the build produced no regular files or symlinks (at most empty directories) -- probes that ran: {probes:?}. Either no build-system probe matched the source tree, or the install phase is a no-op. Auto-installed pkg-licenses do not count as package content."
    )]
    EmptyInstall { probes: Vec<String> },

    #[error(
        "package {name:?} builds a rustlib-only crate library (a `rustlib` subpackage, no `bin`) so it must be named with a `rust-` prefix (e.g. `rust-{name}`) to namespace it away from non-Rust packages -- see docs/design/rust-packaging.md"
    )]
    RustlibPackageNaming { name: String },

    #[error("license discovery failed: {message}")]
    LicenseDiscovery { message: String },

    #[error("emit payload {path}: {message}")]
    EmitPayload { path: String, message: String },

    #[error(
        "/usr-merge violation: package {package:?} ships {path:?}, which lands on the filesystem-owned symlink {symlink:?}. The Ur Project is /usr-native; install under /usr (e.g. force --bindir=/usr/bin --sbindir=/usr/sbin) rather than into the merge-dir symlinks."
    )]
    UsrMergeViolation {
        package: String,
        path: String,
        symlink: String,
    },

    #[error(
        "manifest policy: package {package:?} ships {count} path(s) that violate a deny rule: {paths}. Install under the FHS layout (/usr, not /usr/local or /opt) by fixing the build prefix. (Install turds like .la / perllocal.pod / .packlist are dropped automatically or via [package] exclude, not denied.)"
    )]
    ManifestPolicy {
        package: String,
        count: usize,
        paths: String,
    },

    #[error("overrides.lua ({script}) failed: {source}")]
    LuaClassify {
        script: String,
        #[source]
        source: pkg_lua::Error,
    },

    #[error(
        "overrides.lua ({script}): emit_package({name:?}) referenced path {path:?}, which was not found in this build's staged file list"
    )]
    LuaClassifyUnknownPath {
        script: String,
        name: String,
        path: String,
    },

    #[error("overrides.lua ({script}): {path:?} claimed by both emit_package({first:?}) and emit_package({second:?})")]
    LuaClassifyDuplicateClaim {
        script: String,
        path: String,
        first: String,
        second: String,
    },

    #[error("overrides.lua ({script}): emit_package({name:?}) is not a valid subpackage name: {reason}")]
    LuaClassifyBadName {
        script: String,
        name: String,
        reason: &'static str,
    },
}
