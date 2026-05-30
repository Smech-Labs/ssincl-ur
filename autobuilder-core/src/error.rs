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

    #[error("parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("upstream tree {root}: required file {path} not found")]
    TreeMissingRequired { root: PathBuf, path: PathBuf },

    #[error("sources.toml: at least one [[source]] entry is required")]
    SourcesEmpty,

    #[error("sources.toml: source name {name:?} is duplicated")]
    SourcesDuplicateName { name: String },

    #[error("sources.toml: source name must be non-empty")]
    SourcesNameEmpty,

    #[error("sources.toml: source {name:?} url must be a non-empty http(s) URL")]
    SourcesUrlInvalid { name: String },

    #[error(
        "sources.toml: source {name:?} sha256 must be 64 lowercase hex characters"
    )]
    SourcesShaInvalid { name: String },

    #[error(
        "sources.toml: source {name:?} unpack_to {path:?} must be a relative path with no parent components"
    )]
    SourcesUnpackToInvalid { name: String, path: String },

    #[error(
        "sources.toml: source {name:?} sets both an in-tree path and a remote url/sha256; pick one"
    )]
    SourcesLocAmbiguous { name: String },

    #[error(
        "sources.toml: source {name:?} must declare either path (in-tree) or url+sha256 (remote)"
    )]
    SourcesLocIncomplete { name: String },

    #[error(
        "sources.toml: source {name:?} path {path:?} must be a relative path with no parent components"
    )]
    SourcesPathInvalid { name: String, path: String },

    #[error("sources.toml: in-tree source dir {path} not found")]
    IntreeSourceMissing { path: PathBuf },

    #[error("overrides.toml: env key {key:?} contains '=' or NUL")]
    OverridesEnvKeyInvalid { key: String },

    #[error("overrides.toml: env key {key:?} appears more than once")]
    OverridesEnvDuplicate { key: String },

    #[error("overrides.toml: classify rule pattern is empty")]
    OverridesClassifyPatternEmpty,

    #[error("overrides.toml: classify rule target is empty")]
    OverridesClassifyTargetEmpty,

    #[error("overrides.toml: [probe_args] key (probe name) must be non-empty")]
    OverridesProbeArgsProbeEmpty,

    #[error("overrides.toml: [probe_args].{probe:?} contains an empty argument string")]
    OverridesProbeArgsArgEmpty { probe: String },

    #[error("overrides.toml: [probes].disabled entry must be a non-empty probe name")]
    OverridesProbesDisabledNameEmpty,

    #[error("overrides.toml: [build_deps] entry is empty")]
    OverridesBuildDepsNameEmpty,

    #[error("overrides.toml: [stage] bound is empty")]
    OverridesStageValueEmpty,

    #[error("overrides.toml: [build].timeout_secs must be greater than zero")]
    OverridesBuildTimeoutZero,

    #[error("overrides.toml: [package].name is empty")]
    OverridesPackageNameEmpty,

    #[error("overrides.toml: [package].version is empty")]
    OverridesPackageVersionEmpty,

    #[error("overrides.toml: [package].arch is empty")]
    OverridesPackageArchEmpty,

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

    #[error("fetch {url}: {message}")]
    FetchHttp { url: String, message: String },

    #[error("unpack {path}: unknown archive format (no recognized magic bytes)")]
    UnpackUnknownFormat { path: PathBuf },

    #[error("unpack {path}: decompression failed: {message}")]
    UnpackDecompress { path: PathBuf, message: String },

    #[error("unpack {archive}: unsafe entry path {entry:?}")]
    UnpackUnsafePath { archive: PathBuf, entry: PathBuf },

    #[error(
        "probes {probe_a:?} and {probe_b:?} both claim ownership of pattern {pattern:?}"
    )]
    ProbeOverlap {
        probe_a: String,
        probe_b: String,
        pattern: String,
    },

    #[error("build failed for probe {probe:?}: {message}")]
    BuildFailed { probe: String, message: String },

    #[error(
        "empty install: the build produced no regular files or symlinks (at most empty directories) -- probes that ran: {probes:?}. Either no build-system probe matched the source tree, or the install phase is a no-op. Auto-installed pkg-licenses do not count as package content."
    )]
    EmptyInstall { probes: Vec<String> },

    #[error("license discovery failed: {message}")]
    LicenseDiscovery { message: String },

    #[error(
        "package metadata field {field:?} could not be resolved (no probe reported it, sources URL didn't yield it, tree basename didn't match a known shape, and overrides.toml [package] did not set it)"
    )]
    MissingPackageMetadata { field: &'static str },

    #[error("emit payload {path}: {message}")]
    EmitPayload { path: String, message: String },
}
