use std::path::PathBuf;

use pkg_format::Manifest;

/// An operator SPDX reference text this build used to identify one of its
/// own licenses. Surfaced so the dispatcher can pin it in the buildroot
/// record's `[[license_ref]]` and publish the text content-addressed -- the
/// used-subset of the license corpus, the input that makes the emitted
/// `[license]` section (and any identification-gated license file)
/// reproducible offline. Bundled templates are excluded (already covered by
/// `env_fingerprint`); see `docs/design/buildroot-attestation.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsedLicenseRef {
    pub spdx: String,
    pub sha256: String,
    /// The reference text bytes, so the caller can publish the blob without
    /// re-reading the (possibly since-mutated) operator corpus.
    pub text: Vec<u8>,
}

/// What a successful autobuilder run produces.
///
/// One `Manifest` per emitted subpackage. Each payload pairs the
/// canonical `.pkg-data` path the pipeline assigns it with an on-disk
/// temp file holding the `tar.zst` blob -- the bytes are streamed to
/// disk during emit (a full-tree debug payload can be tens of GB), not
/// buffered in memory. The temp files live under the run's work_root
/// and survive until the work dir is reaped. Warnings are non-fatal
/// observations (license low-confidence, classify rule that matched
/// nothing, etc.) the caller may surface to the maintainer.
#[derive(Debug, Clone, Default)]
pub struct BuildResult {
    pub manifests: Vec<Manifest>,
    pub payloads: Vec<(PathBuf, PathBuf)>,
    pub warnings: Vec<Warning>,
    /// Operator license-reference texts this build used (schema-2
    /// `[[license_ref]]` inputs). Empty when no reference corpus was
    /// supplied or every discovered license was bundled.
    pub license_refs: Vec<UsedLicenseRef>,
    /// The package-check command to run after the reproducibility gate,
    /// pre-rendered but NOT executed by `run` (so a flaky suite never
    /// perturbs the build or the byte-compare). The caller -- the
    /// dispatcher worker -- runs it once against the retained build tree
    /// via [`run_check`](crate::run_check). `None` when the recipe
    /// disables checks or the winning probe declares no suite. See
    /// docs/design/package-testing.md.
    pub check: Option<CheckPlanned>,
}

/// A rendered-but-not-run package check: the winning probe's name (for
/// diagnostics), the detected/forced test runner (the result-parser
/// dispatch key), and the sandbox-ready check command and its build context.
#[derive(Debug, Clone)]
pub struct CheckPlanned {
    pub probe: String,
    /// Parser dispatch key from [`crate::check_detect`] -- the build-probe
    /// default, an auto-detected runner (gtest), or a `[check].runner`
    /// force-pick. Usually equals `probe` for build-system checks.
    pub runner: String,
    pub plan: pkg_build::CheckPlan,
    /// Seccomp deny action resolved for this package (recipe `[build]
    /// seccomp` over the dispatch.toml fleet default). The check run --
    /// dominated by test-suite binaries that poke un-allowlisted syscalls
    /// -- honors it just like the build phases did.
    pub seccomp: pkg_build::SeccompDenyAction,
}

/// A non-fatal observation surfaced from a run.
///
/// `kind` is a short stable token (`"license-low-confidence"`,
/// `"classify-rule-unused"`, ...) so consumers can filter; `message`
/// is the human-readable detail. Adding new variants is purely
/// additive on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub kind: String,
    pub message: String,
}

impl Warning {
    pub fn new<K: Into<String>, M: Into<String>>(kind: K, message: M) -> Self {
        Warning {
            kind: kind.into(),
            message: message.into(),
        }
    }
}
