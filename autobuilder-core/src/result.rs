use std::path::PathBuf;

use pkg_format::Manifest;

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
