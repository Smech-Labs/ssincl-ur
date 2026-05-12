use crate::error::Error;
use crate::probe::Probe;
use crate::result::BuildResult;
use crate::tree::UpstreamTree;

/// Opaque private-key handle for signing emitted manifests.
///
/// Scaffold placeholder. Once `pkg-sign` exposes its private-key
/// type, this becomes a re-export and `run()` learns to dispatch the
/// signature step through it. Until then, `run()` only accepts
/// `None` and returns `Error::NotImplemented`.
#[derive(Debug)]
pub struct PrivateKey;

/// End-to-end autobuilder pipeline.
///
/// Scaffold: returns `Error::NotImplemented`. The full pipeline
/// shape per `docs/components/autobuilder-core.md` is:
///
/// ```text
/// fetch sources -> verify sha256 -> unpack
///   -> apply pre-probe patches
///   -> probe (every probe runs; non-overlap checked)
///   -> apply build patches
///   -> run build plans in pkg-sandbox via pkg-build
///   -> apply post-build patches
///   -> classify staging output via autobuilder-classify
///   -> license discovery via autobuilder-license
///   -> emit signed pkg-meta manifests
/// ```
///
/// `probes` is a caller-supplied slice rather than an internal
/// registry: autobuilder-core owns the `Probe` trait, so depending
/// on every probe crate to materialize a default set would invert
/// the dependency direction and create a cycle. The runner
/// (`pr-autobuilder-runner`) composes the probe set and hands it
/// in; tests pass small stub sets directly.
///
/// Each stage will land in its own commit; this stub exists so the
/// public API surface is fixed early and downstream callers
/// (`pr-autobuilder-runner`, `signing-farm-controller`,
/// `upstream-watcher`, `submission-ui`) can compile against it.
pub fn run(
    _tree: &UpstreamTree,
    _probes: &[Box<dyn Probe>],
    _signing_key: Option<&PrivateKey>,
) -> Result<BuildResult, Error> {
    Err(Error::NotImplemented)
}
