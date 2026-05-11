use pkg_resolve::Closure;

use crate::{Composer, Error, TriggerMode};

/// Drive the shared composition pipeline against a backend.
///
/// Pipeline order (matches `docs/components/compose-core.md` and
/// `docs/design/composition.md`):
///
/// 1. **fetch + verify each `.pkg-meta` signature** -- not wired in
///    the scaffold; today's implementation has no `RepoIndex` /
///    `PayloadStore` plumbing and treats sig-verify as the caller's
///    responsibility. The pipeline reserves the seam for the next
///    chunk.
/// 2. **pull `.pkg-data` by hash, verify per-file hashes** -- same
///    deferral; per-file hashing happens through `pkg-payload` once
///    the seam exists.
/// 3. `composer.write_files(&closure)`.
/// 4. `composer.apply_drops(&closure)`.
/// 5. `composer.run_triggers(mode)`.
/// 6. `composer.finalize()`.
///
/// `mode` is chosen by the caller. FHS install passes `Online`; the
/// three offline backends pass `Prebake`. The pipeline does not pick
/// for the caller -- compose-core's spec calls this out as a
/// per-backend decision.
///
/// Determinism: assuming the backend implementation is itself
/// deterministic, the pipeline does not introduce nondeterminism. No
/// timestamps, no PRNGs, no environment reads.
pub fn compose<C: Composer>(
    mut composer: C,
    closure: Closure,
    mode: TriggerMode,
) -> Result<crate::CompositionOutput, Error> {
    composer.write_files(&closure)?;
    composer.apply_drops(&closure)?;
    let triggers = composer.run_triggers(mode)?;

    let mut out = composer.finalize()?;
    if out.triggers.results.is_empty() {
        out.triggers = triggers;
    }
    Ok(out)
}
