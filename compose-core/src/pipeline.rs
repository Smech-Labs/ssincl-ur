use pkg_resolve::{Closure, RepoIndex};
use pkg_sign::PublicKey;

use crate::{Composer, Error, TriggerMode, verify};

/// Verifies every install-side manifest signature against `trusted_keys`
/// before any composer method runs; per-file payload hashes are the
/// backend's `pkg_payload` extract.
pub fn compose<C: Composer>(
    mut composer: C,
    closure: Closure,
    mode: TriggerMode,
    repo: &RepoIndex,
    trusted_keys: &[PublicKey],
) -> Result<crate::CompositionOutput, Error> {
    verify::verify_install_side(&closure, repo, trusted_keys)?;

    composer.write_files(&closure)?;
    composer.apply_drops(&closure)?;
    let triggers = composer.run_triggers(mode)?;

    let mut out = composer.finalize()?;
    if out.triggers.results.is_empty() {
        out.triggers = triggers;
    }
    Ok(out)
}
