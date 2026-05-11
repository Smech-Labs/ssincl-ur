use pkg_resolve::{Closure, RepoIndex};
use pkg_sign::PublicKey;

use crate::{Composer, Error, TriggerMode, verify};

/// Drive the shared composition pipeline against a backend.
///
/// Pipeline order (matches `docs/components/compose-core.md` and
/// `docs/design/composition.md`):
///
/// 1. **Verify the `.pkg-meta` signature** for every install /
///    upgrade-new manifest. Three checks per manifest: it exists in
///    `repo`, its embedded public key is in `trusted_keys`, and the
///    Ed25519 signature checks out against the manifest's canonical
///    bytes. Implemented in `verify::verify_install_side`. Failure
///    here aborts before any composer mutation.
/// 2. **Per-file payload hash verification.** Bytes flow through the
///    backend's own `pkg-payload` usage during `write_files`, and
///    `pkg-payload::PayloadReader::extract_to` verifies per-file
///    SHA-256 hashes during extraction. compose-core does not
///    duplicate that work; trusting an `extract_to` that returns
///    `Ok(())` is the explicit contract.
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
/// `trusted_keys` is the trust anchor: an explicit list of Ed25519
/// public keys whose signatures the pipeline will accept. Callers
/// populate this from their own trust source (TUF targets, BDFL
/// keystore, sigstore root, ...). compose-core does not fetch keys.
///
/// Determinism: the pipeline is deterministic on top of a
/// deterministic composer. No timestamps, no PRNGs, no environment
/// reads.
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
