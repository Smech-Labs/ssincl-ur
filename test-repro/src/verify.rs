use pkg_build::BuildPlan;

use crate::error::Error;
use crate::report::ReproReport;

/// Default number of rebuilds when callers don't specify N. Three is the
/// spec minimum -- two rebuilds catch coin-flip nondeterminism, three
/// catches a wider class of state-dependent drift.
pub const DEFAULT_N_REBUILDS: u32 = 3;

/// Minimum accepted N. `verify_repro` rejects smaller values with
/// `Error::InsufficientRebuilds` before doing any work.
pub const MIN_N_REBUILDS: u32 = 3;

/// Run `plan` N times in fresh sandboxes with distinct scratch dirs and
/// byte-compare the resulting staging trees.
///
/// Returns `Ok(ReproReport { deterministic: true, .. })` when every
/// rebuild's output is byte-identical, or `Ok(ReproReport { deterministic:
/// false, mismatches })` with per-file SHA-256 differences when drift is
/// observed. Returns `Err` only for setup/launch failures (e.g. plan
/// validation, sandbox spawn).
///
/// Scaffold: currently returns `Error::NotImplemented("verify_repro")` for
/// any valid N. The N-bound check is wired so the public contract is
/// observable to early callers and tests.
pub fn verify_repro(plan: &BuildPlan, n_rebuilds: u32) -> Result<ReproReport, Error> {
    if n_rebuilds < MIN_N_REBUILDS {
        return Err(Error::InsufficientRebuilds {
            min: MIN_N_REBUILDS,
            got: n_rebuilds,
        });
    }
    let _ = plan;
    Err(Error::NotImplemented("verify_repro"))
}
