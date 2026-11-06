#![forbid(unsafe_code)]

//! Shared composition pipeline and `Composer` trait for the Ur Project.
//!
//! Composition turns a resolved closure of packages into a deployable
//! shape. Five backends (`compose-fhs`, `compose-slice`, `compose-oci`,
//! `compose-disk`, `compose-squashfs`) implement `Composer` against the
//! same surface. See
//! [`docs/components/compose-core.md`](../../docs/components/compose-core.md)
//! for the spec and [`docs/design/composition.md`](../../docs/design/composition.md)
//! for the pipeline rationale.
//!
//! Verification split:
//!
//! - **Manifest signature** (step 1 of the spec pipeline) is verified
//!   by `compose-core` itself against a caller-supplied trust anchor
//!   before any composer method runs. Implementation lives in
//!   `verify::verify_install_side`.
//! - **Per-file payload hashes** (step 2) are verified by the backend
//!   implementation's own use of `pkg-payload::PayloadReader`
//!   (`extract_to` / `verify_only`) during `write_files`. The trait
//!   keeps the single-argument `write_files(&Closure)` shape; an
//!   `extract_to(Ok)` is the per-file verification signal.

mod error;
mod extract;
mod pipeline;
mod process;
mod staged;
mod state;
mod triggers;
mod verify;

pub use error::Error;
pub use extract::extract_closure;
pub use pipeline::compose;
pub use process::{exit_code, spawn_missing};
pub use staged::{path_within, prebake_staged, staged_paths};
pub use state::{STATE_DIR, compose_context, record_installed, record_roots};
pub use triggers::{PREBAKE_SOURCE_DATE_EPOCH, run_prebake_triggers, run_prebake_triggers_at};

pub use pkg_resolve::{Closure, RepoIndex, Selected};
pub use pkg_state::Roots;
pub use triggers_runner::{STAGED_EPOCH_SECS, TriggerResult};

/// When triggers fire relative to the materialized tree.
///
/// `Online` is the FHS-install case: triggers run on the live system
/// after the transaction commits (pkg-install owns that path). Every
/// offline backend (slice, OCI, disk image, squashfs) uses `Prebake`:
/// triggers run during composition, in a sandbox, against the staged
/// tree, and the generated caches bake into the output. See
/// [`docs/design/composition.md`](../../docs/design/composition.md) for
/// the why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TriggerMode {
    Online,
    Prebake,
}

/// What the trigger phase produced. Wraps the per-rule `TriggerResult`s
/// that `triggers-runner` already returns so backends and the pipeline
/// share a single shape.
#[derive(Debug, Default)]
pub struct TriggerResults {
    pub results: Vec<TriggerResult>,
}

/// The handle a backend hands back at `finalize`. The variant is
/// intentionally minimal in the scaffold -- each backend picks the
/// shape it needs (a directory path for FHS install, an erofs file +
/// signature for slice, an OCI tarball for OCI, a disk-image file +
/// detached signature for disk-image). The shared surface is just
/// "composition succeeded; here is where the result lives."
#[derive(Debug)]
pub struct CompositionOutput {
    /// Free-form filesystem path describing where the composed
    /// artifact ended up. For an FHS install this is the rootfs; for
    /// the offline backends it is the path of the produced file or
    /// directory.
    pub artifact: std::path::PathBuf,
    /// Trigger results produced during composition. `Online` mode
    /// leaves this empty -- the live-system run happens after
    /// `finalize` in pkg-install's online path, not in compose-core.
    pub triggers: TriggerResults,
}

/// The contract every composition backend implements.
///
/// `compose-core` drives this trait through a fixed pipeline (see
/// `compose`); backends focus on the four method bodies. Methods are
/// called in the documented order and never re-entered.
///
/// Invariants every implementation must uphold:
///
/// - `write_files` and `apply_drops` are pure functions of `closure`
///   plus the implementation's own state. Given the same closure and
///   verified inputs, the produced tree is deterministic byte-for-byte
///   (per backend).
/// - Triggers run after `apply_drops` and before `finalize`, in the
///   mode the caller passed to `compose`.
/// - `finalize` consumes the composer; no further mutation is
///   possible.
pub trait Composer {
    /// Write the closure's payload bytes onto the backend's target
    /// (live `/`, staged tree under a tmpdir, OCI layer builder,
    /// disk-image partition, ...). Manifest signatures have already
    /// been verified by `compose-core`; the implementation is
    /// responsible for per-file payload hash verification, typically
    /// via `pkg_payload::PayloadReader::extract_to` (or `verify_only`
    /// for dry-run shapes).
    fn write_files(&mut self, closure: &Closure) -> Result<(), Error>;

    /// Apply the declared drops -- sysusers.d, tmpfiles.d,
    /// systemd-preset, /usr/share/factory contents -- the way the
    /// backend wants. FHS install leaves these for systemd at
    /// activation time; offline backends pre-populate `/etc` and
    /// `/var` from the staged drops so the result is self-contained.
    fn apply_drops(&mut self, closure: &Closure) -> Result<(), Error>;

    /// Run the affected default triggers in `mode`. For `Online`,
    /// implementations should typically return an empty `TriggerResults`
    /// and let pkg-install run triggers against `/` post-commit. For
    /// `Prebake`, run inside the staged tree via `triggers-runner` and
    /// return the per-rule results.
    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error>;

    /// Seal the composition: signing, manifest emission, mount-point
    /// stamping, image-finalize, whatever the backend's output shape
    /// needs. Consumes the composer so the type system enforces
    /// "nothing changes after finalize."
    fn finalize(self) -> Result<CompositionOutput, Error>;
}
