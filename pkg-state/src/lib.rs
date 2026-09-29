//! Transactional metadata store for installed packages.
//!
//! ### What's not in here (yet)
//!
//! - **A transaction ledger.** This crate records what IS installed, never
//!   what WAS. The `journal` module is crash recovery only: a `plan.toml`
//!   naming the adds and removes in flight, plus an applied marker, discarded
//!   once the transaction settles. It is deliberately not a history -- it
//!   carries no timestamp, no outcome, and no digests, and it is gone by the
//!   time anyone could ask.
//!
//!   The consequence is that "undo my last transaction" is unanswerable
//!   locally. Reverting a package is already fully expressible -- see
//!   `pkg_resolve::Goal::Converge` -- but converging needs a point to converge
//!   ONTO, and after a commit nothing on the machine remembers which digests
//!   were installed an hour ago. A repo-side pin snapshot answers "what did
//!   the distro ship on Tuesday"; only a ledger answers "what did THIS machine
//!   have before I touched it", which is the more common question and works
//!   offline.
//!
//!   Shape, when it is built: append-only, one bounded and prunable record per
//!   committed transaction, holding the transaction id, wall-clock time, and
//!   the (id, digest) pairs on both sides of every add, remove, and
//!   replacement. Digests, not N-V-Rs -- two repos publish the same N-V-R with
//!   different payloads, so an N-V-R does not identify what was installed.
//!   Pruning the ledger sets how far back a local revert can reach, so the
//!   retention bound is a policy knob, not an implementation detail. See
//!   `docs/design/downgrades.md`, which already recommends this under the name
//!   "local transaction ledger".
//!
//!   It must not become a rollback engine. The ledger only answers what was
//!   installed; deciding to go back there is `pkg-cli`'s call and applying it
//!   is `pkg-install`'s, through the same plan/apply path as any other
//!   transaction.
//!
//! - **Holds.** Nothing here persists a hold, so `pkg_resolve::Goal::Hold` has
//!   no durable source. Whether holds even belong in the state root or in
//!   `/etc/pkg` alongside the repo config is open; see `pkg-cli`'s
//!   `common::repos`.

#![forbid(unsafe_code)]

mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod id;
mod index;
mod journal;
mod lock;
mod roots;
mod state;
mod transaction;

pub use error::Error;
pub use id::PackageId;
pub use roots::Roots;
pub use state::State;
pub use transaction::Transaction;

pub fn open(root: &std::path::Path) -> Result<State, Error> {
    State::open(root)
}

/// Open for reading without touching the store: no lock, no writes, and the
/// last coherent committed state rather than whatever the tree happens to
/// hold mid-commit. See [`State::open_readonly`]. This is what a command that
/// only answers questions should call, so it works for an unprivileged user.
pub fn open_readonly(root: &std::path::Path) -> Result<State, Error> {
    State::open_readonly(root)
}

const INSTALLED_DIR: &str = "installed";
const STAGING_DIR: &str = "installed.staging";
const INDEX_DIR: &str = "index";
const MANIFEST_FILE: &str = "manifest.toml";
const ROOTS_FILE: &str = "roots.toml";
const LOCK_FILE: &str = ".lock";
