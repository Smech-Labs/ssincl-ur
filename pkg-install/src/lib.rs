#![forbid(unsafe_code)]

//! Transaction engine for urlinux: plan + apply over the resolver,
//! payload, state, gc, and triggers crates. See
//! [`docs/components/pkg-install.md`](../../docs/components/pkg-install.md)
//! for the authoritative spec and
//! [`docs/design/install.md`](../../docs/design/install.md) for the
//! install model (no scriptlets; pure declarative).
//!
//! This is the scaffold. Public types are locked in; `Engine::apply`
//! returns `Error::NotImplemented` until the fetch / extract / commit
//! / triggers wiring lands.

mod engine;
mod error;
mod options;
mod plan;
mod result;
mod store;

pub use engine::{Engine, open};
pub use error::Error;
pub use options::ApplyOptions;
pub use plan::{BlockerReason, FetchSpec, Plan, RemoveBlocker};
pub use result::{NeedsRestart, TxResult};
pub use store::PayloadStore;

// Re-export the resolver-side vocabulary callers need to construct goals
// and read the closure on a returned plan.
pub use pkg_resolve::{Closure, Goal, PackageSpec, Selected};
pub use triggers_runner::TriggerResult;
