#![forbid(unsafe_code)]

//! Transaction engine for the Ur Project: plan + apply over the resolver,
//! payload, state, gc, and triggers crates. See
//! [`docs/components/pkg-install.md`](../../docs/components/pkg-install.md)
//! for the authoritative spec and
//! [`docs/design/install.md`](../../docs/design/install.md) for the
//! install model (no scriptlets; pure declarative).
//!
//! The fetch / extract / commit / triggers wiring is in place; there is
//! no `Error::NotImplemented`. `plan` and `plan_from_closure` both run
//! the pre-flight GC scan, and `apply` re-runs it against live state
//! before committing -- the plan is a preview, the apply is the gate.

mod engine;
mod error;
mod manifests;
mod options;
mod plan;
mod result;
mod store;

pub use engine::{Engine, open, open_with_manifests};
pub use manifests::ManifestSource;
pub use error::Error;
pub use options::ApplyOptions;
pub use plan::{BlockerReason, FetchSpec, Plan, PlanOptions, RemoveBlocker, describe_blockers};
pub use result::{NeedsReboot, NeedsRestart, TxResult};
pub use store::PayloadStore;

// Re-export the resolver-side vocabulary callers need to construct goals
// and read the closure on a returned plan.
pub use pkg_resolve::{Closure, Goal, PackageSpec, ResolutionError, Selected};
pub use triggers_runner::TriggerResult;
