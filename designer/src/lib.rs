//! designer -- autonomous recipe-crafting agent for urlinux.
//!
//! See `docs/components/designer.md` for the architecture. This
//! crate is in the **scaffolded** phase: the public types and the
//! journal schema are pinned; the design loop, MCP server, and
//! dispatcher integration are stubs.
//!
//! Two binaries:
//!
//! - `designer` -- the long-lived agent.
//! - `designer-mcp` -- the read-mostly MCP server.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod journal;
pub mod layout;
pub mod model;

pub use config::{Config, ExploreBudget};
pub use error::Error;
pub use journal::{Journal, SCHEMA_SQL, SCHEMA_VERSION};
pub use layout::{DataDirs, init_data_dir};
pub use model::{
    AttemptVerdict, BlockKind, BlockState, ClosureState, ProposalState,
    RuleApplicationOutcome, RuleState, TargetState,
};
