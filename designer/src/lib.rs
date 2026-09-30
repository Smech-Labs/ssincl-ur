//! designer -- autonomous recipe-crafting agent for the Ur Project.
//!
//! See `docs/components/designer.md` for the architecture. This
//! crate is in the **scaffolded** phase: the public types and the
//! journal CRUD surface are pinned; the design loop, MCP server, and
//! dispatcher integration are still stubs.
//!
//! Two binaries:
//!
//! - `designer` -- the long-lived agent.
//! - `designer-mcp` -- the read-mostly MCP server.

// `deny(unsafe_code)` rather than `forbid`, so the `wake` module
// can scope a narrow `#![allow(unsafe_code)]` around its libc::
// signal/kill calls. Every other module remains unsafe-free.
#![deny(unsafe_code)]
// mcp.rs's tools/list literal is a single serde_json::json!{}
// over the full tool surface; with seed_attach_upstream added
// it crosses serde_json's default 128-frame expansion budget.
#![recursion_limit = "256"]

pub mod abi_index;
pub mod attestation_gaps;
pub mod cli;
pub mod closure;
mod commit_msg;
pub mod config;
pub mod decision;
pub mod dispatcher;
pub mod error;
pub mod http;
pub mod id;
pub mod journal;
pub mod layout;
pub mod license_bundle;
pub mod license_scan;
pub mod malware_scan;
pub mod manifest_scan;
pub mod mcp;
pub mod mcp_client;
pub mod model;
pub mod promote;
pub mod proposal_diff;
pub mod reap;
pub mod recipe_fmt;
pub mod recipe_gen;
pub mod recipe_lint;
pub mod reconcile;
pub mod rust_lock;
pub mod rows;
pub mod runner;
pub mod source_scan;
pub mod wake;

pub use closure::{ClosureHeader, ClosureSeed, ClosureSpec, load_to_journal};
pub use config::{Config, ExploreBudget, RegistryRoot, RegistrySet, TokenSource};
pub use dispatcher::{DispatcherClient, is_terminal};
pub use promote::{PromoteOutcome, promote_proposal, resolve_registry_for_proposal};
pub use proposal_diff::{AttemptDiff, DiffRoots, build_attempt_diff, build_proposal_diff};
pub use reconcile::{
    ReconcileOutcome, reconcile_and_log, reconcile_registry_set, reconcile_registry_with_targets,
};
pub use recipe_fmt::{LintReport, format_recipe, lint_recipe};
pub use recipe_lint::{Diagnostic, Severity, lint_recipe_dir};
pub use recipe_gen::{
    FetchAndWriteOutcome, FetchSpec, StubRecipe, VerifyMode, fetch_and_write_stub,
    parse_name_version_from_url, redo_from_recipe, write_stub,
};
pub use license_bundle::{
    BundleMeta, LicenseExportOptions, LicenseImportOutcome, LicenseScanBundle, LicenseScanEntry,
    build_license_bundle, default_bundle_dir, export_license_scans, import_license_dir,
    import_license_scans,
};
pub use runner::{LoopParams, RunSummary, Runner, Step};
pub use error::Error;
pub use id::{AttemptId, BlockId, ClosureId, ProposalId, TargetId};
pub use journal::{Journal, SCHEMA_SQL, SCHEMA_VERSION};
pub use layout::{DataDirs, init_data_dir};
pub use model::{
    AttemptVerdict, BlockKind, BlockState, ClosureState, ProposalState, TargetState,
};
pub use rows::{
    Attempt, Block, Closure, NewAttempt, NewBlock, NewClosure, NewProposal, NewTarget, Proposal,
    Target,
};
