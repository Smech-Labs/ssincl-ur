//! designer -- autonomous recipe-crafting agent for the Ur Project.
//! Architecture: `docs/components/designer.md`; binaries `designer`, `designer-api`, `designer-mcp`.

// deny, not forbid: `wake` scopes a narrow allow around its libc signal calls.
#![deny(unsafe_code)]
// The tools/list json!{} literal exceeds serde_json's default 128-frame expansion budget.
#![recursion_limit = "256"]

pub mod abi_index;
pub mod app_stage;
pub mod attestation_gaps;
pub mod cli;
pub mod closed_marker;
pub mod closure;
pub mod closure_images;
mod commit_msg;
pub mod config;
pub mod cve_gate;
pub mod decision;
pub mod dispatcher;
pub mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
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
mod recipe_source;
pub mod recipe_lint;
pub mod reconcile;
pub mod rust_lock;
pub(crate) mod rust_plan_client;
pub mod rustlib_drift;
pub mod rows;
pub mod runner;
pub mod source_scan;
pub mod wake;

pub use closure::{ClosureHeader, ClosureSeed, ClosureSpec, load_to_journal};
pub use config::{Config, ExploreBudget, RegistrySet, TokenSource};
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
pub use journal::{Journal, SCHEMA_VERSION};
pub use layout::{DataDirs, init_data_dir};
pub use model::{
    AttemptVerdict, BlockKind, BlockState, ClosureState, ProposalState, TargetState,
};
pub use rows::{
    Attempt, Block, Closure, NewAttempt, NewBlock, NewClosure, NewProposal, NewTarget, Proposal,
    Target,
};
