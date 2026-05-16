use autobuilder_api::{ArtifactRef, RunId, StageRepoName};

use crate::Error;
use crate::state::RunRecord;

/// Outcome of a per-layer publish.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PublishOutcome {
    /// Every artefact in the layer landed; TUF rolled forward.
    Committed { artefacts: usize },
    /// Nothing landed because nothing was new (e.g., a fully
    /// idempotent re-run against unchanged inputs).
    NoOp,
    /// Publish refused because at least one path-immutability invariant
    /// would have been violated (a rebuild of the same name+ver+rel
    /// produced byte-different content). Recipe must bump `release`.
    Rejected { reason: String },
}

/// Stage-repo write surface. Concrete implementations use `pkg-tuf`
/// for metadata roll-forward and the local filesystem for content-
/// addressed blob writes.
///
/// Scaffold: every method returns [`Error::NotImplemented`].
pub trait StageRepoPublisher: Send + Sync {
    /// Publish a layer's successful artefacts atomically. On success,
    /// the new TUF timestamp.json is the visible commit point.
    fn publish_layer(
        &self,
        stage_repo: &StageRepoName,
        layer_artefacts: &[ArtifactRef],
        run_id: &RunId,
    ) -> Result<PublishOutcome, Error>;

    /// Write the signed run record under `runs/<run-id>/manifest.toml`.
    fn write_run_record(
        &self,
        stage_repo: &StageRepoName,
        record: &RunRecord,
    ) -> Result<(), Error>;
}
