use std::collections::BTreeMap;
use std::path::PathBuf;

use autobuilder_api::{ArtifactRef, RunId, StageRepoName};

use crate::Error;
use crate::state::RunRecord;

/// One artefact destined for the stage repo. The publisher
/// trusts the manifest as canonical-bytes (signing happens earlier
/// in the worker pipeline) and verifies that the payload file
/// hashes to `artifact.sha256`.
#[derive(Debug, Clone)]
pub struct PublishItem {
    /// Canonical-form pkg-meta TOML bytes (already signed by the
    /// upstream worker via the [`SigningService`]).
    pub manifest_bytes: Vec<u8>,
    /// Path to the on-disk `.pkg-data` payload (typically tar.zst).
    /// Streamed into the content-addressed blob rather than buffered.
    pub payload_path: PathBuf,
    /// Naming + integrity metadata. Drives the `pkgs/...` path; the
    /// `sha256` field MUST hash-match the payload file (the publisher
    /// will refuse to write otherwise).
    pub artifact: ArtifactRef,
}

/// Outcome of a `publish_layer` call.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PublishOutcome {
    /// Every artefact in the call landed; TUF rolled forward.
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
pub trait StageRepoPublisher: Send + Sync {
    /// Publish a batch of successful artefacts. The v0 in-tree impl
    /// writes data blobs (content-addressed) + pkg-meta manifests
    /// (name-addressed) with atomic rename. TUF metadata roll-forward
    /// lands as a follow-up; until then, visibility is per-file
    /// rather than per-call.
    fn publish_layer(
        &self,
        stage_repo: &StageRepoName,
        items: &[PublishItem],
        run_id: &RunId,
    ) -> Result<PublishOutcome, Error>;

    /// Advance the repo's current-version pointer -- `name -> current N-V-R`
    /// -- in `provisional_pins.json`, stage-key-signed as a TUF target (see
    /// docs/design/stage-repo.md "Provisional pins"). Called after
    /// `publish_layer` with what the round landed; it is also the seam the
    /// standalone reconciler calls when no build happened.
    ///
    /// `published` is the N-V-R per name this roll actually published, and is
    /// the only thing that advances a pointer. `registry` is the build's
    /// registry-pin map, used for its key set (which names the registry still
    /// carries) and for an explicit re-pin to an N-V-R the archive already
    /// holds; a registry N-V-R with no build here must never reach the pointer,
    /// or the name loses its whole current set until that build lands. The
    /// merge is [`crate::pin_reconcile::advance_pins`]; repo-server still
    /// records the resulting map verbatim and never chooses versions.
    ///
    /// Default: a no-op, for publishers that keep no TUF pin pointer (e.g.
    /// test stubs, or a no-signer stage repo).
    fn publish_provisional_pins(
        &self,
        _stage_repo: &StageRepoName,
        _registry: &BTreeMap<String, (String, u32)>,
        _published: &BTreeMap<String, (String, u32)>,
    ) -> Result<(), Error> {
        Ok(())
    }

    /// Retract a repo's current-version pointer by writing an empty
    /// `provisional_pins.json` (all names deleted from the registry or all
    /// their builds retracted). Only the reconciler calls this, and only when
    /// the repo still advertises pins the registry/built-set no longer backs.
    ///
    /// Default: a no-op, matching [`publish_provisional_pins`].
    fn clear_provisional_pins(&self, _stage_repo: &StageRepoName) -> Result<(), Error> {
        Ok(())
    }

    /// The repo-level facts the next roll would attach to `stage_repo`'s
    /// pointer: its stream (empty for a repo in none) and its consume edge.
    ///
    /// The reconciler needs these to decide whether a roll is owed. Pins are
    /// not the only thing published into that file, so comparing pins alone
    /// leaves a repo advertising a stale stream or a stale edge indefinitely
    /// -- a rename or a re-parent changes no pin, and would therefore never
    /// reach a client until some unrelated build happened to roll.
    ///
    /// Default: no stream and no edge, matching the other pins defaults.
    fn published_facts(&self, _stage_repo: &StageRepoName) -> (String, Vec<String>) {
        (String::new(), Vec::new())
    }

    /// Publish a registry's package sets to the repo's `metadata/sets.json`,
    /// stage-key-signed as a TUF target. Ungated -- a set makes no claim about
    /// built artifacts, so the bytes are a near-verbatim copy of the registry's
    /// definitions (see docs/design/package-sets.md). Idempotent by content:
    /// `Ok(true)` when the file changed and the metadata was re-rolled,
    /// `Ok(false)` when unchanged or the repo carries no signer. The sets
    /// reconciler calls this per registry, the sibling of
    /// [`publish_provisional_pins`] minus the built-ness gate.
    ///
    /// Default: a no-op returning `Ok(false)`, matching the pins defaults.
    fn publish_sets(
        &self,
        _stage_repo: &StageRepoName,
        _sets: &pkg_set::SetsJson,
    ) -> Result<bool, Error> {
        Ok(false)
    }

    /// Write the signed run record under `runs/<run-id>/manifest.toml`.
    fn write_run_record(
        &self,
        stage_repo: &StageRepoName,
        record: &RunRecord,
    ) -> Result<(), Error>;
}

