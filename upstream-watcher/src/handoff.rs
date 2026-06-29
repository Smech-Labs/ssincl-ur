//! Designer handoff: deliver a bumped candidate recipe dir to the
//! designer via designer-mcp's `candidate_submit` tool.
//!
//! [`DesignerHandoff`] is the seam (mockable in tests, mirroring the
//! fetcher pattern); [`McpHandoff`] is the real client. It spawns
//! the configured designer-mcp server per submission and speaks MCP
//! over its stdio via `mcp_stdio::SpawnedClient` -- stateless across
//! calls, nothing to leak between polls. The designer clones the
//! submitted dir synchronously during the call, so the staging dir
//! only has to outlive the submission.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::error::Error;

/// One bumped candidate, ready to hand over. `recipe_dir` must be
/// absolute: the designer-mcp server does not share our cwd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSubmission {
    pub closure: String,
    pub name: String,
    pub recipe_dir: PathBuf,
    /// Provenance recorded on the designer's target row (which feed
    /// observed the version).
    pub upstream: String,
    /// Who/why filed this candidate, stamped on the designer target's
    /// `origin` (e.g. "upstream-watcher" for a routine bump, "cve-watcher"
    /// for a CVE-driven one). The dispatch-web review surface attributes
    /// the candidate by this.
    pub origin: String,
}

/// What the designer answered: the filed (or deduped-against)
/// target plus how the submission landed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitReceipt {
    pub target_id: String,
    pub candidate_dir: String,
    /// The designer already held this name+version+release; nothing
    /// was filed. The watcher should still advance its last-seen
    /// state -- the candidate is in the designer's hands.
    pub deduped: bool,
    pub reopened: bool,
}

pub trait DesignerHandoff {
    fn submit(&self, submission: &CandidateSubmission) -> Result<SubmitReceipt, Error>;
    /// Current designer target state by id (e.g. "proposed", "building",
    /// "promoted", "abandoned"), or `None` when the target is unknown.
    /// Gates auto-regeneration: the watcher only re-emits over a target
    /// still in review (`proposed`/`blocked`). The default returns `None`
    /// so a handoff that cannot reach the designer never auto-regenerates.
    fn target_state(&self, _target_id: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
}

/// The real handoff: spawn `command` (e.g. `["designer-mcp",
/// "serve", "/data/designer"]`), initialize, call
/// `candidate_submit`, parse the receipt. The server exits on
/// stdin EOF when the client drops.
#[derive(Debug)]
pub struct McpHandoff {
    command: Vec<String>,
}

impl McpHandoff {
    pub fn new(command: Vec<String>) -> Result<Self, Error> {
        if command.is_empty() {
            return Err(handoff_err("designer-mcp command is empty"));
        }
        Ok(Self { command })
    }
}

impl DesignerHandoff for McpHandoff {
    fn submit(&self, submission: &CandidateSubmission) -> Result<SubmitReceipt, Error> {
        if !submission.recipe_dir.is_absolute() {
            return Err(handoff_err(format!(
                "candidate recipe dir {} is not absolute",
                submission.recipe_dir.display()
            )));
        }
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| handoff_err(format!("spawn {:?}: {e}", self.command[0])))?;
        let client = server.client();
        client
            .initialize("upstream-watcher", env!("CARGO_PKG_VERSION"))
            .map_err(|e| handoff_err(format!("initialize: {e}")))?;
        let receipt = client
            .tool_call(
                "candidate_submit",
                json!({
                    "closure": submission.closure,
                    "name": submission.name,
                    "recipe_path": submission.recipe_dir.display().to_string(),
                    "upstream": submission.upstream,
                    // Self-identify so the designer attributes the candidate
                    // (watcher bump vs cve-watcher vs hand-seeded operator
                    // recipe) on the review surface.
                    "origin": submission.origin,
                }),
            )
            .map_err(|e| handoff_err(format!("candidate_submit: {e}")))?;
        parse_receipt(&receipt)
    }

    fn target_state(&self, target_id: &str) -> Result<Option<String>, Error> {
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| handoff_err(format!("spawn {:?}: {e}", self.command[0])))?;
        let client = server.client();
        client
            .initialize("upstream-watcher", env!("CARGO_PKG_VERSION"))
            .map_err(|e| handoff_err(format!("initialize: {e}")))?;
        let row = client
            .tool_call("target_inspect", json!({ "id": target_id }))
            .map_err(|e| handoff_err(format!("target_inspect: {e}")))?;
        Ok(target_state_from(&row))
    }
}

/// Pull the `state` field out of a `target_inspect` response.
fn target_state_from(v: &Value) -> Option<String> {
    v.get("state").and_then(Value::as_str).map(str::to_string)
}

fn parse_receipt(v: &Value) -> Result<SubmitReceipt, Error> {
    let field = |key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| handoff_err(format!("candidate_submit receipt is missing {key:?}: {v}")))
    };
    Ok(SubmitReceipt {
        target_id: field("target_id")?,
        candidate_dir: field("candidate_dir")?,
        deduped: v.get("deduped").and_then(Value::as_bool).unwrap_or(false),
        reopened: v.get("reopened").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn handoff_err(message: impl Into<String>) -> Error {
    Error::Handoff {
        message: message.into(),
    }
}

/// Stage a watched recipe dir as a candidate working copy: wipe
/// `dst` and copy `src` into it (recipe.toml, patches/, pubkeys --
/// everything the recipe dir carries). The bump rewriter then edits
/// the copy; the watched tree is never written.
pub fn stage_candidate(src: &Path, dst: &Path) -> Result<(), Error> {
    if dst.exists() {
        std::fs::remove_dir_all(dst).map_err(|source| Error::Write {
            path: dst.to_path_buf(),
            source,
        })?;
    }
    copy_dir(src, dst)
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dst).map_err(|source| Error::Write {
        path: dst.to_path_buf(),
        source,
    })?;
    let entries = std::fs::read_dir(src).map_err(|source| Error::Read {
        path: src.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Read {
            path: src.to_path_buf(),
            source,
        })?;
        // Legacy in-tree watcher state must never ride along into a
        // candidate.
        if entry.file_name() == ".upstream-watcher" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let kind = entry.file_type().map_err(|source| Error::Read {
            path: from.clone(),
            source,
        })?;
        if kind.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).map_err(|source| Error::Write {
                path: to.clone(),
                source,
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn empty_command_is_rejected() {
        let err = McpHandoff::new(Vec::new()).unwrap_err();
        assert!(matches!(err, Error::Handoff { .. }), "{err:?}");
    }

    #[test]
    fn relative_recipe_dir_is_rejected_before_spawning() {
        let h = McpHandoff::new(vec!["definitely-not-a-real-binary".into()]).unwrap();
        let err = h
            .submit(&CandidateSubmission {
                closure: "c".into(),
                name: "n".into(),
                recipe_dir: PathBuf::from("relative/dir"),
                upstream: "u".into(),
                origin: "upstream-watcher".into(),
            })
            .unwrap_err();
        match err {
            Error::Handoff { message } => assert!(message.contains("not absolute"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn spawn_failure_is_a_handoff_error() {
        let h = McpHandoff::new(vec!["/nonexistent/designer-mcp".into()]).unwrap();
        let err = h
            .submit(&CandidateSubmission {
                closure: "c".into(),
                name: "n".into(),
                recipe_dir: PathBuf::from("/abs"),
                upstream: "u".into(),
                origin: "upstream-watcher".into(),
            })
            .unwrap_err();
        match err {
            Error::Handoff { message } => assert!(message.contains("spawn"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parse_receipt_requires_target_id_and_candidate_dir() {
        let ok = parse_receipt(&json!({
            "target_id": "01T",
            "candidate_dir": "/d/c",
            "deduped": true,
            "reopened": false,
        }))
        .unwrap();
        assert_eq!(
            ok,
            SubmitReceipt {
                target_id: "01T".into(),
                candidate_dir: "/d/c".into(),
                deduped: true,
                reopened: false,
            }
        );
        for missing in [
            json!({ "candidate_dir": "/d/c" }),
            json!({ "target_id": "01T" }),
        ] {
            let err = parse_receipt(&missing).unwrap_err();
            assert!(matches!(err, Error::Handoff { .. }), "{err:?}");
        }
    }

    #[test]
    fn target_state_from_extracts_state_or_none() {
        assert_eq!(
            target_state_from(&json!({ "state": "proposed", "id": "01T" })).as_deref(),
            Some("proposed")
        );
        assert_eq!(target_state_from(&json!({ "id": "01T" })), None);
        assert_eq!(target_state_from(&json!({ "state": 7 })), None);
    }

    #[test]
    fn default_target_state_is_none() {
        struct Bare;
        impl DesignerHandoff for Bare {
            fn submit(&self, _: &CandidateSubmission) -> Result<SubmitReceipt, Error> {
                unreachable!()
            }
        }
        assert_eq!(Bare.target_state("01T").unwrap(), None);
    }

    #[test]
    fn stage_candidate_copies_tree_and_replaces_prior_copy() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("recipe");
        std::fs::create_dir_all(src.join("patches")).unwrap();
        std::fs::write(src.join("recipe.toml"), "x = 1\n").unwrap();
        std::fs::write(src.join("patches/0001-fix.patch"), "p\n").unwrap();
        std::fs::write(src.join("upstream.pub"), "key\n").unwrap();

        let dst = tmp.path().join("work").join("recipe");
        std::fs::create_dir_all(&dst).unwrap();
        std::fs::write(dst.join("stale.txt"), "old\n").unwrap();

        stage_candidate(&src, &dst).unwrap();
        assert!(dst.join("recipe.toml").is_file());
        assert!(dst.join("patches/0001-fix.patch").is_file());
        assert!(dst.join("upstream.pub").is_file());
        assert!(!dst.join("stale.txt").exists(), "prior copy must be wiped");
    }
}
