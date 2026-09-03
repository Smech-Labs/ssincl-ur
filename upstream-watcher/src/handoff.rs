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
    /// the candidate by this. An origin the designer does not recognize is
    /// a hard submission error, not a silent relabel.
    pub origin: String,
    /// The fact behind the origin, printed in the designer's promotion
    /// rationale after the origin token: CVE ids for a cve-watcher bump
    /// ("CVE-2026-0001,CVE-2026-0134 [KEV]"). `None` for a routine
    /// version bump -- the from->to version vector already says
    /// everything there is to say about it.
    pub cause: Option<String>,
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

/// A Rust root's release to regenerate as a crate closure: an unpacked
/// source tree (with Cargo.toml + Cargo.lock) plus the pinned archive the
/// designer records as the root's source. `app_dir` must be absolute --
/// the designer-mcp server does not share our cwd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPlanSubmission {
    pub closure: String,
    pub registry: String,
    pub app_dir: PathBuf,
    pub app_url: String,
    pub app_sha256: String,
    /// Provenance recorded on the filed targets.
    pub upstream: String,
    pub release: u32,
    pub arch: String,
    /// The release version the recipes track. Workspace members version
    /// themselves independently of the tarball -- a placeholder (Ur Project
    /// pins 0.0.0 and stamps the real one at build time), a pre-release
    /// (librsvg's `rsvg` says 2.59.0-beta.4 in a 2.58.94 tarball), or just
    /// their own (`pixbufloader-svg` 0.0.1). Left unset, designer plans
    /// whichever of those the manifest happens to carry.
    pub app_version: String,
}

/// What `rust_plan` filed: the crate closure size and whether the root
/// binary target itself was filed (only when the source is supplied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPlanReceipt {
    pub planned: usize,
    pub submitted: usize,
    pub root_filed: bool,
}

/// A designer target's state and the release its in-flight candidate is
/// stamped with -- the regenerate gate's inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInfo {
    /// e.g. "proposed", "building", "promoted", "abandoned".
    pub state: String,
    /// The in-flight candidate's `[recipe].release`, when readable.
    pub release: Option<u32>,
}

pub trait DesignerHandoff {
    fn submit(&self, submission: &CandidateSubmission) -> Result<SubmitReceipt, Error>;
    /// Current designer target state + in-flight release by id, or `None`
    /// when the target is unknown. Gates regeneration: the watcher only
    /// re-emits over a target still in review (`proposed`/`blocked`), and
    /// re-stamps the live release + 1 so the designer rebuilds. The
    /// default returns `None` so a handoff that cannot reach the designer
    /// never regenerates.
    fn target_info(&self, _target_id: &str) -> Result<Option<TargetInfo>, Error> {
        Ok(None)
    }

    /// Regenerate a Rust root's crate closure from its `Cargo.lock` via the
    /// designer `rust_plan` tool, filing one `rust-<crate>` target per
    /// dependency (plus the root binary) into `submission.closure`. The
    /// default errors so a handoff that cannot reach the designer never
    /// silently drops a root release.
    fn rust_plan(&self, _submission: &RustPlanSubmission) -> Result<RustPlanReceipt, Error> {
        Err(handoff_err("rust_plan not supported by this handoff"))
    }

    /// Resume a (possibly newly created, paused) closure so its filed
    /// targets build without a manual step. Idempotent: resuming an already
    /// active closure is a no-op. The default does nothing.
    fn resume_closure(&self, _closure: &str) -> Result<(), Error> {
        Ok(())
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
            .initialize("upstream-watcher", version_stamp::VERSION)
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
                    "cause": submission.cause,
                }),
            )
            .map_err(|e| handoff_err(format!("candidate_submit: {e}")))?;
        parse_receipt(&receipt)
    }

    fn target_info(&self, target_id: &str) -> Result<Option<TargetInfo>, Error> {
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| handoff_err(format!("spawn {:?}: {e}", self.command[0])))?;
        let client = server.client();
        client
            .initialize("upstream-watcher", version_stamp::VERSION)
            .map_err(|e| handoff_err(format!("initialize: {e}")))?;
        let row = client
            .tool_call("target_inspect", json!({ "id": target_id }))
            .map_err(|e| handoff_err(format!("target_inspect: {e}")))?;
        Ok(target_info_from(&row))
    }

    fn rust_plan(&self, submission: &RustPlanSubmission) -> Result<RustPlanReceipt, Error> {
        if !submission.app_dir.is_absolute() {
            return Err(handoff_err(format!(
                "rust_plan app dir {} is not absolute",
                submission.app_dir.display()
            )));
        }
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| handoff_err(format!("spawn {:?}: {e}", self.command[0])))?;
        let client = server.client();
        client
            .initialize("upstream-watcher", version_stamp::VERSION)
            .map_err(|e| handoff_err(format!("initialize: {e}")))?;
        let receipt = client
            .tool_call("rust_plan", rust_plan_args(submission))
            .map_err(|e| handoff_err(format!("rust_plan: {e}")))?;
        parse_plan_receipt(&receipt)
    }

    fn resume_closure(&self, closure: &str) -> Result<(), Error> {
        let mut cmd = Command::new(&self.command[0]);
        cmd.args(&self.command[1..]);
        let mut server = mcp_stdio::SpawnedClient::spawn(&mut cmd)
            .map_err(|e| handoff_err(format!("spawn {:?}: {e}", self.command[0])))?;
        let client = server.client();
        client
            .initialize("upstream-watcher", version_stamp::VERSION)
            .map_err(|e| handoff_err(format!("initialize: {e}")))?;
        match client.tool_call("closure_resume", json!({ "name": closure })) {
            Ok(_) => Ok(()),
            // Resume is a "leave nothing paused" guarantee, not a state
            // transition we need to own: designer rejects resuming a
            // closure that is not paused, which is the very state we
            // wanted. Treating that as failure parked the whole rust-root
            // lane on a red row every pass.
            Err(e) if already_running(&e.to_string()) => Ok(()),
            Err(e) => Err(handoff_err(format!("closure_resume: {e}"))),
        }
    }
}

/// Project a `target_inspect` response into a `TargetInfo`: the `state`
/// plus the in-flight candidate's release, read from the `recipe_path`
/// dir the designer reports (best-effort -- a release we cannot read is
/// `None`, and the watcher falls back to its recorded base_release).
fn target_info_from(v: &Value) -> Option<TargetInfo> {
    let state = v.get("state").and_then(Value::as_str)?.to_string();
    let release = v
        .get("recipe_path")
        .and_then(Value::as_str)
        .and_then(|p| crate::bump::current_release(Path::new(p)).ok());
    Some(TargetInfo { state, release })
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

/// The `rust_plan` call body. `apply` is the load-bearing one: the tool
/// has been dry-run by default since designer 9d21879e, a dry run files
/// nothing and returns no `submitted` count, and the resume immediately
/// after this has no closure to act on -- rust_plan's apply path is what
/// creates it (paused).
fn rust_plan_args(submission: &RustPlanSubmission) -> Value {
    json!({
        "app_dir": submission.app_dir.display().to_string(),
        "closure": submission.closure,
        "registry": submission.registry,
        "arch": submission.arch,
        "release": submission.release,
        "app_url": submission.app_url,
        "app_sha256": submission.app_sha256,
        "upstream": submission.upstream,
        "app_version": submission.app_version,
        "apply": true,
    })
}

fn parse_plan_receipt(v: &Value) -> Result<RustPlanReceipt, Error> {
    let count = |key: &str| {
        v.get(key)
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .ok_or_else(|| handoff_err(format!("rust_plan receipt is missing {key:?}: {v}")))
    };
    Ok(RustPlanReceipt {
        planned: count("planned")?,
        submitted: count("submitted")?,
        root_filed: v.get("root_filed").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn handoff_err(message: impl Into<String>) -> Error {
    Error::Handoff {
        message: message.into(),
    }
}

/// Does this `closure_resume` failure mean "the closure is already not
/// paused"? Designer answers with a state-precondition message naming
/// the states it would have accepted: `closure "common-bumps" not found
/// or not in ["paused"]`.
///
/// That message conflates missing-closure with wrong-state, so this
/// match alone cannot tell them apart. It does not need to: resume runs
/// only immediately after a `rust_plan` that filed targets INTO this
/// closure, so the closure provably exists by the time we get here and
/// the only reachable cause is "already running".
fn already_running(message: &str) -> bool {
    message.contains("not in [\"paused\"]")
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
                cause: None,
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
                cause: None,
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
    fn target_info_from_extracts_state_and_release() {
        // state present, recipe_path absent -> release None.
        assert_eq!(
            target_info_from(&json!({ "state": "proposed", "id": "01T" })),
            Some(TargetInfo {
                state: "proposed".into(),
                release: None
            })
        );
        // no state -> None.
        assert_eq!(target_info_from(&json!({ "id": "01T" })), None);
        assert_eq!(target_info_from(&json!({ "state": 7 })), None);
    }

    #[test]
    fn target_info_from_reads_release_off_recipe_path() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("recipe.toml"),
            "[recipe]\nname = \"x\"\nversion = \"1.0\"\nrelease = 5\n",
        )
        .unwrap();
        let info = target_info_from(&json!({
            "state": "proposed",
            "recipe_path": dir.path().display().to_string(),
        }))
        .unwrap();
        assert_eq!(info.state, "proposed");
        assert_eq!(info.release, Some(5));
    }

    #[test]
    fn default_target_info_is_none() {
        struct Bare;
        impl DesignerHandoff for Bare {
            fn submit(&self, _: &CandidateSubmission) -> Result<SubmitReceipt, Error> {
                unreachable!()
            }
        }
        assert_eq!(Bare.target_info("01T").unwrap(), None);
        // A handoff that does not implement rust_plan must error, not
        // silently drop a root release; resume is a no-op by default.
        let err = Bare
            .rust_plan(&RustPlanSubmission {
                closure: "c".into(),
                registry: "common".into(),
                app_dir: PathBuf::from("/abs"),
                app_url: "u".into(),
                app_sha256: "0".into(),
                upstream: "n".into(),
                release: 1,
                arch: "x86_64".into(),
                app_version: "1.0".into(),
            })
            .unwrap_err();
        assert!(matches!(err, Error::Handoff { .. }), "{err:?}");
        assert!(Bare.resume_closure("c").is_ok());
    }

    /// The recipes track the tarball version, not the member crate's own.
    /// librsvg 2.58.94 ships `rsvg` at 2.59.0-beta.4 and
    /// `gdk-pixbuf-loader` at 0.0.1; planning either without naming the
    /// release files a pre-release, or a downgrade from the recipe's
    /// 2.58.5. designer only rewrites members sourced from the app
    /// tarball, so this never touches a crates.io dependency's version.
    #[test]
    fn rust_plan_names_the_release_version_the_recipes_track() {
        let args = rust_plan_args(&RustPlanSubmission {
            closure: "c".into(),
            registry: "common".into(),
            app_dir: "/var/lib/dispatcher/state/upstream-watcher/work/x/src/x".into(),
            app_url: "https://example.invalid/x.tar.xz".into(),
            app_sha256: "00".into(),
            upstream: "x".into(),
            release: 1,
            arch: "x86_64".into(),
            app_version: "2.58.94".into(),
        });
        assert_eq!(args["app_version"], json!("2.58.94"));
    }

    /// The lane was dead for a month without this: designer made rust_plan
    /// dry-run by default (9d21879e) and did not update its only caller, so
    /// the watcher asked for a plan, got no `submitted` count, and failed on
    /// the receipt -- then resumed a closure the dry run never created.
    #[test]
    fn rust_plan_asks_designer_to_apply_the_plan() {
        let args = rust_plan_args(&RustPlanSubmission {
            closure: "common-bumps".into(),
            registry: "common".into(),
            app_dir: "/var/lib/dispatcher/state/upstream-watcher/work/x/src/x".into(),
            app_url: "https://example.invalid/x.tar.xz".into(),
            app_sha256: "00".into(),
            upstream: "x".into(),
            release: 1,
            arch: "x86_64".into(),
            app_version: "1.2.3".into(),
        });
        assert_eq!(args["apply"], json!(true));
        assert_eq!(args["closure"], json!("common-bumps"));
        assert_eq!(args["registry"], json!("common"));
    }

    #[test]
    fn parse_plan_receipt_requires_counts() {
        let ok = parse_plan_receipt(&json!({
            "planned": 7,
            "submitted": 7,
            "root_filed": true,
        }))
        .unwrap();
        assert_eq!(
            ok,
            RustPlanReceipt {
                planned: 7,
                submitted: 7,
                root_filed: true,
            }
        );
        // root_filed defaults to false; missing counts error.
        assert!(!parse_plan_receipt(&json!({ "planned": 1, "submitted": 1 }))
            .unwrap()
            .root_filed);
        assert!(parse_plan_receipt(&json!({ "planned": 1 })).is_err());
    }

    #[test]
    fn mcp_rust_plan_rejects_a_relative_app_dir() {
        let h = McpHandoff::new(vec!["definitely-not-a-real-binary".into()]).unwrap();
        let err = h
            .rust_plan(&RustPlanSubmission {
                closure: "c".into(),
                registry: "common".into(),
                app_dir: PathBuf::from("relative/dir"),
                app_url: "u".into(),
                app_sha256: "0".into(),
                upstream: "n".into(),
                release: 1,
                arch: "x86_64".into(),
                app_version: "1.0".into(),
            })
            .unwrap_err();
        match err {
            Error::Handoff { message } => assert!(message.contains("not absolute"), "{message}"),
            other => panic!("{other:?}"),
        }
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

    /// Resuming a closure that is already running is the state we wanted,
    /// not a failure -- it kept the rust-root lane permanently red.
    #[test]
    fn already_running_matches_the_state_precondition_only() {
        assert!(already_running(
            "config field \"closure\" is missing or invalid: closure \"common-bumps\" \
             not found or not in [\"paused\"]"
        ));
        // Anything else is a real failure and must still surface.
        assert!(!already_running("connection refused"));
        assert!(!already_running("closure \"x\" not in [\"active\"]"));
    }
}
