//! Forge-PR abstraction.
//!
//! Once a bump has been prepared (new branch with a modified
//! `recipe.toml` -- the version, release, and primary `[[source]]`
//! url/sha256 -- committed and pushed to the upstream-tree remote),
//! the watcher asks a [`Forge`] to open a pull request. The trait
//! is intentionally narrow: the forge sees the branch names, the
//! title, and the body -- it does not touch the working tree.
//!
//! No concrete forge backend (gitea / forgejo / gitlab) is wired
//! yet; this module ships the contract and an in-memory recorder
//! used by tests.

use crate::error::Error;

/// All inputs needed to open one PR.
#[derive(Debug, Clone)]
pub struct PrRequest {
    /// HTTPS clone URL of the remote that owns the source-of-truth
    /// git tree. The forge backend derives the project / namespace
    /// from this.
    pub remote_url: String,
    /// Branch name the bump was pushed to.
    pub branch: String,
    /// Branch the PR should merge into (typically `main`).
    pub default_branch: String,
    pub title: String,
    pub body: String,
}

/// Result of a successful PR-open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrInfo {
    /// Human URL of the PR, suitable for logging.
    pub url: String,
    /// Forge-assigned PR / MR number.
    pub number: u64,
}

/// Forge-PR backend (gitea, forgejo, gitlab, ...).
///
/// Implementations must be idempotent: opening a PR for a branch
/// that already has an open PR returns the existing PR's info
/// instead of failing. The watcher relies on this so a retry after
/// a transient network error doesn't multiply PRs.
pub trait Forge: Send + Sync {
    fn open_pr(&self, request: &PrRequest) -> Result<PrInfo, Error>;
}

/// In-memory forge: records every request, returns a deterministic
/// `PrInfo`. Used by `watch::tests` to drive the watch loop without
/// a real remote. Public so an embedding harness can use the same
/// pattern in its own integration tests.
pub struct RecordingForge {
    recorded: std::sync::Mutex<Vec<PrRequest>>,
    next_number: std::sync::Mutex<u64>,
    fail_with: std::sync::Mutex<Option<Error>>,
}

impl RecordingForge {
    pub fn new() -> Self {
        Self {
            recorded: std::sync::Mutex::new(Vec::new()),
            next_number: std::sync::Mutex::new(1),
            fail_with: std::sync::Mutex::new(None),
        }
    }

    /// Queue a single failure for the next `open_pr` call.
    pub fn fail_next(&self, err: Error) {
        *self.fail_with.lock().unwrap() = Some(err);
    }

    pub fn recorded(&self) -> Vec<PrRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Default for RecordingForge {
    fn default() -> Self {
        Self::new()
    }
}

impl Forge for RecordingForge {
    fn open_pr(&self, request: &PrRequest) -> Result<PrInfo, Error> {
        if let Some(err) = self.fail_with.lock().unwrap().take() {
            return Err(err);
        }
        let mut n = self.next_number.lock().unwrap();
        let number = *n;
        *n += 1;
        self.recorded.lock().unwrap().push(request.clone());
        Ok(PrInfo {
            url: format!(
                "{}/pull/{}",
                request.remote_url.trim_end_matches('/'),
                number
            ),
            number,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> PrRequest {
        PrRequest {
            remote_url: "https://forge.example/owner/repo".into(),
            branch: "bump/v1.2.3".into(),
            default_branch: "main".into(),
            title: "Bump to v1.2.3".into(),
            body: "Auto-detected new upstream release.".into(),
        }
    }

    #[test]
    fn recording_forge_assigns_increasing_numbers() {
        let f = RecordingForge::new();
        assert_eq!(f.open_pr(&req()).unwrap().number, 1);
        assert_eq!(f.open_pr(&req()).unwrap().number, 2);
    }

    #[test]
    fn recording_forge_captures_request_payload() {
        let f = RecordingForge::new();
        f.open_pr(&req()).unwrap();
        let recorded = f.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].branch, "bump/v1.2.3");
        assert_eq!(recorded[0].title, "Bump to v1.2.3");
    }

    #[test]
    fn recording_forge_builds_pr_url_from_remote() {
        let f = RecordingForge::new();
        let info = f.open_pr(&req()).unwrap();
        assert_eq!(info.url, "https://forge.example/owner/repo/pull/1");
    }

    #[test]
    fn recording_forge_handles_remote_url_with_trailing_slash() {
        let f = RecordingForge::new();
        let mut r = req();
        r.remote_url = "https://forge.example/owner/repo/".into();
        let info = f.open_pr(&r).unwrap();
        assert_eq!(info.url, "https://forge.example/owner/repo/pull/1");
    }

    #[test]
    fn recording_forge_can_simulate_failure() {
        let f = RecordingForge::new();
        f.fail_next(Error::NotImplemented);
        assert!(matches!(
            f.open_pr(&req()).unwrap_err(),
            Error::NotImplemented
        ));
        // Recovery on next call: failure was one-shot.
        assert_eq!(f.open_pr(&req()).unwrap().number, 1);
        // Failed request was not recorded.
        assert_eq!(f.recorded().len(), 1);
    }
}
