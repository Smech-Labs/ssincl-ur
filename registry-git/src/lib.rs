//! Commit a recipe promotion into a registry's git tree.
//!
//! A canonical recipe registry (`registry.toml` + `recipes/<name>/`) is
//! a git working tree. When designer promotes a proposal it writes that
//! tree and then asks this crate to turn the write into a commit that
//! names the approver and records where the recipe came from.
//!
//! Three properties shape the whole API:
//!
//! 1. **The operator's working tree is not ours.** A registry checkout
//!    routinely carries unrelated modified and untracked files. Every
//!    commit is built in a private index ([`Repo::commit`]), so nothing
//!    outside the paths this promotion wrote can be swept in, and the
//!    operator's own index is never touched.
//! 2. **We move refs, never the working tree.** There is no checkout,
//!    no restore and no worktree-touching reset anywhere in this crate;
//!    the one index write is a path-scoped `reset <sha> -- <paths>` that
//!    settles the committed paths. Undoing a commit is
//!    [`Repo::undo_ref`], which moves the branch back and leaves every
//!    file alone; restoring file content is the caller's job, because
//!    git cannot restore the untracked content a promotion overwrote.
//! 3. **Every ref move is guarded.** [`Repo::commit`] and
//!    [`Repo::undo_ref`] pass an old-value to `update-ref`, so a commit
//!    that landed from another process is detected instead of clobbered.
//!
//! Rather than enumerate the ways a repository can rewrite content on
//! the way into a commit (`.gitattributes` filters, CRLF conversion,
//! normalization), [`Repo::verify_tree`] reads the committed blobs back
//! out and compares them to the bytes on disk.

#![forbid(unsafe_code)]

use std::path::PathBuf;

mod message;
mod plumbing;
mod repo;

pub use message::{Message, parse_trailers};
pub use repo::{Head, Repo, TreeFile};

/// A commit or tree object id, as git printed it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha(String);

impl Sha {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A full object id: 40 (sha1) or 64 (sha256) hex digits.
    pub fn parse(s: &str) -> Result<Sha, Error> {
        if matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Sha(s.to_string()));
        }
        Err(Error::BadSha(s.to_string()))
    }

    /// A value that reaches git argv as a revision must not parse as an option.
    pub(crate) fn checked(&self) -> Result<&str, Error> {
        if !self.0.is_empty() && self.0.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(&self.0);
        }
        Err(Error::BadSha(self.0.clone()))
    }
}

impl From<&str> for Sha {
    /// For a sha read back out of storage. Nothing validates it here:
    /// git is the authority on whether an id resolves, and it says so
    /// on the call that uses it.
    fn from(s: &str) -> Self {
        Sha(s.to_string())
    }
}

impl std::fmt::Display for Sha {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A commit author or committer.
///
/// `name` and `email` are sanitized on the way into a commit: git's
/// ident format is delimited by `<`, `>` and newlines, so those are
/// stripped rather than escaped. An empty field after sanitizing is
/// refused -- an unattributable commit is the thing this crate exists
/// to prevent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    pub email: String,
}

impl Identity {
    pub fn new(name: impl Into<String>, email: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            email: email.into(),
        }
    }

    fn sanitized(&self, field: &'static str) -> Result<(String, String), Error> {
        let name = scrub_ident(&self.name);
        let email = scrub_ident(&self.email);
        if name.is_empty() || email.is_empty() {
            return Err(Error::Identity {
                field,
                reason: format!(
                    "name and email must both be non-empty after sanitizing (got {:?} / {:?})",
                    self.name, self.email
                ),
            });
        }
        Ok((name, email))
    }
}

fn scrub_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control() && !matches!(c, '<' | '>'))
        .collect::<String>()
        .trim()
        .to_string()
}

/// The author/committer date, in any form `git` parses -- RFC 3339 is
/// what the journal stores and what callers pass.
///
/// Taken from the decision that caused the promotion rather than from
/// the clock, so re-running a promotion from the same journal state
/// produces the same commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp(String);

impl Timestamp {
    pub fn new(s: impl Into<String>) -> Result<Self, Error> {
        let s = s.into();
        if s.trim().is_empty() || !s.is_ascii() || s.contains(['\n', '\r']) {
            return Err(Error::BadTimestamp(s));
        }
        Ok(Self(s))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("git {cmd}: exit {status}: {stderr}")]
    Git {
        cmd: String,
        status: String,
        stderr: String,
    },

    #[error("git is not runnable ({0}); a registry that commits needs it on PATH")]
    GitMissing(std::io::Error),

    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },

    #[error(
        "{0} is inside a git repository whose HEAD is detached; \
         a promotion commits onto a branch"
    )]
    DetachedHead(PathBuf),

    #[error("{path} has a {what} in progress; finish or abort it before promoting")]
    InProgress { path: PathBuf, what: &'static str },

    #[error(
        "{path} has no commits yet; make an initial commit before promoting into it"
    )]
    Unborn { path: PathBuf },

    #[error(
        "refusing to promote: the registry working tree has uncommitted changes at {}. \
         Commit or revert them first -- a promotion commits only the paths it wrote, \
         and cannot tell your edits from its own.",
        .paths.join(", ")
    )]
    Dirty { paths: Vec<String> },

    #[error(
        "the registry branch moved under us: expected {expected}, found {found}. \
         Nothing was committed; retry the promotion."
    )]
    HeadMoved { expected: Sha, found: Sha },

    #[error(
        "commit {sha} is on the registry branch but the promotion failed after it landed: \
         {reason}"
    )]
    Landed { sha: Sha, reason: String },

    #[error(
        "commit {sha} does not match what was written to disk at {path}: {reason}. \
         The repository rewrote content on the way in (a .gitattributes filter, \
         eol conversion) or the pathspec missed a file."
    )]
    Verify {
        sha: Sha,
        path: String,
        reason: String,
    },

    #[error("{field}: {reason}")]
    Identity {
        field: &'static str,
        reason: String,
    },

    #[error("commit message: {0}")]
    Message(String),

    #[error("{0:?} is not a hex object id")]
    BadSha(String),

    #[error("timestamp {0:?} is not usable as a git date")]
    BadTimestamp(String),

    #[error("no paths given; an empty pathspec would cover the whole repository")]
    NoPaths,

    #[error("path {0} is not inside the registry root")]
    PathEscapes(PathBuf),

    #[error("path {0:?} contains a newline, which git's line-framed input cannot carry")]
    NewlineInPath(PathBuf),
}

impl Error {
    fn io(op: &'static str, path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Error {
        let path = path.into();
        move |source| Error::Io { op, path, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ident_loses_the_delimiters_that_would_break_the_commit_header() {
        let id = Identity::new("Auke <hax>\nKok", "sofar@foo-projects.org");
        let (name, email) = id.sanitized("author").unwrap();
        assert_eq!(name, "Auke haxKok");
        assert_eq!(email, "sofar@foo-projects.org");
    }

    #[test]
    fn an_ident_that_sanitizes_to_nothing_is_refused() {
        let id = Identity::new("<<>>", "someone@example.org");
        assert!(id.sanitized("author").is_err());
    }

    #[test]
    fn a_sha_is_full_length_hex_and_never_an_option() {
        assert!(Sha::parse(&"a".repeat(40)).is_ok());
        assert!(Sha::parse(&"0".repeat(64)).is_ok());
        for bad in ["-x", "", "abc123", "--output=/tmp/x", &"g".repeat(40)] {
            assert!(Sha::parse(bad).is_err(), "{bad}");
        }
        assert!(Sha::from("-x").checked().is_err());
        assert!(Sha::from("").checked().is_err());
        assert!(Sha::from("abc123").checked().is_ok());
    }

    #[test]
    fn a_timestamp_must_be_single_line_ascii() {
        assert!(Timestamp::new("2026-09-02T10:11:12Z").is_ok());
        assert!(Timestamp::new("").is_err());
        assert!(Timestamp::new("2026-09-02T10:11:12Z\nmore").is_err());
    }
}
