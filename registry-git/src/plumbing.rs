//! One hermetic way to run git.
//!
//! Every invocation in this crate goes through [`Git::run`], so the
//! guarantees are stated once: no system or global config, no hooks, no
//! terminal prompt, no eol rewriting, no signing, no opportunistic
//! index or gc work, and no inherited `GIT_*` state from whatever
//! started designer.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Error;

/// `GIT_*` variables that would silently redirect the repository, the
/// index, the object store or the identity out from under us.
const SCRUBBED: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_EXTERNAL_DIFF",
    "GIT_NO_REPLACE_OBJECTS",
];

const CONFIG: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.fsmonitor=false",
    "core.quotePath=false",
    "commit.gpgsign=false",
    "tag.gpgsign=false",
    "gc.auto=0",
    "maintenance.auto=false",
];

#[derive(Debug)]
pub(crate) struct Git {
    pub(crate) cwd: PathBuf,
}

pub(crate) struct Run {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: String,
    pub(crate) ok: bool,
    pub(crate) status: String,
}

impl Run {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim_end_matches('\n').to_string()
    }
}

impl Git {
    pub(crate) fn at(cwd: impl Into<PathBuf>) -> Self {
        Self { cwd: cwd.into() }
    }

    /// Run git, returning the outcome whether or not it succeeded. Use
    /// for calls where a non-zero exit is information (`symbolic-ref`
    /// on a detached HEAD, `rev-parse` outside a repository).
    pub(crate) fn try_run(
        &self,
        args: &[&str],
        env: &[(&str, OsString)],
        stdin: Option<&[u8]>,
    ) -> Result<Run, Error> {
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.cwd);
        for c in CONFIG {
            cmd.arg("-c").arg(c);
        }
        cmd.args(args);
        for k in SCRUBBED {
            cmd.env_remove(k);
        }
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("LC_ALL", "C");
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(Error::GitMissing)?;
        let pipe = child.stdin.take();
        // Fed from a thread: git blocks on a full stdout while we would block on a full stdin.
        let (out, wrote) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || match (pipe, stdin) {
                (Some(mut pipe), Some(bytes)) => {
                    use std::io::Write;
                    pipe.write_all(bytes)
                }
                _ => Ok(()),
            });
            let out = child.wait_with_output();
            (out, writer.join().expect("git stdin writer panicked"))
        });
        let out = out.map_err(Error::GitMissing)?;
        if out.status.success() {
            wrote.map_err(Error::io("write git stdin", &self.cwd))?;
        }
        Ok(Run {
            ok: out.status.success(),
            status: out.status.to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            stdout: out.stdout,
        })
    }

    /// As [`Git::try_run`], but a non-zero exit is an error.
    pub(crate) fn run(
        &self,
        args: &[&str],
        env: &[(&str, OsString)],
        stdin: Option<&[u8]>,
    ) -> Result<Run, Error> {
        let run = self.try_run(args, env, stdin)?;
        if !run.ok {
            return Err(Error::Git {
                cmd: args.join(" "),
                status: run.status,
                stderr: run.stderr,
            });
        }
        Ok(run)
    }
}

/// A private index file, removed on every exit path.
///
/// It lives beside the repository's own index rather than in the
/// system temp dir: git requires the index and the object store to be
/// reachable without crossing a filesystem for its rename-based
/// updates, and a `/tmp` on another mount breaks that.
pub(crate) struct ScratchIndex {
    pub(crate) path: PathBuf,
}

impl ScratchIndex {
    pub(crate) fn new(git_dir: &Path) -> Result<Self, Error> {
        let unique = format!(
            "registry-git-{}-{}.index",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        let path = git_dir.join(unique);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(Error::io("create git dir", parent))?;
        }
        Ok(Self { path })
    }

    pub(crate) fn env(&self) -> (&'static str, OsString) {
        ("GIT_INDEX_FILE", self.path.clone().into_os_string())
    }
}

impl Drop for ScratchIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("index.lock"));
    }
}
