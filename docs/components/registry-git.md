# registry-git

**Layer:** Foundational utility
**Sizing:** XS (~2d)
**Status:** Implemented (2026-09-02; consumed by designer's promote path)

## Purpose

Turn the paths a promotion wrote into one commit in the registry's git
tree. The commit contract -- message grammar, trailer vocabulary,
identity, refusals -- is
[`design/registry-git.md`](../design/registry-git.md); when a promotion
commits and in what order is
[`designer.md`](designer.md) "Promotion commits". This document is the
crate.

The crate knows nothing about proposals, targets or closures. Callers
choose the vocabulary; this decides only how a message is written and
read back, and how a commit is made without disturbing a working tree
that is not ours.

## Public API surface

```rust
pub struct Repo { /* work root, git dir, registry prefix */ }

impl Repo {
    /// The repository containing `registry_root`, or `None` when the
    /// path is not in one. A git that cannot run at all is an error:
    /// a registry without a repository is a configuration, a missing
    /// binary is a fault.
    pub fn discover(registry_root: &Path) -> Result<Option<Repo>, Error>;

    /// Everything that must hold before the promotion writes anything;
    /// returns the head the commit will be guarded against. `exempt`
    /// names paths where a dirty tree is the content being promoted.
    pub fn preflight(&self, paths: &[&Path], exempt: &[&Path]) -> Result<Head, Error>;

    pub fn head(&self) -> Result<Head, Error>;

    /// Stage `add` into a PRIVATE index built from `head`, commit it,
    /// and move the branch -- guarded by `head`.
    pub fn commit(&self, add: &[&Path], msg: &Message,
                  author: &Identity, committer: &Identity,
                  when: &Timestamp, head: &Head) -> Result<Sha, Error>;

    /// Read the committed blobs back out and compare bytes and modes
    /// against the working tree.
    pub fn verify_tree(&self, sha: &Sha, rels: &[&Path]) -> Result<(), Error>;

    /// Move the branch back. Touches no file.
    pub fn undo_ref(&self, from: &Sha, back_to: &Head) -> Result<(), Error>;

    /// Commits reachable from HEAD but not from `from`, with their
    /// trailers. The crash-recovery read.
    pub fn trailers_between(&self, from: &Sha)
        -> Result<Vec<(Sha, Vec<(String, String)>)>, Error>;

    /// Working-tree files under `rels`, as a git tree stores them.
    pub fn snapshot(&self, rels: &[&Path]) -> Result<Vec<FileEntry>, Error>;

    /// Commits on HEAD's history that touched `rel`, newest first.
    pub fn history(&self, rel: &Path) -> Result<Vec<Sha>, Error>;

    /// Every file commit `sha` records under `rel`. Read-only: writing
    /// it back is the caller's (a rollback commit's) job.
    pub fn files_at(&self, sha: &Sha, rel: &Path) -> Result<Vec<TreeFile>, Error>;
}

pub struct TreeFile { pub path: PathBuf /* registry-relative */,
                      pub mode: String /* 100644 | 100755 | 120000 */,
                      pub bytes: Vec<u8> /* a symlink's target */ }

pub struct Message { pub subject: String, pub body: Vec<String>,
                     pub trailers: Vec<(String, String)> }
pub fn parse_trailers(message: &str) -> Vec<(String, String)>;

pub struct Identity { pub name: String, pub email: String }
pub struct Timestamp(/* any date git parses; RFC 3339 in practice */);
pub struct Head { pub sha: Sha, pub branch: String }
```

Paths are registry-root-relative. `discover` walks upward and records
the registry's prefix within the repository, so one repository per
registry (today's layout) and several registries in one repository both
work with the same call.

## Invariants

- **No worktree-restoring operation exists in this crate.** No
  `checkout`, `reset`, `restore`, or `stash`. A registry checkout
  carries untracked content that no commit holds, so a git-level
  restore destroys work. History undo is `undo_ref`; file undo is the
  caller's rollback record. `history` and `files_at` read old trees
  out so a caller can do that write itself.
- **Never push, fetch, or switch branches.** One ref moves: the one
  already checked out.
- **Never stage through the repository's index.** Every commit is built
  in a private index file beside `.git/index`, removed on every exit
  path. The operator's staged work is theirs.
- **Every ref move carries an old value**, so a concurrent commit is
  reported rather than clobbered.
- **Every invocation is hermetic**: no system or global config, no
  hooks, no terminal prompt, no eol rewriting, no signing, no
  opportunistic index or gc work, and no inherited `GIT_*` state.
- **Trailer values are folded to one line** before they are written.

## Anti-patterns

- Enumerating the ways git can rewrite content on the way into a
  commit. `verify_tree` reads the blobs back; extend it rather than
  adding refusals to `preflight`.
- Refusing on an empty directory. Recipes ship empty `patches/`
  directories; git cannot record one and the divergence is inert.
- Building a message with `format!` at the call site. `Message` is what
  stops an operator's decision note from forging trailers.
- Putting the private index under `/tmp`. It must share a filesystem
  with `.git`.

## Test requirements

Class is "state"; the >=90% floor is inherited from
`test-coverage/config.toml` defaults.

- **Integration against a real repository** whose working tree is dirty
  the way the live registries are: unrelated modified files, staged
  files, whole untracked recipe directories. Assert `.git/index` is
  byte-identical after a commit.
- **Determinism**: the same promotion twice yields the same commit id.
- **Hermeticity**: a failing `pre-commit` hook cannot gate a promotion;
  a repo-local `user.email` cannot claim authorship.
- **Verify**: a `.gitattributes` filter that rewrites a blob is caught.
- **Guards**: detached HEAD, interrupted merge or rebase, dirty
  pathspec, and a branch that moved between preflight and commit.

## Runtime dependency

The `git` binary, on PATH. The dispatcher already requires it for
`git rev-parse HEAD` on the registry checkout
(`dispatcher/src/daemon.rs`), so this adds no new deployment
requirement. The API is narrow enough that a pure-Rust backend could
replace the plumbing calls without touching a caller, which is the
answer if a self-hosting builder should ever publish its own recipes
without git installed.
