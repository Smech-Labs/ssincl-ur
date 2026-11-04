//! The registry's git tree: what may be committed into it, how, and
//! how to take it back.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use crate::message::Message;
use crate::plumbing::{Git, Run, ScratchIndex};
use crate::{Error, Identity, Sha, Timestamp};

/// Where the registry branch is, and what it is called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub sha: Sha,
    pub branch: String,
}

impl Head {
    fn ref_name(&self) -> String {
        format!("refs/heads/{}", self.branch)
    }
}

/// One file as it exists in the working tree, in the form a git tree
/// stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileEntry {
    /// Path relative to the repository root.
    pub(crate) rel: PathBuf,
    pub(crate) mode: &'static str,
    /// File content, or for a symlink its target -- which is what git
    /// stores in the blob.
    pub(crate) bytes: Vec<u8>,
}

/// One file as a commit records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    /// Registry-root-relative.
    pub path: PathBuf,
    /// `100644`, `100755` or `120000`.
    pub mode: String,
    /// File content, or for a symlink its target.
    pub bytes: Vec<u8>,
}

type TrailerList = Vec<(String, String)>;

const MODE_FILE: &str = "100644";
const MODE_EXEC: &str = "100755";
const MODE_LINK: &str = "120000";

/// A registry that is a git working tree.
#[derive(Debug)]
pub struct Repo {
    git: Git,
    work_root: PathBuf,
    git_dir: PathBuf,
    /// The registry root relative to the repository root: empty when
    /// the registry *is* the repository (today's layout), non-empty
    /// when several registries share one repository.
    prefix: PathBuf,
    registry_root: PathBuf,
}

impl Repo {
    /// The repository containing `registry_root`, or `None` when the
    /// path is not in one.
    ///
    /// `None` is the "no history here" answer a caller in `auto` mode
    /// acts on; a git that cannot be run at all is an error instead,
    /// because that is a deployment fault rather than a registry
    /// without a repository.
    pub fn discover(registry_root: &Path) -> Result<Option<Repo>, Error> {
        let registry_root = registry_root
            .canonicalize()
            .map_err(Error::io("canonicalize registry root", registry_root))?;
        let git = Git::at(&registry_root);
        let run = git.try_run(&["rev-parse", "--show-toplevel", "--absolute-git-dir"], &[], None)?;
        if !run.ok {
            if run.stderr.contains("not a git repository") {
                return Ok(None);
            }
            return Err(Error::Git {
                cmd: "rev-parse --show-toplevel".into(),
                status: run.status,
                stderr: run.stderr,
            });
        }
        let text = run.text();
        let mut lines = text.lines();
        let work_root = PathBuf::from(lines.next().unwrap_or_default());
        let git_dir = PathBuf::from(lines.next().unwrap_or_default());
        let work_root = work_root
            .canonicalize()
            .map_err(Error::io("canonicalize work root", &work_root))?;
        let prefix = registry_root
            .strip_prefix(&work_root)
            .map_err(|_| Error::PathEscapes(registry_root.clone()))?
            .to_path_buf();
        Ok(Some(Repo {
            git: Git::at(&work_root),
            work_root,
            git_dir,
            prefix,
            registry_root,
        }))
    }

    /// A registry-root-relative path, as a repository-root-relative one.
    fn repo_rel(&self, rel: &Path) -> Result<PathBuf, Error> {
        if rel.as_os_str().is_empty()
            || rel.is_absolute()
            || rel.components().any(|c| {
                matches!(c, Component::ParentDir | Component::RootDir | Component::CurDir)
            })
        {
            return Err(Error::PathEscapes(rel.to_path_buf()));
        }
        if rel.as_os_str().as_encoded_bytes().contains(&b'\n') {
            return Err(Error::NewlineInPath(rel.to_path_buf()));
        }
        Ok(self.prefix.join(rel))
    }

    fn repo_rels(&self, rels: &[&Path]) -> Result<Vec<String>, Error> {
        rels.iter()
            .map(|r| Ok(path_str(&self.repo_rel(r)?)))
            .collect()
    }

    /// An empty pathspec means the whole tree to git, never "nothing".
    fn member_rels(&self, rels: &[&Path]) -> Result<Vec<String>, Error> {
        if rels.is_empty() {
            return Err(Error::NoPaths);
        }
        self.repo_rels(rels)
    }

    pub fn head(&self) -> Result<Head, Error> {
        let branch = self
            .git
            .try_run(&["symbolic-ref", "--quiet", "--short", "HEAD"], &[], None)?;
        if !branch.ok {
            return Err(Error::DetachedHead(self.registry_root.clone()));
        }
        let sha = self.git.try_run(&["rev-parse", "HEAD"], &[], None)?;
        if !sha.ok {
            return Err(Error::Unborn {
                path: self.registry_root.clone(),
            });
        }
        Ok(Head {
            sha: Sha(sha.text()),
            branch: branch.text(),
        })
    }

    /// Everything that must hold before a promotion writes anything.
    ///
    /// `paths` are the registry-root-relative paths the promotion will
    /// write. Any uncommitted change under them -- modified, staged or
    /// untracked -- refuses the promotion: the commit stages those
    /// paths wholesale, so it cannot tell the operator's edit from the
    /// promotion's own write.
    ///
    /// `exempt` names paths where a dirty working tree is the content
    /// being promoted rather than someone else's edit. A baseline
    /// recipe with no upstream tarball is built in place, in the
    /// canonical tree, so its destination is dirty by construction.
    pub fn preflight(&self, paths: &[&Path], exempt: &[&Path]) -> Result<Head, Error> {
        let head = self.head()?;
        for (marker, what) in [
            ("MERGE_HEAD", "merge"),
            ("rebase-merge", "rebase"),
            ("rebase-apply", "rebase"),
            ("CHERRY_PICK_HEAD", "cherry-pick"),
            ("REVERT_HEAD", "revert"),
            ("BISECT_LOG", "bisect"),
        ] {
            if self.git_dir.join(marker).exists() {
                return Err(Error::InProgress {
                    path: self.work_root.clone(),
                    what,
                });
            }
        }

        let mut args = vec![
            "status".to_string(),
            "--porcelain=v1".to_string(),
            "-z".to_string(),
            "--untracked-files=all".to_string(),
            "--".to_string(),
        ];
        args.extend(self.member_rels(paths)?);
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = self.git.run(&argv, &[], None)?;

        let exempt = self.repo_rels(exempt)?;
        let dirty: Vec<String> = parse_status_z(&run.stdout)
            .into_iter()
            .filter(|p| !exempt.iter().any(|e| under(p, e)))
            .collect();
        if !dirty.is_empty() {
            return Err(Error::Dirty { paths: dirty });
        }
        Ok(head)
    }

    /// Commit `add` (registry-root-relative paths) as they stand in the
    /// working tree, and move the branch to the new commit.
    ///
    /// The staging happens in a private index built from `head`, so
    /// nothing outside `add` can reach the commit and the operator's
    /// own index is untouched. The ref move is guarded by `head`: if
    /// the branch has moved, nothing is written and the error says so.
    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &self,
        add: &[&Path],
        msg: &Message,
        author: &Identity,
        committer: &Identity,
        when: &Timestamp,
        head: &Head,
    ) -> Result<Sha, Error> {
        let (an, ae) = author.sanitized("author")?;
        let (cn, ce) = committer.sanitized("committer")?;
        let message = msg.render()?;
        let paths = self.member_rels(add)?;
        head.sha.checked()?;

        let index = ScratchIndex::new(&self.git_dir);
        let env = [index.env()];

        self.git.run(&["read-tree", head.sha.as_str()], &env, None)?;
        let mut args = vec!["add".to_string(), "-A".to_string(), "--".to_string()];
        args.extend(paths);
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        self.git.run(&argv, &env, None)?;
        let tree = self.git.run(&["write-tree"], &env, None)?.text();

        let ident = [
            ("GIT_AUTHOR_NAME", OsString::from(an)),
            ("GIT_AUTHOR_EMAIL", OsString::from(ae)),
            ("GIT_AUTHOR_DATE", OsString::from(when.as_str())),
            ("GIT_COMMITTER_NAME", OsString::from(cn)),
            ("GIT_COMMITTER_EMAIL", OsString::from(ce)),
            ("GIT_COMMITTER_DATE", OsString::from(when.as_str())),
        ];
        let new = self
            .git
            .run(
                &["commit-tree", &tree, "-p", head.sha.as_str()],
                &ident,
                Some(message.as_bytes()),
            )?
            .text();

        let moved = self.git.try_run(
            &["update-ref", &head.ref_name(), &new, head.sha.as_str()],
            &[],
            None,
        )?;
        if !moved.ok {
            return Err(self.ref_refused(&head.ref_name(), &head.sha, moved));
        }
        let new = Sha(new);
        if let Err(cause) = self.sync_index(&new, add) {
            return Err(self.take_back(head, &new, cause));
        }
        Ok(new)
    }

    /// An Err from commit must mean the branch did not move, so a commit
    /// whose index sync failed is taken back off the branch.
    fn take_back(&self, head: &Head, landed: &Sha, cause: Error) -> Error {
        let args = ["update-ref", &head.ref_name(), head.sha.as_str(), landed.as_str()];
        match self.git.try_run(&args, &[], None) {
            Ok(run) if run.ok => cause,
            Ok(run) => Error::Landed {
                sha: landed.clone(),
                reason: format!("{cause}; taking it back failed: {}", run.stderr),
            },
            Err(e) => Error::Landed {
                sha: landed.clone(),
                reason: format!("{cause}; taking it back failed: {e}"),
            },
        }
    }

    /// Without this the real index still describes the previous commit; path-scoped, it touches no file.
    fn sync_index(&self, sha: &Sha, paths: &[&Path]) -> Result<(), Error> {
        let mut args = vec!["reset".to_string(), "-q".to_string(), sha.as_str().to_string(), "--".to_string()];
        args.extend(self.member_rels(paths)?);
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        self.git.run(&argv, &[], None)?;
        Ok(())
    }

    /// Move the branch from `from` back to `back_to`, and point the
    /// index at it for `paths`.
    ///
    /// The working tree is deliberately left exactly as it is: git
    /// cannot restore untracked content a promotion overwrote, so
    /// file-level undo belongs to the caller's own rollback record.
    pub fn undo_ref(&self, from: &Sha, back_to: &Head, paths: &[&Path]) -> Result<(), Error> {
        self.member_rels(paths)?;
        from.checked()?;
        back_to.sha.checked()?;
        let run = self.git.try_run(
            &["update-ref", &back_to.ref_name(), back_to.sha.as_str(), from.as_str()],
            &[],
            None,
        )?;
        if !run.ok {
            return Err(self.ref_refused(&back_to.ref_name(), from, run));
        }
        self.sync_index(&back_to.sha, paths)
    }

    /// A refused update-ref is HeadMoved only when the branch really is
    /// elsewhere; otherwise (a stale lock, a full disk) git's own words.
    fn ref_refused(&self, ref_name: &str, expected: &Sha, refused: Run) -> Error {
        let found = self
            .git
            .try_run(&["rev-parse", "--verify", "--quiet", ref_name], &[], None)
            .ok()
            .filter(|r| r.ok)
            .map(|r| Sha(r.text()))
            .unwrap_or_else(|| Sha("unknown".into()));
        if found == *expected {
            return Error::Git {
                cmd: format!("update-ref {ref_name}"),
                status: refused.status,
                stderr: refused.stderr,
            };
        }
        Error::HeadMoved {
            expected: expected.clone(),
            found,
        }
    }

    /// Read every file `rels` covers out of the working tree, in the
    /// form a git tree stores it.
    ///
    /// Empty directories are absent, because git has no way to record
    /// one; `verify_tree` compares against this, so an empty
    /// `patches/` directory in a recipe is not a divergence.
    pub(crate) fn snapshot(&self, rels: &[&Path]) -> Result<Vec<FileEntry>, Error> {
        let mut out = Vec::new();
        for rel in rels {
            let repo_rel = self.repo_rel(rel)?;
            let abs = self.work_root.join(&repo_rel);
            collect(&abs, &repo_rel, &mut out)?;
        }
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        Ok(out)
    }

    /// Assert that what `sha` records under `rels` is exactly what the
    /// working tree holds there, whatever rewrote it on the way in.
    pub fn verify_tree(&self, sha: &Sha, rels: &[&Path]) -> Result<(), Error> {
        self.member_rels(rels)?;
        sha.checked()?;
        let on_disk = self.snapshot(rels)?;
        let mut args = vec![
            "ls-tree".to_string(),
            "-r".to_string(),
            "-z".to_string(),
            sha.as_str().to_string(),
            "--".to_string(),
        ];
        args.extend(self.repo_rels(rels)?);
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let listed = self.git.run(&argv, &[], None)?;
        let in_tree = parse_ls_tree_z(&listed.stdout);

        let disk_paths: BTreeSet<String> = on_disk.iter().map(|e| path_str(&e.rel)).collect();
        for path in in_tree.keys() {
            if !disk_paths.contains(path) {
                return Err(Error::Verify {
                    sha: sha.clone(),
                    path: path.clone(),
                    reason: "committed but absent from the working tree".into(),
                });
            }
        }

        let disk_paths: Vec<String> = disk_paths.into_iter().collect();
        let blobs = self.read_blobs(sha, &disk_paths)?;
        for entry in &on_disk {
            let path = path_str(&entry.rel);
            let Some((mode, _oid)) = in_tree.get(&path) else {
                return Err(Error::Verify {
                    sha: sha.clone(),
                    path,
                    reason: "written to the working tree but missing from the commit".into(),
                });
            };
            if mode != entry.mode {
                return Err(Error::Verify {
                    sha: sha.clone(),
                    path,
                    reason: format!("mode {mode} in the commit, {} on disk", entry.mode),
                });
            }
            match blobs.get(&path) {
                Some(bytes) if bytes == &entry.bytes => {}
                Some(bytes) => {
                    return Err(Error::Verify {
                        sha: sha.clone(),
                        path,
                        reason: format!(
                            "content differs ({} bytes committed, {} on disk)",
                            bytes.len(),
                            entry.bytes.len()
                        ),
                    });
                }
                None => {
                    return Err(Error::Verify {
                        sha: sha.clone(),
                        path,
                        reason: "no blob in the commit".into(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Commits on HEAD's history that touched `rel`, newest first.
    pub fn history(&self, rel: &Path) -> Result<Vec<Sha>, Error> {
        let path = path_str(&self.repo_rel(rel)?);
        let run = self.git.run(&["rev-list", "HEAD", "--", &path], &[], None)?;
        Ok(run.text().lines().map(|l| Sha(l.to_string())).collect())
    }

    /// Every file commit `sha` records under `rel`, registry-relative.
    pub fn files_at(&self, sha: &Sha, rel: &Path) -> Result<Vec<TreeFile>, Error> {
        let path = path_str(&self.repo_rel(rel)?);
        let listed = self
            .git
            .run(&["ls-tree", "-r", "-z", sha.checked()?, "--", &path], &[], None)?;
        let in_tree = parse_ls_tree_z(&listed.stdout);
        // cat-file --batch reads one request per line, so a newline in a
        // name would pair every later path with the wrong blob.
        if let Some(bad) = in_tree.keys().find(|p| p.contains('\n')) {
            return Err(Error::Verify {
                sha: sha.clone(),
                path: bad.clone(),
                reason: "a newline in the file name cannot be read back".into(),
            });
        }
        let paths: Vec<String> = in_tree.keys().cloned().collect();
        let mut blobs = self.read_blobs(sha, &paths)?;
        in_tree
            .into_iter()
            .map(|(p, (mode, _))| {
                let bytes = blobs.remove(&p).ok_or_else(|| Error::Verify {
                    sha: sha.clone(),
                    path: p.clone(),
                    reason: "listed in the tree but no blob read back".into(),
                })?;
                let path = Path::new(&p)
                    .strip_prefix(&self.prefix)
                    .map_err(|_| Error::PathEscapes(PathBuf::from(&p)))?
                    .to_path_buf();
                Ok(TreeFile { path, mode, bytes })
            })
            .collect()
    }

    fn read_blobs(
        &self,
        sha: &Sha,
        paths: &[String],
    ) -> Result<BTreeMap<String, Vec<u8>>, Error> {
        let mut out = BTreeMap::new();
        if paths.is_empty() {
            return Ok(out);
        }
        let mut stdin = String::new();
        for p in paths {
            stdin.push_str(&format!("{}:{}\n", sha.as_str(), p));
        }
        let run = self.git.run(&["cat-file", "--batch"], &[], Some(stdin.as_bytes()))?;
        let mut rest = run.stdout.as_slice();
        for path in paths {
            let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
                break;
            };
            let header = String::from_utf8_lossy(&rest[..nl]).to_string();
            rest = &rest[nl + 1..];
            let Some(size) = header
                .rsplit(' ')
                .next()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                // "<oid> missing" -- the path-set check above reports it.
                continue;
            };
            let Some(body) = rest.get(..size) else {
                break;
            };
            out.insert(path.clone(), body.to_vec());
            rest = &rest[size..];
            if rest.first() == Some(&b'\n') {
                rest = &rest[1..];
            }
        }
        Ok(out)
    }

    /// Commits reachable from HEAD but not from `from`, each with its
    /// trailers.
    ///
    /// Bounded by construction: the caller records the head it started
    /// at, so recovery reads the handful of commits made since, never
    /// the whole history.
    pub fn trailers_between(&self, from: &Sha) -> Result<Vec<(Sha, TrailerList)>, Error> {
        let range = format!("{}..HEAD", from.checked()?);
        let listed = self.git.try_run(&["rev-list", &range], &[], None)?;
        if !listed.ok {
            return Err(Error::Git {
                cmd: format!("rev-list {range}"),
                status: listed.status,
                stderr: listed.stderr,
            });
        }
        let mut out = Vec::new();
        for line in listed.text().lines() {
            let sha = Sha(line.to_string());
            let body = self.git.run(&["cat-file", "commit", sha.as_str()], &[], None)?;
            let text = String::from_utf8_lossy(&body.stdout);
            let message = text.split_once("\n\n").map(|(_, m)| m).unwrap_or("");
            out.push((sha, crate::message::parse_trailers(message)));
        }
        Ok(out)
    }
}

fn collect(abs: &Path, rel: &Path, out: &mut Vec<FileEntry>) -> Result<(), Error> {
    let meta = match std::fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io("stat", abs)(e)),
    };
    if meta.is_symlink() {
        let target = std::fs::read_link(abs).map_err(Error::io("read symlink", abs))?;
        out.push(FileEntry {
            rel: rel.to_path_buf(),
            mode: MODE_LINK,
            bytes: path_str(&target).into_bytes(),
        });
        return Ok(());
    }
    if meta.is_dir() {
        let mut names: Vec<PathBuf> = std::fs::read_dir(abs)
            .map_err(Error::io("read dir", abs))?
            .map(|e| e.map(|e| e.file_name().into()))
            .collect::<Result<_, _>>()
            .map_err(Error::io("read dir entry", abs))?;
        names.sort();
        for name in names {
            if name == Path::new(".git") {
                continue;
            }
            collect(&abs.join(&name), &rel.join(&name), out)?;
        }
        return Ok(());
    }
    let bytes = std::fs::read(abs).map_err(Error::io("read", abs))?;
    out.push(FileEntry {
        rel: rel.to_path_buf(),
        mode: if is_exec(&meta) { MODE_EXEC } else { MODE_FILE },
        bytes,
    });
    Ok(())
}

#[cfg(unix)]
fn is_exec(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_exec(_meta: &std::fs::Metadata) -> bool {
    false
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

/// `git status --porcelain=v1 -z` records: two status characters, a
/// space, then the path. A rename adds a second NUL-terminated field
/// for the original path, which we skip.
fn parse_status_z(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut fields = bytes.split(|b| *b == 0).filter(|f| !f.is_empty());
    while let Some(field) = fields.next() {
        if field.len() < 4 {
            continue;
        }
        let (status, path) = field.split_at(3);
        if matches!(status[0], b'R' | b'C') {
            let _ = fields.next();
        }
        out.push(String::from_utf8_lossy(path).to_string());
    }
    out
}

/// `git ls-tree -r -z` records: `<mode> SP <type> SP <oid> TAB <path>`.
fn parse_ls_tree_z(bytes: &[u8]) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    for field in bytes.split(|b| *b == 0).filter(|f| !f.is_empty()) {
        let text = String::from_utf8_lossy(field).to_string();
        let Some((meta, path)) = text.split_once('\t') else {
            continue;
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        out.insert(path.to_string(), (parts[0].to_string(), parts[2].to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_z_reports_each_path_and_steps_over_a_rename_source() {
        let raw = b" M recipes/zlib/recipe.toml\0?? recipes/new/\0R  to/path\0from/path\0";
        assert_eq!(
            parse_status_z(raw),
            vec![
                "recipes/zlib/recipe.toml".to_string(),
                "recipes/new/".to_string(),
                "to/path".to_string(),
            ]
        );
    }

    #[test]
    fn status_z_keeps_a_one_character_path_and_drops_a_bare_status() {
        assert_eq!(parse_status_z(b" M a\0?? \0"), vec!["a".to_string()]);
    }

    #[test]
    fn ls_tree_z_keeps_mode_and_oid_per_path() {
        let raw = b"100755 blob abc123\tbin/run\x00120000 blob def456\tlink\0";
        let got = parse_ls_tree_z(raw);
        assert_eq!(got["bin/run"].0, "100755");
        assert_eq!(got["link"].0, "120000");
        assert_eq!(got["link"].1, "def456");
    }

    proptest::proptest! {
        #[test]
        fn git_output_parsers_never_panic(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = parse_status_z(&raw);
            let _ = parse_ls_tree_z(&raw);
        }
    }

    #[test]
    fn under_matches_a_directory_but_not_a_sibling_prefix() {
        assert!(under("recipes/zlib", "recipes/zlib"));
        assert!(under("recipes/zlib/recipe.toml", "recipes/zlib"));
        assert!(!under("recipes/zlibfoo/recipe.toml", "recipes/zlib"));
    }
}
