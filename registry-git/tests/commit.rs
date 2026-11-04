//! Every promise this crate makes, against a real git repository.
//!
//! The fixture deliberately models the registry as it is on a working
//! box: a checkout that already carries unrelated modified files and
//! whole untracked directories the operator has not committed yet.

use std::path::{Path, PathBuf};

use registry_git::{Identity, Message, Repo, Timestamp};

const WHEN: &str = "2026-09-02T10:11:12+00:00";

fn approver() -> Identity {
    Identity::new("Auke Kok", "sofar@foo-projects.org")
}

fn service() -> Identity {
    Identity::new("ur designer", "designer@ur-build.lan")
}

fn when() -> Timestamp {
    Timestamp::new(WHEN).unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.org")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.org")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00+00:00")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00+00:00")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

/// A registry repo with one committed recipe, plus the working-tree
/// noise a real one carries.
fn fixture() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("common");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "registry.toml", "required_in_closure = \"filesystem\"\n\n[[recipe]]\npath = \"recipes/zlib\"\n");
    write(&root, "recipes/zlib/recipe.toml", "name = \"zlib\"\nversion = \"1.3.0\"\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "seed"]);
    let root2 = root.clone();
    (tmp, root2)
}

/// The operator's uncommitted work, on paths this promotion never
/// touches.
fn add_unrelated_wip(root: &Path) {
    write(root, "recipes/zlib/notes.txt", "operator scratch\n");
    write(root, "sets/desktop.toml", "hand edit\n");
    git(root, &["add", "sets/desktop.toml"]);
    write(root, "sets/desktop.toml", "hand edit, again\n");
    write(root, "recipes/handwritten/recipe.toml", "untracked recipe\n");
}

fn promote(root: &Path, name: &str, version: &str) {
    write(
        root,
        &format!("recipes/{name}/recipe.toml"),
        &format!("name = \"{name}\"\nversion = \"{version}\"\n"),
    );
}

fn msg(subject: &str) -> Message {
    Message::new(subject)
        .trailer("Proposal", "01JBQTESTTESTTESTTESTTESTTE")
        .trailer("Approved-By", "Auke Kok <sofar@foo-projects.org>")
}

#[test]
fn a_promotion_commits_only_its_own_paths_and_leaves_the_operators_work_alone() {
    let (_tmp, root) = fixture();
    add_unrelated_wip(&root);
    let staged_before = git(&root, &["diff", "--cached", "--name-only"]);

    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();

    let files = git(&root, &["show", "--name-only", "--format=", &sha.to_string()]);
    assert_eq!(files, "recipes/curl/recipe.toml");

    let status = git(&root, &["status", "--porcelain"]);
    assert!(status.contains("sets/desktop.toml"), "{status}");
    assert!(status.contains("recipes/handwritten/"), "{status}");
    assert!(status.contains("recipes/zlib/notes.txt"), "{status}");

    assert_eq!(
        git(&root, &["diff", "--cached", "--name-only"]),
        staged_before,
        "the operator's staged work must be exactly as they left it"
    );
    assert_eq!(
        git(&root, &["show", ":sets/desktop.toml"]),
        "hand edit",
        "and still hold the content they staged, not the newer worktree copy"
    );
    assert!(
        !git(&root, &["status", "--porcelain"]).contains("recipes/curl"),
        "the committed paths are settled in the index, not reported as deleted"
    );
    assert!(
        std::fs::read_dir(root.join(".git"))
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with("registry-git-")),
        "the private index must not outlive the commit"
    );
}

#[test]
fn the_commit_names_the_approver_as_author_and_the_service_as_committer() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let who = git(&root, &["show", "-s", "--format=%an|%ae|%cn|%ce", &sha.to_string()]);
    assert_eq!(
        who,
        "Auke Kok|sofar@foo-projects.org|ur designer|designer@ur-build.lan"
    );
    let dates = git(&root, &["show", "-s", "--format=%aI|%cI", &sha.to_string()]);
    for d in dates.split('|') {
        assert!(d.starts_with("2026-09-02T10:11:12"), "{dates}");
    }
}

#[test]
fn the_same_promotion_twice_produces_the_same_commit_id() {
    let one = {
        let (_tmp, root) = fixture();
        let repo = Repo::discover(&root).unwrap().unwrap();
        let paths = [Path::new("recipes/curl")];
        let head = repo.preflight(&paths, &[]).unwrap();
        promote(&root, "curl", "8.19.0");
        repo.commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
            .unwrap()
    };
    let two = {
        let (_tmp, root) = fixture();
        let repo = Repo::discover(&root).unwrap().unwrap();
        let paths = [Path::new("recipes/curl")];
        let head = repo.preflight(&paths, &[]).unwrap();
        promote(&root, "curl", "8.19.0");
        repo.commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
            .unwrap()
    };
    assert_eq!(one, two, "the date comes from the decision, not the clock");
}

#[test]
fn replacing_a_recipe_records_the_files_it_dropped() {
    let (_tmp, root) = fixture();
    write(&root, "recipes/zlib/patches/old.patch", "--- a\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "zlib with a patch"]);

    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/zlib")];
    let head = repo.preflight(&paths, &[]).unwrap();
    std::fs::remove_dir_all(root.join("recipes/zlib")).unwrap();
    promote(&root, "zlib", "1.3.1");
    let sha = repo
        .commit(&paths, &msg("zlib: 1.3.1-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();

    let stat = git(&root, &["show", "--name-status", "--format=", &sha.to_string()]);
    assert!(stat.contains("D\trecipes/zlib/patches/old.patch"), "{stat}");
    assert!(stat.contains("M\trecipes/zlib/recipe.toml"), "{stat}");
}

#[test]
fn an_untracked_recipe_directory_becomes_tracked() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/brand-new")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "brand-new", "1.0");
    let sha = repo
        .commit(&paths, &msg("brand-new: 1.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();
    assert_eq!(
        git(&root, &["show", "--name-status", "--format=", &sha.to_string()]),
        "A\trecipes/brand-new/recipe.toml"
    );
}

#[test]
fn an_empty_directory_is_not_a_divergence() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    std::fs::create_dir_all(root.join("recipes/curl/patches")).unwrap();
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths)
        .expect("git cannot record an empty dir, and that is inert");
}

#[cfg(unix)]
#[test]
fn a_symlink_and_an_exec_bit_survive_the_round_trip() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let script = root.join("recipes/curl/hook.sh");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("recipe.toml", root.join("recipes/curl/alias.toml")).unwrap();
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();

    let listing = git(&root, &["ls-tree", "-r", &sha.to_string(), "--", "recipes/curl"]);
    assert!(listing.contains("100755 blob"), "{listing}");
    assert!(listing.contains("120000 blob"), "{listing}");
}

#[test]
fn verify_refuses_a_commit_a_filter_rewrote() {
    let (_tmp, root) = fixture();
    write(&root, ".gitattributes", "*.toml text eol=lf\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "attributes"]);

    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    // Written with CRLF; `text` normalizes it to LF in the object, so the
    // commit no longer holds the bytes the promotion put on disk.
    write(&root, "recipes/curl/recipe.toml", "name = \"curl\"\r\nversion = \"8.19.0\"\r\n");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(
        err.to_string().contains("does not match what was written"),
        "{err}"
    );
}

#[test]
fn preflight_refuses_a_dirty_member_path_and_a_dirty_registry_toml() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();

    write(&root, "recipes/zlib/recipe.toml", "hand edit\n");
    let err = repo.preflight(&[Path::new("recipes/zlib")], &[]).unwrap_err();
    assert!(err.to_string().contains("recipes/zlib/recipe.toml"), "{err}");

    let (_tmp2, root2) = fixture();
    let repo2 = Repo::discover(&root2).unwrap().unwrap();
    write(&root2, "registry.toml", "hand edit\n");
    let err = repo2.preflight(&[Path::new("registry.toml")], &[]).unwrap_err();
    assert!(err.to_string().contains("registry.toml"), "{err}");
}

#[test]
fn preflight_allows_an_exempt_in_place_candidate() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    write(&root, "recipes/zlib/recipe.toml", "built in place\n");
    repo.preflight(&[Path::new("recipes/zlib")], &[Path::new("recipes/zlib")])
        .expect("a baseline recipe is built in the canonical tree; that is the content");
}

#[test]
fn preflight_refuses_a_detached_head_and_an_interrupted_operation() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];

    std::fs::write(root.join(".git/MERGE_HEAD"), "deadbeef\n").unwrap();
    let err = repo.preflight(&paths, &[]).unwrap_err();
    assert!(err.to_string().contains("merge in progress"), "{err}");
    std::fs::remove_file(root.join(".git/MERGE_HEAD")).unwrap();

    let sha = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["checkout", "-q", "--detach", &sha]);
    let err = repo.preflight(&paths, &[]).unwrap_err();
    assert!(err.to_string().contains("detached"), "{err}");
}

#[test]
fn a_branch_that_moved_under_us_is_reported_not_clobbered() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");

    write(&root, "sets/desktop.toml", "operator commit\n");
    git(&root, &["add", "sets/desktop.toml"]);
    git(&root, &["commit", "-qm", "operator got there first"]);
    let theirs = git(&root, &["rev-parse", "HEAD"]);

    let err = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap_err();
    assert!(err.to_string().contains("moved under us"), "{err}");
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), theirs, "their commit stands");
}

#[test]
fn undo_moves_the_ref_back_and_touches_no_file() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let before = std::fs::read(root.join("recipes/curl/recipe.toml")).unwrap();
    repo.undo_ref(&sha, &head, &paths).unwrap();

    assert_eq!(git(&root, &["rev-parse", "HEAD"]), head.sha.to_string());
    assert_eq!(
        std::fs::read(root.join("recipes/curl/recipe.toml")).unwrap(),
        before,
        "history undo is not file undo",
    );
    assert!(git(&root, &["status", "--porcelain"]).contains("recipes/curl/"));
}

#[test]
fn recovery_finds_the_promotion_that_committed_before_the_journal_advanced() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    write(&root, "sets/desktop.toml", "later, by hand\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "an operator commit on top"]);

    let found = repo.trailers_between(&head.sha).unwrap();
    assert_eq!(found.len(), 2, "HEAD is not necessarily ours");
    let ours = found.iter().find(|(s, _)| *s == sha).expect("our commit");
    assert!(
        ours.1
            .iter()
            .any(|(k, v)| k == "Proposal" && v == "01JBQTESTTESTTESTTESTTESTTE")
    );
    let theirs = found.iter().find(|(s, _)| *s != sha).unwrap();
    assert!(theirs.1.is_empty(), "a hand commit carries no trailers");
}

#[test]
fn a_hook_cannot_gate_a_promotion_and_a_repo_identity_cannot_claim_it() {
    let (_tmp, root) = fixture();
    let hooks = root.join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join("pre-commit");
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    git(&root, &["config", "user.name", "Repo Local"]);
    git(&root, &["config", "user.email", "repo@local"]);

    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    assert_eq!(
        git(&root, &["show", "-s", "--format=%ae", &sha.to_string()]),
        "sofar@foo-projects.org"
    );
}

#[test]
fn a_registry_that_is_not_a_repository_is_not_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("buildroot");
    std::fs::create_dir_all(root.join("recipes")).unwrap();
    assert!(Repo::discover(&root).unwrap().is_none());
}

#[test]
fn a_registry_nested_in_a_shared_repository_commits_repo_relative_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("recipes-repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    git(&repo_root, &["init", "-q", "-b", "main"]);
    write(&repo_root, "common/registry.toml", "\n");
    write(&repo_root, "base/registry.toml", "\n");
    git(&repo_root, &["add", "-A"]);
    git(&repo_root, &["commit", "-qm", "two registries, one repo"]);

    let registry = repo_root.join("common");
    let repo = Repo::discover(&registry).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&registry, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();
    assert_eq!(
        git(&repo_root, &["show", "--name-only", "--format=", &sha.to_string()]),
        "common/recipes/curl/recipe.toml"
    );
}

#[test]
fn a_path_that_climbs_out_of_the_registry_is_refused() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let err = repo.preflight(&[Path::new("../elsewhere")], &[]).unwrap_err();
    assert!(err.to_string().contains("not inside the registry root"), "{err}");
}

#[test]
fn a_batch_lands_as_one_commit_carrying_one_trailer_per_member() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths: Vec<PathBuf> = ["recipes/ripgrep", "recipes/serde", "recipes/tokio", "registry.toml"]
        .iter()
        .map(PathBuf::from)
        .collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let head = repo.preflight(&refs, &[]).unwrap();

    for name in ["ripgrep", "serde", "tokio"] {
        promote(&root, name, "1.0");
    }
    write(
        &root,
        "registry.toml",
        "required_in_closure = \"filesystem\"\n\n[[recipe]]\npath = \"recipes/zlib\"\n\n\
         [[recipe]]\npath = \"recipes/ripgrep\"\n\n[[recipe]]\npath = \"recipes/serde\"\n\n\
         [[recipe]]\npath = \"recipes/tokio\"\n",
    );

    let message = Message::new("flush 3 members of plan rustplan:9f3a")
        .body_line("Closure 'rust-1.90', stage mode, all-or-none.")
        .trailer("Member", "name=ripgrep nvr=1.0-1 origin=upstream-watcher")
        .trailer("Member", "name=serde nvr=1.0-1 origin=abi")
        .trailer("Member", "name=tokio nvr=1.0-1 origin=converger")
        .trailer("Approved-By", "Auke Kok <sofar@foo-projects.org>");
    let sha = repo
        .commit(&refs, &message, &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &refs).unwrap();

    assert_eq!(git(&root, &["rev-list", "--count", &format!("{}..HEAD", head.sha)]), "1");
    let members: Vec<_> = repo.trailers_between(&head.sha).unwrap()[0]
        .1
        .iter()
        .filter(|(k, _)| k == "Member")
        .cloned()
        .collect();
    assert_eq!(members.len(), 3);
    let files = git(&root, &["show", "--name-only", "--format=", &sha.to_string()]);
    assert!(files.contains("registry.toml"), "{files}");
    assert!(files.contains("recipes/tokio/recipe.toml"), "{files}");
}

#[test]
fn a_repository_with_no_commits_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("fresh");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    let repo = Repo::discover(&root).unwrap().unwrap();
    let err = repo.preflight(&[Path::new("recipes/curl")], &[]).unwrap_err();
    assert!(err.to_string().contains("no commits yet"), "{err}");
}

#[test]
fn a_registry_root_that_does_not_exist_is_an_io_error() {
    let tmp = tempfile::tempdir().unwrap();
    let err = Repo::discover(&tmp.path().join("absent")).unwrap_err();
    assert!(err.to_string().contains("canonicalize registry root"), "{err}");
}

#[test]
fn verify_reports_a_file_the_commit_holds_but_the_tree_no_longer_does() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    std::fs::remove_file(root.join("recipes/curl/recipe.toml")).unwrap();
    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(err.to_string().contains("absent from the working tree"), "{err}");
}

#[test]
fn a_removed_recipe_verifies_as_removed() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/zlib")];
    let head = repo.preflight(&paths, &[]).unwrap();
    std::fs::remove_dir_all(root.join("recipes/zlib")).unwrap();
    let sha = repo
        .commit(&paths, &msg("zlib: drop"), &approver(), &service(), &when(), &head)
        .unwrap();

    assert_eq!(git(&root, &["ls-tree", "-r", &sha.to_string(), "--", "recipes/zlib"]), "");
    repo.verify_tree(&sha, &paths).unwrap();
}

#[test]
fn verify_refuses_a_path_it_cannot_stat_rather_than_reading_it_as_absent() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let head = repo.head().unwrap();
    let paths = [Path::new("recipes/zlib/recipe.toml/patches")];
    let err = repo.verify_tree(&head.sha, &paths).unwrap_err();
    assert!(matches!(err, registry_git::Error::Io { .. }), "{err}");
}

#[test]
fn head_reports_the_branch_the_promotion_will_move() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let head = repo.head().unwrap();
    assert_eq!(head.branch, "main");
    assert_eq!(head.sha.to_string(), git(&root, &["rev-parse", "HEAD"]));
}

#[cfg(unix)]
#[test]
fn a_group_or_other_exec_bit_alone_is_not_an_exec_file() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    for (name, mode) in [("g.sh", 0o610), ("o.sh", 0o601)] {
        let p = root.join("recipes/curl").join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths)
        .expect("git records only the owner exec bit");
}

#[test]
fn a_commit_whose_index_sync_fails_is_taken_back_off_the_branch() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    std::fs::write(root.join(".git/index.lock"), "").unwrap();

    let err = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap_err();
    assert!(matches!(err, registry_git::Error::Git { .. }), "{err}");
    assert!(err.to_string().contains("index.lock"), "{err}");
    assert_eq!(
        git(&root, &["rev-parse", "refs/heads/main"]),
        head.sha.to_string(),
        "an Err never leaves the branch moved"
    );
}

#[cfg(unix)]
#[test]
fn a_commit_that_cannot_be_taken_back_is_reported_as_landed() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let index = root.join(".git/index");
    std::fs::remove_file(&index).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&index).status().unwrap();
    assert!(made.success());

    let branch = root.join(".git/refs/heads/main");
    let lock = root.join(".git/refs/heads/main.lock");
    let seed = head.sha.to_string();
    let jammer = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while std::fs::read_to_string(&branch).unwrap().trim() == seed {
            assert!(std::time::Instant::now() < deadline, "the branch never moved");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::write(&lock, "").unwrap();
        drop(std::fs::OpenOptions::new().write(true).open(&index).unwrap());
    });

    let err = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap_err();
    jammer.join().unwrap();
    let on_branch = git(&root, &["rev-parse", "refs/heads/main"]);
    assert_ne!(on_branch, head.sha.to_string());
    match err {
        registry_git::Error::Landed { sha, reason } => {
            assert_eq!(sha.to_string(), on_branch);
            assert!(reason.contains("main.lock"), "{reason}");
        }
        other => panic!("expected Landed, got {other}"),
    }
}

#[test]
fn a_stale_branch_lock_is_reported_as_git_says_not_as_a_moved_branch() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    std::fs::write(root.join(".git/refs/heads/main.lock"), "").unwrap();

    let err = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap_err();
    assert!(matches!(err, registry_git::Error::Git { .. }), "{err}");
    assert!(err.to_string().contains("main.lock"), "{err}");
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), head.sha.to_string());
}

#[test]
fn an_empty_or_dot_path_list_never_stands_for_the_whole_tree() {
    let (_tmp, root) = fixture();
    add_unrelated_wip(&root);
    let staged_before = git(&root, &["diff", "--cached", "--name-only"]);
    let repo = Repo::discover(&root).unwrap().unwrap();
    let head = repo.head().unwrap();

    assert!(repo.preflight(&[], &[]).is_err());
    for paths in [&[][..], &[Path::new(".")][..], &[Path::new("")][..]] {
        let err = repo
            .commit(paths, &msg("everything"), &approver(), &service(), &when(), &head)
            .unwrap_err();
        assert!(
            matches!(err, registry_git::Error::NoPaths | registry_git::Error::PathEscapes(_)),
            "{err}"
        );
    }
    assert!(repo.undo_ref(&head.sha, &head, &[]).is_err());
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), head.sha.to_string());
    assert_eq!(git(&root, &["diff", "--cached", "--name-only"]), staged_before);
}

#[test]
fn a_path_is_a_literal_not_a_glob() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let head = repo.head().unwrap();
    write(&root, "recipes/a*/recipe.toml", "name = \"a*\"\n");
    write(&root, "recipes/ab/recipe.toml", "name = \"ab\"\n");

    let paths = [Path::new("recipes/a*")];
    let sha = repo
        .commit(&paths, &msg("a*: 1-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();
    assert_eq!(
        git(&root, &["show", "--name-only", "--format=", &sha.to_string()]),
        "recipes/a*/recipe.toml"
    );
    assert!(git(&root, &["status", "--porcelain"]).contains("?? recipes/ab/"));
}

#[test]
fn a_path_with_a_newline_is_refused() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let err = repo
        .preflight(&[Path::new("recipes/x\nHEAD:registry.toml")], &[])
        .unwrap_err();
    assert!(matches!(err, registry_git::Error::NewlineInPath(_)), "{err}");
}

#[test]
fn a_dash_leading_sha_is_refused_before_it_reaches_git_as_an_option() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let bad = registry_git::Sha::from("--output=pwned");
    let paths = [Path::new("recipes/zlib")];

    let err = repo.trailers_between(&bad).unwrap_err();
    assert!(matches!(err, registry_git::Error::BadSha(_)), "{err}");
    let err = repo.verify_tree(&bad, &paths).unwrap_err();
    assert!(matches!(err, registry_git::Error::BadSha(_)), "{err}");
    let head = repo.head().unwrap();
    let err = repo.undo_ref(&bad, &head, &paths).unwrap_err();
    assert!(matches!(err, registry_git::Error::BadSha(_)), "{err}");
    let forged = registry_git::Head { sha: bad.clone(), branch: head.branch.clone() };
    let err = repo
        .commit(&paths, &msg("x"), &approver(), &service(), &when(), &forged)
        .unwrap_err();
    assert!(matches!(err, registry_git::Error::BadSha(_)), "{err}");
    assert!(!root.join("pwned").exists());
}

#[test]
fn verify_reads_back_more_blobs_than_a_pipe_holds_without_deadlocking() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/big")];
    let head = repo.preflight(&paths, &[]).unwrap();
    let body = "x".repeat(300);
    for i in 0..1500 {
        write(&root, &format!("recipes/big/files/file-with-a-longish-name-{i:05}.txt"), &body);
    }
    let sha = repo
        .commit(&paths, &msg("big: 1-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(repo.verify_tree(&sha, &paths).map_err(|e| e.to_string()));
    });
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .expect("cat-file --batch deadlocked on a full pipe")
        .unwrap();
}

#[test]
fn undo_refuses_a_branch_that_moved_past_the_commit_and_leaves_it_there() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    write(&root, "sets/desktop.toml", "operator commit\n");
    git(&root, &["add", "sets/desktop.toml"]);
    git(&root, &["commit", "-qm", "operator on top"]);
    let theirs = git(&root, &["rev-parse", "HEAD"]);

    let err = repo.undo_ref(&sha, &head, &paths).unwrap_err();
    assert!(matches!(err, registry_git::Error::HeadMoved { .. }), "{err}");
    assert!(err.to_string().contains(&theirs), "{err}");
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), theirs);
}

#[cfg(unix)]
#[test]
fn verify_names_each_kind_of_divergence() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    let file = root.join("recipes/curl/recipe.toml");

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(err.to_string().contains("mode 100644 in the commit, 100755 on disk"), "{err}");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

    write(&root, "recipes/curl/recipe.toml", "edited after the commit\n");
    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(err.to_string().contains("content differs"), "{err}");
    promote(&root, "curl", "8.19.0");

    write(&root, "recipes/curl/late.patch", "--- a\n");
    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(err.to_string().contains("missing from the commit"), "{err}");
}

#[test]
fn recovery_from_an_unknown_sha_is_an_error_not_an_empty_answer() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let unknown = registry_git::Sha::parse(&"1".repeat(40)).unwrap();
    assert!(repo.trailers_between(&unknown).is_err());
}

#[test]
fn a_repository_git_cannot_read_is_an_error_not_no_repository() {
    let (_tmp, root) = fixture();
    git(&root, &["config", "core.repositoryformatversion", "99"]);
    assert!(Repo::discover(&root).is_err());
}

#[test]
fn preflight_refuses_a_staged_member_change_and_a_staged_rename() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    write(&root, "recipes/zlib/recipe.toml", "staged, not committed\n");
    git(&root, &["add", "recipes/zlib/recipe.toml"]);
    let err = repo.preflight(&[Path::new("recipes/zlib")], &[]).unwrap_err();
    assert!(err.to_string().contains("recipes/zlib/recipe.toml"), "{err}");

    let (_tmp2, root2) = fixture();
    let repo2 = Repo::discover(&root2).unwrap().unwrap();
    git(&root2, &["mv", "recipes/zlib/recipe.toml", "recipes/zlib/moved.toml"]);
    let err = repo2.preflight(&[Path::new("recipes/zlib")], &[]).unwrap_err();
    assert!(err.to_string().contains("recipes/zlib/moved.toml"), "{err}");
}

#[cfg(unix)]
#[test]
fn preflight_sees_a_dirty_path_with_a_space_or_non_utf8_bytes() {
    use std::os::unix::ffi::OsStrExt;

    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    write(&root, "recipes/zlib/a b.toml", "spaced\n");
    let err = repo.preflight(&[Path::new("recipes/zlib")], &[]).unwrap_err();
    assert!(err.to_string().contains("recipes/zlib/a b.toml"), "{err}");

    let (_tmp2, root2) = fixture();
    let repo2 = Repo::discover(&root2).unwrap().unwrap();
    let name = std::ffi::OsStr::from_bytes(b"\xffbad.toml");
    std::fs::write(root2.join("recipes/zlib").join(name), "x\n").unwrap();
    let err = repo2.preflight(&[Path::new("recipes/zlib")], &[]).unwrap_err();
    assert!(matches!(err, registry_git::Error::Dirty { .. }), "{err}");
}

#[test]
fn preflight_refuses_every_interrupted_operation() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let sha = git(&root, &["rev-parse", "HEAD"]);
    for (marker, dir, what) in [
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
    ] {
        let p = root.join(".git").join(marker);
        if dir {
            std::fs::create_dir(&p).unwrap();
        } else {
            std::fs::write(&p, format!("{sha}\n")).unwrap();
        }
        let err = repo.preflight(&paths, &[]).unwrap_err();
        assert!(err.to_string().contains(&format!("{what} in progress")), "{marker}: {err}");
        if dir {
            std::fs::remove_dir(&p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
        }
    }
    repo.preflight(&paths, &[]).unwrap();
}

#[test]
fn verify_frames_empty_binary_and_large_blobs_by_size() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/curl")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    let dir = root.join("recipes/curl");
    std::fs::write(dir.join("a-empty"), b"").unwrap();
    std::fs::write(dir.join("b-binary"), b"\n\0deadbeef blob 3\n\0\n").unwrap();
    std::fs::write(dir.join("c-large"), vec![b'\n'; 1 << 20]).unwrap();
    std::fs::write(dir.join("d-empty"), b"").unwrap();
    let sha = repo
        .commit(&paths, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();
    repo.verify_tree(&sha, &paths).unwrap();

    std::fs::write(dir.join("b-binary"), b"\n\0deadbeef blob 3\n\0\0").unwrap();
    let err = repo.verify_tree(&sha, &paths).unwrap_err();
    assert!(err.to_string().contains("b-binary"), "{err}");
}

#[test]
fn history_lists_the_commits_that_touched_a_recipe_newest_first() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let paths = [Path::new("recipes/zlib")];
    let mut shas = Vec::new();
    for v in ["1.3.1", "1.3.2"] {
        let head = repo.preflight(&paths, &[]).unwrap();
        promote(&root, "zlib", v);
        shas.push(
            repo.commit(&paths, &msg(&format!("zlib: {v}-1")), &approver(), &service(), &when(), &head)
                .unwrap(),
        );
    }
    let curl = [Path::new("recipes/curl")];
    let head = repo.preflight(&curl, &[]).unwrap();
    promote(&root, "curl", "8.19.0");
    repo.commit(&curl, &msg("curl: 8.19.0-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let got = repo.history(Path::new("recipes/zlib")).unwrap();
    assert_eq!(got.len(), 3, "two promotions and the seed");
    assert_eq!(got[0], shas[1]);
    assert_eq!(got[1], shas[0]);
    assert!(repo.history(Path::new("recipes/nothing")).unwrap().is_empty());
    assert!(repo.history(Path::new("../escape")).is_err());
}

#[test]
fn files_at_reads_an_old_tree_back_without_touching_the_working_tree() {
    let (_tmp, root) = fixture();
    let repo = Repo::discover(&root).unwrap().unwrap();
    let seed = repo.history(Path::new("recipes/zlib")).unwrap()[0].clone();
    let paths = [Path::new("recipes/zlib")];
    let head = repo.preflight(&paths, &[]).unwrap();
    promote(&root, "zlib", "1.3.2");
    write(&root, "recipes/zlib/patches/0001-fix.patch", "--- a\n+++ b\n");
    repo.commit(&paths, &msg("zlib: 1.3.2-1"), &approver(), &service(), &when(), &head)
        .unwrap();

    let old = repo.files_at(&seed, Path::new("recipes/zlib")).unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].path, Path::new("recipes/zlib/recipe.toml"));
    assert_eq!(old[0].mode, "100644");
    assert_eq!(old[0].bytes, b"name = \"zlib\"\nversion = \"1.3.0\"\n");
    assert!(
        std::fs::read_to_string(root.join("recipes/zlib/recipe.toml"))
            .unwrap()
            .contains("1.3.2"),
        "reading history leaves the working tree alone"
    );
    let now = repo.files_at(&repo.head().unwrap().sha, Path::new("recipes/zlib")).unwrap();
    assert_eq!(now.len(), 2);
    assert!(repo.files_at(&seed, Path::new("recipes/curl")).unwrap().is_empty());
}

#[test]
fn files_at_strips_the_registry_prefix_when_registries_share_a_repository() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("all");
    std::fs::create_dir_all(&top).unwrap();
    git(&top, &["init", "-q", "-b", "main"]);
    write(&top, "base/recipes/zlib/recipe.toml", "v1\n");
    write(&top, "common/recipes/zlib/recipe.toml", "other\n");
    git(&top, &["add", "-A"]);
    git(&top, &["commit", "-qm", "seed"]);
    let repo = Repo::discover(&top.join("base")).unwrap().unwrap();
    let sha = repo.history(Path::new("recipes/zlib")).unwrap()[0].clone();
    let files = repo.files_at(&sha, Path::new("recipes/zlib")).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, Path::new("recipes/zlib/recipe.toml"));
    assert_eq!(files[0].bytes, b"v1\n");
}

#[test]
fn files_at_refuses_a_newline_in_a_file_name_instead_of_mispairing_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("reg");
    std::fs::create_dir_all(&top).unwrap();
    git(&top, &["init", "-q", "-b", "main"]);
    write(&top, "recipes/zlib/a\nb", "first\n");
    write(&top, "recipes/zlib/z", "second\n");
    git(&top, &["add", "-A"]);
    git(&top, &["commit", "-qm", "seed"]);
    let repo = Repo::discover(&top).unwrap().unwrap();
    let sha = repo.history(Path::new("recipes/zlib")).unwrap()[0].clone();
    let err = repo.files_at(&sha, Path::new("recipes/zlib")).unwrap_err();
    assert!(err.to_string().contains("newline"), "{err}");
}

#[test]
fn files_at_refuses_a_listed_entry_whose_blob_cannot_be_read() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("reg");
    std::fs::create_dir_all(&top).unwrap();
    git(&top, &["init", "-q", "-b", "main"]);
    write(&top, "recipes/zlib/recipe.toml", "v1\n");
    git(&top, &["add", "-A"]);
    let foreign = "1111111111111111111111111111111111111111";
    git(&top, &["update-index", "--add", "--cacheinfo", &format!("160000,{foreign},recipes/zlib/sub")]);
    git(&top, &["commit", "-qm", "seed"]);
    let repo = Repo::discover(&top).unwrap().unwrap();
    let sha = repo.history(Path::new("recipes/zlib")).unwrap()[0].clone();
    let err = repo.files_at(&sha, Path::new("recipes/zlib")).unwrap_err();
    assert!(err.to_string().contains("no blob read back"), "{err}");
}
