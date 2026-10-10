//! End-to-end checks of build.rs: copy it with src/pick.rs and
//! src/version.txt into a scratch crate, build that crate the way a
//! consumer would, and read back the UR_VERSION it baked in.

use std::path::{Path, PathBuf};
use std::process::Command;

const CRATE: &str = env!("CARGO_MANIFEST_DIR");

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("build_script").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// The scratch dirs sit inside the project checkout; the ceiling keeps git
// from describing that repo when the scratch crate has none of its own.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn have_git() -> bool {
    Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn make_crate(dir: &Path, version_txt: Option<&str>) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"stampcheck\"\nversion = \"9.9.9\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(dir.join(".gitignore"), "/target\n").unwrap();
    std::fs::copy(Path::new(CRATE).join("build.rs"), dir.join("build.rs")).unwrap();
    std::fs::copy(Path::new(CRATE).join("src/pick.rs"), dir.join("src/pick.rs")).unwrap();
    match version_txt {
        Some(text) => std::fs::write(dir.join("src/version.txt"), text).unwrap(),
        None => {
            std::fs::copy(Path::new(CRATE).join("src/version.txt"), dir.join("src/version.txt")).unwrap();
        }
    }
    std::fs::write(dir.join("src/main.rs"), "fn main() {\n    print!(\"{}\", env!(\"UR_VERSION\"));\n}\n").unwrap();
}

fn baked(dir: &Path) -> String {
    let out = Command::new(env!("CARGO"))
        .args(["run", "--quiet", "--offline"])
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo run");
    assert!(out.status.success(), "cargo run: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn append(path: &Path, text: &str) {
    let mut s = std::fs::read_to_string(path).unwrap();
    s.push_str(text);
    std::fs::write(path, s).unwrap();
}

#[test]
fn a_checkout_bakes_the_tag_marks_dirt_and_follows_a_new_tag() {
    if !have_git() {
        eprintln!("SKIPPED: no git");
        return;
    }
    let root = scratch("checkout");
    let dir = root.join("repo");
    make_crate(&dir, None);
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "one"]);
    git(&dir, &["tag", "v1.2.3"]);
    assert_eq!(baked(&dir), "v1.2.3");

    append(&dir.join("src/pick.rs"), "// edit\n");
    assert_eq!(baked(&dir), "v1.2.3-dirty");

    git(&dir, &["commit", "-q", "-am", "two"]);
    let v = baked(&dir);
    assert!(v.starts_with("v1.2.3-1-g") && !v.ends_with("-dirty"), "{v}");
    // A tag moves no HEAD: only the refs/tags trigger can catch it.
    git(&dir, &["tag", "v1.2.4"]);
    assert_eq!(baked(&dir), "v1.2.4");

    let wt = root.join("wt");
    git(&dir, &["worktree", "add", "-q", wt.to_str().unwrap()]);
    assert_eq!(baked(&wt), "v1.2.4");
    append(&wt.join("src/main.rs"), "// edit\n");
    git(&wt, &["commit", "-q", "-am", "three"]);
    let v = baked(&wt);
    assert!(v.starts_with("v1.2.4-1-g") && !v.ends_with("-dirty"), "{v}");
}

#[test]
fn a_tarball_bakes_its_substituted_version_txt() {
    let dir = scratch("tarball").join("crate");
    make_crate(&dir, Some("v7.7.7\n"));
    assert_eq!(baked(&dir), "v7.7.7");
}

#[test]
fn a_copy_with_neither_falls_back_to_the_cargo_version() {
    let dir = scratch("bare").join("crate");
    make_crate(&dir, None);
    assert_eq!(baked(&dir), "9.9.9");
}
