//! Integration tests: feeders, watermark gating, query, reconcile/sweep,
//! publish-delta, prune, and idempotence over on-disk fixtures.

mod common;

use std::fs;
use std::path::Path;

use common::{fixture, pkg_meta, write_pkg, write_recipe};
use repo_search::{
    Kind, Query, documents_from_manifest, documents_from_recipe, fts_match, index_target,
    open_in_memory, reconcile, search, stats, sweep_recipes,
};

// -- feeders --

#[test]
fn manifest_expands_to_expected_documents() {
    let body = pkg_meta(
        "libfoo",
        "1.0",
        &["/usr/lib64/libfoo.so.1", "/usr/bin/foo"],
        &[("soname", "libfoo.so.1")],
        &[("soname", "libc.so.6"), ("interp", "/bin/sh")],
    );
    let m = pkg_format::parse(body.as_bytes()).unwrap();
    let docs = documents_from_manifest("stage0", "key", &m);

    let count = |k: Kind| docs.iter().filter(|d| d.kind == k).count();
    assert_eq!(count(Kind::Package), 1);
    assert_eq!(count(Kind::File), 2);
    assert_eq!(count(Kind::Provides), 1);
    assert_eq!(count(Kind::Requires), 2);

    let prov = docs.iter().find(|d| d.kind == Kind::Provides).unwrap();
    assert_eq!(prov.namespace.as_deref(), Some("soname"));
    assert_eq!(prov.text, "libfoo.so.1");
    assert!(
        docs.iter()
            .all(|d| d.source_key == "key" && d.repo == "stage0")
    );
}

#[test]
fn recipe_expands_to_expected_documents() {
    let dir = tempfile::tempdir().unwrap();
    let recipe = dir.path();
    fs::write(
        recipe.join("recipe.toml"),
        "[recipe]\nname = \"gnupg\"\nversion = \"2.4.9\"\nrelease = 8\n\n\
         [[source]]\nname = \"gnupg\"\nurl = \"https://gnupg.org/ftp/gnupg-2.4.9.tar.bz2\"\n\n\
         [probe_args]\nautotools = [\"--disable-ldap\", \"--disable-rpath\"]\n\n\
         [build]\nmakefile = \"Makefile.custom\"\n\n\
         [[patch]]\nfile = \"0001-fix.patch\"\nstrip = 1\n",
    )
    .unwrap();
    fs::create_dir(recipe.join("patches")).unwrap();
    fs::write(
        recipe.join("patches/0001-fix.patch"),
        "--- a/x\n+++ b/x\n@@ qux @@\n",
    )
    .unwrap();

    let docs = documents_from_recipe(recipe, "rkey").unwrap();
    let of = |k: Kind| docs.iter().filter(|d| d.kind == k).collect::<Vec<_>>();

    let names = of(Kind::RecipeName);
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].text, "gnupg");
    assert!(names[0].namespace.is_none());

    assert_eq!(of(Kind::SourceUrl).len(), 1);
    assert!(of(Kind::SourceUrl)[0].text.contains("gnupg-2.4.9"));

    let flags = of(Kind::RecipeFlag);
    assert!(flags.iter().any(|d| d.text == "--disable-ldap"));
    assert!(flags.iter().any(|d| d.text == "makefile=Makefile.custom"));

    let patch = of(Kind::Patch);
    assert!(patch.iter().any(|d| d.namespace.as_deref() == Some("name")));
    assert!(
        patch
            .iter()
            .any(|d| d.namespace.as_deref() == Some("body") && d.text.contains("qux"))
    );
    assert!(
        docs.iter()
            .all(|d| d.package == "gnupg" && d.version == "2.4.9")
    );
}

#[test]
fn missing_patch_body_is_tolerated() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("recipe.toml"),
        "[recipe]\nname = \"x\"\nversion = \"1\"\n[[patch]]\nfile = \"absent.patch\"\n",
    )
    .unwrap();
    let docs = documents_from_recipe(dir.path(), "k").unwrap();
    let patch: Vec<_> = docs.iter().filter(|d| d.kind == Kind::Patch).collect();
    assert_eq!(patch.len(), 1);
    assert_eq!(patch[0].namespace.as_deref(), Some("name"));
}

// -- fts_match --

#[test]
fn fts_match_splits_paths_and_handles_prefix() {
    assert_eq!(
        fts_match("/usr/lib64/libdw.so.1"),
        "\"usr\" \"lib64\" \"libdw\" \"so\" \"1\""
    );
    assert_eq!(fts_match("libdw*"), "\"libdw\"*");
    assert_eq!(fts_match("  "), "");
    assert_eq!(fts_match("a-b.c"), "\"a\" \"b\" \"c\"");
}

#[test]
fn kind_round_trips() {
    for (i, k) in Kind::ALL.into_iter().enumerate() {
        assert_eq!(k.as_str().parse::<Kind>().unwrap(), k);
        assert!(!Kind::ALL[..i].contains(&k), "{k:?} listed twice");
    }
    assert!("bogus".parse::<Kind>().is_err());
}

// -- end-to-end over a fixture instance --

#[test]
fn reconcile_and_query_the_fixture() {
    let (_d, repo_root, recipes_root) = fixture();
    let db = open_in_memory().unwrap();

    let pub_stats = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(pub_stats.indexed, 2);
    let rec_stats = sweep_recipes(&db, &recipes_root).unwrap();
    assert_eq!(rec_stats.indexed, 1);

    // file-path query: who installs /usr/bin/foo
    let hits = search(&db, &Query::new("/usr/bin/foo")).unwrap();
    assert!(
        hits.iter()
            .any(|h| h.kind == Kind::File && h.package == "libfoo")
    );

    // who provides libfoo.so.1
    let mut q = Query::new("libfoo.so.1");
    q.kinds = vec![Kind::Provides];
    let hits = search(&db, &q).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].package, "libfoo");

    // who requires libcrypt.so.1 -- the ABI-cascade impact query
    let mut q = Query::new("libcrypt.so.1");
    q.kinds = vec![Kind::Requires];
    let hits = search(&db, &q).unwrap();
    let pkgs: Vec<_> = hits.iter().map(|h| h.package.as_str()).collect();
    assert!(pkgs.contains(&"libfoo") && pkgs.contains(&"bar"));

    // recipe flag (BUILD_TYPE are whole tokens; the -D fuses onto CMAKE)
    let mut q = Query::new("BUILD_TYPE");
    q.kinds = vec![Kind::RecipeFlag];
    assert_eq!(search(&db, &q).unwrap().len(), 1);

    // source url
    let mut q = Query::new("github.com/llvm");
    q.kinds = vec![Kind::SourceUrl];
    assert_eq!(search(&db, &q).unwrap()[0].package, "bar");

    // repo filter: the real repo name matches, a bogus one filters all out
    let mut q = Query::new("/usr/bin/foo");
    q.repo = Some("stage0".into());
    assert_eq!(search(&db, &q).unwrap().len(), 1);
    q.repo = Some("nonsuch".into());
    assert!(search(&db, &q).unwrap().is_empty());

    // empty query fails loud
    assert!(search(&db, &Query::new("   ")).is_err());

    let s = stats(&db).unwrap();
    assert_eq!(s.distinct_packages, 2);
    assert!(s.sources >= 3);
    assert!(s.newest_indexed_at.is_some());

    // index_freshness is the cheap header read: same source count + newest
    // time as stats, without scanning the documents table.
    let (sources, newest) = repo_search::index_freshness(&db).unwrap();
    assert_eq!(sources, s.sources);
    assert_eq!(newest, s.newest_indexed_at);
}

#[test]
fn reconcile_is_idempotent() {
    let (_d, repo_root, recipes_root) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();
    sweep_recipes(&db, &recipes_root).unwrap();

    let again = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(again.indexed, 0);
    assert_eq!(again.pruned, 0);
    assert_eq!(again.skipped, 2);

    let sweep2 = sweep_recipes(&db, &recipes_root).unwrap();
    assert_eq!(sweep2.indexed, 0);
    assert_eq!(sweep2.skipped, 1);
}

#[test]
fn publish_delta_indexes_one_target() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    let path = repo_root.join("pkgs/libfoo/main/1.0/1/x86_64/pkg-meta");
    let key = path.to_string_lossy().into_owned();

    index_target(&db, "stage0", &path).unwrap();
    let n: i64 = db
        .query_row(
            "SELECT count(*) FROM documents WHERE source_key = ?1",
            [&key],
            |r| r.get(0),
        )
        .unwrap();
    assert!(n > 0);

    // re-index unchanged is a no-op (watermark short-circuit): same row count.
    index_target(&db, "stage0", &path).unwrap();
    let n2: i64 = db
        .query_row("SELECT count(*) FROM documents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n2, n);
}

#[test]
fn reconcile_tolerates_malformed_pkg_meta() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();

    // A published artifact with an invalid meta field (homepage has a single
    // slash) fails to parse -- mirrors a fixed recipe whose old built pkg-meta
    // still lingers in the repo.
    let bad = repo_root.join("pkgs/zzz-broken/main/1.0/1/x86_64");
    fs::create_dir_all(&bad).unwrap();
    let mut body = pkg_meta("zzz-broken", "1.0", &["/usr/bin/zzz"], &[], &[]);
    body.push_str("\n[meta]\ndescription = \"broken\"\nhomepage = \"https:/broken\"\n");
    fs::write(bad.join("pkg-meta"), body).unwrap();

    // The malformed file is counted but does not abort the walk: both good
    // packages still index.
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(s.indexed, 2);
    assert_eq!(s.malformed, 1);

    let mut q = Query::new("/usr/bin/bar");
    q.kinds = vec![Kind::File];
    assert!(!search(&db, &q).unwrap().is_empty());

    // The malformed content is watermarked, so a second pass skips it -- no
    // re-count, no re-log.
    let again = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(again.malformed, 0);
    assert_eq!(again.indexed, 0);
    assert_eq!(again.skipped, 3);
}

#[test]
fn reconcile_prunes_removed_targets() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();

    fs::remove_dir_all(repo_root.join("pkgs/bar")).unwrap();
    let after = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(after.pruned, 1);

    let mut q = Query::new("/usr/bin/bar");
    q.kinds = vec![Kind::File];
    assert!(search(&db, &q).unwrap().is_empty());
}

#[test]
fn recipe_edit_replaces_flag_rows() {
    let (_d, _repo, recipes_root) = fixture();
    let db = open_in_memory().unwrap();
    sweep_recipes(&db, &recipes_root).unwrap();

    // change the cmake flag; sweep must drop the old row and add the new one.
    fs::write(
        recipes_root.join("local/recipes/bar/recipe.toml"),
        "[recipe]\nname = \"bar\"\nversion = \"2.0\"\nrelease = 1\n\n\
         [probe_args]\ncmake = [\"-DCMAKE_BUILD_TYPE=Debug\"]\n",
    )
    .unwrap();
    let s = sweep_recipes(&db, &recipes_root).unwrap();
    assert_eq!(s.indexed, 1);

    let mut q = Query::new("Release");
    q.kinds = vec![Kind::RecipeFlag];
    assert!(search(&db, &q).unwrap().is_empty());
    let mut q = Query::new("Debug");
    q.kinds = vec![Kind::RecipeFlag];
    assert_eq!(search(&db, &q).unwrap().len(), 1);
}

#[test]
fn patch_body_edit_is_detected_by_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let recipes_root = dir.path().join("recipes");
    write_recipe(
        &recipes_root,
        "p",
        "[recipe]\nname = \"p\"\nversion = \"1\"\nrelease = 1\n\n\
         [[patch]]\nfile = \"x.patch\"\n",
        &[("x.patch", "original body\n")],
    );
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);
    // unchanged -> skip
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().skipped, 1);
    let bodies = |text: &str| {
        let mut q = Query::new(text);
        q.kinds = vec![Kind::Patch];
        search(&db, &q).unwrap().len()
    };
    assert_eq!(bodies("original"), 1);

    // edit ONLY the patch body (recipe.toml untouched) -> must re-index.
    fs::write(
        recipes_root.join("local/recipes/p/patches/x.patch"),
        "patched body changed\n",
    )
    .unwrap();
    assert_eq!(sweep_recipes(&db, &recipes_root).unwrap().indexed, 1);
    assert_eq!(bodies("original"), 0);
    assert_eq!(bodies("changed"), 1);
}

#[test]
fn patch_names_escaping_patches_dir_get_no_body() {
    let dir = tempfile::tempdir().unwrap();
    let recipe = dir.path().join("r");
    fs::create_dir_all(recipe.join("patches")).unwrap();
    fs::write(dir.path().join("outside.patch"), "SECRETOUTSIDE\n").unwrap();
    fs::write(recipe.join("inside.patch"), "SECRETINSIDE\n").unwrap();
    let abs = dir.path().join("outside.patch");
    fs::write(
        recipe.join("recipe.toml"),
        format!(
            "[recipe]\nname = \"r\"\n\
             [[patch]]\nfile = \"../outside.patch\"\n\
             [[patch]]\nfile = \"../../outside.patch\"\n\
             [[patch]]\nfile = \"{}\"\n\
             [[patch]]\nfile = \"../inside.patch\"\n",
            abs.display()
        ),
    )
    .unwrap();
    let docs = documents_from_recipe(&recipe, "k").unwrap();
    assert!(docs.iter().all(|d| d.namespace.as_deref() != Some("body")));
    assert_eq!(docs.iter().filter(|d| d.kind == Kind::Patch).count(), 4);
}

#[test]
fn missing_roots_are_empty_not_error() {
    let db = open_in_memory().unwrap();
    let s = reconcile(&db, "stage0", Path::new("/nonexistent/repo")).unwrap();
    assert_eq!(s, repo_search::SweepStats::default());
    let s = sweep_recipes(&db, Path::new("/nonexistent/recipes")).unwrap();
    assert_eq!(s, repo_search::SweepStats::default());
}

#[test]
fn sibling_roots_sharing_a_prefix_do_not_prune_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let repos = dir.path().join("repos");
    write_pkg(&repos, "stage0", "a", "1", &pkg_meta("a", "1", &["/usr/bin/a"], &[], &[]));
    write_pkg(&repos, "stage0-dev", "b", "1", &pkg_meta("b", "1", &["/usr/bin/b"], &[], &[]));
    let recipes = dir.path().join("reg");
    let recipes_dev = dir.path().join("reg-dev");
    let recipe = |n: &str| format!("[recipe]\nname = \"{n}\"\nversion = \"1\"\n");
    write_recipe(&recipes, "r", &recipe("r"), &[]);
    write_recipe(&recipes_dev, "rdev", &recipe("rdev"), &[]);

    let db = open_in_memory().unwrap();
    for _ in 0..2 {
        reconcile(&db, "stage0", &repos.join("stage0")).unwrap();
        reconcile(&db, "stage0-dev", &repos.join("stage0-dev")).unwrap();
        sweep_recipes(&db, &recipes).unwrap();
        sweep_recipes(&db, &recipes_dev).unwrap();
    }
    for (root, name) in [("stage0", "stage0"), ("stage0-dev", "stage0-dev")] {
        let s = reconcile(&db, name, &repos.join(root)).unwrap();
        assert_eq!((s.indexed, s.pruned, s.skipped), (0, 0, 1), "{root}");
    }
    for root in [&recipes, &recipes_dev] {
        let s = sweep_recipes(&db, root).unwrap();
        assert_eq!((s.indexed, s.pruned, s.skipped), (0, 0, 1), "{}", root.display());
    }
    let mut q = Query::new("/usr/bin/b");
    q.repo = Some("stage0-dev".into());
    assert_eq!(search(&db, &q).unwrap().len(), 1);
}

#[test]
fn reconcile_reindexes_changed_pkg_meta() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();

    let path = repo_root.join("pkgs/libfoo/main/1.0/1/x86_64/pkg-meta");
    fs::write(&path, pkg_meta("libfoo", "1.0", &["/usr/bin/newfoo"], &[], &[])).unwrap();
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!((s.indexed, s.skipped), (1, 1));
    let files = |db: &rusqlite::Connection, text: &str| {
        let mut q = Query::new(text);
        q.kinds = vec![Kind::File];
        search(db, &q).unwrap().len()
    };
    assert_eq!(files(&db, "/usr/bin/newfoo"), 1);
    assert_eq!(files(&db, "/usr/lib64/libfoo.so.1"), 0);

    fs::write(&path, pkg_meta("libfoo", "1.0", &["/usr/bin/newerfoo"], &[], &[])).unwrap();
    index_target(&db, "stage0", &path).unwrap();
    assert_eq!(files(&db, "/usr/bin/newerfoo"), 1);
    assert_eq!(files(&db, "/usr/bin/newfoo"), 0);
}

#[test]
fn reconcile_clears_docs_when_pkg_meta_turns_malformed() {
    let (_d, repo_root, _r) = fixture();
    let db = open_in_memory().unwrap();
    reconcile(&db, "stage0", &repo_root).unwrap();

    fs::write(repo_root.join("pkgs/bar/main/2.0/1/x86_64/pkg-meta"), "garbage").unwrap();
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!(s.malformed, 1);
    let mut q = Query::new("/usr/bin/bar");
    q.kinds = vec![Kind::File];
    assert!(search(&db, &q).unwrap().is_empty());
}

#[test]
fn sweep_tolerates_malformed_recipe() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("recipes");
    let good = |n: &str| format!("[recipe]\nname = \"{n}\"\nversion = \"1\"\n");
    write_recipe(&root, "bad", "[recipe", &[]);
    write_recipe(&root, "good", &good("good"), &[]);
    write_recipe(&root, "doomed", &good("doomed"), &[]);
    let db = open_in_memory().unwrap();

    let s = sweep_recipes(&db, &root).unwrap();
    assert_eq!((s.indexed, s.malformed), (2, 1));
    let s = sweep_recipes(&db, &root).unwrap();
    assert_eq!((s.indexed, s.skipped, s.malformed), (0, 3, 0));

    fs::remove_dir_all(root.join("local/recipes/doomed")).unwrap();
    assert_eq!(sweep_recipes(&db, &root).unwrap().pruned, 1);

    // A bad file that gets fixed is indexed on the next pass.
    write_recipe(&root, "bad", &good("bad"), &[]);
    assert_eq!(sweep_recipes(&db, &root).unwrap().indexed, 1);
}

#[test]
fn sweep_indexes_a_non_utf8_recipe() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("recipes");
    write_recipe(&root, "l1", "", &[]);
    let mut body = b"[recipe]\nname = \"l1\"\n[build]\nnote = \"caf".to_vec();
    body.extend_from_slice(b"\xe9 latin\"\n");
    fs::write(root.join("local/recipes/l1/recipe.toml"), body).unwrap();
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &root).unwrap().indexed, 1);
    let mut q = Query::new("latin");
    q.kinds = vec![Kind::RecipeFlag];
    assert_eq!(search(&db, &q).unwrap().len(), 1);
}

#[test]
fn symlinks_and_oversized_files_are_not_indexed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    fs::write(&secret, "SECRETSEED\n").unwrap();

    let root = dir.path().join("recipes");
    write_recipe(
        &root,
        "p",
        "[recipe]\nname = \"p\"\n[[patch]]\nfile = \"link.patch\"\n[[patch]]\nfile = \"big.patch\"\n",
        &[("big.patch", "")],
    );
    let patches = root.join("local/recipes/p/patches");
    symlink(&secret, patches.join("link.patch")).unwrap();
    fs::File::options()
        .write(true)
        .open(patches.join("big.patch"))
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    fs::create_dir_all(root.join("local/recipes/q")).unwrap();
    symlink(&secret, root.join("local/recipes/q/recipe.toml")).unwrap();

    let (_d, repo_root, _r) = fixture();
    let linked = repo_root.join("pkgs/zz/main/1/1/x86_64");
    fs::create_dir_all(&linked).unwrap();
    symlink(&secret, linked.join("pkg-meta")).unwrap();

    let db = open_in_memory().unwrap();
    let s = sweep_recipes(&db, &root).unwrap();
    assert_eq!((s.indexed, s.malformed), (1, 0));
    assert_eq!(reconcile(&db, "stage0", &repo_root).unwrap().indexed, 2);
    assert!(search(&db, &Query::new("SECRETSEED")).unwrap().is_empty());
    let docs = documents_from_recipe(&root.join("local/recipes/p"), "k").unwrap();
    assert!(docs.iter().all(|d| d.namespace.as_deref() != Some("body")));
}

#[test]
fn an_unreadable_pkg_meta_is_counted_once() {
    let (_d, repo_root, _r) = fixture();
    let big = repo_root.join("pkgs/big/main/1/1/x86_64");
    fs::create_dir_all(&big).unwrap();
    fs::File::create(big.join("pkg-meta"))
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();
    let db = open_in_memory().unwrap();
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!((s.indexed, s.malformed), (2, 1));
    let s = reconcile(&db, "stage0", &repo_root).unwrap();
    assert_eq!((s.skipped, s.malformed), (3, 0));
    let fresh = open_in_memory().unwrap();
    assert!(index_target(&fresh, "stage0", &big.join("pkg-meta")).is_err());
}

#[test]
fn an_unreadable_patch_skips_its_recipe_but_keeps_its_rows() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("recipes");
    let toml = "[recipe]\nname = \"p\"\n[[patch]]\nfile = \"x.patch\"\n";
    write_recipe(&root, "p", toml, &[("x.patch", "body\n")]);
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &root).unwrap().indexed, 1);

    let recipe = root.join("local/recipes/p");
    let patch = recipe.join("patches/x.patch");
    fs::write(&patch, "changed\n").unwrap();
    fs::set_permissions(&patch, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&patch).is_ok() {
        return; // running as root: permissions do not bite
    }
    let s = sweep_recipes(&db, &root).unwrap();
    assert_eq!((s.indexed, s.skipped, s.pruned), (0, 0, 0));
    assert!(matches!(
        documents_from_recipe(&recipe, "k"),
        Err(repo_search::Error::Io { .. })
    ));
    let mut q = Query::new("p");
    q.kinds = vec![Kind::RecipeName];
    assert_eq!(search(&db, &q).unwrap().len(), 1);
}

#[test]
fn sweep_indexes_a_recipe_whose_patch_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("recipes");
    write_recipe(&root, "p", "[recipe]\nname = \"p\"\n[[patch]]\nfile = \"gone.patch\"\n", &[]);
    let db = open_in_memory().unwrap();
    assert_eq!(sweep_recipes(&db, &root).unwrap().indexed, 1);
}

#[test]
fn a_patch_of_exactly_the_cap_is_indexed() {
    let dir = tempfile::tempdir().unwrap();
    let recipe = dir.path().join("r");
    fs::create_dir_all(recipe.join("patches")).unwrap();
    fs::write(recipe.join("recipe.toml"), "[recipe]\nname = \"r\"\n[[patch]]\nfile = \"x.patch\"\n").unwrap();
    let f = fs::File::create(recipe.join("patches/x.patch")).unwrap();
    f.set_len(16 << 20).unwrap();
    let docs = documents_from_recipe(&recipe, "k").unwrap();
    let body = docs.iter().find(|d| d.namespace.as_deref() == Some("body")).unwrap();
    assert_eq!(body.text.len(), 16 << 20);
}
