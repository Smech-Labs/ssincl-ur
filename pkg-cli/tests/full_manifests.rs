//! `FullManifests` against a real repo chain: for every package a
//! head-only index carries, going back for the whole manifest must land on
//! exactly what a full parse of the same file produces.
//!
//! Ignored by default -- it needs published repos on disk. Point it at one or
//! more local repo roots, highest precedence first:
//!
//!   PKG_CLI_SOAK_REPOS=/data/repo/Common:/data/repo/Base \
//!     cargo test -p pkg-cli --test full_manifests -- --ignored --nocapture

mod support;

use pkg_cli::cmd::Ctx;
use pkg_cli::common::full_manifests::FullManifests;
use pkg_cli::common::repo::Facet;
use pkg_install::ManifestSource;
use pkg_resolve::Selected;

fn soak_ctx(roots: &[std::path::PathBuf]) -> Ctx {
    Ctx {
        state_root: std::path::PathBuf::from("/nonexistent"),
        repo_dir: roots[0].clone(),
        payload_dir: roots[0].clone(),
        repo_url: Vec::new(),
        tuf_root: Vec::new(),
        repos_dir: std::path::PathBuf::from("/nonexistent"),
        configured: roots
            .iter()
            .enumerate()
            .map(|(i, path)| pkg_cli::common::repos::RepoConfig {
                name: format!("r{i}"),
                url: None,
                tuf_root: None,
                path: Some(path.clone()),
                priority: i as i64,
                enabled: true,
                consumes: if i + 1 < roots.len() {
                    vec![format!("r{}", i + 1)]
                } else {
                    Vec::new()
                },
                stream: None,
            })
            .collect(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    }
}

#[test]
#[ignore]
fn every_head_can_be_taken_back_to_its_whole_manifest() {
    let roots: Vec<std::path::PathBuf> = std::env::var("PKG_CLI_SOAK_REPOS")
        .expect("set PKG_CLI_SOAK_REPOS to a colon-separated list of repo roots")
        .split(':')
        .map(std::path::PathBuf::from)
        .collect();
    let ctx = soak_ctx(&roots);

    let heads = pkg_cli::common::build_chain(&ctx, false, Facet::Resolve)
        .expect("resolve-facet chain")
        .shadowed_index();
    let full = pkg_cli::common::build_chain(&ctx, false, Facet::Full)
        .expect("full-facet chain")
        .shadowed_index();

    let manifests = FullManifests::new(&ctx, &heads).expect("manifest source");
    let mut n = 0u64;
    for head in heads.manifests() {
        let sel = Selected::from_manifest(head);
        let got = manifests
            .full(&sel)
            .unwrap_or_else(|| panic!("no whole manifest for {sel}"));
        let want = full
            .by_digest(&sel.id, &sel.digest)
            .unwrap_or_else(|| panic!("{sel} is in the head index but not the full one"));
        assert_eq!(&*got, want, "{sel}: the whole manifest differs");
        assert!(
            got.files.len() >= head.files.len(),
            "{sel}: going back lost file entries"
        );
        n += 1;
    }
    println!(
        "{n} manifests taken back to whole across {} repo(s)",
        roots.len()
    );
    assert!(n > 0, "the chain carried nothing");
}

/// The flat dev layout: manifests sitting directly under the repo dir with no
/// canonical path to address them by, matched on the payload digest instead.
/// Every e2e fixture is shaped this way, so a source that cannot read it
/// leaves the engine with no whole manifest to apply.
#[test]
fn the_flat_dev_layout_is_read_by_extension() {
    use pkg_format::canonical_bytes;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let m = support::fixture_manifest("alpha", "1.0.0");
    // Both accepted spellings, plus a file that is neither and must not be
    // mistaken for one.
    std::fs::write(repo.join("alpha.pkg-meta"), canonical_bytes(&m)).unwrap();
    let mut other = support::fixture_manifest("beta", "2.0.0");
    other.package.subpkg = "bin".into();
    std::fs::write(repo.join("beta.toml"), canonical_bytes(&other)).unwrap();
    std::fs::write(repo.join("README"), b"not a manifest\n").unwrap();

    let ctx = Ctx {
        state_root: tmp.path().join("state"),
        repo_dir: repo.clone(),
        payload_dir: repo.clone(),
        repo_url: Vec::new(),
        tuf_root: Vec::new(),
        repos_dir: std::path::PathBuf::from("/nonexistent"),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    };

    let heads = pkg_cli::common::repo_index_for(&ctx, Facet::Resolve).expect("index");
    let source = FullManifests::new(&ctx, &heads).expect("manifest source");
    for want in [&m, &other] {
        let head = heads
            .manifests()
            .find(|h| h.package.name == want.package.name)
            .unwrap_or_else(|| panic!("{} missing from the index", want.package.name));
        let sel = Selected::from_manifest(head);
        let got = source
            .full(&sel)
            .unwrap_or_else(|| panic!("no whole manifest for {sel}"));
        assert_eq!(&*got, want);
    }
}

/// Two repos in a chain, both carrying the same package at the same N-V-R and
/// so at the same key, but built to different artifacts. The engine asked for
/// one payload digest; handing back the other repo's manifest because it
/// happened to come first would install a package nobody resolved.
#[test]
fn a_repo_answering_for_the_key_with_another_artifact_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    let mut manifests = Vec::new();
    for (i, marker) in ["first", "second"].iter().enumerate() {
        let root = tmp.path().join(format!("repo{i}"));
        std::fs::create_dir_all(&root).unwrap();
        let mut m = support::fixture_manifest("alpha", "1.0.0");
        m.payload.sha256 = support::sha256_hex(marker.as_bytes());
        support::write_manifest_canonical(&root, &m);
        roots.push(root);
        manifests.push(m);
    }

    // Resolution ran against the second repo -- because the first was added
    // afterwards, or republished between planning and applying. The chain the
    // engine then reads reaches the first repo's file for that key first, and
    // it is a different artifact than the one that was planned.
    let heads =
        pkg_cli::common::repo_index_for(&soak_ctx(&roots[1..]), Facet::Resolve).expect("index");
    let ctx = soak_ctx(&roots);
    let source = FullManifests::new(&ctx, &heads).expect("manifest source");

    let want = &manifests[1];
    let sel = Selected::new(
        pkg_resolve::PackageId::new(&want.package.name, &want.package.subpkg),
        want.package.version.clone(),
        want.package.release,
        want.payload.sha256.clone(),
    );
    let got = source
        .full(&sel)
        .expect("no whole manifest for the second repo's artifact");
    assert_eq!(&*got, want, "the chain answered with a different artifact");
}
