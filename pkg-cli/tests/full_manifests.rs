//! `FullManifests` against a real repo chain: for every package a
//! head-only index carries, going back for the whole manifest must land on
//! exactly what a full parse of the same file produces.
//!
//! Ignored by default -- it needs published repos on disk. Point it at one or
//! more local repo roots, highest precedence first:
//!
//!   PKG_CLI_SOAK_REPOS=/data/repo/Common:/data/repo/Base \
//!     cargo test -p pkg-cli --test full_manifests -- --ignored --nocapture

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
            })
            .collect(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        assume_yes: true,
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
    println!("{n} manifests taken back to whole across {} repo(s)", roots.len());
    assert!(n > 0, "the chain carried nothing");
}
