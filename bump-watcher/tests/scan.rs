//! On-disk round-trip: write real pkg-meta into a `pkgs/` tree via
//! `pkg_format::write`, load it with `RepoAbi::load`, and assert the drift
//! predicate over the actual repo layout (not just in-memory structs).

mod common;

use bump_watcher::{DriftKind, Pins, RepoAbi, compute_drift, parse_pins, registry_pins};
use common::{manifest, write_pkg};

fn pins(entries: &[(&str, &str)]) -> Pins {
    entries
        .iter()
        .map(|(n, nvr)| {
            let (v, r) = nvr.rsplit_once('-').unwrap();
            (n.to_string(), (v.to_string(), r.parse().unwrap()))
        })
        .collect()
}

#[test]
fn pinned_selection_flags_real_bump_and_ignores_reverted_build() {
    let base = tempfile::tempdir().unwrap();
    let floor = tempfile::tempdir().unwrap();

    // nettle: genuinely bumped -- pin is 4.0-2 (libhogweed.so.7). An older
    // 3.10.1-8 build lingers on disk but is not the pin.
    write_pkg(base.path(), &manifest("nettle", "lib", "3.10.1", 8, &["libhogweed.so.6"], &[]));
    write_pkg(base.path(), &manifest("nettle", "lib", "4.0", 2, &["libhogweed.so.7"], &[]));
    // openssl: reverted -- a higher 4.0.1-1 build (libcrypto.so.4) is still
    // on disk, but the pin is back at 3.5.6-14 (libcrypto.so.3).
    write_pkg(base.path(), &manifest("openssl", "lib", "3.5.6", 14, &["libcrypto.so.3"], &[]));
    write_pkg(base.path(), &manifest("openssl", "lib", "4.0.1", 1, &["libcrypto.so.4"], &[]));
    // Consumers, both at their pinned builds.
    write_pkg(base.path(), &manifest("gnutls", "bin", "3.8.13", 9, &[], &["libhogweed.so.6"]));
    write_pkg(base.path(), &manifest("curl", "bin", "8.21.0", 3, &[], &["libcrypto.so.3"]));

    write_pkg(floor.path(), &manifest("nettle", "lib", "3.10.1", 8, &["libhogweed.so.6"], &[]));

    let winners = pins(&[
        ("nettle", "4.0-2"),
        ("openssl", "3.5.6-14"),
        ("gnutls", "3.8.13-9"),
        ("curl", "8.21.0-3"),
    ]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);
    assert!(notes.is_empty(), "unexpected notes: {notes:?}");
    // Pinned openssl is 3.5.6 (provides .so.3), not the on-disk 4.0.1.
    assert_eq!(repo_abi.recipes["openssl"].version, "3.5.6");
    assert!(repo_abi.recipes["openssl"].provides.iter().any(|s| s.wire() == "libcrypto.so.3"));

    let drift = compute_drift(&repo_abi, &RepoAbi::load_disk_max(floor.path()));
    // Only gnutls drifts. curl/openssl is satisfied by the pinned openssl.
    assert_eq!(drift.len(), 1, "unexpected drift: {drift:?}");
    assert_eq!(drift[0].recipe, "gnutls");
    assert_eq!(drift[0].kind, DriftKind::Stale);
    assert_eq!(drift[0].bumped_provider.as_deref(), Some("nettle"));
}

#[test]
fn absent_pin_is_reported_not_dropped_silently() {
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("nettle", "lib", "4.0", 2, &["libhogweed.so.7"], &[]));
    let winners = pins(&[("nettle", "4.0-2"), ("ghostpkg", "1.0-1")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);
    assert_eq!(repo_abi.recipes.len(), 1);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("ghostpkg") && notes[0].contains("absent"), "{notes:?}");
}

#[test]
fn unpublished_pin_falls_back_to_newest_in_chain() {
    // gcc's pin (16.1.0-3) is an in-flight build not yet published; the
    // chain has 16.1.0-1, whose libgcc_s.so.1 satisfies a consumer. The
    // release bump does not move the soname, so no drift -- just a note.
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("gcc", "lib", "16.1.0", 1, &["libgcc_s.so.1"], &[]));
    write_pkg(base.path(), &manifest("gnutls", "bin", "3.8.13", 9, &[], &["libgcc_s.so.1"]));
    let winners = pins(&[("gcc", "16.1.0-3"), ("gnutls", "3.8.13-9")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);
    assert_eq!(repo_abi.recipes["gcc"].version, "16.1.0");
    assert_eq!(repo_abi.recipes["gcc"].release, 1);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("gcc") && notes[0].contains("16.1.0-3"), "{notes:?}");
    // libgcc_s.so.1 is satisfied by the fallback -> no drift, no floor needed.
    assert!(compute_drift(&repo_abi, &RepoAbi::default()).is_empty());
}

#[test]
fn unpublished_pin_release_ignores_higher_on_disk_orphan() {
    // The mass-release-bump incident: openssl's pin is 3.5.6-15, whose build
    // has not landed yet. On disk: the prior 3.5.6-14 (libcrypto.so.3) AND a
    // never-promoted 4.0.1-1 orphan (libcrypto.so.4). The fallback must stay
    // on the pinned version (3.5.6-14), NOT cross to the higher 4.0.1 -- else
    // it invents a .so.3 -> .so.4 bump and stampedes every openssl consumer.
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("openssl", "lib", "3.5.6", 14, &["libcrypto.so.3"], &[]));
    write_pkg(base.path(), &manifest("openssl", "lib", "4.0.1", 1, &["libcrypto.so.4"], &[]));
    write_pkg(base.path(), &manifest("curl", "bin", "8.21.0", 3, &[], &["libcrypto.so.3"]));

    let winners = pins(&[("openssl", "3.5.6-15"), ("curl", "8.21.0-3")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);

    assert_eq!(repo_abi.recipes["openssl"].version, "3.5.6");
    assert_eq!(repo_abi.recipes["openssl"].release, 14);
    assert!(repo_abi.recipes["openssl"].provides.iter().any(|s| s.wire() == "libcrypto.so.3"));
    assert!(!repo_abi.recipes["openssl"].provides.iter().any(|s| s.wire() == "libcrypto.so.4"));
    // A publish-lag note on the same version, not a cross-version jump.
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("using published 3.5.6-14"), "{notes:?}");
    // No phantom drift: curl is satisfied by the pinned openssl 3.5.6.
    assert!(compute_drift(&repo_abi, &RepoAbi::default()).is_empty(), "phantom drift");
}

#[test]
fn pin_version_absent_flags_orphan_and_skips() {
    // openssl pinned at 3.5.6-15, but ONLY a never-promoted 4.0.1-1 is on
    // disk (no 3.5.6 at any release). The pinned version cannot be resolved,
    // so openssl is dropped from the winner set -- with a note naming the
    // ignored orphan -- rather than adopting 4.0.1 as a phantom winner.
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("openssl", "lib", "4.0.1", 1, &["libcrypto.so.4"], &[]));
    write_pkg(base.path(), &manifest("curl", "bin", "8.21.0", 3, &[], &["libcrypto.so.3"]));

    let winners = pins(&[("openssl", "3.5.6-15"), ("curl", "8.21.0-3")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);

    assert!(!repo_abi.recipes.contains_key("openssl"), "orphan must not become a winner");
    assert!(
        notes.iter().any(|n| n.contains("openssl") && n.contains("absent") && n.contains("4.0.1-1")),
        "expected orphan-ignored note: {notes:?}"
    );
    // curl now has no libcrypto provider at all -> Missing (informational),
    // never a phantom Stale that would seed a rebuild.
    let drift = compute_drift(&repo_abi, &RepoAbi::default());
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].recipe, "curl");
    assert_eq!(drift[0].kind, DriftKind::Missing);
}

#[test]
fn chain_priority_first_repo_wins() {
    let base = tempfile::tempdir().unwrap();
    let common = tempfile::tempdir().unwrap();
    // Same recipe+pin published in both; the first chain repo must win.
    write_pkg(base.path(), &manifest("zlib", "lib", "1.3.1", 5, &["libz.so.1"], &[]));
    write_pkg(common.path(), &manifest("zlib", "lib", "1.3.1", 5, &["libz.so.1"], &[]));
    let winners = pins(&[("zlib", "1.3.1-5")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path(), common.path()], &winners);
    assert!(notes.is_empty());
    assert!(repo_abi.recipes["zlib"].provides.iter().any(|s| s.wire() == "libz.so.1"));
}

#[test]
fn parse_pins_reads_designer_pins_toml() {
    let text = "[pins]\nnettle = \"4.0-2\"\nopenssl = \"3.5.6-14\"\nbad = \"nodash\"\n";
    let (p, dropped) = parse_pins(text).unwrap();
    assert_eq!(p["nettle"], ("4.0".to_string(), 2));
    assert_eq!(p["openssl"], ("3.5.6".to_string(), 14));
    assert!(!p.contains_key("bad"));
    assert_eq!(dropped, vec!["bad"]);
}

#[test]
fn parse_pins_reports_a_toml_error_instead_of_an_empty_map() {
    assert!(parse_pins("[pins\nnettle = \"4.0-2\"\n").is_err());
    let e = parse_pins("[pins]\nnettle = 4\nopenssl = \"3.5.6-14\"\n").unwrap_err();
    assert!(e.contains("nettle") || e.contains("string"), "{e}");
    assert_eq!(parse_pins("").unwrap(), (Pins::new(), Vec::new()));
}

#[test]
fn parse_pins_drops_every_malformed_release_shape() {
    let text = "[pins]\nnodash = \"1.0\"\nword = \"1.0-rc\"\n\
                over = \"1.0-4294967296\"\nmax = \"1.0-4294967295\"\n";
    let (p, mut dropped) = parse_pins(text).unwrap();
    dropped.sort();
    assert_eq!(dropped, vec!["nodash", "over", "word"]);
    assert_eq!(p["max"], ("1.0".to_string(), u32::MAX));
    assert_eq!(p.len(), 1);
}

#[test]
fn empty_repo_reports_no_drift() {
    let empty = tempfile::tempdir().unwrap();
    let repo_abi = RepoAbi::load_disk_max(empty.path());
    assert!(repo_abi.recipes.is_empty());
    assert!(compute_drift(&repo_abi, &RepoAbi::default()).is_empty());
}

#[test]
fn pinned_read_unions_every_subpkg_and_ignores_other_nvrs() {
    // The pinned N-V-R spans multiple subpackages (bin + lib); its ABI surface
    // is their union. An older release of the same recipe lingers on disk with
    // a different soname and must not leak in -- the targeted per-subpkg descent
    // reads only the pinned <version>/<release>, never the recipe's history.
    let base = tempfile::tempdir().unwrap();
    // Pinned build 2.0-1: lib provides libfoo.so.5, bin requires libbar.so.1.
    write_pkg(base.path(), &manifest("foo", "lib", "2.0", 1, &["libfoo.so.5"], &[]));
    write_pkg(base.path(), &manifest("foo", "bin", "2.0", 1, &[], &["libbar.so.1"]));
    // Superseded 1.0-1 still on disk with the OLD soname.
    write_pkg(base.path(), &manifest("foo", "lib", "1.0", 1, &["libfoo.so.4"], &[]));

    let winners = pins(&[("foo", "2.0-1")]);
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &winners);
    assert!(notes.is_empty(), "unexpected notes: {notes:?}");

    let foo = &repo_abi.recipes["foo"];
    assert_eq!(foo.version, "2.0");
    assert_eq!(foo.release, 1);
    // Union across both pinned subpkgs.
    assert!(foo.provides.iter().any(|s| s.wire() == "libfoo.so.5"), "lib subpkg missing");
    assert!(foo.requires.iter().any(|s| s.wire() == "libbar.so.1"), "bin subpkg missing");
    // The old release's soname is not read.
    assert!(!foo.provides.iter().any(|s| s.wire() == "libfoo.so.4"), "old N-V-R leaked in");
}

#[test]
fn a_pin_below_a_newer_published_release_reads_the_pinned_build() {
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("foo", "lib", "2.0", 1, &["libfoo.so.5"], &[]));
    write_pkg(base.path(), &manifest("foo", "lib", "2.0", 2, &["libfoo.so.6"], &[]));
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &pins(&[("foo", "2.0-1")]));
    assert!(notes.is_empty(), "{notes:?}");
    let foo = &repo_abi.recipes["foo"];
    assert_eq!(foo.release, 1);
    assert!(foo.provides.iter().any(|s| s.wire() == "libfoo.so.5"));
    assert!(!foo.provides.iter().any(|s| s.wire() == "libfoo.so.6"));
}

#[test]
fn a_pkg_meta_misfiled_under_the_pinned_path_is_not_read() {
    let base = tempfile::tempdir().unwrap();
    write_pkg(base.path(), &manifest("foo", "lib", "2.0", 1, &["libfoo.so.5"], &[]));
    let stray = manifest("foo", "lib", "2.0", 7, &["libstray.so.1"], &[]);
    let dir = base.path().join("pkgs/foo/lib/2.0/1/aarch64");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pkg-meta"), pkg_format::write(&stray)).unwrap();
    let (repo_abi, notes) = RepoAbi::load_pinned_chain(&[base.path()], &pins(&[("foo", "2.0-1")]));
    assert!(notes.is_empty(), "{notes:?}");
    let foo = &repo_abi.recipes["foo"];
    assert!(foo.provides.iter().any(|s| s.wire() == "libfoo.so.5"));
    assert!(!foo.provides.iter().any(|s| s.wire() == "libstray.so.1"), "misfiled meta read");
}

#[test]
fn disk_max_takes_each_recipe_newest_nvr_and_skips_stray_files() {
    let floor = tempfile::tempdir().unwrap();
    write_pkg(floor.path(), &manifest("foo", "lib", "1.0", 1, &["libfoo.so.4"], &[]));
    write_pkg(floor.path(), &manifest("foo", "lib", "2.0", 1, &["libfoo.so.5"], &[]));
    write_pkg(floor.path(), &manifest("foo", "bin", "2.0", 1, &[], &["libbar.so.1"]));
    write_pkg(floor.path(), &manifest("bar", "lib", "1.2", 3, &["libbar.so.1"], &[]));
    std::fs::write(floor.path().join("pkgs/README"), "not a recipe\n").unwrap();
    let abi = RepoAbi::load_disk_max(floor.path());
    assert_eq!(abi.recipes.keys().collect::<Vec<_>>(), vec!["bar", "foo"]);
    let foo = &abi.recipes["foo"];
    assert_eq!(foo.nvr(), "2.0-1");
    assert!(foo.provides.iter().any(|s| s.wire() == "libfoo.so.5"));
    assert!(!foo.provides.iter().any(|s| s.wire() == "libfoo.so.4"), "older build leaked in");
    assert!(foo.requires.iter().any(|s| s.wire() == "libbar.so.1"), "bin subpkg missing");
    assert_eq!(abi.recipes["bar"].nvr(), "1.2-3");
}

#[test]
fn registry_pins_reads_only_single_component_recipe_paths() {
    let reg = tempfile::tempdir().unwrap();
    std::fs::write(
        reg.path().join("registry.toml"),
        "[[recipe]]\npath = \"recipes/zlib\"\n[[recipe]]\npath = \"recipes/a/b\"\n\
         [[recipe]]\npath = \"recipes/\"\n[[recipe]]\npath = \"other/x\"\n",
    )
    .unwrap();
    for dir in ["recipes/zlib", "recipes/a/b", "recipes", "other/x"] {
        let d = reg.path().join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("recipe.toml"), "[recipe]\nversion = \"1.3.1\"\nrelease = 5\n").unwrap();
    }
    let p = registry_pins(reg.path());
    assert_eq!(p.keys().collect::<Vec<_>>(), vec!["zlib"]);
    assert_eq!(p["zlib"], ("1.3.1".to_string(), 5));
}
