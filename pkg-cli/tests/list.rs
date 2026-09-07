use std::process::Command;

use pkg_format::Manifest;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(args)
        .output()
        .expect("spawn pkg")
}

/// A fixture manifest with an explicit subpkg + version-release.
fn sub(name: &str, subpkg: &str, version: &str, release: u32) -> Manifest {
    let mut m = fixture_manifest(name, version);
    m.package.subpkg = subpkg.into();
    m.package.release = release;
    m
}

/// A canonical --repo carrying openssl (bin/data/lib/dev/man/debug) and
/// zlib/lib, each at a single current N-V-R, plus an installed state holding
/// the same set. Returns (repo_root, state_root, tempdir-guard).
fn openssl_and_zlib() -> (std::path::PathBuf, std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();

    let manifests = [
        sub("openssl", "bin", "3.5.7", 4),
        sub("openssl", "data", "3.5.7", 4),
        sub("openssl", "lib", "3.5.7", 4),
        sub("openssl", "dev", "3.5.7", 4),
        sub("openssl", "man", "3.5.7", 4),
        sub("openssl", "debug", "3.5.7", 4),
        sub("zlib", "lib", "1.3.1", 2),
    ];

    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        for m in &manifests {
            write_manifest_canonical(&repo, m);
            tx.add(m.clone()).unwrap();
        }
        tx.commit().unwrap();
    }
    (repo, state_root, tmp)
}

/// Write `metadata/sets.json` with the published schema envelope.
fn write_sets(repo: &std::path::Path, sets: &[(&str, &[&str])]) {
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    let entries: Vec<String> = sets
        .iter()
        .map(|(name, members)| {
            let m: Vec<String> = members.iter().map(|x| format!("\"{x}\"")).collect();
            format!("\"{name}\":{{\"members\":[{}]}}", m.join(","))
        })
        .collect();
    std::fs::write(
        meta.join("sets.json"),
        format!("{{\"schema\":1,\"sets\":{{{}}}}}", entries.join(",")),
    )
    .unwrap();
}

/// Record each name as an installed set selection root.
fn write_set_roots(state_root: &std::path::Path, sets: &[&str]) {
    let mut state = pkg_state::open(state_root).unwrap();
    state
        .update_roots(|roots| {
            for s in sets {
                roots.add_set(*s);
            }
        })
        .unwrap();
}

/// Record each name as an installed package selection root.
fn write_package_roots(state_root: &std::path::Path, packages: &[&str]) {
    let mut state = pkg_state::open(state_root).unwrap();
    state
        .update_roots(|roots| {
            for p in packages {
                roots.add_package(*p);
            }
        })
        .unwrap();
}

/// A state where the dependency edges are real: xorg-server links libX11,
/// libX11 links libxcb, and htop stands beside them owing nothing. No set
/// names a library -- that is the shape a curated set actually has.
fn x11_state() -> (std::path::PathBuf, std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();

    let dep = |name: &str, subpkg: &str, provides: &[&str], requires: &[&str]| {
        let mut m = sub(name, subpkg, "1.0", 1);
        for p in provides {
            m.deps.provides.insert(pkg_format::Capability::soname(*p), Default::default());
        }
        for r in requires {
            m.deps.requires.insert(pkg_format::Capability::soname(*r), "*".to_string());
        }
        m
    };
    let manifests = [
        dep("xorg-server", "bin", &[], &["libX11.so.6"]),
        dep("libX11", "lib", &["libX11.so.6"], &["libxcb.so.1"]),
        dep("libX11", "dev", &[], &[]),
        dep("libxcb", "lib", &["libxcb.so.1"], &[]),
        dep("htop", "bin", &[], &[]),
    ];
    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        for m in &manifests {
            write_manifest_canonical(&repo, m);
            tx.add(m.clone()).unwrap();
        }
        tx.commit().unwrap();
    }
    (repo, state_root, tmp)
}

fn stdout_of(out: &std::process::Output) -> String {
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn list_collapse_none_is_flat_per_subpkg() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=none",
    ]);
    let s = stdout_of(&out);
    // Every installed subpkg on its own row, attributed to the local repo.
    for line in [
        "openssl/bin",
        "openssl/data",
        "openssl/lib",
        "openssl/dev",
        "openssl/man",
        "openssl/debug",
        "zlib/lib",
    ] {
        assert!(s.contains(line), "missing {line} in:\n{s}");
    }
    assert!(s.contains("3.5.7-4"), "{s}");
    assert!(s.contains("1.3.1-2"), "{s}");
    assert!(s.contains("local"), "repo column absent:\n{s}");
    // Flat mode never brackets.
    assert!(!s.contains('['), "flat mode should not collapse:\n{s}");
}

#[test]
fn list_main_collapses_runtime_leaves_the_rest() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=main",
    ]);
    let s = stdout_of(&out);
    // Runtime subpkgs fold into one openssl row with a sorted bracket.
    assert!(
        s.contains("[/bin, /data, /lib]"),
        "runtime subpkgs not collapsed:\n{s}"
    );
    // Non-runtime subpkgs stay on their own rows.
    assert!(s.contains("openssl/dev"), "{s}");
    assert!(s.contains("openssl/man"), "{s}");
    assert!(s.contains("openssl/debug"), "{s}");
    // zlib has only a runtime lib -> collapsed name row, bracket [/lib].
    assert!(s.contains("[/lib]"), "{s}");
    // The dev/man/debug subpkgs are NOT inside the collapsed bracket.
    assert!(!s.contains("/dev,"), "dev leaked into bracket:\n{s}");
    assert!(!s.contains("/debug]"), "debug leaked into bracket:\n{s}");
}

#[test]
fn list_all_lists_every_repo_package() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
        "--collapse=none",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("openssl/bin"), "{s}");
    assert!(s.contains("zlib/lib"), "{s}");
    assert!(s.contains("local"), "{s}");
}

#[test]
fn list_json_is_flat_regardless_of_collapse() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=main",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert_eq!(v["source"], "installed");
    let pkgs = v["packages"].as_array().unwrap();
    // Seven installed subpkgs, one JSON entry each -- collapsing never merges.
    assert_eq!(pkgs.len(), 7, "{v}");
    let openssl_bin = pkgs
        .iter()
        .find(|p| p["name"] == "openssl" && p["subpkg"] == "bin")
        .expect("openssl/bin present");
    assert_eq!(openssl_bin["version"], "3.5.7");
    assert_eq!(openssl_bin["release"], 4);
    assert_eq!(openssl_bin["repo"], "local");
}

#[test]
fn list_all_json_reports_repo_source() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["source"], "repo");
    assert!(!v["packages"].as_array().unwrap().is_empty());
}

// Attribution comes from the pin file, not a manifest walk: a repo whose
// metadata/pins.json names openssl+zlib labels the installed rows without the
// full chain index being built.
#[test]
fn list_repo_column_comes_from_pins_file() {
    let (repo, state, _g) = openssl_and_zlib();
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    std::fs::write(
        meta.join("pins.json"),
        r#"{"pins":{"openssl":{"version":"3.5.7","release":4},
                   "zlib":{"version":"1.3.1","release":2}}}"#,
    )
    .unwrap();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for p in v["packages"].as_array().unwrap() {
        assert_eq!(p["repo"], "local", "every row attributed via pins: {p}");
    }
}

// A name no repo pins and no pkgs/ dir carries is labelled `-`, never guessed.
#[test]
fn list_unowned_name_is_dash() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    let mut st = pkg_state::open(&state).unwrap();
    {
        let mut tx = st.begin_transaction().unwrap();
        tx.add(sub("ghost", "bin", "1.0", 1)).unwrap();
        tx.commit().unwrap();
    }
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=none",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("ghost/bin"), "{s}");
    assert!(s.contains(" -"), "unowned name should show `-`:\n{s}");
}

/// The whole point of the default level: an installed set accounts for its
/// members, so they leave the list and the set speaks for them in one row.
#[test]
fn list_sets_collapses_covered_rows_into_one_set_row() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    // One row for the set, carrying how much of it is here.
    assert!(s.contains("+sys"), "{s}");
    assert!(s.contains("[1/1 members]"), "{s}");
    assert!(s.contains("local"), "contributing repo not named:\n{s}");
    // openssl's runtime row is gone -- that is what the set explains.
    assert!(!s.contains("[/bin, /data, /lib]"), "runtime row survived:\n{s}");
    // What the set did NOT ask for stays visible, and so does zlib.
    for line in ["openssl/dev", "openssl/man", "openssl/debug", "[/lib]"] {
        assert!(s.contains(line), "missing {line} in:\n{s}");
    }
}

/// The member fraction is denominated in what the set names, so it does not
/// move when the rows under it are rendered differently. `--collapse=none`
/// drops the set overlay entirely -- the levels are ordered, and asking for
/// every subpackage means asking to see them.
#[test]
fn list_sets_fraction_is_independent_of_the_level() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("[1/1 members]"), "{s}");
    for gone in ["openssl/bin", "openssl/data", "openssl/lib\n"] {
        assert!(!s.contains(gone), "{gone} should have been covered:\n{s}");
    }
    assert!(s.contains("openssl/dev"), "{s}");
    let flat = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=none",
    ]));
    assert!(!flat.contains("+sys"), "no overlay below the sets level:\n{flat}");
    assert!(flat.contains("openssl/bin"), "{flat}");
}

/// A bare-name member means the package's runtime content, so a set naming
/// `openssl` never swallows its dev/man/debug rows; a coordinate member takes
/// exactly the subpackage it names and nothing else.
#[test]
fn list_sets_coordinate_member_covers_only_that_subpkg() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl/dev"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("[1/1 members]"), "{s}");
    assert!(!s.contains("openssl/dev"), "the coordinate member should be covered:\n{s}");
    assert!(s.contains("openssl/man"), "runtime rows are not the member:\n{s}");
}

/// Two sets naming the same package: both are credited for it and the rows
/// leave the listing once. Subtracting instead -- giving the rows to whichever
/// root sorted first -- made a set that fully explains its members report zero.
#[test]
fn list_sets_overlapping_roots_are_each_credited() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("aaa", &["openssl"]), ("zzz", &["openssl"])]);
    write_set_roots(&state, &["zzz", "aaa"]);
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let sets = v["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 2, "{v}");
    let of = |n: &str| {
        sets.iter().find(|s| s["name"] == n).unwrap_or_else(|| panic!("{n} absent: {v}")).clone()
    };
    for n in ["aaa", "zzz"] {
        assert_eq!(of(n)["members_present"], 1, "{n} is not credited: {v}");
        assert_eq!(of(n)["members_total"], 1, "{v}");
    }
    let bin = v["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "openssl" && p["subpkg"] == "bin")
        .unwrap()
        .clone();
    assert_eq!(bin["covered_by"], serde_json::json!(["aaa", "zzz"]), "{v}");
}

/// An installed root the chain no longer defines is reported, never dropped:
/// a set that vanished upstream is exactly what the operator needs to see.
#[test]
fn list_sets_root_the_chain_no_longer_defines_is_shown() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["ghost"]);
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("+ghost"), "{s}");
    assert!(s.contains("not defined by any repo"), "{s}");
    // It explains nothing, so nothing is collapsed.
    assert!(s.contains("[/bin, /data, /lib]"), "{s}");
}

/// No recorded set roots: the default level is a no-op, not an empty list.
#[test]
fn list_sets_without_roots_lists_everything() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    let by_name = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=main",
    ]));
    let default = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]));
    assert_eq!(by_name, default, "an unselected set must not collapse anything");
}

/// JSON attributes rather than removes: every subpkg still has its entry, now
/// carrying the root that accounts for it.
#[test]
fn list_sets_json_attributes_without_removing_rows() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let pkgs = v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 7, "no row is removed from JSON: {v}");
    let covered = |name: &str, subpkg: &str| {
        pkgs.iter()
            .find(|p| p["name"] == name && p["subpkg"] == subpkg)
            .unwrap_or_else(|| panic!("{name}/{subpkg} absent"))["covered_by"]
            .clone()
    };
    assert_eq!(covered("openssl", "bin"), serde_json::json!(["sys"]));
    assert_eq!(covered("openssl", "dev"), serde_json::json!([]));
    assert_eq!(covered("zlib", "lib"), serde_json::json!([]));
    let sets = v["sets"].as_array().unwrap();
    assert_eq!(sets[0]["name"], "sys");
    assert_eq!(sets[0]["repos"][0], "local");
    assert_eq!(sets[0]["members_present"], 1);
    assert_eq!(sets[0]["members_total"], 1);
    assert_eq!(sets[0]["unresolved"], serde_json::Value::Null);
}

/// Attribution is not a presentation choice: JSON carries it at every collapse
/// level, so a consumer never has to pass a human-facing flag to get it.
#[test]
fn list_json_carries_attribution_at_every_level() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=none",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["sets"][0]["name"], "sys", "{v}");
    let pkgs = v["packages"].as_array().unwrap();
    let bin = pkgs.iter().find(|p| p["name"] == "openssl" && p["subpkg"] == "bin").unwrap();
    assert_eq!(bin["covered_by"], serde_json::json!(["sys"]), "{v}");
}

/// The repo view collapses too: the installed roots overlay whatever rows the
/// chain offers.
#[test]
fn list_all_sets_collapses_repo_rows() {
    let (repo, state, _g) = openssl_and_zlib();
    write_sets(&repo, &[("sys", &["openssl"])]);
    write_set_roots(&state, &["sys"]);
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
        "--collapse=sets",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("+sys"), "{s}");
    assert!(!s.contains("openssl/bin"), "{s}");
    // The residue is collapsed by name: the sets level sits above `main`, so
    // asking for it asks for everything below it too.
    assert!(s.contains("[/lib]"), "{s}");
}

/// The default level, end to end: `+xorg` names one package and accounts for
/// the two libraries behind it, which no curated set would ever have listed.
#[test]
fn list_roots_collapses_the_dependency_closure_too() {
    let (repo, state, _g) = x11_state();
    write_sets(&repo, &[("xorg", &["xorg-server"])]);
    write_set_roots(&state, &["xorg"]);
    let s = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]));
    assert!(s.contains("[1/1 members, +2 dependencies]"), "{s}");
    for gone in ["xorg-server", "libX11 ", "libxcb"] {
        assert!(!s.contains(gone), "{gone} should be covered by +xorg:\n{s}");
    }
    // Reached by no runtime edge, and named by nobody: still on the listing.
    assert!(s.contains("libX11/dev"), "{s}");
    assert!(s.contains("htop"), "{s}");
}

/// `sets` is still the narrower question, and answering it must not start
/// walking closures behind the operator's back.
#[test]
fn list_sets_level_leaves_the_pulled_in_libraries_visible() {
    let (repo, state, _g) = x11_state();
    write_sets(&repo, &[("xorg", &["xorg-server"])]);
    write_set_roots(&state, &["xorg"]);
    let s = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--collapse=sets",
    ]));
    assert!(s.contains("[1/1 members]"), "{s}");
    assert!(!s.contains("dependencies"), "the closure is not this level's question:\n{s}");
    assert!(s.contains("libX11"), "{s}");
    assert!(s.contains("libxcb"), "{s}");
}

/// A package root is intent with no `+row` to summarise into, so its own row
/// stays and is marked as the root it is.
#[test]
fn list_roots_marks_a_package_root_and_hides_what_it_pulled() {
    let (repo, state, _g) = x11_state();
    write_package_roots(&state, &["xorg-server"]);
    let s = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]));
    assert!(s.contains("[root, +2 dependencies]"), "{s}");
    assert!(s.contains("xorg-server"), "the root keeps its row:\n{s}");
    assert!(!s.contains("libxcb"), "{s}");
    assert!(s.contains("htop"), "an unexplained row stays:\n{s}");
}

/// Recorded intent whose package is gone gets a row saying so, rather than
/// vanishing with it.
#[test]
fn list_roots_reports_a_package_root_that_is_not_installed() {
    let (repo, state, _g) = x11_state();
    write_package_roots(&state, &["ghost"]);
    let s = stdout_of(&run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]));
    assert!(s.contains("ghost"), "{s}");
    assert!(s.contains("(not installed)"), "{s}");
}

/// JSON carries both attributions: what a root names, and what it reaches.
#[test]
fn list_roots_json_separates_named_from_reached() {
    let (repo, state, _g) = x11_state();
    write_sets(&repo, &[("xorg", &["xorg-server"])]);
    write_set_roots(&state, &["xorg"]);
    write_package_roots(&state, &["htop"]);
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let pkgs = v["packages"].as_array().unwrap();
    let of = |name: &str, subpkg: &str| {
        pkgs.iter()
            .find(|p| p["name"] == name && p["subpkg"] == subpkg)
            .unwrap_or_else(|| panic!("{name}/{subpkg} absent: {v}"))
            .clone()
    };
    // libX11 is nobody's member and +xorg's dependency.
    assert_eq!(of("libX11", "lib")["covered_by"], serde_json::json!([]), "{v}");
    assert_eq!(of("libX11", "lib")["pulled_by"], serde_json::json!(["+xorg"]), "{v}");
    assert_eq!(of("xorg-server", "bin")["covered_by"], serde_json::json!(["xorg"]), "{v}");
    assert_eq!(v["sets"][0]["deps_pulled"], 2, "{v}");
    assert_eq!(v["package_roots"][0]["name"], "htop", "{v}");
    assert_eq!(v["package_roots"][0]["installed"], true, "{v}");
    assert_eq!(v["package_roots"][0]["deps_pulled"], 0, "{v}");
}

/// Reachability is a fact about an installed graph. There is no honest answer
/// for it over a catalogue, so the combination is refused rather than quietly
/// degraded to a level the operator did not ask for.
#[test]
fn list_roots_is_refused_over_the_catalogue() {
    let (repo, state, _g) = x11_state();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
        "--collapse=roots",
    ]);
    assert!(!out.status.success());
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("selection roots"), "{e}");
}

#[test]
fn list_empty_state_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let _ = pkg_state::open(&state).unwrap();
    let out = run(&["--state-root", state.to_str().unwrap(), "list"]);
    let s = stdout_of(&out);
    assert!(s.contains("(no packages)"), "{s}");
}
