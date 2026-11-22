//! Smoke tests for upgrading pkg itself: the real pkg binary, the real
//! dynamic loader and a real root, entered with `unshare -r` and `chroot`.
//! Nothing here is simulated at the resolver level -- whether the new binary
//! starts is decided by ld.so against the libraries actually on disk.
//!
//! The library pkg is made to need is `libfloor.so.1`, built here: v2 adds a
//! `FLOOR_2` symbol version, and the new "pkg" is a C program that calls it.
//! Like libc, libfloor is a bare-soname provider, so the requirement on it
//! carries no floor and only convergence moves it.
//!
//! Ignored by default: they need gcc, strip, unshare and user namespaces.
//!   cargo test -p pkg-cli --test self_upgrade_smoke -- --ignored --test-threads=1

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pkg_format::{Capability, FileEntry, ProvideAttrs, RegularFile};
use repo_server::{Nvr, PinSet, PublishItem};
use support::{RepoKey, StaticServer, build_payload, fixture_manifest, publish_item, publish_pinned};

const LIB: &str = "/usr/lib64/floor/libfloor.so.1";

struct Artifacts {
    lib1: Vec<u8>,
    lib2: Vec<u8>,
    stub: Vec<u8>,
    real_pkg: Vec<u8>,
}

fn run(cmd: &mut Command) -> Output {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn build(dir: &Path) -> Artifacts {
    let w = |name: &str, body: &str| std::fs::write(dir.join(name), body).unwrap();
    w("floor1.c", "int floor_one(void) { return 1; }\n");
    w("floor1.map", "FLOOR_1 { global: floor_one; local: *; };\n");
    w("floor2.c", "int floor_one(void) { return 1; }\nint floor_two(void) { return 2; }\n");
    w(
        "floor2.map",
        "FLOOR_1 { global: floor_one; local: *; };\nFLOOR_2 { global: floor_two; } FLOOR_1;\n",
    );
    w(
        "stub.c",
        "#include <stdio.h>\nint floor_two(void);\n\
         int main(void) { printf(\"pkg 2.0.0\\n\"); return floor_two() == 2 ? 0 : 1; }\n",
    );
    for v in ["1", "2"] {
        std::fs::create_dir_all(dir.join(format!("v{v}"))).unwrap();
        run(Command::new("gcc").current_dir(dir).args([
            "-shared",
            "-fPIC",
            "-Wl,-soname,libfloor.so.1",
            &format!("-Wl,--version-script=floor{v}.map"),
            "-o",
            &format!("v{v}/libfloor.so.1"),
            &format!("floor{v}.c"),
        ]));
    }
    run(Command::new("gcc").current_dir(dir).args([
        "-o",
        "stub",
        "stub.c",
        "v2/libfloor.so.1",
        "-Wl,-rpath,/usr/lib64/floor",
    ]));
    run(Command::new("strip").arg("-o").arg(dir.join("pkg")).arg(env!("CARGO_BIN_EXE_smech-pkg")));
    let read = |p: &str| std::fs::read(dir.join(p)).unwrap();
    Artifacts { lib1: read("v1/libfloor.so.1"), lib2: read("v2/libfloor.so.1"), stub: read("stub"), real_pkg: read("pkg") }
}

fn item(
    name: &str,
    subpkg: &str,
    version: &str,
    path: &str,
    content: &[u8],
    requires: &[(Capability, String)],
    provides: &[Capability],
) -> PublishItem {
    let mut m = fixture_manifest(name, version);
    m.package.subpkg = subpkg.into();
    m.files = vec![FileEntry::Regular(RegularFile {
        path: path.into(),
        mode: 0o755,
        sha256: support::sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    m.deps.requires = requires.iter().cloned().collect();
    m.deps.provides = provides.iter().map(|c| (c.clone(), ProvideAttrs { abi: None })).collect();
    let (m, bytes) = build_payload(m, path, content);
    publish_item(&m, &bytes)
}

/// libfloor `version`, as `lib` (the soname, requiring its `data` sibling at
/// exactly this version, as the autobuilder emits) and `data`.
fn libfloor(version: &str, lib: &[u8]) -> Vec<PublishItem> {
    vec![
        item(
            "libfloor",
            "lib",
            version,
            LIB,
            lib,
            &[(Capability::package("libfloor/data"), format!("={version}"))],
            &[Capability::soname("libfloor.so.1")],
        ),
        item("libfloor", "data", version, "/usr/share/floor/VERSION", version.as_bytes(), &[], &[]),
    ]
}

/// An unrelated package, so a bare upgrade moves more than pkg.
fn other(version: &str) -> PublishItem {
    item("other", "data", version, "/usr/share/other/VERSION", version.as_bytes(), &[], &[])
}

fn pins(names: &[(&str, &str)]) -> PinSet {
    PinSet {
        current: names.iter().map(|(n, v)| (n.to_string(), Nvr { version: v.to_string(), release: 1 })).collect(),
        ..Default::default()
    }
}

struct World {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    root: PathBuf,
    key: RepoKey,
    art: Artifacts,
    _server: StaticServer,
}

/// A root with the real pkg 1.0.0 and libfloor 1 installed through the real
/// pkg from a published repo, and that repo, still pinned at them.
fn world() -> World {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let art = build(tmp.path());
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let key = RepoKey::fresh();
    let mut v1 = libfloor("1", &art.lib1);
    v1.push(item("pkg", "bin", "1.0.0", "/usr/bin/pkg", &art.real_pkg, &[], &[]));
    v1.push(other("1"));
    publish_pinned(&repo, &v1, pins(&[("pkg", "1.0.0"), ("libfloor", "1"), ("other", "1")]), &key);
    let server = StaticServer::new(repo.clone());

    let root = tmp.path().join("root");
    for lib in loader_and_libs(&tmp.path().join("pkg")).into_iter().chain(loader_and_libs(&tmp.path().join("stub"))) {
        let dst = root.join(lib.trim_start_matches('/'));
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(&lib, &dst).unwrap();
    }
    for d in ["dev", "tmp", "var/lib/pkg", "var/cache", "etc/pkg/repos.d", "usr/bin"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::copy(repo.join("metadata/1.root.json"), root.join("etc/pkg/test.root.json")).unwrap();
    std::fs::write(
        root.join("etc/pkg/repos.d/test.toml"),
        format!("name = \"test\"\nurl = \"{}\"\ntuf_root = \"/etc/pkg/test.root.json\"\n", server.base_url),
    )
    .unwrap();
    // The bootstrap: the real pkg, from outside, installs itself and libfloor.
    std::fs::copy(tmp.path().join("pkg"), root.join("usr/bin/pkg")).unwrap();
    let w = World { _tmp: tmp, repo, root, key, art, _server: server };
    let out = w.pkg(&["--yes", "install", "pkg", "libfloor", "other"]);
    assert!(out.status.success(), "bootstrap install: {}", text(&out));
    assert_eq!(w.installed("pkg", "bin"), "1.0.0");
    assert_eq!(w.installed("libfloor", "lib"), "1");
    assert!(w.pkg(&["--version"]).status.success(), "the real pkg runs in the root");
    w
}

/// Every path `ldd` names for `bin`: its libraries, and the loader both at
/// the path PT_INTERP asks for and the one it resolves to.
fn loader_and_libs(bin: &Path) -> Vec<String> {
    let out = run(Command::new("ldd").arg(bin));
    let mut paths = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [asked, "=>", real, ..] if real.starts_with('/') => {
                paths.push(real.to_string());
                if asked.starts_with('/') {
                    paths.push(asked.to_string());
                }
            }
            [interp, ..] if interp.starts_with('/') => paths.push(interp.to_string()),
            _ => {}
        }
    }
    paths.retain(|p| !p.contains("libfloor"));
    paths
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

impl World {
    /// Run `argv` inside the root: a user namespace as uid 0, its own mount
    /// namespace with the host /dev bound in, a clean environment.
    fn chroot(&self, argv: &[&str]) -> Output {
        Command::new("unshare")
            .args(["-r", "--mount", "sh", "-c"])
            .arg(
                "mount --rbind /dev \"$0/dev\" && exec env -i PATH=/usr/bin:/usr/sbin HOME=/root \
                 XDG_CACHE_HOME=/var/cache chroot \"$0\" \"$@\"",
            )
            .arg(&self.root)
            .args(argv)
            .output()
            .expect("unshare")
    }

    fn pkg(&self, args: &[&str]) -> Output {
        let mut argv = vec!["/usr/bin/pkg"];
        argv.extend_from_slice(args);
        self.chroot(&argv)
    }

    fn publish(&self, items: &[PublishItem], at: &[(&str, &str)]) {
        publish_pinned(&self.repo, items, pins(at), &self.key);
    }

    fn installed(&self, name: &str, subpkg: &str) -> String {
        let p = self.root.join("var/lib/pkg/installed").join(name).join(subpkg).join("manifest.toml");
        let m = pkg_format::parse(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap();
        m.package.version
    }

    fn binary(&self) -> Vec<u8> {
        std::fs::read(self.root.join("usr/bin/pkg")).unwrap()
    }

    /// Every name any pins file holds.
    fn pinned_names(&self) -> Vec<String> {
        let dir = self.root.join("etc/pkg/pins.d");
        let mut out = Vec::new();
        for f in self.rollback_pins() {
            let doc: toml::Value = toml::from_str(&std::fs::read_to_string(dir.join(f)).unwrap()).unwrap();
            for p in doc.get("pin").and_then(|p| p.as_array()).into_iter().flatten() {
                out.push(p["name"].as_str().unwrap().to_string());
            }
        }
        out.sort();
        out
    }

    fn rollback_pins(&self) -> Vec<String> {
        let dir = self.root.join("etc/pkg/pins.d");
        let mut out: Vec<String> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.ends_with(".toml"))
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }
}

/// pkg 2 needs a libfloor symbol only libfloor 2 has, and pkg 2's requires
/// cannot say so. The self-upgrade moves libfloor because it converges pkg's
/// whole runtime closure, so the new binary starts.
#[test]
#[ignore]
fn upgrading_pkg_moves_the_library_it_was_built_against() {
    let w = world();
    let mut v2 = libfloor("2", &w.art.lib2);
    v2.push(item(
        "pkg",
        "bin",
        "2.0.0",
        "/usr/bin/pkg",
        &w.art.stub,
        &[(Capability::soname("libfloor.so.1"), String::new())],
        &[],
    ));
    w.publish(&v2, &[("pkg", "2.0.0"), ("libfloor", "2"), ("other", "1")]);

    let out = w.pkg(&["--yes", "upgrade", "pkg"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(w.installed("pkg", "bin"), "2.0.0");
    assert_eq!(w.installed("libfloor", "lib"), "2", "the library moved with pkg");
    assert_eq!(w.installed("libfloor", "data"), "2", "and its sibling with it");
    let ran = w.chroot(&["/usr/bin/pkg"]);
    assert!(ran.status.success(), "{}", text(&ran));
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "pkg 2.0.0");
    assert!(w.rollback_pins().is_empty());
}

/// The producer published pkg 2 but never the libfloor it was built against:
/// convergence has nothing to move, the new binary cannot start, and the old
/// pkg -- still running -- undoes the transaction and pins what it restored.
fn assert_undone(w: &World, out: &Output) {
    let all = text(out);
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("the new pkg does not run"), "{all}");
    assert!(all.contains("FLOOR_2"), "the loader's own complaint is named: {all}");
    assert!(all.contains("was undone"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.0");
    assert_eq!(w.binary(), w.art.real_pkg, "the real pkg is back on disk");
    let ran = w.pkg(&["--version"]);
    assert!(ran.status.success(), "the restored pkg runs: {}", text(&ran));
    assert_eq!(w.rollback_pins().len(), 1, "{:?}", w.rollback_pins());
    assert_eq!(w.pinned_names(), vec!["pkg".to_string()], "the undo pins pkg alone");
}

fn publish_pkg2_alone(w: &World) {
    let v2 = [item(
        "pkg",
        "bin",
        "2.0.0",
        "/usr/bin/pkg",
        &w.art.stub,
        &[(Capability::soname("libfloor.so.1"), String::new())],
        &[],
    )];
    w.publish(&v2, &[("pkg", "2.0.0"), ("libfloor", "1"), ("other", "1")]);
}

#[test]
#[ignore]
fn a_self_upgrade_to_a_pkg_that_cannot_start_is_undone() {
    let w = world();
    publish_pkg2_alone(&w);
    let out = w.pkg(&["--yes", "upgrade", "pkg"]);
    assert_undone(&w, &out);

    // The pin keeps the next attempt from repeating it.
    let again = w.pkg(&["--yes", "upgrade", "pkg"]);
    assert!(text(&again).contains("held by pin"), "{}", text(&again));
    assert_eq!(w.binary(), w.art.real_pkg);
}

/// A bare upgrade that also moves an unrelated package is undone whole, but
/// only pkg is pinned: the next upgrade moves the rest and holds pkg.
#[test]
#[ignore]
fn a_bare_upgrade_to_a_pkg_that_cannot_start_is_undone_and_pins_pkg_alone() {
    let w = world();
    let v2 = [
        item("pkg", "bin", "2.0.0", "/usr/bin/pkg", &w.art.stub, &[(Capability::soname("libfloor.so.1"), String::new())], &[]),
        other("2"),
    ];
    w.publish(&v2, &[("pkg", "2.0.0"), ("libfloor", "1"), ("other", "2")]);
    let out = w.pkg(&["--yes", "upgrade"]);
    assert_undone(&w, &out);
    assert!(!text(&out).contains("upgrading pkg first"), "a plain release is one transaction: {}", text(&out));
    assert_eq!(w.installed("other", "data"), "1", "the whole transaction was undone");

    let again = w.pkg(&["--yes", "upgrade"]);
    assert!(again.status.success(), "{}", text(&again));
    assert_eq!(w.installed("other", "data"), "2", "the unpinned rest moves on");
    assert_eq!(w.installed("pkg", "bin"), "1.0.0");
    assert_eq!(w.binary(), w.art.real_pkg);
}

/// `pkg install pkg=<build>` replaces pkg just as an upgrade does.
#[test]
#[ignore]
fn installing_a_pkg_that_cannot_start_is_undone() {
    let w = world();
    publish_pkg2_alone(&w);
    let out = w.pkg(&["--yes", "install", "pkg=2.0.0"]);
    assert_undone(&w, &out);
}

/// Offline, or with the old build gone from the repo, the undo cannot fetch
/// what it would restore. The binary saved before the transaction goes back,
/// so pkg still works, and the error says the records name the new build.
#[test]
#[ignore]
fn when_the_undo_cannot_fetch_the_old_build_the_saved_binary_goes_back() {
    let w = world();
    let installed = w.root.join("var/lib/pkg/installed/pkg/bin/manifest.toml");
    let sha = pkg_format::parse(&std::fs::read(&installed).unwrap()).unwrap().payload.sha256;
    publish_pkg2_alone(&w);
    let blob = w.repo.join("data").join(&sha[..2]).join(&sha[2..4]).join(&sha);
    std::fs::remove_file(&blob).unwrap_or_else(|e| panic!("{}: {e}", blob.display()));

    let out = w.pkg(&["--yes", "upgrade", "pkg"]);
    let all = text(&out);
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("FLOOR_2") && all.contains("failed"), "{all}");
    assert!(all.contains("was put back directly, so pkg works again"), "{all}");
    assert_eq!(w.binary(), w.art.real_pkg, "the real pkg is back on disk");
    assert!(w.pkg(&["--version"]).status.success());
    assert_eq!(w.installed("pkg", "bin"), "2.0.0", "the records still name the new build, as the error says");
}

/// The real pkg again, at 1.0.1: different bytes, same behaviour.
fn publish_real_pkg_101(w: &World) -> Vec<u8> {
    let mut bytes = w.art.real_pkg.clone();
    bytes.extend_from_slice(b"1.0.1");
    let v2 = [item("pkg", "bin", "1.0.1", "/usr/bin/pkg", &bytes, &[], &[]), other("2")];
    w.publish(&v2, &[("pkg", "1.0.1"), ("libfloor", "1"), ("other", "2")]);
    bytes
}

/// A pkg release this pkg can upgrade around is nothing special: it moves
/// with everything else, in one transaction, and nothing is re-executed.
#[test]
#[ignore]
fn a_new_pkg_release_moves_with_everything_else() {
    let w = world();
    let bytes = publish_real_pkg_101(&w);
    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(!all.contains("upgrading pkg first") && !all.contains("continuing with pkg"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.1");
    assert_eq!(w.binary(), bytes);
    assert_eq!(w.installed("other", "data"), "2");
}

/// A dry run can only show the first step: the old pkg cannot plan for the new.
#[test]
#[ignore]
fn a_dry_run_shows_pkg_going_first_and_changes_nothing() {
    let w = world();
    publish_real_pkg_101(&w);
    other_needs_schema_9(&w);
    let out = w.pkg(&["upgrade", "--dry-run"]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(all.contains("upgrading pkg first: 1.0.0-1 -> 1.0.1-1"), "{all}");
    assert!(all.contains("the rest of the upgrade is planned by pkg 1.0.1-1 once it is installed"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.0");
    assert_eq!(w.binary(), w.art.real_pkg);
}

/// Republish the repo's v2 index with `other` as a stub in a manifest schema
/// no pkg reads yet, so the installed pkg's stop rule stands in the way of
/// everything but pkg itself.
fn other_needs_schema_9(w: &World) {
    let v1 = std::fs::read(w.repo.join(repo_server::RESOLVE_INDEX_FILE))
        .expect("v1 index");
    let mut ms = pkg_format::index::decode(&v1).expect("decodes");
    pkg_format::index::canonical_order(&mut ms);
    let v2 = pkg_format::index::encode_v2_derived(&ms, |m| if m.package.name == "other" { 9 } else { 1 });
    support::republish_metadata(&w.repo, &w.key, repo_server::RESOLVE_INDEX_V2_FILE.trim_start_matches("metadata/"), &v2);
}

/// A bare upgrade the stop rule would refuse is the case pkg-first exists
/// for: pkg upgrades itself as `pkg upgrade pkg` would, past the stop, and the
/// new binary -- here a stub -- is what faces the rest.
#[test]
#[ignore]
fn a_bare_upgrade_stopped_by_a_newer_schema_upgrades_pkg_first() {
    let w = world();
    let mut v2 = libfloor("2", &w.art.lib2);
    v2.push(item(
        "pkg",
        "bin",
        "2.0.0",
        "/usr/bin/pkg",
        &w.art.stub,
        &[(Capability::soname("libfloor.so.1"), String::new())],
        &[],
    ));
    v2.push(other("2"));
    w.publish(&v2, &[("pkg", "2.0.0"), ("libfloor", "2"), ("other", "2")]);
    other_needs_schema_9(&w);

    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(all.contains("needs a newer pkg (schema 9"), "the old pkg saw the stop: {all}");
    assert!(all.contains("upgrading pkg first: 1.0.0-1 -> 2.0.0-1"), "{all}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().last(), Some("pkg 2.0.0"), "the new pkg ran: {all}");
    assert_eq!(w.installed("pkg", "bin"), "2.0.0");
    assert_eq!(w.installed("libfloor", "lib"), "2", "pkg's closure moved with it");
    assert_eq!(w.installed("other", "data"), "1", "the unreadable package was never touched");
}

/// When the pkg the chain pins cannot read the schema either, pkg-first still
/// installs it, and the new pkg's own stop rule says no pkg that reads it is
/// published yet. Nothing else moves.
#[test]
#[ignore]
fn after_pkg_goes_first_the_new_pkg_applies_the_stop_rule_itself() {
    let w = world();
    publish_real_pkg_101(&w);
    other_needs_schema_9(&w);

    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("upgrading pkg first: 1.0.0-1 -> 1.0.1-1"), "{all}");
    assert!(all.contains("continuing with pkg 1.0.1-1 (upgraded from 1.0.0-1)"), "{all}");
    assert!(all.contains("No pkg that reads schema 9 is published yet"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.1");
    assert_eq!(w.installed("other", "data"), "1");
}

/// Publish `min_pkg` (raw JSON) in the repo's pins file.
fn set_min_pkg(w: &World, raw: &str) {
    let key = "provisional_pins.json";
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(w.repo.join("metadata").join(key)).unwrap()).unwrap();
    doc["min_pkg"] = serde_json::from_str(raw).unwrap();
    support::republish_metadata(&w.repo, &w.key, key, &serde_json::to_vec(&doc).unwrap());
}

/// A floor above the running pkg is the stop rule's other reason: with a pkg
/// meeting it pinned, a bare upgrade installs that pkg first and hands over.
#[test]
#[ignore]
fn a_floor_above_this_pkg_upgrades_pkg_first() {
    let w = world();
    let mut v2 = libfloor("2", &w.art.lib2);
    v2.push(item(
        "pkg",
        "bin",
        "99.0.0",
        "/usr/bin/pkg",
        &w.art.stub,
        &[(Capability::soname("libfloor.so.1"), String::new())],
        &[],
    ));
    v2.push(other("2"));
    w.publish(&v2, &[("pkg", "99.0.0"), ("libfloor", "2"), ("other", "2")]);
    set_min_pkg(&w, r#""99.0.0""#);

    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(all.contains("needs pkg 99.0.0 or later"), "{all}");
    assert!(all.contains("upgrading pkg first: 1.0.0-1 -> 99.0.0-1"), "{all}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().last(), Some("pkg 2.0.0"), "the new pkg ran: {all}");
    assert_eq!(w.installed("pkg", "bin"), "99.0.0");
    assert_eq!(w.installed("other", "data"), "1", "nothing else moved under the old rules");
}

/// No published pkg meets the floor: everything stops, pkg included, and
/// check-update says the same.
#[test]
#[ignore]
fn a_floor_no_published_pkg_meets_stops_everything() {
    let w = world();
    publish_real_pkg_101(&w);
    set_min_pkg(&w, r#""99.0.0""#);

    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("No pkg 99.0.0 or later is published yet"), "{all}");
    assert!(!all.contains("upgrading pkg first"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.0");
    assert_eq!(w.installed("other", "data"), "1");

    let check = w.pkg(&["check-update"]);
    assert_eq!(check.status.code(), Some(1), "{}", text(&check));
    assert!(text(&check).contains("No pkg 99.0.0 or later is published yet"), "{}", text(&check));
    let install = w.pkg(&["--yes", "install", "libfloor"]);
    assert!(!install.status.success() && text(&install).contains("need pkg 99.0.0 or later"), "{}", text(&install));
}

/// A floor this pkg meets is no floor: a plain release, one transaction.
#[test]
#[ignore]
fn a_floor_this_pkg_meets_changes_nothing() {
    let w = world();
    publish_real_pkg_101(&w);
    set_min_pkg(&w, r#""0.0.1""#);
    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(!all.contains("needs pkg") && !all.contains("upgrading pkg first"), "{all}");
    assert_eq!(w.installed("pkg", "bin"), "1.0.1");
    assert_eq!(w.installed("other", "data"), "2");
}

/// A floor that is there but unreadable is refused, never taken as none.
#[test]
#[ignore]
fn a_malformed_floor_is_refused() {
    let w = world();
    publish_real_pkg_101(&w);
    set_min_pkg(&w, r#""1.1""#);
    let out = w.pkg(&["--yes", "upgrade"]);
    let all = text(&out);
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("is not a version x.y.z"), "{all}");
    assert_eq!(w.installed("other", "data"), "1");
}
