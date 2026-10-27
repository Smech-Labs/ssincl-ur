//! `pkg upgrade --to <FILE>`: converge onto one build's entries, by digest.
//!
//! One world serves every test: a two-repo chain (Common over Base) of local
//! canonical repos, and a system installed into a scratch rootfs through the
//! real engine, so a real apply has real files to replace. The plans are
//! driven through the `pkg` binary with `--dry-run`; the applies go through
//! `upgrade_to::run_at`, the same code the binary runs with the rootfs moved
//! off `/`, because the binary has no `--root` and would write to this
//! machine.
//!
//! Specification: `docs/design/image-testing.md`, "A host that updates in
//! place", and the `pins` section of `docs/design/images.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Output;

use pkg_cli::cli::UpgradeArgs;
use pkg_cli::cmd::Ctx;
use pkg_cli::common::offline_pins::{Entry, PinsFile, SCHEMA};
use pkg_format::{Capability, Manifest, ProvideAttrs};
use pkg_resolve::{Goal, RepoIndex, Selected};

mod support;
use support::{
    build_payload, manifest_with_one_file, pkg_bin, write_manifest_canonical,
    write_payload_canonical,
};

struct Pkg {
    manifest: Manifest,
    payload: Vec<u8>,
}

fn pkg(name: &str, version: &str, release: u32, content: &str) -> Pkg {
    pkg_with(name, version, release, content, |_| {})
}

fn pkg_with(
    name: &str,
    version: &str,
    release: u32,
    content: &str,
    deps: impl FnOnce(&mut Manifest),
) -> Pkg {
    let path = format!("/usr/share/{name}/marker");
    let mut m = manifest_with_one_file(name, version, &path, content.as_bytes());
    m.package.release = release;
    deps(&mut m);
    let (manifest, payload) = build_payload(m, &path, content.as_bytes());
    Pkg { manifest, payload }
}

/// A subpackage build at its own path, so siblings never share a file.
fn sub_with(
    name: &str,
    subpkg: &str,
    version: &str,
    content: &str,
    deps: impl FnOnce(&mut Manifest),
) -> Pkg {
    let path = format!("/usr/share/{name}/{subpkg}");
    let mut m = manifest_with_one_file(name, version, &path, content.as_bytes());
    m.package.subpkg = subpkg.into();
    deps(&mut m);
    let (manifest, payload) = build_payload(m, &path, content.as_bytes());
    Pkg { manifest, payload }
}

fn requires_data(version: &'static str) -> impl FnOnce(&mut Manifest) {
    move |m: &mut Manifest| {
        let data = format!("{}/data", m.package.name);
        m.deps
            .requires
            .insert(Capability::package(&data), format!("= {version}"));
    }
}

fn provides_soname(soname: &'static str) -> impl FnOnce(&mut Manifest) {
    move |m: &mut Manifest| {
        m.deps
            .provides
            .insert(Capability::soname(soname), ProvideAttrs::default());
    }
}

fn requires_soname(soname: &'static str) -> impl FnOnce(&mut Manifest) {
    move |m: &mut Manifest| {
        m.deps
            .requires
            .insert(Capability::soname(soname), String::new());
    }
}

/// The builds every test draws from.
///
/// - `up`: installed 1.0-1, current 2.0-1.
/// - `down`: installed 2.0-1 (current); 1.0-1 is superseded, in history only.
/// - `same`: installed from Common, which wins the name; Base carries the same
///   N-V-R built differently, which the name-level shadow hides.
/// - `fresh`: current in Base, not installed.
/// - `extra`: installed 1.0-1, current 2.0-1, never named by a file here.
/// - `libx` / `consumer`: installed, `consumer` needs `libx.so.1`, which only
///   `libx` 1.0 provides; `libx` 2.0 is current and provides `libx.so.2`.
/// - `pair`: bin and data, current 2.0-1, 1.0-1 in history; data reproduced
///   byte-identical across the bump, and each bin requires its own data `=`.
/// - `gone`: current 2.0-1; its 1.0-1 had the same bytes but was never kept.
struct World {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    common: PathBuf,
    repos_d: PathBuf,
    state: PathBuf,
    rootfs: PathBuf,
    proc_dir: PathBuf,
    files: PathBuf,
    builds: BTreeMap<&'static str, Pkg>,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let at = |p: &str| {
            let d = tmp.path().join(p);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let (base, common, repos_d) = (at("base"), at("common"), at("repos.d"));
        let (state, rootfs, proc_dir, files) = (at("state"), at("root"), at("proc"), at("files"));
        for d in [&base, &common] {
            std::fs::create_dir_all(d.join("metadata")).unwrap();
        }
        std::fs::write(
            repos_d.join("base.toml"),
            format!(
                "name = \"Base\"\npath = \"{}\"\npriority = 10\n",
                base.display()
            ),
        )
        .unwrap();
        std::fs::write(
            repos_d.join("common.toml"),
            format!(
                "name = \"Common\"\npath = \"{}\"\npriority = 20\nconsumes = [\"Base\"]\n",
                common.display()
            ),
        )
        .unwrap();

        let mut builds = BTreeMap::new();
        builds.insert("up-1", pkg("up", "1.0", 1, "up one"));
        builds.insert("up-2", pkg("up", "2.0", 1, "up two"));
        builds.insert("down-1", pkg("down", "1.0", 1, "down one"));
        builds.insert("down-2", pkg("down", "2.0", 1, "down two"));
        builds.insert("same-base", pkg("same", "1.0", 1, "same, built on Base"));
        builds.insert(
            "same-common",
            pkg("same", "1.0", 1, "same, built on Common"),
        );
        builds.insert("fresh-1", pkg("fresh", "1.0", 1, "fresh one"));
        builds.insert("extra-1", pkg("extra", "1.0", 1, "extra one"));
        builds.insert("extra-2", pkg("extra", "2.0", 1, "extra two"));
        builds.insert(
            "libx-1",
            pkg_with("libx", "1.0", 1, "libx one", provides_soname("libx.so.1")),
        );
        builds.insert(
            "libx-2",
            pkg_with("libx", "2.0", 1, "libx two", provides_soname("libx.so.2")),
        );
        builds.insert(
            "consumer-1",
            pkg_with(
                "consumer",
                "1.0",
                1,
                "consumer one",
                requires_soname("libx.so.1"),
            ),
        );
        builds.insert(
            "needy-1",
            pkg_with("needy", "1.0", 1, "needy one", |m: &mut Manifest| {
                m.deps
                    .requires
                    .insert(Capability::package("extra/bin"), ">= 2.0".into());
            }),
        );
        for (v, bin) in [("1.0", "pair bin one"), ("2.0", "pair bin two")] {
            let key = |s: &str| -> &'static str { format!("pair-{s}-{v}").leak() };
            builds.insert(key("bin"), sub_with("pair", "bin", v, bin, requires_data(v)));
            builds.insert(key("data"), sub_with("pair", "data", v, "pair data", |_| {}));
        }
        builds.insert("gone-1.0", pkg("gone", "1.0", 1, "gone"));
        builds.insert("gone-2.0", pkg("gone", "2.0", 1, "gone"));
        let w = Self {
            _tmp: tmp,
            base,
            common,
            repos_d,
            state,
            rootfs,
            proc_dir,
            files,
            builds,
        };

        for k in [
            "up-1",
            "up-2",
            "down-1",
            "down-2",
            "same-base",
            "fresh-1",
            "extra-1",
            "extra-2",
            "libx-1",
            "libx-2",
            "consumer-1",
            "needy-1",
            "pair-bin-1.0",
            "pair-data-1.0",
            "pair-bin-2.0",
            "pair-data-2.0",
            "gone-2.0",
        ] {
            w.publish(&w.base, k);
        }
        w.publish(&w.common, "same-common");
        pin(
            &w.base,
            &[
                ("up", "2.0"),
                ("down", "2.0"),
                ("same", "1.0"),
                ("fresh", "1.0"),
                ("extra", "2.0"),
                ("libx", "2.0"),
                ("consumer", "1.0"),
                ("needy", "1.0"),
                ("pair", "2.0"),
                ("gone", "2.0"),
            ],
        );
        pin(&w.common, &[("same", "1.0")]);
        w.install(&[
            "up-1",
            "down-2",
            "same-common",
            "extra-1",
            "libx-1",
            "consumer-1",
        ]);
        w
    }

    fn m(&self, key: &str) -> &Manifest {
        &self.builds[key].manifest
    }

    fn digest(&self, key: &str) -> String {
        self.m(key).payload.sha256.clone()
    }

    fn publish(&self, repo: &Path, key: &str) {
        let p = &self.builds[key];
        write_manifest_canonical(repo, &p.manifest);
        write_payload_canonical(repo, &p.manifest.payload.sha256, &p.payload);
    }

    /// Install through the engine into the scratch rootfs, so the files a
    /// later transaction replaces are really there.
    fn install(&self, keys: &[&str]) {
        let idx = RepoIndex::from_manifests(keys.iter().map(|k| self.m(k).clone()));
        let store = pkg_cli::common::store::MultiFsStore {
            stores: [&self.common, &self.base]
                .into_iter()
                .map(|d| pkg_cli::common::store::FilesystemStore { dir: d.clone() })
                .collect(),
        };
        let goals: Vec<Goal> = keys
            .iter()
            .map(|k| Goal::Converge(Selected::from_manifest(self.m(k))))
            .collect();
        let mut engine = pkg_install::Engine::open_with(
            &self.state,
            &idx,
            &store,
            self.rootfs.clone(),
            self.proc_dir.clone(),
        )
        .unwrap();
        let plan = engine.plan(&goals).unwrap();
        engine.apply(plan).unwrap();
    }

    fn entry(&self, key: &str) -> Entry {
        let m = self.m(key);
        Entry {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            version: m.package.version.clone(),
            release: m.package.release,
            sha256: m.payload.sha256.clone(),
        }
    }

    fn pins_file(&self, file: &str, entries: Vec<Entry>) -> PathBuf {
        let f = PinsFile {
            schema: SCHEMA,
            hostname: "baremetal".into(),
            generated: "2026-09-26T00:50:24Z".into(),
            arch: "x86_64".into(),
            repos: vec!["Common".into(), "Base".into()],
            trust_keys: Vec::new(),
            installed: entries,
        };
        let p = self.files.join(file);
        std::fs::write(&p, f.to_toml().unwrap()).unwrap();
        p
    }

    fn image_json(&self, file: &str, entries: &[Entry]) -> PathBuf {
        let closure: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "name": e.name, "subpkg": e.subpkg, "version": e.version,
                    "release": e.release, "digest": e.sha256,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "schema": 1, "composition": "baremetal", "type": "pins", "arch": "x86_64",
            "build_id": "01M3DK251KREQHTFX21MM8J5KM",
            "repos": [{"name": "Common", "url": "http://x/Common", "trust_key": "00"}],
            "closure": closure,
            "artifact": "baremetal.pins.toml",
        });
        let p = self.files.join(file);
        std::fs::write(&p, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        p
    }

    /// The build the main tests converge onto: an upgrade, a downgrade out of
    /// history, a same-N-V-R rebuild from the shadowed repo, and a fresh name.
    fn build_entries(&self) -> Vec<Entry> {
        ["up-2", "down-1", "same-base", "fresh-1"]
            .iter()
            .map(|k| self.entry(k))
            .collect()
    }

    fn pkg(&self, args: &[&str]) -> Output {
        std::process::Command::new(pkg_bin())
            .arg("--repos-dir")
            .arg(&self.repos_d)
            .arg("--state-root")
            .arg(&self.state)
            .arg("--config")
            .arg(support::empty_config())
            .args(args)
            .output()
            .expect("spawn pkg")
    }

    fn dry_run_json(&self, file: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "--json",
            "upgrade",
            "--to",
            file.to_str().unwrap(),
            "--dry-run",
        ];
        args.extend_from_slice(extra);
        self.pkg(&args)
    }

    fn ctx(&self) -> Ctx {
        let loaded = pkg_cli::common::repos::load_dir(&self.repos_d).unwrap();
        Ctx {
            repos_dir: self.repos_d.clone(),
            pins_dir: std::path::PathBuf::new(),
            configured: pkg_cli::common::repos::order(loaded).unwrap(),
            ..support::ctx(self.state.clone(), self.files.join("no-repo"), Vec::new(), Vec::new())
        }
    }

    fn apply(&self, file: &Path, force: bool) -> Result<(), pkg_cli::cmd::Error> {
        let args = UpgradeArgs {
            names: Vec::new(),
            to: Some(file.to_path_buf()),
            dry_run: false,
            provisional: false,
            force,
            keep_staged: false,
            trust: Default::default(),
        };
        pkg_cli::cmd::upgrade_to::run_at(&self.ctx(), &args, file, &self.rootfs, &self.proc_dir)
    }

    /// `(name/subpkg) -> (version-release, digest)` as pkg-state holds it.
    fn installed(&self) -> BTreeMap<String, (String, String)> {
        let state = pkg_state::open_readonly(&self.state).unwrap();
        state
            .list()
            .map(|(_, m)| {
                (
                    format!("{}/{}", m.package.name, m.package.subpkg),
                    (
                        format!("{}-{}", m.package.version, m.package.release),
                        m.payload.sha256.clone(),
                    ),
                )
            })
            .collect()
    }

    fn marker(&self, name: &str) -> String {
        std::fs::read_to_string(self.rootfs.join(format!("usr/share/{name}/marker"))).unwrap()
    }

    /// Every file under the state root, with its bytes: what "wrote nothing"
    /// is checked against.
    fn state_snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![self.state.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.insert(p.clone(), std::fs::read(&p).unwrap());
                }
            }
        }
        out
    }
}

fn pin(repo: &Path, pins: &[(&str, &str)]) {
    let entries: Vec<String> = pins
        .iter()
        .map(|(n, v)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":1}}"))
        .collect();
    std::fs::write(
        repo.join("metadata").join("provisional_pins.json"),
        format!("{{\"pins\":{{{}}}}}", entries.join(",")),
    )
    .unwrap();
}

fn ok_json(out: &Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "expected success\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("one JSON plan document")
}

fn failed(out: &Output) -> String {
    assert!(
        !out.status.success(),
        "expected failure\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `(name/subpkg, from N-V-R, to N-V-R, to digest)` for every upgrade row.
fn upgrades(plan: &serde_json::Value) -> Vec<(String, String, String, String)> {
    plan["upgrade"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            let nvr = |s: &serde_json::Value| {
                format!("{}-{}", s["version"].as_str().unwrap(), s["release"])
            };
            (
                format!(
                    "{}/{}",
                    u["to"]["name"].as_str().unwrap(),
                    u["to"]["subpkg"].as_str().unwrap()
                ),
                nvr(&u["from"]),
                nvr(&u["to"]),
                u["to"]["digest"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn names_in(list: &serde_json::Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|s| {
            format!(
                "{}/{}",
                s["name"].as_str().unwrap(),
                s["subpkg"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn the_plan_moves_each_entry_to_its_digest_in_every_direction() {
    let w = World::new();
    let file = w.pins_file("baremetal.pins.toml", w.build_entries());
    let plan = ok_json(&w.dry_run_json(&file, &[]));

    let ups = upgrades(&plan);
    assert!(
        ups.contains(&(
            "up/bin".into(),
            "1.0-1".into(),
            "2.0-1".into(),
            w.digest("up-2")
        )),
        "upgrade to the pinned build: {ups:?}"
    );
    assert!(
        ups.contains(&(
            "down/bin".into(),
            "2.0-1".into(),
            "1.0-1".into(),
            w.digest("down-1")
        )),
        "downgrade to the pinned build: {ups:?}"
    );
    assert!(
        ups.contains(&(
            "same/bin".into(),
            "1.0-1".into(),
            "1.0-1".into(),
            w.digest("same-base")
        )),
        "same N-V-R, the shadowed repo's digest: {ups:?}"
    );
    assert_eq!(
        names_in(&plan["install"]),
        ["fresh/bin"],
        "the pinned name the host lacks"
    );
    assert_eq!(ups.len(), 3, "nothing else moves: {ups:?}");
    assert!(plan["remove"].as_array().unwrap().is_empty());

    // Added fields; the plan document's own fields are unchanged.
    assert_eq!(plan["kind"], "plan");
    assert_eq!(plan["target"]["format"], "pins");
    assert_eq!(plan["target"]["entries"], 4);
    assert_eq!(
        names_in(&plan["from_history"]),
        ["down/bin"],
        "only the superseded entry"
    );
    assert_eq!(
        plan["untouched"], 3,
        "extra, libx and consumer are not named"
    );
}

#[test]
fn packages_the_file_does_not_name_are_left_alone() {
    let w = World::new();
    // A plain upgrade would move `extra` to 2.0; the build does not name it.
    // Forced, because the current pins also move libx off the soname the
    // installed consumer links, which a plain upgrade refuses.
    let plain = ok_json(&w.pkg(&["--json", "upgrade", "--dry-run", "--force"]));
    assert!(
        upgrades(&plain).iter().any(|u| u.0 == "extra/bin"),
        "control: {plain}"
    );

    let file = w.pins_file("baremetal.pins.toml", w.build_entries());
    let plan = ok_json(&w.dry_run_json(&file, &[]));
    let touched: Vec<String> = upgrades(&plan).into_iter().map(|u| u.0).collect();
    for extra in ["extra/bin", "libx/bin", "consumer/bin"] {
        assert!(
            !touched.contains(&extra.to_string()),
            "{extra} moved: {touched:?}"
        );
    }
}

#[test]
fn an_image_json_plans_what_the_pins_file_plans() {
    let w = World::new();
    let pins = ok_json(&w.dry_run_json(&w.pins_file("b.pins.toml", w.build_entries()), &[]));
    let image = ok_json(&w.dry_run_json(&w.image_json("image.json", &w.build_entries()), &[]));
    assert_eq!(upgrades(&pins), upgrades(&image));
    assert_eq!(pins["install"], image["install"]);
    assert_eq!(image["target"]["format"], "image");
    assert_eq!(image["target"]["build_id"], "01M3DK251KREQHTFX21MM8J5KM");
    assert_eq!(image["target"]["composition"], "baremetal");
}

#[test]
fn a_digest_no_repo_serves_is_refused_by_name() {
    let w = World::new();
    let mut entries = w.build_entries();
    entries[0].sha256 = "ee".repeat(32);
    let mut ghost = w.entry("fresh-1");
    ghost.name = "ghost".into();
    entries.push(ghost);
    let before = w.state_snapshot();
    let msg = failed(&w.dry_run_json(&w.pins_file("bad.pins.toml", entries), &[]));
    assert!(msg.contains("no configured repo serves"), "{msg}");
    assert!(
        msg.contains(&format!("up/bin 2.0-1 {}", "ee".repeat(32))),
        "{msg}"
    );
    assert!(
        msg.contains("ghost/bin"),
        "every unserved entry is named: {msg}"
    );
    assert_eq!(before, w.state_snapshot());
}

#[test]
fn an_untouched_package_the_build_would_break_is_refused_unless_forced() {
    let w = World::new();
    let file = w.pins_file("libx.pins.toml", vec![w.entry("libx-2")]);
    let msg = failed(&w.dry_run_json(&file, &[]));
    assert!(
        msg.contains("consumer/bin"),
        "the broken package is named: {msg}"
    );
    assert!(msg.contains("libx.so.1"), "and what it would lose: {msg}");

    let plan = ok_json(&w.dry_run_json(&file, &["--force"]));
    let relaxed = plan["relaxed"].as_array().unwrap();
    assert!(
        relaxed
            .iter()
            .any(|r| r.as_str().unwrap().contains("consumer/bin")),
        "force reports what it overrode: {plan}"
    );
    assert!(upgrades(&plan).iter().any(|u| u.0 == "libx/bin"));
}

#[test]
fn a_dry_run_writes_nothing() {
    let w = World::new();
    let before = w.state_snapshot();
    let markers = (w.marker("up"), w.marker("down"));
    let file = w.pins_file("baremetal.pins.toml", w.build_entries());
    ok_json(&w.dry_run_json(&file, &[]));
    let human = w.pkg(&["upgrade", "--to", file.to_str().unwrap(), "--dry-run"]);
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(String::from_utf8_lossy(&human.stdout).contains("converging onto"));
    assert_eq!(before, w.state_snapshot(), "state untouched");
    assert_eq!(
        markers,
        (w.marker("up"), w.marker("down")),
        "rootfs untouched"
    );
}

#[test]
fn the_applied_system_exports_every_named_digest() {
    let w = World::new();
    let file = w.pins_file("baremetal.pins.toml", w.build_entries());
    w.apply(&file, false).expect("converge");

    let got = w.installed();
    assert_eq!(got["up/bin"], ("2.0-1".into(), w.digest("up-2")));
    assert_eq!(got["down/bin"], ("1.0-1".into(), w.digest("down-1")));
    assert_eq!(got["same/bin"], ("1.0-1".into(), w.digest("same-base")));
    assert_eq!(got["fresh/bin"], ("1.0-1".into(), w.digest("fresh-1")));
    assert_eq!(
        got["extra/bin"],
        ("1.0-1".into(), w.digest("extra-1")),
        "untouched"
    );
    assert_eq!(
        got["libx/bin"],
        ("1.0-1".into(), w.digest("libx-1")),
        "untouched"
    );
    assert_eq!(w.marker("up"), "up two");
    assert_eq!(w.marker("down"), "down one");
    assert_eq!(w.marker("same"), "same, built on Base");
    assert_eq!(w.marker("fresh"), "fresh one");
    assert_eq!(w.marker("extra"), "extra one");

    // The acceptance check a host runs afterwards: its own export carries,
    // for every entry the file names, the same sha256.
    let out_dir = w.files.join("export");
    std::fs::create_dir_all(&out_dir).unwrap();
    let out = w.pkg(&[
        "offline",
        "export-pins",
        "--hostname",
        "host",
        "--output",
        out_dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exported = PinsFile::read(&out_dir.join("host.pins.toml")).unwrap();
    let by_id = exported.by_id();
    for e in w.build_entries() {
        let have = by_id
            .get(&(e.name.as_str(), e.subpkg.as_str()))
            .unwrap_or_else(|| panic!("{}/{} missing from the export", e.name, e.subpkg));
        assert_eq!(have.sha256, e.sha256, "{}/{}", e.name, e.subpkg);
    }

    // The fresh entry is a root now, so autoremove leaves it alone.
    let roots = pkg_state::open_readonly(&w.state).unwrap().roots().clone();
    assert!(roots.packages().any(|p| p == "fresh/bin"), "{roots:?}");

    // And converging again is nothing to do.
    let again = ok_json(&w.dry_run_json(&file, &[]));
    assert!(
        upgrades(&again).is_empty() && again["install"].as_array().unwrap().is_empty(),
        "{again}"
    );
}

#[test]
fn a_reproduced_sibling_keeps_its_pinned_label_when_history_serves_it() {
    let w = World::new();
    assert_eq!(w.digest("pair-data-1.0"), w.digest("pair-data-2.0"));
    assert_ne!(w.digest("pair-bin-1.0"), w.digest("pair-bin-2.0"));
    let file = w.pins_file(
        "pair.pins.toml",
        vec![w.entry("pair-bin-1.0"), w.entry("pair-data-1.0")],
    );
    let plan = ok_json(&w.dry_run_json(&file, &[]));
    assert_eq!(
        names_in(&plan["from_history"]),
        ["pair/bin", "pair/data"],
        "the exact label out of history, not the current relabel: {plan}"
    );

    w.apply(&file, false).expect("converge");
    let got = w.installed();
    assert_eq!(got["pair/bin"], ("1.0-1".into(), w.digest("pair-bin-1.0")));
    assert_eq!(
        got["pair/data"],
        ("1.0-1".into(), w.digest("pair-data-1.0")),
        "labelled as the file names it, so bin's `= 1.0` holds"
    );
}

#[test]
fn a_label_no_repo_keeps_converges_on_the_current_build_with_its_digest() {
    let w = World::new();
    let file = w.pins_file("gone.pins.toml", vec![w.entry("gone-1.0")]);
    let plan = ok_json(&w.dry_run_json(&file, &[]));
    assert!(
        plan["from_history"].as_array().unwrap().is_empty(),
        "{plan}"
    );
    assert_eq!(names_in(&plan["install"]), ["gone/bin"]);

    w.apply(&file, false).expect("converge");
    assert_eq!(
        w.installed()["gone/bin"],
        ("2.0-1".into(), w.digest("gone-1.0")),
        "same bytes, the label a repo still serves"
    );
}

#[test]
fn a_forced_apply_over_a_broken_untouched_package_still_converges_the_file() {
    let w = World::new();
    let file = w.pins_file("libx.pins.toml", vec![w.entry("libx-2")]);
    assert!(w.apply(&file, false).is_err(), "refused without --force");
    assert_eq!(
        w.installed()["libx/bin"].1,
        w.digest("libx-1"),
        "refusal applied nothing"
    );
    w.apply(&file, true).expect("forced");
    assert_eq!(w.installed()["libx/bin"].1, w.digest("libx-2"));
    assert_eq!(
        w.installed()["consumer/bin"].1,
        w.digest("consumer-1"),
        "still untouched"
    );
}

#[test]
fn to_excludes_names_and_provisional() {
    let w = World::new();
    let file = w.pins_file("b.pins.toml", w.build_entries());
    let f = file.to_str().unwrap();
    let msg = failed(&w.pkg(&["upgrade", "--to", f, "up", "--dry-run"]));
    assert!(msg.contains("cannot be used with"), "{msg}");
    let msg = failed(&w.pkg(&["upgrade", "--to", f, "--provisional", "--dry-run"]));
    assert!(msg.contains("cannot be used with"), "{msg}");
}

#[test]
fn a_file_that_is_neither_format_is_refused() {
    let w = World::new();
    let p = w.files.join("other.json");
    std::fs::write(&p, "{\"schema\": 1, \"kind\": \"not a build\"}").unwrap();
    let msg = failed(&w.dry_run_json(&p, &[]));
    assert!(msg.contains("closure"), "{msg}");
    let p = w.files.join("garbage.toml");
    std::fs::write(&p, "this is not toml at all [").unwrap();
    let msg = failed(&w.dry_run_json(&p, &[]));
    assert!(msg.contains("pins file"), "{msg}");
}

#[test]
fn a_plan_that_would_move_a_package_the_file_does_not_name_is_refused() {
    let w = World::new();
    // `needy` requires extra >= 2.0, and extra is installed at 1.0. Resolving
    // that would upgrade extra, which the build never named.
    let file = w.pins_file("needy.pins.toml", vec![w.entry("needy-1")]);
    for force in [&[][..], &["--force"][..]] {
        let msg = failed(&w.dry_run_json(&file, force));
        assert!(msg.contains("extra/bin 1.0-1 -> 2.0-1"), "{msg}");
        assert!(msg.contains("does not name"), "{msg}");
    }
}
