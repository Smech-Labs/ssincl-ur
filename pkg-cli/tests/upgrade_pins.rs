//! Pin-based `pkg upgrade`: convergence onto the repo's named current pointer,
//! never a synthesized `>version` inequality. Drives the real `pkg` binary
//! against a local canonical repo carrying a `metadata/provisional_pins.json`
//! (and, for the tiering test, a `metadata/pins.json`) pointer.

use std::process::Output;

use pkg_format::{Capability, Manifest, ProvideAttrs};

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn run(args: &[&str]) -> Output {
    std::process::Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(args)
        .output()
        .expect("spawn pkg")
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "expected success\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn at_release(name: &str, version: &str, release: u32) -> Manifest {
    let mut m = fixture_manifest(name, version);
    m.package.release = release;
    // A release bump that changed something ships different bytes. Reusing the
    // version's digest would model a rebuild that reproduced byte-identically,
    // which is correctly no work at all.
    m.payload.sha256 = support::placeholder_digest(name, &format!("{version}-{release}"));
    m
}

/// A canonical local repo scaffold with a `metadata/` dir for pin files.
struct Repo {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    state_root: std::path::PathBuf,
}

impl Repo {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let state_root = tmp.path().join("state");
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::create_dir_all(&state_root).unwrap();
        Self { _tmp: tmp, root, state_root }
    }

    fn publish(&self, m: &Manifest) {
        write_manifest_canonical(&self.root, m);
    }

    fn install(&self, m: &Manifest) {
        let mut state = pkg_state::open(&self.state_root).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m.clone()).unwrap();
        tx.commit().unwrap();
    }

    fn write_pin_file(&self, name: &str, pins: &[(&str, &str, u32)]) {
        let entries: Vec<String> = pins
            .iter()
            .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
            .collect();
        let json = format!("{{\"pins\":{{{}}}}}", entries.join(","));
        std::fs::write(self.root.join("metadata").join(name), json).unwrap();
    }

    fn provisional(&self, pins: &[(&str, &str, u32)]) {
        self.write_pin_file("provisional_pins.json", pins);
    }

    fn blessed(&self, pins: &[(&str, &str, u32)]) {
        self.write_pin_file("pins.json", pins);
    }

    fn upgrade(&self, extra: &[&str]) -> Output {
        self.upgrade_collapsed(&["--collapse=none"], extra)
    }

    /// The same dry run with an explicit collapse level. Every test here but
    /// one asks which subpackage the plan names, so `upgrade` above pins the
    /// flat list; the collapsed default gets its own test.
    fn upgrade_collapsed(&self, collapse: &[&str], extra: &[&str]) -> Output {
        let mut args = vec![
            "--repo".to_string(),
            self.root.to_str().unwrap().to_string(),
            "--state-root".to_string(),
            self.state_root.to_str().unwrap().to_string(),
        ];
        args.extend(collapse.iter().map(|s| s.to_string()));
        args.extend([
            "upgrade".to_string(),
            "--dry-run".to_string(),
        ]);
        args.extend(extra.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&refs)
    }
}

fn record_roots(state_root: &std::path::Path, packages: &[&str], sets: &[&str]) {
    let mut state = pkg_state::open(state_root).unwrap();
    state
        .update_roots(|roots| {
            for p in packages {
                roots.add_package(*p);
            }
            for s in sets {
                roots.add_set(*s);
            }
        })
        .unwrap();
}

fn write_sets(repo: &std::path::Path, sets: &[(&str, &[&str])]) {
    let entries: Vec<String> = sets
        .iter()
        .map(|(name, members)| {
            let m: Vec<String> = members.iter().map(|x| format!("\"{x}\"")).collect();
            format!("\"{name}\":{{\"members\":[{}]}}", m.join(","))
        })
        .collect();
    std::fs::write(
        repo.join("metadata").join("sets.json"),
        format!("{{\"schema\":1,\"sets\":{{{}}}}}", entries.join(",")),
    )
    .unwrap();
}

/// `openssl` at 3.5.7-4 carrying `subpkg`: a distinct artifact per subpkg,
/// and no files, so sibling subpkgs do not collide on a path.
fn openssl(subpkg: &str) -> Manifest {
    let mut m = at_release("openssl", "3.5.7", 4);
    m.package.subpkg = subpkg.into();
    m.payload.sha256 = support::placeholder_digest(&format!("openssl-{subpkg}"), "3.5.7-4");
    m.files.clear();
    m
}

/// A member the producer added to a set root is installed by a bare upgrade,
/// at its pin. A scoped upgrade never installs a fresh name.
#[test]
fn bare_upgrade_installs_a_member_added_to_a_set_root() {
    let repo = Repo::new();
    let grep = at_release("grep", "3.12", 11);
    let htop = at_release("htop", "3.4.1", 2);
    repo.publish(&grep);
    repo.publish(&htop);
    repo.install(&grep);
    repo.provisional(&[("grep", "3.12", 11), ("htop", "3.4.1", 2)]);
    write_sets(&repo.root, &[("console", &["grep", "htop"])]);
    record_roots(&repo.state_root, &[], &["console"]);
    let config = support::empty_config().to_str().unwrap();

    let stdout = ok(&repo.upgrade(&["--config", config]));
    assert!(stdout.contains("+ htop/bin 3.4.1-2"), "the new member is installed: {stdout}");
    assert!(!stdout.contains("grep"), "grep is already at its pin: {stdout}");

    let stdout = ok(&repo.upgrade(&["--config", config, "grep"]));
    assert!(!stdout.contains("htop"), "a scoped upgrade installs nothing fresh: {stdout}");
}

/// A bare package root takes a runtime subpkg its package gained, and what
/// `[install] include_subpkgs` selects once the config selects it, but never
/// `dev` that nothing asked for, and never the `perl` openssl really ships --
/// an interpreter class is opted into by name (see subpkg.rs NON_RUNTIME).
#[test]
fn bare_upgrade_adds_what_a_package_root_gained_and_the_config_selects() {
    let repo = Repo::new();
    for s in ["bin", "lib", "perl", "dev", "man"] {
        repo.publish(&openssl(s));
    }
    repo.install(&openssl("bin"));
    repo.provisional(&[("openssl", "3.5.7", 4)]);
    record_roots(&repo.state_root, &["openssl"], &[]);

    let stdout = ok(&repo.upgrade(&["--config", support::empty_config().to_str().unwrap()]));
    assert!(stdout.contains("+ openssl/lib 3.5.7-4"), "gained runtime subpkg: {stdout}");
    assert!(!stdout.contains("openssl/man"), "man is not selected yet: {stdout}");
    assert!(!stdout.contains("openssl/dev"), "dev is never implied: {stdout}");
    assert!(!stdout.contains("openssl/perl"), "an interpreter class is never implied: {stdout}");

    let config = repo.root.parent().unwrap().join("man.toml");
    std::fs::write(&config, "[install]\ninclude_subpkgs = [\"man\"]\n").unwrap();
    let stdout = ok(&repo.upgrade(&["--config", config.to_str().unwrap()]));
    assert!(stdout.contains("+ openssl/man 3.5.7-4"), "the config now selects man: {stdout}");
    assert!(!stdout.contains("openssl/dev"), "dev is never implied: {stdout}");
}

/// A set root no repo defines is reported and holds only itself: the rest of
/// the upgrade still converges.
#[test]
fn bare_upgrade_reports_an_undefined_set_root_and_proceeds() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    repo.provisional(&[("grep", "3.12", 11)]);
    record_roots(&repo.state_root, &["grep"], &["ghostset"]);

    let stdout = ok(&repo.upgrade(&["--config", support::empty_config().to_str().unwrap()]));
    assert!(
        stdout.contains("held (selection roots the chain cannot answer): +ghostset"),
        "{stdout}"
    );
    assert!(stdout.contains("upgrade:") && stdout.contains("3.12"), "grep still moves: {stdout}");
}

/// (a) Upgrade of a package already at the pinned-current N-V-R is a clean
/// no-op, not the old `no candidate satisfies '>x'` error.
#[test]
fn upgrade_at_pin_is_noop() {
    let repo = Repo::new();
    let audit = at_release("audit", "4.1.4", 17);
    repo.publish(&audit);
    repo.install(&audit);
    repo.provisional(&[("audit", "4.1.4", 17)]);

    let out = repo.upgrade(&["audit"]);
    let stdout = ok(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("upgrade:"), "nothing to upgrade: {stdout}");
    assert!(!stdout.contains("install:"), "nothing to install: {stdout}");
    assert!(!stderr.contains('>'), "no synthesized > constraint: {stderr}");
}

/// (b) Upgrade moves an installed package from an older version to the pinned
/// newer version.
#[test]
fn upgrade_moves_to_pinned_newer_version() {
    let repo = Repo::new();
    repo.publish(&at_release("grep", "3.11", 1));
    repo.publish(&at_release("grep", "3.12", 11));
    repo.install(&at_release("grep", "3.11", 1));
    // Pointer names the newer build as current.
    repo.provisional(&[("grep", "3.12", 11)]);

    let out = repo.upgrade(&["grep"]);
    let stdout = ok(&out);
    assert!(stdout.contains("upgrade:"), "an upgrade is planned: {stdout}");
    assert!(stdout.contains("3.11") && stdout.contains("3.12"), "3.11 -> 3.12: {stdout}");
}

/// A pin that names a LOWER build than what is installed converges downward:
/// the pointer, not a version-greater test, is the authority (the openssl
/// 3.5.6-over-4.0.1 incident shape).
#[test]
fn upgrade_converges_down_to_pin() {
    let repo = Repo::new();
    repo.publish(&at_release("openssl", "3.5.6", 14));
    repo.publish(&at_release("openssl", "4.0.1", 1));
    repo.install(&at_release("openssl", "4.0.1", 1));
    repo.provisional(&[("openssl", "3.5.6", 14)]);

    let out = repo.upgrade(&["openssl"]);
    let stdout = ok(&out);
    assert!(stdout.contains("upgrade:"), "converge to pin: {stdout}");
    assert!(stdout.contains("3.5.6"), "moves onto pinned 3.5.6: {stdout}");
}

/// (c) A bare upgrade over the whole installed set resolves cleanly and never
/// synthesizes an unsatisfiable `>version` constraint -- the core reported bug.
#[test]
fn bare_upgrade_full_set_no_version_synthesis() {
    let repo = Repo::new();
    for (n, v, r) in [("grep", "3.12", 11), ("sed", "4.9", 3), ("bash", "5.3", 13)] {
        let m = at_release(n, v, r);
        repo.publish(&m);
        repo.install(&m);
    }
    repo.provisional(&[("grep", "3.12", 11), ("sed", "4.9", 3), ("bash", "5.3", 13)]);

    let out = repo.upgrade(&[]);
    let stdout = ok(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("upgrade:"), "all at pin: {stdout}");
    assert!(!stderr.contains('>'), "no > synthesis anywhere: {stderr}");
}

/// (d) The reported soname-transitive shape: `audit/lib` is pulled in by a
/// consumer that requires `soname:libaudit.so.1`, and it is already at the
/// pinned-current N-V-R. Neither a bare nor a scoped upgrade fails.
#[test]
fn soname_transitive_provider_at_pin_does_not_fail() {
    let repo = Repo::new();

    let mut audit = at_release("audit", "4.1.4", 17);
    audit.package.subpkg = "lib".into();
    audit
        .deps
        .provides
        .insert(Capability::soname("libaudit.so.1"), ProvideAttrs::default());

    let mut pam = at_release("linux-pam", "1.7.2", 1);
    pam.deps
        .requires
        .insert(Capability::soname("libaudit.so.1"), String::new());

    repo.publish(&audit);
    repo.publish(&pam);
    repo.install(&audit);
    repo.install(&pam);
    repo.provisional(&[("audit", "4.1.4", 17), ("linux-pam", "1.7.2", 1)]);

    // Bare sweep.
    let bare = repo.upgrade(&[]);
    let bare_out = ok(&bare);
    assert!(!bare_out.contains("upgrade:"), "bare no-op: {bare_out}");

    // Scoped upgrade of the transitively-pulled provider.
    let scoped = repo.upgrade(&["audit/lib"]);
    let scoped_out = ok(&scoped);
    let scoped_err = String::from_utf8_lossy(&scoped.stderr);
    assert!(!scoped_out.contains("upgrade:"), "audit/lib at pin: {scoped_out}");
    assert!(
        !scoped_err.contains(">4.1.4"),
        "the exact reported failure must be gone: {scoped_err}"
    );
}

/// `--provisional` targets the staged pins even when a blessed `pins.json`
/// names an older build; the default prefers the blessed pins.
#[test]
fn provisional_flag_selects_staged_over_blessed() {
    let repo = Repo::new();
    repo.publish(&at_release("curl", "8.20.0", 1)); // blessed
    repo.publish(&at_release("curl", "8.21.0", 5)); // staged
    repo.install(&at_release("curl", "8.20.0", 1));
    repo.blessed(&[("curl", "8.20.0", 1)]);
    repo.provisional(&[("curl", "8.21.0", 5)]);

    // Default: blessed pin == installed -> no-op.
    let default_out = ok(&repo.upgrade(&["curl"]));
    assert!(!default_out.contains("upgrade:"), "blessed is a no-op: {default_out}");

    // --provisional: converge onto the staged 8.21.0.
    let prov_out = ok(&repo.upgrade(&["--provisional", "curl"]));
    assert!(prov_out.contains("upgrade:"), "provisional upgrades: {prov_out}");
    assert!(prov_out.contains("8.21.0"), "onto staged 8.21.0: {prov_out}");
}

/// Scoped upgrade of a name that is not installed is refused -- upgrade
/// converges installed packages, it does not install fresh names.
#[test]
fn scoped_upgrade_of_uninstalled_name_errors() {
    let repo = Repo::new();
    repo.publish(&at_release("wget", "1.25", 1));
    repo.provisional(&[("wget", "1.25", 1)]);

    let out = repo.upgrade(&["wget"]);
    assert!(!out.status.success(), "upgrade of uninstalled name must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not installed"), "clear message: {stderr}");
}

/// Only the pinned builds are read. A superseded N-V-R that no longer parses
/// must not fail the command, because it is not part of the answer.
///
/// This is the live ca-trust case: releases 4 and 5 in Common carry a
/// malformed `homepage`, the pin is at release 7, and the old walk-then-filter
/// shape parsed all of them and took out every command against that repo.
#[test]
fn a_malformed_superseded_build_does_not_break_the_pinned_read() {
    let repo = Repo::new();
    let current = at_release("ca-trust", "1.1.0", 7);
    repo.publish(&current);
    repo.install(&at_release("ca-trust", "1.1.0", 6));

    // A superseded build whose bytes pkg-format refuses.
    let junk = repo
        .root
        .join("pkgs/ca-trust/bin/1.1.0/5/x86_64");
    std::fs::create_dir_all(&junk).unwrap();
    std::fs::write(
        junk.join("pkg-meta"),
        b"[package]\nname = \"ca-trust\"\nhomepage = \"https:/example.invalid/oops\"\n",
    )
    .unwrap();

    repo.provisional(&[("ca-trust", "1.1.0", 7)]);

    let out = repo.upgrade(&[]);
    assert!(
        out.status.success(),
        "a malformed superseded build must not fail the pinned read\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(ok(&out).contains("1.1.0-7"), "converges onto the pin: {}", ok(&out));
}

/// A subpkg the pin dropped, whose soname moved to a split-out package.
///
/// The live shape: util-linux 2.42.2-8 no longer ships a `lib` subpkg, and
/// libblkid.so.1 now comes from a separate util-linux-lib. Removing the stale
/// util-linux/lib on its own breaks util-linux/bin, which still requires that
/// soname -- the replacement has to enter the closure in the same
/// transaction. It only does if the unchanged sibling is converged too, so
/// that its requires are walked; skipping it as "already at the pin" left
/// nothing to discover the new provider.
#[test]
fn dropped_subpkg_pulls_in_the_split_out_provider() {
    let repo = Repo::new();

    // Old layout: tool/bin + tool/lib, the latter providing the soname.
    let mut old_lib = at_release("tool", "1.0", 1);
    old_lib.package.subpkg = "lib".into();
    old_lib
        .deps
        .provides
        .insert(Capability::soname("libtool.so.1"), ProvideAttrs::default());

    // bin requires the soname and is ALREADY at the pinned release, so it is
    // the "no work needed" sibling.
    let mut bin = at_release("tool", "1.0", 2);
    bin.deps
        .requires
        .insert(Capability::soname("libtool.so.1"), String::new());

    // New layout: the soname moved to its own package.
    let mut split = at_release("tool-lib", "1.0", 1);
    split.package.subpkg = "lib".into();
    split
        .deps
        .provides
        .insert(Capability::soname("libtool.so.1"), ProvideAttrs::default());

    repo.publish(&old_lib);
    repo.publish(&bin);
    repo.publish(&split);
    repo.install(&old_lib);
    repo.install(&bin);
    // The pin drops tool/lib (release 2 carries only bin) and adds tool-lib.
    repo.provisional(&[("tool", "1.0", 2), ("tool-lib", "1.0", 1)]);

    let out = repo.upgrade(&[]);
    let stdout = ok(&out);
    assert!(
        stdout.contains("+ tool-lib/lib"),
        "the split-out provider must be pulled in: {stdout}"
    );
    assert!(
        stdout.contains("- tool/lib"),
        "the dropped subpkg must be removed: {stdout}"
    );
}

/// A pointerless repo leaves foo/bin out as ambiguous (two N-V-Rs on disk)
/// while foo/data is sole. The index is missing foo/bin, not the build, so
/// the installed foo/bin is held rather than removed.
#[test]
fn a_subpkg_the_index_left_out_as_ambiguous_is_held_not_removed() {
    let repo = Repo::new();
    let old_bin = at_release("foo", "1.0", 1);
    let new_bin = at_release("foo", "1.0", 2);
    let mut new_data = at_release("foo", "1.0", 2);
    new_data.package.subpkg = "data".into();
    repo.publish(&old_bin);
    repo.publish(&new_bin);
    repo.publish(&new_data);
    repo.install(&old_bin);

    let out = repo.upgrade(&["--json"]);
    let stdout = ok(&out);
    let docs: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    let removes: Vec<&serde_json::Value> = docs
        .iter()
        .filter_map(|d| d.get("remove"))
        .flat_map(|r| r.as_array().unwrap())
        .collect();
    assert!(removes.is_empty(), "foo/bin must not be removed: {stdout}");
    assert_eq!(docs.len(), 1, "a dry run is the plan document alone: {stdout}");
    assert_eq!(docs[0]["kind"], "plan");
    assert_eq!(docs[0]["orphaned"], serde_json::json!(["foo/bin"]), "{stdout}");
    assert_eq!(docs[0]["held_roots"], serde_json::json!([]), "{stdout}");
}

/// A package upgraded to a build that gained a NEW runtime requires must pull
/// that dependency in, even though it was not installed before.
#[test]
fn upgrade_installs_a_newly_required_dependency() {
    let repo = Repo::new();

    // Old openssh: no dependency. Installed.
    repo.install(&at_release("openssh", "10.4p1", 1));

    // New openssh gains a soname requires on a library it did not need before.
    let mut new_ssh = at_release("openssh", "10.4p1", 4);
    new_ssh
        .deps
        .requires
        .insert(Capability::soname("libfido2.so.1"), String::new());
    repo.publish(&new_ssh);

    // The provider of that soname, present in the repo, NOT installed.
    let mut fido = at_release("libfido2", "1.15", 1);
    fido.package.subpkg = "lib".into();
    fido.deps
        .provides
        .insert(Capability::soname("libfido2.so.1"), ProvideAttrs::default());
    repo.publish(&fido);

    repo.provisional(&[("openssh", "10.4p1", 4), ("libfido2", "1.15", 1)]);

    let out = ok(&repo.upgrade(&[]));
    assert!(
        out.contains("+ libfido2/lib"),
        "the newly-required dependency must be installed: {out}"
    );
}

/// Same as above but the new requires is a `package:` name/subpkg edge, and
/// the provider itself has a further requires (transitive pull-in).
#[test]
fn upgrade_installs_a_new_package_dep_and_its_transitive() {
    let repo = Repo::new();
    repo.install(&at_release("tool", "1.0", 1));

    // tool 1.0-2 now requires the package foo/lib.
    let mut new_tool = at_release("tool", "1.0", 2);
    new_tool
        .deps
        .requires
        .insert(Capability::package("foo/lib"), String::new());
    repo.publish(&new_tool);

    // foo/lib, not installed, and it in turn requires bar/lib.
    let mut foo = at_release("foo", "2.0", 1);
    foo.package.subpkg = "lib".into();
    foo.deps
        .requires
        .insert(Capability::package("bar/lib"), String::new());
    repo.publish(&foo);

    let mut bar = at_release("bar", "3.0", 1);
    bar.package.subpkg = "lib".into();
    repo.publish(&bar);

    repo.provisional(&[("tool", "1.0", 2), ("foo", "2.0", 1), ("bar", "3.0", 1)]);

    let out = ok(&repo.upgrade(&[]));
    assert!(out.contains("+ foo/lib"), "direct new dep installed: {out}");
    assert!(out.contains("+ bar/lib"), "transitive new dep installed: {out}");
}

/// The requiring package is ALREADY at the pin (no digest change), but a
/// dependency it declares was never installed. Does a bare upgrade repair it?
#[test]
fn upgrade_when_requirer_is_at_pin_but_dep_missing() {
    let repo = Repo::new();

    // Installed tool already requires foo/lib -- but foo was never installed
    // (a broken prior install, or a dep added in a build the user already runs).
    let mut tool = at_release("tool", "1.0", 1);
    tool.deps
        .requires
        .insert(Capability::package("foo/lib"), String::new());
    repo.install(&tool);
    repo.publish(&tool);

    let mut foo = at_release("foo", "2.0", 1);
    foo.package.subpkg = "lib".into();
    repo.publish(&foo);

    repo.provisional(&[("tool", "1.0", 1), ("foo", "2.0", 1)]);

    let out = ok(&repo.upgrade(&[]));
    // tool is at-pin so it is skipped; is the missing dep noticed?
    assert!(out.contains("+ foo/lib"), "missing dep of an at-pin package: {out}");
}

/// The default. A bare upgrade converges every installed subpackage, so the
/// flat plan repeats each package name once per class it was split into --
/// the noise `pkg list` has collapsed since it learned to. One row per
/// package, the classes in brackets.
#[test]
fn the_plan_collapses_runtime_subpkgs_by_default() {
    let repo = Repo::new();
    for subpkg in ["bin", "data", "lib"] {
        for release in [1, 2] {
            let mut m = at_release("tool", "1.0", release);
            m.package.subpkg = subpkg.into();
            m.payload.sha256 =
                support::placeholder_digest(&format!("tool-{subpkg}"), &format!("1.0-{release}"));
            repo.publish(&m);
            if release == 1 {
                repo.install(&m);
            }
        }
    }
    // A dev subpkg is not runtime content, so it never folds into the name.
    for release in [1, 2] {
        let mut m = at_release("tool", "1.0", release);
        m.package.subpkg = "dev".into();
        m.payload.sha256 =
            support::placeholder_digest("tool-dev", &format!("1.0-{release}"));
        repo.publish(&m);
        if release == 1 {
            repo.install(&m);
        }
    }
    repo.provisional(&[("tool", "1.0", 2)]);

    let stdout = ok(&repo.upgrade_collapsed(&[], &[]));
    assert!(
        stdout.contains("~ tool      1.0-1 -> 1.0-2  [/bin, /data, /lib]"),
        "{stdout}"
    );
    assert!(stdout.contains("~ tool/dev  1.0-1 -> 1.0-2"), "{stdout}");
    // And the flat list is still one line per subpackage.
    let flat = ok(&repo.upgrade(&[]));
    for subpkg in ["bin", "data", "lib", "dev"] {
        assert!(flat.contains(&format!("~ tool/{subpkg} 1.0-1 -> 1.0-2")), "{flat}");
    }
}

/// `sets` and `roots` explain an installed set from its selection roots.
/// A plan is not that listing, and answering as if it were would report a
/// collapse the operator did not get -- so it is refused by name.
#[test]
fn a_plan_refuses_the_installed_set_collapse_levels() {
    let repo = Repo::new();
    let m = at_release("tool", "1.0", 1);
    repo.publish(&m);
    repo.install(&m);
    repo.provisional(&[("tool", "1.0", 1)]);

    for level in ["sets", "roots"] {
        let out = repo.upgrade_collapsed(&[&format!("--collapse={level}")], &[]);
        assert!(!out.status.success(), "--collapse={level} must be refused");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(&format!("--collapse={level}")), "{err}");
        assert!(err.contains("pkg list"), "{err}");
    }
}
