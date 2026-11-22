//! `dispatch init` -- first-run provisioning.
//!
//! Signing seeds and the auth verification key are per-machine secrets, so
//! they cannot ship in a package; dispatcher-init.service mints them on
//! first start. These pin the three properties that matter: the modes are
//! tight, a re-run never rotates a live key, and nothing secret reaches a
//! TOML. See docs/design/deployment-layout.md.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_smech-dispatch");

fn init(root: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(["init", "--root"])
        .arg(root)
        .output()
        .expect("spawn dispatch init")
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_mints_keys_and_seeds_a_topology() {
    let tmp = tempfile::tempdir().unwrap();
    let out = init(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let keys = tmp.path().join("var/lib/dispatcher/keys");
    assert_eq!(mode(&keys), 0o700, "the keys dir must not be group-readable");
    for secret in ["auth.seed", "images.seed"] {
        let p = keys.join(secret);
        assert!(p.is_file(), "{secret} not minted");
        assert_eq!(mode(&p), 0o600, "{secret} must be owner-only");
        let hex = std::fs::read_to_string(&p).unwrap();
        assert_eq!(hex.len(), 64, "{secret} is not a 32-byte hex seed");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{secret} is not hex");
    }
    // The public half is not a secret, but it lives in the gated dir so one
    // `rm -rf keys/` retires the pair together.
    assert_eq!(std::fs::read_to_string(keys.join("auth.pub.hex")).unwrap().len(), 64);
    assert!(tmp.path().join("var/lib/dispatcher/topology.toml").is_file());
}

#[test]
fn a_re_run_never_rotates_a_live_key() {
    // Rotation must be a deliberate `rm` plus a re-run -- an accidental
    // second start that re-minted would orphan every artifact signed so far.
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    let seed = tmp.path().join("var/lib/dispatcher/keys/auth.seed");
    let before = std::fs::read_to_string(&seed).unwrap();

    assert!(init(tmp.path()).status.success());
    assert_eq!(std::fs::read_to_string(&seed).unwrap(), before);
}

#[test]
fn init_writes_no_secret_into_any_toml() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    let seed = std::fs::read_to_string(
        tmp.path().join("var/lib/dispatcher/keys/Dev.seed"),
    )
    .unwrap();

    let topology =
        std::fs::read_to_string(tmp.path().join("var/lib/dispatcher/topology.toml")).unwrap();
    assert!(!topology.contains(&seed), "topology.toml carries the seed");
    assert!(!topology.contains("seed_hex"), "topology.toml = {topology}");
}

#[test]
fn init_does_not_touch_etc() {
    // /etc is operator-owned and read-only to the dispatch user; the factory
    // copy is tmpfiles' job, not init's.
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    assert!(!tmp.path().join("etc").exists(), "init must not create /etc");
}

/// A host installed from a two-repo stream: the `pkg` client's drop-ins and
/// the roots they pin, as an image lays them down.
fn sandcastle_host(root: &Path) {
    let pkg = root.join("etc/pkg");
    std::fs::create_dir_all(pkg.join("repos.d")).unwrap();
    std::fs::write(
        pkg.join("repos.d/sandcastle-base.toml"),
        "name = \"Sandcastle-Base\"\nurl = \"https://download.example/repo/Sandcastle/Base\"\n\
         tuf_root = \"/etc/pkg/sandcastle-base.root.json\"\npriority = 10\nenabled = true\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("repos.d/sandcastle-common.toml"),
        "name = \"Sandcastle-Common\"\nurl = \"https://download.example/repo/Sandcastle/Common\"\n\
         tuf_root = \"/etc/pkg/sandcastle-common.root.json\"\npriority = 20\nenabled = true\n\
         consumes = [\"Sandcastle-Base\"]\n",
    )
    .unwrap();
    std::fs::write(pkg.join("sandcastle-base.root.json"), "{\"base\":1}").unwrap();
    std::fs::write(pkg.join("sandcastle-common.root.json"), "{\"common\":1}").unwrap();
}

fn topology(root: &Path) -> dispatcher::Topology {
    let text = std::fs::read_to_string(root.join("var/lib/dispatcher/topology.toml")).unwrap();
    toml::from_str(&text).unwrap()
}

#[test]
fn init_federates_the_hosts_own_repos_on_demand() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    let out = init(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let t = topology(tmp.path());
    t.validate().unwrap();
    let names: Vec<&str> = t.stage_repos.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Dev", "Sandcastle-Base", "Sandcastle-Common"]);
    let dev = &t.stage_repos[0];
    assert!(dev.primary);
    assert_eq!(dev.buildroot_repo.as_deref(), Some("Sandcastle-Common"));
    let common = &t.stage_repos[2];
    assert_eq!(common.url.as_deref(), Some("https://download.example/repo/Sandcastle/Common/"));
    assert!(common.scratch_floor);
    let text = std::fs::read_to_string(tmp.path().join("var/lib/dispatcher/topology.toml")).unwrap();
    assert_eq!(text.matches("payloads = \"on-demand\"").count(), 2, "{text}");

    let state = tmp.path().join("var/lib/dispatcher");
    assert_eq!(
        std::fs::read_to_string(state.join("trust/Sandcastle-Common.root.json")).unwrap(),
        "{\"common\":1}"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("trust/Sandcastle-Base.root.json")).unwrap(),
        "{\"base\":1}"
    );
    assert!(state.join("repos/Dev/metadata").is_dir() && state.join("repos/Dev/pkgs").is_dir());
    assert!(state.join("recipes/dev/recipes").is_dir());
    let registry = std::fs::read_to_string(state.join("recipes/dev/registry.toml")).unwrap();
    assert!(registry.starts_with("[registry]\nname = \"dev\""), "{registry}");
    let loaded = autobuilder_deps::load(&state.join("recipes/dev")).unwrap();
    assert!(loaded.recipes.is_empty());
    autobuilder_deps::load_sets(&loaded).unwrap();
    for secret in ["Dev.seed", "designer.token"] {
        assert_eq!(mode(&state.join("keys").join(secret)), 0o600, "{secret}");
    }
}

#[test]
fn a_topology_with_content_is_never_rewritten() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    let path = tmp.path().join("var/lib/dispatcher/topology.toml");
    let edited = format!("# operator was here\n{}", std::fs::read_to_string(&path).unwrap());
    std::fs::write(&path, &edited).unwrap();
    let token = tmp.path().join("var/lib/dispatcher/keys/designer.token");
    let before = std::fs::read_to_string(&token).unwrap();

    assert!(init(tmp.path()).status.success());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert_eq!(std::fs::read_to_string(&token).unwrap(), before);
}

#[test]
fn an_empty_topology_from_an_earlier_init_is_filled_in() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(init(tmp.path()).status.success());
    assert!(topology(tmp.path()).stage_repos.is_empty());

    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    assert_eq!(topology(tmp.path()).stage_repos.len(), 3);
}

#[test]
fn a_node_seeded_without_a_registry_manifest_gets_one_and_keeps_its_own() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    let manifest = tmp.path().join("var/lib/dispatcher/recipes/dev/registry.toml");
    std::fs::remove_file(&manifest).unwrap();
    assert!(init(tmp.path()).status.success());
    assert!(manifest.is_file(), "a re-run must heal a node seeded before this step");

    std::fs::write(&manifest, "[registry]\nname = \"mine\"\n").unwrap();
    assert!(init(tmp.path()).status.success());
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), "[registry]\nname = \"mine\"\n");
}

#[test]
fn a_repo_with_no_pinned_root_is_named_not_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    std::fs::remove_file(tmp.path().join("etc/pkg/sandcastle-base.root.json")).unwrap();
    let out = init(tmp.path());
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Sandcastle-Base has no pinned root"), "{stdout}");
    assert!(!tmp.path().join("var/lib/dispatcher/trust/Sandcastle-Base.root.json").exists());
}

#[test]
fn the_seeded_node_passes_the_daemons_own_config_load() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    let etc = tmp.path().join("etc/dispatcher");
    std::fs::create_dir_all(&etc).unwrap();
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    std::fs::copy(factory, etc.join("dispatch.toml")).unwrap();

    let out = init(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("config ok"));
}

#[test]
fn the_factory_config_ships_softgap_seccomp() {
    // A fresh +build-sys host must not SIGSYS on a benign allowlist gap
    // that the dev farm silently rode through on a hand-set softgap.
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    let doc: toml::Table = std::fs::read_to_string(factory).unwrap().parse().unwrap();
    assert_eq!(doc["seccomp_deny_action"].as_str(), Some("softgap"));
}

#[test]
fn the_factory_config_names_every_operator_settable_key() {
    // The file is the only operator-facing reference for these knobs: there
    // is no dispatch.toml(5). A whole subsystem's table has gone missing
    // from it twice now, which an operator only discovers by reading source.
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    let text = std::fs::read_to_string(factory).unwrap();
    let defaults: dispatcher::Config = toml::from_str("").unwrap();
    let toml::Value::Table(top) = toml::Value::try_from(&defaults).unwrap() else {
        panic!("a config serializes as a table");
    };

    // Superseded by the topology's per-repo scratch_floor flag, which the
    // layout API moves live; documenting the scalar would invite a hand-edit
    // that a rollover then silently overrides.
    let superseded = ["scratch_buildroot_repo"];

    let mut missing: Vec<String> = Vec::new();
    for (key, value) in &top {
        if superseded.contains(&key.as_str()) {
            continue;
        }
        match value {
            toml::Value::Table(section) => {
                if !text.contains(&format!("[{key}]")) {
                    missing.push(format!("[{key}]"));
                }
                for k in section.keys() {
                    if !mentions(&text, k) {
                        missing.push(format!("{key}.{k}"));
                    }
                }
            }
            _ => {
                if !mentions(&text, key) {
                    missing.push(key.clone());
                }
            }
        }
    }
    assert!(missing.is_empty(), "not in contrib/factory/dispatch.toml: {missing:?}");
}

#[test]
fn a_commented_factory_key_shows_the_real_default() {
    // The file promises each commented key is shown at its built-in default.
    // A default that moves in code while the file keeps advertising the old
    // number is worse than no documentation: an operator pins the stale value
    // believing they changed nothing.
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    let text = std::fs::read_to_string(factory).unwrap();
    let defaults: dispatcher::Config = toml::from_str("").unwrap();
    let toml::Value::Table(top) = toml::Value::try_from(&defaults).unwrap() else {
        panic!("a config serializes as a table");
    };

    // Shown as an example, not as a default: max_parallel_builds defaults to
    // half the machine's parallelism, and license_reference_dir to unset.
    let examples = ["max_parallel_builds", "license_reference_dir"];

    let mut section: Option<&str> = None;
    // [web] is dispatch-web's; the daemon has no default to compare with.
    let mut foreign = false;
    let mut wrong: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = top.get(name).map(|_| name);
            foreign = name == "web";
            continue;
        }
        if foreign {
            continue;
        }
        let Some(assignment) = line.strip_prefix("# ") else { continue };
        let Ok(toml::Value::Table(parsed)) = assignment.parse::<toml::Value>() else { continue };
        let Some((key, shown)) = parsed.into_iter().next() else { continue };
        if examples.contains(&key.as_str()) {
            continue;
        }
        let want = match section {
            Some(s) => top[s].get(&key),
            None => top.get(&key),
        };
        if want != Some(&shown) {
            wrong.push(format!("{key}: file says {shown}, code says {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "contrib/factory/dispatch.toml is stale: {wrong:?}");
}

/// Set, or shown commented at its default. Either documents the key.
fn mentions(text: &str, key: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start().trim_start_matches("# ");
        l.starts_with(&format!("{key} ="))
    })
}

fn subids(root: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(["subids", "--root"])
        .arg(root)
        .output()
        .expect("spawn dispatch subids")
}

#[test]
fn subids_grants_the_service_account_a_range_above_every_other() {
    // Without a range pkg-build's install phase refuses to run, and a
    // package cannot ship one: this is the only thing that grants it.
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("subuid"), "sofar:100000:65536\nbuilder:300000:1000").unwrap();

    let out = subids(tmp.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(etc.join("subuid")).unwrap(),
        "sofar:100000:65536\nbuilder:300000:1000\ndispatch:301000:65536\n",
        "a range past every granted one, on its own line"
    );
    assert_eq!(
        std::fs::read_to_string(etc.join("subgid")).unwrap(),
        "dispatch:100000:65536\n",
        "an absent file is created"
    );
    assert_eq!(mode(&etc.join("subgid")), 0o644);
}

#[test]
fn subids_never_moves_a_range_already_granted() {
    // Moving a range would orphan the ownership of everything a previous
    // build left in the account's namespace.
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    for f in ["subuid", "subgid"] {
        std::fs::write(etc.join(f), "other:100000:65536\ndispatch:500000:65536\n").unwrap();
    }
    for _ in 0..2 {
        assert!(subids(tmp.path()).status.success());
    }
    for f in ["subuid", "subgid"] {
        assert_eq!(
            std::fs::read_to_string(etc.join(f)).unwrap(),
            "other:100000:65536\ndispatch:500000:65536\n"
        );
    }
}

#[test]
fn a_nonsense_count_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(BIN)
        .args(["subids", "--count", "0", "--root"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!tmp.path().join("etc").exists());
}

#[test]
fn the_dev_registry_is_a_git_repository_with_its_manifest_committed() {
    if std::process::Command::new("git").arg("--version").output().is_err() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    let dev = tmp.path().join("var/lib/dispatcher/recipes/dev");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git").arg("-C").arg(&dev).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(git(&["ls-files"]), "registry.toml\n");
    assert_eq!(git(&["status", "--porcelain"]), "");

    let head = git(&["rev-parse", "HEAD"]);
    assert!(init(tmp.path()).status.success());
    assert_eq!(git(&["rev-parse", "HEAD"]), head, "a re-run must not commit again");
}

#[test]
fn check_config_is_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    let etc = tmp.path().join("etc/dispatcher");
    std::fs::create_dir_all(&etc).unwrap();
    let factory = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/factory/dispatch.toml");
    std::fs::copy(factory, etc.join("dispatch.toml")).unwrap();
    assert!(init(tmp.path()).status.success());

    let state = tmp.path().join("var/lib/dispatcher");
    let out = Command::new(BIN)
        .args(["check-config", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch check-config");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("ok: "));
    assert!(!state.join("orchestrator.db").exists(), "check-config opened the state store");
    assert!(!state.join("search.sqlite").exists(), "check-config opened the search index");

    std::fs::write(state.join("topology.toml"), "registries = 7\n").unwrap();
    let out = Command::new(BIN)
        .args(["check-config", "--root"])
        .arg(tmp.path())
        .output()
        .expect("spawn dispatch check-config");
    assert!(!out.status.success(), "a broken topology must fail check-config");
}

#[test]
fn init_derives_the_native_repo_public_key() {
    let tmp = tempfile::tempdir().unwrap();
    sandcastle_host(tmp.path());
    assert!(init(tmp.path()).status.success());
    let keys = tmp.path().join("var/lib/dispatcher/keys");
    let seed = std::fs::read_to_string(keys.join("Dev.seed")).unwrap();
    let want = pkg_sign::encode_pubkey(
        &pkg_sign::PrivateKey::from_seed_hex(seed.trim()).unwrap().public_key(),
    );
    assert_eq!(std::fs::read_to_string(keys.join("Dev.pub.hex")).unwrap(), want);
    for federated in ["Sandcastle-Base", "Sandcastle-Common"] {
        assert!(!keys.join(format!("{federated}.pub.hex")).exists(), "{federated} has no seed here");
    }

    std::fs::remove_file(keys.join("Dev.pub.hex")).unwrap();
    assert!(init(tmp.path()).status.success());
    assert_eq!(
        std::fs::read_to_string(keys.join("Dev.pub.hex")).unwrap(),
        want,
        "a re-run must restore the public half on a node seeded before it existed"
    );
}
