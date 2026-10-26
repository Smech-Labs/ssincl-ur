//! Provisioning against a fake whose reload-trust re-reads the key directory, as the daemon does.

use dispatch_tui::client::{LayoutApi, Snapshot};
use dispatch_tui::error::Error;
use dispatch_tui::ops::key::{self, Need};
use std::cell::Cell;
use std::path::{Path, PathBuf};

struct Fake {
    json: String,
    /// Off models a silently half-provisioned repo: the reload misses a new seed.
    honest_reload: bool,
    reloads: Cell<u32>,
}

impl Fake {
    fn new(json: impl Into<String>) -> Fake {
        Fake {
            json: json.into(),
            honest_reload: true,
            reloads: Cell::new(0),
        }
    }

    fn deaf(mut self) -> Fake {
        self.honest_reload = false;
        self
    }

    fn parse(&self) -> Snapshot {
        serde_json::from_str(&self.json).expect("fixture parses")
    }
}

impl LayoutApi for Fake {
    fn snapshot(&self) -> Result<Snapshot, Error> {
        Ok(self.parse())
    }

    fn reload_trust(&self) -> Result<Snapshot, Error> {
        self.reloads.set(self.reloads.get() + 1);
        let mut snap = self.parse();
        if self.honest_reload {
            for r in &mut snap.repos {
                if r.url.is_none() {
                    if let Some(p) = &r.trust.signing_key_path {
                        r.trust.has_signing_key = Path::new(p).exists();
                    }
                }
            }
        }
        Ok(snap)
    }

    fn install_root(&self, _: &str, _: &[u8]) -> Result<dispatch_tui::client::RootInstalled, Error> {
        unreachable!("provisioning never installs a root")
    }
}

/// One local repo, unkeyed, whose seed belongs in `dir`.
fn local(dir: &Path, name: &str) -> String {
    format!(
        r#"{{"registries":[],"repos":[{{
            "name":"{name}","root":"/repos/{name}","kind":"native",
            "realizes":"buildroot","primary":true,"scratch_floor":false,
            "buildroot_repo":"Buildroot-4.5",
            "watch":{{"upstream":true,"cve":true,"bump":true,"malware":true}},
            "trust":{{"trust_root_path":"/trust/{name}.root.json",
                     "has_signing_key":false,"trust_root_present":false,
                     "signing_key_path":"{}/{name}.seed"}}}}]}}"#,
        dir.display()
    )
}

#[test]
fn an_unknown_repo_is_refused_with_the_names_that_do_exist() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let err = key::plan(&api.snapshot().unwrap(), "Buildroot-5.2").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("not in the topology"), "{msg}");
    assert!(msg.contains("Buildroot-5.1"), "{msg}");
}

#[test]
fn a_federated_mirror_is_refused_because_its_seed_would_be_inert() {
    let json = r#"{"registries":[],"repos":[{
        "name":"Peer","root":"/repos/Peer","kind":"native",
        "url":"http://peer.example/Peer","primary":false,"scratch_floor":false,
        "watch":{"upstream":false,"cve":false,"bump":false,"malware":false},
        "trust":{"trust_root_path":"/trust/peer.root.json",
                 "has_signing_key":false,"trust_root_present":true,
                 "signing_key_path":"/keys/Peer.seed"}}]}"#;
    let api = Fake::new(json);
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Mirror);
    let msg = key::plan(&snap, "Peer").unwrap_err().to_string();
    assert!(msg.contains("read-only"), "{msg}");
    assert!(msg.contains("inert"), "{msg}");
}

#[test]
fn a_repo_that_already_has_a_key_is_refused_rather_than_rekeyed() {
    let d = tempfile::tempdir().unwrap();
    let json =
        local(d.path(), "Base").replace("\"has_signing_key\":false", "\"has_signing_key\":true");
    let api = Fake::new(json);
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Ready);
    let msg = key::plan(&snap, "Base").unwrap_err().to_string();
    assert!(msg.contains("already has a signing key"), "{msg}");
    assert!(msg.contains("enroll"), "{msg}");
}

#[test]
fn a_seed_the_daemon_has_not_loaded_asks_for_a_reload_not_a_second_key() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("Buildroot-5.1.seed"), "00".repeat(32)).unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Unloaded);
    let msg = key::plan(&snap, "Buildroot-5.1").unwrap_err().to_string();
    assert!(msg.contains("reload trust instead"), "{msg}");
    // The existing seed is still there: a refusal never touches key material.
    assert!(d.path().join("Buildroot-5.1.seed").exists());
}

#[test]
fn a_deployment_with_no_gated_key_dir_has_nowhere_to_write() {
    let json = r#"{"registries":[],"repos":[{
        "name":"Base","root":"/repos/Base","kind":"native",
        "primary":true,"scratch_floor":false,
        "watch":{"upstream":true,"cve":true,"bump":true,"malware":true},
        "trust":{"trust_root_path":"/trust/base.root.json",
                 "has_signing_key":false,"trust_root_present":true}}]}"#;
    let api = Fake::new(json);
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Ungated);
    let msg = key::plan(&snap, "Base").unwrap_err().to_string();
    assert!(msg.contains("gates no trust key directory"), "{msg}");
}

#[test]
fn provisioning_writes_a_private_seed_and_reports_the_public_half() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    let out = key::apply(&plan, &api).unwrap();

    assert!(out.loaded, "the daemon should report the key after reload");
    assert_eq!(api.reloads.get(), 1);

    let seed = std::fs::read_to_string(&out.seed_path).unwrap();
    assert_eq!(seed.len(), 65, "64 hex + newline");
    assert!(seed.trim().bytes().all(|b| b.is_ascii_hexdigit()));

    // The public half of the seed that landed, not a digest of the secret.
    let derived = pkg_sign::PrivateKey::from_seed_hex(seed.trim())
        .unwrap()
        .public_key();
    assert_eq!(out.public_key, pkg_sign::encode_pubkey(&derived));
    assert_ne!(
        out.public_key,
        seed.trim(),
        "the secret is not the identity"
    );
}

#[test]
fn the_installed_seed_is_readable_only_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    let out = key::apply(&plan, &api).unwrap();
    let mode = std::fs::metadata(&out.seed_path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "mode was {:o}", mode & 0o777);
}

#[test]
fn provisioning_leaves_no_temp_file_behind() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    key::apply(&plan, &api).unwrap();
    let left: Vec<PathBuf> = std::fs::read_dir(d.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains(".tmp."))
        .collect();
    assert!(left.is_empty(), "temp files left: {left:?}");
}

#[test]
fn a_seed_that_appears_between_plan_and_apply_is_not_overwritten() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();

    // Someone else installs a key in the window the plan was open.
    let existing = "ab".repeat(32);
    std::fs::write(&plan.seed_path, format!("{existing}\n")).unwrap();

    let err = key::apply(&plan, &api).unwrap_err().to_string();
    assert!(err.contains("appeared while this was being prepared"), "{err}");
    assert!(err.contains("Nothing was overwritten"), "{err}");
    let now = std::fs::read_to_string(&plan.seed_path).unwrap();
    assert_eq!(now, format!("{existing}\n"), "an existing key was clobbered");
    assert_eq!(entries(d.path()), ["Buildroot-5.1.seed"]);
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn a_seed_that_cannot_be_handed_to_its_owner_is_removed() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let mut plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    if rustix::process::geteuid().is_root() {
        return;
    }
    plan.owner = (0, 0);
    let err = key::apply(&plan, &api).unwrap_err().to_string();
    assert!(err.contains(".tmp."), "{err}");
    assert!(entries(d.path()).is_empty(), "{:?}", entries(d.path()));
}

#[test]
fn a_write_the_daemon_does_not_pick_up_is_not_reported_as_success() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1")).deaf();
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    let out = key::apply(&plan, &api).unwrap();
    assert!(plan.seed_path.exists(), "the seed did land");
    assert!(
        !out.loaded,
        "the daemon reported no key; that is not success"
    );
}

#[test]
fn the_owner_comes_from_the_key_directory_not_from_this_process() {
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();
    let dir = std::fs::metadata(d.path()).unwrap();
    assert_eq!(plan.owner, (dir.uid(), dir.gid()));

    key::apply(&plan, &api).unwrap();
    let seed = std::fs::metadata(&plan.seed_path).unwrap();
    assert_eq!((seed.uid(), seed.gid()), (dir.uid(), dir.gid()));
}

#[test]
fn an_unknown_field_in_the_layout_response_is_not_a_parse_failure() {
    let json = r#"{"registries":[],"repos":[{
        "name":"Base","root":"/repos/Base","kind":"native",
        "primary":true,"scratch_floor":false,"something_new":42,
        "watch":{"upstream":true,"cve":true,"bump":true,"malware":true},
        "trust":{"trust_root_path":"/t.json","has_signing_key":true,
                 "trust_root_present":true,"future_field":"x"}}],
        "a_whole_new_section":[]}"#;
    let snap: Snapshot = serde_json::from_str(json).unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Ready);
}

#[test]
fn reload_alone_reports_what_the_daemon_now_holds() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("Buildroot-5.1.seed"), "cd".repeat(32)).unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let rows = key::reload(&api).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].need(), Need::Ready);
}

#[test]
fn a_seed_directory_that_is_missing_or_a_file_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let gone = d.path().join("gone");
    let api = Fake::new(local(&gone, "Buildroot-5.1"));
    let e = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap_err().to_string();
    assert!(e.starts_with(&gone.display().to_string()), "{e}");

    let file = d.path().join("file");
    std::fs::write(&file, "").unwrap();
    let api = Fake::new(local(&file, "Buildroot-5.1"));
    let e = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap_err().to_string();
    assert!(e.contains("is not a directory"), "{e}");
}

#[test]
fn a_key_directory_owned_by_someone_else_needs_sudo() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let api = Fake::new(local(Path::new("/"), "Buildroot-5.1").replace("//", "/"));
    let e = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap_err().to_string();
    assert!(e.contains("is owned by uid 0"), "{e}");
    assert!(e.contains("Re-run under sudo"), "{e}");
}

#[test]
fn a_seed_that_cannot_be_written_or_handed_over_leaves_nothing_behind() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Buildroot-5.1"));
    let mut plan = key::plan(&api.snapshot().unwrap(), "Buildroot-5.1").unwrap();

    let tmp = plan.seed_path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, "someone else's").unwrap();
    let e = key::apply(&plan, &api).unwrap_err().to_string();
    assert!(e.starts_with(&tmp.display().to_string()), "{e}");
    assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "someone else's");
    std::fs::remove_file(&tmp).unwrap();

    if !rustix::process::geteuid().is_root() {
        plan.owner = (0, 0);
        let e = key::apply(&plan, &api).unwrap_err().to_string();
        assert!(e.starts_with(&tmp.display().to_string()), "{e}");
        assert!(entries(d.path()).is_empty(), "{:?}", entries(d.path()));
    }

    plan.seed_path = d.path().join("no-such-dir/Buildroot-5.1.seed");
    assert!(key::apply(&plan, &api).is_err());
    assert_eq!(api.reloads.get(), 0);
}

#[test]
fn the_seed_is_refused_because_bootstrap_assets_signs_it() {
    let d = tempfile::tempdir().unwrap();
    let api = Fake::new(local(d.path(), "Seed").replace(r#""kind":"native""#, r#""kind":"seed""#));
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Seed);
    let msg = key::plan(&snap, "Seed").unwrap_err().to_string();
    assert!(msg.contains("bootstrap-assets"), "{msg}");
    assert!(!d.path().join("Seed.seed").exists());
}

#[test]
fn a_published_repo_whose_seed_was_removed_is_sealed_not_unkeyed() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("repos/Buildroot-1.5");
    let json = local(d.path(), "Buildroot-1.5").replace(
        r#""root":"/repos/Buildroot-1.5""#,
        &format!(r#""root":"{}""#, root.display()),
    );
    let api = Fake::new(json);
    assert_eq!(key::survey(&api.snapshot().unwrap())[0].need(), Need::Unkeyed);

    std::fs::create_dir_all(root.join("metadata")).unwrap();
    std::fs::write(root.join("metadata/1.root.json"), "{}").unwrap();
    let snap = api.snapshot().unwrap();
    assert_eq!(key::survey(&snap)[0].need(), Need::Sealed);
    let msg = key::plan(&snap, "Buildroot-1.5").unwrap_err().to_string();
    assert!(msg.contains("sealed") && msg.contains("not be enrolled"), "{msg}");
    assert!(!d.path().join("Buildroot-1.5.seed").exists());

    std::fs::write(d.path().join("Buildroot-1.5.seed"), "x").unwrap();
    assert_eq!(key::survey(&api.snapshot().unwrap())[0].need(), Need::Unloaded);
}

fn signer() -> (pkg_tuf::Signer, String) {
    let (_, private) = pkg_sign::generate();
    let hex = hex::encode(private.to_bytes().as_slice());
    let s = pkg_tuf::Signer::new(pkg_sign::PrivateKey::from_seed_hex(&hex).unwrap()).unwrap();
    (s, hex)
}

/// A finished Buildroot-1.5: published, keyed, detached, floored on by
/// nothing. `extra` adds repos to the topology beside it.
fn finished(dir: &Path, extra: &str) -> (Fake, PathBuf, pkg_tuf::Signer) {
    let root = dir.join("repos/Buildroot-1.5");
    std::fs::create_dir_all(&root).unwrap();
    let (s, hex) = signer();
    let seed = dir.join("Buildroot-1.5.seed");
    std::fs::write(&seed, format!("{hex}\n")).unwrap();
    repo_server::Repo::open(&root)
        .unwrap()
        .publish_layer(&[], Some(&repo_server::PinSet::default()), Some(&s))
        .unwrap();
    let json = format!(
        r#"{{"registries":[],"repos":[{{
            "name":"Buildroot-1.5","root":"{}","kind":"native",
            "primary":false,"scratch_floor":false,
            "trust":{{"trust_root_path":"/trust/Buildroot-1.5.root.json",
                     "has_signing_key":true,"trust_root_present":false,
                     "signing_key_path":"{}"}}}}{extra}]}}"#,
        root.display(),
        seed.display()
    );
    (Fake::new(json), seed, s)
}

#[test]
fn sealing_shreds_the_seed_and_the_daemon_reads_the_repo_as_sealed() {
    let d = tempfile::tempdir().unwrap();
    let (api, seed, _) = finished(d.path(), "");
    let plan = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5").unwrap();
    assert_eq!(plan.seed_path, seed);
    assert!(seed.exists(), "planning must not touch the seed");

    let o = key::seal(&plan, &api).unwrap();
    assert!(o.sealed, "{o:?}");
    assert!(!seed.exists());
    assert_eq!(api.reloads.get(), 1);
    let after = api.reload_trust().unwrap();
    assert_eq!(key::survey(&after)[0].need(), Need::Sealed);
    let msg = key::seal_plan(&after, "Buildroot-1.5").unwrap_err().to_string();
    assert!(msg.contains("already sealed"), "{msg}");
}

#[test]
fn a_repo_that_still_realizes_a_registry_is_not_sealed() {
    let d = tempfile::tempdir().unwrap();
    let (api, seed, _) = finished(d.path(), "");
    let api = Fake::new(api.json.replace(
        r#""primary":false"#,
        r#""realizes":"buildroot","primary":false"#,
    ));
    let msg = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5")
        .unwrap_err()
        .to_string();
    assert!(msg.contains("realizes buildroot") && msg.contains("Detach"), "{msg}");
    assert!(seed.exists());
}

#[test]
fn a_repo_another_repo_floors_on_is_not_sealed() {
    let d = tempfile::tempdir().unwrap();
    let floored = r#",{"name":"Buildroot-2.1","kind":"native","buildroot_repo":"Buildroot-1.5",
        "trust":{"trust_root_path":"/t.json","has_signing_key":true}}"#;
    let (api, seed, _) = finished(d.path(), floored);
    let msg = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5")
        .unwrap_err()
        .to_string();
    assert!(msg.contains("floor of Buildroot-2.1"), "{msg}");
    assert!(seed.exists());
}

#[test]
fn a_repo_that_never_published_is_deleted_not_sealed() {
    let d = tempfile::tempdir().unwrap();
    let (api, seed, _) = finished(d.path(), "");
    std::fs::remove_dir_all(d.path().join("repos/Buildroot-1.5/metadata")).unwrap();
    let msg = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5")
        .unwrap_err()
        .to_string();
    assert!(msg.contains("never published a root"), "{msg}");
    assert!(seed.exists());
}

#[test]
fn a_loaded_key_with_no_seed_on_disk_has_nothing_to_shred() {
    let d = tempfile::tempdir().unwrap();
    let (api, seed, _) = finished(d.path(), "");
    std::fs::remove_file(&seed).unwrap();
    let msg = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5")
        .unwrap_err()
        .to_string();
    assert!(msg.contains("not on disk"), "{msg}");
}

#[test]
fn a_public_repo_is_not_sealed_because_its_timestamp_needs_the_clerk() {
    let d = tempfile::tempdir().unwrap();
    let (api, seed, online) = finished(d.path(), "");
    let meta = d.path().join("repos/Buildroot-1.5/metadata");
    let (offline, _) = signer();
    let mut r = repo_server::latest_trusted_root(&meta).unwrap();
    r.version += 1;
    pkg_tuf::enroll(&mut r, pkg_tuf::RoleName::Root, &offline).unwrap();
    pkg_tuf::revoke(&mut r, pkg_tuf::RoleName::Root, online.keyid()).unwrap();
    let env = online.cosign(offline.sign_role(r).unwrap()).unwrap();
    std::fs::write(meta.join("2.root.json"), env.to_json_bytes().unwrap()).unwrap();

    let msg = key::seal_plan(&api.snapshot().unwrap(), "Buildroot-1.5")
        .unwrap_err()
        .to_string();
    assert!(msg.contains("public"), "{msg}");
    assert!(seed.exists());
}
