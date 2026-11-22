#![allow(dead_code)]

use std::path::Path;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};

pub fn pkg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smech-pkg")
}

/// Per-pid scratch under one parent; dead pids' dirs are reaped on first use,
/// so data that must outlive its builder stays bounded. Under the build tree,
/// not a shared /tmp another user could pre-create.
pub fn scratch() -> &'static Path {
    static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let parent = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ur-pkgcli-tests");
        std::fs::create_dir_all(&parent).unwrap();
        reap_dead_runs(&parent);
        let mine = parent.join(std::process::id().to_string());
        std::fs::create_dir_all(&mine).unwrap();
        mine
    })
    .as_path()
}

fn reap_dead_runs(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else { continue };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if Path::new("/proc").join(pid).exists() {
            continue;
        }
        let _ = std::fs::remove_dir_all(entry.path());
    }
}

/// A stand-in payload digest, distinct for every (name, version).
pub fn placeholder_digest(name: &str, version: &str) -> String {
    sha256_hex(format!("{name}@{version}").as_bytes())
}

/// Give `m` a placeholder digest of its own full identity, after a caller
/// changed its subpkg or release.
pub fn restamp(m: &mut Manifest) {
    let p = &m.package;
    m.payload.sha256 = sha256_hex(
        format!("{}/{}@{}-{}", p.name, p.subpkg, p.version, p.release).as_bytes(),
    );
}

/// Pass as `--repos-dir` so a spawned pkg never resolves against the host's
/// `/etc/pkg/repos.d`.
pub fn empty_repos_dir() -> &'static Path {
    static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let d = scratch().join("empty-repos");
        std::fs::create_dir_all(&d).unwrap();
        d
    })
    .as_path()
}

/// An empty client config, so a test's expectations do not depend on the
/// machine's `/etc/pkg.toml`. `[install] include_subpkgs` there widens what a
/// bare set member accounts for, which silently changes which rows `pkg list`
/// collapses; a machine setting it to `["man", "doc"]` hid `openssl/man`.
pub fn empty_config() -> &'static Path {
    static F: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    F.get_or_init(|| {
        let d = scratch().join("empty-config");
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("pkg.toml");
        std::fs::write(&f, "").unwrap();
        f
    })
    .as_path()
}

pub fn fixture_manifest(name: &str, version: &str) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            // Distinct per (name, version): identity is the payload digest, so
            // a shared placeholder would make every fixture build the same
            // artifact and convergence would correctly do nothing.
            sha256: placeholder_digest(name, version),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{}/marker", name),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn write_manifest(dir: &Path, m: &Manifest) -> std::path::PathBuf {
    let bytes = pkg_format::canonical_bytes(m);
    let p = dir.join(format!("{}-{}.toml", m.package.name, m.package.version));
    std::fs::write(&p, bytes).unwrap();
    p
}

/// Write `m` into `repo_root` using the canonical repo layout from
/// `docs/design/repo.md`:
/// `<repo_root>/pkgs/<name>/<subpkg>/<ver>/<rel>/<arch>/pkg-meta`.
/// Returns the absolute path to the written `pkg-meta` file.
pub fn write_manifest_canonical(repo_root: &Path, m: &Manifest) -> std::path::PathBuf {
    let dir = repo_root
        .join("pkgs")
        .join(&m.package.name)
        .join(&m.package.subpkg)
        .join(&m.package.version)
        .join(m.package.release.to_string())
        .join(&m.package.arch);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("pkg-meta");
    std::fs::write(&p, pkg_format::canonical_bytes(m)).unwrap();
    p
}

/// Write payload bytes into `repo_root` using the canonical
/// content-addressed layout from `docs/design/repo.md`:
/// `<repo_root>/data/<sha[:2]>/<sha[2:4]>/<sha>`.
pub fn write_payload_canonical(repo_root: &Path, sha256: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = repo_root
        .join("data")
        .join(&sha256[..2])
        .join(&sha256[2..4]);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(sha256);
    std::fs::write(&p, bytes).unwrap();
    p
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// A single-file manifest whose one regular file is `abs_path` with
/// `content`. The payload ref is a placeholder until [`build_payload`]
/// fills in the real sha/size.
pub fn manifest_with_one_file(
    name: &str,
    version: &str,
    abs_path: &str,
    content: &[u8],
) -> Manifest {
    let mut m = fixture_manifest(name, version);
    m.files = vec![FileEntry::Regular(RegularFile {
        path: abs_path.into(),
        mode: 0o755,
        sha256: sha256_hex(content),
        size: content.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    m
}

/// Build the real tar.zst payload for `manifest`'s single file and
/// stamp the manifest's payload sha/size to match. Returns the updated
/// manifest and the payload bytes.
pub fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

/// Sign `m` in place so compose-core / pkg-install verification accepts
/// it; return the trust-anchor pubkey hex to pass via `--trust-key`.
pub fn sign_in_place(m: &mut Manifest) -> String {
    let (pk, sk) = pkg_sign::generate();
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, m).to_hex();
    pkg_sign::encode_pubkey(&pk)
}

/// A [`repo_server::PublishItem`] for `m`, its payload written under
/// [`scratch`] where `publish_layer` reads it later.
pub fn publish_item(m: &Manifest, payload: &[u8]) -> repo_server::PublishItem {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = &m.package;
    let subpkg = p.subpkg.replace('/', "_");
    let file = format!("item-{seq}-{}-{subpkg}-{}.pkg-data", p.name, p.version);
    let payload_path = scratch().join(file);
    std::fs::write(&payload_path, payload).unwrap();
    repo_server::PublishItem {
        name: p.name.clone(),
        subpkg: p.subpkg.clone(),
        version: p.version.clone(),
        release: p.release as u64,
        arch: p.arch.clone(),
        claimed_sha256: m.payload.sha256.clone(),
        manifest_bytes: pkg_format::canonical_bytes(m),
        payload_path,
    }
}

/// Each item's name pinned at its own N-V-R.
pub fn current_of(
    items: &[repo_server::PublishItem],
) -> std::collections::BTreeMap<String, repo_server::Nvr> {
    items
        .iter()
        .map(|i| {
            let nvr = repo_server::Nvr { version: i.version.clone(), release: i.release };
            (i.name.clone(), nvr)
        })
        .collect()
}

/// One repo's online key. As in production it signs both the TUF roles and
/// every manifest published into the repo, which an online install checks.
pub struct RepoKey {
    pub tuf: pkg_tuf::Signer,
    sk: pkg_sign::PrivateKey,
}

impl RepoKey {
    pub fn fresh() -> Self {
        Self::from_private(pkg_sign::generate().1)
    }

    pub fn from_private(sk: pkg_sign::PrivateKey) -> Self {
        Self { tuf: pkg_tuf::Signer::new(sk.clone()).unwrap(), sk }
    }

    pub fn public_hex(&self) -> String {
        pkg_sign::encode_pubkey(&self.sk.public_key())
    }

    /// `item` with its manifest re-signed by this key.
    pub fn signed(&self, item: &repo_server::PublishItem) -> repo_server::PublishItem {
        let mut m = pkg_format::parse(&item.manifest_bytes).unwrap();
        m.signature.public_key = self.public_hex();
        m.signature.value = pkg_sign::sign(&self.sk, &m).to_hex();
        repo_server::PublishItem {
            manifest_bytes: pkg_format::canonical_bytes(&m),
            ..item.clone()
        }
    }
}

/// Publish `new`, each manifest signed by `key`, then roll `pins`. A pin set
/// replaces rather than merges, so every still-current name has to be in it
/// -- as in a real republish.
pub fn publish_pinned(
    repo_root: &Path,
    new: &[repo_server::PublishItem],
    pins: repo_server::PinSet,
    key: &RepoKey,
) {
    // Debug-build ed25519 is milliseconds a signature; a big fixture signs
    // hundreds.
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let per = new.len().div_ceil(cores).max(1);
    let signed: Vec<_> = std::thread::scope(|s| {
        let parts: Vec<_> = new
            .chunks(per)
            .map(|c| s.spawn(move || c.iter().map(|i| key.signed(i)).collect::<Vec<_>>()))
            .collect();
        parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let repo = repo_server::Repo::open(repo_root).unwrap();
    repo.publish_layer(&signed, None, Some(&key.tuf)).unwrap();
    repo.publish_layer(&[], Some(&pins), Some(&key.tuf)).unwrap();
}

/// Write `metadata/<file>` in `repo` naming each `(name, version, release)`
/// current.
pub fn write_pin_file(repo: &Path, file: &str, pins: &[(&str, &str, u32)]) {
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    let entries: Vec<String> = pins
        .iter()
        .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
        .collect();
    std::fs::write(meta.join(file), format!("{{\"pins\":{{{}}}}}", entries.join(","))).unwrap();
}

/// Write `metadata/sets.json` in `repo` with the published schema envelope.
pub fn write_sets(repo: &Path, sets: &[(&str, &[&str])]) {
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    let entries: Vec<String> = sets
        .iter()
        .map(|(name, members)| {
            let m: Vec<String> = members.iter().map(|x| format!("\"{x}\"")).collect();
            format!("\"{name}\":{{\"members\":[{}]}}", m.join(","))
        })
        .collect();
    let body = format!("{{\"schema\":1,\"sets\":{{{}}}}}", entries.join(","));
    std::fs::write(meta.join("sets.json"), body).unwrap();
}

/// Record package and set roots in the state at `state_root`.
pub fn record_roots(state_root: &Path, packages: &[&str], sets: &[&str]) {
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

/// Record `manifests` as installed without applying them (a CLI apply
/// targets `/`).
pub fn seed_installed(state_root: &Path, manifests: &[Manifest]) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    for m in manifests {
        tx.add(m.clone()).unwrap();
    }
    tx.commit().unwrap();
}

/// An unsigned, far-future TUF metadata dir (targets, snapshot, timestamp):
/// enough for `bundle create --tuf-dir`, which carries it, not verifies it.
pub fn write_tuf_dir(dir: &Path) {
    use pkg_tuf::{Sig, Signed, Snapshot, Targets, Timestamp};
    std::fs::create_dir_all(dir).unwrap();
    let expires = "2099-01-01T00:00:00Z".to_string();
    let unsigned = Vec::<Sig>::new;
    let targets = Signed { signed: Targets::new(1, expires.clone()), signatures: unsigned() };
    let snapshot = Signed { signed: Snapshot::new(1, expires.clone()), signatures: unsigned() };
    let timestamp = Signed { signed: Timestamp::new(1, expires), signatures: unsigned() };
    std::fs::write(dir.join("targets.json"), targets.to_json_bytes().unwrap()).unwrap();
    std::fs::write(dir.join("snapshot.json"), snapshot.to_json_bytes().unwrap()).unwrap();
    std::fs::write(dir.join("timestamp.json"), timestamp.to_json_bytes().unwrap()).unwrap();
}

/// A loopback server for a directory tree, logging each path it is asked
/// for. Dropping it stops the thread and closes the port.
pub struct StaticServer {
    pub base_url: String,
    hits: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: Option<std::sync::mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl StaticServer {
    pub fn new(root: std::path::PathBuf) -> Self {
        use uds_http_testserver::{TestResponse, TestServer};
        let server = TestServer::bind().expect("bind");
        let addr = server.addr();
        let base_url = format!("http://{}:{}", addr.ip(), addr.port());
        let (stop, rx) = std::sync::mpsc::channel::<()>();
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&hits);
        let handle = std::thread::spawn(move || loop {
            // A sent stop and a dropped sender both end the loop.
            if !matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)) {
                break;
            }
            match server.next_request_timeout(std::time::Duration::from_millis(50)) {
                Ok(Some(req)) => {
                    if !req.method().eq_ignore_ascii_case("GET") {
                        let _ = req.respond(TestResponse::empty(405));
                        continue;
                    }
                    let rel = req.url().trim_start_matches('/').to_string();
                    seen.lock().unwrap().push(rel.clone());
                    match std::fs::read(root.join(&rel)) {
                        Ok(bytes) => {
                            let _ = req.respond(TestResponse::ok(bytes));
                        }
                        Err(_) => {
                            let _ = req.respond(TestResponse::empty(404));
                        }
                    }
                }
                Ok(None) => continue,
                Err(_) => break,
            }
        });
        Self { base_url, hits, stop: Some(stop), handle: Some(handle) }
    }

    /// The paths requested since the last call, in order.
    pub fn take_hits(&self) -> Vec<String> {
        std::mem::take(&mut *self.hits.lock().unwrap())
    }

    pub fn shutdown(self) {}
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Every regular file at any depth under `root`, sorted. Empty when `root`
/// does not exist.
pub fn files_under(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// A command context over `repo_dir` (also the payload dir), answering yes
/// to every prompt. `repo_url` and `tuf_root` pair by position.
pub fn ctx(
    state_root: std::path::PathBuf,
    repo_dir: std::path::PathBuf,
    repo_url: Vec<String>,
    tuf_root: Vec<std::path::PathBuf>,
) -> pkg_cli::cmd::Ctx {
    pkg_cli::cmd::Ctx {
        state_root,
        payload_dir: repo_dir.clone(),
        repo_dir,
        repo_url,
        tuf_root,
        repos_dir: std::path::PathBuf::new(),
        pins_dir: std::path::PathBuf::new(),
        configured: Vec::new(),
        include_subpkgs: Vec::new(),
        confirm: Default::default(),
        license: Default::default(),
        history: Default::default(),
        assume_yes: true,
        collapse: None,
        json: false,
    }
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The environment is process-global and the tests in one binary share it;
/// a test that changes it holds this for its whole body.
pub fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Point pkg's cache at `dir`. Panics unless [`env_lock`] is held.
pub fn set_cache_home(dir: &Path) {
    assert!(
        matches!(ENV_LOCK.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
        "set_cache_home needs support::env_lock() held"
    );
    // SAFETY: every test in the binary that touches the environment holds
    // env_lock(), so no other thread reads it while this writes.
    unsafe { std::env::set_var("XDG_CACHE_HOME", dir) };
}

/// `pkg` with nothing of the host's in reach but what the caller passes: an
/// empty client config, and a cache under this process's scratch instead of
/// `~/.cache/pkg`. The caller still names `--repos-dir` and `--state-root`.
pub fn pkg_cmd() -> std::process::Command {
    let mut cmd = std::process::Command::new(pkg_bin());
    cmd.arg("--config")
        .arg(empty_config())
        .env("XDG_CACHE_HOME", scratch().join("xdg-cache"));
    cmd
}

/// Re-sign `targets.json` after `edit`, then the snapshot and timestamp that
/// cover it, as a roll would. `metadata/current.json` is re-pinned at its
/// on-disk bytes.
pub fn reseal(repo_root: &Path, key: &RepoKey, edit: impl FnOnce(&mut pkg_tuf::Targets)) {
    use sha2::{Digest, Sha256};
    let meta = repo_root.join("metadata");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("targets.json")).unwrap()).unwrap();
    let mut targets: pkg_tuf::Targets = serde_json::from_value(doc["signed"].clone()).unwrap();
    edit(&mut targets);
    targets.version += 1;
    // current.json is pinned by targets.json, so re-pin it at its on-disk bytes.
    sync_current(repo_root, &mut targets);

    let signed = key.tuf.sign_role(targets).unwrap();
    let targets_bytes = signed.to_json_bytes().unwrap();
    repo_layout::atomic_write(&meta.join("targets.json"), &targets_bytes).unwrap();
    let v = signed.signed.version;
    repo_layout::atomic_write(&meta.join(format!("{v}.targets.json")), &targets_bytes).unwrap();

    // The snapshot has to cover the targets we just re-signed, or the
    // client refuses the whole view and we would be testing the wrong
    // rejection.
    let snap_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("snapshot.json")).unwrap()).unwrap();
    let mut snapshot: pkg_tuf::Snapshot =
        serde_json::from_value(snap_doc["signed"].clone()).unwrap();
    snapshot.version += 1;
    let m = snapshot
        .meta
        .get_mut("targets.json")
        .expect("targets in snapshot");
    m.version = signed.signed.version;
    m.length = Some(targets_bytes.len() as u64);
    if let Some(h) = m.hashes.as_mut() {
        h.insert(
            "sha256".to_string(),
            hex::encode(Sha256::digest(&targets_bytes)),
        );
    }
    let signed_snap = key.tuf.sign_role(snapshot).unwrap();
    let snap_bytes = signed_snap.to_json_bytes().unwrap();
    repo_layout::atomic_write(&meta.join("snapshot.json"), &snap_bytes).unwrap();
    let v = signed_snap.signed.version;
    repo_layout::atomic_write(&meta.join(format!("{v}.snapshot.json")), &snap_bytes).unwrap();

    let ts_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(meta.join("timestamp.json")).unwrap()).unwrap();
    let mut timestamp: pkg_tuf::Timestamp =
        serde_json::from_value(ts_doc["signed"].clone()).unwrap();
    timestamp.version += 1;
    let m = timestamp
        .meta
        .get_mut("snapshot.json")
        .expect("snapshot in timestamp");
    m.version = signed_snap.signed.version;
    m.length = Some(snap_bytes.len() as u64);
    if let Some(h) = m.hashes.as_mut() {
        h.insert(
            "sha256".to_string(),
            hex::encode(Sha256::digest(&snap_bytes)),
        );
    }
    let signed_ts = key.tuf.sign_role(timestamp).unwrap();
    repo_layout::atomic_write(
        &meta.join("timestamp.json"),
        &signed_ts.to_json_bytes().unwrap(),
    )
    .unwrap();
}

fn sync_current(repo_root: &Path, targets: &mut pkg_tuf::Targets) {
    let key = pkg_fetch_blob::CURRENT_TARGET_KEY;
    if !targets.targets.contains_key(key) {
        return;
    }
    let bytes = std::fs::read(repo_root.join(key)).unwrap();
    repin(targets.targets.get_mut(key).expect("pinned"), &bytes);
}

/// Pin a target entry at `bytes`.
pub fn repin(e: &mut pkg_tuf::TargetFile, bytes: &[u8]) {
    use sha2::Digest;
    e.length = bytes.len() as u64;
    e.hashes.insert("sha256".to_string(), hex::encode(sha2::Sha256::digest(bytes)));
}

/// Replace `metadata/<base>` (and its hash-prefixed copy) with `bytes` and
/// re-sign the metadata that pins it.
pub fn republish_metadata(repo_root: &Path, key: &RepoKey, base: &str, bytes: &[u8]) {
    use sha2::Digest;
    let meta = repo_root.join("metadata");
    repo_layout::atomic_write(&meta.join(base), bytes).unwrap();
    let sha = hex::encode(sha2::Sha256::digest(bytes));
    repo_layout::atomic_write(&meta.join(format!("{sha}.{base}")), bytes).unwrap();
    reseal(repo_root, key, |t| repin(t.targets.get_mut(&format!("metadata/{base}")).expect("pinned"), bytes));
}
