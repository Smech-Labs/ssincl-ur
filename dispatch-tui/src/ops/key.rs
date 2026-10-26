//! Signing-key provisioning, the gated filesystem act the layout API cannot perform (topology-store.md).

use crate::client::{LayoutApi, Snapshot};
use crate::error::Error;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// One repo's trust posture, as the console renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoTrust {
    pub name: String,
    pub federated: bool,
    /// The imported Seed, signed by bootstrap-assets' own key.
    pub seed: bool,
    /// `metadata/1.root.json` exists: the repo has a chain whose keys a
    /// fresh seed would not be enrolled in.
    pub rooted: bool,
    pub has_signing_key: bool,
    pub seed_path: Option<PathBuf>,
    /// A seed file is on disk. Together with `has_signing_key` this
    /// separates "never keyed" from "keyed but the daemon has not reloaded".
    pub seed_on_disk: bool,
    pub trust_root_path: PathBuf,
    pub trust_root_present: bool,
    pub realizes: Option<String>,
    pub primary: bool,
    pub floor: Option<String>,
}

/// What a repo needs next, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Publishing works.
    Ready,
    /// No key anywhere: mint one.
    Unkeyed,
    /// Seed on disk the daemon has not picked up: reload, do not mint.
    Unloaded,
    /// A mirror. Never carries a key; nothing to do.
    Mirror,
    /// The Seed repo, keyed from bootstrap-assets/keys/ (buildroot.md).
    Seed,
    /// Published, then its seed removed: deliberately keyless for good.
    Sealed,
    /// The deployment gates no key directory, so this tool has no path to
    /// write to.
    Ungated,
}

impl RepoTrust {
    pub fn need(&self) -> Need {
        if self.federated {
            return Need::Mirror;
        }
        if self.seed {
            return Need::Seed;
        }
        if self.has_signing_key {
            return Need::Ready;
        }
        match &self.seed_path {
            None => Need::Ungated,
            Some(_) if self.seed_on_disk => Need::Unloaded,
            Some(_) if self.rooted => Need::Sealed,
            Some(_) => Need::Unkeyed,
        }
    }
}

/// The root a repo's clients are pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub path: PathBuf,
    pub present: bool,
    /// `signed.version` of the file, when this process can read it.
    pub version: Option<u64>,
}

impl Anchor {
    /// The ANCHOR cell's word and whether its absence is a fault. Only a
    /// mirror needs one to work; a native internal repo has no client anchor.
    pub fn word(&self, federated: bool) -> (String, bool) {
        match (self.present, self.version) {
            (true, Some(v)) => (format!("v{v}"), false),
            (true, None) => ("ok".to_string(), false),
            (false, _) if federated => ("missing".to_string(), true),
            (false, _) => ("none".to_string(), false),
        }
    }
}

impl RepoTrust {
    /// A mirror is anchored at the topology's pinned file, which is all the
    /// daemon reads `trust_root_path` for; a native repo's clients at
    /// `/etc/pkg/<name>.root.json`, as `verify` checks it.
    pub fn anchor(&self, layout: &deploy_env::Layout) -> Anchor {
        let (path, present) = if self.federated {
            (self.trust_root_path.clone(), self.trust_root_present)
        } else {
            let p = layout.pkg_trust_root(&self.name);
            let present = p.exists();
            (p, present)
        };
        let version = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v["signed"]["version"].as_u64());
        Anchor { path, present, version }
    }
}

pub fn survey(snap: &Snapshot) -> Vec<RepoTrust> {
    snap.repos
        .iter()
        .map(|r| {
            let seed_path = r.trust.signing_key_path.as_ref().map(PathBuf::from);
            RepoTrust {
                name: r.name.clone(),
                federated: r.federated(),
                seed: r.kind == "seed",
                rooted: r.root.as_ref().is_some_and(|p| p.join("metadata/1.root.json").exists()),
                has_signing_key: r.trust.has_signing_key,
                seed_on_disk: seed_path.as_deref().is_some_and(Path::exists),
                seed_path,
                trust_root_path: PathBuf::from(&r.trust.trust_root_path),
                trust_root_present: r.trust.trust_root_present,
                realizes: r.realizes.clone(),
                primary: r.primary,
                floor: r.buildroot_repo.clone(),
            }
        })
        .collect()
}

/// A provisioning that has passed preflight and has not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub repo: String,
    pub seed_path: PathBuf,
    /// Owner of the key directory: a root-owned 0600 seed looks exactly like no key to the daemon.
    pub owner: (u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub repo: String,
    pub seed_path: PathBuf,
    /// Ed25519 public key, hex. The identity to record. Never a digest of
    /// the seed: that is a commitment to the secret, and it does not belong
    /// in a terminal an operator will scroll back through.
    pub public_key: String,
    /// The daemon confirmed the key after reload.
    pub loaded: bool,
}

/// Everything that must hold before a key is minted. Each refusal names the
/// thing to do instead, because the operator reading it is mid-ceremony.
pub fn plan(snap: &Snapshot, repo: &str) -> Result<Plan, Error> {
    let all = survey(snap);
    let Some(t) = all.iter().find(|t| t.name == repo) else {
        let known: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
        return Err(Error::refused(format!(
            "{repo} is not in the topology. Known repos: {}. Create the repo \
             first; a seed for a repo the daemon does not know is a file \
             nothing will ever read.",
            known.join(", ")
        )));
    };

    match t.need() {
        Need::Mirror => {
            return Err(Error::refused(format!(
                "{repo} is a federated mirror. A mirror is read-only and must \
                 never hold a signing key; the daemon skips mirrors when it \
                 overlays the key directory, so the seed would sit there inert \
                 and this repo would still not publish."
            )));
        }
        Need::Seed => {
            return Err(Error::refused(format!(
                "{repo} is the imported seed. Its packages are signed by the \
                 bootstrap-assets key (bootstrap-assets/keys/) when they are \
                 converted; a key minted here would sign nothing in it."
            )));
        }
        Need::Sealed => {
            return Err(Error::refused(format!(
                "{repo} has published a root and its seed is gone, so it is sealed. \
                 A new key would not be enrolled in that root, and the daemon \
                 refuses every publish signed by it. Re-opening a sealed repo \
                 takes a root signed by its old root key (install-root), which \
                 no longer exists."
            )));
        }
        Need::Ready => {
            return Err(Error::refused(format!(
                "{repo} already has a signing key loaded. Rotating a live key \
                 is a different ceremony -- it has to enroll the new key in \
                 the repo's root before the old one stops being trusted, or \
                 every client breaks: install the new seed (install -m 600, \
                 then `dispatch-tui reload`), then `dispatch-tui install-root \
                 {repo} <N>.root.json` with the ceremony-signed root."
            )));
        }
        Need::Ungated => {
            return Err(Error::refused(format!(
                "this deployment gates no trust key directory, so the daemon \
                 reads {repo}'s key from its config rather than from a file. \
                 There is no path for this tool to write to."
            )));
        }
        Need::Unloaded => {
            let p = t.seed_path.as_deref().unwrap_or(Path::new("?"));
            return Err(Error::refused(format!(
                "{} already exists but the daemon has no key for {repo}. Do \
                 not mint a second one -- reload trust instead. If reload \
                 leaves it unkeyed, that file is malformed and replacing it \
                 is a deliberate act.",
                p.display()
            )));
        }
        Need::Unkeyed => {}
    }

    let seed_path = t.seed_path.clone().expect("Unkeyed implies a seed path");
    let dir = seed_path
        .parent()
        .ok_or_else(|| Error::refused(format!("{} has no parent", seed_path.display())))?;
    let meta = std::fs::metadata(dir).map_err(|e| Error::io(dir, e))?;
    if !meta.is_dir() {
        return Err(Error::refused(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    let owner = {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid())
    };
    // Root, or the owner itself. Anyone else cannot chown the result to the
    // daemon's user, and a seed the daemon cannot read is indistinguishable
    // from no seed at all.
    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 && euid != owner.0 {
        return Err(Error::refused(format!(
            "{} is owned by uid {}, and this process is uid {euid}. Minting \
             a key here needs to set the owner so the daemon can read it. \
             Re-run under sudo.",
            dir.display(),
            owner.0
        )));
    }

    Ok(Plan {
        repo: repo.to_string(),
        seed_path,
        owner,
    })
}

/// Mint, install and reload; the seed never reaches argv, a pipe or output.
pub fn apply(plan: &Plan, api: &dyn LayoutApi) -> Result<Outcome, Error> {
    let (public, private) = pkg_sign::generate();
    let seed_hex = zeroize::Zeroizing::new(hex::encode(private.to_bytes().as_slice()));

    let tmp = plan
        .seed_path
        .with_extension(format!("tmp.{}", std::process::id()));
    // Ownership and mode are set on the temp file, so the seed is never
    // readable by the wrong user for even an instant.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| Error::io(&tmp, e))?;
    let write = (|| -> std::io::Result<()> {
        f.write_all(seed_hex.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::io(&tmp, e));
    }
    if let Err(e) = fchown(&f, plan.owner) {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::io(&tmp, e));
    }
    drop(f);
    // Link, not rename: EEXIST beats silently destroying a key installed since preflight.
    let install = std::fs::hard_link(&tmp, &plan.seed_path);
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = install {
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::refused(format!(
                "{} appeared while this was being prepared -- something else \
                 installed a key for {}. Nothing was overwritten. Re-check \
                 the repo before deciding which key it should hold.",
                plan.seed_path.display(),
                plan.repo
            ))
        } else {
            Error::io(&plan.seed_path, e)
        });
    }

    // The daemon's answer, not ours: a seed it did not load is not provisioned.
    let after = api.reload_trust()?;
    let loaded = survey(&after)
        .iter()
        .any(|t| t.name == plan.repo && t.has_signing_key);

    Ok(Outcome {
        repo: plan.repo.clone(),
        seed_path: plan.seed_path.clone(),
        public_key: pkg_sign::encode_pubkey(&public),
        loaded,
    })
}

/// A ceremony-signed root that passed preflight and has not been sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootPlan {
    pub repo: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// The repo's newest root now.
    pub from: u64,
    pub version: u64,
    pub expires: String,
    pub root_keyids: Vec<String>,
    /// targets, snapshot and timestamp: the keys the clerk signs with.
    pub clerk_keyids: Vec<String>,
}

/// The checks the daemon would refuse on, run first so the operator reads
/// the reason before anything is sent: the root must extend this repo's own
/// chain by exactly one version, signed by the keys its newest root names.
pub fn install_root_plan(
    topo: &crate::ops::topology::Topology,
    snap: &Snapshot,
    repo: &str,
    bytes: Vec<u8>,
) -> Result<RootPlan, Error> {
    let Some(t) = survey(snap).into_iter().find(|t| t.name == repo) else {
        return Err(Error::refused(format!("{repo} is not in the topology.")));
    };
    match t.need() {
        Need::Mirror => {
            return Err(Error::refused(format!(
                "{repo} is a federated mirror; its roots are its publisher's to sign."
            )));
        }
        Need::Seed => {
            return Err(Error::refused(format!("{repo} is the imported seed; it has no root chain to extend.")));
        }
        Need::Sealed => {
            return Err(Error::refused(format!(
                "{repo} is sealed: no key here could re-sign it under a new root."
            )));
        }
        Need::Ready => {}
        _ => {
            return Err(Error::refused(format!(
                "{repo} has no signing key loaded, and the daemon re-signs the repo under \
                 the new root with it. Provision or reload the key first."
            )));
        }
    }
    let Some(dir) = topo.get(repo).map(|r| r.root.join("metadata")) else {
        return Err(Error::refused(format!("{repo} is not in topology.toml on this host.")));
    };
    let newest = repo_server::latest_trusted_root(&dir)?;
    let new = pkg_tuf::verify_root(&bytes, Some(&newest)).map_err(|e| {
        Error::refused(format!("that root does not extend {repo}'s chain at v{}: {e}", newest.version))
    })?;
    if new.version != newest.version + 1 {
        return Err(Error::refused(format!(
            "that root is version {}; {repo} is at v{}, so the next is v{}.",
            new.version,
            newest.version,
            newest.version + 1
        )));
    }
    let keyids = |role| new.role(role).map(|r| r.keyids.clone()).unwrap_or_default();
    let mut clerk: Vec<String> = [pkg_tuf::RoleName::Targets, pkg_tuf::RoleName::Snapshot, pkg_tuf::RoleName::Timestamp]
        .into_iter()
        .flat_map(keyids)
        .collect();
    clerk.sort();
    clerk.dedup();
    Ok(RootPlan {
        repo: repo.to_string(),
        sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)),
        bytes,
        from: newest.version,
        version: new.version,
        expires: new.expires.clone(),
        root_keyids: keyids(pkg_tuf::RoleName::Root),
        clerk_keyids: clerk,
    })
}

/// Send the root. The daemon re-checks everything; its refusal is final.
pub fn install_root(plan: &RootPlan, api: &dyn LayoutApi) -> Result<crate::client::RootInstalled, Error> {
    api.install_root(&plan.repo, &plan.bytes)
}

/// A seal that passed preflight and has not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealPlan {
    pub repo: String,
    pub seed_path: PathBuf,
    /// The `timestamp.json` version the repo is frozen at.
    pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealOutcome {
    pub repo: String,
    pub seed_path: PathBuf,
    /// The daemon reloaded and now reads the repo as sealed.
    pub sealed: bool,
}

/// The freeze in trust.md's "Frozen repos": shred a finished repo's seed so
/// nothing can sign for it again. Only a repo nothing builds into or floors
/// on, since every later publish into it would be refused.
pub fn seal_plan(snap: &Snapshot, repo: &str) -> Result<SealPlan, Error> {
    let Some(t) = survey(snap).into_iter().find(|t| t.name == repo) else {
        return Err(Error::refused(format!("{repo} is not in the topology.")));
    };
    match t.need() {
        Need::Mirror => {
            return Err(Error::refused(format!(
                "{repo} is a federated mirror; it holds no key to seal."
            )));
        }
        Need::Seed => {
            return Err(Error::refused(format!(
                "{repo} is the imported seed; bootstrap-assets signs it, not a key here."
            )));
        }
        Need::Sealed => {
            return Err(Error::refused(format!("{repo} is already sealed.")));
        }
        Need::Ungated => {
            return Err(Error::refused(format!(
                "this deployment gates no trust key directory, so {repo}'s key \
                 lives in the daemon's config. Remove it there."
            )));
        }
        Need::Unkeyed => {
            return Err(Error::refused(format!(
                "{repo} has no key and has never published; there is nothing to \
                 seal. A repo that will never publish is deleted, not sealed."
            )));
        }
        Need::Ready | Need::Unloaded => {}
    }
    if let Some(r) = &t.realizes {
        return Err(Error::refused(format!(
            "{repo} still realizes {r}, so the converger publishes into it. \
             Detach it first."
        )));
    }
    let floored: Vec<&str> = snap
        .repos
        .iter()
        .filter(|r| r.buildroot_repo.as_deref() == Some(repo))
        .map(|r| r.name.as_str())
        .collect();
    if !floored.is_empty() {
        return Err(Error::refused(format!(
            "{repo} is the floor of {}. Repoint or detach {} first.",
            floored.join(", "),
            if floored.len() == 1 { "it" } else { "them" }
        )));
    }
    if !t.rooted {
        return Err(Error::refused(format!(
            "{repo} has never published a root, so sealing it would leave \
             nothing anyone can verify. Delete it instead."
        )));
    }
    let seed_path = t.seed_path.clone().expect("Ready or Unloaded under a gated key dir");
    if !t.seed_on_disk {
        return Err(Error::refused(format!(
            "{repo}'s key is loaded but {} is not on disk, so there is no \
             seed here to shred.",
            seed_path.display()
        )));
    }
    let meta = snap
        .repos
        .iter()
        .find(|r| r.name == repo)
        .and_then(|r| r.root.as_ref())
        .map(|p| p.join("metadata"))
        .expect("rooted implies a root");
    // A public repo's heartbeat re-signs its timestamp every six hours with
    // this key; sealing one would let every client's copy expire in four days.
    let root = repo_server::latest_trusted_root(&meta)?;
    let keyids = |role| root.role(role).map(|r| r.keyids.clone()).unwrap_or_default();
    let clerk = keyids(pkg_tuf::RoleName::Timestamp);
    if !keyids(pkg_tuf::RoleName::Root).iter().any(|k| clerk.contains(k)) {
        return Err(Error::refused(format!(
            "{repo} is public: its root key is offline and its clerk keeps the \
             timestamp fresh. Sealing it would expire it for every client."
        )));
    }
    let ts = meta.join("timestamp.json");
    let timestamp = std::fs::read(&ts)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["signed"]["version"].as_u64())
        .ok_or_else(|| {
            Error::refused(format!("{} is missing or unreadable.", ts.display()))
        })?;
    let dir = seed_path
        .parent()
        .ok_or_else(|| Error::refused(format!("{} has no parent", seed_path.display())))?;
    let owner = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).map_err(|e| Error::io(dir, e))?.uid()
    };
    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 && euid != owner {
        return Err(Error::refused(format!(
            "{} is owned by uid {owner}, and this process is uid {euid}. \
             Re-run under sudo.",
            dir.display()
        )));
    }
    Ok(SealPlan {
        repo: repo.to_string(),
        seed_path,
        timestamp,
    })
}

/// Overwrite the seed, unlink it, reload trust. Irreversible by design.
pub fn seal(plan: &SealPlan, api: &dyn LayoutApi) -> Result<SealOutcome, Error> {
    let p = &plan.seed_path;
    let shred = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).open(p)?;
        let len = f.metadata()?.len() as usize;
        f.write_all(&vec![0u8; len])?;
        f.sync_all()?;
        drop(f);
        std::fs::remove_file(p)
    })();
    shred.map_err(|e| Error::io(p, e))?;
    let after = api.reload_trust().map_err(|e| {
        Error::refused(format!(
            "{} is gone, but reload-trust failed, so the daemon still holds \
             {}'s key in memory until it reloads or restarts: {e}",
            p.display(),
            plan.repo
        ))
    })?;
    let sealed = survey(&after)
        .iter()
        .any(|t| t.name == plan.repo && t.need() == Need::Sealed);
    Ok(SealOutcome {
        repo: plan.repo.clone(),
        seed_path: p.clone(),
        sealed,
    })
}

/// `reload-trust` on its own, for a seed already on disk.
pub fn reload(api: &dyn LayoutApi) -> Result<Vec<RepoTrust>, Error> {
    Ok(survey(&api.reload_trust()?))
}

fn fchown(f: &std::fs::File, (uid, gid): (u32, u32)) -> std::io::Result<()> {
    std::os::unix::fs::fchown(f, Some(uid), Some(gid))
}
