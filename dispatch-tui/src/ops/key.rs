//! Signing-key provisioning: the gated ceremony the layout API deliberately
//! cannot perform. See `docs/design/topology-store.md`, "Trust material --
//! gated": installing a key is a filesystem act, revoking one is `rm`, and
//! `reload-trust` is how either reaches the running daemon.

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
    /// The deployment gates no key directory, so this tool has no path to
    /// write to.
    Ungated,
}

impl RepoTrust {
    pub fn need(&self) -> Need {
        if self.federated {
            return Need::Mirror;
        }
        if self.has_signing_key {
            return Need::Ready;
        }
        match &self.seed_path {
            None => Need::Ungated,
            Some(_) if self.seed_on_disk => Need::Unloaded,
            Some(_) => Need::Unkeyed,
        }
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
    /// uid/gid the seed must end up owned by: whoever owns the key
    /// directory, which is the daemon's user. A root-created file is
    /// root-owned and mode 0600, which the daemon cannot read -- the
    /// failure looks exactly like no key at all.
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
        Need::Ready => {
            return Err(Error::refused(format!(
                "{repo} already has a signing key loaded. Rotating a live key \
                 is a different ceremony -- it has to enroll the new key in \
                 the repo's root before the old one stops being trusted, or \
                 every client breaks."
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
    let euid = unsafe { libc::geteuid() };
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

/// Mint the seed, install it, and make the daemon pick it up.
///
/// The seed reaches the file through a `Zeroizing` buffer and a
/// `create_new` temp file at 0600; it is never an argument, never on a
/// pipe, and never in the process's output.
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
    // Link rather than rename: `rename` replaces the destination without a
    // word, so a key installed in the window since preflight would be
    // destroyed here and the only copy of it lost. `link` fails EEXIST
    // instead, which is the outcome an operator can recover from.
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

    // The daemon's own answer, not ours. A reload that reports the repo
    // still unkeyed means the file did not take, and saying "installed" at
    // that point is how a repo ends up looking provisioned and silently
    // failing to publish.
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

/// `reload-trust` on its own, for a seed already on disk.
pub fn reload(api: &dyn LayoutApi) -> Result<Vec<RepoTrust>, Error> {
    Ok(survey(&api.reload_trust()?))
}

fn fchown(f: &std::fs::File, (uid, gid): (u32, u32)) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
