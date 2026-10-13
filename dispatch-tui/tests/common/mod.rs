#![allow(dead_code)]

use dispatch_tui::client::{
    Converge, InFlight, LayoutApi, MaintApi, RepoCreate, RepoPatch, RoundOutcome, Snapshot,
};
use dispatch_tui::error::Error;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use std::cell::RefCell;
use std::path::PathBuf;

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

pub fn regular(path: &str, mode: u32, sha256: String, size: u64) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode,
        sha256,
        size,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

/// An unsigned x86_64 manifest; callers adjust payload size or license where it matters.
pub fn manifest(
    name: &str,
    subpkg: &str,
    version: &str,
    release: u32,
    payload_sha: String,
    files: Vec<FileEntry>,
) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: payload_sha,
            size: 1,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files,
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn empty_snapshot() -> Snapshot {
    serde_json::from_str(r#"{"registries":[],"repos":[]}"#).expect("empty snapshot")
}

/// A MaintApi that records every call as "<verb> <args>" and can fail one verb.
pub struct Fake {
    pub calls: RefCell<Vec<String>>,
    outcome: Option<RoundOutcome>,
    fail: Option<(&'static str, usize, u16)>,
}

impl Fake {
    pub fn new() -> Fake {
        Fake {
            calls: RefCell::new(Vec::new()),
            outcome: None,
            fail: None,
        }
    }

    pub fn failing_round(mut self, o: RoundOutcome) -> Fake {
        self.outcome = Some(o);
        self
    }

    /// Fail `verb` with HTTP `status` once `after` earlier calls to it have succeeded.
    pub fn fail_on(mut self, verb: &'static str, after: usize, status: u16) -> Fake {
        self.fail = Some((verb, after, status));
        self
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn record(&self, verb: &str, line: String) -> Result<(), Error> {
        let prior = self
            .calls
            .borrow()
            .iter()
            .filter(|c| c.split(' ').next() == Some(verb))
            .count();
        self.calls.borrow_mut().push(line);
        match self.fail {
            Some((v, after, status)) if v == verb && prior >= after => Err(Error::Api {
                method: "FAKE".into(),
                path: verb.into(),
                status,
                body: format!("{verb} refused by the fake"),
            }),
            _ => Ok(()),
        }
    }
}

impl LayoutApi for Fake {
    fn snapshot(&self) -> Result<Snapshot, Error> {
        Ok(empty_snapshot())
    }
    fn reload_trust(&self) -> Result<Snapshot, Error> {
        unreachable!("no maint or bless path reloads trust")
    }
    fn install_root(&self, _: &str, _: &[u8]) -> Result<dispatch_tui::client::RootInstalled, Error> {
        unreachable!("no maint or bless path installs a root")
    }
}

impl MaintApi for Fake {
    fn as_layout(&self) -> &dyn LayoutApi {
        self
    }
    fn in_flight(&self) -> Result<Vec<InFlight>, Error> {
        Ok(Vec::new())
    }
    fn converge_status(&self) -> Result<Vec<Converge>, Error> {
        Ok(Vec::new())
    }
    fn patch_repo(&self, name: &str, p: &RepoPatch, force: bool) -> Result<Snapshot, Error> {
        let floor = p
            .buildroot_repo
            .clone()
            .flatten()
            .unwrap_or_else(|| "-".into());
        let force = if force { " force" } else { "" };
        self.record("patch", format!("patch {name} {floor}{force}"))?;
        Ok(empty_snapshot())
    }
    fn delete_repo(&self, name: &str, force: bool) -> Result<Snapshot, Error> {
        let force = if force { " force" } else { "" };
        self.record("delete", format!("delete {name}{force}"))?;
        Ok(empty_snapshot())
    }
    fn create_repo(&self, new: &RepoCreate) -> Result<Snapshot, Error> {
        self.record(
            "create",
            format!(
                "create {} realizes={:?} primary={}",
                new.name, new.realizes, new.primary
            ),
        )?;
        Ok(empty_snapshot())
    }
    fn round(&self, registry: &str, s1: &str, s2: &str) -> Result<RoundOutcome, Error> {
        self.record("round", format!("round {registry} {s1} {s2}"))?;
        Ok(self.outcome.clone().unwrap_or(RoundOutcome::FixedPoint {
            total: 2,
            attestation: PathBuf::from("/repos/tip/attestations/01TEST.toml"),
        }))
    }
    fn cancel_run(&self, run: &str) -> Result<(), Error> {
        self.record("cancel", format!("cancel {run}"))
    }
}
