//! Bootstrap rebuild round driver.
//!
//! `bootstrap-rebuild.md` defines a round as: build the bootstrap
//! subset against stage0 (stage1), then build it again against stage1's
//! outputs (stage2), then fixed-point-check stage1 == stage2 and, on a
//! pass, emit a signed attestation. The building itself is the
//! dispatcher's existing convergence loop -- a bootstrap round is two
//! registries (the stage1 leg, output `bootstrap-stage1`, buildroot
//! `stage0`; the stage2 leg, output `bootstrap-stage2`, buildroot
//! `bootstrap-stage1`) that convergence drives to completion.
//!
//! This module is the orchestration *around* that build loop: it gates
//! stage2 on stage1 being complete and closed, then verifies the fixed
//! point and attests. [`run_round`] is pure over the [`RoundEnv`] seam,
//! so the sequencing -- which check fails the round, in what order --
//! is unit-tested with fakes. [`DispatcherRoundEnv`] is the live
//! implementation over a loaded registry, the configured stage repos,
//! and the Attestation-role signer.
//!
//! The driver is idempotent and safe to call repeatedly: until both
//! stages are converged it reports progress and does nothing else, so a
//! poller (an operator, a future scheduled trigger) can call it on a
//! cadence. It is deliberately NOT wired into the daemon's convergence
//! tick -- starting a round is an operator decision, like enabling a
//! service.

use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use serde::Serialize;

use crate::Error;
use fixed_point::{FixedPoint, compare};

/// How far a stage's registry has converged against its output repo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StageProgress {
    pub built: usize,
    /// Recipes not yet built at current N-V-R (buildable now + blocked).
    pub remaining: usize,
}

impl StageProgress {
    pub fn complete(&self) -> bool {
        self.remaining == 0
    }
}

/// The terminal (or pending) state of one round evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum RoundOutcome {
    /// Stage1 has not finished building. Nothing to verify yet.
    Stage1Incomplete(StageProgress),
    /// Stage1 built but its closure escapes the registry (P2 closed-set
    /// gate). The round cannot proceed to stage2; the registry is not
    /// self-hosting against its own outputs.
    NotClosed(String),
    /// Stage1 is closed; stage2 has not finished building.
    Stage2Incomplete(StageProgress),
    /// Both stages are complete but neither holds a manifest. Refused,
    /// never attested: an empty comparison proves nothing.
    NothingToCompare {},
    /// Both stages built but they diverge: not a fixed point.
    Diverged { fail_count: usize, report: String },
    /// stage1 == stage2. An attestation was written at this path.
    FixedPoint { total: usize, attestation: PathBuf },
}

impl RoundOutcome {
    /// One-line operator summary for a log or an API field.
    pub fn summary(&self) -> String {
        match self {
            RoundOutcome::Stage1Incomplete(p) => {
                format!("stage1 building: {} built, {} remaining", p.built, p.remaining)
            }
            RoundOutcome::NotClosed(_) => {
                "stage1 closure escapes the registry (not self-hosting)".to_string()
            }
            RoundOutcome::Stage2Incomplete(p) => {
                format!("stage2 building: {} built, {} remaining", p.built, p.remaining)
            }
            RoundOutcome::NothingToCompare {} => {
                "fixed-point REFUSED: nothing to compare (both stages empty)".to_string()
            }
            RoundOutcome::Diverged { fail_count, .. } => {
                format!("fixed-point FAILED: {fail_count} target(s) diverged")
            }
            RoundOutcome::FixedPoint { total, .. } => {
                format!("fixed-point PASSED over {total} targets")
            }
        }
    }
}

/// The seam the round driver runs over. Splitting this out keeps the
/// sequencing (which gate fails the round, and in what order) testable
/// with fakes, away from filesystem state and signing keys.
pub trait RoundEnv {
    fn stage1_progress(&self) -> Result<StageProgress, Error>;
    fn stage2_progress(&self) -> Result<StageProgress, Error>;
    /// P2 closed-set gate against the stage1 outputs.
    fn check_stage1_closed(&self) -> Result<(), Error>;
    fn stage1_manifests(&self) -> Result<Vec<Manifest>, Error>;
    fn stage2_manifests(&self) -> Result<Vec<Manifest>, Error>;
    /// Write the signed attestation for a passing round; returns its
    /// path. `witness` is the stage2 manifest set.
    fn emit_attestation(
        &self,
        fixed_point: &FixedPoint,
        witness: &[Manifest],
    ) -> Result<PathBuf, Error>;
}

/// Evaluate one round. Gates in the order the doc specifies: stage1
/// must finish and be closed before stage2 is even consulted, and the
/// fixed point is checked only once both stages are complete. Returns
/// the outcome; the only side effect is the attestation write on a
/// passing round (delegated to the env).
pub fn run_round(env: &dyn RoundEnv) -> Result<RoundOutcome, Error> {
    let s1 = env.stage1_progress()?;
    if !s1.complete() {
        return Ok(RoundOutcome::Stage1Incomplete(s1));
    }

    // P2 gate: a registry whose closure escapes its own outputs is not
    // self-hosting; fail before spending a stage2 build.
    if let Err(e) = env.check_stage1_closed() {
        return Ok(RoundOutcome::NotClosed(e.to_string()));
    }

    let s2 = env.stage2_progress()?;
    if !s2.complete() {
        return Ok(RoundOutcome::Stage2Incomplete(s2));
    }

    let m1 = env.stage1_manifests()?;
    let m2 = env.stage2_manifests()?;
    if m1.is_empty() && m2.is_empty() {
        return Ok(RoundOutcome::NothingToCompare {});
    }
    let fp = compare(&m1, &m2);
    if !fp.passed() {
        return Ok(RoundOutcome::Diverged {
            fail_count: fp.fail_count(),
            report: fp.report(),
        });
    }

    let attestation = env.emit_attestation(&fp, &m2)?;
    Ok(RoundOutcome::FixedPoint {
        total: fp.total,
        attestation,
    })
}

/// Live [`RoundEnv`] over the dispatcher's loaded registry, configured
/// stage repos, and signer. The bootstrap subset's recipes are shared
/// across the two legs (same `registry`); only the buildroot and output
/// repos differ, which is config, not recipe state -- so one loaded
/// registry checks against both stage outputs.
pub struct DispatcherRoundEnv<'a> {
    pub registry: &'a autobuilder_deps::Registry,
    pub registry_name: &'a str,
    pub registry_sha: &'a str,
    pub stage_repos: &'a [crate::config::StageRepoConfig],
    pub stage1_repo: &'a str,
    pub stage2_repo: &'a str,
    pub arch: &'a str,
    pub signer: &'a dyn crate::signing::SigningService,
    pub attestation_pubkey: [u8; 32],
}

impl<'a> DispatcherRoundEnv<'a> {
    fn repo_root(&self, name: &str) -> Result<&Path, Error> {
        self.stage_repos
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.root.as_path())
            .ok_or_else(|| Error::StageRepoUnknown(name.to_string()))
    }

    fn progress(&self, repo: &str) -> Result<StageProgress, Error> {
        let root = self.repo_root(repo)?;
        // The buildroot round forges the base registry, which consumes
        // nothing -- no overlay repos to relax convergence against.
        let plan = crate::convergence::plan_registry(self.registry, root, self.arch, &[]);
        Ok(StageProgress {
            built: plan.built.len(),
            remaining: plan.buildable.len() + plan.blocked.len(),
        })
    }
}

impl RoundEnv for DispatcherRoundEnv<'_> {
    fn stage1_progress(&self) -> Result<StageProgress, Error> {
        self.progress(self.stage1_repo)
    }

    fn stage2_progress(&self) -> Result<StageProgress, Error> {
        self.progress(self.stage2_repo)
    }

    fn check_stage1_closed(&self) -> Result<(), Error> {
        crate::closed_check::check_round_closed(self.registry, self.stage_repos, self.stage1_repo)
    }

    fn stage1_manifests(&self) -> Result<Vec<Manifest>, Error> {
        crate::closed_check::read_repo_manifests(self.repo_root(self.stage1_repo)?)
    }

    fn stage2_manifests(&self) -> Result<Vec<Manifest>, Error> {
        crate::closed_check::read_repo_manifests(self.repo_root(self.stage2_repo)?)
    }

    fn emit_attestation(
        &self,
        fixed_point: &FixedPoint,
        witness: &[Manifest],
    ) -> Result<PathBuf, Error> {
        let witness_root = self.repo_root(self.stage2_repo)?;
        let round_id = ulid::Ulid::new().to_string();
        let finished_at = crate::clock::now_rfc3339();
        let input = crate::attestation::AttestationInput {
            round_id: &round_id,
            finished_at: &finished_at,
            registry: self.registry_name,
            registry_sha: self.registry_sha,
            stage1_repo: self.stage1_repo,
            stage2_repo: self.stage2_repo,
            stage1_root: &tuf_root_hash(self.repo_root(self.stage1_repo)?),
            stage2_root: &tuf_root_hash(witness_root),
            witness_manifests: witness,
            fixed_point,
            attestation_pubkey: self.attestation_pubkey,
        };
        crate::attestation::emit(&input, self.signer, witness_root)
    }
}

/// SHA-256 of a stage repo's TUF `metadata/1.root.json`, or `""` when
/// the repo carries no TUF metadata (dev-mode repos may not). Best
/// effort: a read error is recorded as the empty hash, never a round
/// failure -- the attestation's trust value is the signature over its
/// own body, not this provenance field.
fn tuf_root_hash(repo_root: &Path) -> String {
    use sha2::{Digest, Sha256};
    let path = repo_root.join("metadata").join("1.root.json");
    match std::fs::read(&path) {
        Ok(bytes) => hex::encode(Sha256::digest(&bytes)),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_format::{
        Deps, Drops, FileEntry, License, Meta, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature,
    };
    use std::cell::Cell;

    fn manifest(name: &str, payload: &str) -> Manifest {
        Manifest {
            meta: Meta::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "sha256".into(),
                sha256: payload.into(),
                size: 1,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/bin/{name}"),
                mode: 0o755,
                sha256: "ff".into(),
                size: 1,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "ab".into(),
                value: "cd".into(),
            },
        }
    }

    #[derive(Default)]
    struct FakeEnv {
        s1: StageProgress,
        s2: StageProgress,
        closed: bool,
        m1: Vec<Manifest>,
        m2: Vec<Manifest>,
        attested: Cell<bool>,
    }

    impl Default for StageProgress {
        fn default() -> Self {
            StageProgress { built: 0, remaining: 0 }
        }
    }

    impl RoundEnv for FakeEnv {
        fn stage1_progress(&self) -> Result<StageProgress, Error> {
            Ok(self.s1)
        }
        fn stage2_progress(&self) -> Result<StageProgress, Error> {
            Ok(self.s2)
        }
        fn check_stage1_closed(&self) -> Result<(), Error> {
            if self.closed {
                Ok(())
            } else {
                Err(Error::ClosedCheck { message: "escape: foo -> libbar".into() })
            }
        }
        fn stage1_manifests(&self) -> Result<Vec<Manifest>, Error> {
            Ok(self.m1.clone())
        }
        fn stage2_manifests(&self) -> Result<Vec<Manifest>, Error> {
            Ok(self.m2.clone())
        }
        fn emit_attestation(
            &self,
            _fp: &FixedPoint,
            _witness: &[Manifest],
        ) -> Result<PathBuf, Error> {
            self.attested.set(true);
            Ok(PathBuf::from("/repo/bootstrap-stage2/attestations/01J.toml"))
        }
    }

    #[test]
    fn stage1_incomplete_short_circuits_before_closed_check() {
        let env = FakeEnv {
            s1: StageProgress { built: 3, remaining: 2 },
            closed: false, // would fail if reached
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        assert!(matches!(out, RoundOutcome::Stage1Incomplete(p) if p.remaining == 2));
        assert!(!env.attested.get());
    }

    #[test]
    fn closed_check_gates_before_stage2() {
        let env = FakeEnv {
            s1: StageProgress { built: 5, remaining: 0 },
            s2: StageProgress { built: 0, remaining: 5 }, // not consulted
            closed: false,
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        assert!(matches!(out, RoundOutcome::NotClosed(_)));
    }

    #[test]
    fn stage2_incomplete_after_stage1_closed() {
        let env = FakeEnv {
            s1: StageProgress { built: 5, remaining: 0 },
            s2: StageProgress { built: 2, remaining: 3 },
            closed: true,
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        assert!(matches!(out, RoundOutcome::Stage2Incomplete(p) if p.remaining == 3));
        assert!(!env.attested.get());
    }

    #[test]
    fn divergence_fails_the_round_and_does_not_attest() {
        let env = FakeEnv {
            s1: StageProgress { built: 1, remaining: 0 },
            s2: StageProgress { built: 1, remaining: 0 },
            closed: true,
            m1: vec![manifest("gcc", "p1")],
            m2: vec![manifest("gcc", "p2")], // payload drift
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        match out {
            RoundOutcome::Diverged { fail_count, report } => {
                assert_eq!(fail_count, 1);
                assert!(report.contains("payload sha256: p1 -> p2"), "{report}");
            }
            other => panic!("expected divergence, got {other:?}"),
        }
        assert!(!env.attested.get());
    }

    #[test]
    fn fixed_point_attests() {
        let env = FakeEnv {
            s1: StageProgress { built: 2, remaining: 0 },
            s2: StageProgress { built: 2, remaining: 0 },
            closed: true,
            m1: vec![manifest("gcc", "p1"), manifest("bash", "p2")],
            m2: vec![manifest("gcc", "p1"), manifest("bash", "p2")],
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        assert!(matches!(out, RoundOutcome::FixedPoint { total: 2, .. }));
        assert!(env.attested.get());
        assert!(out.summary().contains("PASSED"));
    }

    #[test]
    fn an_empty_subset_is_refused_not_attested() {
        let env = FakeEnv {
            s1: StageProgress { built: 0, remaining: 0 },
            s2: StageProgress { built: 0, remaining: 0 },
            closed: true,
            ..Default::default()
        };
        let out = run_round(&env).unwrap();
        assert_eq!(out, RoundOutcome::NothingToCompare {});
        assert!(!env.attested.get());
        assert!(out.summary().contains("nothing to compare"), "{}", out.summary());
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            serde_json::json!({ "NothingToCompare": {} })
        );
    }

    struct LiveFixture {
        _dir: tempfile::TempDir,
        registry: autobuilder_deps::Registry,
        repos: Vec<crate::config::StageRepoConfig>,
        signer: crate::signing_hot::HotSigningService,
    }

    impl LiveFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let reg = dir.path().join("registry");
            std::fs::create_dir_all(reg.join("recipes/gcc")).unwrap();
            std::fs::write(
                reg.join("registry.toml"),
                "[registry]\nname = \"bootstrap\"\n\n[[recipe]]\npath = \"recipes/gcc\"\n",
            )
            .unwrap();
            std::fs::write(
                reg.join("recipes/gcc/recipe.toml"),
                format!(
                    "[recipe]\nname = \"gcc\"\nversion = \"1.0\"\nrelease = 1\n\
                     license_hint = \"MIT\"\n\n[[source]]\nname = \"main\"\n\
                     url = \"https://example.invalid/gcc.tar.gz\"\n\
                     sha256 = \"{}\"\nunpack_to = \".\"\n",
                    "0".repeat(64)
                ),
            )
            .unwrap();
            let registry = autobuilder_deps::load(&reg).unwrap();
            let repos = ["bootstrap-stage1", "bootstrap-stage2"]
                .iter()
                .map(|n| {
                    let root = dir.path().join(n);
                    std::fs::create_dir_all(root.join("pkgs")).unwrap();
                    crate::config::StageRepoConfig {
                        name: n.to_string(),
                        root,
                        ..Default::default()
                    }
                })
                .collect();
            let signer = crate::signing_hot::HotSigningService::new().with_attestation_seed([9u8; 32]);
            LiveFixture { _dir: dir, registry, repos, signer }
        }

        fn env<'a>(&'a self, stage1: &'a str) -> DispatcherRoundEnv<'a> {
            DispatcherRoundEnv {
                registry: &self.registry,
                registry_name: "bootstrap",
                registry_sha: "deadbeef",
                stage_repos: &self.repos,
                stage1_repo: stage1,
                stage2_repo: "bootstrap-stage2",
                arch: "x86_64",
                signer: &self.signer,
                attestation_pubkey: [0u8; 32],
            }
        }

        fn publish(&self, repo: usize, m: &Manifest) {
            let p = &m.package;
            let meta = repo_layout::pkgs_path(
                &self.repos[repo].root,
                &p.name,
                &p.subpkg,
                &p.version,
                p.release as u64,
                &p.arch,
            )
            .unwrap();
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(meta, pkg_format::write(m)).unwrap();
        }
    }

    fn gcc_bin() -> Manifest {
        let mut m = manifest("gcc", &"11".repeat(32));
        m.package.subpkg = "bin".into();
        m.payload.algorithm = "tar.zst".into();
        if let Some(pkg_format::FileEntry::Regular(f)) = m.files.first_mut() {
            f.sha256 = "22".repeat(32);
        }
        m.signature.public_key = "00".repeat(32);
        m.signature.value = "00".repeat(64);
        m
    }

    #[test]
    fn live_env_errors_on_an_unknown_stage_repo() {
        let fx = LiveFixture::new();
        assert!(matches!(run_round(&fx.env("ghost")), Err(Error::StageRepoUnknown(n)) if n == "ghost"));
    }

    #[test]
    fn live_env_reports_an_unbuilt_stage_as_incomplete() {
        let fx = LiveFixture::new();
        let out = run_round(&fx.env("bootstrap-stage1")).unwrap();
        assert_eq!(out, RoundOutcome::Stage1Incomplete(StageProgress { built: 0, remaining: 1 }));

        fx.publish(0, &gcc_bin());
        let out = run_round(&fx.env("bootstrap-stage1")).unwrap();
        assert_eq!(out, RoundOutcome::Stage2Incomplete(StageProgress { built: 0, remaining: 1 }));
    }

    #[test]
    fn live_env_attests_a_matching_pair_with_each_tuf_root_hash() {
        use sha2::{Digest, Sha256};
        let fx = LiveFixture::new();
        let mut roots = Vec::new();
        for (i, body) in [b"stage1-root".as_slice(), b"stage2-root".as_slice()].iter().enumerate() {
            fx.publish(i, &gcc_bin());
            let meta = fx.repos[i].root.join("metadata");
            std::fs::create_dir_all(&meta).unwrap();
            std::fs::write(meta.join("1.root.json"), body).unwrap();
            roots.push(hex::encode(Sha256::digest(body)));
        }

        let out = run_round(&fx.env("bootstrap-stage1")).unwrap();
        let RoundOutcome::FixedPoint { total, attestation } = out else {
            panic!("expected a fixed point, got {out:?}");
        };
        assert_eq!(total, 1);
        assert!(attestation.starts_with(fx.repos[1].root.join("attestations")));
        let doc: toml::Table = toml::from_str(&std::fs::read_to_string(&attestation).unwrap()).unwrap();
        assert_eq!(doc["verifier"]["stage1_root"].as_str(), Some(roots[0].as_str()));
        assert_eq!(doc["verifier"]["stage2_root"].as_str(), Some(roots[1].as_str()));
        assert_eq!(doc["attestation"]["recipes_total"].as_integer(), Some(1));
    }

    #[test]
    fn tuf_root_hash_is_the_sha256_of_root_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("metadata")).unwrap();
        std::fs::write(dir.path().join("metadata/1.root.json"), b"abc").unwrap();
        assert_eq!(
            tuf_root_hash(dir.path()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn tuf_root_hash_is_empty_when_absent() {
        let dir = std::env::temp_dir().join(format!("round-{}", ulid::Ulid::new()));
        assert_eq!(tuf_root_hash(&dir), "");
    }
}
