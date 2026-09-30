use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use compose_core::{
    Closure, Composer, CompositionOutput, Error, RepoIndex, TriggerMode, TriggerResults, compose,
};
use pkg_format::Manifest;
use pkg_resolve::Selected;
use pkg_sign::{PrivateKey, PublicKey};

mod fixtures;
use fixtures::{empty_repo, sample_manifest, signed_into_repo, untrusted_keypair};

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    WroteFiles,
    AppliedDrops,
    RanTriggers(TriggerMode),
    Finalized,
}

struct FakeComposer {
    phases: Rc<RefCell<Vec<Phase>>>,
    write_err: Option<&'static str>,
    drops_err: Option<&'static str>,
    triggers_err: Option<&'static str>,
    finalize_err: Option<&'static str>,
}

impl FakeComposer {
    fn ok() -> Self {
        Self {
            phases: Rc::new(RefCell::new(Vec::new())),
            write_err: None,
            drops_err: None,
            triggers_err: None,
            finalize_err: None,
        }
    }

    fn phases(&self) -> Rc<RefCell<Vec<Phase>>> {
        Rc::clone(&self.phases)
    }
}

impl Composer for FakeComposer {
    fn write_files(&mut self, _: &Closure) -> Result<(), Error> {
        if let Some(m) = self.write_err {
            return Err(Error::Backend(m.into()));
        }
        self.phases.borrow_mut().push(Phase::WroteFiles);
        Ok(())
    }

    fn apply_drops(&mut self, _: &Closure) -> Result<(), Error> {
        if let Some(m) = self.drops_err {
            return Err(Error::Backend(m.into()));
        }
        self.phases.borrow_mut().push(Phase::AppliedDrops);
        Ok(())
    }

    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error> {
        if let Some(m) = self.triggers_err {
            return Err(Error::Backend(m.into()));
        }
        self.phases.borrow_mut().push(Phase::RanTriggers(mode));
        Ok(TriggerResults::default())
    }

    fn finalize(self) -> Result<CompositionOutput, Error> {
        if let Some(m) = self.finalize_err {
            return Err(Error::Backend(m.into()));
        }
        self.phases.borrow_mut().push(Phase::Finalized);
        Ok(CompositionOutput {
            artifact: PathBuf::from("/fake/artifact"),
            triggers: TriggerResults::default(),
        })
    }
}

fn install_closure(sel: Selected) -> Closure {
    Closure {
        install: vec![sel],
        ..Closure::default()
    }
}

#[test]
fn pipeline_runs_methods_in_documented_order() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let out = compose(
        composer,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap();
    assert_eq!(out.artifact, PathBuf::from("/fake/artifact"));
    assert_eq!(
        *phases.borrow(),
        vec![
            Phase::WroteFiles,
            Phase::AppliedDrops,
            Phase::RanTriggers(TriggerMode::Prebake),
            Phase::Finalized,
        ]
    );
}

#[test]
fn empty_closure_runs_through_pipeline_with_no_repo_lookups() {
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let out = compose(
        composer,
        Closure::default(),
        TriggerMode::Online,
        &empty_repo(),
        &[],
    )
    .unwrap();
    assert_eq!(out.artifact, PathBuf::from("/fake/artifact"));
    assert_eq!(
        *phases.borrow(),
        vec![
            Phase::WroteFiles,
            Phase::AppliedDrops,
            Phase::RanTriggers(TriggerMode::Online),
            Phase::Finalized,
        ]
    );
}

#[test]
fn write_files_failure_aborts_before_drops() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let mut composer = FakeComposer::ok();
    composer.write_err = Some("rootfs full");
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel),
        TriggerMode::Online,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert!(phases.borrow().is_empty());
}

#[test]
fn drops_failure_aborts_before_triggers() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let mut composer = FakeComposer::ok();
    composer.drops_err = Some("tmpfiles fragment rejected");
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(*phases.borrow(), vec![Phase::WroteFiles]);
}

#[test]
fn triggers_failure_aborts_before_finalize() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let mut composer = FakeComposer::ok();
    composer.triggers_err = Some("ldconfig non-zero");
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(
        *phases.borrow(),
        vec![Phase::WroteFiles, Phase::AppliedDrops]
    );
}

#[test]
fn finalize_failure_propagates() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let mut composer = FakeComposer::ok();
    composer.finalize_err = Some("signature emit failed");
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::Backend(_)));
    assert_eq!(
        *phases.borrow(),
        vec![
            Phase::WroteFiles,
            Phase::AppliedDrops,
            Phase::RanTriggers(TriggerMode::Prebake),
        ]
    );
}

#[test]
fn online_mode_threads_through_to_run_triggers() {
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    compose(
        composer,
        install_closure(sel),
        TriggerMode::Online,
        &repo,
        &[pk],
    )
    .unwrap();
    assert!(matches!(
        phases.borrow()[2],
        Phase::RanTriggers(TriggerMode::Online)
    ));
}

#[test]
fn upgrade_new_side_is_verified() {
    let (pk, sk) = pkg_sign::generate();
    let (sel_old, mut repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let (sel_new, _) = signed_into_existing_repo(&mut repo, &sk, sample_manifest("hello", "2.0.0"));
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let closure = Closure {
        upgrade: vec![(sel_old, sel_new)],
        ..Closure::default()
    };
    compose(composer, closure, TriggerMode::Prebake, &repo, &[pk]).unwrap();
    assert_eq!(phases.borrow().len(), 4);
}

#[test]
fn unknown_manifest_aborts_with_manifest_missing() {
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let sel = Selected::new(
        pkg_resolve::PackageId {
            name: "ghost".into(),
            subpkg: "bin".into(),
        },
        "1.0.0",
        1,
        "aa".repeat(32),
    );
    let err = compose(
        composer,
        install_closure(sel.clone()),
        TriggerMode::Prebake,
        &empty_repo(),
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, Error::ManifestMissing(ref s) if s == &sel));
    assert!(phases.borrow().is_empty());
}

#[test]
fn untrusted_signing_key_aborts_with_signature_untrusted() {
    let (_trusted_pk, _) = pkg_sign::generate();
    let (untrusted_pk, untrusted_sk) = untrusted_keypair();
    let (sel, repo) = signed_into_repo(&untrusted_sk, sample_manifest("hello", "1.0.0"));
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel.clone()),
        TriggerMode::Prebake,
        &repo,
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, Error::SignatureUntrusted(ref s) if s == &sel));
    assert!(phases.borrow().is_empty());
    let _ = untrusted_pk;
}

#[test]
fn tampered_signature_aborts_with_signature_invalid() {
    let (pk, sk) = pkg_sign::generate();
    let manifest = fixtures::tampered_after_signing(&sk, sample_manifest("hello", "1.0.0"));
    let mut repo = RepoIndex::new();
    let sel = Selected::from_manifest(&manifest);
    repo.insert(manifest);
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel.clone()),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::SignatureInvalid { selected: ref s, .. } if s == &sel));
    assert!(phases.borrow().is_empty());
}

#[test]
fn malformed_signature_value_hex_aborts_with_signature_invalid() {
    let (pk, sk) = pkg_sign::generate();
    let mut manifest = sample_manifest("hello", "1.0.0");
    fixtures::sign_in_place(&sk, &mut manifest);
    manifest.signature.value = "zz".repeat(64);
    let sel = Selected::from_manifest(&manifest);
    let mut repo = RepoIndex::new();
    repo.insert(manifest);
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel.clone()),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::SignatureInvalid { selected: ref s, .. } if s == &sel));
    assert!(phases.borrow().is_empty());
}

#[test]
fn malformed_public_key_hex_aborts_with_signature_invalid() {
    let (pk, sk) = pkg_sign::generate();
    let mut manifest = sample_manifest("hello", "1.0.0");
    fixtures::sign_in_place(&sk, &mut manifest);
    manifest.signature.public_key = "zz".repeat(32);
    let sel = Selected::from_manifest(&manifest);
    let mut repo = RepoIndex::new();
    repo.insert(manifest);
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let err = compose(
        composer,
        install_closure(sel.clone()),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap_err();
    assert!(matches!(err, Error::SignatureInvalid { selected: ref s, .. } if s == &sel));
    assert!(phases.borrow().is_empty());
}

#[test]
fn finalize_returning_populated_triggers_is_not_overridden() {
    use compose_core::TriggerResult as TR;
    use triggers_runner::ExecStatus;
    // A composer whose finalize fabricates a trigger result. The
    // pipeline's "override if empty" branch must not clobber it.
    struct FinalizeCarriesTriggers;
    impl Composer for FinalizeCarriesTriggers {
        fn write_files(&mut self, _: &Closure) -> Result<(), Error> { Ok(()) }
        fn apply_drops(&mut self, _: &Closure) -> Result<(), Error> { Ok(()) }
        fn run_triggers(&mut self, _: TriggerMode) -> Result<TriggerResults, Error> {
            Ok(TriggerResults::default())
        }
        fn finalize(self) -> Result<CompositionOutput, Error> {
            Ok(CompositionOutput {
                artifact: PathBuf::from("/sealed"),
                triggers: TriggerResults {
                    results: vec![TR {
                        rule_name: "from-finalize".into(),
                        argv: vec!["/bin/true".into()],
                        status: ExecStatus::Success,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        duration: std::time::Duration::from_millis(0),
                    }],
                },
            })
        }
    }
    let (pk, sk) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk, sample_manifest("hello", "1.0.0"));
    let out = compose(
        FinalizeCarriesTriggers,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .unwrap();
    assert_eq!(out.triggers.results.len(), 1);
    assert_eq!(out.triggers.results[0].rule_name, "from-finalize");
}

#[test]
fn trust_anchor_with_multiple_keys_accepts_any() {
    let (pk_a, _) = pkg_sign::generate();
    let (pk_b, sk_b) = pkg_sign::generate();
    let (pk_c, _) = pkg_sign::generate();
    let (sel, repo) = signed_into_repo(&sk_b, sample_manifest("hello", "1.0.0"));
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    compose(
        composer,
        install_closure(sel),
        TriggerMode::Prebake,
        &repo,
        &[pk_a, pk_b, pk_c],
    )
    .unwrap();
    assert_eq!(phases.borrow().len(), 4);
}

#[test]
fn trigger_mode_equality_and_copy() {
    let a = TriggerMode::Online;
    let b = a;
    assert_eq!(a, b);
    assert_ne!(TriggerMode::Online, TriggerMode::Prebake);
}

#[test]
fn error_manifest_missing_renders_with_selected() {
    let sel = Selected::new(
        pkg_resolve::PackageId {
            name: "x".into(),
            subpkg: "bin".into(),
        },
        "1.0.0",
        1,
        "bb".repeat(32),
    );
    let e = Error::ManifestMissing(sel);
    let rendered = format!("{e}");
    assert!(rendered.contains("manifest missing"));
    assert!(rendered.contains("x"));
}

#[test]
fn error_signature_untrusted_renders_with_selected() {
    let sel = Selected::new(
        pkg_resolve::PackageId {
            name: "y".into(),
            subpkg: "bin".into(),
        },
        "2.0.0",
        2,
        "cc".repeat(32),
    );
    let e = Error::SignatureUntrusted(sel);
    let rendered = format!("{e}");
    assert!(rendered.contains("untrusted"));
    assert!(rendered.contains("y"));
}

#[test]
fn error_backend_carries_source() {
    let inner: Box<dyn std::error::Error + Send + Sync> =
        Box::new(std::io::Error::other("write rejected"));
    let e = Error::Backend(inner);
    let rendered = format!("{e}");
    assert!(rendered.contains("backend error"));
}

#[test]
fn the_selected_release_is_verified_not_a_same_version_sibling() {
    let (pk, sk) = pkg_sign::generate();
    let (_, other_sk) = untrusted_keypair();
    let mut repo = RepoIndex::new();
    let first = sample_manifest("hello", "1.0.0");
    let mut second = sample_manifest("hello", "1.0.0");
    second.package.release = 2;
    second.payload.sha256 = "22".repeat(32);
    signed_into_existing_repo(&mut repo, &other_sk, first);
    let (sel, ()) = signed_into_existing_repo(&mut repo, &sk, second);
    compose(FakeComposer::ok(), install_closure(sel), TriggerMode::Prebake, &repo, &[pk])
        .expect("the selected candidate is signed by a trusted key");
}

fn signed_into_existing_repo(
    repo: &mut RepoIndex,
    sk: &PrivateKey,
    mut manifest: Manifest,
) -> (Selected, ()) {
    fixtures::sign_in_place(sk, &mut manifest);
    let sel = Selected::from_manifest(&manifest);
    repo.insert(manifest);
    (sel, ())
}

// Compile-time check that PublicKey/PrivateKey can be threaded; keeps
// the unused-import linter happy across the fixture surface.
fn _typecheck(_p: PublicKey, _s: PrivateKey) {}
