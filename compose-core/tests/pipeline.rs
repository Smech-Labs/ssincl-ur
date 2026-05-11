use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use compose_core::{
    Closure, Composer, CompositionOutput, Error, TriggerMode, TriggerResults, compose,
};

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
            return Err(Error::Verify(m.into()));
        }
        self.phases.borrow_mut().push(Phase::WroteFiles);
        Ok(())
    }

    fn apply_drops(&mut self, _: &Closure) -> Result<(), Error> {
        if let Some(m) = self.drops_err {
            return Err(Error::Verify(m.into()));
        }
        self.phases.borrow_mut().push(Phase::AppliedDrops);
        Ok(())
    }

    fn run_triggers(&mut self, mode: TriggerMode) -> Result<TriggerResults, Error> {
        if let Some(m) = self.triggers_err {
            return Err(Error::Verify(m.into()));
        }
        self.phases.borrow_mut().push(Phase::RanTriggers(mode));
        Ok(TriggerResults::default())
    }

    fn finalize(self) -> Result<CompositionOutput, Error> {
        if let Some(m) = self.finalize_err {
            return Err(Error::Verify(m.into()));
        }
        self.phases.borrow_mut().push(Phase::Finalized);
        Ok(CompositionOutput {
            artifact: PathBuf::from("/fake/artifact"),
            triggers: TriggerResults::default(),
        })
    }
}

fn empty_closure() -> Closure {
    Closure::default()
}

#[test]
fn pipeline_runs_methods_in_documented_order() {
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    let out = compose(composer, empty_closure(), TriggerMode::Prebake).unwrap();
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
fn write_files_failure_aborts_before_drops() {
    let mut composer = FakeComposer::ok();
    composer.write_err = Some("manifest sig invalid");
    let phases = composer.phases();
    let err = compose(composer, empty_closure(), TriggerMode::Online).unwrap_err();
    assert!(matches!(err, Error::Verify(ref s) if s == "manifest sig invalid"));
    assert!(phases.borrow().is_empty());
}

#[test]
fn drops_failure_aborts_before_triggers() {
    let mut composer = FakeComposer::ok();
    composer.drops_err = Some("tmpfiles fragment rejected");
    let phases = composer.phases();
    let err = compose(composer, empty_closure(), TriggerMode::Prebake).unwrap_err();
    assert!(matches!(err, Error::Verify(_)));
    assert_eq!(*phases.borrow(), vec![Phase::WroteFiles]);
}

#[test]
fn triggers_failure_aborts_before_finalize() {
    let mut composer = FakeComposer::ok();
    composer.triggers_err = Some("ldconfig non-zero");
    let phases = composer.phases();
    let err = compose(composer, empty_closure(), TriggerMode::Prebake).unwrap_err();
    assert!(matches!(err, Error::Verify(_)));
    assert_eq!(
        *phases.borrow(),
        vec![Phase::WroteFiles, Phase::AppliedDrops]
    );
}

#[test]
fn finalize_failure_propagates() {
    let mut composer = FakeComposer::ok();
    composer.finalize_err = Some("signature emit failed");
    let phases = composer.phases();
    let err = compose(composer, empty_closure(), TriggerMode::Prebake).unwrap_err();
    assert!(matches!(err, Error::Verify(_)));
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
    let composer = FakeComposer::ok();
    let phases = composer.phases();
    compose(composer, empty_closure(), TriggerMode::Online).unwrap();
    assert!(matches!(
        phases.borrow()[2],
        Phase::RanTriggers(TriggerMode::Online)
    ));
}

#[test]
fn trigger_mode_equality_and_copy() {
    let a = TriggerMode::Online;
    let b = a;
    assert_eq!(a, b);
    assert_ne!(TriggerMode::Online, TriggerMode::Prebake);
}

#[test]
fn error_not_implemented_renders_marker_phrase() {
    let e = Error::NotImplemented("fetch+verify");
    let rendered = format!("{e}");
    assert!(rendered.contains("not yet implemented"));
    assert!(rendered.contains("fetch+verify"));
}

#[test]
fn error_verify_renders_message() {
    let e = Error::Verify("hash mismatch".into());
    let rendered = format!("{e}");
    assert!(rendered.contains("verification failed"));
    assert!(rendered.contains("hash mismatch"));
}

#[test]
fn error_backend_carries_source() {
    let inner: Box<dyn std::error::Error + Send + Sync> =
        Box::new(std::io::Error::other("write rejected"));
    let e = Error::Backend(inner);
    let rendered = format!("{e}");
    assert!(rendered.contains("backend error"));
}
