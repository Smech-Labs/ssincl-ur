//! Scaffold-level smoke tests: types build, surface is reachable,
//! every `Composer` method currently errors with `Unimplemented`.

use std::path::PathBuf;

use compose_oci::{open, push, write_image, Error, OciImage, OciLayout, RegistryRef};

#[test]
fn open_returns_composer_with_layout_and_no_registry() {
    let c = open(OciLayout::Merged);
    assert_eq!(c.layout, OciLayout::Merged);
    assert!(c.registry_target.is_none());
}

#[test]
fn write_image_is_unimplemented_in_scaffold() {
    let t = tempfile::tempdir().unwrap();
    let img = OciImage {
        path: PathBuf::from("/dev/null"),
    };
    let r = write_image(&img, t.path());
    assert!(matches!(r, Err(Error::Unimplemented(_))));
}

#[test]
fn push_is_unimplemented_in_scaffold() {
    let img = OciImage {
        path: PathBuf::from("/dev/null"),
    };
    let r = push(&img, &RegistryRef("example.com/u/x:t".to_string()));
    assert!(matches!(r, Err(Error::Unimplemented(_))));
}

#[test]
fn composer_methods_are_unimplemented_in_scaffold() {
    use compose_core::{Closure, Composer, TriggerMode};

    let mut c = open(OciLayout::PerSlice);
    let closure = Closure::default();
    assert!(c.write_files(&closure).is_err());
    assert!(c.apply_drops(&closure).is_err());
    assert!(c.run_triggers(TriggerMode::Prebake).is_err());
    assert!(c.finalize().is_err());
}
