//! Scaffold-level smoke tests: types build, surface is reachable,
//! every `Composer` method currently errors with `Unimplemented`.

use compose_disk::{
    open, Bootloader, DiskImageSpec, DiskSize, Error, PartitionLayout,
};

fn spec() -> DiskImageSpec {
    DiskImageSpec {
        size: DiskSize::Smallest,
        bootloader: Bootloader::SystemdBoot,
        layout: PartitionLayout::Default,
    }
}

#[test]
fn open_returns_composer_with_passed_through_fields() {
    let c = open(spec());
    assert_eq!(c.size, DiskSize::Smallest);
    assert_eq!(c.bootloader, Bootloader::SystemdBoot);
    assert_eq!(c.layout, PartitionLayout::Default);
}

#[test]
fn write_image_is_unimplemented_in_scaffold() {
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("disk.img");
    let r = compose_disk::write_image(&out, open(spec()));
    assert!(matches!(r, Err(Error::Unimplemented(_))));
}

#[test]
fn composer_methods_are_unimplemented_in_scaffold() {
    use compose_core::{Closure, Composer, TriggerMode};

    let mut c = open(spec());
    let closure = Closure::default();
    assert!(c.write_files(&closure).is_err());
    assert!(c.apply_drops(&closure).is_err());
    assert!(c.run_triggers(TriggerMode::Prebake).is_err());
    assert!(c.finalize().is_err());
}
