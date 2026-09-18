//! What an ISO descriptor is refused for, before anything is extracted.

use std::io::Read;
use std::path::PathBuf;

use compose_disk::{
    check_format, iso_cmdline, live_cmdline, open, DiskImageSpec, Error, Firmware, GuestConfig,
    ImageFormat, ImageTarget, RootShape, SeedLayout, SeedSpec, DEFAULT_ISO_LABEL,
};

struct NoStore;

impl compose_disk::PayloadStore for NoStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no payload {sha256}"),
        ))
    }
}

fn iso_spec() -> DiskImageSpec {
    DiskImageSpec {
        root: RootShape::LiveIso,
        root_label: DEFAULT_ISO_LABEL.into(),
        firmware: Firmware::Hybrid,
        guest: Some(GuestConfig::for_root(RootShape::LiveIso)),
        ..DiskImageSpec::default()
    }
}

fn prepare(spec: DiskImageSpec) -> Result<(), Error> {
    let t = tempfile::tempdir().unwrap();
    let repo = compose_disk::RepoIndex::new();
    let mut c = open(spec, &t.path().join("staging"), &repo, &NoStore);
    c.prepare()
}

#[test]
fn an_iso_spec_with_its_own_label_prepares() {
    prepare(iso_spec()).expect("a consistent ISO spec");
}

#[test]
fn an_iso_is_written_beside_the_staging_tree_as_an_iso() {
    let t = tempfile::tempdir().unwrap();
    let repo = compose_disk::RepoIndex::new();
    let c = open(iso_spec(), &t.path().join("live"), &repo, &NoStore);
    assert_eq!(c.output_path(), t.path().join("live.iso"));
}

#[test]
fn a_cmdline_naming_another_label_is_refused() {
    let mut s = iso_spec();
    s.root_label = "UR_LIVE_2".into();
    let r = prepare(s);
    assert!(
        matches!(&r, Err(Error::Layout(m)) if m.contains("root=live:LABEL=UR_LIVE_2")),
        "{r:?}"
    );
}

#[test]
fn a_disk_cmdline_on_an_iso_is_refused() {
    let mut s = iso_spec();
    if let Some(g) = s.guest.as_mut() {
        g.cmdline = live_cmdline();
    }
    assert!(matches!(prepare(s), Err(Error::Layout(m)) if m.contains("volume id")));
}

#[test]
fn an_iso_carries_no_seed() {
    let mut s = iso_spec();
    s.seed = Some(SeedSpec {
        layout: SeedLayout::NoCloud,
        ..SeedSpec::default()
    });
    let r = prepare(s);
    assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("cidata")), "{r:?}");
}

#[test]
fn an_iso_is_never_installed_onto_a_device() {
    let mut s = iso_spec();
    s.target = ImageTarget::Device(PathBuf::from("/dev/loop7"));
    let r = prepare(s);
    assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("/dev/loop7")), "{r:?}");
}

#[test]
fn bios_boot_of_a_disk_image_is_refused_by_name() {
    let s = DiskImageSpec {
        firmware: Firmware::Hybrid,
        ..DiskImageSpec::default()
    };
    let r = prepare(s);
    assert!(matches!(&r, Err(Error::Unimplemented(w)) if w.contains("BIOS")), "{r:?}");
}

#[test]
fn a_uefi_only_iso_prepares() {
    let s = DiskImageSpec {
        firmware: Firmware::Uefi,
        ..iso_spec()
    };
    prepare(s).expect("an ISO need not boot BIOS");
}

#[test]
fn an_iso_and_its_format_have_to_agree() {
    check_format(RootShape::LiveIso, ImageFormat::Iso).expect("agree");
    check_format(RootShape::ReadOnlyErofs, ImageFormat::Raw).expect("agree");
    assert!(check_format(RootShape::LiveIso, ImageFormat::Raw).is_err());
    assert!(check_format(RootShape::ReadOnlyErofs, ImageFormat::Iso).is_err());
    assert!(check_format(RootShape::WritableExt4, ImageFormat::Iso).is_err());
}

#[test]
fn publishing_a_disk_shape_as_an_iso_is_refused_before_assembly() {
    let t = tempfile::tempdir().unwrap();
    let repo = compose_disk::RepoIndex::new();
    let c = open(DiskImageSpec::default(), &t.path().join("s"), &repo, &NoStore);
    let r = compose_disk::write_image_as(&t.path().join("o.iso"), c, ImageFormat::Iso);
    assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("ISO")), "{r:?}");
}

#[test]
fn the_default_iso_cmdline_names_the_default_label() {
    assert_eq!(
        GuestConfig::for_root(RootShape::LiveIso).cmdline,
        iso_cmdline(DEFAULT_ISO_LABEL)
    );
}
