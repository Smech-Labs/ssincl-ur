//! Backend-level tests. The staged half of the pipeline and the image
//! assembly are both real now; what remains scaffold is `DiskSize::Smallest`,
//! which needs a measured staging tree to size against.

use std::io::Read;

use compose_disk::{
    open, Bootloader, DiskImageSpec, DiskSize, Error, PartitionLayout, RepoIndex,
};

/// A spec that does not pin a size, so assembly stops at the one step still
/// unimplemented without needing mke2fs or a populated tree.
fn spec() -> DiskImageSpec {
    DiskImageSpec {
        size: DiskSize::Smallest,
        ..DiskImageSpec::default()
    }
}

/// No payloads: every test here works off an empty closure or a pre-populated
/// staging tree, so nothing is ever fetched.
struct NoStore;

impl compose_disk::PayloadStore for NoStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no payload {sha256}"),
        ))
    }
}

#[test]
fn open_returns_composer_with_passed_through_fields() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let c = open(spec(), t.path(), &repo, &NoStore);
    assert_eq!(c.size, DiskSize::Smallest);
    assert_eq!(c.bootloader, Bootloader::SystemdBoot);
    assert_eq!(c.layout, PartitionLayout::Default);
    assert_eq!(c.staging_dir(), t.path());
}

#[test]
fn a_writable_disk_image_needs_a_pinned_size() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let out = t.path().join("disk.img");
    let r = compose_disk::write_image(&out, open(spec(), t.path(), &repo, &NoStore));
    assert!(matches!(&r, Err(Error::Unimplemented(w)) if w.contains("Smallest")), "{r:?}");
}

/// The steps of an assembly clear fixed names in their work directory, so it
/// is the composer's own and never the directory the staging tree sits in.
#[test]
fn assembly_leaves_the_staging_parent_alone_and_removes_its_work_dir() {
    let t = tempfile::tempdir().unwrap();
    let staging = t.path().join("disk.staging");
    std::fs::create_dir(&staging).unwrap();
    let names = ["EFI", "loader", "boot-stash", "iso-tree", "efi-root"];
    for n in names {
        std::fs::create_dir_all(t.path().join(n).join("keep")).unwrap();
    }
    let repo = RepoIndex::new();
    let spec = DiskImageSpec {
        size: DiskSize::Bytes(1024 * 1024 * 1024),
        ..DiskImageSpec::default()
    };
    let _ = compose_disk::write_image(
        &t.path().join("disk.qcow2"),
        open(spec, &staging, &repo, &NoStore),
    );
    for n in names {
        assert!(t.path().join(n).join("keep").is_dir(), "{n} was touched");
    }
    assert!(!t.path().join("disk.staging.work").exists());
}

/// A cmdline that cannot mount the root it is composed beside is refused by
/// prepare(), which is what write_files calls before it extracts anything --
/// so the refusal costs neither the download nor, on a device, the partition
/// table. It used to arrive in the bake, after both.
#[test]
fn a_cmdline_that_cannot_mount_the_root_is_refused_before_anything_is_written() {
    use compose_core::{Closure, Composer};

    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let spec = DiskImageSpec {
        root: compose_disk::RootShape::WritableBtrfs,
        guest: Some(compose_disk::GuestConfig {
            // The subvolume, and no filesystem to hand it to.
            cmdline: "root=PARTUUID=x rw rootflags=subvol=@ console=tty0".into(),
            ..compose_disk::GuestConfig::for_root(compose_disk::RootShape::WritableBtrfs)
        }),
        ..spec()
    };
    let mut c = open(spec, t.path(), &repo, &NoStore);
    let r = c.prepare();
    assert!(
        matches!(&r, Err(Error::Layout(m)) if m.contains("rootfstype=btrfs")),
        "{r:?}"
    );
    let e = c.write_files(&Closure::default()).unwrap_err();
    assert!(e.to_string().contains("rootfstype"), "{e}");
}

// The staged half runs end to end; finalize then stops only on the unpinned
// size, not because assembly is missing.
#[test]
fn the_staged_half_of_the_pipeline_runs() {
    use compose_core::{Closure, Composer, TriggerMode};

    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let mut c = open(spec(), t.path(), &repo, &NoStore);
    let closure = Closure::default();
    c.write_files(&closure).unwrap();
    c.apply_drops(&closure).unwrap();
    c.run_triggers(TriggerMode::Prebake).unwrap();
    assert!(c.finalize().is_err());
}

/// The descriptor's `[packages].needed` is what an installed system's `pkg`
/// reads as intent. Without it `pkg autoremove` refuses to act and `pkg list`
/// cannot tell an ask from a dependency.
#[test]
fn the_spec_roots_are_recorded_in_the_staged_tree() {
    use compose_core::{Closure, Composer, Roots};

    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let mut roots = Roots::default();
    roots.add_set("sys");
    roots.add_package("openssh/server");
    let mut c = open(DiskImageSpec { roots, ..spec() }, t.path(), &repo, &NoStore);
    c.write_files(&Closure::default()).unwrap();
    let text =
        std::fs::read_to_string(t.path().join(compose_core::STATE_DIR).join("roots.toml")).unwrap();
    assert!(text.contains("\"sys\""), "{text}");
    assert!(text.contains("\"openssh/server\""), "{text}");
}

// An Online request against a tree that has never booted has nothing to do;
// the live-system run is pkg-install's path, not a composition's.
#[test]
fn online_triggers_are_a_no_op_against_a_staged_tree() {
    use compose_core::{Composer, TriggerMode};

    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t.path().join("usr/lib")).unwrap();
    std::fs::write(t.path().join("usr/lib/libfoo.so.1"), b"not really elf").unwrap();
    let repo = RepoIndex::new();
    let mut c = open(spec(), t.path(), &repo, &NoStore);
    let out = c.run_triggers(TriggerMode::Online).unwrap();
    assert!(out.results.is_empty());
}

// Prebake finds the changed paths itself by walking the staged tree, and
// reports a result per affected rule rather than swallowing them.
#[test]
fn prebake_matches_rules_against_the_staged_tree() {
    use compose_core::{Composer, TriggerMode};

    let t = tempfile::tempdir().unwrap();
    // A soname under /usr/lib is the ldconfig rule's watch pattern.
    std::fs::create_dir_all(t.path().join("usr/lib")).unwrap();
    std::fs::write(t.path().join("usr/lib/libfoo.so.1"), b"not really elf").unwrap();
    let repo = RepoIndex::new();
    let mut c = open(spec(), t.path(), &repo, &NoStore);

    let out = c.run_triggers(TriggerMode::Prebake).unwrap();
    // Execution outcome depends on the host (this tree has no ldconfig); the
    // property under test is that the rule was matched and reported at all.
    assert!(
        out.results.iter().any(|r| r.rule_name == "ldconfig"),
        "expected an ldconfig result, got: {:?}",
        out.results.iter().map(|r| &r.rule_name).collect::<Vec<_>>()
    );
}

// An empty tree matches no rule, so the backend does no work and spawns
// no sandbox.
#[test]
fn prebake_on_an_empty_tree_reports_nothing() {
    use compose_core::{Composer, TriggerMode};

    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let mut c = open(spec(), t.path(), &repo, &NoStore);
    assert!(c.run_triggers(TriggerMode::Prebake).unwrap().results.is_empty());
}

/// `to_raw`/`to_qcow2` publish the intermediate a file target leaves beside
/// the staging tree. A device has already been written in place, so there is
/// nothing to publish and `out` describes nothing -- refused by name rather
/// than copying a whole disk to a second path.
#[test]
fn publishing_a_device_target_to_a_second_path_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        target: compose_disk::ImageTarget::Device("/dev/nonexistent-test-disk".into()),
        ..spec()
    };
    let r = compose_disk::write_image(&t.path().join("out.qcow2"), open(s, t.path(), &repo, &NoStore));
    assert!(
        matches!(&r, Err(Error::Layout(m)) if m.contains("written in place")),
        "{r:?}"
    );
}

/// The device path never goes through `raw_output_path`: the device is the
/// artifact, so there is no `<staging>.raw` sibling to publish.
#[test]
fn a_device_target_makes_the_device_the_output_path() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let dev = std::path::Path::new("/dev/nonexistent-test-disk");
    let s = DiskImageSpec {
        target: compose_disk::ImageTarget::Device(dev.to_path_buf()),
        ..spec()
    };
    assert_eq!(open(s, t.path(), &repo, &NoStore).output_path(), dev);
    assert_ne!(open(spec(), t.path(), &repo, &NoStore).output_path(), dev);
}

/// The reproducibility line is drawn at the target, not at the filesystem.
///
/// An image file is something the image store can carry and a third party can
/// rebuild, so it may only use a root that builds byte-identically. A device
/// is the installer writing to one machine: nothing is published, so nothing
/// has to be re-derivable.
#[test]
fn a_non_reproducible_root_is_refused_for_an_image_file() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    for root in [
        compose_disk::RootShape::WritableXfs,
        compose_disk::RootShape::WritableBtrfs,
    ] {
        let s = DiskImageSpec {
            size: DiskSize::Bytes(8 * 1024 * 1024 * 1024),
            root,
            ..DiskImageSpec::default()
        };
        let c = open(s, t.path(), &repo, &NoStore);
        let err = c.gpt_layout().expect_err("an image file must refuse it");
        let msg = err.to_string();
        assert!(msg.contains("not byte-reproducible"), "{msg}");
        assert!(msg.contains("ext4 or erofs"), "says what to use instead: {msg}");
    }
}

#[test]
fn a_non_reproducible_root_is_allowed_for_a_device_target() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    for root in [
        compose_disk::RootShape::WritableXfs,
        compose_disk::RootShape::WritableBtrfs,
    ] {
        let s = DiskImageSpec {
            size: DiskSize::Bytes(8 * 1024 * 1024 * 1024),
            root,
            target: compose_disk::ImageTarget::Device("/dev/nonexistent-test-disk".into()),
            ..DiskImageSpec::default()
        };
        let c = open(s, t.path(), &repo, &NoStore);
        // It gets past the reproducibility gate. It fails later, on the
        // device not existing, which is a different refusal entirely.
        if let Err(e) = c.gpt_layout() {
            assert!(
                !e.to_string().contains("not byte-reproducible"),
                "a device target must not be refused for reproducibility: {e}"
            );
        }
    }
}

/// ext4 and erofs are unaffected either way: they are what a published image
/// uses today and they stay reproducible.
#[test]
fn a_reproducible_root_is_accepted_for_an_image_file() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        size: DiskSize::Bytes(8 * 1024 * 1024 * 1024),
        root: compose_disk::RootShape::WritableExt4,
        ..DiskImageSpec::default()
    };
    let c = open(s, t.path(), &repo, &NoStore);
    c.gpt_layout().expect("ext4 in a file is the published shape");
}

/// A real disk is not a whole number of MiB, and the layout may not refuse it
/// for that.
///
/// 2048408248320 bytes is the common 2 TB drive -- 4000797360 sectors, 344 KiB
/// past a MiB boundary -- and it is what a ThinkPad install failed on: "total
/// (2048408248320), ESP (...) and seed (...) sizes must be whole MiB". The
/// remainder joins the tail the backup GPT already reserves.
#[test]
fn a_device_whose_size_is_not_a_whole_mib_is_floored_rather_than_refused() {
    const TWO_TB: u64 = 2048408248320;
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let dev = t.path().join("disk");
    let f = std::fs::File::create(&dev).unwrap();
    f.set_len(TWO_TB).unwrap();
    drop(f);

    let s = DiskImageSpec {
        // The size a descriptor asks for is ignored for a device; this one is
        // deliberately nothing like the medium.
        size: DiskSize::Bytes(4 * 1024 * 1024 * 1024),
        root: compose_disk::RootShape::WritableBtrfs,
        target: compose_disk::ImageTarget::Device(dev.clone()),
        ..DiskImageSpec::default()
    };
    let l = open(s, t.path(), &repo, &NoStore)
        .gpt_layout()
        .expect("a 2 TB disk is a valid install target");

    assert_eq!(l.total_bytes(), compose_disk::align_down(TWO_TB));
    assert!(l.total_bytes() <= TWO_TB, "the layout must fit the device");
    assert!(
        TWO_TB - l.total_bytes() < compose_disk::ALIGN,
        "and must not give up more than the alignment remainder"
    );
    assert_eq!(l.root_offset() % compose_disk::ALIGN, 0);
    assert_eq!(l.root_len() % compose_disk::ALIGN, 0);
}

/// A baked seed is written by running the target's instance-setup against a
/// mounted, writable root, which only an in-place install has. Everything
/// else is refused before anything is written.
#[test]
fn a_baked_seed_is_refused_for_an_image_file() {
    use compose_core::{Closure, Composer};

    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        size: DiskSize::Bytes(8 * 1024 * 1024 * 1024),
        seed: Some(compose_disk::SeedSpec::baked("#cloud-config\n")),
        ..DiskImageSpec::default()
    };
    let mut c = open(s.clone(), t.path(), &repo, &NoStore);
    let e = c.write_files(&Closure::default()).unwrap_err();
    assert!(e.to_string().contains("baked seed"), "{e}");
    assert!(e.to_string().contains("image file"), "{e}");

    let r = compose_disk::write_image(&t.path().join("o.qcow2"), open(s, t.path(), &repo, &NoStore));
    assert!(matches!(&r, Err(Error::Layout(m)) if m.contains("baked seed")), "{r:?}");
}

#[test]
fn a_baked_seed_is_refused_for_a_read_only_root_on_a_device() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        root: compose_disk::RootShape::ReadOnlyErofs,
        target: compose_disk::ImageTarget::Device("/dev/nonexistent-test-disk".into()),
        seed: Some(compose_disk::SeedSpec::baked("#cloud-config\n")),
        ..DiskImageSpec::default()
    };
    let r = open(s, t.path(), &repo, &NoStore).prepare();
    assert!(
        matches!(&r, Err(Error::Layout(m)) if m.contains("baked seed") && m.contains("ReadOnlyErofs")),
        "{r:?}"
    );
}

/// Caught before the device is looked at, so the refusal costs no table.
#[test]
fn a_baked_seed_that_reserves_a_partition_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        root: compose_disk::RootShape::WritableExt4,
        target: compose_disk::ImageTarget::Device("/dev/nonexistent-test-disk".into()),
        seed: Some(compose_disk::SeedSpec {
            bytes: compose_disk::DEFAULT_SEED_BYTES,
            ..compose_disk::SeedSpec::baked("#cloud-config\n")
        }),
        ..DiskImageSpec::default()
    };
    let r = open(s, t.path(), &repo, &NoStore).prepare();
    assert!(
        matches!(&r, Err(Error::Layout(m)) if m.contains("has no partition")),
        "{r:?}"
    );
}

/// On a writable root on a device the gate lets it through; what stops this
/// one is the device not existing, a different refusal entirely.
#[test]
fn a_baked_seed_passes_the_gate_for_a_writable_root_on_a_device() {
    let t = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let s = DiskImageSpec {
        root: compose_disk::RootShape::WritableExt4,
        target: compose_disk::ImageTarget::Device("/dev/nonexistent-test-disk".into()),
        seed: Some(compose_disk::SeedSpec::baked("#cloud-config\n")),
        ..DiskImageSpec::default()
    };
    let r = open(s, &t.path().join("root"), &repo, &NoStore).prepare();
    let e = r.expect_err("the device does not exist");
    assert!(!e.to_string().contains("baked"), "{e}");
}
