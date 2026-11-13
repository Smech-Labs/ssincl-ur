//! `check_removable_set_keeping`: a soname the transaction goes on
//! supplying is never something a retained binary can be left needing.

mod common;

use common::{install, manifest, place_file, regular, write_proc_pid};
use elf_read::fixtures::build_elf64;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pkg_gc::{RemoveBlocker, Scanner};
use pkg_state::{PackageId, State};
use tempfile::{TempDir, tempdir};

/// libfoo.so.1 in foo/lib, a binary in user/bin that DT_NEEDs it, and a
/// third package whose "ELF" is malformed, so the DT_NEEDED index over the
/// retained packages is incomplete whenever it is built.
struct World {
    _pkg_root: TempDir,
    rootfs: TempDir,
    proc_dir: TempDir,
    state: State,
}

fn world() -> World {
    let pkg_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    place_file(rootfs.path(), "/usr/lib64/libfoo.so.1", &build_elf64(Some("libfoo.so.1"), &[]));
    place_file(rootfs.path(), "/usr/bin/userapp", &build_elf64(None, &["libfoo.so.1"]));
    install(&mut state, manifest("foo", "lib", "1.0", vec![regular("/usr/lib64/libfoo.so.1")]));
    install(&mut state, manifest("user", "bin", "1.0", vec![regular("/usr/bin/userapp")]));
    World { _pkg_root: pkg_root, rootfs, proc_dir, state }
}

fn with_malformed_elf(w: &mut World) {
    place_file(w.rootfs.path(), "/usr/bin/broken", b"\x7fELF placeholder");
    install(&mut w.state, manifest("broken", "bin", "1.0", vec![regular("/usr/bin/broken")]));
}

fn foo() -> BTreeSet<PackageId> {
    std::iter::once(PackageId::new("foo", "lib")).collect()
}

fn scan(
    w: &World,
    survives: &dyn Fn(&PackageId, &str) -> bool,
) -> BTreeMap<PackageId, Vec<RemoveBlocker>> {
    Scanner::new(w.rootfs.path(), w.proc_dir.path())
        .check_removable_set_keeping(&w.state, &foo(), survives)
}

#[test]
fn a_surviving_soname_raises_no_binary_blocker() {
    let w = world();
    let removing =
        Scanner::new(w.rootfs.path(), w.proc_dir.path()).check_removable_set(&w.state, &foo());
    assert!(
        matches!(
            &removing[&PackageId::new("foo", "lib")][..],
            [RemoveBlocker::InstalledBinaryNeeds { soname, .. }] if soname == "libfoo.so.1"
        ),
        "removal must still refuse: {removing:?}"
    );
    assert!(scan(&w, &|_, soname| soname == "libfoo.so.1").is_empty());
}

#[test]
fn a_lost_soname_still_blocks() {
    let w = world();
    let out = scan(&w, &|_, soname| soname == "libother.so.9");
    assert!(
        matches!(
            &out[&PackageId::new("foo", "lib")][..],
            [RemoveBlocker::InstalledBinaryNeeds { binary, .. }]
                if binary == Path::new("/usr/bin/userapp")
        ),
        "{out:?}"
    );
}

#[test]
fn the_dt_needed_walk_is_skipped_when_nothing_is_lost() {
    // A malformed ELF among the retained packages makes the DT_NEEDED index
    // incomplete, which shows as a ScanUnavailable on any candidate with a
    // soname to lose. With every soname surviving there is no walk to be
    // incomplete, and nothing to be unavailable.
    let mut w = world();
    with_malformed_elf(&mut w);
    let lost = scan(&w, &|_, _| false);
    assert!(
        lost[&PackageId::new("foo", "lib")]
            .iter()
            .any(|r| matches!(r, RemoveBlocker::ScanUnavailable { .. })),
        "{lost:?}"
    );
    assert!(scan(&w, &|_, _| true).is_empty());
}

#[test]
fn the_survivor_question_is_asked_per_candidate_and_soname() {
    let w = world();
    let asked = std::cell::RefCell::new(Vec::new());
    scan(&w, &|id, soname| {
        asked.borrow_mut().push((id.clone(), soname.to_string()));
        true
    });
    let expected = vec![(PackageId::new("foo", "lib"), "libfoo.so.1".to_string())];
    assert_eq!(asked.into_inner(), expected);
}

#[test]
fn a_process_holding_the_library_is_still_reported() {
    let w = world();
    write_proc_pid(w.proc_dir.path(), 4242, "userapp", &["/usr/lib64/libfoo.so.1"]);
    let out = scan(&w, &|_, _| true);
    assert!(
        matches!(
            &out[&PackageId::new("foo", "lib")][..],
            [RemoveBlocker::RunningProcessHolds { pid: 4242, .. }]
        ),
        "{out:?}"
    );
}
