//! LTO bytecode removal from shipped static archives (debuginfo.md, "What
//! gets stripped"). Detection runs on synthetic archives; the real
//! gcc/ar/objcopy round trip skips when a tool is absent.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::Command;

use pkg_strip::{
    lto_strip_argv, scan_lto_archives, strip_lto_archives, Error, LtoArchive, LtoStripper,
};

mod common;
use common::elf_with_section;

const SHT_PROGBITS: u32 = 1;

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            format!("{name}/"),
            0,
            0,
            0,
            644,
            data.len()
        );
        assert_eq!(header.len(), 60);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn put(staging: &Path, rel: &str, data: &[u8]) -> PathBuf {
    let p = staging.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, data).unwrap();
    p
}

fn lto_member() -> Vec<u8> {
    elf_with_section(".gnu.lto_.decls.5eed", SHT_PROGBITS, b"gimple")
}

struct Recorder {
    calls: RefCell<Vec<PathBuf>>,
    replace_with: Option<Vec<u8>>,
}

impl Recorder {
    fn new(replace_with: Option<Vec<u8>>) -> Self {
        Self { calls: RefCell::new(Vec::new()), replace_with }
    }
}

impl LtoStripper for Recorder {
    fn strip_lto(&self, archive: &Path) -> Result<(), Error> {
        self.calls.borrow_mut().push(archive.to_path_buf());
        if let Some(data) = &self.replace_with {
            std::fs::write(archive, data).unwrap();
        }
        Ok(())
    }
}

#[test]
fn argv_shape() {
    assert_eq!(
        lto_strip_argv("/s/usr/lib/libx.a"),
        [
            "objcopy", "-D", "-R", ".gnu.lto_*", "-R", ".gnu.debuglto_*", "-N", "__gnu_lto_v1",
            "-N", "__gnu_lto_slim", "/s/usr/lib/libx.a",
        ]
    );
}

#[test]
fn scan_finds_only_archives_with_an_lto_member() {
    let s = tempfile::tempdir().unwrap();
    let plain = elf_with_section(".text", SHT_PROGBITS, b"\xc3");
    put(s.path(), "usr/lib/libplain.a", &ar(&[("a.o", &plain)]));
    put(s.path(), "usr/lib/libmixed.a", &ar(&[("a.o", &plain), ("b.o", &lto_member())]));
    put(s.path(), "usr/lib/libnotelf.a", &ar(&[("README", b"text"), ("bc.o", b"BC\xc0\xde")]));
    put(s.path(), "usr/lib/libz.so", &plain);
    put(s.path(), "usr/lib/short", b"!<ar");
    put(s.path(), "usr/lib/libthin.a", b"!<thin>\n");
    std::os::unix::fs::symlink("libmixed.a", s.path().join("usr/lib/liblink.a")).unwrap();

    let found = scan_lto_archives(s.path()).unwrap();
    assert_eq!(
        found,
        [LtoArchive { install_path: "/usr/lib/libmixed.a".into(), slim_member: None }]
    );
}

#[test]
fn scan_reports_a_malformed_archive() {
    let s = tempfile::tempdir().unwrap();
    put(s.path(), "usr/lib/libbad.a", b"!<arch>\nnot a header");
    let err = scan_lto_archives(s.path()).unwrap_err();
    assert!(matches!(err, Error::Archive { .. }), "{err}");
}

#[test]
fn scan_of_an_empty_tree_is_empty() {
    let s = tempfile::tempdir().unwrap();
    assert!(scan_lto_archives(s.path()).unwrap().is_empty());
}

#[test]
fn a_slim_member_is_refused_before_anything_is_rewritten() {
    let s = tempfile::tempdir().unwrap();
    let archives = [
        LtoArchive { install_path: "/usr/lib/liba.a".into(), slim_member: None },
        LtoArchive { install_path: "/usr/lib/libb.a".into(), slim_member: Some("b.o".into()) },
    ];
    let rec = Recorder::new(None);
    let err = strip_lto_archives(s.path(), &archives, &rec).unwrap_err();
    assert!(
        matches!(&err, Error::SlimLto { path, member } if path == "/usr/lib/libb.a" && member == "b.o"),
        "{err}"
    );
    assert!(rec.calls.borrow().is_empty());
}

#[test]
fn lto_left_after_the_strip_is_an_error() {
    let s = tempfile::tempdir().unwrap();
    put(s.path(), "usr/lib/libx.a", &ar(&[("b.o", &lto_member())]));
    let archives = scan_lto_archives(s.path()).unwrap();
    let rec = Recorder::new(None);
    let err = strip_lto_archives(s.path(), &archives, &rec).unwrap_err();
    assert!(matches!(&err, Error::LtoLeft { path } if path == "/usr/lib/libx.a"), "{err}");
    assert_eq!(*rec.calls.borrow(), [s.path().join("usr/lib/libx.a")]);
}

#[test]
fn a_stripper_that_leaves_no_archive_is_an_error() {
    let s = tempfile::tempdir().unwrap();
    put(s.path(), "usr/lib/libx.a", &ar(&[("b.o", &lto_member())]));
    let archives = scan_lto_archives(s.path()).unwrap();
    let err = strip_lto_archives(s.path(), &archives, &Recorder::new(Some(b"gone".to_vec())))
        .unwrap_err();
    assert!(matches!(err, Error::Archive { .. }), "{err}");
}

#[test]
fn a_clean_result_passes() {
    let s = tempfile::tempdir().unwrap();
    put(s.path(), "usr/lib/libx.a", &ar(&[("b.o", &lto_member())]));
    let archives = scan_lto_archives(s.path()).unwrap();
    let plain = elf_with_section(".text", SHT_PROGBITS, b"\xc3");
    strip_lto_archives(s.path(), &archives, &Recorder::new(Some(ar(&[("b.o", &plain)])))).unwrap();
}

struct Objcopy;

impl LtoStripper for Objcopy {
    fn strip_lto(&self, archive: &Path) -> Result<(), Error> {
        let argv = lto_strip_argv(archive.to_str().unwrap());
        let status = Command::new(&argv[0]).args(&argv[1..]).status().map_err(|e| {
            Error::LtoStrip { input: archive.to_path_buf(), message: e.to_string() }
        })?;
        if !status.success() {
            return Err(Error::LtoStrip {
                input: archive.to_path_buf(),
                message: format!("objcopy exited with {status}"),
            });
        }
        Ok(())
    }
}

fn tools_present() -> bool {
    ["gcc", "ar", "objcopy", "nm"]
        .iter()
        .all(|t| Command::new(t).arg("--version").output().is_ok_and(|o| o.status.success()))
}

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn build_archive(dir: &Path, name: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, "int triple(int x) { return x * 3; }\n").unwrap();
    let obj = dir.join(format!("{name}.o"));
    run(Command::new("gcc").args(["-O2", "-g", "-c"]).args(flags).arg(&src).arg("-o").arg(&obj));
    let lib = dir.join(format!("usr/lib/lib{name}.a"));
    std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
    run(Command::new("ar").arg("crD").arg(&lib).arg(&obj));
    lib
}

#[test]
fn real_fat_archive_loses_bytecode_and_still_links() {
    if !tools_present() {
        eprintln!("skipping: gcc, ar, objcopy or nm unavailable");
        return;
    }
    let s = tempfile::tempdir().unwrap();
    let lib = build_archive(s.path(), "fat", &["-flto", "-ffat-lto-objects"]);
    let plain = build_archive(s.path(), "plain", &[]);
    let plain_before = std::fs::read(&plain).unwrap();

    let found = scan_lto_archives(s.path()).unwrap();
    assert_eq!(
        found,
        [LtoArchive { install_path: "/usr/lib/libfat.a".into(), slim_member: None }]
    );
    strip_lto_archives(s.path(), &found, &Objcopy).unwrap();
    assert!(scan_lto_archives(s.path()).unwrap().is_empty());
    assert_eq!(std::fs::read(&plain).unwrap(), plain_before, "a non-LTO archive was rewritten");

    let nm = Command::new("nm").arg(&lib).output().unwrap();
    assert!(String::from_utf8_lossy(&nm.stdout).contains("T triple"));

    let main = s.path().join("main.c");
    std::fs::write(&main, "int triple(int);\nint main(void) { return triple(14) != 42; }\n").unwrap();
    for flags in [&[][..], &["-flto"][..]] {
        let exe = s.path().join("main");
        run(Command::new("gcc").args(flags).arg(&main).arg(&lib).arg("-o").arg(&exe));
        run(&mut Command::new(&exe));
    }
}

#[test]
fn real_slim_archive_is_refused() {
    if !tools_present() {
        eprintln!("skipping: gcc, ar, objcopy or nm unavailable");
        return;
    }
    let s = tempfile::tempdir().unwrap();
    build_archive(s.path(), "slim", &["-flto", "-fno-fat-lto-objects"]);
    let found = scan_lto_archives(s.path()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].slim_member.as_deref(), Some("slim.o"));
    let err = strip_lto_archives(s.path(), &found, &Objcopy).unwrap_err();
    assert!(matches!(err, Error::SlimLto { .. }), "{err}");
}

#[test]
fn real_strip_is_deterministic() {
    if !tools_present() {
        eprintln!("skipping: gcc, ar, objcopy or nm unavailable");
        return;
    }
    let s = tempfile::tempdir().unwrap();
    let lib = build_archive(s.path(), "fat", &["-flto", "-ffat-lto-objects"]);
    let copy = s.path().join("usr/lib/libfat2.a");
    std::fs::copy(&lib, &copy).unwrap();
    let found = scan_lto_archives(s.path()).unwrap();
    assert_eq!(found.len(), 2);
    strip_lto_archives(s.path(), &found, &Objcopy).unwrap();
    assert_eq!(std::fs::read(&lib).unwrap(), std::fs::read(&copy).unwrap());
}
