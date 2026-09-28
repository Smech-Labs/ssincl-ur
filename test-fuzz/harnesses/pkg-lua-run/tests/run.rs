// Fuzz target: pkg_lua::LuaSandbox::run over arbitrary source, the way
// autobuilder-core, pkg-build and version-line run recipe Lua: safe stdlib
// open, host API installed, both caps set. Any Result is fine; a crash,
// abort or hang (the engine's timeout) is the bug. The sandbox drops
// inside the iteration so lua_close and every finalizer path run too.
// .cargo/config.toml instruments the lua C sources for AFL; see
// src/afl_trace_pc.c.

use pkg_lua_run_fuzz as _;

use pkg_format::{Deps, DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};
use pkg_lua::{HostApi, LuaSandbox};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

const MEMORY_CAP: usize = 256 * 1024;
const INSTRUCTION_CAP: u64 = 1_000_000;

#[derive(Default)]
struct Host {
    records: usize,
}

impl HostApi for Host {
    fn source_tree(&self) -> Vec<FileEntry> {
        vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/lib/libfoo.so.1.2".into(),
                mode: 0o755,
                sha256: "ab".repeat(32),
                size: 4096,
                uid: 0,
                gid: 0,
                build_id: None,
            }),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib/libfoo.so.1".into(),
                target: "libfoo.so.1.2".into(),
                uid: 0,
                gid: 0,
            }),
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/share/foo".into(),
                mode: 0o755,
                uid: 0,
                gid: 0,
            }),
        ]
    }
    fn detected_systems(&self) -> Vec<String> {
        vec!["autotools".into(), "meson".into()]
    }
    fn emit_package(&mut self, _name: &str, _files: &[PathBuf], _deps: &Deps) {
        self.records += 1;
    }
    fn emit_warning(&mut self, _msg: &str) {
        self.records += 1;
    }
    fn emit_license(&mut self, _spdx: &str, _files: &[PathBuf]) {
        self.records += 1;
    }
}

#[test]
fn run() {
    bolero::check!().for_each(|input: &[u8]| {
        let source = String::from_utf8_lossy(input);
        let Ok(mut sb) = LuaSandbox::create(MEMORY_CAP, INSTRUCTION_CAP) else {
            return;
        };
        if sb.open_safe_stdlib().is_err() {
            return;
        }
        if sb.install_host_api(Rc::new(RefCell::new(Host::default()))).is_err() {
            return;
        }
        let _ = sb.run(&source);
        let _ = sb.run("local x = 1");
        drop(sb);
    });
}
