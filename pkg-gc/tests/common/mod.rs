#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature, SymlinkEntry,
};

pub fn install(state: &mut pkg_state::State, m: Manifest) {
    let mut txn = state.begin_transaction().unwrap();
    txn.add(m).unwrap();
    txn.commit().unwrap();
}

pub fn manifest(name: &str, sub: &str, version: &str, files: Vec<FileEntry>) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: sub.into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides: BTreeMap::new(),
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
        files,
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

pub fn regular(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.into(),
        mode: 0o755,
        sha256: "00".repeat(32),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

pub fn symlink(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry { path: path.into(), target: target.into(), uid: 0, gid: 0 })
}

pub fn directory(path: &str) -> FileEntry {
    FileEntry::Directory(DirectoryEntry { path: path.into(), mode: 0o755, uid: 0, gid: 0 })
}

pub fn install_state_dir(root: &Path, manifest: &Manifest) -> PathBuf {
    let dir = root
        .join("var/lib/pkg/installed")
        .join(&manifest.package.name)
        .join(&manifest.package.subpkg);
    fs::create_dir_all(&dir).unwrap();
    let bytes = pkg_format::canonical_bytes(manifest);
    fs::write(dir.join("manifest.toml"), bytes).unwrap();
    dir
}

pub fn place_file(rootfs: &Path, abs_path: &str, bytes: &[u8]) {
    let stripped = abs_path.trim_start_matches('/');
    let dest = rootfs.join(stripped);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&dest, bytes).unwrap();
}

pub fn write_proc_modules(proc_dir: &Path, modules: &[&str]) {
    fs::create_dir_all(proc_dir).unwrap();
    let mut text = String::new();
    for m in modules {
        // /proc/modules format: name size_in_bytes refcount [deps] state [load_addr]
        text.push_str(&format!("{} 16384 0 - Live 0xffffffffc0000000\n", m));
    }
    fs::write(proc_dir.join("modules"), text).unwrap();
}

pub fn write_proc_pid(proc_dir: &Path, pid: i32, command: &str, mapped: &[&str]) {
    // Trailing anonymous mapping: parse_line must ignore it.
    write_pid_maps(proc_dir, pid, command, mapped, "", true);
}

/// Like `write_proc_pid` but appends " (deleted)" to each mapped
/// path -- the form Linux uses for mappings whose backing file has
/// been unlinked or replaced (the upgrade-pinned-process case).
pub fn write_proc_pid_deleted(proc_dir: &Path, pid: i32, command: &str, mapped: &[&str]) {
    write_pid_maps(proc_dir, pid, command, mapped, " (deleted)", false);
}

fn write_pid_maps(
    proc_dir: &Path,
    pid: i32,
    command: &str,
    mapped: &[&str],
    suffix: &str,
    with_anon: bool,
) {
    let dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("comm"), format!("{}\n", command)).unwrap();
    let mut maps = String::new();
    for (i, path) in mapped.iter().enumerate() {
        maps.push_str(&format!(
            "7f0c{:08x}-7f0c{:08x} r-xp 00000000 fd:00 {}     {}{}\n",
            i * 0x1000,
            i * 0x1000 + 0x1000,
            1000 + i,
            path,
            suffix
        ));
    }
    if with_anon {
        maps.push_str("7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0     [stack]\n");
    }
    fs::write(dir.join("maps"), maps).unwrap();
}

pub fn write_proc_pid_raw_maps(proc_dir: &Path, pid: i32, command: &str, maps: &[u8]) {
    let dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("comm"), format!("{}\n", command)).unwrap();
    fs::write(dir.join("maps"), maps).unwrap();
}

/// Minimal ELF64 little-endian shared object with the requested DT_SONAME and
/// DT_NEEDED entries. Suitable input for the dynamic-section parser; not
/// runnable. Thin wrapper over the shared `elf-read` fixture.
pub fn build_elf_with_needed(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    elf_read::fixtures::build_elf64(soname, needed)
}

/// ELF32 counterpart of `build_elf_with_needed`, for the ELFCLASS32
/// dynamic-section parse path.
pub fn build_elf32_with_needed(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    elf_read::fixtures::build_elf32(soname, needed)
}
