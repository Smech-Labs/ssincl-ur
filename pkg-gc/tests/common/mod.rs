#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pkg_format::{
    Deps, DirectoryEntry, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader,
    PayloadRef, RegularFile, Signature, SymlinkEntry,
};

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
    let dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("comm"), format!("{}\n", command)).unwrap();
    let mut maps = String::new();
    for (i, path) in mapped.iter().enumerate() {
        // realistic-shape line
        maps.push_str(&format!(
            "7f0c{:08x}-7f0c{:08x} r-xp 00000000 fd:00 {}     {}\n",
            i * 0x1000,
            i * 0x1000 + 0x1000,
            1000 + i,
            path
        ));
    }
    // anonymous mapping (should be ignored)
    maps.push_str("7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0     [stack]\n");
    fs::write(dir.join("maps"), maps).unwrap();
}

/// Like `write_proc_pid` but appends " (deleted)" to each mapped
/// path -- the form Linux uses for mappings whose backing file has
/// been unlinked or replaced (the upgrade-pinned-process case).
pub fn write_proc_pid_deleted(proc_dir: &Path, pid: i32, command: &str, mapped: &[&str]) {
    let dir = proc_dir.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("comm"), format!("{}\n", command)).unwrap();
    let mut maps = String::new();
    for (i, path) in mapped.iter().enumerate() {
        maps.push_str(&format!(
            "7f0c{:08x}-7f0c{:08x} r-xp 00000000 fd:00 {}     {} (deleted)\n",
            i * 0x1000,
            i * 0x1000 + 0x1000,
            1000 + i,
            path
        ));
    }
    fs::write(dir.join("maps"), maps).unwrap();
}

/// Minimal ELF64 little-endian shared-object with the requested DT_SONAME and
/// DT_NEEDED entries. Suitable input for the dynamic-section parser; not
/// runnable.
pub fn build_elf_with_needed(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let n_dynstr = push_string(&mut shstr, ".dynstr");
    let n_dynamic = push_string(&mut shstr, ".dynamic");

    let mut dynstr = vec![0u8];
    let soname_off = soname.map(|s| push_string(&mut dynstr, s));
    let needed_offsets: Vec<u32> = needed
        .iter()
        .map(|n| push_string(&mut dynstr, n))
        .collect();

    let mut dynamic: Vec<u8> = Vec::new();
    if let Some(off) = soname_off {
        push_dyn(&mut dynamic, 0xe, off as u64); // DT_SONAME
    }
    for off in &needed_offsets {
        push_dyn(&mut dynamic, 0x1, *off as u64); // DT_NEEDED
    }
    push_dyn(&mut dynamic, 0x0, 0); // DT_NULL

    // Layout:
    //   ELF header (64)
    //   .shstrtab content
    //   .dynstr content
    //   .dynamic content
    //   Section headers (64 each, 4 sections)
    let ehdr_end = 64u64;
    let shstr_off = ehdr_end;
    let shstr_size = shstr.len() as u64;
    let dynstr_off = shstr_off + shstr_size;
    let dynstr_size = dynstr.len() as u64;
    let dynamic_off = dynstr_off + dynstr_size;
    let dynamic_size = dynamic.len() as u64;
    let shoff = dynamic_off + dynamic_size;

    let mut out: Vec<u8> = Vec::new();
    write_elf_header(&mut out, shoff, 4, 1);
    out.extend_from_slice(&shstr);
    out.extend_from_slice(&dynstr);
    out.extend_from_slice(&dynamic);
    push_section_header(&mut out, 0, 0, 0, 0, 0, 0, 0, 0); // NULL section
    push_section_header(&mut out, n_shstr, 3, shstr_off, shstr_size, 0, 0, 1, 0); // SHT_STRTAB
    push_section_header(&mut out, n_dynstr, 3, dynstr_off, dynstr_size, 0, 0, 1, 0); // SHT_STRTAB
    push_section_header(&mut out, n_dynamic, 6, dynamic_off, dynamic_size, 2, 0, 8, 16); // SHT_DYNAMIC, sh_link=2 (.dynstr)
    out
}

fn push_string(buf: &mut Vec<u8>, s: &str) -> u32 {
    let off = buf.len() as u32;
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    off
}

fn push_dyn(buf: &mut Vec<u8>, tag: u64, val: u64) {
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&val.to_le_bytes());
}

fn write_elf_header(buf: &mut Vec<u8>, e_shoff: u64, e_shnum: u16, e_shstrndx: u16) {
    buf.extend_from_slice(&[
        0x7f, b'E', b'L', b'F', // EI_MAG
        2,    // EI_CLASS = ELFCLASS64
        1,    // EI_DATA = ELFDATA2LSB
        1,    // EI_VERSION
        0, 0, 0, 0, 0, 0, 0, 0, 0, // OS/ABI + pad
    ]);
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
    buf.extend_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
    buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
    buf.extend_from_slice(&e_shoff.to_le_bytes()); // e_shoff
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf.extend_from_slice(&e_shnum.to_le_bytes()); // e_shnum
    buf.extend_from_slice(&e_shstrndx.to_le_bytes()); // e_shstrndx
}

#[allow(clippy::too_many_arguments)]
fn push_section_header(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
    buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}

/// Minimal ELF32 little-endian shared-object with the requested DT_SONAME and
/// DT_NEEDED entries. Mirrors `build_elf_with_needed` for the ELFCLASS32
/// dynamic-section parse path.
pub fn build_elf32_with_needed(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let n_shstr = push_string(&mut shstr, ".shstrtab");
    let n_dynstr = push_string(&mut shstr, ".dynstr");
    let n_dynamic = push_string(&mut shstr, ".dynamic");

    let mut dynstr = vec![0u8];
    let soname_off = soname.map(|s| push_string(&mut dynstr, s));
    let needed_offsets: Vec<u32> = needed
        .iter()
        .map(|n| push_string(&mut dynstr, n))
        .collect();

    let mut dynamic: Vec<u8> = Vec::new();
    if let Some(off) = soname_off {
        push_dyn32(&mut dynamic, 0xe, off); // DT_SONAME
    }
    for off in &needed_offsets {
        push_dyn32(&mut dynamic, 0x1, *off); // DT_NEEDED
    }
    push_dyn32(&mut dynamic, 0x0, 0); // DT_NULL

    // ELF32 header is 52 bytes; section header is 40 bytes; Elf32_Dyn is 8.
    let ehdr_end: u32 = 52;
    let shstr_off = ehdr_end;
    let shstr_size = shstr.len() as u32;
    let dynstr_off = shstr_off + shstr_size;
    let dynstr_size = dynstr.len() as u32;
    let dynamic_off = dynstr_off + dynstr_size;
    let dynamic_size = dynamic.len() as u32;
    let shoff = dynamic_off + dynamic_size;

    let mut out: Vec<u8> = Vec::new();
    write_elf32_header(&mut out, shoff, 4, 1);
    out.extend_from_slice(&shstr);
    out.extend_from_slice(&dynstr);
    out.extend_from_slice(&dynamic);
    push_section_header_32(&mut out, 0, 0, 0, 0, 0, 0, 0, 0);
    push_section_header_32(&mut out, n_shstr, 3, shstr_off, shstr_size, 0, 0, 1, 0);
    push_section_header_32(&mut out, n_dynstr, 3, dynstr_off, dynstr_size, 0, 0, 1, 0);
    push_section_header_32(&mut out, n_dynamic, 6, dynamic_off, dynamic_size, 2, 0, 4, 8);
    out
}

fn push_dyn32(buf: &mut Vec<u8>, tag: u32, val: u32) {
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&val.to_le_bytes());
}

fn write_elf32_header(buf: &mut Vec<u8>, e_shoff: u32, e_shnum: u16, e_shstrndx: u16) {
    buf.extend_from_slice(&[
        0x7f, b'E', b'L', b'F', // EI_MAG
        1,    // EI_CLASS = ELFCLASS32
        1,    // EI_DATA = ELFDATA2LSB
        1,    // EI_VERSION
        0, 0, 0, 0, 0, 0, 0, 0, 0, // OS/ABI + pad
    ]);
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
    buf.extend_from_slice(&3u16.to_le_bytes()); // e_machine = EM_386
    buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_entry
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_phoff
    buf.extend_from_slice(&e_shoff.to_le_bytes()); // e_shoff
    buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    buf.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    buf.extend_from_slice(&40u16.to_le_bytes()); // e_shentsize
    buf.extend_from_slice(&e_shnum.to_le_bytes()); // e_shnum
    buf.extend_from_slice(&e_shstrndx.to_le_bytes()); // e_shstrndx
}

#[allow(clippy::too_many_arguments)]
fn push_section_header_32(
    buf: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u32,
    sh_size: u32,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u32,
    sh_entsize: u32,
) {
    buf.extend_from_slice(&sh_name.to_le_bytes());
    buf.extend_from_slice(&sh_type.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // sh_flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // sh_addr
    buf.extend_from_slice(&sh_offset.to_le_bytes());
    buf.extend_from_slice(&sh_size.to_le_bytes());
    buf.extend_from_slice(&sh_link.to_le_bytes());
    buf.extend_from_slice(&sh_info.to_le_bytes());
    buf.extend_from_slice(&sh_addralign.to_le_bytes());
    buf.extend_from_slice(&sh_entsize.to_le_bytes());
}
