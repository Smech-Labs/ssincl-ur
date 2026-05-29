use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    ProvideAttrs, Signature,
};

pub(crate) fn canonical_bytes(m: &Manifest) -> Vec<u8> {
    let mut out = String::new();
    write_package(&mut out, &m.package);
    out.push('\n');
    write_payload(&mut out, &m.payload);
    out.push('\n');
    write_deps(&mut out, &m.deps);
    out.push('\n');
    write_multi_installable(&mut out, &m.multi_installable);
    out.push('\n');
    write_drops(&mut out, &m.drops);
    out.push('\n');
    write_license(&mut out, &m.license);
    out.push('\n');
    write_files(&mut out, &m.files);
    write_signature(&mut out, &m.signature);
    out.into_bytes()
}

fn write_package(out: &mut String, p: &PackageHeader) {
    out.push_str("[package]\n");
    write_kv_string(out, "arch", &p.arch);
    write_kv_string(out, "name", &p.name);
    write_kv_int(out, "release", p.release as u64);
    write_kv_string(out, "subpkg", &p.subpkg);
    write_kv_string(out, "version", &p.version);
}

fn write_payload(out: &mut String, p: &PayloadRef) {
    out.push_str("[payload]\n");
    write_kv_string(out, "algorithm", &p.algorithm);
    write_kv_string(out, "sha256", &p.sha256);
    write_kv_int(out, "size", p.size);
}

fn write_deps(out: &mut String, d: &Deps) {
    write_str_map_section(out, "deps.requires", &d.requires);
    write_provides_section(out, &d.provides);
    write_str_map_section(out, "deps.conflicts", &d.conflicts);
}

fn write_str_map_section(out: &mut String, header: &str, map: &BTreeMap<String, String>) {
    out.push('[');
    out.push_str(header);
    out.push_str("]\n");
    if map.is_empty() {
        return;
    }
    for (k, v) in map {
        write_key(out, k);
        out.push_str(" = ");
        write_string(out, v);
        out.push('\n');
    }
    out.push('\n');
}

fn write_provides_section(out: &mut String, provides: &BTreeMap<String, ProvideAttrs>) {
    out.push_str("[deps.provides]\n");
    if provides.is_empty() {
        return;
    }
    for k in provides.keys() {
        write_key(out, k);
        out.push_str(" = {}\n");
    }
    out.push('\n');
}

fn write_multi_installable(out: &mut String, m: &MultiInstallable) {
    out.push_str("[multi-installable]\n");
    out.push_str("enabled = ");
    out.push_str(if m.enabled { "true" } else { "false" });
    out.push('\n');
}

fn write_drops(out: &mut String, d: &Drops) {
    write_str_map_section(out, "drops.sysusers", &d.sysusers);
    write_str_map_section(out, "drops.tmpfiles", &d.tmpfiles);
    write_str_map_section(out, "drops.preset", &d.preset);
}

fn write_license(out: &mut String, l: &License) {
    out.push_str("[license]\n");
    write_kv_string(out, "spdx", &l.spdx);
    if l.files.is_empty() {
        out.push_str("files = []\n");
    } else {
        out.push_str("files = [\n");
        let mut sorted: Vec<&crate::LicenseFileEntry> = l.files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        for entry in sorted {
            out.push_str("    { path = ");
            write_string(out, &entry.path);
            out.push_str(", spdx = ");
            write_string(out, &entry.spdx);
            out.push_str(" },\n");
        }
        out.push_str("]\n");
    }
}

fn write_files(out: &mut String, files: &[FileEntry]) {
    let mut sorted: Vec<&FileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.path().cmp(b.path()));
    for f in sorted {
        out.push_str("[[files]]\n");
        // Keys within each [[files]] entry are emitted in
        // alphabetical order so canonical bytes stay deterministic:
        // build_id < gid < mode < path < sha256 < size < target < type < uid.
        // build_id is omitted entirely when absent (Option::None).
        match f {
            FileEntry::Regular(r) => {
                let mut mode = String::with_capacity(4);
                let _ = write!(mode, "{:04o}", r.mode);
                if let Some(id) = &r.build_id {
                    write_kv_string(out, "build_id", id);
                }
                write_kv_int(out, "gid", r.gid as u64);
                write_kv_string(out, "mode", &mode);
                write_kv_string(out, "path", &r.path);
                write_kv_string(out, "sha256", &r.sha256);
                write_kv_int(out, "size", r.size);
                write_kv_string(out, "type", "regular");
                write_kv_int(out, "uid", r.uid as u64);
            }
            FileEntry::Symlink(s) => {
                write_kv_int(out, "gid", s.gid as u64);
                write_kv_string(out, "path", &s.path);
                write_kv_string(out, "target", &s.target);
                write_kv_string(out, "type", "symlink");
                write_kv_int(out, "uid", s.uid as u64);
            }
            FileEntry::Directory(d) => {
                let mut mode = String::with_capacity(4);
                let _ = write!(mode, "{:04o}", d.mode);
                write_kv_int(out, "gid", d.gid as u64);
                write_kv_string(out, "mode", &mode);
                write_kv_string(out, "path", &d.path);
                write_kv_string(out, "type", "directory");
                write_kv_int(out, "uid", d.uid as u64);
            }
        }
        out.push('\n');
    }
}

fn write_signature(out: &mut String, s: &Signature) {
    out.push_str("[signature]\n");
    write_kv_string(out, "algorithm", &s.algorithm);
    write_kv_string(out, "public_key", &s.public_key);
    write_kv_string(out, "value", &s.value);
}

fn write_kv_string(out: &mut String, key: &str, value: &str) {
    write_key(out, key);
    out.push_str(" = ");
    write_string(out, value);
    out.push('\n');
}

fn write_kv_int(out: &mut String, key: &str, value: u64) {
    write_key(out, key);
    out.push_str(" = ");
    let _ = write!(out, "{value}");
    out.push('\n');
}

fn write_key(out: &mut String, key: &str) {
    if is_bare_key(key) {
        out.push_str(key);
    } else {
        write_string(out, key);
    }
}

fn is_bare_key(key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    key.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn write_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
