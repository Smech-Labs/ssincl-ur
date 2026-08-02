use std::collections::BTreeSet;

use pkg_format::FileEntry;
use pkg_resolve::PackageId;

use crate::cli::QueryArgs;
use crate::cmd::{Ctx, Error};
use crate::common::subpkg::expand_installed;

pub fn run(ctx: &Ctx, args: QueryArgs) -> Result<(), Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    // A bare name reports every installed subpkg of it. Nothing is filtered:
    // query is introspection, so hiding an installed debug subpkg would lie.
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    let wanted = expand_installed(&installed, &args.name).map_err(Error::State)?;
    crate::common::verbose::log(
        1,
        format!("query {}: {} installed subpkg(s) match", args.name, wanted.len()),
    );
    let mut hits = Vec::new();
    for (id, m) in state.list() {
        if wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            crate::common::verbose::log(3, format!("hit {}/{} ({} file(s))", id.name, id.subpkg, m.files.len()));
            hits.push((id.clone(), m.clone()));
        }
    }
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "hits": hits.iter().map(|(id, m)| {
                let mut obj = serde_json::json!({
                    "name":    id.name,
                    "subpkg":  id.subpkg,
                    "variant": id.variant,
                    "version": m.package.version,
                    "release": m.package.release,
                    "arch":    m.package.arch,
                });
                let map = obj.as_object_mut().unwrap();
                if args.provides {
                    map.insert("provides".into(), caps_json(m.deps.provides.keys()));
                }
                if args.requires {
                    map.insert("requires".into(), caps_json(m.deps.requires.keys()));
                }
                if args.conflicts {
                    map.insert("conflicts".into(), caps_json(m.deps.conflicts.keys()));
                }
                if args.files {
                    map.insert("files".into(), files_json(&m.files));
                }
                obj
            }).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    for (id, m) in hits {
        println!(
            "{}/{} {}-{} {}{}",
            id.name,
            id.subpkg,
            m.package.version,
            m.package.release,
            m.package.arch,
            id.variant.as_ref().map(|v| format!(" (variant {})", v)).unwrap_or_default(),
        );
        if args.provides {
            print_caps("provides", m.deps.provides.keys());
        }
        if args.requires {
            print_caps("requires", m.deps.requires.keys());
        }
        if args.conflicts {
            print_caps("conflicts", m.deps.conflicts.keys());
        }
        if args.files {
            for f in &m.files {
                println!("  {}", file_line(f));
            }
        }
    }
    Ok(())
}

/// One `<type> <mode> <path>` line. `type` is `f`/`l`/`d`; `mode` is 4-digit
/// octal (symlinks report `0777`, matching their fixed on-disk permission).
/// A symlink appends `-> <target>`.
fn file_line(f: &FileEntry) -> String {
    match f {
        FileEntry::Regular(r) => format!("f {:04o} {}", r.mode & 0o7777, r.path),
        FileEntry::Symlink(s) => format!("l 0777 {} -> {}", s.path, s.target),
        FileEntry::Directory(d) => format!("d {:04o} {}", d.mode & 0o7777, d.path),
    }
}

fn print_caps<'a>(rel: &str, caps: impl Iterator<Item = &'a pkg_format::Capability>) {
    for c in caps {
        println!("  {rel} {c}");
    }
}

fn files_json(files: &[FileEntry]) -> serde_json::Value {
    serde_json::Value::Array(
        files
            .iter()
            .map(|f| match f {
                FileEntry::Regular(r) => serde_json::json!({
                    "type": "file",
                    "path": r.path,
                    "mode": format!("{:04o}", r.mode & 0o7777),
                    "size": r.size,
                    "sha256": r.sha256,
                }),
                FileEntry::Symlink(s) => serde_json::json!({
                    "type": "symlink",
                    "path": s.path,
                    "target": s.target,
                }),
                FileEntry::Directory(d) => serde_json::json!({
                    "type": "dir",
                    "path": d.path,
                    "mode": format!("{:04o}", d.mode & 0o7777),
                }),
            })
            .collect(),
    )
}

fn caps_json<'a>(caps: impl Iterator<Item = &'a pkg_format::Capability>) -> serde_json::Value {
    serde_json::Value::Array(caps.map(|c| serde_json::Value::String(c.to_string())).collect())
}
