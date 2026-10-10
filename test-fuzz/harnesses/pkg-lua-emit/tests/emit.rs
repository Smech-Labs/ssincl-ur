// Fuzz target: emit_package's argument marshalling (pkg-lua host_api.rs).
// A generated call is rendered as Lua -- a name, a files table and a deps
// table of any shape, strings as byte escapes so non-UTF-8 reaches the
// readers -- and run in a bare sandbox. The oracle predicts the outcome
// from the same value: a well-formed call records exactly the expected
// (name, files, deps); anything else is a runtime error that records
// nothing. MemoryDuringRun is inconclusive but must also record nothing.

use bolero::TypeGenerator;
use pkg_format::{Capability, Deps, DirectoryEntry, FileEntry, ProvideAttrs};
use pkg_lua::{Error, HostApi, LuaSandbox};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::PathBuf;
use std::rc::Rc;

const MEMORY_CAP: usize = 1 << 20;
const INSTRUCTION_CAP: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, TypeGenerator)]
enum Leaf {
    // Always valid UTF-8, so well-formed calls are common enough to check.
    Text(String),
    Str(Vec<u8>),
    Int(i64),
    Bool(bool),
    Table,
}

// The `Good`/`Paths` variants are well-formed by construction; they keep
// accepted calls common. `normalize` rewrites them into the base shapes.
#[derive(Debug, Clone, TypeGenerator)]
enum Name {
    Good(String),
    Any(Leaf),
}

#[derive(Debug, Clone, TypeGenerator)]
enum Files {
    Paths(Vec<String>),
    Seq(Vec<Leaf>),
    Map(Vec<(Leaf, Leaf)>),
    NotTable(Leaf),
}

#[derive(Debug, Clone, TypeGenerator)]
enum Section {
    Good(Vec<(String, String)>),
    Map(Vec<(Leaf, Leaf)>),
    Other(Leaf),
}

#[derive(Debug, Clone, TypeGenerator)]
enum DepsArg {
    Absent,
    Nil,
    Other(Leaf),
    Table {
        requires: Option<Section>,
        provides: Option<Section>,
        conflicts: Option<Section>,
    },
}

#[derive(Debug, TypeGenerator)]
struct Call {
    name: Name,
    files: Files,
    deps: DepsArg,
}

/// `Call` with every well-formed-by-construction variant rewritten into
/// the base shape it stands for.
struct Norm {
    name: Leaf,
    files: Files,
    deps: DepsArg,
}

fn norm_section(s: &Section) -> Section {
    match s {
        Section::Good(pairs) => Section::Map(
            pairs
                .iter()
                .map(|(k, v)| (Leaf::Text(k.clone()), Leaf::Text(v.clone())))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn normalize(call: &Call) -> Norm {
    Norm {
        name: match &call.name {
            Name::Good(t) => Leaf::Text(t.clone()),
            Name::Any(leaf) => leaf.clone(),
        },
        files: match &call.files {
            Files::Paths(ps) => Files::Seq(ps.iter().cloned().map(Leaf::Text).collect()),
            other => other.clone(),
        },
        deps: match &call.deps {
            DepsArg::Table { requires, provides, conflicts } => DepsArg::Table {
                requires: requires.as_ref().map(norm_section),
                provides: provides.as_ref().map(norm_section),
                conflicts: conflicts.as_ref().map(norm_section),
            },
            other => other.clone(),
        },
    }
}

#[derive(Default)]
struct Host {
    packages: Vec<(String, Vec<PathBuf>, Deps)>,
}

impl HostApi for Host {
    fn source_tree(&self) -> Vec<FileEntry> {
        vec![FileEntry::Directory(DirectoryEntry {
            path: "/".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })]
    }
    fn detected_systems(&self) -> Vec<String> {
        Vec::new()
    }
    fn emit_package(&mut self, name: &str, files: &[PathBuf], deps: &Deps) {
        self.packages.push((name.to_owned(), files.to_vec(), deps.clone()));
    }
    fn emit_warning(&mut self, _msg: &str) {}
    fn emit_license(&mut self, _spdx: &str, _files: &[PathBuf]) {}
}

fn lua_leaf(out: &mut String, leaf: &Leaf) {
    match leaf {
        Leaf::Text(t) => lua_leaf(out, &Leaf::Str(t.as_bytes().to_vec())),
        Leaf::Str(bytes) => {
            out.push('"');
            for b in bytes {
                write!(out, "\\{b:03}").unwrap();
            }
            out.push('"');
        }
        // i64::MIN has no literal: 9223372036854775808 lexes as a float.
        Leaf::Int(i64::MIN) => out.push_str("(-9223372036854775807 - 1)"),
        Leaf::Int(n) => write!(out, "({n})").unwrap(),
        Leaf::Bool(b) => write!(out, "{b}").unwrap(),
        Leaf::Table => out.push_str("{}"),
    }
}

fn lua_map(out: &mut String, entries: &[(Leaf, Leaf)]) {
    out.push('{');
    for (k, v) in entries {
        out.push('[');
        lua_leaf(out, k);
        out.push_str("] = ");
        lua_leaf(out, v);
        out.push_str(", ");
    }
    out.push('}');
}

fn lua_section(out: &mut String, s: &Section) {
    match s {
        Section::Map(entries) => lua_map(out, entries),
        Section::Other(leaf) => lua_leaf(out, leaf),
        Section::Good(_) => unreachable!("normalized away"),
    }
}

fn render(call: &Norm) -> String {
    let mut out = String::from("emit_package(");
    lua_leaf(&mut out, &call.name);
    out.push_str(", ");
    match &call.files {
        Files::Seq(items) => {
            out.push('{');
            for item in items {
                lua_leaf(&mut out, item);
                out.push_str(", ");
            }
            out.push('}');
        }
        Files::Map(entries) => lua_map(&mut out, entries),
        Files::NotTable(leaf) => lua_leaf(&mut out, leaf),
        Files::Paths(_) => unreachable!("normalized away"),
    }
    match &call.deps {
        DepsArg::Absent => {}
        DepsArg::Nil => out.push_str(", nil"),
        DepsArg::Other(leaf) => {
            out.push_str(", ");
            lua_leaf(&mut out, leaf);
        }
        DepsArg::Table { requires, provides, conflicts } => {
            out.push_str(", {");
            for (field, section) in [("requires", requires), ("provides", provides), ("conflicts", conflicts)] {
                if let Some(s) = section {
                    write!(out, "{field} = ").unwrap();
                    lua_section(&mut out, s);
                    out.push_str(", ");
                }
            }
            out.push('}');
        }
    }
    out.push(')');
    out
}

fn bytes(leaf: &Leaf) -> Option<&[u8]> {
    match leaf {
        Leaf::Text(t) => Some(t.as_bytes()),
        Leaf::Str(b) => Some(b),
        _ => None,
    }
}

/// Equal as lua table keys. Every `{}` is a distinct table.
fn same_key(a: &Leaf, b: &Leaf) -> bool {
    match (bytes(a), bytes(b)) {
        (Some(x), Some(y)) => x == y,
        (None, None) => *a != Leaf::Table && a == b,
        _ => false,
    }
}

/// Table-constructor semantics: later fields overwrite earlier ones with an
/// equal key.
fn dedup(entries: &[(Leaf, Leaf)]) -> Vec<(Leaf, Leaf)> {
    let mut out: Vec<(Leaf, Leaf)> = Vec::new();
    for (k, v) in entries {
        match out.iter_mut().find(|(ek, _)| same_key(ek, k)) {
            Some(slot) => slot.1 = v.clone(),
            None => out.push((k.clone(), v.clone())),
        }
    }
    out
}

fn utf8(leaf: &Leaf) -> Option<String> {
    String::from_utf8(bytes(leaf)?.to_vec()).ok()
}

fn expect_files(files: &Files) -> Option<Vec<PathBuf>> {
    let values: Vec<Leaf> = match files {
        Files::Seq(items) => items.clone(),
        Files::Map(entries) => {
            let map = dedup(entries);
            let mut by_index = Vec::new();
            for i in 1..=map.len() as i64 {
                let (_, v) = map.iter().find(|(k, _)| *k == Leaf::Int(i))?;
                by_index.push(v.clone());
            }
            by_index
        }
        Files::NotTable(Leaf::Table) => Vec::new(),
        Files::NotTable(_) => return None,
        Files::Paths(_) => unreachable!("normalized away"),
    };
    values.iter().map(|v| utf8(v).map(PathBuf::from)).collect()
}

fn expect_section<V>(
    section: &Option<Section>,
    value: impl Fn(&Leaf) -> Option<V>,
) -> Option<BTreeMap<Capability, V>> {
    let entries = match section {
        None | Some(Section::Other(Leaf::Table)) => return Some(BTreeMap::new()),
        Some(Section::Other(_)) => return None,
        Some(Section::Map(entries)) => dedup(entries),
        Some(Section::Good(_)) => unreachable!("normalized away"),
    };
    let mut out = BTreeMap::new();
    for (k, v) in &entries {
        let key = utf8(k).filter(|k| !k.is_empty())?;
        out.insert(Capability::package(key), value(v)?);
    }
    Some(out)
}

fn expect_deps(deps: &DepsArg) -> Option<Deps> {
    match deps {
        DepsArg::Absent | DepsArg::Nil | DepsArg::Other(Leaf::Table) => Some(Deps::default()),
        DepsArg::Other(_) => None,
        DepsArg::Table { requires, provides, conflicts } => Some(Deps {
            requires: expect_section(requires, utf8)?,
            provides: expect_section(provides, |_| Some(ProvideAttrs::default()))?,
            conflicts: expect_section(conflicts, utf8)?,
        }),
    }
}

fn expect(call: &Norm) -> Option<(String, Vec<PathBuf>, Deps)> {
    Some((utf8(&call.name)?, expect_files(&call.files)?, expect_deps(&call.deps)?))
}

#[test]
fn emit() {
    bolero::check!().with_type::<Call>().for_each(|call: &Call| {
        let call = &normalize(call);
        let host = Rc::new(RefCell::new(Host::default()));
        let mut sb = LuaSandbox::create(MEMORY_CAP, INSTRUCTION_CAP).expect("create");
        sb.install_host_api(host.clone()).expect("install_host_api");
        let script = render(call);
        let result = sb.run(&script);
        drop(sb);
        let recorded = std::mem::take(&mut host.borrow_mut().packages);
        match (result, expect(call)) {
            (Err(Error::MemoryDuringRun), _) => assert!(recorded.is_empty(), "{script}"),
            (Ok(()), Some(want)) => assert_eq!(recorded, vec![want], "{script}"),
            (Err(Error::Runtime(_)), None) => assert!(recorded.is_empty(), "{script}"),
            (got, want) => panic!("{script}\ngot {got:?}, oracle expected {want:?}"),
        }
    });
}
