//! The Debian-shaped `spk/` package directory (see `SPK-DIR.md` at the repo root).
//!
//! [`read`] turns `<pkg>/spk/` into the recipe document: the same TOML table
//! that `recipe.toml` holds. Ur's recipe parser (`autobuilder_core::recipe`)
//! then validates it exactly as before, so there is one parser and one set of
//! rules for both formats. [`write`] does the reverse, for migration.
//!
//! Layout: `control` (deb822), `changelog` (Debian format; the top entry gives
//! version and release), `copyright` (DEP-5; `Files: *` gives the license
//! hint), `sources` (deb822), `rules` (deb822 sections), `patches/series`
//! (quilt) with the patch stage in a DEP-3 `X-Spk-Stage` header.

mod changelog;
mod deb822;

use std::path::{Component, Path, PathBuf};

use toml::{Table, Value};

pub use changelog::{NewEntry, add_entry, rfc2822, top_of};
use deb822::{Field, Paragraph, Writer, comma_items, line_items};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("spk/{file}:{line}: {msg}")]
    Syntax { file: String, line: usize, msg: String },
    #[error("spk/{file}: {msg}")]
    Invalid { file: String, msg: String },
    #[error("cannot express {what} in spk/: {msg}")]
    Unrepresentable { what: String, msg: String },
    #[error("{path} already exists")]
    Exists { path: PathBuf },
}

impl Error {
    fn syntax(file: &str, line: usize, msg: &str) -> Self {
        Error::Syntax { file: file.to_string(), line, msg: msg.to_string() }
    }
    fn invalid(file: &str, msg: &str) -> Self {
        Error::Invalid { file: file.to_string(), msg: msg.to_string() }
    }
    fn unrep(what: &str, msg: &str) -> Self {
        Error::Unrepresentable { what: what.to_string(), msg: msg.to_string() }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What [`write`] needs that a recipe document does not carry.
#[derive(Debug, Clone)]
pub struct WriteOptions {
    /// `Name <email>`, written to `Maintainer:` and the changelog trailer.
    pub maintainer: String,
    /// UNIX time of the changelog entry.
    pub timestamp: i64,
    /// Changelog distribution (suite), e.g. `rolling`.
    pub distribution: String,
    /// Text of the single changelog bullet.
    pub changelog_message: String,
}

// ---------------------------------------------------------------- schema

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bool,
    Int,
    Str,
    List,
}
use Kind::{Bool, Int, List, Str};

type Schema = &'static [(&'static str, Kind)];

const BUILD: Schema = &[
    ("serial", Bool),
    ("timeout_secs", Int),
    ("hardening", Bool),
    ("lto", Bool),
    ("makefile", Str),
    ("subdir", Str),
    ("seccomp", Str),
    ("license_scan_exclude", List),
    ("post_install", List),
    ("strip_exclude", List),
];
const CHECK: Schema = &[
    ("enabled", Bool),
    ("required", Bool),
    ("command", Str),
    ("args", List),
    ("cwd", Str),
    ("runner", Str),
];
const RUST: Schema = &[("features", List), ("default_features", Bool), ("crate_type", Str)];
const CDYLIB: Schema = &[("name", Str), ("soversion", Str)];
const CRATE_OVERRIDE: Schema = &[("name", Str), ("version", Str), ("reason", Str)];
const PROBES: Schema = &[("disabled", List), ("preferred", Str)];
const CLASSIFY: Schema = &[("arch_neutral", List), ("arch_specific", List)];
const CLASSIFY_RULE: Schema = &[("pattern", Str), ("target", Str), ("locale", Bool)];
const PERMISSION: Schema = &[("path", Str), ("mode", Str)];
const PACKAGE: Schema = &[("exclude", List)];
const SOURCE: Schema = &[("name", Str), ("url", Str), ("sha256", Str), ("path", Str), ("unpack_to", Str)];
const ENV_OPS: Schema = &[("erase", Str), ("prepend", Str), ("append", Str)];

/// `timeout_secs` -> `Timeout-Secs`.
fn field_name(key: &str) -> String {
    key.split('_')
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// `Timeout-Secs` -> `timeout_secs`.
fn key_name(field: &str) -> String {
    field.to_ascii_lowercase().replace('-', "_")
}

// ---------------------------------------------------------------- read

/// Read `spk_dir` (a package's `spk/` directory) into a recipe document.
pub fn read(spk_dir: &Path) -> Result<Table> {
    let control = deb822::parse(&read_text(spk_dir, "control")?, "control")?;
    let top = changelog::parse_top(&read_text(spk_dir, "changelog")?, "changelog")?;
    let license = copyright_license(&read_text(spk_dir, "copyright")?)?;

    let mut doc = Table::new();
    read_control(&control, &top, license, &mut doc)?;

    if let Some(text) = read_text_opt(spk_dir, "sources")? {
        let mut sources = Vec::new();
        for p in deb822::parse(&text, "sources")? {
            sources.push(Value::Table(read_source(&p)?));
        }
        if !sources.is_empty() {
            doc.insert("source".into(), Value::Array(sources));
        }
    }

    let patches = read_series(spk_dir)?;
    if !patches.is_empty() {
        doc.insert("patch".into(), Value::Array(patches));
    }

    if let Some(text) = read_text_opt(spk_dir, "rules")? {
        read_rules(&deb822::parse(&text, "rules")?, &mut doc)?;
    }
    Ok(doc)
}

fn read_text(dir: &Path, name: &str) -> Result<String> {
    let path = dir.join(name);
    std::fs::read_to_string(&path).map_err(|source| Error::Io { path, source })
}

fn read_text_opt(dir: &Path, name: &str) -> Result<Option<String>> {
    let path = dir.join(name);
    match std::fs::read_to_string(&path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Io { path, source }),
    }
}

const SOURCE_PARA_INFO: &[&str] = &[
    "Maintainer",
    "Uploaders",
    "Section",
    "Priority",
    "Standards-Version",
    "Vcs-Git",
    "Vcs-Browser",
    "Rules-Requires-Root",
];

fn read_control(paras: &[Paragraph], top: &changelog::Top, license: String, doc: &mut Table) -> Result<()> {
    let src = paras.first().ok_or_else(|| Error::invalid("control", "no paragraphs"))?;
    let name = &src
        .get("Source")
        .ok_or_else(|| Error::syntax("control", src.line, "first paragraph needs `Source:`"))?
        .first;
    if *name != top.name {
        return Err(Error::invalid(
            "control",
            &format!("Source `{name}` does not match the changelog package `{}`", top.name),
        ));
    }
    let mut recipe = Table::new();
    let mut build_deps = Table::new();
    for f in &src.fields {
        match key_name(&f.name).as_str() {
            "source" => {}
            "homepage" => {
                no_cont(f, "control")?;
                recipe.insert("homepage".into(), Value::String(f.first.clone()));
            }
            "architecture" => {
                no_cont(f, "control")?;
                if f.first != "any" {
                    recipe.insert("arch".into(), Value::String(f.first.clone()));
                }
            }
            "build_depends" => {
                let (mut needed, mut native) = (Vec::new(), Vec::new());
                for item in comma_items(f, "control")? {
                    match item.strip_suffix(":native") {
                        Some(n) => native.push(Value::String(n.to_string())),
                        None => needed.push(Value::String(item)),
                    }
                }
                build_deps.insert("needed".into(), Value::Array(needed));
                if !native.is_empty() {
                    build_deps.insert("host_only".into(), Value::Array(native));
                }
            }
            "description" => {
                recipe.insert("description".into(), Value::String(f.first.clone()));
                if !f.cont.is_empty() {
                    let mut long = String::new();
                    for l in &f.cont {
                        long.push_str(if l == "." { "" } else { l });
                        long.push('\n');
                    }
                    recipe.insert("summary".into(), Value::String(long));
                }
            }
            _ if SOURCE_PARA_INFO.iter().any(|i| i.eq_ignore_ascii_case(&f.name)) => {}
            _ => {
                return Err(Error::syntax("control", f.line, &format!("unknown source field `{}`", f.name)));
            }
        }
    }
    // Keys in RawRecipe order: identity first.
    let mut r = Table::new();
    r.insert("name".into(), Value::String(name.clone()));
    r.insert("version".into(), Value::String(top.version.clone()));
    r.insert("release".into(), Value::Integer(i64::from(top.release)));
    r.insert("license_hint".into(), Value::String(license));
    r.extend(recipe);
    doc.insert("recipe".into(), Value::Table(r));
    if !build_deps.is_empty() {
        doc.insert("build_deps".into(), Value::Table(build_deps));
    }

    let mut deps = Table::new();
    let mut subs = Table::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in &paras[1..] {
        let pkg = &p
            .get("Package")
            .ok_or_else(|| Error::syntax("control", p.line, "binary paragraph needs `Package:`"))?
            .first;
        if !seen.insert(pkg.clone()) {
            return Err(Error::syntax("control", p.line, &format!("duplicate Package `{pkg}`")));
        }
        let sub = if pkg == name {
            None
        } else {
            match pkg.strip_prefix(&format!("{name}-")) {
                Some(s) if !s.is_empty() => Some(s.to_string()),
                _ => {
                    return Err(Error::syntax(
                        "control",
                        p.line,
                        &format!("Package `{pkg}` must be `{name}` or `{name}-<subpackage>`"),
                    ));
                }
            }
        };
        let mut depends: Option<Vec<Value>> = None;
        for f in &p.fields {
            match key_name(&f.name).as_str() {
                "package" | "description" | "section" => {}
                "depends" => {
                    depends = Some(comma_items(f, "control")?.into_iter().map(Value::String).collect());
                }
                "conflicts" if sub.is_none() => {
                    let c = comma_items(f, "control")?.into_iter().map(Value::String).collect();
                    deps.insert("extra_conflicts".into(), Value::Array(c));
                }
                "conflicts" => {
                    return Err(Error::syntax("control", f.line, "`Conflicts:` is only supported on the main package"));
                }
                _ => {
                    return Err(Error::syntax("control", f.line, &format!("unknown binary field `{}`", f.name)));
                }
            }
        }
        match sub {
            None => {
                if let Some(d) = depends {
                    deps.insert("extra_requires".into(), Value::Array(d));
                }
            }
            Some(s) => {
                subs.insert(s, Value::Array(depends.unwrap_or_default()));
            }
        }
    }
    if !subs.is_empty() {
        deps.insert("subpackage_requires".into(), Value::Table(subs));
    }
    if !deps.is_empty() {
        doc.insert("deps".into(), Value::Table(deps));
    }
    Ok(())
}

/// License of the DEP-5 `Files: *` stanza (first line of `License:`).
fn copyright_license(text: &str) -> Result<String> {
    for p in deb822::parse(text, "copyright")? {
        let Some(files) = p.get("Files") else { continue };
        let mut globs = files.first.split_whitespace().chain(files.cont.iter().flat_map(|c| c.split_whitespace()));
        if globs.next() != Some("*") {
            continue;
        }
        let lic = p
            .get("License")
            .map(|l| l.first.trim().to_string())
            .filter(|l| !l.is_empty())
            .ok_or_else(|| Error::syntax("copyright", p.line, "`Files: *` stanza needs a `License:`"))?;
        return Ok(lic);
    }
    Err(Error::invalid("copyright", "no `Files: *` stanza (DEP-5)"))
}

fn read_series(spk_dir: &Path) -> Result<Vec<Value>> {
    let Some(text) = read_text_opt(&spk_dir.join("patches"), "series")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let file = words.next().unwrap_or_default();
        if !is_safe_relative(file) {
            return Err(Error::syntax("patches/series", i + 1, &format!("unsafe patch path `{file}`")));
        }
        let mut t = Table::new();
        t.insert("file".into(), Value::String(file.to_string()));
        for opt in words {
            let n = opt
                .strip_prefix("-p")
                .and_then(|n| n.parse::<i64>().ok())
                .ok_or_else(|| Error::syntax("patches/series", i + 1, &format!("unsupported option `{opt}` (only -pN)")))?;
            t.insert("strip".into(), Value::Integer(n));
        }
        let path = spk_dir.join("patches").join(file);
        let bytes = std::fs::read(&path).map_err(|source| Error::Io { path, source })?;
        if let Some(stage) = stage_header(&bytes) {
            t.insert("stage".into(), Value::String(stage));
        }
        out.push(Value::Table(t));
    }
    Ok(out)
}

fn read_rules(paras: &[Paragraph], doc: &mut Table) -> Result<()> {
    let mut singletons = std::collections::BTreeSet::new();
    for p in paras {
        let section = p
            .get("Section")
            .ok_or_else(|| Error::syntax("rules", p.line, "paragraph needs `Section:`"))?
            .first
            .to_ascii_lowercase();
        let once = |s: &mut std::collections::BTreeSet<String>| {
            if s.insert(section.clone()) {
                Ok(())
            } else {
                Err(Error::syntax("rules", p.line, &format!("duplicate `Section: {section}`")))
            }
        };
        match section.as_str() {
            "build" | "check" | "probes" | "package" | "classify" | "rust" | "rust-cdylib" => {
                once(&mut singletons)?;
            }
            _ => {}
        }
        match section.as_str() {
            "build" => merge(sub(doc, "build"), read_fields(p, BUILD, &["Section"], "rules")?),
            "check" => merge(sub(doc, "check"), read_fields(p, CHECK, &["Section"], "rules")?),
            "probes" => merge(sub(doc, "probes"), read_fields(p, PROBES, &["Section"], "rules")?),
            "package" => merge(sub(doc, "package"), read_fields(p, PACKAGE, &["Section"], "rules")?),
            "classify" => merge(sub(doc, "classify"), read_fields(p, CLASSIFY, &["Section"], "rules")?),
            "rust" => {
                let mut t = read_fields(p, RUST, &["Section", "Dep-Externs"], "rules")?;
                if let Some(f) = p.get("Dep-Externs") {
                    let mut m = Table::new();
                    for item in line_items(f) {
                        let (k, v) = item.split_once('=').ok_or_else(|| {
                            Error::syntax("rules", f.line, &format!("Dep-Externs entry `{item}` is not `dep=import`"))
                        })?;
                        m.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
                    }
                    t.insert("dep_externs".into(), Value::Table(m));
                }
                merge(sub(doc, "rust"), t);
            }
            "rust-cdylib" => {
                let t = read_fields(p, CDYLIB, &["Section"], "rules")?;
                sub(doc, "rust").insert("cdylib".into(), Value::Table(t));
            }
            "rust-crate-override" => {
                let t = read_fields(p, CRATE_OVERRIDE, &["Section"], "rules")?;
                push(sub(doc, "rust"), "crate_overrides", Value::Table(t));
            }
            "classify-rule" => {
                let t = read_fields(p, CLASSIFY_RULE, &["Section"], "rules")?;
                push(sub(doc, "classify"), "prepend", Value::Table(t));
            }
            "permission" => {
                let t = read_fields(p, PERMISSION, &["Section"], "rules")?;
                push(doc, "permissions", Value::Table(t));
            }
            "probe-args" => {
                let probe = p
                    .get("Probe")
                    .ok_or_else(|| Error::syntax("rules", p.line, "probe-args needs `Probe:`"))?;
                no_cont(probe, "rules")?;
                for f in &p.fields {
                    if !["section", "probe", "args"].contains(&key_name(&f.name).as_str()) {
                        return Err(Error::syntax("rules", f.line, &format!("unknown probe-args field `{}`", f.name)));
                    }
                }
                let args = p.get("Args").map(line_items).unwrap_or_default();
                let pa = sub(doc, "probe_args");
                if pa.contains_key(&probe.first) {
                    return Err(Error::syntax("rules", p.line, &format!("duplicate probe-args for `{}`", probe.first)));
                }
                pa.insert(probe.first.clone(), Value::Array(args.into_iter().map(Value::String).collect()));
            }
            "env" => {
                let name = p.get("Name").ok_or_else(|| Error::syntax("rules", p.line, "env needs `Name:`"))?;
                no_cont(name, "rules")?;
                let value = match p.get("Value") {
                    Some(v) => {
                        no_cont(v, "rules")?;
                        if p.fields.len() != 3 {
                            return Err(Error::syntax("rules", p.line, "env `Value:` can't be combined with other fields"));
                        }
                        Value::String(v.first.clone())
                    }
                    None => Value::Table(read_fields(p, ENV_OPS, &["Section", "Name"], "rules")?),
                };
                let env = sub(doc, "env");
                if env.contains_key(&name.first) {
                    return Err(Error::syntax("rules", p.line, &format!("duplicate env `{}`", name.first)));
                }
                env.insert(name.first.clone(), value);
            }
            other => {
                return Err(Error::syntax("rules", p.line, &format!("unknown section `{other}`")));
            }
        }
    }
    Ok(())
}

fn read_fields(p: &Paragraph, schema: Schema, skip: &[&str], file: &str) -> Result<Table> {
    let mut t = Table::new();
    for f in &p.fields {
        if skip.iter().any(|s| f.name.eq_ignore_ascii_case(s)) {
            continue;
        }
        let key = key_name(&f.name);
        let kind = schema
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, k)| *k)
            .ok_or_else(|| Error::syntax(file, f.line, &format!("unknown field `{}`", f.name)))?;
        let v = match kind {
            Bool => {
                no_cont(f, file)?;
                match f.first.to_ascii_lowercase().as_str() {
                    "yes" => Value::Boolean(true),
                    "no" => Value::Boolean(false),
                    _ => return Err(Error::syntax(file, f.line, &format!("`{}` must be yes or no", f.name))),
                }
            }
            Int => {
                no_cont(f, file)?;
                let n: i64 = f
                    .first
                    .parse()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| Error::syntax(file, f.line, &format!("`{}` must be a non-negative integer", f.name)))?;
                Value::Integer(n)
            }
            Str => {
                no_cont(f, file)?;
                Value::String(f.first.clone())
            }
            List => Value::Array(line_items(f).into_iter().map(Value::String).collect()),
        };
        t.insert(key, v);
    }
    Ok(t)
}

fn no_cont(f: &Field, file: &str) -> Result<()> {
    if f.cont.is_empty() {
        Ok(())
    } else {
        Err(Error::syntax(file, f.line, &format!("`{}` takes a single-line value", f.name)))
    }
}

fn sub<'a>(t: &'a mut Table, key: &str) -> &'a mut Table {
    if !t.contains_key(key) {
        t.insert(key.to_string(), Value::Table(Table::new()));
    }
    t.get_mut(key).and_then(Value::as_table_mut).expect("just inserted as a table")
}

fn push(t: &mut Table, key: &str, v: Value) {
    if !t.contains_key(key) {
        t.insert(key.to_string(), Value::Array(Vec::new()));
    }
    t.get_mut(key).and_then(Value::as_array_mut).expect("just inserted as an array").push(v);
}

fn merge(into: &mut Table, from: Table) {
    into.extend(from);
}

// ---------------------------------------------------------------- patches

/// Length of the DEP-3 / mail header that precedes the first diff line.
fn header_len(bytes: &[u8]) -> usize {
    let mut off = 0;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if [&b"--- "[..], b"+++ ", b"diff ", b"Index: ", b"@@ "].iter().any(|m| line.starts_with(m)) {
            return off;
        }
        off += line.len();
    }
    bytes.len()
}

fn is_stage_line(line: &[u8]) -> bool {
    line.len() >= 12 && line[..12].eq_ignore_ascii_case(b"x-spk-stage:")
}

fn stage_header(bytes: &[u8]) -> Option<String> {
    bytes[..header_len(bytes)]
        .split_inclusive(|b| *b == b'\n')
        .find(|l| is_stage_line(l))
        .map(|l| String::from_utf8_lossy(&l[12..]).trim().to_string())
}

/// Set (or, for the default `build` stage, remove) the `X-Spk-Stage` header.
fn with_stage_header(bytes: &[u8], stage: Option<&str>) -> Vec<u8> {
    let (head, body) = bytes.split_at(header_len(bytes));
    let mut out = Vec::with_capacity(bytes.len() + 32);
    if let Some(s) = stage.filter(|s| *s != "build") {
        out.extend_from_slice(format!("X-Spk-Stage: {s}\n").as_bytes());
    }
    for line in head.split_inclusive(|b| *b == b'\n') {
        if !is_stage_line(line) {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

fn is_safe_relative(p: &str) -> bool {
    !p.is_empty() && Path::new(p).components().all(|c| matches!(c, Component::Normal(_)))
}

// ---------------------------------------------------------------- write

const TOP_KEYS: &[&str] = &[
    "recipe",
    "source",
    "patch",
    "build_deps",
    "rust",
    "deps",
    "probes",
    "probe_args",
    "build",
    "check",
    "classify",
    "env",
    "package",
    "permissions",
];

/// Write `doc` (a parsed `recipe.toml`) as `spk_dir`. Patch files are read
/// from `recipe_root/patches/`. Everything is rendered in memory first, so a
/// recipe that can't be expressed leaves nothing behind.
pub fn write(doc: &Table, recipe_root: &Path, spk_dir: &Path, opts: &WriteOptions) -> Result<()> {
    if spk_dir.exists() {
        return Err(Error::Exists { path: spk_dir.to_path_buf() });
    }
    let (_, files) = render_files(doc, recipe_root, spk_dir, opts)?;
    write_files(files)
}

/// Rewrite an existing `spk_dir` from `doc` (stage 3: consumers edit a recipe
/// by reading `spk/` into a document, changing it and calling this).
///
/// Everything is rendered in memory first. The changelog keeps its history: a
/// new entry for `opts` is put on top when the document's `version-release`
/// differs from the newest entry, and replaces that entry when it is the same
/// (an edit that does not move the release). Patch files are read from
/// `spk_dir/patches/`, so a document obtained from [`read`] round-trips. Files
/// the new document no longer needs (`sources`, `rules`, patches) are removed.
pub fn update(doc: &Table, spk_dir: &Path, opts: &WriteOptions) -> Result<()> {
    let old = read_text(spk_dir, "changelog")?;
    let top = changelog::parse_top(&old, "changelog")?;
    let (new_top, mut files) = render_files(doc, spk_dir, spk_dir, opts)?;
    let entry = files
        .iter_mut()
        .find(|(p, _)| p == &spk_dir.join("changelog"))
        .ok_or_else(|| Error::unrep("changelog", "not rendered"))?;
    let history = if (new_top.version.as_str(), new_top.release) == (top.version.as_str(), top.release) {
        changelog::drop_top(&old)
    } else {
        old.trim_start().to_string()
    };
    if !history.is_empty() {
        entry.1.extend_from_slice(b"\n");
        entry.1.extend_from_slice(history.as_bytes());
    }
    for stale in ["sources", "rules"] {
        let p = spk_dir.join(stale);
        if p.exists() && !files.iter().any(|(f, _)| f == &p) {
            std::fs::remove_file(&p).map_err(|source| Error::Io { path: p, source })?;
        }
    }
    let patches = spk_dir.join("patches");
    if patches.exists() {
        std::fs::remove_dir_all(&patches).map_err(|source| Error::Io { path: patches, source })?;
    }
    write_files(files)
}

fn write_files(files: Vec<(PathBuf, Vec<u8>)>) -> Result<()> {
    for (path, bytes) in files {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| Error::Io { path: parent.to_path_buf(), source })?;
        }
        std::fs::write(&path, bytes).map_err(|source| Error::Io { path, source })?;
    }
    Ok(())
}

/// Render every file of `spk_dir` in memory; also returns the changelog header
/// the document implies.
fn render_files(
    doc: &Table,
    recipe_root: &Path,
    spk_dir: &Path,
    opts: &WriteOptions,
) -> Result<(changelog::Top, Vec<(PathBuf, Vec<u8>)>)> {
    only_keys(doc, TOP_KEYS, "recipe document")?;
    let recipe = table(doc, "recipe")?.ok_or_else(|| Error::unrep("recipe document", "missing [recipe]"))?;
    only_keys(
        recipe,
        &["name", "version", "release", "description", "homepage", "license_hint", "summary", "arch"],
        "[recipe]",
    )?;
    let name = string(recipe, "name", "[recipe]")?.ok_or_else(|| Error::unrep("[recipe]", "missing name"))?;
    let version = string(recipe, "version", "[recipe]")?.ok_or_else(|| Error::unrep("[recipe]", "missing version"))?;
    let release = match recipe.get("release") {
        Some(Value::Integer(n)) => u32::try_from(*n).map_err(|_| Error::unrep("recipe.release", "out of range"))?,
        _ => return Err(Error::unrep("recipe.release", "missing or not an integer")),
    };
    let license = string(recipe, "license_hint", "[recipe]")?.unwrap_or_default();
    check_scalar(&license, "recipe.license_hint")?;
    check_scalar(&name, "recipe.name")?;

    let control = render_control(doc, recipe, &name, opts)?;
    let changelog = changelog::render(&name, &version, release, opts);
    let copyright = render_copyright(&name, string(recipe, "homepage", "[recipe]")?.as_deref(), &license);
    let sources = render_sources(doc)?;
    let (series, patch_files) = render_patches(doc, recipe_root)?;
    let rules = render_rules(doc)?;

    let mut files: Vec<(PathBuf, Vec<u8>)> = vec![
        (spk_dir.join("control"), control.into_bytes()),
        (spk_dir.join("changelog"), changelog.into_bytes()),
        (spk_dir.join("copyright"), copyright.into_bytes()),
    ];
    if let Some(s) = sources {
        files.push((spk_dir.join("sources"), s.into_bytes()));
    }
    if let Some(r) = rules {
        files.push((spk_dir.join("rules"), r.into_bytes()));
    }
    if let Some(s) = series {
        files.push((spk_dir.join("patches").join("series"), s.into_bytes()));
        for (rel, bytes) in patch_files {
            files.push((spk_dir.join("patches").join(rel), bytes));
        }
    }
    let top = changelog::Top { name: name.clone(), version: version.clone(), release };
    Ok((top, files))
}

fn render_control(doc: &Table, recipe: &Table, name: &str, opts: &WriteOptions) -> Result<String> {
    let mut w = Writer::default();
    w.paragraph();
    w.field("Source", name);
    w.field("Maintainer", &opts.maintainer);
    if let Some(h) = string(recipe, "homepage", "[recipe]")? {
        check_scalar(&h, "recipe.homepage")?;
        w.field("Homepage", &h);
    }
    if let Some(a) = string(recipe, "arch", "[recipe]")? {
        check_scalar(&a, "recipe.arch")?;
        if a == "any" {
            return Err(Error::unrep("recipe.arch", "`any` is reserved for \"no arch override\""));
        }
        w.field("Architecture", &a);
    }
    if let Some(bd) = table(doc, "build_deps")? {
        only_keys(bd, &["needed", "host_only"], "[build_deps]")?;
        let needed = strings(bd, "needed", "build_deps.needed")?;
        let native = strings(bd, "host_only", "build_deps.host_only")?;
        if needed.is_some() || native.as_ref().is_some_and(|n| !n.is_empty()) {
            let mut items = Vec::new();
            for n in needed.unwrap_or_default() {
                dep_entry(&n, "build_deps.needed")?;
                if n.ends_with(":native") {
                    return Err(Error::unrep("build_deps.needed", &format!("`{n}` ends in the reserved `:native`")));
                }
                items.push(n);
            }
            for n in native.unwrap_or_default() {
                dep_entry(&n, "build_deps.host_only")?;
                items.push(format!("{n}:native"));
            }
            w.comma_list("Build-Depends", &items);
        }
    }
    let desc = string(recipe, "description", "[recipe]")?;
    let summary = string(recipe, "summary", "[recipe]")?.filter(|s| !s.is_empty());
    if desc.is_some() || summary.is_some() {
        let d = desc.unwrap_or_default();
        check_scalar(&d, "recipe.description")?;
        w.field("Description", &d);
        if let Some(s) = summary {
            let body = s.strip_suffix('\n').unwrap_or(&s);
            for line in body.split('\n') {
                if line == "." {
                    return Err(Error::unrep("recipe.summary", "a line consisting of just `.`"));
                }
                w.cont(if line.is_empty() { "." } else { line });
            }
        }
    }

    let deps = table(doc, "deps")?;
    if let Some(d) = deps {
        only_keys(d, &["extra_requires", "extra_conflicts", "subpackage_requires"], "[deps]")?;
    }
    w.paragraph();
    w.field("Package", name);
    if let Some(d) = deps {
        if let Some(r) = strings(d, "extra_requires", "deps.extra_requires")? {
            r.iter().try_for_each(|e| dep_entry(e, "deps.extra_requires"))?;
            w.comma_list("Depends", &r);
        }
        if let Some(c) = strings(d, "extra_conflicts", "deps.extra_conflicts")? {
            c.iter().try_for_each(|e| dep_entry(e, "deps.extra_conflicts"))?;
            w.comma_list("Conflicts", &c);
        }
        if let Some(subs) = table(d, "subpackage_requires")? {
            for (sub, v) in subs {
                check_scalar(sub, "deps.subpackage_requires")?;
                if sub.is_empty() || sub.contains(char::is_whitespace) {
                    return Err(Error::unrep("deps.subpackage_requires", &format!("subpackage name `{sub}`")));
                }
                let Value::Array(a) = v else {
                    return Err(Error::unrep("deps.subpackage_requires", "values must be arrays"));
                };
                let reqs = array_strings(a, "deps.subpackage_requires")?;
                reqs.iter().try_for_each(|e| dep_entry(e, "deps.subpackage_requires"))?;
                w.paragraph();
                w.field("Package", &format!("{name}-{sub}"));
                if !reqs.is_empty() {
                    w.comma_list("Depends", &reqs);
                }
            }
        }
    }
    Ok(w.finish())
}

fn render_copyright(name: &str, homepage: Option<&str>, license: &str) -> String {
    let mut w = Writer::default();
    w.paragraph();
    w.field("Format", "https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/");
    w.field("Upstream-Name", name);
    if let Some(h) = homepage.filter(|h| !h.is_empty()) {
        w.field("Source", h);
    }
    w.field("Comment", "Generated by spk-migrate from the recipe's license hint.");
    w.cont("Add the upstream copyright holders and per-file stanzas;");
    w.cont("check with licensecheck and lrc.");
    w.paragraph();
    w.field("Files", "*");
    w.field("Copyright", "UNKNOWN");
    w.field("License", license);
    w.finish()
}

fn render_sources(doc: &Table) -> Result<Option<String>> {
    let Some(arr) = array(doc, "source")? else { return Ok(None) };
    let mut w = Writer::default();
    for (i, v) in arr.iter().enumerate() {
        let what = format!("[[source]] #{}", i + 1);
        let t = v.as_table().ok_or_else(|| Error::unrep(&what, "not a table"))?;
        w.paragraph();
        match table(t, "rolling")? {
            None => write_fields(&mut w, t, SOURCE, &[], &what)?,
            Some(r) => {
                if ["url", "sha256", "path"].iter().any(|k| t.contains_key(*k)) {
                    return Err(Error::unrep(&what, "a rolling source has no url, sha256 or path of its own"));
                }
                write_fields(&mut w, t, SOURCE, &["rolling"], &what)?;
                write_rolling(&mut w, r, &format!("{what}.rolling"))?;
            }
        }
    }
    Ok((!w.is_empty()).then(|| w.finish()))
}

/// `spk/sources` fields that describe a rolling source (`[source.rolling]`):
///
/// ```text
/// Rolling-Steps:
///  https://download.kde.org/stable/frameworks/ suffix=/
///  https://download.kde.org/stable/frameworks/{1}/ prefix=kio- suffix=.tar.xz
/// Rolling-Url: https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz
/// Pin: 6.20 6.20.0
/// Sha256: <64 hex>
/// ```
/// A step is an index URL followed by optional `prefix=`, `suffix=` and `starts-with=` words (no
/// spaces inside a value). `Pin` and `Sha256` are the stable-distribution form; without them the
/// source follows upstream.
const ROLLING_FIELDS: &[&str] = &["Rolling-Steps", "Rolling-Url", "Pin"];

fn read_source(p: &Paragraph) -> Result<Table> {
    let mut t = read_fields(p, SOURCE, ROLLING_FIELDS, "sources")?;
    let steps = p.get("Rolling-Steps");
    let url = p.get("Rolling-Url");
    let pin = p.get("Pin");
    if steps.is_none() && url.is_none() && pin.is_none() {
        return Ok(t);
    }
    let line = p.line;
    let (Some(steps), Some(url)) = (steps, url) else {
        return Err(Error::syntax("sources", line, "a rolling source needs both Rolling-Steps and Rolling-Url"));
    };
    let mut r = Table::new();
    let mut list = Vec::new();
    for item in line_items(steps) {
        let mut words = item.split_whitespace();
        let mut step = Table::new();
        step.insert("index".into(), Value::String(words.next().unwrap_or_default().to_string()));
        for w in words {
            let (k, v) = w
                .split_once('=')
                .filter(|(_, v)| !v.is_empty())
                .ok_or_else(|| Error::syntax("sources", steps.line, &format!("step option `{w}` is not key=value")))?;
            let key = match k {
                "prefix" | "suffix" => k.to_string(),
                "starts-with" => "starts_with".to_string(),
                _ => return Err(Error::syntax("sources", steps.line, &format!("unknown step option `{k}`"))),
            };
            if step.insert(key, Value::String(v.to_string())).is_some() {
                return Err(Error::syntax("sources", steps.line, &format!("step option `{k}` given twice")));
            }
        }
        list.push(Value::Table(step));
    }
    r.insert("steps".into(), Value::Array(list));
    no_cont(url, "sources")?;
    r.insert("url".into(), Value::String(url.first.clone()));
    if let Some(pin) = pin {
        no_cont(pin, "sources")?;
        r.insert("pin".into(), Value::Array(pin.first.split_whitespace().map(|s| Value::String(s.to_string())).collect()));
    }
    if let Some(sha) = t.remove("sha256") {
        r.insert("sha256".into(), sha);
    }
    t.insert("rolling".into(), Value::Table(r));
    Ok(t)
}

fn write_rolling(w: &mut Writer, r: &Table, what: &str) -> Result<()> {
    only_keys(r, &["steps", "url", "pin", "sha256"], what)?;
    let steps = array(r, "steps")?.ok_or_else(|| Error::unrep(what, "no steps"))?;
    let mut lines = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let here = format!("{what}.steps #{}", i + 1);
        let st = s.as_table().ok_or_else(|| Error::unrep(&here, "not a table"))?;
        only_keys(st, &["index", "prefix", "suffix", "starts_with"], &here)?;
        let index = string(st, "index", &here)?.ok_or_else(|| Error::unrep(&here, "no index"))?;
        let mut line = word(&index, &here)?;
        for (key, name) in [("prefix", "prefix"), ("suffix", "suffix"), ("starts_with", "starts-with")] {
            if let Some(v) = string(st, key, &here)? {
                if v.is_empty() {
                    return Err(Error::unrep(&here, &format!("empty `{key}`; leave it out")));
                }
                line.push_str(&format!(" {name}={}", word(&v, &here)?));
            }
        }
        lines.push(line);
    }
    w.list("Rolling-Steps", &lines);
    let url = string(r, "url", what)?.ok_or_else(|| Error::unrep(what, "no url"))?;
    check_scalar(&url, what)?;
    w.field("Rolling-Url", &url);
    if let Some(pin) = array(r, "pin")? {
        let items = array_strings(pin, &format!("{what}.pin"))?;
        for p in &items {
            word(p, &format!("{what}.pin"))?;
        }
        w.field("Pin", &items.join(" "));
    }
    if let Some(sha) = string(r, "sha256", what)? {
        check_scalar(&sha, what)?;
        w.field("Sha256", &sha);
    }
    Ok(())
}

/// A value that must survive being split on whitespace.
fn word(s: &str, what: &str) -> Result<String> {
    if s.is_empty() || s.contains(char::is_whitespace) {
        return Err(Error::unrep(what, &format!("`{s}` is empty or contains whitespace")));
    }
    Ok(s.to_string())
}

type PatchFiles = Vec<(String, Vec<u8>)>;

fn render_patches(doc: &Table, recipe_root: &Path) -> Result<(Option<String>, PatchFiles)> {
    let Some(arr) = array(doc, "patch")? else { return Ok((None, Vec::new())) };
    let mut series = String::new();
    let mut files = Vec::new();
    for (i, v) in arr.iter().enumerate() {
        let what = format!("[[patch]] #{}", i + 1);
        let t = v.as_table().ok_or_else(|| Error::unrep(&what, "not a table"))?;
        only_keys(t, &["file", "stage", "strip"], &what)?;
        let file = string(t, "file", &what)?.ok_or_else(|| Error::unrep(&what, "missing file"))?;
        if !is_safe_relative(&file) || file.contains(char::is_whitespace) || file == "series" {
            return Err(Error::unrep(&what, &format!("patch path `{file}`")));
        }
        let stage = string(t, "stage", &what)?;
        let strip = match t.get("strip") {
            None => 1,
            Some(Value::Integer(n)) => *n,
            Some(_) => return Err(Error::unrep(&what, "strip must be an integer")),
        };
        let src = recipe_root.join("patches").join(&file);
        let bytes = std::fs::read(&src).map_err(|source| Error::Io { path: src, source })?;
        series.push_str(&file);
        if strip != 1 {
            series.push_str(&format!(" -p{strip}"));
        }
        series.push('\n');
        files.push((file, with_stage_header(&bytes, stage.as_deref())));
    }
    Ok(((!series.is_empty()).then_some(series), files))
}

fn render_rules(doc: &Table) -> Result<Option<String>> {
    let mut w = Writer::default();
    for (key, schema) in [("build", BUILD), ("check", CHECK), ("probes", PROBES)] {
        section(&mut w, doc, key, key, schema, &[])?;
    }
    if let Some(pa) = table(doc, "probe_args")? {
        for (probe, v) in pa {
            check_scalar(probe, "probe_args")?;
            let Value::Array(a) = v else { return Err(Error::unrep("probe_args", "values must be arrays")) };
            w.paragraph();
            w.field("Section", "probe-args");
            w.field("Probe", probe);
            w.list("Args", &array_strings(a, &format!("probe_args.{probe}"))?);
        }
    }
    if let Some(env) = table(doc, "env")? {
        for (name, v) in env {
            check_scalar(name, "env")?;
            w.paragraph();
            w.field("Section", "env");
            w.field("Name", name);
            match v {
                Value::String(s) => {
                    check_scalar(s, &format!("env.{name}"))?;
                    w.field("Value", s);
                }
                Value::Table(t) => write_fields(&mut w, t, ENV_OPS, &[], &format!("env.{name}"))?,
                _ => return Err(Error::unrep(&format!("env.{name}"), "must be a string or an ops table")),
            }
        }
    }
    if let Some(rust) = table(doc, "rust")? {
        let skip = ["crate_overrides", "cdylib", "dep_externs"];
        let ext = table(rust, "dep_externs")?;
        if rust.keys().any(|k| !skip.contains(&k.as_str())) || ext.is_some() {
            w.paragraph();
            w.field("Section", "rust");
            write_fields(&mut w, rust, RUST, &skip, "[rust]")?;
            if let Some(ext) = ext {
                let mut items = Vec::new();
                for (k, v) in ext {
                    let v = v.as_str().ok_or_else(|| Error::unrep("rust.dep_externs", "values must be strings"))?;
                    check_scalar(k, "rust.dep_externs")?;
                    check_scalar(v, "rust.dep_externs")?;
                    if k.contains('=') || k.is_empty() {
                        return Err(Error::unrep("rust.dep_externs", &format!("key `{k}`")));
                    }
                    items.push(format!("{k}={v}"));
                }
                w.list("Dep-Externs", &items);
            }
        }
        if let Some(cd) = table(rust, "cdylib")? {
            w.paragraph();
            w.field("Section", "rust-cdylib");
            write_fields(&mut w, cd, CDYLIB, &[], "rust.cdylib")?;
        }
        if let Some(arr) = array(rust, "crate_overrides")? {
            for (i, v) in arr.iter().enumerate() {
                let what = format!("rust.crate_overrides #{}", i + 1);
                let t = v.as_table().ok_or_else(|| Error::unrep(&what, "not a table"))?;
                w.paragraph();
                w.field("Section", "rust-crate-override");
                write_fields(&mut w, t, CRATE_OVERRIDE, &[], &what)?;
            }
        }
    }
    if let Some(cl) = table(doc, "classify")? {
        if cl.keys().any(|k| k != "prepend") {
            w.paragraph();
            w.field("Section", "classify");
            write_fields(&mut w, cl, CLASSIFY, &["prepend"], "[classify]")?;
        }
        if let Some(arr) = array(cl, "prepend")? {
            for (i, v) in arr.iter().enumerate() {
                let what = format!("classify.prepend #{}", i + 1);
                let t = v.as_table().ok_or_else(|| Error::unrep(&what, "not a table"))?;
                w.paragraph();
                w.field("Section", "classify-rule");
                write_fields(&mut w, t, CLASSIFY_RULE, &[], &what)?;
            }
        }
    }
    if let Some(arr) = array(doc, "permissions")? {
        for (i, v) in arr.iter().enumerate() {
            let what = format!("[[permissions]] #{}", i + 1);
            let t = v.as_table().ok_or_else(|| Error::unrep(&what, "not a table"))?;
            w.paragraph();
            w.field("Section", "permission");
            write_fields(&mut w, t, PERMISSION, &[], &what)?;
        }
    }
    section(&mut w, doc, "package", "package", PACKAGE, &[])?;
    Ok((!w.is_empty()).then(|| w.finish()))
}

/// A singleton `Section: <name>` paragraph from `doc[key]`, if it has fields.
fn section(w: &mut Writer, doc: &Table, key: &str, name: &str, schema: Schema, skip: &[&str]) -> Result<()> {
    if let Some(t) = table(doc, key)? {
        if t.keys().any(|k| !skip.contains(&k.as_str())) {
            w.paragraph();
            w.field("Section", name);
            write_fields(w, t, schema, skip, &format!("[{key}]"))?;
        }
    }
    Ok(())
}

fn write_fields(w: &mut Writer, t: &Table, schema: Schema, skip: &[&str], what: &str) -> Result<()> {
    for k in t.keys() {
        if !skip.contains(&k.as_str()) && !schema.iter().any(|(s, _)| s == k) {
            return Err(Error::unrep(what, &format!("unknown key `{k}`")));
        }
    }
    for (key, kind) in schema {
        let Some(v) = t.get(*key) else { continue };
        let name = field_name(key);
        let here = format!("{what}.{key}");
        match (kind, v) {
            (Bool, Value::Boolean(b)) => w.field(&name, if *b { "yes" } else { "no" }),
            (Int, Value::Integer(n)) if *n >= 0 => w.field(&name, &n.to_string()),
            (Str, Value::String(s)) => {
                check_scalar(s, &here)?;
                w.field(&name, s);
            }
            (List, Value::Array(a)) => w.list(&name, &array_strings(a, &here)?),
            _ => return Err(Error::unrep(&here, "unexpected value type")),
        }
    }
    Ok(())
}

fn only_keys(t: &Table, allowed: &[&str], what: &str) -> Result<()> {
    match t.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(Error::unrep(what, &format!("unknown key `{k}`"))),
        None => Ok(()),
    }
}

fn table<'a>(t: &'a Table, key: &str) -> Result<Option<&'a Table>> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::Table(x)) => Ok(Some(x)),
        Some(_) => Err(Error::unrep(key, "expected a table")),
    }
}

fn array<'a>(t: &'a Table, key: &str) -> Result<Option<&'a Vec<Value>>> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::Array(x)) => Ok(Some(x)),
        Some(_) => Err(Error::unrep(key, "expected an array")),
    }
}

fn string(t: &Table, key: &str, what: &str) -> Result<Option<String>> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::unrep(&format!("{what}.{key}"), "expected a string")),
    }
}

fn strings(t: &Table, key: &str, what: &str) -> Result<Option<Vec<String>>> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::Array(a)) => array_strings(a, what).map(Some),
        Some(_) => Err(Error::unrep(what, "expected an array")),
    }
}

fn array_strings(a: &[Value], what: &str) -> Result<Vec<String>> {
    a.iter()
        .map(|v| {
            let s = v.as_str().ok_or_else(|| Error::unrep(what, "entries must be strings"))?;
            check_scalar(s, what)?;
            if s.is_empty() {
                return Err(Error::unrep(what, "empty entry"));
            }
            Ok(s.to_string())
        })
        .collect()
}

/// deb822 trims field values and splits lines, so a value must be one line
/// without surrounding whitespace to survive a round trip.
fn check_scalar(s: &str, what: &str) -> Result<()> {
    if s.contains('\n') || s.contains('\r') {
        return Err(Error::unrep(what, &format!("`{s}` spans lines")));
    }
    if s.trim() != s {
        return Err(Error::unrep(what, &format!("`{s}` has leading or trailing whitespace")));
    }
    Ok(())
}

fn dep_entry(s: &str, what: &str) -> Result<()> {
    if s.contains(',') {
        return Err(Error::unrep(what, &format!("`{s}` contains a comma")));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// One `Files:` stanza of `spk/copyright` (DEP-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyrightStanza {
    /// The `Files:` globs.
    pub files: Vec<String>,
    /// Copyright holders, one per line, as written.
    pub copyright: Vec<String>,
    /// First line of `License:` (the short name or expression).
    pub license: String,
}

/// The `Files:` stanzas of a DEP-5 copyright file, in order. The `Format:` header and stand-alone
/// `License:` paragraphs are not stanzas.
pub fn copyright_stanzas(text: &str) -> Result<Vec<CopyrightStanza>> {
    let mut out = Vec::new();
    for p in deb822::parse(text, "copyright")? {
        let Some(files) = p.get("Files") else { continue };
        let globs: Vec<String> =
            files.first.split_whitespace().chain(files.cont.iter().flat_map(|c| c.split_whitespace())).map(str::to_string).collect();
        let copyright = p
            .get("Copyright")
            .map(|c| line_items(c))
            .unwrap_or_default();
        let license = p
            .get("License")
            .map(|l| l.first.trim().to_string())
            .filter(|l| !l.is_empty())
            .ok_or_else(|| Error::syntax("copyright", p.line, "a `Files:` stanza needs a `License:`"))?;
        out.push(CopyrightStanza { files: globs, copyright, license });
    }
    Ok(out)
}
