#![forbid(unsafe_code)]
//! deb2recipe: Debian source package stanza -> `spk/` package directory.
//!
//! From the stanza it takes the name, the upstream version, the homepage and the build
//! dependencies. The source never comes from Debian: the caller gives the upstream URL (plain), or a
//! rolling spec, optionally pinned. Nothing is copied from `debian/`.

use std::collections::BTreeMap;

use toml::{Table, Value};

/// A paragraph of a deb822 file: field name (as written) to value (continuation lines joined by `\n`).
pub type Stanza = BTreeMap<String, String>;

/// The stanza of source package `name` in a `Sources`-style file (matches `Package:` or `Binary:`).
pub fn find_stanza(text: &str, name: &str) -> Option<Stanza> {
    for para in text.split("\n\n") {
        let mut s = Stanza::new();
        let mut last: Option<String> = None;
        for line in para.lines() {
            if line.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                if let Some(k) = &last {
                    let v = s.entry(k.clone()).or_default();
                    v.push('\n');
                    v.push_str(line.trim());
                }
            } else if let Some((k, v)) = line.split_once(':') {
                s.insert(k.trim().to_string(), v.trim().to_string());
                last = Some(k.trim().to_string());
            }
        }
        let hit = s.get("Package").is_some_and(|p| p == name) || s.get("Binary").is_some_and(|b| b.split(',').any(|x| x.trim() == name));
        if hit && s.contains_key("Version") {
            return Some(s);
        }
    }
    None
}

/// The upstream version of a Debian version: no epoch, no Debian revision, no repack suffix.
/// Snapshots (`~`, `+git`, `+svn`, `+hg`, a date) have no upstream release and are an error.
pub fn upstream_version(debian: &str) -> Result<String, String> {
    let v = debian.split_once(':').map(|(_, r)| r).unwrap_or(debian);
    let v = v.rsplit_once('-').map(|(u, _)| u).unwrap_or(v);
    let mut v = v.to_string();
    for suffix in ["+dfsg", "+ds", "+repack", "+really"] {
        if let Some(i) = v.find(suffix) {
            v.truncate(i);
        }
    }
    let snapshot = v.contains('~') || ["+git", "+svn", "+hg", "+bzr", "+snapshot"].iter().any(|m| v.contains(m));
    if snapshot || v.is_empty() {
        return Err(format!("`{debian}` is a snapshot or empty; pass --version with the upstream release to use"));
    }
    Ok(v)
}

/// Build dependencies as `(needed, host_only)`: versions, architecture lists and profiles dropped,
/// the first alternative taken, `pkg:native` and the usual Debian-only helpers sent to host_only or
/// dropped. `aliases` maps a Debian package name to the recipe name (empty value: drop it).
pub fn build_deps(field: &str, aliases: &BTreeMap<String, String>) -> (Vec<String>, Vec<String>) {
    const HOST: &[&str] = &["cmake", "ninja-build", "meson", "pkg-config", "pkgconf", "gettext", "autoconf", "automake", "libtool", "make", "gcc", "g++", "perl", "python3", "extra-cmake-modules"];
    const DROP: &[&str] = &["debhelper", "debhelper-compat", "dh-exec", "dh-python", "dh-sequence-python3", "dpkg-dev", "quilt", "fakeroot", "build-essential", "pkg-kde-tools", "dh-kpatches"];
    let (mut needed, mut host) = (Vec::new(), Vec::new());
    for item in field.replace('\n', " ").split(',') {
        let first = item.split('|').next().unwrap_or("").trim();
        // strip (>= 1), [linux-any], <!nocheck>
        let mut name = String::new();
        let mut closers: Vec<char> = Vec::new();
        for c in first.chars() {
            if closers.last() == Some(&c) {
                closers.pop();
                continue;
            }
            match c {
                '(' if closers.is_empty() => closers.push(')'),
                '[' if closers.is_empty() => closers.push(']'),
                '<' if closers.is_empty() => closers.push('>'),
                c if closers.is_empty() => name.push(c),
                _ => {}
            }
        }
        let name = name.trim();
        if name.is_empty() || DROP.contains(&name.trim_end_matches(":native")) || name.starts_with("dh-") {
            continue;
        }
        let (base, native) = match name.strip_suffix(":native") {
            Some(b) => (b, true),
            None => (name.split(':').next().unwrap_or(name), false),
        };
        let mapped = match aliases.get(base) {
            Some(m) if m.is_empty() => continue,
            Some(m) => m.clone(),
            None => base.to_string(),
        };
        let list = if native || HOST.contains(&mapped.as_str()) { &mut host } else { &mut needed };
        if !list.contains(&mapped) {
            list.push(mapped);
        }
    }
    needed.sort();
    host.sort();
    (needed, host)
}

#[derive(Debug, Clone, Default)]
pub struct Upstream {
    /// Plain source: URL and sha256.
    pub url: Option<String>,
    pub sha256: Option<String>,
    /// Rolling source: step lines (`INDEX [prefix=..] [suffix=..] [starts-with=..]`) and URL template.
    pub steps: Vec<String>,
    pub rolling_url: Option<String>,
    /// With rolling: pin versions (one per step); `sha256` then goes into the pin.
    pub pin: Vec<String>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn not_debian(u: &str) -> Result<(), String> {
    if u.contains("salsa.debian.org") || u.contains("/debian/pool/") || u.contains("deb.debian.org") {
        Err(format!("`{u}` is Debian's tree or tarball; give the upstream release URL"))
    } else {
        Ok(())
    }
}

/// The recipe document for `spk_dir::write`.
pub fn document(stanza: &Stanza, version_override: Option<&str>, up: &Upstream, license: &str, description: &str, aliases: &BTreeMap<String, String>) -> Result<Table, String> {
    let name = stanza.get("Package").cloned().ok_or("stanza has no Package")?;
    let rolling = !up.steps.is_empty() || up.rolling_url.is_some();
    if rolling == up.url.is_some() {
        return Err("give exactly one upstream: --url URL --sha256 HEX, or --rolling-step ... --rolling-url TEMPLATE".into());
    }
    let mut source = Table::new();
    source.insert("name".into(), Value::String(name.clone()));
    source.insert("unpack_to".into(), Value::String(".".into()));
    let version;
    if rolling {
        let url = up.rolling_url.clone().ok_or("--rolling-step needs --rolling-url")?;
        if up.steps.is_empty() {
            return Err("--rolling-url needs at least one --rolling-step".into());
        }
        not_debian(&url)?;
        let mut steps = Vec::new();
        for line in &up.steps {
            let mut w = line.split_whitespace();
            let index = w.next().ok_or("empty --rolling-step")?;
            not_debian(index)?;
            let mut st = Table::new();
            st.insert("index".into(), Value::String(index.into()));
            for opt in w {
                let (k, v) = opt.split_once('=').filter(|(_, v)| !v.is_empty()).ok_or_else(|| format!("step option `{opt}` is not key=value"))?;
                let key = match k {
                    "prefix" | "suffix" => k,
                    "starts-with" => "starts_with",
                    _ => return Err(format!("unknown step option `{k}`")),
                };
                st.insert(key.into(), Value::String(v.into()));
            }
            steps.push(Value::Table(st));
        }
        let mut r = Table::new();
        let nsteps = steps.len();
        r.insert("steps".into(), Value::Array(steps));
        r.insert("url".into(), Value::String(url));
        if up.pin.is_empty() {
            if up.sha256.is_some() {
                return Err("--sha256 on a rolling source needs --pin".into());
            }
            version = version_override.map(str::to_string).unwrap_or_else(|| "rolling".into());
        } else {
            if up.pin.len() != nsteps {
                return Err(format!("--pin has {} entries but there are {nsteps} steps", up.pin.len()));
            }
            r.insert("pin".into(), Value::Array(up.pin.iter().cloned().map(Value::String).collect()));
            if let Some(s) = &up.sha256 {
                if !is_hex64(s) {
                    return Err("--sha256 must be 64 lowercase hex digits".into());
                }
                r.insert("sha256".into(), Value::String(s.clone()));
            }
            version = version_override.map(str::to_string).unwrap_or_else(|| up.pin.last().cloned().unwrap_or_default());
        }
        source.insert("rolling".into(), Value::Table(r));
    } else {
        let url = up.url.clone().unwrap_or_default();
        not_debian(&url)?;
        let sha = up.sha256.clone().ok_or("--url needs --sha256")?;
        if !is_hex64(&sha) {
            return Err("--sha256 must be 64 lowercase hex digits".into());
        }
        source.insert("url".into(), Value::String(url));
        source.insert("sha256".into(), Value::String(sha));
        version = match version_override {
            Some(v) => v.to_string(),
            None => upstream_version(stanza.get("Version").ok_or("stanza has no Version")?)?,
        };
    }

    let mut recipe = Table::new();
    recipe.insert("name".into(), Value::String(name));
    recipe.insert("version".into(), Value::String(version));
    recipe.insert("release".into(), Value::Integer(1));
    if !description.is_empty() {
        recipe.insert("description".into(), Value::String(description.into()));
    }
    if let Some(h) = stanza.get("Homepage") {
        recipe.insert("homepage".into(), Value::String(h.split_whitespace().next().unwrap_or("").into()));
    }
    recipe.insert("license_hint".into(), Value::String(license.into()));

    let mut doc = Table::new();
    doc.insert("recipe".into(), Value::Table(recipe));
    doc.insert("source".into(), Value::Array(vec![Value::Table(source)]));
    let (needed, host) = build_deps(stanza.get("Build-Depends").map(String::as_str).unwrap_or(""), aliases);
    if !needed.is_empty() || !host.is_empty() {
        let mut bd = Table::new();
        bd.insert("needed".into(), Value::Array(needed.into_iter().map(Value::String).collect()));
        bd.insert("host_only".into(), Value::Array(host.into_iter().map(Value::String).collect()));
        doc.insert("build_deps".into(), Value::Table(bd));
    }
    Ok(doc)
}
