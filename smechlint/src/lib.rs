#![forbid(unsafe_code)]
//! smechlint: lint an SSINCL package directory (`spk/`), the lintian of the SSINCL workflow.
//!
//! Every finding has a stable code. `E` findings are errors; `W` findings are warnings (errors with
//! `--strict`); `I` findings are advice.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn letter(self) -> char {
        match self {
            Severity::Info => 'I',
            Severity::Warning => 'W',
            Severity::Error => 'E',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    /// File inside `spk/` the finding is about.
    pub file: String,
    pub message: String,
}

fn f(severity: Severity, code: &'static str, file: &str, message: impl Into<String>) -> Finding {
    Finding { severity, code, file: file.to_string(), message: message.into() }
}

/// Maintainer scripts and conffiles do not exist in SSINCL (SPK-DIR.md, "What Debian packagers must unlearn").
const FORBIDDEN: &[&str] = &["preinst", "postinst", "prerm", "postrm", "conffiles", "config", "templates"];

/// Values of a deb822 field (case-insensitive name) across the whole file, continuation lines folded in.
fn field_values(text: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(c) = cur.as_mut() {
                c.push(' ');
                c.push_str(line.trim());
            }
            continue;
        }
        if let Some(c) = cur.take() {
            out.push(c);
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                cur = Some(v.trim().to_string());
            }
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out
}

/// A person the project would not accept as a maintainer: an AI assistant identity or a placeholder.
fn bad_identity(who: &str) -> Option<&'static str> {
    let l = who.to_ascii_lowercase();
    if l.contains("anthropic.com") || l.starts_with("claude") || l.contains(" claude ") {
        Some("an AI assistant identity; use a real person")
    } else if l.contains("example.com") || l.contains("example.org") {
        Some("the placeholder identity; fill in a real person")
    } else {
        None
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lint one package directory. `dir` holds `spk/`, or is the `spk/` directory itself.
/// What to check beyond the defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// A stable suite: rolling sources must be pinned (E013).
    pub stable: bool,
}

pub fn lint(dir: &Path) -> Vec<Finding> {
    lint_with(dir, &Options::default())
}

pub fn lint_with(dir: &Path, opts: &Options) -> Vec<Finding> {
    let spk = if dir.join("spk").is_dir() { dir.join("spk") } else { dir.to_path_buf() };
    let mut out = Vec::new();
    let read = |n: &str| fs::read_to_string(spk.join(n)).ok();

    // The structure must parse: control, changelog, copyright, sources, rules, patches.
    let doc = match spk_dir::read(&spk) {
        Ok(d) => Some(d),
        Err(e) => {
            out.push(f(Severity::Error, "E001", "", e.to_string()));
            None
        }
    };

    for name in FORBIDDEN {
        if spk.join(name).exists() {
            out.push(f(Severity::Error, "E003", name, format!("`{name}` does not exist in SSINCL: no maintainer scripts and no conffiles (use sysusers.d, tmpfiles.d and /usr/share/defaults)")));
        }
    }

    if let Some(control) = read("control") {
        for key in ["Maintainer", "Uploaders"] {
            for v in field_values(&control, key) {
                for one in v.split(',') {
                    if let Some(why) = bad_identity(one.trim()) {
                        out.push(f(Severity::Error, "E002", "control", format!("{key} `{}` is {why}", one.trim())));
                    }
                }
            }
        }
    }
    if let Some(cl) = read("changelog") {
        for l in cl.lines().filter(|l| l.starts_with(" -- ")) {
            let who = l[4..].split("  ").next().unwrap_or("").trim();
            if let Some(why) = bad_identity(who) {
                out.push(f(Severity::Error, "E002", "changelog", format!("trailer `{who}` is {why}")));
            }
        }
    }

    if let Some(sources) = read("sources") {
        for para in sources.split("\n\n").filter(|p| !p.trim().is_empty()) {
            let name = field_values(para, "Name").into_iter().next().unwrap_or_default();
            let url = field_values(para, "Url").into_iter().next();
            let rurl = field_values(para, "Rolling-Url").into_iter().next();
            let steps = field_values(para, "Rolling-Steps").into_iter().next();
            let pin = field_values(para, "Pin").into_iter().next();
            let sha = field_values(para, "Sha256").into_iter().next();

            // every URL the source can download from or index
            let mut urls: Vec<String> = url.iter().chain(rurl.iter()).cloned().collect();
            for p in para.lines().filter(|l| l.starts_with(' ') && l.contains("://")) {
                if let Some(u) = p.split_whitespace().next() {
                    urls.push(u.to_string());
                }
            }
            for u in &urls {
                if u.starts_with("http://") {
                    out.push(f(Severity::Warning, "W004", "sources", format!("`{u}` is not https")));
                }
                if u.contains("salsa.debian.org") || u.contains("/debian/pool/") || u.contains(".debian.org/") && u.contains("_orig.") {
                    out.push(f(Severity::Error, "E005", "sources", format!("`{u}` is a Debian tree or repacked tarball; use the upstream release")));
                }
            }
            if let Some(s) = &sha {
                if !is_hex64(s) {
                    out.push(f(Severity::Error, "E006", "sources", format!("Sha256 `{s}` is not 64 lowercase hex digits")));
                }
            }
            let rolling = rurl.is_some() || steps.is_some() || pin.is_some();
            if rolling {
                // rolling: follows upstream; with Pin (and Sha256) it is frozen
                match &pin {
                    None if opts.stable => out.push(f(Severity::Error, "E013", "sources", format!("source `{name}` is rolling and not pinned; freeze it (smech-freeze) for a stable suite"))),
                    None => out.push(f(Severity::Info, "I012", "sources", format!("source `{name}` follows upstream (rolling, no pin)"))),
                    Some(p) => {
                        let nsteps = para.lines().skip_while(|l| !l.to_ascii_lowercase().starts_with("rolling-steps:")).skip(1).take_while(|l| l.starts_with(' ')).filter(|l| !l.trim().is_empty()).count();
                        let npin = p.split_whitespace().count();
                        if npin != nsteps {
                            out.push(f(Severity::Error, "E014", "sources", format!("source `{name}`: Pin has {npin} entries but there are {nsteps} steps")));
                        }
                        if sha.is_none() {
                            out.push(f(Severity::Warning, "W015", "sources", format!("source `{name}` is pinned to a version but has no Sha256; the bytes are not fixed")));
                        }
                    }
                }
                if pin.is_none() && sha.is_some() {
                    out.push(f(Severity::Error, "E014", "sources", format!("source `{name}`: Sha256 on a rolling source needs a Pin")));
                }
            } else if url.is_some() != sha.is_some() {
                out.push(f(Severity::Error, "E006", "sources", format!("source `{name}` needs both Url and Sha256")));
            }
        }
    }

    // Patches: every series entry exists, every file is in the series, DEP-3 Description present.
    let pdir = spk.join("patches");
    if let Some(series) = fs::read_to_string(pdir.join("series")).ok() {
        let mut listed = Vec::new();
        for line in series.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let name = line.split_whitespace().next().unwrap_or("");
            listed.push(name.to_string());
            match fs::read_to_string(pdir.join(name)) {
                Err(_) => out.push(f(Severity::Error, "E007", "patches/series", format!("`{name}` is listed but does not exist"))),
                Ok(body) => {
                    let head: String = body.lines().take_while(|l| !l.starts_with("---") && !l.starts_with("Index:") && !l.starts_with("diff ")).collect::<Vec<_>>().join("\n");
                    if field_values(&head, "Description").is_empty() && field_values(&head, "Subject").is_empty() {
                        out.push(f(Severity::Warning, "W008", &format!("patches/{name}"), "no DEP-3 Description"));
                    }
                }
            }
        }
        if let Ok(rd) = fs::read_dir(&pdir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".patch") && !listed.contains(&n) {
                    out.push(f(Severity::Warning, "W009", &format!("patches/{n}"), "not listed in patches/series"));
                }
            }
        }
    }

    if let Some(doc) = &doc {
        let hint = doc.get("recipe").and_then(|r| r.get("license_hint")).and_then(|v| v.as_str()).unwrap_or("");
        if hint.is_empty() || hint == "NOASSERTION" {
            out.push(f(Severity::Warning, "W010", "copyright", "the license is NOASSERTION; state it in the DEP-5 copyright"));
        }
    }
    if !spk.join("watch").exists() {
        out.push(f(Severity::Info, "I011", "watch", "no watch file; the upstream watcher cannot follow this package"));
    }
    out
}

/// Every directory below `root` that holds a `spk/` directory (or is one), in name order.
pub fn find_packages(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if looks_like_spk(&d.join("spk")) {
            out.push(d);
            continue;
        }
        if d.file_name().is_some_and(|n| n == "spk") && looks_like_spk(&d) {
            out.push(d);
            continue;
        }
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() && !e.file_name().to_string_lossy().starts_with('.') {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

/// A directory is an `spk/` directory when it holds one of the files that make it one. A directory that
/// merely has the name (a recipe called `spk`) is not.
fn looks_like_spk(d: &Path) -> bool {
    ["control", "changelog", "copyright", "sources"].iter().any(|f| d.join(f).is_file())
}
