#![forbid(unsafe_code)]
//! deb2recipe: Debian source-package stanza -> `spk/` package directory.
//!
//! ```text
//! deb2recipe --sources FILE --package NAME --out DIR  UPSTREAM  [options]
//!
//! UPSTREAM, exactly one of:
//!   --url URL --sha256 HEX                        a plain release tarball
//!   --rolling-step 'INDEX [prefix=..] [suffix=..] [starts-with=..]' (repeatable) --rolling-url TEMPLATE
//!                                                 follow upstream; add --pin v1,v2 [--sha256 HEX] to freeze
//! options:
//!   --version V        upstream version to use (needed for snapshot versions in Debian)
//!   --license SPDX     license_hint (default NOASSERTION)   --description TEXT
//!   --aliases FILE     `debian-name<TAB>recipe-name` lines; an empty recipe name drops the dependency
//!   --maintainer 'Name <email>'   (or $SPK_MAINTAINER; there is no default identity)
//! ```
//! Writes `DIR/NAME/spk/`. The source is never Debian's: URLs on debian.org are refused.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use deb2recipe::{Upstream, document, find_stanza};

fn die(msg: &str) -> ExitCode {
    eprintln!("deb2recipe: {msg}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let (mut sources, mut package, mut out) = (None::<PathBuf>, None::<String>, None::<PathBuf>);
    let (mut up, mut version, mut license, mut desc, mut aliases_file) = (Upstream::default(), None::<String>, "NOASSERTION".to_string(), String::new(), None::<PathBuf>);
    let mut who = std::env::var("SPK_MAINTAINER").ok();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = |what: &str| args.next().ok_or_else(|| format!("{what} needs a value"));
        let r: Result<(), String> = (|| {
            match a.as_str() {
                "--sources" => sources = Some(val("--sources")?.into()),
                "--package" => package = Some(val("--package")?),
                "--out" => out = Some(val("--out")?.into()),
                "--url" => up.url = Some(val("--url")?),
                "--sha256" => up.sha256 = Some(val("--sha256")?),
                "--rolling-step" => up.steps.push(val("--rolling-step")?),
                "--rolling-url" => up.rolling_url = Some(val("--rolling-url")?),
                "--pin" => up.pin = val("--pin")?.split(',').map(str::to_string).collect(),
                "--version" => version = Some(val("--version")?),
                "--license" => license = val("--license")?,
                "--description" => desc = val("--description")?,
                "--aliases" => aliases_file = Some(val("--aliases")?.into()),
                "--maintainer" => who = Some(val("--maintainer")?),
                "-h" | "--help" => return Err("see the header of src/main.rs, or `deb2recipe --help` in the docs".into()),
                other => return Err(format!("unknown option `{other}`")),
            }
            Ok(())
        })();
        if let Err(e) = r {
            return die(&e);
        }
    }
    let (Some(sources), Some(package), Some(out)) = (sources, package, out) else { return die("--sources, --package and --out are required") };
    let Some(who) = who else { return die("no maintainer: pass --maintainer or set SPK_MAINTAINER (a real person's `Name <email>`)") };
    let text = match std::fs::read_to_string(&sources) {
        Ok(t) => t,
        Err(e) => return die(&format!("{}: {e}", sources.display())),
    };
    let Some(stanza) = find_stanza(&text, &package) else { return die(&format!("no source package `{package}` in {}", sources.display())) };
    let mut aliases = BTreeMap::new();
    if let Some(f) = aliases_file {
        match std::fs::read_to_string(&f) {
            Ok(t) => {
                for l in t.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
                    let (k, v) = l.split_once('\t').unwrap_or((l, ""));
                    aliases.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            Err(e) => return die(&format!("{}: {e}", f.display())),
        }
    }
    let doc = match document(&stanza, version.as_deref(), &up, &license, &desc, &aliases) {
        Ok(d) => d,
        Err(e) => return die(&e),
    };
    let name = stanza.get("Package").cloned().unwrap_or(package);
    let dir = out.join(&name);
    let opts = spk_dir::WriteOptions {
        maintainer: who,
        timestamp: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0),
        distribution: "rolling".into(),
        changelog_message: format!("Imported from Debian source package {name} {} (deb2recipe); the source is upstream's.", stanza.get("Version").map(String::as_str).unwrap_or("?")),
    };
    if let Err(e) = spk_dir::write(&doc, &dir, &dir.join("spk"), &opts) {
        return die(&e.to_string());
    }
    println!("deb2recipe: wrote {}", dir.join("spk").display());
    ExitCode::SUCCESS
}
