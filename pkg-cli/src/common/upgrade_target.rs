//! What `pkg upgrade --to` converges onto: one build's `(name, subpkg)`
//! entries, each with the payload digest that identifies it.
//!
//! Two files carry them, and a host may be handed either: the pins file a
//! `pins` composition publishes (the schema in [`super::offline_pins`], also
//! what `pkg offline export-pins` writes), or any published build's
//! `image.json`, whose `closure[]` lists the same entries. They are told
//! apart by content, since a build store may serve either under any name: a
//! JSON object is an `image.json`, anything else is read as a pins file.
//!
//! Nothing here is trusted. The file names artifacts; whether a named
//! artifact may be installed is decided by the configured repo chain, as for
//! any other upgrade. So `repos` is carried for the operator's benefit and
//! nothing reads it as a trust decision.

use std::path::Path;

use serde::Deserialize;

use super::offline_pins::{Entry, PinsFile};
use crate::cmd::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pins,
    Image,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Pins => "pins",
            Format::Image => "image",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Target {
    pub format: Format,
    pub entries: Vec<Entry>,
    /// Stated by an `image.json`; a pins file names no composition.
    pub composition: Option<String>,
    pub build_id: Option<String>,
    /// The repos the build was composed from, by name. Advisory.
    pub repos: Vec<String>,
}

#[derive(Deserialize)]
struct ImageJson {
    closure: Option<Vec<ImageEntry>>,
    #[serde(default)]
    composition: Option<String>,
    #[serde(default)]
    build_id: Option<String>,
    #[serde(default)]
    repos: Vec<ImageRepo>,
}

#[derive(Deserialize)]
struct ImageEntry {
    name: String,
    subpkg: String,
    version: String,
    release: u32,
    digest: String,
}

#[derive(Deserialize)]
struct ImageRepo {
    #[serde(default)]
    name: String,
}

impl Target {
    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text).map_err(|e| match e {
            Error::InvalidArg(msg) => Error::InvalidArg(format!("{}: {msg}", path.display())),
            Error::Offline(msg) => Error::InvalidArg(format!("{}: {msg}", path.display())),
            other => other,
        })
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.trim_start().starts_with('{') {
            return Self::parse_image(text);
        }
        let pins = PinsFile::parse(text)?;
        Ok(Self {
            format: Format::Pins,
            entries: pins.installed,
            composition: None,
            build_id: None,
            repos: pins.repos,
        })
    }

    fn parse_image(text: &str) -> Result<Self, Error> {
        let doc: ImageJson = serde_json::from_str(text)
            .map_err(|e| Error::InvalidArg(format!("parse image.json: {e}")))?;
        let Some(closure) = doc.closure else {
            return Err(Error::InvalidArg(
                "a JSON document with no closure[]; --to takes a pins file or a \
                 published build's image.json"
                    .into(),
            ));
        };
        // Same reasoning as the pins file's own check: an empty list converges
        // onto nothing and reports success, which is the wrong answer to having
        // been handed the wrong file.
        if closure.is_empty() {
            return Err(Error::InvalidArg(
                "image.json lists an empty closure".into(),
            ));
        }
        let mut entries = Vec::with_capacity(closure.len());
        for e in closure {
            if e.name.is_empty() || e.subpkg.is_empty() || e.version.is_empty() {
                return Err(Error::InvalidArg(format!(
                    "incomplete closure entry for {}/{}: name, subpkg and version are all required",
                    e.name, e.subpkg
                )));
            }
            if !is_sha256_hex(&e.digest) {
                return Err(Error::InvalidArg(format!(
                    "{}/{} has digest {:?}, not 64 lowercase hex characters",
                    e.name, e.subpkg, e.digest
                )));
            }
            entries.push(Entry {
                name: e.name,
                subpkg: e.subpkg,
                version: e.version,
                release: e.release,
                sha256: e.digest,
            });
        }
        entries
            .sort_by(|a, b| (&a.name, &a.subpkg, &a.sha256).cmp(&(&b.name, &b.subpkg, &b.sha256)));
        entries.dedup();
        if let Some(e) = crate::common::offline_pins::conflicting_build(&entries) {
            return Err(Error::InvalidArg(format!(
                "image.json lists {}/{} {}-{} twice with different digests",
                e.name, e.subpkg, e.version, e.release
            )));
        }
        Ok(Self {
            format: Format::Image,
            entries,
            composition: doc.composition,
            build_id: doc.build_id,
            repos: doc
                .repos
                .into_iter()
                .map(|r| r.name)
                .filter(|n| !n.is_empty())
                .collect(),
        })
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINS: &str = "\
schema = 1
hostname = \"baremetal\"
generated = \"2026-09-26T00:50:24Z\"
arch = \"x86_64\"
repos = [\"Sandcastle-Base\", \"Sandcastle-Common\"]

[[installed]]
name = \"zlib\"
subpkg = \"lib\"
version = \"1.3.1\"
release = 2
sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"
";

    fn image(closure: &str) -> String {
        format!(
            "{{\"schema\":1,\"composition\":\"baremetal\",\"type\":\"pins\",\
             \"build_id\":\"01M3DK251KREQHTFX21MM8J5KM\",\
             \"repos\":[{{\"name\":\"Sandcastle-Base\",\"url\":\"http://x/Base\",\"trust_key\":\"00\"}}],\
             \"closure\":[{closure}]}}"
        )
    }

    const ZLIB: &str = "{\"name\":\"zlib\",\"subpkg\":\"lib\",\"version\":\"1.3.1\",\"release\":2,\
        \"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";

    #[test]
    fn a_pins_file_is_read_as_one() {
        let t = Target::parse(PINS).unwrap();
        assert_eq!(t.format, Format::Pins);
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.entries[0].sha256, "a".repeat(64));
        assert_eq!(t.repos, ["Sandcastle-Base", "Sandcastle-Common"]);
        assert!(t.build_id.is_none());
    }

    #[test]
    fn an_image_json_is_told_apart_by_content_and_carries_the_same_entry() {
        let t = Target::parse(&format!("\n  {}", image(ZLIB))).unwrap();
        assert_eq!(t.format, Format::Image);
        assert_eq!(t.entries, Target::parse(PINS).unwrap().entries);
        assert_eq!(t.composition.as_deref(), Some("baremetal"));
        assert_eq!(t.build_id.as_deref(), Some("01M3DK251KREQHTFX21MM8J5KM"));
        assert_eq!(t.repos, ["Sandcastle-Base"]);
    }

    #[test]
    fn json_without_a_closure_is_refused_as_the_wrong_file() {
        let msg = Target::parse("{\"schema\":1}").unwrap_err().to_string();
        assert!(msg.contains("closure"), "{msg}");
    }

    #[test]
    fn an_empty_closure_is_refused() {
        let msg = Target::parse(&image("")).unwrap_err().to_string();
        assert!(msg.contains("empty closure"), "{msg}");
    }

    #[test]
    fn a_malformed_digest_is_refused_and_named() {
        let bad = ZLIB.replace(&"a".repeat(64), &"A".repeat(64));
        let msg = Target::parse(&image(&bad)).unwrap_err().to_string();
        assert!(msg.contains("zlib/lib"), "{msg}");
        assert!(msg.contains("lowercase hex"), "{msg}");
    }

    #[test]
    fn a_pins_file_keeps_its_own_validation() {
        let msg = Target::parse(&PINS.replace("schema = 1", "schema = 9"))
            .unwrap_err()
            .to_string();
        assert!(msg.contains("schema 9"), "{msg}");
    }

    #[test]
    fn one_image_build_at_two_digests_is_refused() {
        let other = ZLIB.replace(&"a".repeat(64), &"b".repeat(64));
        let msg = Target::parse(&image(&format!("{ZLIB},{other}"))).unwrap_err().to_string();
        assert!(msg.contains("zlib/lib 1.3.1-2 twice"), "{msg}");
    }

    #[test]
    fn a_repeated_image_entry_is_one_entry() {
        let t = Target::parse(&image(&format!("{ZLIB},{ZLIB}"))).unwrap();
        assert_eq!(t.entries.len(), 1);
    }
}
