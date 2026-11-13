//! One model, two serializers: package facts projected into SPDX and CycloneDX.
//! docs/design/sbom.md specifies determinism and the deliberate gaps.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

mod cyclonedx;
mod sign;
mod spdx;

pub use pkg_sign::{PrivateKey, PublicKey};
pub use sign::{envelope, key_id, sign, signing_input, verify, SignatureError, DSSE_MEDIA_TYPE};

/// Which serializer to render with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    Spdx,
    CycloneDx,
}

impl Format {
    /// The sidecar extension, so a consumer tells the two documents apart unopened.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Spdx => "spdx.json",
            Format::CycloneDx => "cdx.json",
        }
    }

    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "spdx" => Some(Format::Spdx),
            "cyclonedx" | "cdx" => Some(Format::CycloneDx),
            _ => None,
        }
    }

    /// The media type the signature binds the document to.
    pub fn payload_type(self) -> &'static str {
        match self {
            Format::Spdx => "application/spdx+json",
            Format::CycloneDx => "application/vnd.cyclonedx+json",
        }
    }

    /// Which format a rendered document is, read from its own header.
    pub fn detect(body: &[u8]) -> Option<Format> {
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        if v.get("spdxVersion").is_some_and(serde_json::Value::is_string) {
            Some(Format::Spdx)
        } else if v.get("bomFormat").and_then(serde_json::Value::as_str) == Some("CycloneDX") {
            Some(Format::CycloneDx)
        } else {
            None
        }
    }

    pub fn render(self, doc: &Document) -> String {
        match self {
            Format::Spdx => spdx::render(doc),
            Format::CycloneDx => cyclonedx::render(doc),
        }
    }
}

/// How the document came to exist; a CISA 2026 minimum element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// Projected from the signed manifests by `tool`, not authored by the build.
    FromManifests,
}

impl Generation {
    fn describe(self) -> &'static str {
        match self {
            Generation::FromManifests => {
                "projected from the signed pkg-meta manifests of exactly this set; \
                 no component was inferred by scanning the produced artifact"
            }
        }
    }
}

/// What the document is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A running system, as `pkg` finds it now.
    InstalledSystem,
    /// A composed artifact, named by the backend that produced it.
    Composition { kind: String },
}

impl Subject {
    fn kind(&self) -> &str {
        match self {
            Subject::InstalledSystem => "installed-system",
            Subject::Composition { kind } => kind,
        }
    }

    /// The CycloneDX component type for the subject as a whole.
    fn cdx_type(&self) -> &'static str {
        match self {
            Subject::InstalledSystem => "operating-system",
            Subject::Composition { kind } => match kind.as_str() {
                "oci" => "container",
                "image" => "device",
                _ => "operating-system",
            },
        }
    }
}

/// The tool that wrote the document, not the one that built any component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub version: String,
}

/// What a component's signed provenance record says about how it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// The record's `builder` and `builder_version`: the tool that built it.
    pub builder: String,
    pub builder_version: String,
    /// The record blob's SHA-256, its content address.
    pub record_sha256: String,
    /// Where the record is published, when it came from a url repo.
    pub record_url: Option<String>,
}

impl Attestation {
    fn tool_id(&self) -> String {
        let raw = format!("{}-{}", self.builder, self.builder_version);
        let sanitized: String = raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
            .collect();
        let digest = hex::encode(Sha256::digest(raw.as_bytes()));
        format!("SPDXRef-Tool-{sanitized}-{}", &digest[..12])
    }
}

/// One package in the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    /// The payload blob's SHA-256, the content-addressed anchor.
    pub payload_sha256: String,
    pub payload_size: u64,
    /// `[license] spdx` verbatim -- the recipe's declared expression.
    pub license: String,
    /// `[meta] description`, empty when the recipe set none.
    pub description: String,
    /// `[meta] homepage`, empty when the recipe set none.
    pub homepage: String,
    /// The hex Ed25519 key that signed the manifest, empty when unsigned:
    /// the producer's identity, which a name string cannot be.
    pub signer: String,
    /// The URL of the repo whose root chain enrolled `signer`; `None` when
    /// no configured repo vouches for it.
    pub supplier: Option<String>,
    /// The organisation that repo says publishes it; meaningful only beside `supplier`.
    pub supplier_name: Option<String>,
    /// From the component's verified provenance record; `None` when the
    /// caller did not look or the record would not verify.
    pub attestation: Option<Attestation>,
    /// Indices into [`Document::components`]; out-of-range and self edges drop.
    pub depends_on: Vec<usize>,
}

impl Component {
    /// `name/subpkg`, the identity every other `pkg` surface prints.
    pub(crate) fn token(&self) -> String {
        format!("{}/{}", self.name, self.subpkg)
    }

    pub(crate) fn vr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }

    /// The CVE pipeline's namespace; the subpkg qualifier keeps sibling subpackages unique.
    pub(crate) fn purl(&self) -> String {
        format!(
            "pkg:rpm/ur/{}@{}?arch={}&subpkg={}",
            purl_escape(&self.name),
            purl_escape(&self.vr()),
            purl_escape(&self.arch),
            purl_escape(&self.subpkg),
        )
    }

    /// The sanitizer is lossy, so a purl digest keeps the id unique.
    fn element_id(&self) -> String {
        let raw = format!(
            "{}-{}-{}-{}-{}",
            self.name, self.subpkg, self.version, self.release, self.arch
        );
        let sanitized: String = raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
            .collect();
        let digest = hex::encode(Sha256::digest(self.purl().as_bytes()));
        format!("SPDXRef-Package-{sanitized}-{}", &digest[..12])
    }

    fn sort_key(&self) -> (&str, &str, &str, u32, &str) {
        (&self.name, &self.subpkg, &self.version, self.release, &self.arch)
    }
}

/// Percent-escape what a PURL component may not carry raw.
fn purl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b'+' => {
                out.push(b as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// A whole SBOM, before it is any particular format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub subject: Subject,
    /// What the subject is called: a root path, an image file name, a host.
    pub name: String,
    /// Seconds since the epoch, from the caller: never a wall clock.
    pub created: i64,
    pub tool: Tool,
    pub generation: Generation,
    /// The subject's revision, rising each time its SBOM changes; `None` when
    /// the caller has no counter. Outside the content hash, like the clock.
    pub version: Option<u64>,
    /// The hex Ed25519 key the document is signed with, which is who wrote
    /// it; `None` for an unsigned document, which then names only its tool.
    pub author: Option<String>,
    /// What the subject is placed on the market as (`Sandcastle live-usb`);
    /// `name` is then its file name. `None` names the subject by `name`.
    pub title: Option<String>,
    /// The subject's release label (`2026.11.3`), an emitted fact unlike `version`.
    pub release: Option<String>,
    /// The organisation that supplies the subject and authors the document.
    pub supplier: Option<String>,
    pub components: Vec<Component>,
}

impl Document {
    /// The author as both formats state it: an identity a key proves.
    pub(crate) fn author_id(&self) -> Option<String> {
        self.author.as_ref().map(|k| format!("ed25519:{k}"))
    }

    /// Who the document names as its author: the supplier by name when there
    /// is one, with the key beside it as [`Self::author_id`], else the key.
    pub(crate) fn author_name(&self) -> Option<String> {
        self.supplier.clone().or_else(|| self.author_id())
    }

    /// The key proving a named author, which [`Self::author_name`] then does not carry.
    pub(crate) fn signing_key(&self) -> Option<String> {
        self.supplier.as_ref().and(self.author_id())
    }

    pub(crate) fn subject_name(&self) -> &str {
        self.title.as_deref().unwrap_or(&self.name)
    }
}

impl Document {
    /// Canonical order with edges remapped, so collection order never reaches the bytes.
    pub fn canonicalize(&mut self) {
        let mut order: Vec<usize> = (0..self.components.len()).collect();
        order.sort_by(|&a, &b| {
            self.components[a].sort_key().cmp(&self.components[b].sort_key())
        });
        let mut remap = vec![0usize; order.len()];
        for (new, &old) in order.iter().enumerate() {
            remap[old] = new;
        }
        let mut sorted: Vec<Component> = order.iter().map(|&i| self.components[i].clone()).collect();
        for (new, c) in sorted.iter_mut().enumerate() {
            let mut edges: Vec<usize> = c
                .depends_on
                .iter()
                .filter_map(|&d| remap.get(d).copied())
                .filter(|&d| d != new)
                .collect();
            edges.sort_unstable();
            edges.dedup();
            c.depends_on = edges;
        }
        self.components = sorted;
    }

    /// Every emitted fact but the clock and the tool version: recomposing a closure keeps its id.
    pub(crate) fn content_hash(&self) -> String {
        let mut records: Vec<Vec<u8>> = self
            .components
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut edges: Vec<String> = c
                    .depends_on
                    .iter()
                    .filter(|&&d| d != i)
                    .filter_map(|&d| self.components.get(d))
                    .map(Component::purl)
                    .collect();
                edges.sort_unstable();
                edges.dedup();
                let mut r = Vec::new();
                for f in [
                    c.name.as_str(),
                    &c.subpkg,
                    &c.version,
                    &c.release.to_string(),
                    &c.arch,
                    &c.payload_sha256,
                    &c.payload_size.to_string(),
                    &c.license,
                    &c.description,
                    &c.homepage,
                    &c.signer,
                    c.supplier.as_deref().unwrap_or(""),
                    c.supplier_name.as_deref().unwrap_or(""),
                ] {
                    frame(&mut r, f.as_bytes());
                }
                match &c.attestation {
                    None => frame(&mut r, b"-"),
                    Some(a) => {
                        frame(&mut r, b"+");
                        for f in [
                            a.builder.as_str(),
                            &a.builder_version,
                            &a.record_sha256,
                            a.record_url.as_deref().unwrap_or(""),
                        ] {
                            frame(&mut r, f.as_bytes());
                        }
                    }
                }
                frame(&mut r, &(edges.len() as u64).to_le_bytes());
                for e in &edges {
                    frame(&mut r, e.as_bytes());
                }
                r
            })
            .collect();
        records.sort_unstable();
        let mut buf = Vec::new();
        for f in [
            "ur-sbom-id-v1",
            self.subject.kind(),
            &self.name,
            &self.tool.name,
            self.generation.describe(),
            self.author.as_deref().unwrap_or(""),
            self.title.as_deref().unwrap_or(""),
            self.release.as_deref().unwrap_or(""),
            self.supplier.as_deref().unwrap_or(""),
        ] {
            frame(&mut buf, f.as_bytes());
        }
        frame(&mut buf, &(records.len() as u64).to_le_bytes());
        for r in &records {
            frame(&mut buf, r);
        }
        hex::encode(Sha256::digest(&buf))
    }

    /// Every `LicenseRef-` named; SPDX requires each to be declared.
    pub(crate) fn license_refs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for c in &self.components {
            for tok in c.license.split(|ch: char| ch.is_ascii_whitespace() || ch == '(' || ch == ')')
            {
                // A DocumentRef- form names another document's ref, which this one cannot define.
                if tok.starts_with("LicenseRef-") {
                    out.insert(tok.trim_end_matches('+').to_string());
                }
            }
        }
        out
    }
}

fn frame(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
    buf.extend_from_slice(field);
}

/// `SOURCE_DATE_EPOCH` as the caller should honour it, if it is set and sane.
pub fn source_date_epoch() -> Option<i64> {
    parse_epoch(std::env::var("SOURCE_DATE_EPOCH").ok().as_deref())
}

fn parse_epoch(v: Option<&str>) -> Option<i64> {
    v?.trim().parse::<i64>().ok()
}

/// Seconds since the epoch as RFC 3339 UTC, the only date form either format takes.
pub fn rfc3339(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's civil_from_days).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A deterministic UUID from a content hash, for formats that demand a UUID.
fn uuid_from_hash(hex_hash: &str) -> String {
    let b = hex::decode(hex_hash).unwrap_or_default();
    let mut u = [0u8; 16];
    for (i, slot) in u.iter_mut().enumerate() {
        *slot = b.get(i).copied().unwrap_or(0);
    }
    // Version 8 and the RFC 4122 variant: a digest, not a random draw.
    u[6] = (u[6] & 0x0f) | 0x80;
    u[8] = (u[8] & 0x3f) | 0x80;
    let h = hex::encode(u);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn component(name: &str, subpkg: &str) -> Component {
        Component {
            name: name.into(),
            subpkg: subpkg.into(),
            version: "1.0".into(),
            release: 2,
            arch: "x86_64".into(),
            payload_sha256: "ab".repeat(32),
            payload_size: 1234,
            license: "MIT".into(),
            description: String::new(),
            homepage: String::new(),
            signer: String::new(),
            supplier: None,
            supplier_name: None,
            attestation: None,
            depends_on: Vec::new(),
        }
    }

    pub(crate) fn document(components: Vec<Component>) -> Document {
        Document {
            subject: Subject::InstalledSystem,
            name: "test".into(),
            created: 0,
            tool: Tool { name: "pkg".into(), version: "0.0.0".into() },
            generation: Generation::FromManifests,
            version: None,
            author: None,
            title: None,
            release: None,
            supplier: None,
            components,
        }
    }

    #[test]
    fn a_purl_names_the_source_and_qualifies_the_subpackage() {
        let c = component("openssl", "lib");
        assert_eq!(c.purl(), "pkg:rpm/ur/openssl@1.0-2?arch=x86_64&subpkg=lib");
        // The subpkg qualifier keeps subpackages of one build distinct.
        assert_ne!(component("openssl", "bin").purl(), c.purl());
    }

    #[test]
    fn a_purl_escapes_what_it_may_not_carry_raw() {
        let mut c = component("lang", "lang/zh_CN");
        c.version = "1.0+git".into();
        // `/` is escaped; `_` is unreserved and stays as it is.
        assert!(c.purl().contains("subpkg=lang%2Fzh_CN"), "{}", c.purl());
        // `+` is legal in a purl version and must survive unescaped.
        assert!(c.purl().contains("@1.0+git-2"), "{}", c.purl());
    }

    #[test]
    fn an_element_id_is_unique_and_spdx_safe() {
        let c = component("lang", "lang/zh_CN");
        // SPDX ids allow only letters, digits, `.` and `-`.
        assert!(
            c.element_id().starts_with("SPDXRef-Package-lang-lang-zh-CN-1.0-2-x86-64-"),
            "{}",
            c.element_id()
        );
        assert!(c
            .element_id()
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'));
    }

    #[test]
    fn element_ids_do_not_collide_when_sanitizing_would_merge_them() {
        let pairs = [
            ("a_b", "bin"),
            ("a-b", "bin"),
            ("x+", "bin"),
            ("x-", "bin"),
            ("foo-lib", "data"),
            ("foo", "lib-data"),
            ("lang", "lang/zh_CN"),
            ("lang", "lang-zh-CN"),
        ];
        let ids: BTreeSet<String> =
            pairs.iter().map(|(n, s)| component(n, s).element_id()).collect();
        assert_eq!(ids.len(), pairs.len());
    }

    #[test]
    fn canonicalize_sorts_and_carries_the_edges_with_it() {
        let mut zlib = component("zlib", "lib");
        let acl = component("acl", "lib");
        // zlib depends on acl, at acl's pre-sort index.
        zlib.depends_on = vec![1];
        let mut doc = document(vec![zlib, acl]);
        doc.canonicalize();
        assert_eq!(doc.components[0].name, "acl");
        assert_eq!(doc.components[1].name, "zlib");
        // The edge still points at acl, which is now index 0.
        assert_eq!(doc.components[1].depends_on, vec![0]);
    }

    #[test]
    fn canonicalize_is_idempotent_and_order_independent() {
        let a = component("a", "bin");
        let b = component("b", "bin");
        let mut one = document(vec![a.clone(), b.clone()]);
        let mut two = document(vec![b, a]);
        one.canonicalize();
        two.canonicalize();
        assert_eq!(one, two);
        let before = one.clone();
        one.canonicalize();
        assert_eq!(one, before);
    }

    #[test]
    fn the_content_hash_ignores_the_clock_and_the_tool_version() {
        let mut a = document(vec![component("a", "bin")]);
        let mut b = a.clone();
        b.created = 1_700_000_000;
        b.tool.version = "9".into();
        b.version = Some(42);
        assert_eq!(a.content_hash(), b.content_hash());
        // But not the components.
        a.components.push(component("b", "bin"));
        assert_ne!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn a_rendered_document_names_its_own_format() {
        let doc = document(vec![component("a", "bin")]);
        for f in [Format::Spdx, Format::CycloneDx] {
            assert_eq!(Format::detect(f.render(&doc).as_bytes()), Some(f));
        }
        assert_eq!(Format::detect(br#"{"spdxVersion":2}"#), None);
        assert_eq!(Format::detect(br#"{"bomFormat":"SWID"}"#), None);
        assert_eq!(Format::detect(b"["), None);
    }

    #[test]
    fn the_sbom_version_reaches_both_formats() {
        let mut doc = document(vec![component("a", "bin")]);
        let spdx = |d: &Document| -> serde_json::Value {
            serde_json::from_str(&Format::Spdx.render(d)).unwrap()
        };
        let cdx = |d: &Document| -> serde_json::Value {
            serde_json::from_str(&Format::CycloneDx.render(d)).unwrap()
        };
        assert_eq!(spdx(&doc)["packages"][0]["versionInfo"], "NOASSERTION");
        assert_eq!(cdx(&doc)["version"], 1);
        let before = (spdx(&doc)["documentNamespace"].clone(), cdx(&doc)["serialNumber"].clone());
        doc.version = Some(17);
        assert_eq!(spdx(&doc)["packages"][0]["versionInfo"], "17");
        assert!(spdx(&doc)["creationInfo"]["comment"]
            .as_str()
            .unwrap()
            .ends_with("; sbom version: 17"));
        assert_eq!(cdx(&doc)["version"], 17);
        // A newer revision of the same set is the same document, later.
        assert_eq!(before, (spdx(&doc)["documentNamespace"].clone(), cdx(&doc)["serialNumber"].clone()));
    }

    fn pair() -> Document {
        let mut a = component("a", "bin");
        a.depends_on = vec![1];
        document(vec![a, component("b", "lib")])
    }

    #[test]
    fn every_emitted_fact_reaches_the_content_hash() {
        let base = pair().content_hash();
        let edits: Vec<fn(&mut Document)> = vec![
            |d| d.components[0].depends_on.clear(),
            |d| d.components[1].depends_on = vec![0],
            |d| d.components[0].license = "Apache-2.0".into(),
            |d| d.components[0].description = "a tool".into(),
            |d| d.components[1].homepage = "https://example.org/".into(),
            |d| d.components[0].payload_size += 1,
            |d| d.components[1].payload_sha256 = "cd".repeat(32),
            |d| d.components[1].arch = "aarch64".into(),
            |d| d.name = "other".into(),
            |d| d.tool.name = "compose".into(),
            |d| d.subject = Subject::Composition { kind: "oci".into() },
            |d| d.title = Some("Example live".into()),
            |d| d.release = Some("2026.11.3".into()),
            |d| d.supplier = Some("The Example Project".into()),
            |d| d.components[0].supplier = Some("https://example.org/r".into()),
            |d| d.components[0].supplier_name = Some("The Example Project".into()),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut d = pair();
            edit(&mut d);
            assert_ne!(d.content_hash(), base, "edit {i} left the id unchanged");
        }
    }

    #[test]
    fn framing_keeps_a_field_from_shifting_into_its_neighbour() {
        let mut a = pair();
        a.components[0].license = "MIT".into();
        a.components[0].description = "x".into();
        let mut b = pair();
        b.components[0].license = "MITx".into();
        b.components[0].description = String::new();
        assert_ne!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn the_content_hash_survives_recomposition_and_collection_order() {
        let mut a = pair();
        a.canonicalize();
        assert_eq!(a.content_hash(), pair().content_hash());
        // Collection order, a self edge and a duplicate edge all drop out.
        let mut b = component("b", "lib");
        b.depends_on = vec![0];
        let mut a = component("a", "bin");
        a.depends_on = vec![0, 0];
        let mut reversed = document(vec![b, a]);
        assert_eq!(reversed.content_hash(), pair().content_hash());
        reversed.canonicalize();
        assert_eq!(reversed.content_hash(), pair().content_hash());
    }

    #[test]
    fn license_refs_are_collected_from_every_component() {
        let mut a = component("a", "bin");
        a.license = "MIT AND LicenseRef-vendor".into();
        let mut b = component("b", "bin");
        b.license = "(LicenseRef-vendor OR LicenseRef-other)".into();
        let doc = document(vec![a, b]);
        assert_eq!(
            doc.license_refs(),
            ["LicenseRef-other".to_string(), "LicenseRef-vendor".to_string()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn an_or_later_license_ref_is_collected_without_its_plus() {
        let mut a = component("a", "bin");
        a.license = "LicenseRef-foo+ OR MIT".into();
        let doc = document(vec![a]);
        assert_eq!(doc.license_refs(), ["LicenseRef-foo".to_string()].into_iter().collect());
    }

    #[test]
    fn rfc3339_matches_known_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1), "1970-01-01T00:00:01Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        // A leap day, which is the whole reason this is not arithmetic on 365.
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        // 2100 is not a leap year, so the day after 2100-02-28 is March.
        assert_eq!(rfc3339(4_107_456_000), "2100-02-28T00:00:00Z");
        assert_eq!(rfc3339(4_107_456_000 + 86_400), "2100-03-01T00:00:00Z");
    }

    #[test]
    fn rfc3339_handles_instants_before_the_epoch() {
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
        assert_eq!(rfc3339(-86_400), "1969-12-31T00:00:00Z");
        assert_eq!(rfc3339(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn an_epoch_is_honoured_only_when_it_parses() {
        assert_eq!(parse_epoch(None), None);
        assert_eq!(parse_epoch(Some("")), None);
        assert_eq!(parse_epoch(Some("yesterday")), None);
        assert_eq!(parse_epoch(Some("12x")), None);
        assert_eq!(parse_epoch(Some(" 1700000000\n")), Some(1_700_000_000));
        assert_eq!(parse_epoch(Some("-5")), Some(-5));
    }

    #[test]
    fn each_subject_maps_to_its_cyclonedx_type() {
        let comp = |kind: &str| Subject::Composition { kind: kind.into() }.cdx_type();
        assert_eq!(Subject::InstalledSystem.cdx_type(), "operating-system");
        assert_eq!(comp("oci"), "container");
        assert_eq!(comp("image"), "device");
        assert_eq!(comp("fhs"), "operating-system");
    }

    #[test]
    fn a_uuid_is_derived_not_drawn() {
        let h = "ab".repeat(32);
        assert_eq!(uuid_from_hash(&h), uuid_from_hash(&h));
        let u = uuid_from_hash(&h);
        assert_eq!(u.len(), 36);
        // Version and variant nibbles are stamped, not inherited.
        assert_eq!(u.as_bytes()[14], b'8');
        assert!(matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    }

    #[test]
    fn a_format_round_trips_its_name_and_names_its_extension() {
        assert_eq!(Format::parse("spdx"), Some(Format::Spdx));
        assert_eq!(Format::parse("CycloneDX"), Some(Format::CycloneDx));
        assert_eq!(Format::parse("cdx"), Some(Format::CycloneDx));
        assert_eq!(Format::parse("swid"), None);
        assert_eq!(Format::Spdx.extension(), "spdx.json");
        assert_eq!(Format::CycloneDx.extension(), "cdx.json");
    }
}
