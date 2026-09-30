//! One model, two serializers: the facts an Ur Project package already
//! carries, projected into the SBOM formats an auditor's tooling ingests.
//!
//! See [`docs/design/sbom.md`](../../docs/design/sbom.md). The short version:
//! the Ur Project holds provenance at a deeper fidelity than any standard SBOM
//! can express -- a signed, content-addressed attestation DAG -- and emitting
//! SPDX or CycloneDX is a lossy *down-projection* of data that already exists.
//! Nothing here scans, infers, or reconstructs; every field traces to a
//! manifest.
//!
//! ## Why the serializers share a model
//!
//! Because the alternative is two projections that are almost the same, which
//! is the workspace anti-pattern the composition layer exists to avoid.
//! Backend differences live in the serializer, never in what gets collected.
//!
//! ## Determinism
//!
//! A signature over a document that does not reproduce proves who emitted it,
//! not what it says. So: components sort canonically, the document identifier
//! derives from a content hash rather than a random UUID, and `created` comes
//! from the caller rather than the clock. `serde_json` orders object keys, so
//! the rendered bytes are stable for a stable model.
//!
//! ## What is deliberately not here
//!
//! The escalation pointer from each component to its attestation blob under
//! `provenance/` -- the thing that turns a signed list into a reproducible
//! graph. It needs the per-package `provenance.toml` stub, which lives in the
//! repo rather than in the manifest, so it is a repo read per component and
//! not a projection. The payload digest below is the content-addressed anchor
//! it would be reached through.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

mod cyclonedx;
mod spdx;

pub use cyclonedx::render as cyclonedx_json;
pub use spdx::render as spdx_json;

/// Which serializer to render with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    Spdx,
    CycloneDx,
}

impl Format {
    /// The extension a sidecar beside an artifact takes, so a consumer can
    /// tell the two documents apart without opening them.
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

    pub fn render(self, doc: &Document) -> String {
        match self {
            Format::Spdx => spdx_json(doc),
            Format::CycloneDx => cyclonedx_json(doc),
        }
    }
}

/// How this document came to exist.
///
/// The CISA 2026 minimum elements ask for it because an SBOM authored by the
/// build that produced the artifact and one reconstructed by scanning a
/// finished binary are not the same claim. The Ur Project is the strong case
/// and should say so unambiguously -- but only as far as it is true today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// Projected from the manifests the build emitted and the repo signed.
    /// Every component field traces to a `pkg-meta` -- nothing is inferred
    /// from a scan of the composed tree -- but the document is assembled by
    /// the tool named in `tool`, not by the build.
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

/// The tool that wrote the document -- a required element, and a different
/// answer from the tool that built any component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub version: String,
}

/// One package in the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    /// The payload blob's SHA-256: the artifact hash, and the anchor
    /// everything content-addressed about this package hangs from.
    pub payload_sha256: String,
    pub payload_size: u64,
    /// `[license] spdx` verbatim -- the recipe's declared expression.
    pub license: String,
    /// `[meta] description`, empty when the recipe set none.
    pub description: String,
    /// `[meta] homepage`, empty when the recipe set none.
    pub homepage: String,
    /// Indices into [`Document::components`]; out-of-range and self edges are dropped.
    pub depends_on: Vec<usize>,
}

impl Component {
    /// `name/subpkg` -- the identity every other `pkg` surface prints, and
    /// what a human recognizes in a component list.
    pub fn token(&self) -> String {
        format!("{}/{}", self.name, self.subpkg)
    }

    pub fn vr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }

    /// `pkg:rpm/ur/<name>@<version>-<release>?arch=<arch>&subpkg=<subpkg>`.
    ///
    /// The namespace is the one the CVE pipeline already emits, so a scanner
    /// matching `name@version` matches this without knowing anything about
    /// subpackages. The `subpkg` qualifier is what makes it *unique*: six
    /// subpackages of one build share an N-V-R and are six distinct
    /// artifacts with six distinct payload digests.
    pub fn purl(&self) -> String {
        format!(
            "pkg:rpm/ur/{}@{}?arch={}&subpkg={}",
            purl_escape(&self.name),
            purl_escape(&self.vr()),
            purl_escape(&self.arch),
            purl_escape(&self.subpkg),
        )
    }

    /// SPDX allows letters, digits, `.` and `-`; the sanitizer is lossy, so a purl digest keeps ids unique.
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
    /// Seconds since the epoch. The caller's, never the clock's: a document
    /// that must reproduce alongside an artifact cannot carry a wall clock.
    pub created: i64,
    pub tool: Tool,
    pub generation: Generation,
    pub components: Vec<Component>,
}

impl Document {
    /// Put the components in canonical order, remapping the dependency
    /// indices that pointed at them.
    ///
    /// Callers collect in whatever order their source iterates, and two runs
    /// over the same set must still render the same bytes.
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

    /// The content hash the document identifier derives from.
    ///
    /// Over the component set alone, not the timestamp or the tool: two
    /// composes of the same closure describe the same thing and should say so
    /// with the same identifier. A random UUID here -- which both formats
    /// invite -- would make every run a different document.
    pub fn content_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.subject.kind().as_bytes());
        h.update([0]);
        h.update(self.name.as_bytes());
        h.update([0]);
        for c in &self.components {
            h.update(c.purl().as_bytes());
            h.update([0]);
            h.update(c.payload_sha256.as_bytes());
            h.update([0]);
        }
        hex::encode(h.finalize())
    }

    /// Every `LicenseRef-` id the component licenses name.
    ///
    /// SPDX requires each one to be declared in the document, so this is not
    /// cosmetic: a document naming a `LicenseRef-` it never defines does not
    /// validate.
    pub fn license_refs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for c in &self.components {
            for tok in c.license.split(|ch: char| ch.is_ascii_whitespace() || ch == '(' || ch == ')')
            {
                // The cross-document form names a ref in another document,
                // which this one neither defines nor can.
                if tok.starts_with("LicenseRef-") {
                    out.insert(tok.trim_end_matches('+').to_string());
                }
            }
        }
        out
    }

    fn subject_element_id(&self) -> &'static str {
        "SPDXRef-Subject"
    }
}

/// `SOURCE_DATE_EPOCH` as the caller should honour it, if it is set and sane.
pub fn source_date_epoch() -> Option<i64> {
    std::env::var("SOURCE_DATE_EPOCH").ok()?.trim().parse::<i64>().ok()
}

/// Seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
///
/// Both formats want RFC 3339 UTC and nothing else about a date, so this is
/// the whole calendar dependency: the civil-from-days algorithm, which is
/// exact for every value either format will ever carry.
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

/// Days since 1970-01-01 to a civil date. Howard Hinnant's algorithm, which
/// shifts the era to start in March so the leap day lands at the end of a
/// year and the month-length pattern becomes arithmetic.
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

/// A deterministic RFC 4122 UUID from a content hash, for the formats that
/// demand a UUID where a content address belongs.
fn uuid_from_hash(hex_hash: &str) -> String {
    let b = hex::decode(hex_hash).unwrap_or_default();
    let mut u = [0u8; 16];
    for (i, slot) in u.iter_mut().enumerate() {
        *slot = b.get(i).copied().unwrap_or(0);
    }
    // Version 8 (custom) and the RFC 4122 variant: the bytes are a digest,
    // not a random draw, and the UUID should not claim otherwise.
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
            components,
        }
    }

    #[test]
    fn a_purl_names_the_source_and_qualifies_the_subpackage() {
        let c = component("openssl", "lib");
        assert_eq!(c.purl(), "pkg:rpm/ur/openssl@1.0-2?arch=x86_64&subpkg=lib");
        // The subpkg qualifier is what keeps six subpackages of one build
        // from collapsing into one component.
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
        // SPDX element ids allow letters, digits, `.` and `-` and nothing
        // else, so the underscore in the arch goes too.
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
    fn the_content_hash_ignores_the_clock_and_the_tool() {
        let mut a = document(vec![component("a", "bin")]);
        let mut b = a.clone();
        b.created = 1_700_000_000;
        b.tool = Tool { name: "other".into(), version: "9".into() };
        assert_eq!(a.content_hash(), b.content_hash());
        // But not the components.
        a.components.push(component("b", "bin"));
        assert_ne!(a.content_hash(), b.content_hash());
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
