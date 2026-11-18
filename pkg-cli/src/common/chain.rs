//! The ordered repo chain: several repos kept separate, in precedence order,
//! so the client can answer "what does the stack say is current for this
//! name?" the way the producer meant it.
//!
//! Two rules, neither of which compares versions:
//!
//! - **Position decides.** The first repo in the chain that pins a name
//!   answers for that name. A repo that deleted a package has no pin, so it
//!   has no answer -- its archived copy can never win by sorting higher.
//! - **Shadowing is name-level.** Every subpkg of a name comes from the one
//!   repo that wins that name. Subpkg-level fall-through would assemble a
//!   package from two repos at once: Common ships `expect/debugsrc` where Base
//!   does not, and their `expect/bin` payloads differ at an identical N-V-R.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use pkg_format::Manifest;
use pkg_resolve::{PackageId, RepoIndex};

/// `name -> (version, release)`, the named pointer for one repo.
pub type Pins = BTreeMap<String, (String, u32)>;

/// See [`ChainRepo::incomplete`].
pub type Incomplete = BTreeMap<String, Option<u32>>;

pub struct ChainRepo {
    pub name: String,
    pub index: RepoIndex,
    pub pins: Pins,
    /// The repo's published `metadata/sets.json`, empty when it publishes none.
    /// Unlike pins, sets are ungated -- a near-verbatim copy of the registry's
    /// membership statement. See docs/design/package-sets.md.
    pub sets: pkg_set::SetsJson,
    /// The product line the repo attests, straight from the pin file that
    /// carried the pins above -- not the local drop-in, which can drift.
    /// `None` for a repo in no stream, which is every repo predating them.
    pub stream: Option<String>,
    /// Names whose index here may be missing a subpkg: a manifest that would
    /// not parse, or an id left out as ambiguous. Absence from the index says
    /// nothing about such a name. The value is the manifest schema the missing
    /// manifests are in when that is why (a newer pkg reads them), else `None`.
    pub incomplete: Incomplete,
    /// The oldest pkg this repo's pins file lets plan from it (`min_pkg`),
    /// `None` when it states no floor.
    pub min_pkg: Option<crate::common::min_pkg::PkgVersion>,
}

/// Names a chain spans more than one product line, if it does.
///
/// Two streams in one chain resolves packages across builds that were never
/// made or tested together. `pkg repo add` refuses to create that, but a chain
/// can still reach it -- an operator editing `repos.d` by hand, or the
/// deliberate `--allow-mixed-stream` window while migrating between streams.
/// So this reports rather than refuses: failing here would brick a machine
/// mid-migration at the moment it needs pkg to work. Stream-less repos are
/// neutral and never contribute.
pub fn mixed_streams(repos: &[ChainRepo]) -> Option<Vec<String>> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for r in repos {
        if let Some(s) = r.stream.as_deref() {
            seen.insert(s);
        }
    }
    (seen.len() > 1).then(|| seen.into_iter().map(str::to_string).collect())
}

/// Repos in precedence order, highest first.
#[derive(Default)]
pub struct RepoChain {
    pub repos: Vec<ChainRepo>,
}

impl RepoChain {
    pub fn new(repos: Vec<ChainRepo>) -> Self {
        Self { repos }
    }

    /// The highest `min_pkg` any repo states, with the repos stating it.
    pub fn min_pkg(&self) -> Option<(crate::common::min_pkg::PkgVersion, BTreeSet<String>)> {
        floor_of(self.repos.iter().map(|r| (r.name.as_str(), r.min_pkg)))
    }

    /// The repo that answers for `name`: the first that pins it, else the
    /// first that carries it at all (a pointerless dev repo).
    pub fn winner(&self, name: &str) -> Option<&ChainRepo> {
        if let Some(r) = self.repos.iter().find(|r| r.pins.contains_key(name)) {
            return Some(r);
        }
        self.repos
            .iter()
            .find(|r| r.index.manifests().any(|m| m.package.name == name))
    }

    /// [`Self::winner`] among the configured repos, ignoring the local pins
    /// layer: a local pin decides which build is installed, never whether the
    /// repos carry something this pkg cannot read, or a newer pkg.
    fn repo_winner(&self, name: &str) -> Option<&ChainRepo> {
        let repos = || self.repos.iter().filter(|r| r.name != crate::common::local_pins::CHAIN_NAME);
        if let Some(r) = repos().find(|r| r.pins.contains_key(name)) {
            return Some(r);
        }
        repos().find(|r| r.index.manifests().any(|m| m.package.name == name))
    }

    /// The artifact the winning pin names for `id`, or None when no repo in
    /// the chain names one (the package is orphaned -- held, never guessed at).
    pub fn pinned(&self, id: &PackageId) -> Option<&Manifest> {
        Self::pinned_from(self.winner(&id.name)?, id)
    }

    /// [`Self::pinned`] as the configured repos answer it, a local pin aside.
    pub fn pinned_in_repos(&self, id: &PackageId) -> Option<&Manifest> {
        Self::pinned_from(self.repo_winner(&id.name)?, id)
    }

    fn pinned_from<'a>(repo: &'a ChainRepo, id: &PackageId) -> Option<&'a Manifest> {
        match repo.pins.get(&id.name) {
            Some((version, release)) => repo
                .index
                .candidates(id)
                .iter()
                .find(|m| &m.package.version == version && m.package.release == *release),
            // Pointerless repo: its current index already holds at most one
            // N-V-R per id, so a sole candidate is the answer and anything
            // else is ambiguous rather than maxed over.
            None => match repo.index.candidates(id) {
                [only] => Some(only),
                _ => None,
            },
        }
    }

    /// Union of the chain with name-level shadowing applied.
    ///
    /// A copy of every visible manifest, beside the chain's own: where the
    /// chain is not wanted afterwards, [`Self::into_shadowed_index`] gives
    /// the same index without the copy.
    pub fn shadowed_index(&self) -> RepoIndex {
        let owner = self.owners();
        let repos = self.repos.iter();
        shadow(repos.map(|r| (r.name.as_str(), r.index.manifests().map(Cow::Borrowed))), &owner)
    }

    /// [`Self::shadowed_index`] built by moving each repo's manifests out of
    /// the chain rather than cloning them. Otherwise every manifest is held
    /// twice while the merged index is built, and for as long as the chain
    /// lives: about 160 MiB against the Sandcastle repos.
    pub fn into_shadowed_index(self) -> RepoIndex {
        let owner = self.owners();
        let repos = self.repos.into_iter();
        shadow(repos.map(|r| (r.name, r.index.into_manifests().map(Cow::Owned))), &owner)
    }

    /// The repo that owns each name: [`Self::winner`], else the first repo
    /// in the chain that carries it.
    fn owners(&self) -> BTreeMap<String, String> {
        let mut owner: BTreeMap<String, String> = BTreeMap::new();
        for repo in &self.repos {
            let names: BTreeSet<&str> =
                repo.index.manifests().map(|m| m.package.name.as_str()).collect();
            for name in names {
                if owner.contains_key(name) {
                    continue;
                }
                let winner = self.winner(name).map(|r| r.name.as_str()).unwrap_or(&repo.name);
                owner.insert(name.to_string(), winner.to_string());
            }
        }
        owner
    }

    /// The chain-wide merged view of every set: same-named sets unioned
    /// across the chain, highest-precedence first. The inverse of the pin
    /// shadow rule -- two repos defining `+dev-tools` are contributors, not
    /// alternatives. See docs/design/package-sets.md "Cross-registry
    /// resolution".
    pub fn merged_sets(&self) -> pkg_set::MergedSets {
        let per_repo: Vec<pkg_set::SetsJson> =
            self.repos.iter().map(|r| r.sets.clone()).collect();
        pkg_set::MergedSets::union_chain(&per_repo)
    }

    /// Whether the repo answering for `name` may have left one of its subpkgs
    /// out of the index, so a subpkg missing from it proves nothing.
    pub fn incomplete(&self, name: &str) -> bool {
        self.winner(name).is_some_and(|r| r.incomplete.contains_key(name))
    }

    /// The manifest schema the repo answering for `name` publishes some of its
    /// subpkgs in, when this pkg cannot read it. Such a name is held whole:
    /// converging the subpkgs this pkg can read would skew them against the
    /// ones it cannot.
    /// Answered by the configured repo that publishes `name`, local pins
    /// aside, and only above this build's schema: a stub a cache recorded for
    /// an older pkg is not one for this one.
    pub fn needs_schema(&self, name: &str) -> Option<u32> {
        let schema = self.repo_winner(name)?.incomplete.get(name).copied().flatten()?;
        (schema > pkg_format::SCHEMA).then_some(schema)
    }

    /// Every name [`Self::needs_schema`] answers for, with its schema.
    pub fn needs_newer_pkg(&self) -> BTreeMap<String, u32> {
        self.needs_newer_by_repo().into_iter().map(|(name, (schema, _))| (name, schema)).collect()
    }

    /// The repos publishing the names [`Self::needs_newer_pkg`] lists.
    pub fn needs_newer_repos(&self) -> BTreeSet<String> {
        self.needs_newer_by_repo().into_values().map(|(_, repo)| repo).collect()
    }

    fn needs_newer_by_repo(&self) -> BTreeMap<String, (u32, String)> {
        let mut out = BTreeMap::new();
        for r in &self.repos {
            for name in r.incomplete.keys() {
                if self.repo_winner(name).is_some_and(|w| std::ptr::eq(w, r)) {
                    if let Some(schema) = self.needs_schema(name) {
                        out.insert(name.clone(), (schema, r.name.clone()));
                    }
                }
            }
        }
        out
    }

    /// Every subpkg id the winning repo carries for `name`.
    pub fn subpkgs_of(&self, name: &str) -> BTreeSet<PackageId> {
        let Some(repo) = self.winner(name) else {
            return BTreeSet::new();
        };
        let pin = repo.pins.get(name);
        repo.index
            .manifests()
            .filter(|m| m.package.name == name)
            .filter(|m| match pin {
                Some((v, r)) => &m.package.version == v && m.package.release == *r,
                None => true,
            })
            .map(PackageId::from_manifest)
            .collect()
    }
}

/// Parse a pin file (`{"pins": {name: {version, release}}}`). Unknown
/// top-level keys are ignored so the file can carry repo-level facts
/// alongside the pin map. `None` for a file that is not a pin file, or one
/// with an entry the producer would never write: a dropped entry would let a
/// lower repo answer for that name.
pub fn parse_pins(bytes: &[u8]) -> Option<Pins> {
    parse_pins_strict(bytes)
        .map_err(|e| crate::common::verbose::log(1, format!("pin file refused: {e}")))
        .ok()
}

/// [`parse_pins`], saying why a file is refused.
pub fn parse_pins_strict(bytes: &[u8]) -> Result<Pins, String> {
    let doc: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    pins_of(&doc)
}

fn pins_of(doc: &serde_json::Value) -> Result<Pins, String> {
    let pins = doc
        .get("pins")
        .and_then(|p| p.as_object())
        .ok_or("no \"pins\" object")?;
    let mut out = Pins::new();
    for (name, entry) in pins {
        let version = entry.get("version").and_then(|x| x.as_str());
        let release = entry
            .get("release")
            .and_then(|x| x.as_u64())
            .and_then(|r| u32::try_from(r).ok());
        let (Some(v), Some(r)) = (version, release) else {
            return Err(format!("pin {name:?} lacks a version or a u32 release"));
        };
        out.insert(name.clone(), (v.to_string(), r));
    }
    Ok(out)
}

/// The `"schema"` a pin file records on a pin whose current manifests are
/// above schema 1: what a newer pkg is needed for, read without the index.
pub fn parse_pin_schemas(bytes: &[u8]) -> BTreeMap<String, u32> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return BTreeMap::new();
    };
    let Some(pins) = doc.get("pins").and_then(|p| p.as_object()) else {
        return BTreeMap::new();
    };
    pins.iter()
        .filter_map(|(name, e)| {
            let schema = u32::try_from(e.get("schema")?.as_u64()?).ok()?;
            (schema > 1).then(|| (name.clone(), schema))
        })
        .collect()
}

/// The highest of `floors`, with every repo stating exactly it.
pub fn floor_of<'a>(
    floors: impl Iterator<Item = (&'a str, Option<crate::common::min_pkg::PkgVersion>)>,
) -> Option<(crate::common::min_pkg::PkgVersion, BTreeSet<String>)> {
    let floors: Vec<(&str, crate::common::min_pkg::PkgVersion)> =
        floors.filter_map(|(name, f)| f.map(|f| (name, f))).collect();
    let top = floors.iter().map(|(_, f)| *f).max()?;
    Some((top, floors.iter().filter(|(_, f)| *f == top).map(|(n, _)| n.to_string()).collect()))
}

/// A pin file read once: the pin map plus the repo-level facts published
/// beside it. Every field is empty for bytes that are not JSON.
#[derive(Debug)]
pub struct PinFile {
    /// `None` when the file carries no pin map, or one [`parse_pins`] refuses.
    pub pins: Option<Pins>,
    /// The repos this repo declares it sits on top of.
    pub consumes: Vec<String>,
    /// The name the repo states for itself. Not derivable from its URL: the
    /// last path segment is `Base` for both `/Sandcastle/Base` and a flat
    /// `/Base`, and the two are different repos once streams exist.
    pub name: Option<String>,
    /// The product line the repo belongs to.
    pub stream: Option<String>,
    /// `min_pkg`, or why it was refused ([`crate::common::min_pkg::of_pin_file`]).
    pub min_pkg: Result<Option<crate::common::min_pkg::PkgVersion>, String>,
}

impl Default for PinFile {
    fn default() -> Self {
        Self { pins: None, consumes: Vec::new(), name: None, stream: None, min_pkg: Ok(None) }
    }
}

impl PinFile {
    pub fn parse(bytes: &[u8]) -> Self {
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return Self::default();
        };
        Self {
            pins: pins_of(&doc)
                .map_err(|e| crate::common::verbose::log(1, format!("pin file refused: {e}")))
                .ok(),
            consumes: consumes_of(&doc),
            name: str_field(&doc, "name"),
            stream: str_field(&doc, "stream"),
            min_pkg: crate::common::min_pkg::of_pin_file(&doc),
        }
    }
}

/// [`PinFile::consumes`] alone.
pub fn parse_consumes(bytes: &[u8]) -> Vec<String> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .map(|doc| consumes_of(&doc))
        .unwrap_or_default()
}

fn consumes_of(doc: &serde_json::Value) -> Vec<String> {
    doc.get("consumes")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn str_field(doc: &serde_json::Value, key: &str) -> Option<String> {
    doc.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Derive a pin map from a current-only index, for a repo that ships no pin
/// file. A name carried at more than one N-V-R is left unpinned rather than
/// resolved by comparison.
pub fn pins_from_index(index: &RepoIndex) -> Pins {
    let mut seen: BTreeMap<String, BTreeSet<(String, u32)>> = BTreeMap::new();
    for m in index.manifests() {
        seen.entry(m.package.name.clone())
            .or_default()
            .insert((m.package.version.clone(), m.package.release));
    }
    seen.into_iter()
        .filter_map(|(name, nvrs)| {
            let mut it = nvrs.into_iter();
            match (it.next(), it.next()) {
                (Some(one), None) => Some((name, one)),
                _ => None,
            }
        })
        .collect()
}

/// The merged index: each repo's manifests, in chain order, kept where that
/// repo owns the name and counted as shadowed where it does not. A borrowed
/// manifest is cloned only when it is kept.
fn shadow<'m, N, I>(
    repos: impl Iterator<Item = (N, I)>,
    owner: &BTreeMap<String, String>,
) -> RepoIndex
where
    N: AsRef<str>,
    I: Iterator<Item = Cow<'m, Manifest>>,
{
    let mut out = RepoIndex::new();
    let mut shadowed = 0usize;
    for (repo, manifests) in repos {
        for m in manifests {
            if owner.get(m.package.name.as_str()).map(String::as_str) == Some(repo.as_ref()) {
                out.insert(m.into_owned());
            } else {
                shadowed += 1;
            }
        }
    }
    crate::common::verbose::log(
        1,
        format!(
            "index: {} ids visible, {shadowed} manifest(s) shadowed by a higher repo",
            out.ids().count()
        ),
    );
    out
}

#[cfg(test)]
mod tests {

    fn streamed_repo(name: &str, stream: Option<&str>) -> ChainRepo {
        ChainRepo {
            name: name.into(),
            index: RepoIndex::new(),
            pins: Pins::new(),
            sets: pkg_set::SetsJson::default(),
            stream: stream.map(str::to_string),
            incomplete: BTreeMap::new(),
            min_pkg: None,
        }
    }

    #[test]
    fn one_stream_is_not_mixed() {
        let repos = vec![
            streamed_repo("Sandcastle-Common", Some("Sandcastle")),
            streamed_repo("Sandcastle-Base", Some("Sandcastle")),
        ];
        assert_eq!(mixed_streams(&repos), None);
    }

    // Every repo shipped before streams existed states none. A chain of them
    // is the normal case and must never warn.
    #[test]
    fn a_chain_of_stream_less_repos_is_not_mixed() {
        let repos = vec![streamed_repo("Common", None), streamed_repo("Base", None)];
        assert_eq!(mixed_streams(&repos), None);
    }

    // A buildroot or a third-party overlay carries no stream and is neutral:
    // it must not turn a single-stream chain into a mixed one.
    #[test]
    fn a_stream_less_repo_does_not_make_a_chain_mixed() {
        let repos = vec![
            streamed_repo("Sandcastle-Base", Some("Sandcastle")),
            streamed_repo("Overlay", None),
        ];
        assert_eq!(mixed_streams(&repos), None);
    }

    #[test]
    fn two_streams_are_reported_by_name() {
        let repos = vec![
            streamed_repo("Sandcastle-Base", Some("Sandcastle")),
            streamed_repo("Khufu-Base", Some("Khufu")),
        ];
        assert_eq!(
            mixed_streams(&repos),
            Some(vec!["Khufu".to_string(), "Sandcastle".to_string()])
        );
    }
    use super::*;

    #[test]
    fn a_pin_file_parses_whole_or_not_at_all() {
        let ok = br#"{"schema":1,"name":"Base","pins":{"m4":{"version":"1.4","release":2}}}"#;
        assert_eq!(parse_pins(ok).unwrap()["m4"], ("1.4".to_string(), 2));
        for bad in [
            &br#"{"pins":[]}"#[..],
            br#"{"pins":{"m4":{"version":"1.4","release":"2"}}}"#,
            br#"{"pins":{"m4":{"version":"1.4","release":4294967297}}}"#,
            br#"{"pins":{"m4":{"version":"1.4","release":2},"sed":{"release":1}}}"#,
            b"not json",
        ] {
            assert_eq!(parse_pins(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_repo_facts_beside_the_pins_read_only_real_strings() {
        let doc = PinFile::parse(br#"{"name":"","stream":7,"consumes":["Base",3,"Core"]}"#);
        assert_eq!(doc.name, None);
        assert_eq!(doc.stream, None);
        assert_eq!(doc.pins, None);
        assert_eq!(doc.consumes, ["Base", "Core"]);
        assert!(parse_consumes(b"{}").is_empty() && parse_consumes(b"junk").is_empty());
        assert!(PinFile::parse(b"junk").consumes.is_empty());
        let full = PinFile::parse(
            br#"{"name":"Sandcastle-Base","stream":"Sandcastle","pins":{"m4":{"version":"1.4","release":2}}}"#,
        );
        assert_eq!(full.name.as_deref(), Some("Sandcastle-Base"));
        assert_eq!(full.stream.as_deref(), Some("Sandcastle"));
        assert_eq!(full.pins.unwrap()["m4"], ("1.4".to_string(), 2));
    }

    const BASE_BUILD: &str = "e765865c4cf4b16f94b8c6bc260e422ffb3db11a3ccb8d2243df2170a9ed375d";
    const COMMON_BUILD: &str = "7ddbad42603ee4ac67aada870b6f6d6f87eb7694b30397e68483ef596385697b";

    fn m(name: &str, sub: &str, ver: &str, rel: u32, sha: &str) -> Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: sub.into(),
                version: ver.into(),
                release: rel,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: sha.into(),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn repo(name: &str, ms: Vec<Manifest>, pins: &[(&str, &str, u32)]) -> ChainRepo {
        ChainRepo {
            stream: None,
            incomplete: BTreeMap::new(),
            name: name.into(),
            index: RepoIndex::from_manifests(ms),
            pins: pins
                .iter()
                .map(|(n, v, r)| ((*n).to_string(), ((*v).to_string(), *r)))
                .collect(),
            sets: pkg_set::SetsJson::default(),
            min_pkg: None,
        }
    }

    // openssh: Base published it through 10.4p1-1 and then deleted it; Common
    // pins 10.4p1-4. Base has no pin, so it has no answer.
    #[test]
    fn deleted_from_base_resolves_to_common() {
        let chain = RepoChain::new(vec![
            repo("Common", vec![m("openssh", "bin", "10.4p1", 4, COMMON_BUILD)], &[(
                "openssh", "10.4p1", 4,
            )]),
            repo("Base", vec![m("openssh", "bin", "10.4p1", 1, BASE_BUILD)], &[]),
        ]);
        let id = PackageId::new("openssh", "bin");
        assert_eq!(chain.winner("openssh").unwrap().name, "Common");
        assert_eq!(chain.pinned(&id).unwrap().payload.sha256, COMMON_BUILD);
    }

    // Both repos pin the same N-V-R; position decides, and the payload proves
    // which build was chosen.
    #[test]
    fn identical_nvr_in_both_repos_resolves_by_position() {
        let chain = RepoChain::new(vec![
            repo("Common", vec![m("expect", "bin", "5.45.4", 8, COMMON_BUILD)], &[(
                "expect", "5.45.4", 8,
            )]),
            repo("Base", vec![m("expect", "bin", "5.45.4", 8, BASE_BUILD)], &[(
                "expect", "5.45.4", 8,
            )]),
        ]);
        let id = PackageId::new("expect", "bin");
        assert_eq!(chain.pinned(&id).unwrap().payload.sha256, COMMON_BUILD);
    }

    // A stale Base pin at a HIGHER version must not win: position decides, not
    // the version. This is the case a max-over-repo union gets wrong.
    #[test]
    fn higher_version_lower_in_chain_does_not_win() {
        let chain = RepoChain::new(vec![
            repo("Common", vec![m("zlib", "lib", "1.3.1", 1, "aa".repeat(32).as_str())], &[(
                "zlib", "1.3.1", 1,
            )]),
            repo("Base", vec![m("zlib", "lib", "9.9.9", 1, "bb".repeat(32).as_str())], &[(
                "zlib", "9.9.9", 1,
            )]),
        ]);
        let id = PackageId::new("zlib", "lib");
        assert_eq!(chain.pinned(&id).unwrap().package.version, "1.3.1");
    }

    // Name-level shadowing: Base's expect subpkgs must not leak into a package
    // whose name Common owns, even the ones Common lacks.
    #[test]
    fn shadowing_is_name_level_not_subpkg_level() {
        let chain = RepoChain::new(vec![
            repo(
                "Common",
                vec![
                    m("expect", "bin", "5.45.4", 8, COMMON_BUILD),
                    m("expect", "debugsrc", "5.45.4", 8, "cc".repeat(32).as_str()),
                ],
                &[("expect", "5.45.4", 8)],
            ),
            repo(
                "Base",
                vec![
                    m("expect", "bin", "5.45.4", 8, BASE_BUILD),
                    m("expect", "dev", "5.45.4", 8, "dd".repeat(32).as_str()),
                ],
                &[("expect", "5.45.4", 8)],
            ),
        ]);
        let idx = chain.shadowed_index();
        let bin = idx.candidates(&PackageId::new("expect", "bin"));
        assert_eq!(bin.len(), 1, "one build of expect/bin, not two");
        assert_eq!(bin[0].payload.sha256, COMMON_BUILD);
        assert!(
            idx.candidates(&PackageId::new("expect", "dev")).is_empty(),
            "Base's expect/dev must be shadowed with the rest of the name"
        );
        assert_eq!(
            chain.subpkgs_of("expect"),
            [PackageId::new("expect", "bin"), PackageId::new("expect", "debugsrc")]
                .into_iter()
                .collect()
        );
    }

    // A name only the lower repo carries is still reachable -- shadowing hides
    // a name the winner owns, it does not truncate the chain.
    #[test]
    fn name_only_in_lower_repo_still_resolves() {
        let chain = RepoChain::new(vec![
            repo("Common", vec![m("openssh", "bin", "10.4p1", 4, COMMON_BUILD)], &[(
                "openssh", "10.4p1", 4,
            )]),
            repo("Base", vec![m("openssl", "lib", "3.5.7", 3, BASE_BUILD)], &[(
                "openssl", "3.5.7", 3,
            )]),
        ]);
        assert_eq!(chain.winner("openssl").unwrap().name, "Base");
        let idx = chain.shadowed_index();
        assert_eq!(idx.candidates(&PackageId::new("openssl", "lib")).len(), 1);
    }

    // Moving the manifests out of the chain builds the very index cloning
    // them does: same visible manifests, in the same order, so the same
    // provider ranking.
    #[test]
    fn into_shadowed_index_is_shadowed_index_without_the_copy() {
        let chain = || {
            RepoChain::new(vec![
                repo(
                    "Common",
                    vec![
                        m("expect", "bin", "5.45.4", 8, COMMON_BUILD),
                        m("openssh", "bin", "10.4p1", 4, "ee".repeat(32).as_str()),
                    ],
                    &[("expect", "5.45.4", 8), ("openssh", "10.4p1", 4)],
                ),
                repo(
                    "Base",
                    vec![
                        m("expect", "bin", "5.45.4", 8, BASE_BUILD),
                        m("expect", "dev", "5.45.4", 8, "dd".repeat(32).as_str()),
                        m("openssl", "lib", "3.5.7", 3, "ff".repeat(32).as_str()),
                    ],
                    &[("expect", "5.45.4", 8), ("openssl", "3.5.7", 3)],
                ),
            ])
        };
        let digests = |idx: &RepoIndex| -> Vec<(String, String)> {
            idx.manifests().map(|m| (m.package.name.clone(), m.payload.sha256.clone())).collect()
        };
        let cloned = chain().shadowed_index();
        let moved = chain().into_shadowed_index();
        assert_eq!(digests(&moved), digests(&cloned));
        assert_eq!(moved.ids().collect::<Vec<_>>(), cloned.ids().collect::<Vec<_>>());
        assert_eq!(digests(&moved).len(), 3, "Base's expect is shadowed, openssl is not");
    }

    #[test]
    fn unpinned_name_has_no_answer() {
        let chain = RepoChain::new(vec![repo("Base", vec![], &[])]);
        assert!(chain.pinned(&PackageId::new("ghost", "bin")).is_none());
        assert!(chain.winner("ghost").is_none());
    }

    // Sets union across the chain (contributors), the inverse of pin shadow.
    #[test]
    fn merged_sets_unions_contributions_across_the_chain() {
        let mut common = pkg_set::SetsJson::default();
        common.sets.insert(
            "dev".into(),
            pkg_set::SetEntry { description: Some("common desc".into()), members: vec!["cmake".into()] },
        );
        let mut base = pkg_set::SetsJson::default();
        base.sets.insert(
            "dev".into(),
            pkg_set::SetEntry { description: Some("base desc".into()), members: vec!["gcc".into()] },
        );
        let chain = RepoChain::new(vec![
            ChainRepo { name: "Common".into(), index: RepoIndex::new(), pins: Pins::new(), sets: common, stream: None, incomplete: BTreeMap::new(), min_pkg: None },
            ChainRepo { name: "Base".into(), index: RepoIndex::new(), pins: Pins::new(), sets: base, stream: None, incomplete: BTreeMap::new(), min_pkg: None },
        ]);
        let merged = chain.merged_sets();
        // Union of members, highest-precedence-first order; description from the
        // higher repo.
        assert_eq!(merged.expand("dev").unwrap(), vec!["cmake", "gcc"]);
        assert_eq!(merged.get("dev").unwrap().description.as_deref(), Some("common desc"));
    }

    #[test]
    fn pins_from_index_leaves_ambiguous_names_unpinned() {
        let idx = RepoIndex::from_manifests([
            m("a", "bin", "1.0", 1, "11".repeat(32).as_str()),
            m("b", "bin", "1.0", 1, "22".repeat(32).as_str()),
            m("b", "bin", "2.0", 1, "33".repeat(32).as_str()),
        ]);
        let pins = pins_from_index(&idx);
        assert_eq!(pins.get("a"), Some(&("1.0".to_string(), 1)));
        assert!(!pins.contains_key("b"), "two N-V-Rs -> no pin, never a max");
    }

    #[test]
    fn a_pin_files_schemas_are_its_pins_above_schema_1() {
        let bytes = br#"{"schema":1,"pins":{
            "a":{"version":"1","release":1},
            "b":{"version":"1","release":1,"schema":9},
            "c":{"version":"1","release":1,"schema":1},
            "d":{"version":"1","release":1,"schema":"9"}}}"#;
        assert_eq!(parse_pin_schemas(bytes).into_iter().collect::<Vec<_>>(), vec![("b".to_string(), 9)]);
        assert!(parse_pin_schemas(b"not json").is_empty());
        assert!(parse_pin_schemas(br#"{"schema":1}"#).is_empty());
    }

    // A local pin decides the build installed, not whether the repos publish
    // something this pkg cannot read -- and a stub recorded for a schema this
    // build reads is not one.
    #[test]
    fn a_local_pin_does_not_hide_a_newer_schema_and_old_stubs_do_not_count() {
        let mut pinsd = repo(crate::common::local_pins::CHAIN_NAME, vec![m("foo", "bin", "1", 1, BASE_BUILD)], &[("foo", "1", 1)]);
        pinsd.incomplete.clear();
        let mut common = repo("Common", vec![m("pkg", "bin", "2", 1, COMMON_BUILD)], &[("foo", "2", 1), ("pkg", "2", 1), ("old", "1", 1)]);
        common.incomplete.insert("foo".into(), Some(pkg_format::SCHEMA + 1));
        common.incomplete.insert("old".into(), Some(pkg_format::SCHEMA));
        let chain = RepoChain::new(vec![pinsd, common]);
        assert_eq!(chain.winner("foo").unwrap().name, crate::common::local_pins::CHAIN_NAME);
        assert_eq!(chain.needs_schema("foo"), Some(pkg_format::SCHEMA + 1), "the pin does not hide it");
        assert_eq!(chain.needs_schema("old"), None, "a stub this build can read is no stub");
        assert_eq!(chain.needs_newer_repos().into_iter().collect::<Vec<_>>(), vec!["Common".to_string()]);
        let id = PackageId::new("foo", "bin");
        assert_eq!(chain.pinned(&id).unwrap().package.version, "1", "the pin still decides the build");
        assert!(chain.pinned_in_repos(&id).is_none(), "Common's foo 2 is the unreadable stub");
        assert_eq!(chain.pinned_in_repos(&PackageId::new("pkg", "bin")).unwrap().package.version, "2");
    }

    // Only the repo that answers for a name speaks for its schema: a stub in a
    // repo the name is shadowed out of says nothing.
    #[test]
    fn needs_schema_follows_the_winning_repo() {
        let mut common = repo("Common", vec![m("tar", "bin", "2", 1, COMMON_BUILD)], &[("foo", "2", 1), ("tar", "2", 1)]);
        common.incomplete.insert("foo".into(), Some(3));
        common.incomplete.insert("tar".into(), None);
        let mut base = repo("Base", vec![m("tar", "bin", "1", 1, BASE_BUILD)], &[("tar", "1", 1), ("zip", "1", 1)]);
        base.incomplete.insert("tar".into(), Some(4));
        base.incomplete.insert("zip".into(), Some(2));
        let chain = RepoChain::new(vec![common, base]);

        assert_eq!(chain.needs_schema("foo"), Some(3));
        assert_eq!(chain.needs_schema("tar"), None, "Common answers for tar, and its gap is not a schema");
        assert!(chain.incomplete("tar"));
        assert_eq!(chain.needs_schema("zip"), Some(2));
        assert_eq!(chain.needs_schema("absent"), None);
        assert_eq!(
            chain.needs_newer_pkg().into_iter().collect::<Vec<_>>(),
            vec![("foo".to_string(), 3), ("zip".to_string(), 2)]
        );
    }

    #[test]
    fn the_chain_floor_is_the_highest_any_repo_states() {
        use crate::common::min_pkg::PkgVersion;
        let with = |name: &str, f: Option<PkgVersion>| ChainRepo { min_pkg: f, ..streamed_repo(name, None) };
        let chain = RepoChain::new(vec![
            with("Third-Party", None),
            with("Common", Some(PkgVersion(1, 1, 0))),
            with("Base", Some(PkgVersion(1, 0, 0))),
            with("Extra", Some(PkgVersion(1, 1, 0))),
        ]);
        let (min, repos) = chain.min_pkg().unwrap();
        assert_eq!(min, PkgVersion(1, 1, 0));
        assert_eq!(repos.into_iter().collect::<Vec<_>>(), vec!["Common".to_string(), "Extra".to_string()]);
        assert_eq!(RepoChain::new(vec![with("Base", None)]).min_pkg(), None, "no repo states one, no floor");
    }

    #[test]
    fn a_pin_file_carries_its_floor_or_why_it_was_refused() {
        assert_eq!(PinFile::parse(br#"{"pins":{}}"#).min_pkg, Ok(None));
        assert_eq!(
            PinFile::parse(br#"{"pins":{},"min_pkg":"1.1.0"}"#).min_pkg,
            Ok(Some(crate::common::min_pkg::PkgVersion(1, 1, 0)))
        );
        assert!(PinFile::parse(br#"{"pins":{},"min_pkg":"1.1.0-1"}"#).min_pkg.is_err());
    }
}
