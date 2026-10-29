//! The inventory an air-gapped system hands to a connected one.
//!
//! `pkg offline export-pins` writes it, `pkg offline bundle-create` reads it,
//! and it is the entire protocol between the two: no session, no handshake,
//! one file on removable media. See
//! [`docs/design/offline-update.md`](../../../../docs/design/offline-update.md).
//!
//! One entry per installed `(name, subpkg)`, straight off pkg-state and sorted,
//! so re-exporting an unchanged system produces identical bytes.
//!
//! The payload digest is carried per entry and is load-bearing, not
//! documentation. Convergence here is identity against the pinned artifact's
//! bytes, never a version comparison, so a rebuild at an unchanged N-V-R and a
//! same-N-V-R build from a different repo are both real work. A delta computed
//! from N-V-Rs alone would skip them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cmd::Error;

/// Bumped whenever a reader could misread an older file rather than merely
/// miss a field. A mismatch is refused by name -- the two ends of an air gap
/// upgrade on different schedules, so "which `pkg` wrote this" is exactly the
/// question the operator needs answered.
pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinsFile {
    pub schema: u32,
    /// Stamped for the operator's benefit: it names the file and nothing else.
    /// Never compared, never trusted, never a reason to refuse a bundle.
    pub hostname: String,
    /// Informational. Nothing in this flow gates on a clock -- an air-gapped
    /// machine's clock is the thing not to trust. See [`composed_epoch`] and
    /// [`exported_epoch`] for where the value comes from.
    pub generated: String,
    pub arch: String,
    /// The chain the exporting system follows, highest precedence first.
    /// Advisory: the connected side warns on a mismatch and proceeds.
    #[serde(default)]
    pub repos: Vec<String>,
    /// The distinct keys that signed what this system runs -- in practice one
    /// per repo in the chain.
    ///
    /// Advisory here, and deliberately so. This file crosses the same
    /// untrusted media as the bundle, so anything in it that *conferred* trust
    /// would be attacker-controlled: rewrite the list, re-sign the bundle to
    /// match, and the check passes. The receiving side re-derives the same set
    /// from its own installed state instead, which costs nothing and cannot be
    /// tampered with in transit.
    ///
    /// What the copy is for is the connected side: it can say "this bundle is
    /// signed by a key that system does not know" before an operator carries
    /// it across, which is the one place the answer is still actionable.
    #[serde(default)]
    pub trust_keys: Vec<String>,
    #[serde(default)]
    pub installed: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub sha256: String,
}

impl From<&pkg_state::Entry> for Entry {
    fn from(e: &pkg_state::Entry) -> Self {
        Entry {
            name: e.name.clone(),
            subpkg: e.subpkg.clone(),
            version: e.version.clone(),
            release: e.release,
            sha256: e.sha256.clone(),
        }
    }
}

impl PinsFile {
    /// Build from installed manifests, sorted by `(name, subpkg)` so the output
    /// is a function of the state rather than of the iteration order.
    ///
    /// `arch` folds to the distinct set the state actually holds. A system is
    /// normally one arch plus `noarch`, but the field is advisory and reporting
    /// what is there beats picking a winner.
    pub fn from_installed<'a, I>(
        hostname: String,
        repos: Vec<String>,
        generated: i64,
        installed: I,
    ) -> Self
    where
        I: IntoIterator<Item = &'a pkg_format::Manifest>,
    {
        let mut arches: BTreeSet<&str> = BTreeSet::new();
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        let mut entries: Vec<Entry> = Vec::new();
        for m in installed {
            arches.insert(m.package.arch.as_str());
            keys.insert(m.signature.public_key.as_str());
            entries.push(Entry {
                name: m.package.name.clone(),
                subpkg: m.package.subpkg.clone(),
                version: m.package.version.clone(),
                release: m.package.release,
                sha256: m.payload.sha256.clone(),
            });
        }
        entries.sort_by(|a, b| (&a.name, &a.subpkg).cmp(&(&b.name, &b.subpkg)));
        entries.dedup();
        Self {
            schema: SCHEMA,
            hostname,
            generated: sbom_core::rfc3339(generated),
            arch: arches.into_iter().collect::<Vec<_>>().join(","),
            repos,
            trust_keys: keys.into_iter().map(str::to_string).collect(),
            installed: entries,
        }
    }

    /// Each key that signed what a system runs, with the package names it
    /// signed: what the key is trusted for on a bundle. A manifest whose
    /// signature does not verify under its own key -- one a path repo or
    /// `--no-verify` let in -- vouches for nothing.
    pub fn owners_of<'a, I>(installed: I) -> BTreeMap<String, BTreeSet<String>>
    where
        I: IntoIterator<Item = &'a pkg_format::Manifest>,
    {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for m in installed.into_iter().filter(|m| self_signed(m)) {
            out.entry(m.signature.public_key.clone())
                .or_default()
                .insert(m.package.name.clone());
        }
        out
    }

    /// The keys that signed what a system runs, as the receiving side derives
    /// them from its own state. One per repo in practice.
    pub fn keys_of<'a, I>(installed: I) -> BTreeSet<String>
    where
        I: IntoIterator<Item = &'a pkg_format::Manifest>,
    {
        installed
            .into_iter()
            .filter(|m| self_signed(m))
            .map(|m| m.signature.public_key.clone())
            .collect()
    }

    pub fn to_toml(&self) -> Result<String, Error> {
        toml::to_string_pretty(self)
            .map_err(|e| Error::Offline(format!("serialize pins file: {e}")))
    }

    /// Write the file at `path`, a bare name meaning the current directory.
    /// Replaced by rename, never written through: root may run this in a
    /// directory where someone else planted a link at the default name.
    pub fn write_to(&self, path: &Path) -> Result<(), Error> {
        let target = if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
            path.to_path_buf()
        } else {
            Path::new(".").join(path)
        };
        repo_layout::atomic_write(&target, self.to_toml()?.as_bytes())
            .map_err(|source| Error::Io { path: path.to_path_buf(), source })
    }

    pub fn read(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text).map_err(|e| match e {
            Error::Offline(msg) => Error::Offline(format!("{}: {msg}", path.display())),
            other => other,
        })
    }

    /// Parse and validate. Everything refused here is something that would
    /// otherwise drive a silently wrong delta rather than a loud failure.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let f: PinsFile =
            toml::from_str(text).map_err(|e| Error::Offline(format!("parse pins file: {e}")))?;
        if f.schema != SCHEMA {
            return Err(Error::Offline(format!(
                "pins file schema {} but this pkg understands {SCHEMA}; \
                 re-export with a matching pkg on the air-gapped system",
                f.schema
            )));
        }
        // An empty inventory would resolve to an empty delta and report "already
        // current", which is the wrong answer to "you exported the wrong state
        // root". Refuse instead of producing a bundle that says nothing.
        if f.installed.is_empty() {
            return Err(Error::Offline(
                "pins file lists no installed packages; it was exported against \
                 an empty state root"
                    .into(),
            ));
        }
        for e in &f.installed {
            if e.name.is_empty() || e.subpkg.is_empty() || e.version.is_empty() {
                return Err(Error::Offline(format!(
                    "incomplete entry for {}/{}: name, subpkg and version are all required",
                    e.name, e.subpkg
                )));
            }
            // A malformed digest never matches anything the connected side
            // resolves, so the entry would look like a package that changed and
            // be bundled again on every round trip -- a silent, permanent delta.
            if !is_sha256_hex(&e.sha256) {
                return Err(Error::Offline(format!(
                    "{}/{} has payload digest {:?}, not 64 lowercase hex characters",
                    e.name, e.subpkg, e.sha256
                )));
            }
        }
        if let Some(e) = conflicting_build(&f.installed) {
            return Err(Error::Offline(format!(
                "{}/{} {}-{} is listed twice with different digests",
                e.name, e.subpkg, e.version, e.release
            )));
        }
        Ok(f)
    }

    /// `(name, subpkg) -> entry`, for the delta comparison.
    pub fn by_id(&self) -> BTreeMap<(&str, &str), &Entry> {
        self.installed
            .iter()
            .map(|e| ((e.name.as_str(), e.subpkg.as_str()), e))
            .collect()
    }

    /// The distinct package names, which is what the connected side converges:
    /// a pin names a name, and every subpkg rides that one pointer.
    pub fn names(&self) -> BTreeSet<&str> {
        self.installed.iter().map(|e| e.name.as_str()).collect()
    }
}

/// An entry naming the same build as an earlier one under another digest.
/// One id at two N-V-Rs is a multi-installable package and is fine; one
/// N-V-R at two digests cannot describe any installed state.
pub fn conflicting_build(entries: &[Entry]) -> Option<&Entry> {
    let mut seen: BTreeMap<(&str, &str, &str, u32), &str> = BTreeMap::new();
    entries.iter().find(|e| {
        let key = (e.name.as_str(), e.subpkg.as_str(), e.version.as_str(), e.release);
        *seen.entry(key).or_insert(e.sha256.as_str()) != e.sha256
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The running system's hostname, sanitized for use in a file name.
///
/// `/proc/sys/kernel/hostname` is the running name; `/etc/hostname` is the
/// configured one and covers a system where procfs is not mounted (a chroot,
/// a composed tree).
pub fn hostname() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let name = sanitize(text.trim());
            if !name.is_empty() {
                return name;
            }
        }
    }
    "unknown".to_string()
}

/// Reduce a hostname to what is safe as a file-name component.
///
/// The stamp is convenience, but it reaches a path: a hostname carrying `/` or
/// `..` would escape the output directory, and one starting with `-` would be
/// read as a flag by whatever the operator pipes it into. Neither is a
/// plausible hostname, so mapping them out costs nothing and closes both.
pub fn sanitize(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    mapped.trim_matches(|c| c == '.' || c == '-').to_string()
}

/// `generated` for a composed pins file: a published build artifact, so it
/// has to reproduce. No manifest carries a build time, so there is nothing in
/// the input to derive one from, and an unset `SOURCE_DATE_EPOCH` means the
/// epoch, as it does for the SBOM sidecars beside it.
pub fn composed_epoch() -> i64 {
    sbom_core::source_date_epoch().unwrap_or(0)
}

/// `generated` for `pkg offline export-pins`: when the operator took the
/// inventory, unless `SOURCE_DATE_EPOCH` pins it. A clock that refuses to
/// read is not a reason to fail an export.
pub fn exported_epoch() -> i64 {
    sbom_core::source_date_epoch().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    })
}

/// Whether `m`'s signature verifies under the key it names. Says nothing
/// about whether that key is trusted; only that the manifest is what its
/// signer signed.
fn self_signed(m: &pkg_format::Manifest) -> bool {
    let (Ok(key), Ok(sig)) = (
        pkg_sign::decode_pubkey(&m.signature.public_key),
        pkg_sign::Signature::from_hex(&m.signature.value),
    ) else {
        return false;
    };
    pkg_sign::verify(&key, m, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, subpkg: &str, version: &str, release: u32, digest: u8) -> Entry {
        Entry {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release,
            sha256: format!("{digest:02x}").repeat(32),
        }
    }

    fn sample() -> PinsFile {
        PinsFile {
            schema: SCHEMA,
            hostname: "airgap-1".into(),
            generated: "2026-08-09T14:03:11Z".into(),
            arch: "x86_64".into(),
            repos: vec!["Common".into(), "Base".into()],
            trust_keys: vec!["9c".repeat(32)],
            installed: vec![
                entry("coreutils", "bin", "9.11", 3, 0xaa),
                entry("coreutils", "lib", "9.11", 3, 0xbb),
            ],
        }
    }

    #[test]
    fn round_trips_through_toml() {
        let f = sample();
        let back = PinsFile::parse(&f.to_toml().unwrap()).unwrap();
        assert_eq!(back.hostname, "airgap-1");
        assert_eq!(back.repos, vec!["Common".to_string(), "Base".to_string()]);
        assert_eq!(back.installed, f.installed);
    }

    /// Two exports of an unchanged system must produce identical bytes, or an
    /// operator diffing them to decide whether to bother cannot.
    #[test]
    fn entry_order_is_a_function_of_the_state_not_the_iteration() {
        let mut a = sample();
        let mut b = sample();
        b.installed.reverse();
        a.installed.sort_by(|x, y| (&x.name, &x.subpkg).cmp(&(&y.name, &y.subpkg)));
        b.installed.sort_by(|x, y| (&x.name, &x.subpkg).cmp(&(&y.name, &y.subpkg)));
        assert_eq!(a.to_toml().unwrap(), b.to_toml().unwrap());
    }

    #[test]
    fn one_build_at_two_digests_is_refused() {
        let mut f = sample();
        f.installed.push(entry("coreutils", "bin", "9.11", 3, 0xcc));
        let msg = format!("{}", PinsFile::parse(&f.to_toml().unwrap()).unwrap_err());
        assert!(msg.contains("coreutils/bin 9.11-3 is listed twice"), "{msg}");
    }

    #[test]
    fn one_id_at_two_builds_is_a_multi_installable_package() {
        let mut f = sample();
        f.installed.push(entry("coreutils", "bin", "9.12", 1, 0xcc));
        assert_eq!(PinsFile::parse(&f.to_toml().unwrap()).unwrap().installed.len(), 3);
    }

    #[test]
    fn a_future_schema_is_refused_by_number() {
        let mut f = sample();
        f.schema = SCHEMA + 1;
        let msg = format!("{}", PinsFile::parse(&f.to_toml().unwrap()).unwrap_err());
        assert!(msg.contains(&format!("{}", SCHEMA + 1)), "{msg}");
        assert!(msg.contains("re-export"), "{msg}");
    }

    #[test]
    fn an_empty_inventory_is_refused_rather_than_read_as_up_to_date() {
        let mut f = sample();
        f.installed.clear();
        let msg = format!("{}", PinsFile::parse(&f.to_toml().unwrap()).unwrap_err());
        assert!(msg.contains("no installed packages"), "{msg}");
    }

    #[test]
    fn a_malformed_digest_is_refused_and_named() {
        let mut f = sample();
        f.installed[1].sha256 = "AA".repeat(32);
        let msg = format!("{}", PinsFile::parse(&f.to_toml().unwrap()).unwrap_err());
        assert!(msg.contains("coreutils/lib"), "{msg}");
        assert!(msg.contains("lowercase hex"), "{msg}");
    }

    #[test]
    fn a_truncated_entry_is_refused_not_defaulted() {
        let text = "\
schema = 1
hostname = \"h\"
generated = \"x\"
arch = \"x86_64\"

[[installed]]
name = \"coreutils\"
subpkg = \"bin\"
version = \"9.11\"
release = 3
";
        let msg = format!("{}", PinsFile::parse(text).unwrap_err());
        assert!(msg.contains("parse pins file"), "{msg}");
        assert!(msg.contains("sha256"), "{msg}");
    }

    #[test]
    fn by_id_and_names_key_on_what_the_delta_compares() {
        let f = sample();
        let by_id = f.by_id();
        assert_eq!(by_id.len(), 2);
        assert_eq!(by_id[&("coreutils", "lib")].release, 3);
        assert_eq!(f.names(), ["coreutils"].into_iter().collect());
    }

    #[test]
    fn sanitize_keeps_a_hostname_and_defuses_a_path() {
        assert_eq!(sanitize("airgap-1.example.org"), "airgap-1.example.org");
        assert_eq!(sanitize("../../etc/shadow"), "etc-shadow");
        assert_eq!(sanitize("-rf"), "rf");
        assert_eq!(sanitize("a/b"), "a-b");
        assert_eq!(sanitize(""), "");
        assert_eq!(sanitize("..").len(), 0, "a name of only dots leaves nothing");
        assert_eq!(sanitize("build_host-2"), "build_host-2");
    }

    #[test]
    fn hostname_is_the_running_name_sanitized() {
        let running = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let want = sanitize(running.trim());
        assert!(!want.is_empty());
        assert_eq!(hostname(), want);
    }

    #[test]
    fn an_entry_missing_any_one_of_name_subpkg_version_is_refused() {
        for blank in 0..3 {
            let mut f = sample();
            let e = &mut f.installed[0];
            [&mut e.name, &mut e.subpkg, &mut e.version][blank].clear();
            let msg = format!("{}", PinsFile::parse(&f.to_toml().unwrap()).unwrap_err());
            assert!(msg.contains("incomplete entry"), "{blank}: {msg}");
        }
    }

    fn manifest(name: &str, subpkg: &str, arch: &str) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "9.11".into(),
                release: 3,
                arch: arch.into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "cc".repeat(32),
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

    #[test]
    fn from_installed_sorts_dedups_and_folds_arches() {
        let lib = manifest("coreutils", "lib", "x86_64");
        let bin = manifest("coreutils", "bin", "x86_64");
        let doc = manifest("coreutils", "doc", "noarch");
        let f =
            PinsFile::from_installed("h".into(), vec!["Base".into()], 0, [&lib, &bin, &doc, &lib]);
        let ids: Vec<(&str, &str)> = f
            .installed
            .iter()
            .map(|e| (e.name.as_str(), e.subpkg.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec![("coreutils", "bin"), ("coreutils", "doc"), ("coreutils", "lib")]
        );
        assert_eq!(f.arch, "noarch,x86_64");
        assert_eq!(f.schema, SCHEMA);
        assert_eq!(f.generated, "1970-01-01T00:00:00Z");
        // and it survives its own serializer
        PinsFile::parse(&f.to_toml().unwrap()).unwrap();
    }

    /// The same state handed over twice is the same bytes: the stamp is the
    /// caller's epoch, never a clock read here.
    #[test]
    fn from_installed_is_a_function_of_its_input() {
        let bin = manifest("coreutils", "bin", "x86_64");
        let build = || {
            PinsFile::from_installed("h".into(), vec!["Base".into()], 1_790_000_000, [&bin])
                .to_toml()
                .unwrap()
        };
        let a = build();
        assert_eq!(a, build());
        assert!(a.contains("generated = \"2026-09-21T14:13:20Z\""), "{a}");
    }
}
