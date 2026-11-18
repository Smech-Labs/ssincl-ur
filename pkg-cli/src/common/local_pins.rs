//! `/etc/pkg/pins.d/*.toml`: the operator's own pins, above every repo in
//! the chain. A pin says "this name resolves to this build" and is how a
//! rollback sticks and how a hold is expressed. Spec: docs/design/history.md,
//! "Local pins".

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_resolve::{RepoIndex, Selected};
use serde::{Deserialize, Serialize};

use crate::cmd::{Ctx, Error};
use crate::common::chain::{ChainRepo, RepoChain};

pub const DEFAULT_PINS_DIR: &str = "/etc/pkg/pins.d";
/// The chain repo the pins appear as, in `pkg list` and in `-v`.
pub const CHAIN_NAME: &str = "pins.d";
const ROLLBACK_PREFIX: &str = "rollback-";
pub const LOCAL_FILE: &str = "local.toml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub name: String,
    pub version: String,
    pub release: u32,
    /// Subpkg -> payload digest, for every subpkg known when the pin was
    /// taken. Decides which build of the label, as two repos can publish
    /// one N-V-R with different bytes.
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl Pin {
    pub fn label(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }

    /// Whether a selected build is the one this pin names.
    pub fn admits(&self, s: &Selected) -> bool {
        s.version == self.version
            && s.release == self.release
            && self.sha256.get(&s.id.subpkg).is_none_or(|d| *d == s.digest)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileToml {
    #[serde(default, rename = "pin")]
    pins: Vec<Pin>,
}

#[derive(Debug, Clone)]
pub struct Loaded {
    pub pin: Pin,
    pub file: PathBuf,
}

#[derive(Debug, Default)]
pub struct LocalPins {
    pub by_name: BTreeMap<String, Loaded>,
    /// Files skipped, with why: a rollback's pins whose rollback never
    /// committed.
    pub ignored: Vec<(PathBuf, String)>,
}

impl LocalPins {
    pub fn get(&self, name: &str) -> Option<&Loaded> {
        self.by_name.get(name)
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Selected builds that would move a pinned name off its pin.
    pub fn moved<'a>(&self, selected: impl IntoIterator<Item = &'a Selected>) -> Vec<String> {
        selected
            .into_iter()
            .filter_map(|s| {
                let l = self.get(&s.id.name)?;
                (!l.pin.admits(s)).then(|| {
                    format!(
                        "{}/{} {}-{} is pinned at {} by {}",
                        s.id.name,
                        s.id.subpkg,
                        s.version,
                        s.release,
                        l.pin.label(),
                        l.file.display()
                    )
                })
            })
            .collect()
    }

    pub fn refuse_moves<'a>(&self, selected: impl IntoIterator<Item = &'a Selected>) -> Result<(), Error> {
        let moved = self.moved(selected);
        if moved.is_empty() {
            return Ok(());
        }
        Err(Error::Resolve(format!(
            "refusing to move {} pinned subpackage(s) off their pin; `pkg unpin <name>` \
             first (--force does not override a pin):\n  {}",
            moved.len(),
            moved.join("\n  ")
        )))
    }
}

/// Read every pins file. `history` answers whether a `rollback-<seq>.toml`
/// is in force; it is only consulted when such a file exists.
pub fn load(
    dir: &Path,
    history: impl FnOnce() -> Option<pkg_state::History>,
) -> Result<LocalPins, Error> {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LocalPins::default()),
        Err(source) => {
            return Err(Error::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    files.sort();

    let mut out = LocalPins::default();
    let mut history = Some(history);
    let mut known: Option<Option<pkg_state::History>> = None;
    for file in files {
        if let Some(seq) = rollback_seq(&file) {
            let h = known.get_or_insert_with(|| history.take().and_then(|f| f()));
            if let Some(why) = h.as_ref().and_then(|h| stale(h, seq, &file)) {
                out.ignored.push((file, why));
                continue;
            }
            // A committed rollback always wrote pins; an empty file is a
            // write a crash cut short, not "no pins".
            if std::fs::metadata(&file).is_ok_and(|m| m.len() == 0) {
                out.ignored.push((file, format!("empty: rollback #{seq}'s pins were lost in a crash")));
                continue;
            }
        }
        for pin in read(&file)? {
            if let Some(prev) = out.by_name.get(&pin.name) {
                return Err(Error::InvalidArg(format!(
                    "{} is pinned twice, in {} and {}; one name, one pin",
                    pin.name,
                    prev.file.display(),
                    file.display()
                )));
            }
            out.by_name.insert(pin.name.clone(), Loaded { pin, file: file.clone() });
        }
    }
    Ok(out)
}

fn read(file: &Path) -> Result<Vec<Pin>, Error> {
    let text = std::fs::read_to_string(file).map_err(|source| Error::Io {
        path: file.to_path_buf(),
        source,
    })?;
    let parsed: FileToml = toml::from_str(&text)
        .map_err(|e| Error::InvalidArg(format!("{}: {e}", file.display())))?;
    let mut seen = BTreeSet::new();
    for p in &parsed.pins {
        if !seen.insert(&p.name) {
            return Err(Error::InvalidArg(format!(
                "{}: {} is pinned twice; one name, one pin",
                file.display(),
                p.name
            )));
        }
    }
    Ok(parsed.pins)
}

pub fn rollback_file(seq: u64) -> String {
    format!("{ROLLBACK_PREFIX}{seq}.toml")
}

pub fn rollback_seq(file: &Path) -> Option<u64> {
    let name = file.file_name()?.to_str()?;
    name.strip_prefix(ROLLBACK_PREFIX)?.strip_suffix(".toml")?.parse().ok()
}

/// Why a rollback's pins are not in force: their rollback never committed,
/// or a later committed rollback went back to before it. The second is read
/// from history, not from the file being gone, so a rollback interrupted
/// after its commit cannot leave the pins it undid in force. A record
/// pruned away is neither -- pruning must not unpin anything.
fn stale(h: &pkg_state::History, seq: u64, file: &Path) -> Option<String> {
    let newest = h.newest().map_or(0, |r| r.seq);
    if seq > newest {
        return Some(format!("transaction #{seq} never committed"));
    }
    if let Some(r) = h
        .records()
        .find(|r| r.seq > seq && r.kind == "rollback" && r.rollback_to.is_some_and(|to| to < seq))
    {
        return Some(format!("undone by rollback #{}", r.seq));
    }
    let name = file.file_name()?.to_str()?;
    let r = h.record(seq)?;
    (r.kind != "rollback" || r.pins_file.as_deref() != Some(name))
        .then(|| format!("transaction #{seq} is not the rollback that wrote it"))
}

/// Held over every read-modify-write of pins.d: `pkg pin` and `pkg unpin`
/// for their whole run, a rollback from before its apply until after its
/// commit, so a concurrent writer neither loses an update nor deletes a
/// rollback's pins as "never committed" while that commit is in flight.
pub struct PinsLock {
    _file: std::fs::File,
}

pub fn lock(dir: &Path) -> Result<PinsLock, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    // Not *.toml, so the loader never reads it.
    let path = dir.join(".lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)
        .map_err(io(&path))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| io(&path)(e.into()))?;
    Ok(PinsLock { _file: file })
}

/// Write `pins` to `dir/name` atomically, or remove the file when empty.
pub fn write(dir: &Path, name: &str, header: &str, pins: &[Pin]) -> Result<(), Error> {
    let path = dir.join(name);
    if pins.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(Error::Io { path, source }),
        };
    }
    let body = toml::to_string_pretty(&FileToml { pins: pins.to_vec() })
        .map_err(|e| Error::InvalidArg(format!("serialize pins: {e}")))?;
    // fsynced, file and directory: a rollback's commit follows this write,
    // and must not outlive its pins after a power loss.
    repo_layout::atomic_write(&path, format!("# {header}\n{body}").as_bytes())
        .map_err(|source| Error::Io { path, source })
}

/// The pins of one file, as written.
pub fn read_file(dir: &Path, name: &str) -> Result<Vec<Pin>, Error> {
    let path = dir.join(name);
    if !path.exists() {
        return Ok(Vec::new());
    }
    read(&path)
}

/// This machine's pins, warning about any file left out.
pub fn load_for(ctx: &Ctx) -> Result<LocalPins, Error> {
    let pins = load_quiet(ctx)?;
    for (file, why) in &pins.ignored {
        crate::common::progress::eprint_line(format_args!("warning: ignoring {}: {why}", file.display()));
    }
    Ok(pins)
}

/// [`load_for`] without the warnings, for a second read in one command.
pub fn load_quiet(ctx: &Ctx) -> Result<LocalPins, Error> {
    load(&ctx.pins_dir, || {
        pkg_state::open_readonly(&ctx.state_root)
            .and_then(|s| s.history())
            .ok()
    })
}

/// An installed name a pin holds away from what the chain names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Held {
    pub name: String,
    pub pinned: String,
    /// The label the chain below the pins names, and the repo naming it;
    /// `None` when no repo pins the name any more.
    pub chain: Option<String>,
    pub repo: Option<String>,
    pub file: PathBuf,
}

/// The label and repo the chain below the pins names for a name.
pub fn below_full(chain: &RepoChain) -> impl Fn(&str) -> Option<(String, String)> + '_ {
    |name| {
        chain
            .repos
            .iter()
            .filter(|r| r.name != CHAIN_NAME)
            .find_map(|r| r.pins.get(name).map(|(v, rel)| (format!("{v}-{rel}"), r.name.clone())))
    }
}

/// [`below_full`] over the pin maps alone, which never carry local pins.
pub fn below_pins(
    chain: &crate::common::pins::PinChain,
) -> impl Fn(&str) -> Option<(String, String)> + '_ {
    |name| chain.pinned(name).map(|(repo, (v, r))| (format!("{v}-{r}"), repo.to_string()))
}

/// Every pinned name whose pin differs from the chain's answer, among
/// `names` when given.
pub fn held(
    pins: &LocalPins,
    names: Option<BTreeSet<&str>>,
    below: impl Fn(&str) -> Option<(String, String)>,
) -> Vec<Held> {
    pins.by_name
        .iter()
        .filter(|(name, _)| names.as_ref().is_none_or(|n| n.contains(name.as_str())))
        .filter_map(|(name, l)| {
            let below = below(name);
            let pinned = l.pin.label();
            if below.as_ref().is_some_and(|(label, _)| *label == pinned) {
                return None;
            }
            let (chain, repo) = below.map_or((None, None), |(l, r)| (Some(l), Some(r)));
            Some(Held { name: name.clone(), pinned, chain, repo, file: l.file.clone() })
        })
        .collect()
}

pub fn describe(h: &Held) -> String {
    let chain = match (&h.chain, &h.repo) {
        (Some(l), Some(r)) => format!("{r} has {l}"),
        _ => "no repo pins it any more".into(),
    };
    format!("{} held by pin at {} ({chain}) -- {}", h.name, h.pinned, h.file.display())
}

/// One [`describe`] line per held name, for stderr; nothing under `--json`.
pub fn report_held(held: &[Held], json: bool) -> String {
    if json {
        return String::new();
    }
    held.iter().map(|h| describe(h) + "\n").collect()
}

/// Put the pins at the top of `chain` as one more repo, whose index holds
/// each pinned build and whose pin map names its label. A pin whose build no
/// configured repo serves keeps its pin entry and no manifests, so the name
/// is held rather than resolved somewhere else.
pub fn on_top(ctx: &Ctx, chain: RepoChain, facet: crate::common::repo::Facet) -> Result<RepoChain, Error> {
    let pins = load_for(ctx)?;
    if pins.is_empty() {
        return Ok(chain);
    }
    let served = |l: &Loaded, idx: &RepoIndex| builds_at(&l.pin, idx.manifests());
    let mut found: BTreeMap<&str, Vec<Manifest>> = BTreeMap::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for (name, l) in &pins.by_name {
        match chain.repos.iter().find_map(|r| served(l, &r.index)) {
            Some(ms) => {
                found.insert(name, ms);
            }
            None => {
                missing.insert(name.clone());
            }
        }
    }
    if !missing.is_empty() {
        let history = crate::common::history_builds(ctx, facet, &missing)?;
        for name in &missing {
            match served(&pins.by_name[name], &history) {
                Some(ms) => {
                    found.insert(name, ms);
                }
                None => {
                    crate::common::progress::eprint_line(format_args!(
                        "warning: {name} is pinned at {} by {}, and no configured repo serves \
                         that build; holding {name}",
                        pins.by_name[name].pin.label(),
                        pins.by_name[name].file.display()
                    ));
                }
            }
        }
    }
    let mut index = RepoIndex::new();
    for m in found.into_values().flatten() {
        index.insert(m);
    }
    let top = ChainRepo {
        name: CHAIN_NAME.into(),
        index,
        pins: pins
            .by_name
            .iter()
            .map(|(n, l)| (n.clone(), (l.pin.version.clone(), l.pin.release)))
            .collect(),
        sets: Default::default(),
        stream: None,
        incomplete: Default::default(),
        min_pkg: None,
    };
    let mut repos = vec![top];
    repos.extend(chain.repos);
    Ok(RepoChain::new(repos))
}

/// The pinned build among `manifests`: every subpkg at the pinned label,
/// each recorded one at its recorded digest. `None` unless every recorded
/// subpkg is there.
fn builds_at<'a>(pin: &Pin, manifests: impl Iterator<Item = &'a Manifest>) -> Option<Vec<Manifest>> {
    let mut by_subpkg: BTreeMap<&str, &Manifest> = BTreeMap::new();
    for m in manifests.filter(|m| {
        m.package.name == pin.name && m.package.version == pin.version && m.package.release == pin.release
    }) {
        let wanted = pin.sha256.get(&m.package.subpkg);
        if wanted.is_some_and(|d| *d != m.payload.sha256) {
            continue;
        }
        by_subpkg.entry(m.package.subpkg.as_str()).or_insert(m);
    }
    pin.sha256
        .keys()
        .all(|s| by_subpkg.contains_key(s.as_str()))
        .then(|| by_subpkg.into_values().cloned().collect())
        .filter(|v: &Vec<Manifest>| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(name: &str, version: &str) -> Pin {
        Pin {
            name: name.into(),
            version: version.into(),
            release: 1,
            sha256: BTreeMap::from([("bin".into(), "a".repeat(64))]),
            origin: Some("pkg pin".into()),
        }
    }

    #[test]
    fn files_round_trip_and_load_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "b.toml", "test", &[pin("b", "1")]).unwrap();
        write(tmp.path(), LOCAL_FILE, "test", &[pin("a", "2"), pin("c", "3")]).unwrap();
        let text = std::fs::read_to_string(tmp.path().join("b.toml")).unwrap();
        assert!(text.starts_with("# test\n[[pin]]\n"), "{text}");
        let pins = load(tmp.path(), || None).unwrap();
        let names: Vec<_> = pins.by_name.keys().cloned().collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(pins.get("a").unwrap().file, tmp.path().join(LOCAL_FILE));
        assert_eq!(read_file(tmp.path(), "b.toml").unwrap(), [pin("b", "1")]);

        write(tmp.path(), "b.toml", "test", &[]).unwrap();
        assert!(!tmp.path().join("b.toml").exists(), "an emptied file goes");
        assert!(load(&tmp.path().join("absent"), || None).unwrap().is_empty());
    }

    #[test]
    fn one_name_one_pin_across_files() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "a.toml", "t", &[pin("x", "1")]).unwrap();
        write(tmp.path(), "b.toml", "t", &[pin("x", "2")]).unwrap();
        let e = load(tmp.path(), || None).unwrap_err().to_string();
        assert!(e.contains("x is pinned twice") && e.contains("a.toml") && e.contains("b.toml"), "{e}");

        std::fs::write(tmp.path().join("b.toml"), "[[pin]]\nname = \"x\"\nversion = \"1\"\nrelease = 1\nbogus = 1\n")
            .unwrap();
        assert!(load(tmp.path(), || None).is_err(), "unknown keys are refused");
    }

    #[test]
    fn a_pin_admits_its_label_at_its_recorded_digests() {
        let p = pin("x", "1");
        let sel = |sub: &str, v: &str, d: char| {
            Selected::new(pkg_resolve::PackageId::new("x", sub), v, 1, d.to_string().repeat(64))
        };
        assert!(p.admits(&sel("bin", "1", 'a')));
        assert!(!p.admits(&sel("bin", "1", 'b')), "same label, other bytes");
        assert!(!p.admits(&sel("bin", "2", 'a')));
        assert!(p.admits(&sel("doc", "1", 'z')), "an unrecorded subpkg at the label");
        let pins = LocalPins {
            by_name: BTreeMap::from([("x".into(), Loaded { pin: p, file: "/p/local.toml".into() })]),
            ignored: vec![],
        };
        let moved = pins.moved([&sel("bin", "2", 'a'), &sel("bin", "1", 'a')]);
        assert_eq!(moved, ["x/bin 2-1 is pinned at 1-1 by /p/local.toml"]);
        assert!(pins.refuse_moves([&sel("bin", "1", 'a')]).is_ok());
    }

    #[test]
    fn rollback_file_names_parse() {
        assert_eq!(rollback_file(50), "rollback-50.toml");
        assert_eq!(rollback_seq(Path::new("/x/rollback-50.toml")), Some(50));
        assert_eq!(rollback_seq(Path::new("/x/local.toml")), None);
        assert_eq!(rollback_seq(Path::new("/x/rollback-x.toml")), None);
    }

    fn manifest(name: &str, sub: &str, v: &str, d: char) -> Manifest {
        pkg_format::Manifest {
            meta: Default::default(),
            package: pkg_format::PackageHeader {
                name: name.into(),
                subpkg: sub.into(),
                version: v.into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: pkg_format::PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: d.to_string().repeat(64),
                size: 0,
            },
            deps: Default::default(),
            multi_installable: pkg_format::MultiInstallable { enabled: false },
            drops: Default::default(),
            license: pkg_format::License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: pkg_format::Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    #[test]
    fn builds_at_needs_every_recorded_subpkg_at_its_digest() {
        let m = |sub: &str, v: &str, d: char| manifest("x", sub, v, d);
        let mut p = pin("x", "1");
        p.sha256.insert("lib".into(), "b".repeat(64));
        let all = [m("bin", "1", 'a'), m("lib", "1", 'b'), m("doc", "1", 'c'), m("bin", "2", 'a')];
        let got = builds_at(&p, all.iter()).unwrap();
        let subs: Vec<_> = got.iter().map(|m| m.package.subpkg.as_str()).collect();
        assert_eq!(subs, ["bin", "doc", "lib"]);
        let wrong = [m("bin", "1", 'a'), m("lib", "1", 'z')];
        assert!(builds_at(&p, wrong.iter()).is_none(), "lib at other bytes is not the pin");

        let others = [manifest("y", "bin", "1", 'a'), m("doc", "2", 'c'), m("bin", "1", 'a'), m("lib", "1", 'b')];
        let got = builds_at(&p, others.iter()).unwrap();
        let ids: Vec<_> = got.iter().map(|m| (m.package.name.as_str(), m.package.subpkg.as_str(), m.package.version.as_str())).collect();
        assert_eq!(ids, [("x", "bin", "1"), ("x", "lib", "1")]);
    }

    #[test]
    fn a_pins_dir_that_is_not_a_dir_is_an_error_not_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("pins.d");
        std::fs::write(&file, b"").unwrap();
        assert!(matches!(load(&file, || None), Err(Error::Io { .. })));
    }

    #[test]
    fn emptying_an_absent_file_is_a_no_op_and_a_dir_in_its_place_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "absent.toml", "t", &[]).unwrap();
        std::fs::create_dir(tmp.path().join("d.toml")).unwrap();
        assert!(matches!(write(tmp.path(), "d.toml", "t", &[]), Err(Error::Io { .. })));
        assert!(tmp.path().join("d.toml").is_dir());
    }

    #[test]
    fn held_names_are_described_with_where_the_chain_stands() {
        let h = Held {
            name: "up".into(),
            pinned: "1.0-1".into(),
            chain: Some("2.0-1".into()),
            repo: Some("Base".into()),
            file: "/etc/pkg/pins.d/local.toml".into(),
        };
        assert_eq!(describe(&h), "up held by pin at 1.0-1 (Base has 2.0-1) -- /etc/pkg/pins.d/local.toml");
        let gone = Held { chain: None, repo: None, ..h.clone() };
        assert_eq!(
            describe(&gone),
            "up held by pin at 1.0-1 (no repo pins it any more) -- /etc/pkg/pins.d/local.toml"
        );
        assert_eq!(report_held(&[h.clone(), gone.clone()], false), format!("{}\n{}\n", describe(&h), describe(&gone)));
        assert_eq!(report_held(&[h], true), "");
        assert_eq!(report_held(&[], false), "");
    }
}
