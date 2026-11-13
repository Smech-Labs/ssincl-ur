//! The keys a repo's own root chain has enrolled to sign packages: what a
//! composition repo that names none trusts, and what every manifest an online
//! install lays down must be signed by. See docs/design/trust.md.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::cmd::Error;
use crate::common::repos::RepoConfig;
use crate::common::trust_state;

/// Same bound a client refresh walks under.
const MAX_ROOTS: u64 = 1024;

/// Every targets-role key of every root from `1.root.json` (a url repo's from
/// its pinned anchor) to the newest, hex, sorted. A retired clerk's key is
/// kept: the packages it signed are still published until rebuilt.
pub fn targets_keys(cfg: &RepoConfig) -> Result<Vec<String>, Error> {
    let roots = match (&cfg.url, &cfg.path) {
        (Some(url), _) => {
            let anchor = cfg.tuf_root.as_deref().ok_or_else(|| {
                Error::Repo(format!("{}: a url repo needs tuf_root to walk its chain", cfg.name))
            })?;
            return url_targets_keys(&cfg.name, url, anchor);
        }
        (None, Some(dir)) => local_chain(&cfg.name, &dir.join("metadata"))?,
        (None, None) => return Ok(Vec::new()),
    };
    keys_of(&cfg.name, &roots)
}

/// [`targets_keys`] for a url repo pinned at `anchor`: from the roots saved
/// beside it ([`saved_roots_dir`]) when they lead into it, else from the
/// anchor. Never from roots before it that only the mirror serves: no
/// signature covers a root's signature list, so nothing pinned vouches for
/// them.
pub fn url_targets_keys(name: &str, url: &str, anchor: &Path) -> Result<Vec<String>, Error> {
    let start = std::fs::read(anchor).map_err(|source| Error::Io {
        path: anchor.to_path_buf(),
        source,
    })?;
    let version = pkg_tuf::verify_root(&start, None)
        .map_err(|e| Error::Repo(format!("{name}: anchor {} does not verify: {e}", anchor.display())))?
        .version;
    let roots = pkg_fetch_blob::walk_root_chain(url, start)
        .map_err(|e| Error::Repo(format!("{name}: walk root chain from {url}: {e}")))?;
    let mut saved = saved_roots(anchor, version);
    if !saved.is_empty() {
        saved.extend(roots.iter().cloned());
        match keys_of(name, &saved) {
            Ok(keys) => return Ok(keys),
            Err(e) => {
                crate::common::progress::eprint_line(format_args!(
                    "warning: {name}: the roots in {} do not lead into the anchor ({e}); \
                     trusting keys from the anchor on only",
                    saved_roots_dir(anchor).display()
                ));
            }
        }
    }
    keys_of(name, &roots)
}

/// [`url_targets_keys`] without the network: the saved roots leading into
/// the anchor, the anchor, and the roots a refresh walked past it and kept
/// ([`trust_state::roots_after`]). A rotation no refresh has seen yet is
/// missing, so its new clerk's key is -- an unknown, never a wrong answer.
pub fn pinned_targets_keys(name: &str, url: &str, anchor: &Path) -> Result<Vec<String>, Error> {
    let start = std::fs::read(anchor).map_err(|source| Error::Io {
        path: anchor.to_path_buf(),
        source,
    })?;
    let pinned = pkg_tuf::verify_root(&start, None)
        .map_err(|e| Error::Repo(format!("{name}: anchor {} does not verify: {e}", anchor.display())))?;
    let newer = kept_roots(url, &trust_state::Anchor::new(anchor, &start), &pinned);
    let mut chain = saved_roots(anchor, pinned.version);
    chain.push(start.clone());
    chain.extend(newer.iter().cloned());
    keys_of(name, &chain)
        .or_else(|_| keys_of(name, &[&[start.clone()][..], &newer].concat()))
        .or_else(|_| keys_of(name, &[start]))
}

/// The kept roots past `pinned` that verify hop by hop from it, up to the
/// first that does not. A root at the version the floor records must also
/// carry the digest recorded there, so a fork signed by a retired root key
/// is cut off where the client itself would refuse it.
fn kept_roots(url: &str, anchor: &trust_state::Anchor, pinned: &pkg_tuf::Root) -> Vec<Vec<u8>> {
    let floor = trust_state::root_digest(url, anchor);
    let mut prev = pinned.clone();
    let mut out = Vec::new();
    for bytes in trust_state::roots_after(url, anchor, pinned.version) {
        let Ok(root) = pkg_tuf::verify_root(&bytes, Some(&prev)) else { break };
        if let Some((v, want)) = &floor {
            let digest = pkg_fetch_blob::tuf_client::root_digest(&bytes).ok();
            if root.version == *v && digest.as_ref() != Some(want) {
                break;
            }
        }
        out.push(bytes);
        prev = root;
    }
    out
}

/// Where `pkg repo add` keeps the roots older than `anchor` that it
/// authenticated: `<stem>.roots/` beside `<stem>.root.json`.
pub fn saved_roots_dir(anchor: &Path) -> PathBuf {
    let name = anchor.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let stem = name.strip_suffix(".root.json").unwrap_or(&name);
    anchor.with_file_name(format!("{stem}.roots"))
}

/// The saved roots leading into the anchor at `version`, oldest first: from
/// `version - 1` down to the first one missing.
pub(crate) fn saved_roots(anchor: &Path, version: u64) -> Vec<Vec<u8>> {
    let dir = saved_roots_dir(anchor);
    let mut out: Vec<Vec<u8>> = (1..version)
        .rev()
        .map_while(|v| std::fs::read(dir.join(format!("{v}.root.json"))).ok())
        .collect();
    out.reverse();
    out
}

fn local_chain(name: &str, metadata: &Path) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    for v in 1..=MAX_ROOTS {
        let path = metadata.join(format!("{v}.root.json"));
        match std::fs::read(&path) {
            Ok(b) => out.push(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && v > 1 => return Ok(out),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Repo(format!(
                    "{name}: {} not found, so there is no chain to take keys from; \
                     name the repo's key with trust_key or trust_key_file",
                    path.display()
                )));
            }
            Err(source) => return Err(Error::Io { path, source }),
        }
    }
    Err(Error::Repo(format!(
        "{name}: root chain in {} exceeds {MAX_ROOTS} versions",
        metadata.display()
    )))
}

fn keys_of(name: &str, roots: &[Vec<u8>]) -> Result<Vec<String>, Error> {
    let mut prev: Option<pkg_tuf::Root> = None;
    let mut keys = BTreeSet::new();
    for bytes in roots {
        // verify_root also refuses anything but prev.version + 1.
        let root = pkg_tuf::verify_root(bytes, prev.as_ref())
            .map_err(|e| Error::Repo(format!("{name}: root chain does not verify: {e}")))?;
        let role = root
            .role(pkg_tuf::RoleName::Targets)
            .map_err(|e| Error::Repo(format!("{name}: root v{}: {e}", root.version)))?;
        for id in &role.keyids {
            let key = root.keys.get(id).ok_or_else(|| {
                Error::Repo(format!("{name}: root v{} names unknown key {id}", root.version))
            })?;
            keys.insert(key.keyval.public.to_ascii_lowercase());
        }
        prev = Some(root);
    }
    Ok(keys.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_tuf::{RoleName, Root, Signer};

    fn signer(b: u8) -> Signer {
        Signer::new(pkg_sign::PrivateKey::from_bytes([b; 32])).unwrap()
    }

    fn hex(b: u8) -> String {
        pkg_sign::encode_pubkey(&pkg_sign::PrivateKey::from_bytes([b; 32]).public_key())
    }

    fn root(version: u64, root_key: &Signer, clerk: &Signer, signers: &[&Signer]) -> Vec<u8> {
        let mut r = Root::new(version, "2099-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut r, RoleName::Root, root_key).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut r, role, clerk).unwrap();
        }
        let mut env = signers[0].sign_role(r).unwrap();
        for s in &signers[1..] {
            env = s.cosign(env).unwrap();
        }
        env.to_json_bytes().unwrap()
    }

    /// v1 one online key, v2 the cutover to an offline root, v3 a clerk swap.
    fn rotated() -> Vec<Vec<u8>> {
        let (online, offline, c1, c2) = (signer(1), signer(2), signer(3), signer(4));
        vec![
            root(1, &online, &online, &[&online]),
            root(2, &offline, &c1, &[&offline, &online]),
            root(3, &offline, &c2, &[&offline]),
        ]
    }

    fn path_repo(roots: &[Vec<u8>]) -> (tempfile::TempDir, RepoConfig) {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        for (i, b) in roots.iter().enumerate() {
            std::fs::write(meta.join(format!("{}.root.json", i + 1)), b).unwrap();
        }
        let cfg = RepoConfig {
            name: "Dev".into(),
            url: None,
            tuf_root: None,
            path: Some(tmp.path().to_path_buf()),
            priority: 0,
            enabled: true,
            consumes: vec![],
            stream: None,
            provenance_only: false,
            canonical_url: None,
            supplier: None,
        };
        (tmp, cfg)
    }

    #[test]
    fn every_clerk_the_chain_enrolled_is_trusted_and_the_offline_root_is_not() {
        let (_tmp, cfg) = path_repo(&rotated());
        let mut want = vec![hex(1), hex(3), hex(4)];
        want.sort();
        assert_eq!(targets_keys(&cfg).unwrap(), want);
    }

    #[test]
    fn a_pinned_chain_is_read_from_disk_alone() {
        let _g = trust_state::test_guard();
        let chain = rotated();
        let tmp = tempfile::tempdir().unwrap();
        trust_state::set_root(&tmp.path().join("state"));
        let anchor = tmp.path().join("r.root.json");
        std::fs::write(&anchor, &chain[2]).unwrap();
        // Only the anchor: its own clerk, no earlier one.
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), vec![hex(4)]);
        let saved = saved_roots_dir(&anchor);
        std::fs::create_dir_all(&saved).unwrap();
        std::fs::write(saved.join("1.root.json"), &chain[0]).unwrap();
        std::fs::write(saved.join("2.root.json"), &chain[1]).unwrap();
        let mut want = vec![hex(1), hex(3), hex(4)];
        want.sort();
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), want);
        // Saved roots that do not lead in fall back to the anchor alone.
        std::fs::write(saved.join("2.root.json"), &chain[0]).unwrap();
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), vec![hex(4)]);
        assert!(pinned_targets_keys("R", URL, &tmp.path().join("missing.root.json")).is_err());
    }

    const URL: &str = "https://repo.example/R";

    /// A refresh walked v2 and v3 past a v1 anchor and kept them: the SBOM's
    /// offline lookup now sees the clerks they enrolled.
    #[test]
    fn roots_a_refresh_kept_past_the_anchor_are_read_offline() {
        let _g = trust_state::test_guard();
        let chain = rotated();
        let tmp = tempfile::tempdir().unwrap();
        trust_state::set_root(&tmp.path().join("state"));
        let anchor = tmp.path().join("r.root.json");
        std::fs::write(&anchor, &chain[0]).unwrap();
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), vec![hex(1)]);
        let a = trust_state::Anchor::new(&anchor, &chain[0]);
        trust_state::record_roots(URL, &a, &chain[1..]);
        let all = sorted(vec![hex(1), hex(3), hex(4)]);
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), all);
        // Kept for another URL is another repo's chain.
        assert_eq!(pinned_targets_keys("R", "https://other/R", &anchor).unwrap(), vec![hex(1)]);
    }

    /// Whoever can write the state root can plant a root file; it counts
    /// only if the root before it signed it.
    #[test]
    fn a_planted_root_past_the_anchor_adds_no_key() {
        let _g = trust_state::test_guard();
        let chain = rotated();
        let tmp = tempfile::tempdir().unwrap();
        trust_state::set_root(&tmp.path().join("state"));
        let anchor = tmp.path().join("r.root.json");
        std::fs::write(&anchor, &chain[0]).unwrap();
        let a = trust_state::Anchor::new(&anchor, &chain[0]);
        trust_state::record_roots(URL, &a, &chain[1..2]);
        assert_eq!(trust_state::roots_after(URL, &a, 1), chain[1..2]);
        let kept = tmp.path().join("state/trust").read_dir().unwrap().flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "roots"))
            .unwrap()
            .path();
        let rogue = signer(9);
        std::fs::write(kept.join("3.root.json"), root(3, &rogue, &rogue, &[&rogue])).unwrap();
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), sorted(vec![hex(1), hex(3)]));
        // Nor does one that skips a version.
        std::fs::remove_file(kept.join("3.root.json")).unwrap();
        std::fs::write(kept.join("3.root.json"), &chain[1]).unwrap();
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), sorted(vec![hex(1), hex(3)]));
    }

    /// A kept root at the floor's version must be the root the floor
    /// recorded: a fork there is cut off with everything after it.
    #[test]
    fn a_kept_root_off_the_recorded_digest_is_cut_off() {
        let _g = trust_state::test_guard();
        let chain = rotated();
        let tmp = tempfile::tempdir().unwrap();
        trust_state::set_root(&tmp.path().join("state"));
        let anchor = tmp.path().join("r.root.json");
        std::fs::write(&anchor, &chain[0]).unwrap();
        let a = trust_state::Anchor::new(&anchor, &chain[0]);
        trust_state::record_roots(URL, &a, &chain[1..]);
        let floor = pkg_fetch_blob::TrustedVersions { root: 2, timestamp: 1, snapshot: 1, targets: 1 };
        trust_state::record(URL, &a, floor, None, Some("ff".repeat(32)));
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), vec![hex(1)]);
        let right = pkg_fetch_blob::tuf_client::root_digest(&chain[1]).unwrap();
        trust_state::record(URL, &a, floor, None, Some(right));
        let all = sorted(vec![hex(1), hex(3), hex(4)]);
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), all);
    }

    /// Saved roots before the anchor that do not lead into it are dropped
    /// without losing the kept roots after it.
    #[test]
    fn bad_saved_roots_before_the_anchor_keep_the_ones_after_it() {
        let _g = trust_state::test_guard();
        let chain = rotated();
        let tmp = tempfile::tempdir().unwrap();
        trust_state::set_root(&tmp.path().join("state"));
        let anchor = tmp.path().join("r.root.json");
        std::fs::write(&anchor, &chain[1]).unwrap();
        let saved = saved_roots_dir(&anchor);
        std::fs::create_dir_all(&saved).unwrap();
        std::fs::write(saved.join("1.root.json"), &chain[2]).unwrap();
        trust_state::record_roots(URL, &trust_state::Anchor::new(&anchor, &chain[1]), &chain[2..]);
        assert_eq!(pinned_targets_keys("R", URL, &anchor).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn an_unrotated_repo_trusts_its_one_key() {
        let (_tmp, cfg) = path_repo(&rotated()[..1]);
        assert_eq!(targets_keys(&cfg).unwrap(), vec![hex(1)]);
    }

    #[test]
    fn a_root_its_predecessor_did_not_sign_breaks_the_walk() {
        let (online, rogue) = (signer(1), signer(9));
        let forged = root(2, &rogue, &rogue, &[&rogue]);
        let (_tmp, cfg) = path_repo(&[root(1, &online, &online, &[&online]), forged]);
        let e = targets_keys(&cfg).unwrap_err().to_string();
        assert!(e.contains("does not verify"), "{e}");
    }

    #[test]
    fn a_targets_keyid_the_root_does_not_list_is_refused_by_name() {
        let k = signer(1);
        let mut r = Root::new(1, "2099-01-01T00:00:00Z".into());
        for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut r, role, &k).unwrap();
        }
        let ghost = "ee".repeat(32);
        r.roles.get_mut(RoleName::Targets.as_str()).unwrap().keyids.push(ghost.clone());
        let (_tmp, cfg) = path_repo(&[k.sign_role(r).unwrap().to_json_bytes().unwrap()]);
        let e = targets_keys(&cfg).unwrap_err();
        assert!(matches!(e, Error::Repo(_)), "{e}");
        let e = e.to_string();
        assert!(e.contains("root v1 names unknown key") && e.contains(&ghost), "{e}");
    }

    #[test]
    fn a_path_repo_with_no_root_says_to_name_a_key() {
        let (_tmp, cfg) = path_repo(&[]);
        let e = targets_keys(&cfg).unwrap_err().to_string();
        assert!(e.contains("1.root.json not found") && e.contains("trust_key"), "{e}");
    }

    fn sorted(mut keys: Vec<String>) -> Vec<String> {
        keys.sort();
        keys
    }

    /// A loopback mirror serving `metadata/<v>.root.json` for `roots` at
    /// versions `first..`, 404 for anything else.
    fn mirror(first: u64, roots: Vec<Vec<u8>>) -> String {
        mirror_with(first, roots, "404 Not Found")
    }

    /// [`mirror`], answering `older` for the versions below `first`.
    fn mirror_with(first: u64, roots: Vec<Vec<u8>>, older: &'static str) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let mut path = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if let Some(rest) = line.strip_prefix("GET ") {
                        path = rest.split(' ').next().unwrap_or("").to_string();
                    } else if line == "\r\n" {
                        let v = path
                            .strip_prefix("/metadata/")
                            .and_then(|f| f.strip_suffix(".root.json"))
                            .and_then(|v| v.parse::<u64>().ok());
                        let body = v.and_then(|v| v.checked_sub(first)).and_then(|i| roots.get(i as usize));
                        let missing = if v.is_some_and(|v| v < first) { older } else { "404 Not Found" };
                        let head = match body {
                            Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len()),
                            None => format!("HTTP/1.1 {missing}\r\nContent-Length: 0\r\n\r\n"),
                        };
                        let _ = conn.write_all(head.as_bytes());
                        if let Some(b) = body {
                            let _ = conn.write_all(b);
                        }
                    }
                    line.clear();
                }
            }
        });
        url
    }

    fn url_repo(url: String, anchor: &[u8]) -> (tempfile::TempDir, RepoConfig) {
        let (tmp, mut cfg) = path_repo(&[]);
        let pin = tmp.path().join("anchor.json");
        std::fs::write(&pin, anchor).unwrap();
        cfg.path = None;
        cfg.url = Some(url);
        cfg.tuf_root = Some(pin);
        (tmp, cfg)
    }

    /// Roots before the anchor come from the mirror and bring no keys, even
    /// genuine ones: moving an anchor past a clerk retires it.
    #[test]
    fn a_url_repo_trusts_the_clerks_from_its_anchor_on() {
        let chain = rotated();
        let (_tmp, cfg) = url_repo(mirror(1, chain.clone()), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
        let (_tmp, cfg) = url_repo(mirror(1, chain.clone()), &chain[2]);
        assert_eq!(targets_keys(&cfg).unwrap(), vec![hex(4)]);
    }

    #[test]
    fn a_mirror_without_the_older_roots_walks_from_the_anchor() {
        let chain = rotated();
        let (_tmp, cfg) = url_repo(mirror(2, chain[1..].to_vec()), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn an_older_root_the_anchor_does_not_continue_brings_no_keys() {
        let chain = rotated();
        let rogue = signer(9);
        let mut served = chain.clone();
        served[0] = root(1, &rogue, &rogue, &[&rogue]);
        let (_tmp, cfg) = url_repo(mirror(1, served), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn a_consistent_chain_that_misses_the_anchor_brings_no_keys() {
        let chain = rotated();
        let rogue = signer(9);
        let (_tmp, cfg) = url_repo(mirror(1, vec![root(1, &rogue, &rogue, &[&rogue])]), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), vec![hex(3)]);
    }

    /// S1 of the 2026-10-06 pkg-cli review: a forged root before the anchor
    /// naming a real signer of its successor plus a rogue key passed the
    /// forward walk, and every targets key it enrolled was trusted.
    #[test]
    fn a_forged_root_before_the_anchor_cannot_enroll_a_rogue_key() {
        let chain = rotated();
        let (offline, rogue) = (signer(2), signer(9));
        let forged = forged_v1(&[&rogue]);
        pkg_tuf::verify_root(&forged, None).unwrap();
        let (_tmp, cfg) = url_repo(mirror(1, vec![forged.clone(), chain[1].clone(), chain[2].clone()]), &chain[1]);
        let keys = targets_keys(&cfg).unwrap();
        assert!(!keys.contains(&hex(9)), "rogue key trusted: {keys:?}");
        assert_eq!(keys, sorted(vec![hex(3), hex(4)]), "fell back to the walk from the anchor");

        // Two forged roots in front of a v3 anchor: v2 names the real v3
        // signer plus the rogue, v1 the rogue alone.
        let mut v2 = Root::new(2, "2099-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut v2, RoleName::Root, &offline).unwrap();
        pkg_tuf::enroll(&mut v2, RoleName::Root, &rogue).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut v2, role, &rogue).unwrap();
        }
        let f2 = rogue.sign_role(v2).unwrap().to_json_bytes().unwrap();
        let f1 = root(1, &rogue, &rogue, &[&rogue]);
        let (_tmp, cfg) = url_repo(mirror(1, vec![f1, f2, chain[2].clone()]), &chain[2]);
        let keys = targets_keys(&cfg).unwrap();
        assert!(!keys.contains(&hex(9)), "rogue key trusted: {keys:?}");
    }

    /// S1 of the 2026-10-27 review: a rogue v1 in front of the genuine v2
    /// with the rogue's signature appended, ahead of a v3 anchor. v2's body
    /// is real, but its signature list is not covered by any signature.
    #[test]
    fn a_signature_appended_to_a_real_root_vouches_for_nothing() {
        let chain = rotated();
        let rogue = signer(9);
        let f1 = root(1, &rogue, &rogue, &[&rogue]);
        let f2 = rogue.cosign(pkg_tuf::Signed::<Root>::parse(&chain[1]).unwrap()).unwrap();
        let f2 = f2.to_json_bytes().unwrap();
        let (_tmp, cfg) = url_repo(mirror(1, vec![f1, f2, chain[2].clone()]), &chain[2]);
        let keys = targets_keys(&cfg).unwrap();
        assert!(!keys.contains(&hex(9)), "rogue key trusted: {keys:?}");
        assert_eq!(keys, vec![hex(4)]);
    }

    /// H1 of the 2026-10-27 re-review: `pkg repo add --fingerprint` with an
    /// older root's fingerprint pins the newest root as the mirror served
    /// it, so the pinned anchor itself can carry a rogue signature. Only the
    /// anchor's body is trusted, never its signature list.
    #[test]
    fn a_rogue_signature_on_the_pinned_anchor_vouches_for_nothing() {
        let chain = rotated();
        let rogue = signer(9);
        let anchor = rogue.cosign(pkg_tuf::Signed::<Root>::parse(&chain[2]).unwrap()).unwrap();
        let anchor = anchor.to_json_bytes().unwrap();
        let f1 = root(1, &rogue, &rogue, &[&rogue]);
        let f2 = root(2, &rogue, &rogue, &[&rogue]);
        let (_tmp, cfg) = url_repo(mirror(1, vec![f1, f2, anchor.clone()]), &anchor);
        assert_eq!(targets_keys(&cfg).unwrap(), vec![hex(4)]);
    }

    fn forged_v1(signers: &[&Signer]) -> Vec<u8> {
        let (online, rogue) = (signer(1), signer(9));
        let mut v1 = Root::new(1, "2099-01-01T00:00:00Z".into());
        pkg_tuf::enroll(&mut v1, RoleName::Root, &online).unwrap();
        pkg_tuf::enroll(&mut v1, RoleName::Root, &rogue).unwrap();
        for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
            pkg_tuf::enroll(&mut v1, role, &rogue).unwrap();
        }
        let mut env = signers[0].sign_role(v1).unwrap();
        for s in &signers[1..] {
            env = s.cosign(env).unwrap();
        }
        env.to_json_bytes().unwrap()
    }

    #[test]
    fn a_root_its_own_keys_all_sign_still_needs_them_on_its_successor() {
        let chain = rotated();
        let forged = forged_v1(&[&signer(9), &signer(1)]);
        let (_tmp, cfg) = url_repo(mirror(1, vec![forged, chain[1].clone(), chain[2].clone()]), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn a_signature_labelled_with_a_root_keyid_must_also_verify() {
        let chain = rotated();
        let rogue = signer(9);
        let mut v2 = pkg_tuf::Signed::<Root>::parse(&chain[1]).unwrap();
        v2.signatures.push(pkg_tuf::Sig { keyid: rogue.keyid().to_string(), sig: "00".repeat(64) });
        let v2 = v2.to_json_bytes().unwrap();
        let forged = forged_v1(&[&rogue]);
        let (_tmp, cfg) = url_repo(mirror(1, vec![forged, v2.clone(), chain[2].clone()]), &v2);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn a_mirror_that_errors_on_the_older_roots_walks_from_the_anchor() {
        let chain = rotated();
        let (_tmp, cfg) =
            url_repo(mirror_with(2, chain[1..].to_vec(), "500 Internal Server Error"), &chain[1]);
        assert_eq!(targets_keys(&cfg).unwrap(), sorted(vec![hex(3), hex(4)]));
    }

    #[test]
    fn an_unreadable_root_is_an_error_not_the_end_of_the_chain() {
        let (tmp, cfg) = path_repo(&rotated()[..1]);
        std::fs::create_dir(tmp.path().join("metadata/2.root.json")).unwrap();
        assert!(matches!(targets_keys(&cfg), Err(Error::Io { .. })));
    }

    #[test]
    fn a_version_gap_does_not_verify() {
        let chain = rotated();
        let e = keys_of("Dev", &[chain[0].clone(), chain[2].clone()]).unwrap_err().to_string();
        assert!(e.contains("does not verify"), "{e}");
        // On disk the walk stops at the first missing version.
        let (tmp, cfg) = path_repo(&chain[..1]);
        std::fs::write(tmp.path().join("metadata/3.root.json"), &chain[2]).unwrap();
        assert_eq!(targets_keys(&cfg).unwrap(), vec![hex(1)]);
    }

    #[test]
    fn a_path_chain_past_the_bound_is_refused() {
        let (tmp, cfg) = path_repo(&[]);
        for v in 1..=MAX_ROOTS {
            std::fs::write(tmp.path().join(format!("metadata/{v}.root.json")), b"").unwrap();
        }
        let e = targets_keys(&cfg).unwrap_err().to_string();
        assert!(e.contains("exceeds"), "{e}");
    }

    #[test]
    fn a_url_repo_without_an_anchor_is_refused_and_a_bare_entry_has_no_keys() {
        let (_tmp, mut cfg) = path_repo(&[]);
        cfg.path = None;
        assert!(targets_keys(&cfg).unwrap().is_empty());
        cfg.url = Some("http://127.0.0.1:9/".into());
        let e = targets_keys(&cfg).unwrap_err().to_string();
        assert!(e.contains("needs tuf_root"), "{e}");
        cfg.tuf_root = Some("/nonexistent/anchor.json".into());
        assert!(matches!(targets_keys(&cfg), Err(Error::Io { .. })));
    }
}
