//! The keys a repo's own root chain has enrolled to sign packages: what a
//! composition repo that names none trusts, and what every manifest an online
//! install lays down must be signed by. See docs/design/trust.md.

use std::collections::BTreeSet;
use std::path::Path;

use crate::cmd::Error;
use crate::common::repos::RepoConfig;

/// Same bound a client refresh walks under.
const MAX_ROOTS: u64 = 1024;

/// Every targets-role key of every root from `1.root.json` (a url repo's only
/// when that chain holds its anchor, else from the anchor) to the newest, hex,
/// sorted. A retired clerk's key is kept: the packages it signed are still
/// published until rebuilt.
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

/// [`targets_keys`] for a url repo pinned at `anchor`.
pub fn url_targets_keys(name: &str, url: &str, anchor: &Path) -> Result<Vec<String>, Error> {
    let start = std::fs::read(anchor).map_err(|source| Error::Io {
        path: anchor.to_path_buf(),
        source,
    })?;
    let roots = match full_chain_through(url, &start) {
        Some(chain) => chain,
        None => pkg_fetch_blob::walk_root_chain(url, start)
            .map_err(|e| Error::Repo(format!("{name}: walk root chain from {url}: {e}")))?,
    };
    keys_of(name, &roots)
}

/// The chain from `1.root.json`, if it passes through `anchor` byte for byte.
/// An install pinned at the newest root still holds packages the clerks
/// before it signed; each older root is vouched for by the root signature
/// its successor carries.
fn full_chain_through(url: &str, anchor: &[u8]) -> Option<Vec<Vec<u8>>> {
    let chain = pkg_fetch_blob::fetch_root_chain(url).ok()?;
    chain.iter().any(|r| r.as_slice() == anchor).then_some(chain)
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
        let root = pkg_tuf::verify_root(bytes, prev.as_ref())
            .map_err(|e| Error::Repo(format!("{name}: root chain does not verify: {e}")))?;
        if let Some(p) = &prev
            && root.version != p.version + 1
        {
            return Err(Error::Repo(format!(
                "{name}: root version {} follows {}; a chain moves one version at a time",
                root.version, p.version
            )));
        }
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
    fn a_path_repo_with_no_root_says_to_name_a_key() {
        let (_tmp, cfg) = path_repo(&[]);
        let e = targets_keys(&cfg).unwrap_err().to_string();
        assert!(e.contains("1.root.json not found") && e.contains("trust_key"), "{e}");
    }

    /// A loopback mirror serving `metadata/<v>.root.json` for `roots` at
    /// versions `first..`, 404 for anything else.
    fn sorted(mut keys: Vec<String>) -> Vec<String> {
        keys.sort();
        keys
    }

    fn mirror(first: u64, roots: Vec<Vec<u8>>) -> String {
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
                        let body = path
                            .strip_prefix("/metadata/")
                            .and_then(|f| f.strip_suffix(".root.json"))
                            .and_then(|v| v.parse::<u64>().ok())
                            .and_then(|v| v.checked_sub(first))
                            .and_then(|i| roots.get(i as usize));
                        let head = match body {
                            Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", b.len()),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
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

    /// The 2026-10-05 failure: an install pinned at v2 refused every package
    /// the v1 clerk signed.
    #[test]
    fn a_url_repo_pinned_past_v1_still_trusts_the_clerks_before_its_anchor() {
        let chain = rotated();
        let (_tmp, cfg) = url_repo(mirror(1, chain.clone()), &chain[1]);
        let mut want = vec![hex(1), hex(3), hex(4)];
        want.sort();
        assert_eq!(targets_keys(&cfg).unwrap(), want);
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
