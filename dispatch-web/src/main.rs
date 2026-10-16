//! `dispatch-web` binary -- subcommand dispatcher.
//!
//! Subcommands:
//!
//! - `serve [--root DIR] [--listen ADDR] [--designer-dir PATH] [--stage-repo PATH]
//!   [--scratch-root PATH] [--auth-verify-key-file PATH] [--allow-host NAME]...`
//!   Layout path: socket, viewer token and every local root come from the
//!   deployment layout, re-rooted under `--root` when given.
//! - `serve [--config PATH] [--listen ADDR] [--socket PATH] [--allow-host NAME]...`
//!   Explicit-config path: TOML config with optional flag overrides.
//! - `check-config PATH`
//! - `version`
//!
//! Spec: `docs/components/dispatch-web.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dispatch_web::{
    Config, Error, LocalCatalog, LocalDesigner, LocalDiskFree, LocalFederation, LocalImages, LocalPackages,
    LocalBlessed, LocalPaths, LocalRepos, LocalScratch, LocalSearch, LocalSets,
    LocalStages, LocalTests, LocalTrust, LocalUpstreams,
    Server,
    TokenSource,
    load_config, resolve_data_dir,
};
use std::sync::Arc;

use dispatch_token::verify::PasetoVerifier;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch-web")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "serve" => serve(&args[2..]),
        "check-config" => check_config(&args[2..]),
        "" => Err(UsageError::Missing(usage(&exe))),
        other => Err(UsageError::Unknown(format!(
            "unknown subcommand '{other}'. {}",
            usage(&exe)
        ))),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(UsageError::Missing(msg)) | Err(UsageError::Unknown(msg)) => {
            eprintln!("{exe}: {msg}");
            ExitCode::from(2)
        }
        Err(UsageError::Other(e)) => {
            eprintln!("{exe}: {e}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug)]
enum UsageError {
    Missing(String),
    Unknown(String),
    Other(String),
}

impl From<Error> for UsageError {
    fn from(e: Error) -> Self {
        UsageError::Other(e.to_string())
    }
}

fn usage(exe: &str) -> String {
    format!(
        "usage: {exe} <subcommand>\n\
         subcommands:\n  \
           serve [--root DIR] [--listen ADDR] [--designer-dir PATH] [--stage-repo PATH]\n    \
                 [--scratch-root PATH] [--auth-verify-key-file PATH] [--allow-host NAME]...\n  \
           serve [--config PATH] [--listen ADDR] [--socket PATH] [--allow-host NAME]...\n  \
           check-config PATH\n  \
           version\n\
         without --config or --socket, paths come from the deployment layout\n\
         (re-rooted under --root DIR when given)"
    )
}

fn print_version() -> Result<(), UsageError> {
    println!("dispatch-web {}", version_stamp::VERSION);
    Ok(())
}

fn check_config(args: &[String]) -> Result<(), UsageError> {
    let path = args
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| UsageError::Missing("usage: check-config PATH".into()))?;
    let _ = load_config(&path)?;
    println!("ok");
    Ok(())
}

fn serve(args: &[String]) -> Result<(), UsageError> {
    // Dispatch on the first positional arg. A bare path (anything
    // that does not start with `--`) selects the trivial-startup
    // mode; anything else is the explicit-config mode.
    if let Some(first) = args.first() {
        if !first.starts_with("--") {
            return Err(UsageError::Other(format!(
                "unexpected argument {first:?} -- paths are fixed by the deployment layout"
            )));
        }
    }
    // Explicit-config mode is selected by its mode-specific flags; otherwise
    // the deployment layout implies the trivial-startup mode.
    if !has_explicit_mode_flag(args) {
        let layout = deploy_env::Layout::from_root_arg(
            parse_flag(args, "--root").map(PathBuf::from),
        );
        return layout_server(&layout, args)?.run().map_err(UsageError::from);
    }
    explicit_server(args)?.run().map_err(UsageError::from)
}

fn layout_server(layout: &deploy_env::Layout, rest: &[String]) -> Result<Server, UsageError> {
    let data_dir = layout.statedir();
    let data_dir = data_dir.as_path();
    let mut listen_override: Option<String> = None;
    let mut allow_hosts: Vec<String> = Vec::new();
    let mut designer_dir_override: Option<PathBuf> = None;
    let mut stage_repo_override: Option<PathBuf> = None;
    let mut scratch_root_override: Option<PathBuf> = None;
    let mut auth_verify_key_override: Option<PathBuf> = None;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--auth-verify-key-file" => {
                auth_verify_key_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--auth-verify-key-file requires a value".into())
                })?));
            }
            "--allow-host" => {
                allow_hosts.push(
                    it.next()
                        .ok_or_else(|| UsageError::Missing("--allow-host requires a value".into()))?
                        .clone(),
                );
            }
            "--listen" => {
                listen_override = Some(
                    it.next()
                        .ok_or_else(|| UsageError::Missing("--listen requires a value".into()))?
                        .clone(),
                );
            }
            "--designer-dir" => {
                designer_dir_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--designer-dir requires a value".into())
                })?));
            }
            "--stage-repo" => {
                stage_repo_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--stage-repo requires a value".into())
                })?));
            }
            "--scratch-root" => {
                scratch_root_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--scratch-root requires a value".into())
                })?));
            }
            // Already consumed when the layout was built; skip its value.
            "--root" => {
                it.next()
                    .ok_or_else(|| UsageError::Missing("--root requires a value".into()))?;
            }
            a if a.starts_with("--root=") => {}
            other => {
                return Err(UsageError::Unknown(format!(
                    "unknown serve flag '{other}' (accepts --listen, --allow-host, --designer-dir, --stage-repo, --scratch-root, --auth-verify-key-file)"
                )));
            }
        }
    }

    let resolved = resolve_data_dir(layout)?;
    let mut config = resolved.config;
    if let Some(addr) = listen_override {
        config.listen = addr
            .parse()
            .map_err(|e| UsageError::Other(format!("invalid --listen '{addr}': {e}")))?;
    }
    config.allowed_hosts.extend(allow_hosts);

    match &resolved.token_source {
        TokenSource::File(p) => {
            eprintln!("dispatch-web: viewer token from {}", p.display());
        }
        TokenSource::Minted { seed_path } => {
            eprintln!(
                "dispatch-web: viewer token minted in-process from {} (24h)",
                seed_path.display()
            );
        }
        TokenSource::None => {
            eprintln!(
                "dispatch-web: no viewer token found under {}/keys -- \
                 dispatcher reads will return 401",
                data_dir.display()
            );
        }
    }

    let catalog_root_arc = resolved.catalog_root.map(Arc::new);
    let owner_key_arc = resolved.owner_key_path.map(Arc::new);
    let local_catalog = LocalCatalog {
        catalog_root: catalog_root_arc.clone(),
        owner_key_path: owner_key_arc.clone(),
    };
    match (&local_catalog.catalog_root, &local_catalog.owner_key_path) {
        (Some(c), Some(k)) => {
            eprintln!(
                "dispatch-web: local catalog {} (owner key {})",
                c.display(),
                k.display(),
            );
        }
        (Some(c), None) => {
            eprintln!(
                "dispatch-web: local catalog at {} -- no owner public key found, \
                 /local/catalog disabled",
                c.display(),
            );
        }
        (None, _) => {
            // Silent: no catalog under this data tree is the common
            // case (dev tree without one, or catalog not yet wired).
        }
    }
    // Designer journal: --designer-dir <path> wins over the
    // conventional `<data-dir>/designer/journal.sqlite`.
    let designer_journal_path = match designer_dir_override {
        Some(d) => Some(d.join("journal.sqlite")),
        None => resolved.designer_journal_path,
    };
    let local_designer = LocalDesigner {
        journal_path: designer_journal_path.map(Arc::new),
        closures_root: resolved.closures_root.clone().map(Arc::new),
        topology_path: resolved.topology_path.clone().map(Arc::new),
        orchestrator_db: resolved.orchestrator_db_path.clone().map(Arc::new),
    };
    match local_designer.journal_path.as_deref() {
        Some(p) => {
            eprintln!("dispatch-web: local designer journal {}", p.display());
        }
        None => {
            // Silent: no designer journal is the common case
            // until designer has been initialised against this
            // data tree.
        }
    }
    // Stage repo metadata: --stage-repo <path> pins one repo root (we
    // append `metadata/`). Unpinned, each request picks from repo_root.
    let stage_repo_pin = stage_repo_override.map(|root| root.join("metadata"));
    let metadata_arc = stage_repo_pin.clone().map(Arc::new);
    let repo_root_arc = resolved.repo_root.clone().map(Arc::new);
    let local_trust = LocalTrust {
        metadata_dir: stage_repo_pin.map(Arc::new),
        repo_root: repo_root_arc.clone(),
    };

    // Scratch root: --scratch-root <path> wins over the conventional
    // `Layout::scratch_repos()`. Either form is fine; we just need a
    // directory to walk. None disables the endpoint.
    let scratch_root = match scratch_root_override {
        Some(p) => Some(p),
        None => resolved.scratch_root,
    };
    let scratch_root_arc = scratch_root.map(Arc::new);
    let closures_root_arc = resolved.closures_root.clone().map(Arc::new);
    let local_scratch = LocalScratch {
        root: scratch_root_arc.clone(),
        closures_root: closures_root_arc.clone(),
    };
    match local_scratch.root.as_deref() {
        Some(p) => {
            eprintln!("dispatch-web: local scratch root {}", p.display());
        }
        None => {
            // Silent: no scratch attempts have been published yet.
        }
    }

    let local_packages = LocalPackages {
        metadata_dir: metadata_arc,
        repo_root: repo_root_arc.clone(),
        scratch_root: scratch_root_arc,
        closures_root: closures_root_arc,
    };
    match local_packages.metadata_dir.as_deref() {
        Some(p) => {
            eprintln!("dispatch-web: local stage-repo metadata {}", p.display());
        }
        None => {
            // Silent: no stage repo published yet is the common
            // case for a fresh data tree.
        }
    }

    // Multi-repo enumeration: <data-dir>/repos/ as the parent.
    // /local/repos walks each child carrying metadata/targets.json.
    // Independent of the single-repo --stage-repo override above:
    // override pins one repo for the legacy /local/trust endpoint
    // and the contents drill-down, repo_root drives the new
    // multi-repo listing and the multi-repo /local/packages flow.
    let topology_arc = resolved.topology_path.clone().map(Arc::new);
    let local_repos = LocalRepos {
        repo_root: repo_root_arc.clone(),
        topology_path: topology_arc.clone(),
    };
    match local_repos.repo_root.as_deref() {
        Some(p) => {
            eprintln!("dispatch-web: local repo root {}", p.display());
        }
        None => {
            // Silent: no repo directory under this data tree.
        }
    }

    // Bootstrap stage chain: catalog declares the stages, repo root
    // supplies built-state + the fixed-point attestation. Reuses the
    // Arcs already built for catalog / repos -- no extra reads at
    // startup, all the work happens per-request in stages::load_view.
    // Which repo each generation blessed is a recorded fact (the round
    // number varies), so both the stage chain and /local/blessed read the
    // same file. Absent until the first bless -- that reads as "none".
    let blessed_path_arc = Some(Arc::new(resolved.blessed_bases_path.clone()));
    let local_stages = LocalStages {
        catalog_root: catalog_root_arc,
        owner_key_path: owner_key_arc,
        repo_root: repo_root_arc,
        blessed_path: blessed_path_arc.clone(),
        topology_path: topology_arc.clone(),
    };
    let local_blessed = LocalBlessed {
        path: blessed_path_arc,
    };

    // Federated upstream views + cache: /local/federation reads them.
    let local_federation = LocalFederation {
        upstream_root: resolved.upstream_root.clone().map(Arc::new),
        upstream_cache_root: resolved.upstream_cache_root.clone().map(Arc::new),
        topology: topology_arc,
    };

    // Where things BELONG on this deployment (compiled-in constants, not a
    // disk walk): /local/paths reports them so the topology editor's create
    // forms can suggest a repo root / trust anchor / registry path instead of
    // guessing one from the existing nodes.
    let local_paths = LocalPaths {
        layout: Some(Arc::new(layout.clone())),
    };

    // repo-search index: the dispatcher writes <data-dir>/state/search.sqlite.
    // None until the dispatcher has built it against this data tree.
    let local_search = LocalSearch {
        db_path: resolved.search_db_path.clone().map(Arc::new),
    };
    match local_search.db_path.as_deref() {
        Some(p) => eprintln!("dispatch-web: local search index {}", p.display()),
        None => {
            // Silent: the dispatcher has not built the search index yet.
        }
    }

    // Package sets: /local/sets reads <data-dir>/recipes/<registry>/sets/*.toml
    // directly (only registries that declare a sets/ dir are loaded).
    let local_sets = LocalSets {
        recipes_root: Some(Arc::new(layout.recipes())),
    };

    // The published image store, beside repos/ and never inside it. Wired
    // unconditionally: the endpoint 404s with the path in its reason when
    // the directory is absent, which distinguishes "this host composes
    // nothing" from "nothing composed yet" -- an empty list could not.
    let local_images = LocalImages {
        images_root: Some(Arc::new(layout.images())),
    };

    // Per-package tests: the dispatcher's orchestrator.db holds the check
    // results; the designer journal holds curator verdicts.
    let local_tests = LocalTests {
        db_path: resolved.orchestrator_db_path.clone().map(Arc::new),
        journal_path: local_designer.journal_path.clone(),
    };
    match local_tests.db_path.as_deref() {
        Some(p) => eprintln!("dispatch-web: local orchestrator db {}", p.display()),
        None => {
            // Silent: the dispatcher has not run against this data tree yet.
        }
    }

    let curation_verifier =
        match load_curation_verifier(&layout.keys(), auth_verify_key_override.as_deref())? {
            Curation::Enabled(v, source) => {
                eprintln!(
                    "dispatch-web: upstream curation writes ENABLED (Curator-gated, key from {source})"
                );
                Some(v)
            }
            Curation::Disabled(why) => {
                eprintln!("dispatch-web: upstream curation writes disabled: {why}");
                None
            }
        };

    let server = Server::with_token(config, resolved.viewer_token)
        .with_designer_api(Some(resolved.designer_api_socket.clone()))
        .with_license_api(Some(resolved.license_api_socket.clone()))
        .with_cve_api(Some(resolved.cve_api_socket.clone()))
        .with_malware_api(Some(resolved.malware_api_socket.clone()))
        .with_local_catalog(local_catalog)
        .with_local_designer(local_designer)
        .with_local_packages(local_packages)
        .with_local_images(local_images)
        .with_local_repos(local_repos)
        .with_local_scratch(local_scratch)
        .with_local_stages(local_stages)
        .with_local_blessed(local_blessed)
        .with_local_paths(local_paths)
        .with_local_federation(local_federation)
        .with_local_trust(local_trust)
        .with_local_diskfree(LocalDiskFree {
            data_dir: Some(Arc::new(data_dir.to_path_buf())),
            cache_dir: Some(Arc::new(layout.cache())),
        })
        .with_local_upstreams(LocalUpstreams {
            data_dir: Some(Arc::new(data_dir.to_path_buf())),
            verifier: curation_verifier.map(Arc::new),
            topology_path: resolved.topology_path.clone().map(Arc::new),
        })
        .with_local_search(local_search)
        .with_local_sets(local_sets)
        .with_local_tests(local_tests);
    Ok(server)
}

enum Curation {
    Enabled(PasetoVerifier, String),
    Disabled(String),
}

/// Token verifier that gates upstream curation writes. An explicit
/// `--auth-verify-key-file` must load or startup fails; otherwise the key
/// resolves from `keys_dir` like every other review service.
fn load_curation_verifier(keys_dir: &Path, override_file: Option<&Path>) -> Result<Curation, UsageError> {
    let (hex, source) = match override_file {
        Some(f) => {
            let raw = std::fs::read_to_string(f).map_err(|e| {
                UsageError::Other(format!("--auth-verify-key-file {}: {e}", f.display()))
            })?;
            (raw.trim().to_string(), f.display().to_string())
        }
        None => match dispatch_token::keyfile::resolve_verify_key(keys_dir) {
            Ok(hex) => (hex, keys_dir.display().to_string()),
            Err(e) => return Ok(Curation::Disabled(e)),
        },
    };
    match PasetoVerifier::from_hex_key(&hex) {
        Ok(v) => Ok(Curation::Enabled(v, source)),
        Err(e) if override_file.is_some() => {
            Err(UsageError::Other(format!("--auth-verify-key-file {source}: {e}")))
        }
        Err(e) => Ok(Curation::Disabled(format!("key under {source}: {e}"))),
    }
}

/// The default config file is optional; one that exists must load.
fn load_config_or_default(path: &Path) -> Result<Config, Error> {
    match load_config(path) {
        Ok(c) => Ok(c),
        Err(Error::ConfigRead { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(Config::default())
        }
        Err(e) => Err(e),
    }
}

fn explicit_server(args: &[String]) -> Result<Server, UsageError> {
    let mut config_path: Option<PathBuf> = None;
    let mut listen_override: Option<String> = None;
    let mut allow_hosts: Vec<String> = Vec::new();
    let mut socket_override: Option<PathBuf> = None;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                config_path = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--config requires a value".into())
                })?));
            }
            "--allow-host" => {
                allow_hosts.push(
                    it.next()
                        .ok_or_else(|| UsageError::Missing("--allow-host requires a value".into()))?
                        .clone(),
                );
            }
            "--listen" => {
                listen_override = Some(
                    it.next()
                        .ok_or_else(|| UsageError::Missing("--listen requires a value".into()))?
                        .clone(),
                );
            }
            "--socket" => {
                socket_override = Some(PathBuf::from(it.next().ok_or_else(|| {
                    UsageError::Missing("--socket requires a value".into())
                })?));
            }
            other => {
                return Err(UsageError::Unknown(format!(
                    "unknown serve flag '{other}'"
                )));
            }
        }
    }

    let mut config = match config_path.as_deref() {
        Some(p) => load_config(p)?,
        None => load_config_or_default(Path::new("/etc/dispatch/web.toml"))?,
    };

    if let Some(addr) = listen_override {
        config.listen = addr
            .parse()
            .map_err(|e| UsageError::Other(format!("invalid --listen '{addr}': {e}")))?;
    }
    config.allowed_hosts.extend(allow_hosts);
    if let Some(sock) = socket_override {
        config.socket_path = sock;
    }

    Ok(Server::from_config(config)?)
}

/// Whether argv carries an explicit-config-mode flag (`--config` /
/// `--socket`). Absent these, a resolvable data root selects the
/// trivial-startup mode.
fn has_explicit_mode_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--config" || a == "--socket")
}

/// Value of `--flag VALUE` or `--flag=VALUE`.
fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    fn enabled_from(c: Result<Curation, UsageError>) -> Option<String> {
        match c {
            Ok(Curation::Enabled(_, source)) => Some(source),
            Ok(Curation::Disabled(_)) => None,
            Err(_) => panic!("unexpected usage error"),
        }
    }

    #[test]
    fn only_a_missing_default_config_falls_back_to_the_defaults() {
        let d = tempfile::tempdir().unwrap();
        let absent = load_config_or_default(&d.path().join("web.toml")).unwrap();
        assert_eq!(absent, Config::default());
        assert!(matches!(load_config_or_default(d.path()), Err(Error::ConfigRead { .. })));
        let bad = d.path().join("bad.toml");
        std::fs::write(&bad, "listen = 1\n").unwrap();
        assert!(matches!(load_config_or_default(&bad), Err(Error::ConfigParse { .. })));
    }

    #[test]
    fn usage_names_every_serve_flag() {
        let u = usage("dispatch-web");
        for flag in [
            "--root", "--listen", "--designer-dir", "--stage-repo", "--scratch-root",
            "--auth-verify-key-file", "--config", "--socket",
        ] {
            assert!(u.contains(flag), "usage lacks {flag}: {u}");
        }
        assert!(!u.contains("<data-dir>"), "{u}");
    }

    #[test]
    fn a_missing_override_key_is_a_startup_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), KEY).unwrap();
        let missing = tmp.path().join("nope.hex");
        assert!(load_curation_verifier(tmp.path(), Some(&missing)).is_err());
    }

    #[test]
    fn a_garbage_override_key_is_a_startup_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), KEY).unwrap();
        let bad = tmp.path().join("bad.hex");
        std::fs::write(&bad, "not hex").unwrap();
        assert!(load_curation_verifier(tmp.path(), Some(&bad)).is_err());
    }

    #[test]
    fn the_override_key_wins_over_the_keys_dir() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "garbage").unwrap();
        let good = tmp.path().join("good.hex");
        std::fs::write(&good, KEY).unwrap();
        let got = enabled_from(load_curation_verifier(tmp.path(), Some(&good)));
        assert_eq!(got.as_deref(), Some(good.to_str().unwrap()));
    }

    #[test]
    fn the_keys_dir_auth_pub_hex_enables_curation() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), format!("{KEY}\n")).unwrap();
        let got = enabled_from(load_curation_verifier(tmp.path(), None));
        assert_eq!(got.as_deref(), Some(tmp.path().to_str().unwrap()));
    }

    #[test]
    fn no_key_disables_curation() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(enabled_from(load_curation_verifier(tmp.path(), None)).is_none());
    }

    #[test]
    fn an_empty_auth_pub_hex_does_not_fall_through_to_the_dev_key() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "\n").unwrap();
        std::fs::write(tmp.path().join("auth-dev.pub.hex"), KEY).unwrap();
        assert!(enabled_from(load_curation_verifier(tmp.path(), None)).is_none());
    }

    #[test]
    fn an_invalid_keys_dir_key_disables_curation() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("auth.pub.hex"), "abcd").unwrap();
        assert!(enabled_from(load_curation_verifier(tmp.path(), None)).is_none());
    }

    #[test]
    fn explicit_mode_flag_detects_config_and_socket() {
        assert!(has_explicit_mode_flag(&["--config".into(), "c.toml".into()]));
        assert!(has_explicit_mode_flag(&["--socket".into(), "s.sock".into()]));
        assert!(!has_explicit_mode_flag(&["/some/data/dir".into()]));
        assert!(!has_explicit_mode_flag(&["--verbose".into()]));
        assert!(!has_explicit_mode_flag(&[]));
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn free_listen() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    }

    fn layout_in(root: &Path) -> deploy_env::Layout {
        let layout = deploy_env::Layout::under(root);
        std::fs::create_dir_all(layout.statedir()).unwrap();
        layout
    }

    async fn get(listen: &str, path: &str, host: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tries = 0;
        let mut s = loop {
            match tokio::net::TcpStream::connect(listen).await {
                Ok(s) => break s,
                Err(_) if tries < 200 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(e) => panic!("connect {listen}: {e}"),
            }
        };
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    #[test]
    fn layout_flags_without_a_value_or_unknown_are_usage_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = layout_in(tmp.path());
        for flag in [
            "--auth-verify-key-file", "--allow-host", "--listen", "--designer-dir",
            "--stage-repo", "--scratch-root", "--root",
        ] {
            let r = layout_server(&layout, &args(&[flag]));
            assert!(matches!(r, Err(UsageError::Missing(_))), "{flag}");
        }
        assert!(matches!(
            layout_server(&layout, &args(&["--socket-path", "x"])),
            Err(UsageError::Unknown(_))
        ));
        assert!(matches!(
            layout_server(&layout, &args(&["--listen", "nowhere"])),
            Err(UsageError::Other(_))
        ));
        let missing = tmp.path().join("no-key.hex");
        let r = layout_server(&layout, &args(&["--auth-verify-key-file", missing.to_str().unwrap()]));
        assert!(matches!(r, Err(UsageError::Other(_))));
    }

    #[test]
    fn a_layout_without_a_state_dir_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(tmp.path());
        assert!(matches!(layout_server(&layout, &[]), Err(UsageError::Other(_))));
    }

    #[test]
    fn a_layout_server_builds_with_each_token_source() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = layout_in(tmp.path());
        let root = format!("--root={}", tmp.path().display());
        assert!(layout_server(&layout, &args(&[&root])).is_ok());
        std::fs::create_dir_all(layout.keys()).unwrap();
        std::fs::write(layout.keys().join("auth.seed"), KEY).unwrap();
        std::fs::write(layout.keys().join("auth.pub.hex"), KEY).unwrap();
        assert!(layout_server(&layout, &[]).is_ok());
        std::fs::write(layout.keys().join("viewer.token"), "v4.public.x\n").unwrap();
        assert!(layout_server(&layout, &args(&["--root", "ignored"])).is_ok());
    }

    #[tokio::test]
    async fn a_layout_server_serves_its_local_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = layout_in(tmp.path());
        let listen = free_listen();
        let d = tmp.path().display();
        let server = layout_server(
            &layout,
            &args(&[
                "--listen", &listen,
                "--allow-host", "ur-test.lan",
                "--designer-dir", &format!("{d}/designer-x"),
                "--stage-repo", &format!("{d}/stage-x"),
                "--scratch-root", &format!("{d}/scratch-x"),
            ]),
        )
        .unwrap();
        let task = tokio::spawn(server.run_async());
        assert_eq!(get(&listen, "/local/paths", "localhost").await, 200);
        assert_eq!(get(&listen, "/local/diskfree", "localhost").await, 200);
        assert_eq!(get(&listen, "/local/designer", "localhost").await, 404);
        assert_eq!(get(&listen, "/", "ur-test.lan").await, 200);
        assert_eq!(get(&listen, "/", "evil.example").await, 421);
        assert_eq!(get(&listen, "/api/v1/jobs", "localhost").await, 502);
        task.abort();
    }

    #[test]
    fn explicit_flags_without_a_value_or_unknown_are_usage_errors() {
        for flag in ["--config", "--allow-host", "--listen", "--socket"] {
            assert!(matches!(explicit_server(&args(&[flag])), Err(UsageError::Missing(_))), "{flag}");
        }
        assert!(matches!(
            explicit_server(&args(&["--socket", "/x.sock", "--root", "/r"])),
            Err(UsageError::Unknown(_))
        ));
        assert!(matches!(
            explicit_server(&args(&["--socket", "/x.sock", "--listen", "nowhere"])),
            Err(UsageError::Other(_))
        ));
        assert!(matches!(
            explicit_server(&args(&["--config", "/nonexistent/web.toml"])),
            Err(UsageError::Other(_))
        ));
    }

    #[test]
    fn an_explicit_config_with_an_unknown_key_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("web.toml");
        std::fs::write(&cfg, "cors_origin = \"https://example.com\"\n").unwrap();
        assert!(matches!(
            explicit_server(&args(&["--config", cfg.to_str().unwrap()])),
            Err(UsageError::Other(_))
        ));
        assert!(matches!(check_config(&args(&[cfg.to_str().unwrap()])), Err(UsageError::Other(_))));
        std::fs::write(&cfg, "").unwrap();
        assert!(check_config(&args(&[cfg.to_str().unwrap()])).is_ok());
        assert!(matches!(check_config(&[]), Err(UsageError::Missing(_))));
    }

    #[tokio::test]
    async fn an_explicit_server_proxies_and_has_no_local_reads() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("web.toml");
        let listen = free_listen();
        std::fs::write(&cfg, "listen = \"127.0.0.1:1\"\n").unwrap();
        let sock = tmp.path().join("api.sock");
        let server = explicit_server(&args(&[
            "--config", cfg.to_str().unwrap(),
            "--listen", &listen,
            "--socket", sock.to_str().unwrap(),
            "--allow-host", "ur-test.lan",
        ]))
        .unwrap();
        let task = tokio::spawn(server.run_async());
        assert_eq!(get(&listen, "/local/diskfree", "localhost").await, 404);
        assert_eq!(get(&listen, "/api/v1/jobs", "ur-test.lan").await, 502);
        task.abort();
    }

    #[test]
    fn serve_refuses_a_positional_path() {
        assert!(matches!(serve(&args(&["/var/lib/dispatcher"])), Err(UsageError::Other(_))));
    }

    #[test]
    fn parse_flag_takes_both_spellings() {
        assert_eq!(parse_flag(&args(&["--root", "/a"]), "--root").as_deref(), Some("/a"));
        assert_eq!(parse_flag(&args(&["--root=/b"]), "--root").as_deref(), Some("/b"));
        assert_eq!(parse_flag(&args(&["--rooted", "/c"]), "--root"), None);
        assert_eq!(parse_flag(&args(&["--root"]), "--root"), None);
    }
}
