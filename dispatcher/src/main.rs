use std::path::{Path, PathBuf};
use std::process::ExitCode;

use autobuilder_api::Role;
use dispatcher::{
    Daemon, DemoWorkerArgs, Error, FilesystemPublisher, SqliteStateStore, build_sweep_plan,
    cache_root_for, check_all, estimate_bytes, fmt_bytes, load_config, reconcile_all,
    reconcile_sets_all, retract_package_nvra, run_demo_worker, run_sweep, signer_from_seed_hex,
    sweep_cache, sync_all,
};
use dispatcher::Topology;
use time::OffsetDateTime;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    // Before anything dispatches: `init --help` used to provision.
    if args.iter().skip(1).any(|a| matches!(a.as_str(), "help" | "--help" | "-h")) {
        println!("{}", help(&exe));
        return ExitCode::SUCCESS;
    }
    if let Err(msg) = check_flags(&args) {
        eprintln!("{exe}: {msg}; see `{exe} --help`");
        return ExitCode::from(2);
    }

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "init" => init(&args),
        "subids" => subids(&args),
        "check-config" => check_config(&args),
        "serve" => serve(&args),
        "worker" => worker(&args),
        "token-mint" => token_mint(&args),
        "stage-repo" => stage_repo(&args),
        "base-sync" => base_sync(&args),
        "federation-gc" => federation_gc(&args),
        "gc" => gc(&args),
        "reconcile-pins" => reconcile_pins(&args),
        "" => {
            eprintln!(
                "{exe}: no subcommand. usage: {exe} <init|subids|serve|worker|check-config|token-mint|stage-repo|base-sync|federation-gc|gc|reconcile-pins|version>"
            );
            return ExitCode::from(2);
        }
        other => {
            eprintln!(
                "{exe}: unknown subcommand '{other}'. usage: {exe} <init|subids|serve|worker|check-config|token-mint|stage-repo|base-sync|federation-gc|gc|reconcile-pins|version>"
            );
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{exe}: {e}");
            ExitCode::from(1)
        }
    }
}

/// The flags each subcommand takes, as (flags with a value, switches).
/// `--root` is the test-harness re-root every subcommand accepts.
fn known_flags(cmd: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match cmd {
        "init" | "check-config" | "serve" | "federation-gc" => (&[], &[]),
        "subids" => (&["--user", "--count"], &[]),
        "base-sync" => (&[], &["--force"]),
        "gc" => (&[], &["--dry-run"]),
        "reconcile-pins" => (&[], &["--check", "--dry-run"]),
        "token-mint" => (
            &["--role", "--sub", "--name", "--email", "--exp-secs", "--auth-key-hex"],
            &[],
        ),
        "stage-repo" => (
            &["--stage-repo", "--name", "--version", "--release", "--arch"],
            &["--dry-run"],
        ),
        _ => return None,
    })
}

/// Refuse an unknown flag or a stray positional before a subcommand runs: a
/// typo must never fall through to a state-changing default.
fn check_flags(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.get(1) else { return Ok(()) };
    let Some((valued, switches)) = known_flags(cmd) else {
        return Ok(());
    };
    let mut it = args.iter().skip(2).peekable();
    if cmd == "stage-repo" && it.peek().is_some_and(|a| !a.starts_with('-')) {
        it.next();
    }
    while let Some(a) = it.next() {
        let name = a.split_once('=').map_or(a.as_str(), |(n, _)| n);
        if name == "--root" || valued.contains(&name) {
            if !a.contains('=') && it.next().is_none() {
                return Err(format!("{cmd}: {name} needs a value"));
            }
        } else if !switches.contains(&a.as_str()) {
            return Err(format!("{cmd}: unexpected argument '{a}'"));
        }
    }
    Ok(())
}

fn help(exe: &str) -> String {
    format!(
        "{exe} -- the Ur Project dispatcher daemon and its admin commands

usage: {exe} <command> [options]

Run every command as the service account: sudo -u dispatch {exe} ...
Paths are fixed: /etc/dispatcher, /var/lib/dispatcher, /run/dispatcher.

First run (dispatcher-init.service runs both):
  subids [--user NAME] [--count N]
                  add a /etc/subuid and /etc/subgid range (root only)
  init            mint keys, write topology.toml from /etc/pkg/repos.d, pin
                  trust roots, lay down the dev registry; idempotent

Daemon:
  serve           the build orchestrator (dispatcher.service)
  check-config    load dispatch.toml and the topology, print ok or the error

Tokens:
  token-mint --role ROLE --sub ID [--name NAME --email EMAIL] [--exp-secs N]
                  print a PASETO token on stdout; the summary goes to stderr
      --role      admin     everything
                  operator  builds: submit, rebuild, converge, cancel
                  curator   designer approvals: proposals, blocks
                  submitter files into closures it created, approves nothing
                  viewer    read-only (dispatch-web token box)
                  signer, tester  machine roles
                  operator and curator do not imply each other; default admin
      --sub       who the token is for (default dev)
      --name, --email
                  the git author of promotions a curator/admin token approves
      --exp-secs  lifetime in seconds (default 8640000, 100 days)
      e.g. umask 077; sudo -u dispatch {exe} token-mint --role operator \\
               --sub \"$USER\" > ~/.config/dispatch/token

Federated floor:
  base-sync [--force]
                  mirror every federated repo's metadata now (the daemon also
                  polls); payloads stay on-demand
  federation-gc   reap unreferenced blobs from the upstream cache

Maintenance:
  gc [--dry-run]  reap stale job work trees and logs
  reconcile-pins [--check|--dry-run]
  stage-repo retract --stage-repo R --name N --version V --release N --arch A [--dry-run]
  version"
    )
}

fn print_version() -> Result<(), Error> {
    println!("dispatch {}", version_stamp::VERSION);
    Ok(())
}

/// The deployment layout for this invocation.
///
/// `--root` is the hidden test-harness escape hatch that re-roots the whole
/// FHS tree; see `deploy-env`. Deployed invocations pass nothing.
fn layout_of(args: &[String]) -> deploy_env::Layout {
    deploy_env::Layout::from_root_arg(parse_flag(args, "--root").map(PathBuf::from))
}

/// `dispatch init` -- first-run provisioning, run by dispatcher-init.service.
///
/// Everything a packaged node needs before `dispatch serve` can build: the
/// per-machine secrets (which cannot ship in a package; `install.md` routes
/// exactly this case to "systemd / service first-run"), a topology that
/// federates the host's own repos, their pinned roots, and designer's token.
/// There is no `make init` on a packaged node, so nothing else does this.
///
/// Idempotent by construction: every step skips what already exists, so a
/// re-run never rotates a live key or rewrites a live topology. Rotation is a
/// deliberate `rm` plus a re-run, which is also how revocation works.
fn init(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let keys = layout.keys();

    create_dir(&keys, 0o700)?;
    create_dir(&layout.state(), 0o750)?;

    // The PASETO verification key every *-api binary reads. Its public half
    // is the only part that leaves this directory.
    //
    // Derived from the seed on EVERY run, not just when minting. The two
    // used to be written independently -- `make init` produced one from an
    // openssl keypair, this produced the other -- so a keys dir could hold
    // halves of two different pairs under names that imply they match.
    // Every token then verified as a forgery. Public data, so rewriting it
    // is safe; the seed is what must never be regenerated.
    let auth = keys.join("auth.seed");
    mint_seed(&auth, None)?;
    write_derived_pubkey(&auth, &keys.join("auth.pub.hex"))?;

    // The image-store signing seed. Distinct from every repo key on
    // purpose: a repo key attests "this package is what the build
    // produced", this one attests "this artifact is what the composition
    // produced", and one key for both would let a compromise of either
    // surface forge the other. See docs/design/image-store.md.
    //
    // Its public half is written out because verifying a published image is
    // something a consumer does off this host, and asking them to derive it
    // from a seed they must never see is not a workable instruction.
    let images = keys.join(format!("{}.seed", dispatcher::IMAGE_SIGNING_KEY));
    mint_seed(&images, None)?;
    write_derived_pubkey(&images, &keys.join("images.pub.hex"))?;

    let pkg_repos = dispatcher::read_pkg_repos(&pkg_repos_dir(&layout))?;
    seed_topology(&layout, &pkg_repos)?;
    derive_repo_pubkeys(&layout)?;
    seed_trust_roots(&layout, &pkg_repos)?;
    seed_registry_manifest(&layout)?;
    seed_registry_git(&layout)?;
    mint_designer_token(&layout)?;
    seed_license_reference(&layout);
    check_seeded_config(&layout)?;

    println!("dispatch init: ok ({})", keys.display());
    Ok(())
}

/// The SPDX texts license-api and the worker read. Best effort: a node
/// without network still finishes init, and the operator re-runs
/// `license-api seed-reference` later. A re-rooted init is a staging or
/// test tree, which must not reach the network.
fn seed_license_reference(layout: &deploy_env::Layout) {
    if layout.prefix().is_some() {
        return;
    }
    let status = std::process::Command::new("license-api")
        .args(["seed-reference", "--if-empty"])
        .status();
    match status {
        Ok(st) if st.success() => {}
        Ok(st) => eprintln!(
            "dispatch init: warning: license-api seed-reference {st}; license scans \
             match only the bundled texts until it is re-run"
        ),
        Err(e) => eprintln!(
            "dispatch init: warning: run license-api seed-reference: {e}; license scans \
             match only the bundled texts until it is run"
        ),
    }
}

fn pkg_repos_dir(layout: &deploy_env::Layout) -> PathBuf {
    match layout.prefix() {
        None => PathBuf::from("/etc/pkg/repos.d"),
        Some(root) => root.join("etc/pkg/repos.d"),
    }
}

const TOPOLOGY_HEADER: &str = "# Machine-written. Edited through the layout API, not by hand.\n";

/// Write the default topology unless one with content is already there.
///
/// An existing topology is the operator's (or the layout API's), so it is
/// never touched. An empty one is what an earlier `dispatch init` left, and a
/// node with no repos cannot build anything, so that is filled in.
fn seed_topology(
    layout: &deploy_env::Layout,
    pkg_repos: &[dispatcher::PkgRepo],
) -> Result<(), Error> {
    let path = layout.topology();
    if let Ok(text) = std::fs::read_to_string(&path) {
        let parsed = toml::from_str::<Topology>(&text).map_err(|e| Error::ConfigInvalid {
            message: format!("{}: {e}", path.display()),
        })?;
        if !parsed.registries.is_empty() || !parsed.stage_repos.is_empty() {
            println!("dispatch init: {} exists -- left untouched", path.display());
            return Ok(());
        }
    }
    let Some(topology) = dispatcher::default_topology(layout, pkg_repos) else {
        println!(
            "dispatch init: no enabled repo in {} has a url and a tuf_root -- nothing to \
             federate, so the topology is empty; add repos through the layout API",
            pkg_repos_dir(layout).display()
        );
        if !path.exists() {
            write_private(&path, TOPOLOGY_HEADER.as_bytes(), 0o600)?;
        }
        return Ok(());
    };
    topology.validate()?;

    // Minted before the topology names the repo, so an interrupted run can
    // never leave a Dev that the next run's "exists" check skips unkeyed.
    mint_seed(&dispatcher::signing_key_path(&layout.keys(), dispatcher::DEV_REPO), None)?;

    for repo in &topology.stage_repos {
        if repo.url.is_none() {
            // A skeleton, so a never-published repo reads as empty rather
            // than as a directory that is not a repo.
            create_dir(&repo.root.join("metadata"), 0o755)?;
            create_dir(&repo.root.join("pkgs"), 0o755)?;
        } else if let Some(parent) = repo.root.parent() {
            create_dir(parent, 0o755)?;
        }
    }
    create_dir(&dispatcher::registry_dir(layout).join("recipes"), 0o750)?;

    let body = toml::to_string_pretty(&topology).map_err(|e| Error::ConfigInvalid {
        message: format!("serialize topology: {e}"),
    })?;
    let tmp = path.with_extension("toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, format!("{TOPOLOGY_HEADER}\n{body}").as_bytes(), 0o600)?;
    std::fs::rename(&tmp, &path).map_err(|e| Error::ConfigInvalid {
        message: format!("rename onto {}: {e}", path.display()),
    })?;
    let federated: Vec<&str> = topology
        .stage_repos
        .iter()
        .filter(|s| s.url.is_some())
        .map(|s| s.name.as_str())
        .collect();
    let floor = topology.stage_repos[0].buildroot_repo.as_deref().unwrap_or_default();
    println!(
        "dispatch init: wrote {} -- {} floors on {floor}; federated on demand: {}",
        path.display(),
        dispatcher::DEV_REPO,
        federated.join(", "),
    );
    Ok(())
}

/// `<repo>.pub.hex` beside each native repo's seed, rewritten every run like
/// `auth.pub.hex`: a composition names it as `trust_key_file`, and reading
/// the key out of a TUF root by hand is not a workable instruction.
fn derive_repo_pubkeys(layout: &deploy_env::Layout) -> Result<(), Error> {
    let Ok(text) = std::fs::read_to_string(layout.topology()) else {
        return Ok(());
    };
    let parsed = toml::from_str::<Topology>(&text).map_err(|e| Error::ConfigInvalid {
        message: format!("{}: {e}", layout.topology().display()),
    })?;
    let keys = layout.keys();
    for repo in parsed.stage_repos.iter().filter(|r| r.url.is_none()) {
        let seed = dispatcher::signing_key_path(&keys, &repo.name);
        if seed.is_file() {
            write_derived_pubkey(&seed, &keys.join(format!("{}.pub.hex", repo.name)))?;
        }
    }
    Ok(())
}

/// Pin each federated repo's trust root from the `pkg` client's copy.
///
/// The alternative is fetching the root from the peer, which pins a root
/// over the very channel the pin exists to authenticate -- trust-on-first-use
/// dressed up as provisioning. `/etc/pkg` got its copy through the same path
/// that put the OS on the disk, so it is the anchor to inherit.
///
/// Only fills gaps: an existing pin is never overwritten, because replacing a
/// trust anchor is exactly the move an attacker wants and an operator who
/// pinned something else meant it. A repo with no matching drop-in is skipped
/// and named -- `base-sync` will fail loudly on it later rather than sync
/// unverified.
fn seed_trust_roots(
    layout: &deploy_env::Layout,
    pkg_repos: &[dispatcher::PkgRepo],
) -> Result<(), Error> {
    let Ok(text) = std::fs::read_to_string(layout.topology()) else {
        return Ok(());
    };
    let Ok(parsed) = toml::from_str::<Topology>(&text) else {
        return Ok(());
    };
    for repo in parsed.stage_repos.iter().filter(|r| r.url.is_some()) {
        let dest = repo.trust_root_path.as_path();
        if dest.as_os_str().is_empty() || dest.exists() {
            continue;
        }
        let Some(src) = dispatcher::pkg_root_for(layout, pkg_repos, repo).filter(|p| p.is_file())
        else {
            println!(
                "dispatch init: {} has no pinned root in {} -- install the peer's root at {} \
                 before base-sync",
                repo.name,
                pkg_repos_dir(layout).display(),
                dest.display(),
            );
            continue;
        };
        if let Some(parent) = dest.parent() {
            create_dir(parent, 0o755)?;
        }
        std::fs::copy(&src, dest).map_err(|e| Error::ConfigInvalid {
            message: format!("copy {} -> {}: {e}", src.display(), dest.display()),
        })?;
        println!("dispatch init: pinned {} trust root from {}", repo.name, src.display());
    }
    Ok(())
}

/// An empty `registry.toml` for the `dev` registry init laid down. Every
/// reconcile and converge pass loads it, and a missing one errors on each
/// tick -- a registry with no recipes yet is a valid state, not an absent
/// one. Written whenever the checkout exists without one, so a node seeded
/// before this step heals on the next run; an existing file is the
/// registry's own and is never touched.
fn seed_registry_manifest(layout: &deploy_env::Layout) -> Result<(), Error> {
    let dir = dispatcher::registry_dir(layout);
    let path = dir.join("registry.toml");
    if !dir.is_dir() || path.exists() {
        return Ok(());
    }
    let body = "[registry]\nname = \"dev\"\ndescription = \"This node's own recipes\"\n";
    let tmp = dir.join("registry.toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, body.as_bytes(), 0o644)?;
    std::fs::rename(&tmp, &path).map_err(|e| Error::ConfigInvalid {
        message: format!("rename onto {}: {e}", path.display()),
    })?;
    println!("dispatch init: wrote {}", path.display());
    Ok(())
}

/// Make the `dev` registry a git repository with its manifest committed, so
/// designer's default `git = "auto"` records every promotion as a commit.
/// Without it promotions landed with no history at all. A missing git is a
/// warning, not a failure: the registry still works, it just has no log.
fn seed_registry_git(layout: &deploy_env::Layout) -> Result<(), Error> {
    let dir = dispatcher::registry_dir(layout);
    if !dir.join("registry.toml").is_file() || dir.join(".git").exists() {
        return Ok(());
    }
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["-c", "user.name=Ur Project dispatcher", "-c", "user.email=dispatch@localhost"])
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
    };
    let steps: [&[&str]; 3] = [
        &["init", "-q", "-b", "main"],
        &["add", "registry.toml"],
        &["commit", "-q", "-m", "dev registry: empty, from dispatch init"],
    ];
    for step in steps {
        match git(step) {
            Ok(st) if st.success() => {}
            Ok(st) => {
                return Err(Error::ConfigInvalid {
                    message: format!("git {} in {}: {st}", step[0], dir.display()),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!(
                    "dispatch init: warning: git is not installed, so {} is not a git \
                     repository and promotions into it keep no history; install git and \
                     re-run `dispatch init`",
                    dir.display()
                );
                return Ok(());
            }
            Err(e) => {
                return Err(Error::ConfigInvalid {
                    message: format!("run git: {e}"),
                });
            }
        }
    }
    println!("dispatch init: {} is a git repository", dir.display());
    Ok(())
}

/// The operator token designer, designer-mcp and upstream-watcher present to
/// the dispatcher. Operator, not admin: it submits builds and approves
/// nothing. Ten years, because nothing refreshes it and a lapse stops the
/// whole designer loop.
fn mint_designer_token(layout: &deploy_env::Layout) -> Result<(), Error> {
    let path = layout.key_file("designer.token");
    if path.exists() {
        println!("dispatch init: {} exists -- left untouched", path.display());
        return Ok(());
    }
    let seed = dispatch_token::keyfile::resolve_signing_seed(&layout.keys())
        .map_err(|message| Error::ConfigInvalid { message })?;
    let token =
        dispatch_token::mint_identified(&seed, Role::Operator, "designer", None, None, 315_360_000)
            .map_err(|e| Error::ConfigInvalid {
                message: format!("mint designer.token: {e}"),
            })?;
    write_private(&path, format!("{token}\n").as_bytes(), 0o600)?;
    println!("dispatch init: minted {}", path.display());
    Ok(())
}

/// Load the config the daemon will, so a bad first run fails this unit
/// rather than every start of dispatcher.service after it. Skipped when
/// tmpfiles has not placed dispatch.toml -- init does not author /etc.
fn check_seeded_config(layout: &deploy_env::Layout) -> Result<(), Error> {
    let file = layout.config_file("dispatch.toml");
    if !file.is_file() {
        println!("dispatch init: {} absent -- config check skipped", file.display());
        return Ok(());
    }
    load_config(layout)?;
    println!("dispatch init: config ok");
    Ok(())
}

/// `dispatch subids` -- grant the service account a subordinate uid and gid
/// range. Run as root by dispatcher-init.service, ahead of `dispatch init`.
///
/// pkg-build's install phase maps a multi-range user namespace and refuses to
/// run without a range for the user building. sysusers.d can create the
/// account but never its ranges -- /etc/subuid is shadow-utils' file, not
/// systemd's -- so no package can carry them, and first-run is where they come
/// from. `--user` (default `dispatch`) and `--count` (default 65536) match the
/// Makefile's `provision`.
///
/// Idempotent: an existing entry is left exactly as it is, and a new range
/// starts above every range already granted rather than assuming the file is
/// empty.
fn subids(args: &[String]) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let layout = layout_of(args);
    let user = parse_flag(args, "--user").unwrap_or_else(|| "dispatch".to_string());
    let count = match parse_flag(args, "--count") {
        None => 65536,
        Some(c) => c
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::ConfigInvalid {
                message: format!("--count {c:?} is not a positive number"),
            })?,
    };
    for name in ["subuid", "subgid"] {
        let path = match layout.prefix() {
            None => PathBuf::from("/etc").join(name),
            Some(root) => root.join("etc").join(name),
        };
        let (existing, absent) = match std::fs::read_to_string(&path) {
            Ok(text) => (text, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (String::new(), true),
            Err(e) => {
                return Err(Error::ConfigInvalid {
                    message: format!("read {}: {e}", path.display()),
                });
            }
        };
        let Some(entry) = subid_entry(&existing, &user, count) else {
            println!("dispatch subids: {} already grants {user} a range", path.display());
            continue;
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::ConfigInvalid {
                message: format!("create {}: {e}", parent.display()),
            })?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(&path)
            .map_err(|e| Error::ConfigInvalid {
                message: format!("open {}: {e}", path.display()),
            })?;
        // open's mode is masked by the umask; rootless tools read these as the user.
        if absent {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o644)).map_err(|e| {
                Error::ConfigInvalid {
                    message: format!("chmod 644 on {}: {e}", path.display()),
                }
            })?;
        }
        let sep = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
        writeln!(f, "{sep}{entry}").map_err(|e| Error::ConfigInvalid {
            message: format!("append to {}: {e}", path.display()),
        })?;
        println!("dispatch subids: {} grants {entry}", path.display());
    }
    Ok(())
}

/// The line granting `user` a range in a subuid or subgid file that holds
/// `existing`, or `None` when the user already has an entry.
fn subid_entry(existing: &str, user: &str, count: u64) -> Option<String> {
    let mut next = 100_000u64;
    for line in existing.lines() {
        let mut parts = line.trim().splitn(3, ':');
        let name = parts.next().unwrap_or("");
        if name == user && line.contains(':') {
            return None;
        }
        if let (Some(Ok(start)), Some(Ok(len))) = (
            parts.next().map(str::parse::<u64>),
            parts.next().map(str::parse::<u64>),
        ) {
            next = next.max(start + len);
        }
    }
    Some(format!("{user}:{next}:{count}"))
}

fn create_dir(path: &Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).map_err(|e| Error::ConfigInvalid {
        message: format!("create {}: {e}", path.display()),
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
        Error::ConfigInvalid {
            message: format!("chmod {} on {}: {e}", mode, path.display()),
        }
    })
}

/// Write `bytes` to `path` at `mode`, creating it 0600-first so the secret
/// is never briefly world-readable between create and chmod.
fn write_private(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| Error::ConfigInvalid {
            message: format!("create {}: {e}", path.display()),
        })?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| Error::ConfigInvalid {
            message: format!("write {}: {e}", path.display()),
        })
}

/// Write the hex public key derived from the seed at `seed_path`, replacing
/// whatever is there. Keeps the pair consistent by construction.
fn write_derived_pubkey(seed_path: &Path, pub_path: &Path) -> Result<(), Error> {
    let seed = std::fs::read_to_string(seed_path)
        .map_err(|e| Error::ConfigInvalid {
            message: format!("read {}: {e}", seed_path.display()),
        })?
        .trim()
        .to_string();
    let sk = pkg_sign::PrivateKey::from_seed_hex(&seed).map_err(|e| Error::ConfigInvalid {
        message: format!("{}: {e}", seed_path.display()),
    })?;
    let hex = pkg_sign::encode_pubkey(&sk.public_key());
    repo_layout::atomic_write(pub_path, hex.as_bytes()).map_err(|e| Error::ConfigInvalid {
        message: format!("write {}: {e}", pub_path.display()),
    })?;
    println!("dispatch init: {} derived from {}", pub_path.display(), seed_path.display());
    Ok(())
}

/// Mint an Ed25519 seed at `path` unless it already exists, optionally
/// writing its hex public key alongside.
fn mint_seed(path: &Path, pubkey_path: Option<&Path>) -> Result<(), Error> {
    if path.exists() {
        println!("dispatch init: {} exists -- left untouched", path.display());
        return Ok(());
    }
    let (pk, sk) = pkg_sign::generate();
    write_private(path, hex::encode(*sk.to_bytes()).as_bytes(), 0o600)?;
    println!("dispatch init: minted {}", path.display());
    if let Some(pubpath) = pubkey_path {
        // The public half is not a secret, but it lives in the same gated
        // directory so a single `rm -rf keys/` retires the pair together.
        write_private(pubpath, pkg_sign::encode_pubkey(&pk).as_bytes(), 0o644)?;
        println!("dispatch init: wrote {}", pubpath.display());
    }
    Ok(())
}

fn check_config(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let mut cfg = load_config(&layout)?;
    if !cfg.state_dir.is_dir() {
        return Err(Error::ConfigInvalid {
            message: format!("state_dir {} is not a directory", cfg.state_dir.display()),
        });
    }
    dispatcher::overlay_trust_keys(&mut cfg.stage_repos, cfg.trust_key_dir.as_deref())?;
    dispatcher::PasetoTokenVerifier::from_hex_key(&cfg.auth_verify_key_hex)?;
    println!("ok: {}", layout.config_file("dispatch.toml").display());
    Ok(())
}

/// Install the per-distro probe build-flag policy, once per process,
/// before any build runs.
///
/// `/etc/dispatcher/probes.toml` is the policy; tmpfiles seeds it from the
/// factory copy on install, and the distro owns it thereafter. An absent
/// file falls back to the compiled-in reference default, which is the same
/// text the factory ships -- so a tree whose /etc was wiped still builds
/// identically. A present-but-malformed file is a hard error: a broken
/// policy must never silently degrade to the default. See
/// docs/design/probe-config.md.
fn activate_probe_policy(layout: &deploy_env::Layout) -> Result<(), Error> {
    let probes = layout.config_file("probes.toml");
    let source = if probes.exists() {
        let policy =
            autobuilder_core::ProbePolicy::load(&probes).map_err(|e| Error::ConfigInvalid {
                message: format!("probes.toml: {e}"),
            })?;
        if !autobuilder_core::ProbePolicy::set_active(policy) {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "probes.toml: {} was not installed because probe policy {} was already active; refusing to start",
                    probes.display(),
                    autobuilder_core::ProbePolicy::active().fingerprint()
                ),
            });
        }
        probes.display().to_string()
    } else {
        "builtin default".to_string()
    };
    // Provenance: the policy file is not in version control, so record
    // its content hash in the build log -- the audit trail naming which
    // flag contract produced this build. (Embedding it in the pkg-meta
    // wire format is a separate, larger change; see probe-config.md.)
    println!(
        "probe policy: {} ({source})",
        autobuilder_core::ProbePolicy::active().fingerprint()
    );
    Ok(())
}

fn serve(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let cfg = load_config(&layout)?;
    activate_probe_policy(&layout)?;
    // The daemon persists topology mutations, so hand it the topology
    // path -- /etc stays read-only to the dispatch user.
    let daemon = Daemon::from_config(cfg, Some(layout.topology()))?.with_sysconf_dir(layout.sysconf());
    daemon.run()
}

/// `worker --job <id>` subcommand body; [`run_demo_worker`] runs the job.
fn worker(args: &[String]) -> Result<(), Error> {
    let job_id = parse_flag(args, "--job").ok_or_else(|| Error::ConfigInvalid {
        message: "worker requires --job <id>".into(),
    })?;
    let layout = layout_of(args);

    println!(
        "dispatch worker: job_id={job_id} config={}",
        layout.config_file("dispatch.toml").display()
    );
    activate_probe_policy(&layout)?;
    run_demo_worker(DemoWorkerArgs { job_id, layout })
}

/// `base-sync` subcommand body. Mirror every `[[stage_repos]]` entry
/// that declares a `url` (a remote/federated base) into its local
/// `root`: TUF-verify the upstream against its pinned `1.root.json`,
/// then copy the signed `pkgs/`+`data/` bytes verbatim. The build path
/// then floors/overlays on the mirror as an ordinary local repo.
///
/// Usage:
///
/// ```text
/// dispatch base-sync [--config <path>]
/// ```
fn base_sync(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let force = args.iter().any(|a| a == "--force");
    let cfg = load_config(&layout)?;
    let report = sync_all(&cfg, force)?;
    for r in &report.repos {
        if r.up_to_date {
            println!("base-sync {}: up to date at v{} (no fetch)", r.name, r.timestamp_version);
            continue;
        }
        println!(
            "base-sync {}: v{}, {} manifest(s), {} blob(s) fetched ({}), {} reused, {} left for builds to fetch, {} skipped (debug/doc/lang), from {}",
            r.name,
            r.timestamp_version,
            r.manifests,
            r.blobs_fetched,
            fmt_bytes(r.bytes_fetched),
            r.blobs_reused,
            r.blobs_deferred,
            r.skipped,
            r.url,
        );
        if r.validate_missing != 0 || r.validate_orphan != 0 {
            return Err(Error::BaseSync {
                message: format!(
                    "mirror {} failed validation: {} missing payload blob(s), {} orphan blob(s)",
                    r.name, r.validate_missing, r.validate_orphan
                ),
            });
        }
    }
    for f in &report.failures {
        eprintln!("base-sync {}: FAILED ({}): {}", f.name, f.url, f.message);
    }
    println!("base-sync: {} repo(s) mirrored and validated", report.repos.len());
    // Every remote is attempted, so the successes above are real; still exit
    // non-zero, or a scripted sync reports success while a base went stale.
    if !report.failures.is_empty() {
        return Err(Error::BaseSync {
            message: format!(
                "{} of {} remote base(s) failed to sync: {}",
                report.failures.len(),
                report.failures.len() + report.repos.len(),
                report.failures.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", "),
            ),
        });
    }
    Ok(())
}

/// `federation-gc` subcommand body. Sweep the upstream blob cache
/// (`<cache_dir>/upstream`) once: reap blobs no upstream view
/// references (unreferenced past the `[federation].retention_days` grace, or
/// oldest-first under the disk-pressure floor). The manual trigger for the
/// daemon's periodic federation GC.
///
/// Usage:
///
/// ```text
/// dispatch federation-gc [--config <path>]
/// ```
fn federation_gc(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let cfg = load_config(&layout)?;
    let cache_root = cache_root_for(&cfg.cache_dir);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let report = sweep_cache(&cache_root, &cfg.federation, now)?;
    println!(
        "federation-gc: reaped {} cache blob(s), {}",
        report.blobs_removed,
        fmt_bytes(report.bytes_reclaimed)
    );
    Ok(())
}

/// `gc [--dry-run]` subcommand body. Reclaims stale builder work
/// dirs and logs under the config's `state_dir`, applying the same
/// [`dispatcher::GcConfig`] policy the daemon's background sweep uses.
/// The operator escape hatch: runs regardless of `gc.enabled`, so a
/// disabled-auto-GC host can still reclaim on demand.
///
/// Usage:
///
/// ```text
/// dispatch gc --config <path> [--dry-run]
/// ```
fn gc(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let cfg = load_config(&layout)?;
    let store = SqliteStateStore::open(&cfg.state_dir)?;
    let now = OffsetDateTime::now_utc();

    if dry_run {
        let plan = build_sweep_plan(&store, &cfg.state_dir, &cfg.work_root(), &cfg.gc, now)?;
        println!(
            "gc --dry-run: would remove {} work dir(s), {} log(s), ~{}",
            plan.work_dirs.len(),
            plan.logs.len(),
            fmt_bytes(estimate_bytes(&plan))
        );
        for d in &plan.work_dirs {
            println!("  work {}", d.display());
        }
        for l in &plan.logs {
            println!("  log  {}", l.display());
        }
    } else {
        let report = run_sweep(&store, &cfg.state_dir, &cfg.work_root(), &cfg.gc, now)?;
        println!(
            "gc: removed {} work dir(s), {} log(s), {}",
            report.work_dirs_removed,
            report.logs_removed,
            fmt_bytes(report.bytes_reclaimed)
        );
    }
    Ok(())
}

/// `reconcile-pins [--check]` subcommand. Brings each registry's primary
/// stage repo's `metadata/provisional_pins.json` in line with the registry's
/// current pins -- the same level-triggered pass the daemon runs on the
/// convergence interval, on demand.
///
/// Default (apply): re-issues the pointer for every primary repo that has
/// drifted, leaving in-sync repos untouched; reports counts. Needs each stage
/// repo's signing key (it writes a TUF target).
///
/// `--check` (alias `--dry-run`): read-only. Reports which repos drifted and,
/// per repo, which names changed (`observed -> desired`), and exits non-zero
/// if any drift is found -- usable as a monitoring / CI gate. Needs no signer.
///
/// Usage:
///
/// ```text
/// dispatch reconcile-pins --config <path> [--check]
/// ```
fn reconcile_pins(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let check = args.iter().any(|a| a == "--check" || a == "--dry-run");
    let cfg = load_config(&layout)?;

    if check {
        let report = check_all(&cfg);
        for repo in &report.repos {
            println!(
                "{} ({}): {} change(s)",
                repo.stage_repo,
                repo.registry,
                repo.changes.len()
            );
            for c in &repo.changes {
                println!(
                    "  {}  {} -> {}",
                    c.name,
                    fmt_nvr(&c.observed),
                    fmt_nvr(&c.desired)
                );
            }
        }
        println!(
            "reconcile-pins --check: {} repo(s) drifted ({} name change(s)), {} in sync, {} errored",
            report.drifted(),
            report.total_changes(),
            report.in_sync,
            report.errored
        );
        if report.drifted() > 0 {
            return Err(Error::PinsDrift {
                repos: report.drifted(),
                changes: report.total_changes(),
            });
        }
        if report.errored > 0 {
            return Err(Error::ConfigInvalid {
                message: format!("{} registry(ies) failed to load during check", report.errored),
            });
        }
        return Ok(());
    }

    // Apply: a signer-bearing publisher -- provisional_pins.json is a TUF
    // target that needs a stage key.
    let publisher = FilesystemPublisher::from_stage_repo_configs(&cfg.stage_repos)
        .with_floor_chain_edges(&cfg.stage_repos)
        .with_freshness(cfg.trust.freshness())
        .with_tuf_signers_from_configs(&cfg.stage_repos)?;
    let stats = reconcile_all(&cfg, &publisher);
    println!(
        "reconcile-pins: {} re-rolled, {} cleared, {} unchanged, {} errored",
        stats.rerolled, stats.cleared, stats.unchanged, stats.errored
    );
    let set_stats = reconcile_sets_all(&cfg, &publisher);
    println!(
        "reconcile-sets: {} published, {} unchanged, {} skipped, {} errored",
        set_stats.published, set_stats.unchanged, set_stats.skipped, set_stats.errored
    );
    let considered = stats.rerolled + stats.cleared + stats.unchanged + stats.errored;
    if considered == 0 {
        return Err(Error::ConfigInvalid {
            message: "no registry primary repos to reconcile -- check [[stage_repos]] realizes/primary".into(),
        });
    }
    if stats.errored > 0 || set_stats.errored > 0 {
        return Err(Error::ConfigInvalid {
            message: format!(
                "{} repo(s) errored during reconcile",
                stats.errored + set_stats.errored
            ),
        });
    }
    Ok(())
}

/// Render an optional `(version, release)` as `version-release`, or
/// `(absent)` when the name is missing on that side of a pin diff.
fn fmt_nvr(v: &Option<(String, u32)>) -> String {
    match v {
        Some((version, release)) => format!("{version}-{release}"),
        None => "(absent)".to_string(),
    }
}

/// Mint a PASETO v4 public token signed by an Ed25519 private key.
///
/// Dev / operator aid for the pre-`token-mint`-binary era: the spec
/// reserves a separate offline minter, but until that lands the
/// dispatcher's own binary can mint with the dev auth key (the
/// matching public half is configured as the daemon's
/// `auth_verify_key_hex`).
///
/// Usage:
///
/// ```text
/// dispatch token-mint --auth-key-hex <32-byte-seed-hex>
///                     [--role admin|operator|curator|submitter|viewer|signer|tester]
///                     [--sub <subject>]
///                     [--name <full name>] [--email <address>]
///                     [--exp-secs <N>]
/// ```
///
/// `--name` / `--email` are the human behind `--sub`. A promotion
/// commit is authored by the approver, so a curator token without them
/// cannot approve into a git-backed registry.
fn token_mint(args: &[String]) -> Result<(), Error> {
    // The seed comes from the gated keys dir by default. Passing it on the
    // command line leaks it into shell history and into `ps`, so
    // --auth-key-hex stays only for minting against a key that is not this
    // deployment's.
    let seed_hex = match parse_flag(args, "--auth-key-hex") {
        Some(s) => s,
        None => dispatch_token::keyfile::resolve_signing_seed(&layout_of(args).keys())
            .map_err(|message| Error::ConfigInvalid { message })?,
    };
    // admin, not operator. Operator and Curator are siblings in the role
    // lattice, not rungs: operator covers the build domain (submit,
    // rebuild, converge) and curator the designer-approval domain
    // (proposals, blocks). Only admin spans both, so admin is
    // the WEAKEST role that covers what this credential is for -- a
    // dashboard where someone does both. Defaulting to operator handed out
    // a token that looked fine and then 403'd on the first approval with
    // "role Operator does not satisfy required Curator". Matches the
    // Makefile's WEB_AUTH_ROLE, which already defaulted to admin.
    let role_str = parse_flag(args, "--role").unwrap_or_else(|| "admin".into());
    let sub = parse_flag(args, "--sub").unwrap_or_else(|| "dev".into());
    let exp_secs: i64 = parse_flag(args, "--exp-secs")
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|e: std::num::ParseIntError| Error::ConfigInvalid {
            message: format!("--exp-secs: {e}"),
        })?
        // 100 days. This is the operator's dashboard credential, pasted
        // into the SPA token bar by hand: the web layer forwards it to
        // license-api, cve-api and malware-api unchanged (those proxies
        // inject nothing of their own), and there is no refresh path, so
        // every lapse is a raw "token expired" on every review page. The
        // old 3600 default made that hourly. Matches the Makefile's
        // WEB_AUTH_EXP, which had already settled on this number.
        .unwrap_or(8_640_000);

    let role = match role_str.as_str() {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        "submitter" => Role::Submitter,
        "curator" => Role::Curator,
        "viewer" => Role::Viewer,
        "signer" => Role::Signer,
        "tester" => Role::Tester,
        other => {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "--role: unknown role '{other}' (admin|operator|curator|submitter|viewer|signer|tester)"
                ),
            });
        }
    };
    // A tester token's sub is the host its results are attributed to, and one
    // the ingest would refuse is a token that fails on its first report.
    if role == Role::Tester && !dispatcher::is_image_test_host_name(&sub) {
        return Err(Error::ConfigInvalid {
            message: format!(
                "--sub: a tester token names its host, and '{sub}' is not a host name \
                 (^[a-z0-9][a-z0-9.-]{{0,62}}$)"
            ),
        });
    }

    // A curator token is the author of every promotion commit it
    // approves, and git needs a name and an email for that. Optional
    // here so machine tokens are unchanged; designer refuses a
    // commit-producing call from a token that lacks them.
    let name = parse_flag(args, "--name");
    let email = parse_flag(args, "--email");
    let token = dispatch_token::mint_identified(
        &seed_hex,
        role,
        &sub,
        name.as_deref(),
        email.as_deref(),
        exp_secs,
    )
    .map_err(|e| Error::ConfigInvalid {
        message: format!("mint: {e}"),
    })?;
    // The expiry goes to stderr so `token-mint` still pipes cleanly, but an
    // operator is never surprised by a lifetime they did not choose.
    eprintln!(
        "dispatch token-mint: role={role_str} sub={sub} expires in {exp_secs}s \
         ({} days; --exp-secs to change)",
        exp_secs / 86_400
    );
    if matches!(role, Role::Curator | Role::Admin) && (name.is_none() || email.is_none()) {
        eprintln!(
            "  warning: no --name/--email, so this token cannot approve a promotion \
             into a git-backed registry (the commit would have no author)"
        );
    }
    // The lattice is not a ladder, and finding that out from a 403 in the
    // middle of an approval is a poor way to learn it.
    if !matches!(role, Role::Admin | Role::Tester) {
        eprintln!(
            "dispatch token-mint: note -- operator covers builds, curator covers \
             designer approvals, and neither implies the other; admin spans both"
        );
    }
    if role == Role::Submitter {
        eprintln!(
            "dispatch token-mint: note -- a submitter writes only into closures it \
             created, and approves, rejects and accepts nothing"
        );
    }
    println!("{token}");
    Ok(())
}

/// `stage-repo <subcmd>` dispatch.
///
/// Subcommands:
///   retract   Drop every `pkgs/<name>/_/<v>/<r>/<arch>/pkg-meta`
///             target from a stage repo's signed TUF metadata
///             and remove the corresponding pkg-meta files from
///             disk. Re-signs targets/snapshot/timestamp.
fn stage_repo(args: &[String]) -> Result<(), Error> {
    match args.get(2).map(String::as_str).filter(|a| !a.starts_with('-')).unwrap_or("") {
        "retract" => stage_repo_retract(args),
        "" => Err(Error::ConfigInvalid {
            message: "stage-repo requires a subcommand (retract)".into(),
        }),
        other => Err(Error::ConfigInvalid {
            message: format!("stage-repo: unknown subcommand '{other}' (retract)"),
        }),
    }
}

/// `stage-repo retract` subcommand body.
///
/// Args (all required except `--dry-run`):
///   --config <path>      dispatcher config (locates the stage repo
///                        root + signing key seed)
///   --stage-repo <name>  which stage repo to retract from
///   --name <pkg>         package name (e.g. `patch`)
///   --version <v>        package version (e.g. `2.8`)
///   --release <r>        package release (integer)
///   --arch <a>           package arch (e.g. `x86_64`)
///   --dry-run            print the matching target keys + on-disk
///                        files, then exit without writing
fn stage_repo_retract(args: &[String]) -> Result<(), Error> {
    let layout = layout_of(args);
    let stage_repo_name = parse_flag(args, "--stage-repo").ok_or_else(|| Error::ConfigInvalid {
        message: "stage-repo retract requires --stage-repo <name>".into(),
    })?;
    let name = parse_flag(args, "--name").ok_or_else(|| Error::ConfigInvalid {
        message: "stage-repo retract requires --name <pkg>".into(),
    })?;
    let version = parse_flag(args, "--version").ok_or_else(|| Error::ConfigInvalid {
        message: "stage-repo retract requires --version <v>".into(),
    })?;
    let release_str = parse_flag(args, "--release").ok_or_else(|| Error::ConfigInvalid {
        message: "stage-repo retract requires --release <r>".into(),
    })?;
    let release: u64 = release_str.parse().map_err(|e: std::num::ParseIntError| {
        Error::ConfigInvalid {
            message: format!("--release: {e}"),
        }
    })?;
    let arch = parse_flag(args, "--arch").ok_or_else(|| Error::ConfigInvalid {
        message: "stage-repo retract requires --arch <a>".into(),
    })?;
    let dry_run = args.iter().any(|a| a == "--dry-run");

    let cfg = load_config(&layout)?;
    let stage_cfg = cfg
        .stage_repos
        .iter()
        .find(|s| s.name == stage_repo_name)
        .ok_or_else(|| Error::StageRepoUnknown(stage_repo_name.clone()))?;

    if dry_run {
        let outcome = preview_retract(&stage_cfg.root, &name, &version, release, &arch)?;
        println!(
            "dry-run: would remove {} target key(s) and {} on-disk file(s) from {}",
            outcome.removed_target_keys.len(),
            outcome.removed_files.len(),
            stage_cfg.root.display(),
        );
        for key in &outcome.removed_target_keys {
            println!("  target: {key}");
        }
        for path in &outcome.removed_files {
            println!("  file:   {}", path.display());
        }
        return Ok(());
    }

    let seed_hex = stage_cfg
        .signing_key_seed_hex
        .as_ref()
        .ok_or_else(|| Error::ConfigInvalid {
            message: format!(
                "stage repo '{}' has no signing_key_seed_hex; \
                 retract requires the TUF signing key to re-sign targets/snapshot/timestamp",
                stage_cfg.name
            ),
        })?;
    let signer = signer_from_seed_hex(seed_hex)?;

    let outcome = retract_package_nvra(
        &stage_cfg.root,
        cfg.trust.freshness(),
        &signer,
        &name,
        &version,
        release,
        &arch,
    )?;
    println!(
        "retracted {} target key(s) and {} on-disk file(s) from {}",
        outcome.removed_target_keys.len(),
        outcome.removed_files.len(),
        stage_cfg.root.display(),
    );
    for key in &outcome.removed_target_keys {
        println!("  target: {key}");
    }
    for path in &outcome.removed_files {
        println!("  file:   {}", path.display());
    }
    Ok(())
}

/// Compute what `retract_package_nvra` would do without touching the
/// filesystem. Reads archive.json, filters to matching keys, and
/// returns the list. No re-sign, no remove.
fn preview_retract(
    stage_root: &std::path::Path,
    name: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Result<dispatcher::RetractOutcome, Error> {
    let targets_path = stage_root.join("metadata").join("targets.json");
    if !targets_path.exists() {
        return Err(Error::ConfigInvalid {
            message: format!(
                "no targets.json at {} (stage repo has no signed metadata)",
                targets_path.display()
            ),
        });
    }
    // targets.json no longer lists pkg-meta keys; the history index does.
    let archive_path = stage_root.join("metadata").join("archive.json");
    let archive = match std::fs::read(&archive_path) {
        Ok(bytes) => pkg_tuf::parse_target_map(&bytes).map_err(|e| Error::ConfigInvalid {
            message: format!("parse {}: {e}", archive_path.display()),
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(e) => {
            return Err(Error::ConfigInvalid {
                message: format!("read {}: {e}", archive_path.display()),
            });
        }
    };
    let prefix = format!("pkgs/{name}/");
    let suffix = format!("/{version}/{release}/{arch}/pkg-meta");
    let mut keys: Vec<String> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    for key in archive.keys() {
        if key.starts_with(&prefix) && key.ends_with(&suffix) {
            let p = stage_root.join(key);
            if p.exists() {
                files.push(p);
            }
            keys.push(key.clone());
        }
    }
    if keys.is_empty() {
        return Err(Error::ConfigInvalid {
            message: format!(
                "no targets matching {name}/_/{version}-{release}/{arch} in {}",
                archive_path.display()
            ),
        });
    }
    keys.sort();
    files.sort();
    Ok(dispatcher::RetractOutcome {
        removed_target_keys: keys,
        removed_files: files,
    })
}

/// Parse a `--flag <value>` or `--flag=<value>` argument from a
/// subcommand's argv (skips the program name + subcommand).
fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter().skip(2);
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

    fn argv(v: &[&str]) -> Vec<String> {
        std::iter::once("dispatch").chain(v.iter().copied()).map(String::from).collect()
    }

    #[test]
    fn check_flags_refuses_what_a_command_does_not_take() {
        assert!(check_flags(&argv(&["init"])).is_ok());
        assert!(check_flags(&argv(&["init", "--root", "/stage"])).is_ok());
        assert!(check_flags(&argv(&["init", "--root=/stage"])).is_ok());
        assert!(check_flags(&argv(&["init", "--force"])).is_err());
        assert!(check_flags(&argv(&["init", "stray"])).is_err());
        assert!(check_flags(&argv(&["base-sync", "--force"])).is_ok());
        assert!(check_flags(&argv(&["token-mint", "--role", "operator", "--sub=me"])).is_ok());
        assert!(check_flags(&argv(&["token-mint", "--role"])).is_err());
        assert!(check_flags(&argv(&["stage-repo", "retract", "--dry-run"])).is_ok());
        assert!(check_flags(&argv(&["worker", "--job", "j", "--config", "c"])).is_ok());
    }

    #[test]
    fn preview_retract_matches_only_the_full_pkg_meta_key() {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path();
        let meta = stage.join("metadata");
        std::fs::create_dir_all(&meta).unwrap();
        // One exact match, one same-name wrong-arch (prefix matches but
        // suffix does not), one unrelated package (neither matches).
        let t = r#"{"length": 1, "hashes": {"sha256": "aa"}}"#;
        let archive = format!(
            r#"{{"schema": 1, "targets": {{
              "pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta": {t},
              "pkgs/m4/bin/1.4.19/1/aarch64/pkg-meta": {t},
              "pkgs/bzip2/bin/1.0.8/1/x86_64/pkg-meta": {t}
            }}}}"#
        );
        std::fs::write(meta.join("targets.json"), r#"{"signed": {"targets": {}}}"#).unwrap();
        std::fs::write(meta.join("archive.json"), archive).unwrap();

        let out = preview_retract(stage, "m4", "1.4.19", 1, "x86_64").unwrap();
        assert_eq!(
            out.removed_target_keys,
            vec!["pkgs/m4/bin/1.4.19/1/x86_64/pkg-meta".to_string()]
        );
    }

    // The only test in this binary that touches the process-global policy.
    #[test]
    fn activate_probe_policy_installs_once_and_refuses_a_second_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = deploy_env::Layout::under(tmp.path());
        std::fs::create_dir_all(layout.sysconf()).unwrap();
        let policy = autobuilder_core::ProbePolicy::builtin()
            .source_text()
            .replace("\njobs = 4\n", "\njobs = 3\n");
        std::fs::write(layout.config_file("probes.toml"), &policy).unwrap();
        activate_probe_policy(&layout).unwrap();
        assert_eq!(autobuilder_core::ProbePolicy::active().jobs(), 3);
        let err = activate_probe_policy(&layout).unwrap_err().to_string();
        assert!(err.contains("already active; refusing to start"), "{err}");
    }

    #[test]
    fn preview_retract_errors_when_targets_json_is_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let err = preview_retract(tmp.path(), "m4", "1.4.19", 1, "x86_64").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }));
    }
}
