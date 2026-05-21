use std::path::PathBuf;
use std::process::ExitCode;

use autobuilder_api::{BuildMode, RecipeName, RegistryName, Role};
use dispatcher::{
    Daemon, DemoWorkerArgs, Error, RebuildArgs, RebuildWorldArgs, load_config, rebuild,
    rebuild_world, retract_package_nvra, run_demo_worker, signer_from_seed_hex,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let exe = args
        .first()
        .map(String::as_str)
        .unwrap_or("dispatch")
        .to_string();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result = match cmd {
        "version" | "-V" | "--version" => print_version(),
        "check-config" => check_config(&args),
        "serve" => serve_stub(),
        "worker" => worker(&args),
        "token-mint" => token_mint(&args),
        "stage-repo" => stage_repo(&args),
        "rebuild" => rebuild_cmd(&args),
        "rebuild-world" => rebuild_world_cmd(&args),
        "" => {
            eprintln!(
                "{exe}: no subcommand. usage: {exe} <serve|worker|check-config|token-mint|stage-repo|rebuild|rebuild-world|version>"
            );
            return ExitCode::from(2);
        }
        other => {
            eprintln!(
                "{exe}: unknown subcommand '{other}'. usage: {exe} <serve|worker|check-config|token-mint|stage-repo|rebuild|rebuild-world|version>"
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

fn print_version() -> Result<(), Error> {
    println!("dispatch {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn check_config(args: &[String]) -> Result<(), Error> {
    let path = args
        .get(2)
        .map(PathBuf::from)
        .ok_or_else(|| Error::ConfigInvalid {
            message: "check-config requires a config path".into(),
        })?;
    let cfg = load_config(&path)?;
    let _daemon = Daemon::from_config(cfg, Some(path.clone()))?;
    println!("ok: {}", path.display());
    Ok(())
}

fn serve_stub() -> Result<(), Error> {
    serve(&std::env::args().collect::<Vec<_>>())
}

fn serve(args: &[String]) -> Result<(), Error> {
    let path = args
        .iter()
        .skip(2)
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 3))
        .map(PathBuf::from)
        .or_else(|| {
            args.iter()
                .skip(2)
                .find_map(|a| a.strip_prefix("--config=").map(PathBuf::from))
        })
        .ok_or_else(|| Error::ConfigInvalid {
            message: "serve requires --config <path>".into(),
        })?;
    let cfg = load_config(&path)?;
    let daemon = Daemon::from_config(cfg, Some(path.clone()))?;
    daemon.run()
}

/// `worker --job <id> --config <path>` subcommand body.
///
/// v0: dispatches to [`run_demo_worker`] which runs the demo
/// pipeline (synthesise deterministic payload + minimal pkg-meta
/// TOML, publish through the real FilesystemPublisher). The full
/// build pipeline lands in follow-up chunks.
fn worker(args: &[String]) -> Result<(), Error> {
    let job_id = parse_flag(args, "--job").ok_or_else(|| Error::ConfigInvalid {
        message: "worker requires --job <id>".into(),
    })?;
    let config_path = parse_flag(args, "--config")
        .map(PathBuf::from)
        .ok_or_else(|| Error::ConfigInvalid {
            message: "worker requires --config <path>".into(),
        })?;

    println!("dispatch worker: job_id={job_id} config={}", config_path.display());
    run_demo_worker(DemoWorkerArgs {
        job_id,
        config_path,
    })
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
///                     [--role admin|operator|viewer|signer]
///                     [--sub <subject>]
///                     [--exp-secs <N>]
/// ```
fn token_mint(args: &[String]) -> Result<(), Error> {
    let seed_hex = parse_flag(args, "--auth-key-hex").ok_or_else(|| Error::ConfigInvalid {
        message: "token-mint requires --auth-key-hex <32-byte-seed-hex>".into(),
    })?;
    let role_str = parse_flag(args, "--role").unwrap_or_else(|| "operator".into());
    let sub = parse_flag(args, "--sub").unwrap_or_else(|| "dev".into());
    let exp_secs: i64 = parse_flag(args, "--exp-secs")
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|e: std::num::ParseIntError| Error::ConfigInvalid {
            message: format!("--exp-secs: {e}"),
        })?
        .unwrap_or(3600);

    let role = match role_str.as_str() {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        "viewer" => Role::Viewer,
        "signer" => Role::Signer,
        other => {
            return Err(Error::ConfigInvalid {
                message: format!("--role: unknown role '{other}'"),
            });
        }
    };

    let token = dispatch_token::mint_token(&seed_hex, role, &sub, exp_secs).map_err(|e| {
        Error::ConfigInvalid {
            message: format!("mint: {e}"),
        }
    })?;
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
    match args.get(2).map(String::as_str).unwrap_or("") {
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
    let config_path = parse_flag(args, "--config")
        .map(PathBuf::from)
        .ok_or_else(|| Error::ConfigInvalid {
            message: "stage-repo retract requires --config <path>".into(),
        })?;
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

    let cfg = load_config(&config_path)?;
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
/// filesystem. Reads targets.json, filters to matching keys, and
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
    let bytes = std::fs::read(&targets_path).map_err(|e| Error::ConfigInvalid {
        message: format!("read {}: {e}", targets_path.display()),
    })?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        Error::ConfigInvalid {
            message: format!("parse {}: {e}", targets_path.display()),
        }
    })?;
    let prefix = format!("pkgs/{name}/");
    let suffix = format!("/{version}/{release}/{arch}/pkg-meta");
    let mut keys: Vec<String> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(targets) = v
        .get("signed")
        .and_then(|s| s.get("targets"))
        .and_then(|t| t.as_object())
    {
        for key in targets.keys() {
            if key.starts_with(&prefix) && key.ends_with(&suffix) {
                let p = stage_root.join(key);
                if p.exists() {
                    files.push(p);
                }
                keys.push(key.clone());
            }
        }
    }
    if keys.is_empty() {
        return Err(Error::ConfigInvalid {
            message: format!(
                "no targets matching {name}/_/{version}-{release}/{arch} in {}",
                targets_path.display()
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

/// `rebuild <pkg>` subcommand body.
///
/// Args (all required except `--mode`):
///   --socket <path>   dispatcher Unix socket (else $DISPATCH_SOCKET)
///   --token <T>       PASETO operator token (else --token-file / $DISPATCH_TOKEN)
///   --token-file <p>  read token from file
///   --registry <name> which registry the recipe lives in
///   --recipe <name>   recipe name (e.g. `libxcrypt`)
///   --mode <m>        bootstrap | release  (default: release)
fn rebuild_cmd(args: &[String]) -> Result<(), Error> {
    let socket_path = resolve_socket_path(args)?;
    let token = resolve_token(args)?;
    let registry = parse_flag(args, "--registry").ok_or_else(|| Error::ConfigInvalid {
        message: "rebuild requires --registry <name>".into(),
    })?;
    let recipe = parse_flag(args, "--recipe").ok_or_else(|| Error::ConfigInvalid {
        message: "rebuild requires --recipe <name>".into(),
    })?;
    let mode = resolve_mode(args)?;

    rebuild(RebuildArgs {
        socket_path,
        token,
        registry: RegistryName::from(registry.as_str()),
        recipe: RecipeName::from(recipe.as_str()),
        mode,
    })
}

/// `rebuild-world` subcommand body.
///
/// Args:
///   --socket <path>   dispatcher Unix socket (else $DISPATCH_SOCKET)
///   --token <T>       PASETO operator token (else --token-file / $DISPATCH_TOKEN)
///   --token-file <p>  read token from file
///   --registry <name> which registry to rebuild
///   --mode <m>        bootstrap | release  (default: release)
fn rebuild_world_cmd(args: &[String]) -> Result<(), Error> {
    let socket_path = resolve_socket_path(args)?;
    let token = resolve_token(args)?;
    let registry = parse_flag(args, "--registry").ok_or_else(|| Error::ConfigInvalid {
        message: "rebuild-world requires --registry <name>".into(),
    })?;
    let mode = resolve_mode(args)?;

    rebuild_world(RebuildWorldArgs {
        socket_path,
        token,
        registry: RegistryName::from(registry.as_str()),
        mode,
    })
}

fn resolve_socket_path(args: &[String]) -> Result<PathBuf, Error> {
    if let Some(s) = parse_flag(args, "--socket") {
        return Ok(PathBuf::from(s));
    }
    if let Ok(s) = std::env::var("DISPATCH_SOCKET") {
        if !s.is_empty() {
            return Ok(PathBuf::from(s));
        }
    }
    Err(Error::ConfigInvalid {
        message: "--socket <path> required (or set DISPATCH_SOCKET)".into(),
    })
}

fn resolve_token(args: &[String]) -> Result<String, Error> {
    if let Some(t) = parse_flag(args, "--token") {
        return Ok(t);
    }
    if let Some(p) = parse_flag(args, "--token-file") {
        let raw = std::fs::read_to_string(&p).map_err(|e| Error::ConfigInvalid {
            message: format!("--token-file {p}: {e}"),
        })?;
        return Ok(raw.trim().to_string());
    }
    if let Ok(t) = std::env::var("DISPATCH_TOKEN") {
        if !t.is_empty() {
            return Ok(t);
        }
    }
    Err(Error::ConfigInvalid {
        message: "operator token required: pass --token, --token-file, or set DISPATCH_TOKEN".into(),
    })
}

fn resolve_mode(args: &[String]) -> Result<BuildMode, Error> {
    match parse_flag(args, "--mode").as_deref() {
        None | Some("release") => Ok(BuildMode::Release),
        Some("bootstrap") => Ok(BuildMode::Bootstrap),
        Some(other) => Err(Error::ConfigInvalid {
            message: format!("--mode: unknown value '{other}' (bootstrap | release)"),
        }),
    }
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
