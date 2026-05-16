use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use autobuilder_api::{Role, Scope, TOKEN_AUDIENCE, TokenClaims};
use dispatcher::{Daemon, DemoWorkerArgs, Error, load_config, run_demo_worker};
use ed25519_dalek::SigningKey;
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPrivateKey, Payload, Public, V4};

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
        "" => {
            eprintln!(
                "{exe}: no subcommand. usage: {exe} <serve|worker|check-config|token-mint|version>"
            );
            return ExitCode::from(2);
        }
        other => {
            eprintln!(
                "{exe}: unknown subcommand '{other}'. usage: {exe} <serve|worker|check-config|token-mint|version>"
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

    let seed_bytes = hex::decode(seed_hex.trim()).map_err(|e| Error::ConfigInvalid {
        message: format!("--auth-key-hex: invalid hex: {e}"),
    })?;
    let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| Error::ConfigInvalid {
        message: "--auth-key-hex: must decode to exactly 32 bytes".into(),
    })?;
    let signing = SigningKey::from_bytes(&seed);
    let keypair = signing.to_keypair_bytes();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::ConfigInvalid { message: e.to_string() })?
        .as_secs() as i64;
    let claims = TokenClaims {
        sub,
        role,
        scope: Scope::unrestricted(),
        iat: now - 30,
        exp: now + exp_secs,
        aud: TOKEN_AUDIENCE.into(),
    };

    let key = Key::<64>::from(keypair);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload_json = serde_json::to_string(&claims).map_err(|e| Error::ConfigInvalid {
        message: format!("encode claims: {e}"),
    })?;
    let payload = Payload::from(payload_json.as_str());
    let token = Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)
        .map_err(|e| Error::ConfigInvalid {
            message: format!("paseto sign: {e}"),
        })?;
    println!("{token}");
    Ok(())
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
