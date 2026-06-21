//! One-time backfill of denormalized payload-size `custom` onto every
//! `targets.json` entry published before the denormalization landed
//! (commit ae771fc). Run with all services offline so nothing publishes
//! into the same repo while the metadata chain is re-rolled.
//!
//!   repo-backfill-custom <repo-root> <seed-hex-file> [--commit]
//!
//! Default is a dry run: it reports how many targets would be filled and
//! writes nothing. Pass `--commit` to fill the `custom` fields, re-sign
//! the targets role, and re-roll snapshot + timestamp.
//!
//! Example (stage-dev on the live host):
//!   repo-backfill-custom /data/repo/stage-dev /data/keys/stage-dev.seed.hex
//!   repo-backfill-custom /data/repo/stage-dev /data/keys/stage-dev.seed.hex --commit

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let root = args.next();
    let seed_path = args.next();
    let flag = args.next();

    let (root, seed_path) = match (root, seed_path) {
        (Some(r), Some(s)) => (r, s),
        _ => {
            eprintln!(
                "usage: repo-backfill-custom <repo-root> <seed-hex-file> [--commit]\n\
                 \n\
                 default is a dry run; pass --commit to re-sign and roll the metadata"
            );
            return ExitCode::FAILURE;
        }
    };
    let commit = match flag.as_deref() {
        None => false,
        Some("--commit") => true,
        Some(other) => {
            eprintln!("unknown argument {other:?} (expected --commit or nothing)");
            return ExitCode::FAILURE;
        }
    };

    let seed_hex = match std::fs::read_to_string(&seed_path) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            eprintln!("read seed {seed_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let priv_key = match pkg_sign::PrivateKey::from_seed_hex(&seed_hex) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("parse seed hex from {seed_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let signer = match pkg_tuf::Signer::new(priv_key) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("build signer: {e}");
            return ExitCode::FAILURE;
        }
    };

    let repo = match repo_server::Repo::open(&root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("open repo {root}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let dry_run = !commit;
    let out = match repo.backfill_payload_custom(&signer, dry_run) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("backfill: {e}");
            return ExitCode::FAILURE;
        }
    };

    let total = out.filled + out.already + out.missing_meta + out.unparseable;
    println!("repo:            {root}");
    println!("signer keyid:    {}", signer.keyid());
    println!("mode:            {}", if dry_run { "dry-run" } else { "commit" });
    println!("targets total:   {total}");
    println!("  already filled: {}", out.already);
    println!("  to fill:        {}", out.filled);
    println!("  missing meta:   {}", out.missing_meta);
    println!("  unparseable:    {}", out.unparseable);
    println!("rolled metadata: {}", out.rolled);

    if total == 0 {
        eprintln!("\nno targets in {root}/metadata/targets.json -- wrong repo root?");
        return ExitCode::FAILURE;
    }
    if dry_run && out.filled > 0 {
        println!("\n{} target(s) would be filled; re-run with --commit to write", out.filled);
    } else if !dry_run && out.rolled {
        println!("\nfilled {} target(s); targets/snapshot/timestamp re-signed and rolled", out.filled);
    } else {
        println!("\nnothing to do -- all targets already carry payload_size");
    }
    ExitCode::SUCCESS
}
