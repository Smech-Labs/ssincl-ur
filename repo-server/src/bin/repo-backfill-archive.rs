//! One-time migration of a repo that predates the current/archive split:
//! write `metadata/archive.json` from the pkg-meta entries `targets.json`
//! still carries, hash-pin it, and re-roll the chain. Every `targets.json`
//! entry stays where it is. See `Repo::backfill_archive`.
//!
//!   repo-backfill-archive <repo-root> <seed-hex-file> [--commit]
//!
//! Default is a dry run: it reports how many entries the archive would hold
//! and writes nothing. Pass `--commit` to write it. Files are replaced by
//! create-and-rename, so run it as the user that owns the repo tree.
//!
//! Example (Buildroot-1.5 on the live host):
//!   repo-backfill-archive /var/lib/dispatcher/repos/Buildroot-1.5 <seed-file>
//!   repo-backfill-archive /var/lib/dispatcher/repos/Buildroot-1.5 <seed-file> --commit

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
                "usage: repo-backfill-archive <repo-root> <seed-hex-file> [--commit]\n\
                 \n\
                 default is a dry run; pass --commit to write archive.json and roll the metadata"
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
    let out = match repo.backfill_archive(&signer, dry_run) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("backfill: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("repo:            {root}");
    println!("signer keyid:    {}", signer.keyid());
    println!(
        "mode:            {}",
        if dry_run { "dry-run" } else { "commit" }
    );
    if out.already_split {
        println!("\nnothing to do -- targets.json already pins an archive.json");
        return ExitCode::SUCCESS;
    }
    println!("pkg-meta entries: {}", out.archived);
    if out.archived == 0 {
        eprintln!("\nno pkgs/ entries in {root}/metadata/targets.json -- wrong repo root?");
        return ExitCode::FAILURE;
    }
    if dry_run {
        println!(
            "\narchive.json would hold {} entries; re-run with --commit to write",
            out.archived
        );
    } else {
        println!(
            "\nwrote archive.json with {} entries; targets/snapshot/timestamp re-signed and rolled",
            out.archived
        );
    }
    ExitCode::SUCCESS
}
