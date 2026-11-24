#![forbid(unsafe_code)]
//! spk-migrate: convert legacy `recipe.toml` recipes into the Debian-shaped
//! `spk/` directory (see `SPK-DIR.md`). Each conversion is verified: the old
//! and new forms must parse to the same recipe before `recipe.toml` and the
//! old `patches/` files are removed. A recipe that can't be converted is left
//! untouched.

use std::path::PathBuf;
use std::process::ExitCode;

use autobuilder_core::{SpkWriteOptions, migrate_recipe_to_spk};

const USAGE: &str = "\
usage: spk-migrate [--maintainer 'Name <email>'] [--distribution SUITE] RECIPE_DIR...

Converts RECIPE_DIR/recipe.toml (+ patches/) into RECIPE_DIR/spk/.
The maintainer defaults to $DEBFULLNAME <$DEBEMAIL>, as for dch.
The changelog date is $SOURCE_DATE_EPOCH when set, else now.
The distribution defaults to `rolling`.";

fn main() -> ExitCode {
    let mut maintainer = None;
    let mut distribution = "rolling".to_string();
    let mut dirs = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--maintainer" | "--distribution" => {
                let Some(v) = args.next() else {
                    eprintln!("spk-migrate: {a} needs a value\n{USAGE}");
                    return ExitCode::from(2);
                };
                if a == "--maintainer" {
                    maintainer = Some(v);
                } else {
                    distribution = v;
                }
            }
            s if s.starts_with('-') => {
                eprintln!("spk-migrate: unknown option {s}\n{USAGE}");
                return ExitCode::from(2);
            }
            _ => dirs.push(PathBuf::from(a)),
        }
    }
    if dirs.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let maintainer = maintainer.or_else(|| {
        let name = std::env::var("DEBFULLNAME").ok().filter(|s| !s.is_empty())?;
        let email = std::env::var("DEBEMAIL").ok().filter(|s| !s.is_empty())?;
        Some(format!("{name} <{email}>"))
    });
    let Some(maintainer) = maintainer else {
        eprintln!("spk-migrate: pass --maintainer, or set DEBFULLNAME and DEBEMAIL (as for dch)");
        return ExitCode::from(2);
    };
    let timestamp = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
    let opts = SpkWriteOptions {
        maintainer,
        timestamp,
        distribution,
        changelog_message: "Converted from recipe.toml by spk-migrate.".to_string(),
    };

    let mut failed = 0;
    for d in &dirs {
        match migrate_recipe_to_spk(d, &opts) {
            Ok(r) => println!("{}: wrote {}, removed {} legacy file(s)", d.display(), r.spk_dir.display(), r.removed.len()),
            Err(e) => {
                eprintln!("{}: {e}", d.display());
                failed += 1;
            }
        }
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("spk-migrate: {failed} of {} recipe(s) not converted (left untouched)", dirs.len());
        ExitCode::FAILURE
    }
}
