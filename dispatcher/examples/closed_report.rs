//! Ad-hoc closed-set diagnostic: load a recipe registry and resolve
//! every recipe's build closure against a priority chain of stage repos,
//! printing each package the builds pull that no recipe in the registry
//! rebuilds (i.e. what the registry still leans on the seed for).
//!
//!   cargo run -p dispatcher --example closed_report -- \
//!       data/recipes/dev  data/repo/stage-dev data/repo/stage0
//!
//! First arg: registry dir (holds registry.toml). Remaining args: stage
//! repo roots, highest priority first (native outputs, then the seed).

use std::path::{Path, PathBuf};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!(
            "usage: closed_report <registry-dir> <repo-root> [<repo-root> ...]\n\
             example: closed_report data/recipes/dev data/repo/stage-dev data/repo/stage0"
        );
        std::process::exit(2);
    }
    let registry_dir = PathBuf::from(&args[0]);
    let roots: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();

    let registry = match autobuilder_deps::load(&registry_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("load registry {}: {e}", registry_dir.display());
            std::process::exit(1);
        }
    };
    let root_refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();

    eprintln!(
        "registry {} ({} recipes) resolved against: {}",
        registry.manifest.registry.name,
        registry.recipes.len(),
        roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" -> ")
    );

    match dispatcher::check_bootstrap_closed_chain(&registry, &root_refs) {
        Ok(()) => println!("CLOSED: every build closure is produced within the registry."),
        Err(dispatcher::Error::Deps(autobuilder_deps::Error::ClosureEscape { count, escapes })) => {
            println!("NOT CLOSED: {count} escape(s):");
            for e in escapes.split("; ") {
                println!("  {e}");
            }
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
