//! Ad-hoc closed-set diagnostic: load a recipe registry and resolve
//! every recipe's declared build closure against the NATIVE output repo
//! alone (the faithful stage2 model -- no seed), printing each capability
//! the registry cannot satisfy from its own outputs.
//!
//!   cargo run -p dispatcher --example closed_report -- \
//!       data/recipes/dev  data/repo/Dev
//!
//! First arg: registry dir (holds registry.toml). Second arg: the native
//! output repo root (Dev, or bootstrap-stage1 once the round runs).

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!(
            "usage: closed_report <registry-dir> <native-repo-root>\n\
             example: closed_report data/recipes/dev data/repo/Dev"
        );
        std::process::exit(2);
    }
    let registry_dir = PathBuf::from(&args[0]);
    let native_root = PathBuf::from(&args[1]);

    let registry = match autobuilder_deps::load(&registry_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("load registry {}: {e}", registry_dir.display());
            std::process::exit(1);
        }
    };
    eprintln!(
        "registry {} ({} recipes) resolved against native repo: {}",
        registry.manifest.registry.name,
        registry.recipes.len(),
        native_root.display()
    );

    match dispatcher::check_native_closed(&registry, &native_root) {
        Ok(()) => println!("CLOSED: every build closure is produced within the registry."),
        Err(dispatcher::Error::Deps(e)) if matches!(*e, autobuilder_deps::Error::ClosureEscape { .. }) => {
            let autobuilder_deps::Error::ClosureEscape { count, escapes } = *e else { unreachable!() };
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
