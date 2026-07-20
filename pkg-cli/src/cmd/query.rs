use std::collections::BTreeSet;

use pkg_resolve::PackageId;

use crate::cli::QueryArgs;
use crate::cmd::{Ctx, Error};
use crate::common::subpkg::expand_installed;

pub fn run(ctx: &Ctx, args: QueryArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    // A bare name reports every installed subpkg of it. Nothing is filtered:
    // query is introspection, so hiding an installed debug subpkg would lie.
    let installed: BTreeSet<PackageId> = state
        .list()
        .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
        .collect();
    let wanted = expand_installed(&installed, &args.name).map_err(Error::State)?;
    let mut hits = Vec::new();
    for (id, m) in state.list() {
        if wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            hits.push((id.clone(), m.clone()));
        }
    }
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "hits": hits.iter().map(|(id, m)| serde_json::json!({
                "name":    id.name,
                "subpkg":  id.subpkg,
                "variant": id.variant,
                "version": m.package.version,
                "release": m.package.release,
                "arch":    m.package.arch,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    for (id, m) in hits {
        println!(
            "{}/{} {}-{} {}{}",
            id.name,
            id.subpkg,
            m.package.version,
            m.package.release,
            m.package.arch,
            id.variant.as_ref().map(|v| format!(" (variant {})", v)).unwrap_or_default(),
        );
    }
    Ok(())
}
