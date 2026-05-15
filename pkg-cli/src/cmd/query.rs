use crate::cli::QueryArgs;
use crate::cmd::{Ctx, Error};

pub fn run(ctx: &Ctx, args: QueryArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let (name, subpkg) = match args.name.split_once('/') {
        Some((n, s)) => (n.to_string(), s.to_string()),
        None => (args.name.clone(), "main".to_string()),
    };
    let mut hits = Vec::new();
    for (id, m) in state.list() {
        if id.name == name && id.subpkg == subpkg {
            hits.push((id.clone(), m.clone()));
        }
    }
    if hits.is_empty() {
        return Err(Error::State(format!("{} is not installed", args.name)));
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
