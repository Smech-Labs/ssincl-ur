use crate::cli::SearchArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo_index_for;

pub fn run(ctx: &Ctx, args: SearchArgs) -> Result<(), Error> {
    let idx = repo_index_for(ctx)?;
    let q = args.query.to_ascii_lowercase();
    let mut hits: Vec<(String, String, String)> = idx
        .manifests()
        .filter(|m| {
            m.package.name.to_ascii_lowercase().contains(&q)
                || m.package.subpkg.to_ascii_lowercase().contains(&q)
        })
        .map(|m| (
            m.package.name.clone(),
            m.package.subpkg.clone(),
            m.package.version.clone(),
        ))
        .collect();
    hits.sort();
    hits.dedup();
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "query": args.query,
            "hits": hits.iter().map(|(n, s, v)| serde_json::json!({
                "name": n, "subpkg": s, "version": v,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if hits.is_empty() {
        println!("(no matches)");
    } else {
        for (n, s, v) in hits {
            println!("{}/{}  {}", n, s, v);
        }
    }
    Ok(())
}
