use crate::cli::SearchArgs;
use crate::cmd::{Ctx, Error};
use crate::common::repo_index_for;

/// One matched capability: which relation it came from and its `ns:name` form.
struct CapHit {
    rel: &'static str,
    cap: String,
}

pub fn run(ctx: &Ctx, args: SearchArgs) -> Result<(), Error> {
    let idx = repo_index_for(ctx)?;
    let q = args.query.to_ascii_lowercase();
    let mut hits: Vec<(String, String, String, Vec<CapHit>)> = idx
        .manifests()
        .filter_map(|m| {
            let name_hit = m.package.name.to_ascii_lowercase().contains(&q)
                || m.package.subpkg.to_ascii_lowercase().contains(&q);
            let mut caps = Vec::new();
            if args.provides {
                caps.extend(cap_hits(m.deps.provides.keys(), "provides", &q));
            }
            if args.requires {
                caps.extend(cap_hits(m.deps.requires.keys(), "requires", &q));
            }
            if args.conflicts {
                caps.extend(cap_hits(m.deps.conflicts.keys(), "conflicts", &q));
            }
            (name_hit || !caps.is_empty()).then(|| {
                (
                    m.package.name.clone(),
                    m.package.subpkg.clone(),
                    m.package.version.clone(),
                    caps,
                )
            })
        })
        .collect();
    hits.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    hits.dedup_by(|a, b| (&a.0, &a.1, &a.2) == (&b.0, &b.1, &b.2));
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "query": args.query,
            "hits": hits.iter().map(|(n, s, ver, caps)| serde_json::json!({
                "name": n,
                "subpkg": s,
                "version": ver,
                "matched": caps.iter().map(|c| serde_json::json!({
                    "rel": c.rel, "capability": c.cap,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if hits.is_empty() {
        println!("(no matches)");
    } else {
        for (n, s, ver, caps) in hits {
            let tail = if caps.is_empty() {
                String::new()
            } else {
                let joined =
                    caps.iter().map(|c| format!("{} {}", c.rel, c.cap)).collect::<Vec<_>>().join(", ");
                format!("  ({joined})")
            };
            println!("{n}/{s}  {ver}{tail}");
        }
    }
    Ok(())
}

fn cap_hits<'a>(
    caps: impl Iterator<Item = &'a pkg_format::Capability>,
    rel: &'static str,
    q: &str,
) -> Vec<CapHit> {
    caps.filter(|c| c.to_string().to_ascii_lowercase().contains(q))
        .map(|c| CapHit { rel, cap: c.to_string() })
        .collect()
}
