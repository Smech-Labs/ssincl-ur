use std::collections::BTreeMap;

use crate::cli::ListArgs;
use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;
use crate::common::{build_chain, repo_owners, subpkg::is_runtime, verbose};

/// One installed-or-available subpkg. `repo` is the chain repo that answers for
/// the name (None when no configured repo carries it).
struct Row {
    name: String,
    subpkg: String,
    variant: Option<String>,
    version: String,
    release: u32,
    arch: String,
    repo: Option<String>,
}

pub fn run(ctx: &Ctx, args: ListArgs) -> Result<(), Error> {
    // --all lists the repo set, so it must build the full chain index. The
    // installed set only needs a `repo` label per name, which comes from the
    // cheap pin-file owner map -- no manifest walk.
    let rows = if args.all {
        gather_repo(&build_chain(ctx, false)?)
    } else {
        gather_installed(ctx, &repo_owners(ctx)?)?
    };
    verbose::log(
        1,
        format!("list: {} row(s) from the {} set", rows.len(), if args.all { "repo" } else { "installed" }),
    );
    if ctx.json {
        emit_json(args.all, &rows);
    } else if args.main {
        emit_main(&rows);
    } else {
        emit_flat(&rows);
    }
    Ok(())
}

/// Installed set from pkg-state, each subpkg attributed to the repo that pins
/// its name (from the cheap [`repo_owners`] map).
fn gather_installed(ctx: &Ctx, owners: &BTreeMap<String, String>) -> Result<Vec<Row>, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    Ok(state
        .list()
        .map(|(id, m)| Row {
            name: id.name.clone(),
            subpkg: id.subpkg.clone(),
            variant: id.variant.clone(),
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            repo: owners.get(&id.name).cloned(),
        })
        .collect())
}

/// Every package the chain makes current, after name-level shadowing.
fn gather_repo(chain: &RepoChain) -> Vec<Row> {
    chain
        .shadowed_index()
        .manifests()
        .map(|m| Row {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            variant: None,
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            repo: chain.winner(&m.package.name).map(|r| r.name.clone()),
        })
        .collect()
}

/// A rendered line: `kind` 0 is a collapsed runtime row (name + bracket), 1 is
/// a single-subpkg row. Both carry name/version/release for a stable sort.
struct Line {
    name: String,
    kind: u8,
    subpkg: String,
    version: String,
    release: u32,
    token: String,
    vr: String,
    repo: String,
    bracket: Option<String>,
}

fn vr(r: &Row) -> String {
    format!("{}-{}", r.version, r.release)
}

fn repo_str(r: &Row) -> String {
    r.repo.clone().unwrap_or_else(|| "-".to_string())
}

fn emit_flat(rows: &[Row]) {
    let mut lines: Vec<Line> = rows
        .iter()
        .map(|r| Line {
            name: r.name.clone(),
            kind: 1,
            subpkg: r.subpkg.clone(),
            version: r.version.clone(),
            release: r.release,
            token: format!("{}/{}", r.name, r.subpkg),
            vr: vr(r),
            repo: repo_str(r),
            bracket: None,
        })
        .collect();
    print_lines(&mut lines);
}

fn emit_main(rows: &[Row]) {
    let mut by_name: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in rows {
        by_name.entry(&r.name).or_default().push(r);
    }
    let mut lines = Vec::new();
    for (name, group) in by_name {
        // Runtime subpkgs collapse into one bracketed row per coexisting N-V-R
        // (a partially-upgraded name can hold two); everything else stays a row.
        let mut runtime: BTreeMap<(String, u32), (Vec<String>, String)> = BTreeMap::new();
        for r in group {
            if is_runtime(&r.subpkg) {
                let e = runtime
                    .entry((r.version.clone(), r.release))
                    .or_insert_with(|| (Vec::new(), repo_str(r)));
                e.0.push(r.subpkg.clone());
            } else {
                lines.push(Line {
                    name: name.to_string(),
                    kind: 1,
                    subpkg: r.subpkg.clone(),
                    version: r.version.clone(),
                    release: r.release,
                    token: format!("{}/{}", name, r.subpkg),
                    vr: vr(r),
                    repo: repo_str(r),
                    bracket: None,
                });
            }
        }
        for ((version, release), (mut subs, repo)) in runtime {
            subs.sort();
            let bracket = format!(
                "[{}]",
                subs.iter().map(|s| format!("/{s}")).collect::<Vec<_>>().join(", ")
            );
            lines.push(Line {
                name: name.to_string(),
                kind: 0,
                subpkg: String::new(),
                vr: format!("{version}-{release}"),
                version,
                release,
                token: name.to_string(),
                repo,
                bracket: Some(bracket),
            });
        }
    }
    print_lines(&mut lines);
}

fn print_lines(lines: &mut [Line]) {
    lines.sort_by(|a, b| {
        (&a.name, a.kind, &a.subpkg, &a.version, a.release)
            .cmp(&(&b.name, b.kind, &b.subpkg, &b.version, b.release))
    });
    if lines.is_empty() {
        println!("(no packages)");
        return;
    }
    let tw = lines.iter().map(|l| l.token.len()).max().unwrap();
    let vw = lines.iter().map(|l| l.vr.len()).max().unwrap();
    let rw = lines.iter().map(|l| l.repo.len()).max().unwrap();
    for l in lines {
        let mut s = format!("{:<tw$}  {:<vw$}  {:<rw$}", l.token, l.vr, l.repo);
        if let Some(b) = &l.bracket {
            s.push_str("  ");
            s.push_str(b);
        }
        println!("{}", s.trim_end());
    }
}

/// `--main` is a human-presentation flag; JSON is always the flat per-subpkg
/// list so a consumer sees every installed/available subpkg unmerged.
fn emit_json(all: bool, rows: &[Row]) {
    let mut rows: Vec<&Row> = rows.iter().collect();
    rows.sort_by(|a, b| {
        (&a.name, &a.subpkg, &a.version, a.release)
            .cmp(&(&b.name, &b.subpkg, &b.version, b.release))
    });
    let v = serde_json::json!({
        "ok": true,
        "source": if all { "repo" } else { "installed" },
        "packages": rows.iter().map(|r| serde_json::json!({
            "name":    r.name,
            "subpkg":  r.subpkg,
            "variant": r.variant,
            "version": r.version,
            "release": r.release,
            "arch":    r.arch,
            "repo":    r.repo,
        })).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}
