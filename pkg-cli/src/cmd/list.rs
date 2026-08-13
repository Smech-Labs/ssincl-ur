use std::collections::{BTreeMap, BTreeSet};

use crate::cli::ListArgs;
use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;
use crate::common::{build_chain, repo_owners, repo_sets, subpkg::is_runtime, verbose};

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
    // cheap pin-file owner map -- no manifest walk. --sets needs the chain's
    // sets.json too; on the installed path that is another metadata-only read,
    // not a reason to build the index.
    let (rows, published) = if args.all {
        let chain = build_chain(ctx, false)?;
        let published = args
            .sets
            .then(|| chain.repos.iter().map(|r| (r.name.clone(), r.sets.clone())).collect());
        (gather_repo(&chain), published)
    } else {
        let rows = gather_installed(ctx, &repo_owners(ctx)?)?;
        let published = if args.sets { Some(repo_sets(ctx)?) } else { None };
        (rows, published)
    };
    verbose::log(
        1,
        format!("list: {} row(s) from the {} set", rows.len(), if args.all { "repo" } else { "installed" }),
    );
    let view = match published {
        Some(p) => {
            let roots = match set_roots(ctx) {
                Ok(r) => r,
                // --all's rows come from the chain and the installed state only
                // overlays them, so an unreadable state (the common non-root
                // case) degrades to no collapse rather than failing the query.
                Err(e) if args.all => {
                    eprintln!("warning: cannot read installed state: {e}");
                    Vec::new()
                }
                Err(e) => return Err(e),
            };
            Some(SetView::build(&roots, &p, &rows, &ctx.include_subpkgs))
        }
        None => None,
    };
    if ctx.json {
        emit_json(args.all, &rows, view.as_ref());
        return Ok(());
    }
    let kept: Vec<&Row> = match &view {
        Some(v) => rows.iter().zip(&v.claimed).filter(|(_, c)| c.is_none()).map(|(r, _)| r).collect(),
        None => rows.iter().collect(),
    };
    let mut lines = if args.main { collapse_main(&kept) } else { flat(&kept) };
    if let Some(v) = &view {
        lines.extend(v.lines(&rows, args.main));
    }
    print_lines(&mut lines);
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

fn flat(rows: &[&Row]) -> Vec<Line> {
    rows.iter()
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
        .collect()
}

fn collapse_main(rows: &[&Row]) -> Vec<Line> {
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
    lines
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

/// The installed set selection roots, in sort order -- which is also claim
/// order, so a package two sets both name is attributed deterministically.
fn set_roots(ctx: &Ctx) -> Result<Vec<String>, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    Ok(state.roots().sets().map(str::to_string).collect())
}

/// One set's flattened membership, in the two shapes a member can cover a row.
struct Cover {
    names: BTreeSet<String>,
    ids: BTreeSet<String>,
}

impl Cover {
    fn of(members: &[String]) -> Self {
        let mut c = Cover { names: BTreeSet::new(), ids: BTreeSet::new() };
        for m in members {
            match pkg_set::split_package_member(m) {
                (name, None) => c.names.insert(name.to_string()),
                (_, Some(_)) => c.ids.insert(m.clone()),
            };
        }
        c
    }

    /// A coordinate member covers exactly its subpkg; a bare name covers the
    /// package's runtime content -- the same expansion `install` used to put
    /// the rows there, `include_subpkgs` and all. A `dev` or `man` subpkg the
    /// set never asked for stays on its own row, which is the point: what
    /// survives the collapse is what the sets do not explain.
    fn covers(&self, r: &Row, include: &[String]) -> bool {
        if self.ids.contains(&format!("{}/{}", r.name, r.subpkg)) {
            return true;
        }
        self.names.contains(&r.name)
            && (is_runtime(&r.subpkg)
                || include.iter().any(|sel| crate::common::config::selects(sel, &r.subpkg)))
    }
}

/// One `+set` row: an installed root, who defines it, and how many listed rows
/// it accounted for.
struct SetSummary {
    name: String,
    repos: Vec<String>,
    /// Rows claimed, and how many distinct package names they span.
    claimed: usize,
    names: usize,
    /// Why the set explains nothing -- the chain no longer defines it, or its
    /// membership does not expand. Never a reason to hide the root: a set that
    /// vanished upstream is exactly what the operator needs to see.
    unresolved: Option<String>,
}

/// The `--sets` overlay: which root, if any, accounts for each row (parallel
/// to the row list), plus a summary per root.
struct SetView {
    claimed: Vec<Option<String>>,
    sets: Vec<SetSummary>,
}

impl SetView {
    fn build(
        roots: &[String],
        published: &[(String, pkg_set::SetsJson)],
        rows: &[Row],
        include: &[String],
    ) -> Self {
        let per_repo: Vec<pkg_set::SetsJson> =
            published.iter().map(|(_, s)| s.clone()).collect();
        let merged = pkg_set::MergedSets::union_chain(&per_repo);
        let mut claimed: Vec<Option<String>> = vec![None; rows.len()];
        let mut sets = Vec::new();
        for name in roots {
            let mut s = SetSummary {
                name: name.clone(),
                repos: published
                    .iter()
                    .filter(|(_, sj)| sj.sets.contains_key(name))
                    .map(|(n, _)| n.clone())
                    .collect(),
                claimed: 0,
                names: 0,
                unresolved: None,
            };
            if !merged.contains(name) {
                s.unresolved = Some("not defined by any repo in the current chain".to_string());
            } else {
                match merged.expand(name) {
                    Err(e) => s.unresolved = Some(e.to_string()),
                    Ok(members) => {
                        let cover = Cover::of(&members);
                        let mut names = BTreeSet::new();
                        for (i, r) in rows.iter().enumerate() {
                            if claimed[i].is_none() && cover.covers(r, include) {
                                claimed[i] = Some(name.clone());
                                s.claimed += 1;
                                names.insert(&r.name);
                            }
                        }
                        s.names = names.len();
                    }
                }
            }
            verbose::log(
                3,
                format!("+{}: claimed {} row(s){}", s.name, s.claimed,
                    s.unresolved.as_ref().map(|u| format!(" ({u})")).unwrap_or_default()),
            );
            sets.push(s);
        }
        verbose::log(
            1,
            format!(
                "list: {} row(s) claimed by {} set root(s)",
                claimed.iter().filter(|c| c.is_some()).count(),
                sets.len()
            ),
        );
        Self { claimed, sets }
    }

    /// The rows this set claimed, in list order.
    fn rows_of<'a>(&self, name: &str, rows: &'a [Row]) -> Vec<&'a Row> {
        rows.iter()
            .zip(&self.claimed)
            .filter(|(_, c)| c.as_deref() == Some(name))
            .map(|(r, _)| r)
            .collect()
    }

    /// One row per root. The count is what the set removed *from this view*,
    /// so it always adds up to the lines the operator no longer sees: under
    /// `--main` a claimed name is one collapsed package row, flat it is one
    /// row per subpackage.
    fn lines(&self, rows: &[Row], main: bool) -> Vec<Line> {
        self.sets
            .iter()
            .map(|s| {
                let mine = self.rows_of(&s.name, rows);
                let n = if main { collapse_main(&mine).len() } else { mine.len() };
                let unit = if main { "package" } else { "subpackage" };
                Line {
                    name: format!("+{}", s.name),
                    kind: 0,
                    subpkg: String::new(),
                    version: String::new(),
                    release: 0,
                    token: format!("+{}", s.name),
                    // A set is unversioned by construction: it names members,
                    // and the pins chain decides what each one currently is.
                    vr: "-".to_string(),
                    repo: if s.repos.is_empty() { "-".to_string() } else { s.repos.join(",") },
                    bracket: Some(match &s.unresolved {
                        Some(why) => format!("({why})"),
                        None => format!("[{n} {unit}{}]", if n == 1 { "" } else { "s" }),
                    }),
                }
            })
            .collect()
    }
}

/// `--main` and `--sets` are human-presentation flags; JSON is always the flat
/// per-subpkg list so a consumer sees every installed/available subpkg
/// unmerged. Under `--sets` each row gains the root that accounts for it
/// (null when none does) and the set summaries ride alongside -- attribution,
/// never removal.
fn emit_json(all: bool, rows: &[Row], view: Option<&SetView>) {
    let mut rows: Vec<(usize, &Row)> = rows.iter().enumerate().collect();
    rows.sort_by(|(_, a), (_, b)| {
        (&a.name, &a.subpkg, &a.version, a.release)
            .cmp(&(&b.name, &b.subpkg, &b.version, b.release))
    });
    let mut v = serde_json::json!({
        "ok": true,
        "source": if all { "repo" } else { "installed" },
        "packages": rows.iter().map(|(i, r)| {
            let mut o = serde_json::json!({
                "name":    r.name,
                "subpkg":  r.subpkg,
                "variant": r.variant,
                "version": r.version,
                "release": r.release,
                "arch":    r.arch,
                "repo":    r.repo,
            });
            if let Some(view) = view {
                o["set"] = serde_json::json!(view.claimed[*i]);
            }
            o
        }).collect::<Vec<_>>(),
    });
    if let Some(view) = view {
        v["sets"] = serde_json::json!(view.sets.iter().map(|s| serde_json::json!({
            "name":         s.name,
            "repos":        s.repos,
            "packages":     s.names,
            "subpackages":  s.claimed,
            "unresolved":   s.unresolved,
        })).collect::<Vec<_>>());
    }
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, subpkg: &str) -> Row {
        Row {
            name: name.into(),
            subpkg: subpkg.into(),
            variant: None,
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            repo: Some("Common".into()),
        }
    }

    fn members(m: &[&str]) -> Vec<String> {
        m.iter().map(|s| (*s).to_string()).collect()
    }

    fn published(sets: &[(&str, &str, &[&str])]) -> Vec<(String, pkg_set::SetsJson)> {
        let mut by_repo: BTreeMap<&str, pkg_set::SetsJson> = BTreeMap::new();
        for (repo, name, ms) in sets {
            by_repo.entry(repo).or_default().sets.insert(
                (*name).to_string(),
                pkg_set::SetEntry { description: None, members: members(ms) },
            );
        }
        by_repo.into_iter().map(|(r, s)| (r.to_string(), s)).collect()
    }

    #[test]
    fn bare_member_covers_runtime_content_only() {
        let c = Cover::of(&members(&["openssl"]));
        assert!(c.covers(&row("openssl", "bin"), &[]));
        assert!(c.covers(&row("openssl", "lib"), &[]));
        assert!(!c.covers(&row("openssl", "dev"), &[]));
        assert!(!c.covers(&row("openssl", "man"), &[]));
        assert!(!c.covers(&row("zlib", "lib"), &[]));
    }

    // A machine configured to pull man pages in on every install gets them
    // from the bare name too, so the set that installed them accounts for them.
    #[test]
    fn include_subpkgs_widens_a_bare_member() {
        let c = Cover::of(&members(&["openssl"]));
        let include = vec!["man".to_string()];
        assert!(c.covers(&row("openssl", "man"), &include));
        assert!(!c.covers(&row("openssl", "dev"), &include));
    }

    #[test]
    fn coordinate_member_covers_exactly_its_subpkg() {
        let c = Cover::of(&members(&["openssl/dev"]));
        assert!(c.covers(&row("openssl", "dev"), &[]));
        assert!(!c.covers(&row("openssl", "bin"), &[]));
    }

    #[test]
    fn first_root_in_sort_order_claims_a_shared_row() {
        let rows = vec![row("openssl", "bin"), row("zlib", "lib")];
        let v = SetView::build(
            &["aaa".to_string(), "zzz".to_string()],
            &published(&[("Common", "aaa", &["openssl"]), ("Common", "zzz", &["openssl", "zlib"])]),
            &rows,
            &[],
        );
        assert_eq!(v.claimed, vec![Some("aaa".into()), Some("zzz".into())]);
        assert_eq!(v.sets[0].claimed, 1);
        assert_eq!(v.sets[1].claimed, 1);
    }

    // Union across the chain, not shadowing: two repos defining the same set
    // are contributors, and both are named on the row.
    #[test]
    fn set_row_names_every_contributing_repo() {
        let rows = vec![row("openssl", "bin"), row("zlib", "lib")];
        let v = SetView::build(
            &["sys".to_string()],
            &published(&[("Base", "sys", &["zlib"]), ("Common", "sys", &["openssl"])]),
            &rows,
            &[],
        );
        assert_eq!(v.sets[0].claimed, 2, "the union claims both members");
        let line = &v.lines(&rows, false)[0];
        assert_eq!(line.token, "+sys");
        assert_eq!(line.vr, "-");
        assert_eq!(line.repo, "Base,Common");
        assert_eq!(line.bracket.as_deref(), Some("[2 subpackages]"));
    }

    #[test]
    fn main_view_counts_collapsed_package_rows() {
        let rows = vec![row("openssl", "bin"), row("openssl", "lib")];
        let v = SetView::build(
            &["sys".to_string()],
            &published(&[("Common", "sys", &["openssl"])]),
            &rows,
            &[],
        );
        assert_eq!(v.lines(&rows, true)[0].bracket.as_deref(), Some("[1 package]"));
        assert_eq!(v.lines(&rows, false)[0].bracket.as_deref(), Some("[2 subpackages]"));
        assert_eq!(v.sets[0].names, 1);
    }

    #[test]
    fn a_root_the_chain_no_longer_defines_claims_nothing() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(
            &["ghost".to_string()],
            &published(&[("Common", "sys", &["openssl"])]),
            &rows,
            &[],
        );
        assert!(v.claimed[0].is_none());
        let line = &v.lines(&rows, true)[0];
        assert_eq!(line.repo, "-");
        let bracket = line.bracket.clone().unwrap();
        assert!(bracket.contains("not defined by any repo"), "{bracket}");
    }

    // A dangling nested +ref: the set is defined but does not expand. The root
    // still gets a row, carrying the reason rather than a count.
    #[test]
    fn an_unexpandable_root_reports_why() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(
            &["sys".to_string()],
            &published(&[("Common", "sys", &["+missing"])]),
            &rows,
            &[],
        );
        assert!(v.claimed[0].is_none());
        assert!(v.sets[0].unresolved.is_some());
        let bracket = v.lines(&rows, true)[0].bracket.clone().unwrap();
        assert!(bracket.starts_with('('), "{bracket}");
    }

    #[test]
    fn no_roots_claims_nothing_and_adds_no_rows() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(&[], &published(&[("Common", "sys", &["openssl"])]), &rows, &[]);
        assert_eq!(v.claimed, vec![None]);
        assert!(v.lines(&rows, false).is_empty());
    }
}
