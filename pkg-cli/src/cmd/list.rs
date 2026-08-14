use std::collections::{BTreeMap, BTreeSet};

use crate::cli::{Collapse, ListArgs};
use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;
use crate::common::{
    build_chain, repo_owners, repo_sets,
    subpkg::{is_runtime, member_present},
    verbose,
};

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
    // The listing is denominated in what the operator chose, not in what the
    // classifier produced: a bare name is something someone typed, a subpkg
    // split is something autobuilder-classify decided. Hence `sets` by default
    // -- but only for the installed set. Your selection roots explain your
    // machine; they have no business filtering the chain's catalogue, and
    // asking them to would make `--all` depend on a state read it does not
    // otherwise need.
    let level = args.collapse.unwrap_or(if args.all { Collapse::Main } else { Collapse::Sets });

    // --all lists the repo set, so it must build the full chain index. The
    // installed set only needs a `repo` label per name, which comes from the
    // cheap pin-file owner map -- no manifest walk. The set overlay needs the
    // chain's sets.json too; on the installed path that is another
    // metadata-only read, not a reason to build the index.
    //
    // JSON always carries set attribution, whatever the collapse level: it
    // attributes and never removes, so the key costs a consumer nothing and
    // its presence must not depend on a human-presentation flag.
    let want_view = level == Collapse::Sets || ctx.json;
    let (rows, published) = if args.all {
        let chain = build_chain(ctx, false)?;
        let published =
            want_view.then(|| chain.repos.iter().map(|r| (r.name.clone(), r.sets.clone())).collect());
        (gather_repo(&chain), published)
    } else {
        let rows = gather_installed(ctx, &repo_owners(ctx)?)?;
        let published = if want_view { published_sets(ctx) } else { None };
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
    let collapsed = level == Collapse::Sets;
    let kept: Vec<&Row> = match (&view, collapsed) {
        (Some(v), true) => {
            rows.iter().zip(&v.covered_by).filter(|(_, c)| c.is_empty()).map(|(r, _)| r).collect()
        }
        _ => rows.iter().collect(),
    };
    let mut lines = if level == Collapse::None { flat(&kept) } else { collapse_main(&kept) };
    if collapsed {
        if let Some(v) = &view {
            lines.extend(v.lines());
        }
    }
    print_lines(&mut lines);
    Ok(())
}

/// The chain's published sets, or none at all. A listing must list: a chain
/// that cannot be reached (no repos configured, metadata unavailable) costs
/// the operator the set overlay, never the packages. `pkg list-sets` is the
/// command that answers for sets authoritatively, and it fails loudly.
fn published_sets(ctx: &Ctx) -> Option<Vec<(String, pkg_set::SetsJson)>> {
    match repo_sets(ctx) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("warning: cannot read set metadata: {e}");
            None
        }
    }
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

/// One `+set` row: an installed root, who defines it, and how much of it is
/// here.
struct SetSummary {
    name: String,
    repos: Vec<String>,
    /// Members present in the listed set, out of the flattened membership.
    ///
    /// Counted independently per set, so a member two sets both name is
    /// credited to both. The question a `+set` row answers is what that set
    /// accounts for on this machine -- not how many lines it happened to be
    /// the first to remove, which is bookkeeping nobody asked for. The prices
    /// of that: these numbers do not sum to the rows the collapse hid, because
    /// a row covered by three sets is hidden once and credited three times.
    present: usize,
    total: usize,
    /// Why the set explains nothing -- the chain no longer defines it, or its
    /// membership does not expand. Never a reason to hide the root: a set that
    /// vanished upstream is exactly what the operator needs to see.
    unresolved: Option<String>,
}

/// The set overlay: every root that covers each row (parallel to the row
/// list), plus a summary per root. Coverage is a union, so which rows survive
/// is independent of the order the roots are considered in.
struct SetView {
    covered_by: Vec<Vec<String>>,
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
        // What the listing holds, in the two shapes a member can name: the
        // installed set by default, the chain's offering under --all. Either
        // way "present" means present in what is being listed.
        let names: BTreeSet<String> = rows.iter().map(|r| r.name.clone()).collect();
        let ids: BTreeSet<String> =
            rows.iter().map(|r| format!("{}/{}", r.name, r.subpkg)).collect();
        let mut covered_by: Vec<Vec<String>> = vec![Vec::new(); rows.len()];
        let mut sets = Vec::new();
        for name in roots {
            let mut s = SetSummary {
                name: name.clone(),
                repos: published
                    .iter()
                    .filter(|(_, sj)| sj.sets.contains_key(name))
                    .map(|(n, _)| n.clone())
                    .collect(),
                present: 0,
                total: 0,
                unresolved: None,
            };
            if !merged.contains(name) {
                s.unresolved = Some("not defined by any repo in the current chain".to_string());
            } else {
                match merged.expand(name) {
                    Err(e) => s.unresolved = Some(e.to_string()),
                    Ok(members) => {
                        let cover = Cover::of(&members);
                        for (i, r) in rows.iter().enumerate() {
                            if cover.covers(r, include) {
                                covered_by[i].push(name.clone());
                            }
                        }
                        s.total = members.len();
                        s.present =
                            members.iter().filter(|m| member_present(m, &names, &ids)).count();
                    }
                }
            }
            verbose::log(
                3,
                format!("+{}: {}/{} member(s) present{}", s.name, s.present, s.total,
                    s.unresolved.as_ref().map(|u| format!(" ({u})")).unwrap_or_default()),
            );
            sets.push(s);
        }
        verbose::log(
            1,
            format!(
                "list: {} row(s) covered by {} set root(s)",
                covered_by.iter().filter(|c| !c.is_empty()).count(),
                sets.len()
            ),
        );
        Self { covered_by, sets }
    }

    /// One row per root, carrying how much of that set is here -- the same
    /// `present/total` fraction `pkg list-sets` prints, so the two commands
    /// cannot disagree about the same set. Independent of the collapse level:
    /// the unit is members, which is what the set names, rather than rows,
    /// which is an artifact of how they are being displayed.
    fn lines(&self) -> Vec<Line> {
        self.sets
            .iter()
            .map(|s| {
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
                        None => format!("[{}/{} members]", s.present, s.total),
                    }),
                }
            })
            .collect()
    }
}

/// `--collapse` is a human-presentation flag; JSON is always the flat
/// per-subpkg list so a consumer sees every installed/available subpkg
/// unmerged. Each row carries every set root that covers it (empty when none
/// does) and the set summaries ride alongside -- attribution, never removal,
/// which is why it does not depend on the collapse level.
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
                o["covered_by"] = serde_json::json!(view.covered_by[*i]);
            }
            o
        }).collect::<Vec<_>>(),
    });
    if let Some(view) = view {
        v["sets"] = serde_json::json!(view.sets.iter().map(|s| serde_json::json!({
            "name":            s.name,
            "repos":           s.repos,
            "members_present": s.present,
            "members_total":   s.total,
            "unresolved":      s.unresolved,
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

    // A row two sets both name is credited to both and hidden once. The old
    // rule gave it to whichever root sorted first, which made a set that
    // genuinely explains 30 installed members report zero.
    #[test]
    fn a_shared_row_is_credited_to_every_set_that_names_it() {
        let rows = vec![row("openssl", "bin"), row("zlib", "lib")];
        let v = SetView::build(
            &["aaa".to_string(), "zzz".to_string()],
            &published(&[("Common", "aaa", &["openssl"]), ("Common", "zzz", &["openssl", "zlib"])]),
            &rows,
            &[],
        );
        assert_eq!(v.covered_by[0], vec!["aaa".to_string(), "zzz".to_string()]);
        assert_eq!(v.covered_by[1], vec!["zzz".to_string()]);
        assert_eq!((v.sets[0].present, v.sets[0].total), (1, 1));
        assert_eq!((v.sets[1].present, v.sets[1].total), (2, 2));
    }

    // The price of crediting honestly, stated as a test so nobody "fixes" it
    // back: the fractions do not sum to the rows the collapse removed.
    #[test]
    fn credited_members_exceed_hidden_rows_when_sets_overlap() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(
            &["aaa".to_string(), "zzz".to_string()],
            &published(&[("Common", "aaa", &["openssl"]), ("Common", "zzz", &["openssl"])]),
            &rows,
            &[],
        );
        let credited: usize = v.sets.iter().map(|s| s.present).sum();
        let hidden = v.covered_by.iter().filter(|c| !c.is_empty()).count();
        assert_eq!((credited, hidden), (2, 1));
    }

    // A member the listing does not hold counts against the total, so a
    // partially installed set reads as the fraction it is.
    #[test]
    fn a_partly_installed_set_reports_the_fraction() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(
            &["sys".to_string()],
            &published(&[("Common", "sys", &["openssl", "zlib", "curl"])]),
            &rows,
            &[],
        );
        assert_eq!((v.sets[0].present, v.sets[0].total), (1, 3));
        assert_eq!(v.lines()[0].bracket.as_deref(), Some("[1/3 members]"));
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
        assert_eq!(v.sets[0].present, 2, "the union covers both members");
        let line = &v.lines()[0];
        assert_eq!(line.token, "+sys");
        assert_eq!(line.vr, "-");
        assert_eq!(line.repo, "Base,Common");
        assert_eq!(line.bracket.as_deref(), Some("[2/2 members]"));
    }

    // The fraction is denominated in members, so it reads the same however the
    // rows beneath it happen to be collapsed.
    #[test]
    fn the_member_count_does_not_move_with_the_collapse_level() {
        let rows = vec![row("openssl", "bin"), row("openssl", "lib")];
        let v = SetView::build(
            &["sys".to_string()],
            &published(&[("Common", "sys", &["openssl"])]),
            &rows,
            &[],
        );
        assert_eq!(v.lines()[0].bracket.as_deref(), Some("[1/1 members]"));
    }

    #[test]
    fn a_root_the_chain_no_longer_defines_covers_nothing() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(
            &["ghost".to_string()],
            &published(&[("Common", "sys", &["openssl"])]),
            &rows,
            &[],
        );
        assert!(v.covered_by[0].is_empty());
        let line = &v.lines()[0];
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
        assert!(v.covered_by[0].is_empty());
        assert!(v.sets[0].unresolved.is_some());
        let bracket = v.lines()[0].bracket.clone().unwrap();
        assert!(bracket.starts_with('('), "{bracket}");
    }

    #[test]
    fn no_roots_covers_nothing_and_adds_no_rows() {
        let rows = vec![row("openssl", "bin")];
        let v = SetView::build(&[], &published(&[("Common", "sys", &["openssl"])]), &rows, &[]);
        assert_eq!(v.covered_by, vec![Vec::<String>::new()]);
        assert!(v.lines().is_empty());
    }
}
