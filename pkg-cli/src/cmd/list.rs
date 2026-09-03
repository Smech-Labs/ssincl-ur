use std::collections::{BTreeMap, BTreeSet};

use pkg_resolve::PackageId;

use crate::cli::{Collapse, ListArgs};
use crate::cmd::{Ctx, Error};
use crate::common::chain::RepoChain;
use crate::common::{
    build_chain, depgraph::DepGraph, repo_owners, repo_sets,
    subpkg::{is_runtime, member_present, split_subpkg},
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
    // split is something autobuilder-classify decided. Hence `roots` by
    // default -- but only for the installed set. Your selection roots explain
    // your machine; they have no business filtering the chain's catalogue, and
    // asking them to would make `--all` depend on a state read it does not
    // otherwise need.
    let level = args.collapse.unwrap_or(if args.all { Collapse::Main } else { Collapse::Roots });
    if args.all && level == Collapse::Roots {
        // Refused rather than silently degraded to `sets`: what a root reaches
        // is a fact about this machine's installed graph, and there is no
        // honest answer for it over a catalogue nothing has been installed
        // from.
        return Err(Error::InvalidArg(
            "--collapse=roots explains the installed set from this machine's selection roots; \
             --all lists the chain's catalogue. Use --collapse=sets or --collapse=main."
                .to_string(),
        ));
    }

    // --all lists the repo set, so it must build the full chain index. The
    // installed set only needs a `repo` label per name, which comes from the
    // cheap pin-file owner map -- no manifest walk. The root overlay needs the
    // chain's sets.json too; on the installed path that is another
    // metadata-only read, not a reason to build the index.
    //
    // JSON always carries root attribution, whatever the collapse level: it
    // attributes and never removes, so the key costs a consumer nothing and
    // its presence must not depend on a human-presentation flag.
    let want_view = level == Collapse::Sets || level == Collapse::Roots || ctx.json;
    // `sets` deliberately does not walk the closure: it answers what a set
    // literally names, and a level that quietly answered more than it was
    // asked would leave `roots` with nothing to be. JSON is the exception it
    // always is -- it carries every attribution at every level.
    let want_graph = level == Collapse::Roots || ctx.json;
    let (rows, graph, published) = if args.all {
        let chain = build_chain(ctx, false, crate::common::repo::Facet::Resolve)?;
        let published =
            want_view.then(|| chain.repos.iter().map(|r| (r.name.clone(), r.sets.clone())).collect());
        (gather_repo(&chain), None, published)
    } else {
        let (rows, graph) = gather_installed(ctx, &repo_owners(ctx)?, want_graph)?;
        let published = if want_view { published_sets(ctx) } else { None };
        (rows, graph, published)
    };
    verbose::log(
        1,
        format!("list: {} row(s) from the {} set", rows.len(), if args.all { "repo" } else { "installed" }),
    );
    let view = match published {
        Some(p) => {
            let sel = match selection_roots(ctx) {
                Ok(mut sel) => {
                    // A package root says something about a machine, so it
                    // covers nothing in a catalogue listing -- and nothing at
                    // the `sets` level either, which is about sets.
                    if args.all || !want_graph {
                        sel.packages.clear();
                    }
                    sel
                }
                // --all's rows come from the chain and the installed state only
                // overlays them, so an unreadable state (the common non-root
                // case) degrades to no collapse rather than failing the query.
                Err(e) if args.all => {
                    eprintln!("warning: cannot read installed state: {e}");
                    Selection::default()
                }
                Err(e) => return Err(e),
            };
            Some(RootView::build(&sel, &p, &rows, &ctx.include_subpkgs, graph.as_ref()))
        }
        None => None,
    };
    if ctx.json {
        emit_json(args.all, &rows, view.as_ref());
        return Ok(());
    }
    let collapsed = matches!(level, Collapse::Sets | Collapse::Roots);
    let kept: Vec<&Row> = match (&view, collapsed) {
        (Some(v), true) => {
            rows.iter().enumerate().filter(|(i, _)| !v.hidden(*i)).map(|(_, r)| r).collect()
        }
        _ => rows.iter().collect(),
    };
    let mut lines = if level == Collapse::None { flat(&kept) } else { collapse_main(&kept) };
    if collapsed {
        if let Some(v) = &view {
            lines.extend(v.set_lines());
            v.mark_package_roots(&mut lines);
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
/// its name (from the cheap [`repo_owners`] map), plus the capability graph
/// the root overlay walks -- built from the same read, since both want every
/// installed manifest and opening the state twice would double the cost.
fn gather_installed(
    ctx: &Ctx,
    owners: &BTreeMap<String, String>,
    want_graph: bool,
) -> Result<(Vec<Row>, Option<DepGraph>), Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let rows = state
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
        .collect();
    let graph = want_graph
        .then(|| DepGraph::of(state.list().map(|(id, m)| (PackageId::new(&id.name, &id.subpkg), m))));
    Ok((rows, graph))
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
#[derive(Debug)]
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
    /// What a *root* row carries beyond its content: `[root, +12 dependencies]`.
    /// Separate from `bracket` because a package root is an ordinary row that
    /// happens to be recorded intent -- it keeps its subpkg bracket and gains
    /// this, rather than trading one for the other.
    note: Option<String>,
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
            note: None,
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
                    note: None,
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
                note: None,
            });
        }
    }
    lines
}

fn sort_lines(lines: &mut [Line]) {
    lines.sort_by(|a, b| {
        (&a.name, a.kind, &a.subpkg, &a.version, a.release)
            .cmp(&(&b.name, b.kind, &b.subpkg, &b.version, b.release))
    });
}

fn print_lines(lines: &mut [Line]) {
    sort_lines(lines);
    if lines.is_empty() {
        println!("(no packages)");
        return;
    }
    let tw = lines.iter().map(|l| l.token.len()).max().unwrap();
    let vw = lines.iter().map(|l| l.vr.len()).max().unwrap();
    let rw = lines.iter().map(|l| l.repo.len()).max().unwrap();
    for l in lines {
        let mut s = format!("{:<tw$}  {:<vw$}  {:<rw$}", l.token, l.vr, l.repo);
        for extra in [&l.bracket, &l.note].into_iter().flatten() {
            s.push_str("  ");
            s.push_str(extra);
        }
        println!("{}", s.trim_end());
    }
}

/// The installed set's selection roots, in sort order -- which is also claim
/// order, so a package two roots both reach is attributed deterministically.
#[derive(Default)]
struct Selection {
    sets: Vec<String>,
    packages: Vec<String>,
}

fn selection_roots(ctx: &Ctx) -> Result<Selection, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let roots = state.roots();
    Ok(Selection {
        sets: roots.sets().map(str::to_string).collect(),
        packages: roots.packages().map(str::to_string).collect(),
    })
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
    /// Packages this set's closure reaches that its membership never names --
    /// the libX11 behind an `xorg-server` member. `None` when no dependency
    /// graph was available (`--collapse=sets`, or a `--all` listing, where
    /// reachability is not a question about the rows being listed).
    ///
    /// Counted in package names, like members are, so the two halves of the
    /// bracket are denominated the same way and neither moves with the
    /// collapse level. Credited per root, so a library two roots both reach is
    /// counted by both -- same rule, and same price, as `present`.
    deps: Option<usize>,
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

/// One package-root row: a name the operator installed by hand.
///
/// A package root is a set of one bare member, and is treated as exactly that
/// -- same `Cover`, same closure walk, same crediting. What differs is the
/// rendering: a set has no row of its own so it gets one, while a package
/// already has its row and only needs marking as intent rather than residue.
struct PackageSummary {
    name: String,
    /// Whether the listing holds the name at all. A root whose package was
    /// removed behind pkg's back still gets a row: recorded intent that no
    /// longer has an installation is exactly what an operator needs to see.
    present: bool,
    deps: Option<usize>,
}

/// The root overlay: for each row, which roots name it and which roots reach
/// it, plus a summary per root. Coverage is a union, so which rows survive is
/// independent of the order the roots are considered in.
struct RootView {
    /// Roots whose *membership* names the row. Set roots only -- this is the
    /// `--collapse=sets` question, and JSON's `covered_by`.
    covered_by: Vec<Vec<String>>,
    /// Roots whose *closure* reaches the row, sigil-qualified (`+xorg` for a
    /// set, `htop` for a package) because set and package names share one
    /// namespace and an unqualified label could mean either.
    pulled_by: Vec<Vec<String>>,
    /// Rows a package root names directly. They survive the collapse: a
    /// package root has no row but its own, so hiding it would delete the
    /// intent instead of summarising it.
    root_row: Vec<bool>,
    sets: Vec<SetSummary>,
    packages: Vec<PackageSummary>,
}

impl RootView {
    fn build(
        sel: &Selection,
        published: &[(String, pkg_set::SetsJson)],
        rows: &[Row],
        include: &[String],
        graph: Option<&DepGraph>,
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
        let row_ids: Vec<PackageId> =
            rows.iter().map(|r| PackageId::new(&r.name, &r.subpkg)).collect();
        let mut view = RootView {
            covered_by: vec![Vec::new(); rows.len()],
            pulled_by: vec![Vec::new(); rows.len()],
            root_row: vec![false; rows.len()],
            sets: Vec::new(),
            packages: Vec::new(),
        };
        for name in &sel.sets {
            let mut s = SetSummary {
                name: name.clone(),
                repos: published
                    .iter()
                    .filter(|(_, sj)| sj.sets.contains_key(name))
                    .map(|(n, _)| n.clone())
                    .collect(),
                present: 0,
                total: 0,
                deps: None,
                unresolved: None,
            };
            if !merged.contains(name) {
                s.unresolved = Some("not defined by any repo in the current chain".to_string());
            } else {
                match merged.expand(name) {
                    Err(e) => s.unresolved = Some(e.to_string()),
                    Ok(members) => {
                        let named = view.claim(&Cover::of(&members), rows, include);
                        for (i, n) in named.iter().enumerate() {
                            if *n {
                                view.covered_by[i].push(name.clone());
                            }
                        }
                        s.deps =
                            view.credit_closure(graph, &named, &row_ids, rows, &format!("+{name}"));
                        s.total = members.len();
                        s.present =
                            members.iter().filter(|m| member_present(m, &names, &ids)).count();
                    }
                }
            }
            verbose::log(
                3,
                format!("+{}: {}/{} member(s) present{}{}", s.name, s.present, s.total,
                    s.deps.map(|d| format!(", {d} dependency package(s)")).unwrap_or_default(),
                    s.unresolved.as_ref().map(|u| format!(" ({u})")).unwrap_or_default()),
            );
            view.sets.push(s);
        }
        for name in &sel.packages {
            let named = view.claim(&Cover::of(std::slice::from_ref(name)), rows, include);
            for (i, n) in named.iter().enumerate() {
                if *n {
                    view.root_row[i] = true;
                }
            }
            let deps = view.credit_closure(graph, &named, &row_ids, rows, name);
            // Same two shapes a set member can take, so the same test the set
            // path above uses. `names` holds bare package names, so asking it
            // about a subpkg-qualified root ("glibc/dev", "vim/enhanced" --
            // roots.toml is full of them) always answered false, and every one
            // of them was reported "(not installed)" while plainly installed.
            let present = member_present(name, &names, &ids);
            verbose::log(
                3,
                format!("{name}: package root{}{}", if present { "" } else { ", not installed" },
                    deps.map(|d| format!(", {d} dependency package(s)")).unwrap_or_default()),
            );
            view.packages.push(PackageSummary { name: name.clone(), present, deps });
        }
        verbose::log(
            1,
            format!(
                "list: {} row(s) explained by {} set root(s) and {} package root(s)",
                (0..rows.len()).filter(|i| view.hidden(*i) || view.root_row[*i]).count(),
                view.sets.len(),
                view.packages.len()
            ),
        );
        view
    }

    /// Which rows a root's membership names directly.
    fn claim(&self, cover: &Cover, rows: &[Row], include: &[String]) -> Vec<bool> {
        rows.iter().map(|r| cover.covers(r, include)).collect()
    }

    /// Walk `named` out to its dependency closure, recording `label` on every
    /// row it reaches. Returns how many distinct package names the closure
    /// picked up that the membership never named -- what the root pulled in.
    fn credit_closure(
        &mut self,
        graph: Option<&DepGraph>,
        named: &[bool],
        row_ids: &[PackageId],
        rows: &[Row],
        label: &str,
    ) -> Option<usize> {
        let graph = graph?;
        let seed: BTreeSet<PackageId> = named
            .iter()
            .enumerate()
            .filter(|(_, n)| **n)
            .map(|(i, _)| row_ids[i].clone())
            .collect();
        let reached = graph.reachable(&seed);
        let mut deps: BTreeSet<&str> = BTreeSet::new();
        for (i, r) in rows.iter().enumerate() {
            if reached.contains(&row_ids[i]) {
                self.pulled_by[i].push(label.to_string());
                if !named[i] {
                    deps.insert(r.name.as_str());
                }
            }
        }
        Some(deps.len())
    }

    /// Does a root account for this row well enough to take it off the
    /// listing? A row a package root names is never hidden -- that row *is*
    /// the root.
    fn hidden(&self, i: usize) -> bool {
        !self.root_row[i] && (!self.covered_by[i].is_empty() || !self.pulled_by[i].is_empty())
    }

    /// One row per set root, carrying how much of that set is here -- the same
    /// `present/total` fraction `pkg list-sets` prints, so the two commands
    /// cannot disagree about the same set -- and, when the closure was walked,
    /// what it pulled in beside it. Independent of the collapse level: both
    /// units are package names, which is what a set names, rather than rows,
    /// which is an artifact of how they are being displayed.
    fn set_lines(&self) -> Vec<Line> {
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
                        None => format!("[{}/{} members{}]", s.present, s.total, deps_suffix(s.deps)),
                    }),
                    note: None,
                }
            })
            .collect()
    }

    /// Mark each package root's own row as the intent it is. A root the
    /// listing does not hold gets a row of its own saying so.
    fn mark_package_roots(&self, lines: &mut Vec<Line>) {
        sort_lines(lines);
        let mut absent = Vec::new();
        for p in &self.packages {
            let note = Some(format!("[root{}]", deps_suffix(p.deps)));
            // A root names either one subpkg ("glibc/dev", matching a row's
            // `token`) or a whole package ("openssl", matching a collapsed
            // row's `token`, or failing that the first row of that `name`).
            // Matching on `name` alone never found a qualified root, so even
            // once `present` is right the row would still be duplicated by an
            // "(not installed)" line. Token first: in flat mode every row
            // carries a qualified token, and only the name fallback can
            // answer a bare root there.
            let hit = lines
                .iter()
                .position(|l| l.token == p.name)
                .or_else(|| lines.iter().position(|l| l.name == p.name))
                .or_else(|| {
                    // A qualified root whose subpkg is a runtime one has no
                    // row of its own: `collapse_main` folded it into the
                    // package's bracketed row (`vim/enhanced` lives inside
                    // `vim [/bin, /data, /enhanced]`). The package row is the
                    // row that holds it, so that is what carries the mark.
                    let (pkg, sub) = split_subpkg(&p.name);
                    sub?;
                    lines.iter().position(|l| l.token == pkg)
                });
            match hit {
                Some(i) if p.present => lines[i].note = note,
                _ => absent.push(Line {
                    name: p.name.clone(),
                    kind: 0,
                    subpkg: String::new(),
                    version: String::new(),
                    release: 0,
                    token: p.name.clone(),
                    vr: "-".to_string(),
                    repo: "-".to_string(),
                    bracket: Some("(not installed)".to_string()),
                    note: None,
                }),
            }
        }
        lines.extend(absent);
    }
}

fn deps_suffix(deps: Option<usize>) -> String {
    match deps {
        Some(1) => ", +1 dependency".to_string(),
        Some(n) if n > 0 => format!(", +{n} dependencies"),
        _ => String::new(),
    }
}

/// `--collapse` is a human-presentation flag; JSON is always the flat
/// per-subpkg list so a consumer sees every installed/available subpkg
/// unmerged. Each row carries every root that names it and every root that
/// reaches it (empty when none does), and the root summaries ride alongside --
/// attribution, never removal, which is why it does not depend on the collapse
/// level.
fn emit_json(all: bool, rows: &[Row], view: Option<&RootView>) {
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
                o["pulled_by"] = serde_json::json!(view.pulled_by[*i]);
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
            "deps_pulled":     s.deps,
            "unresolved":      s.unresolved,
        })).collect::<Vec<_>>());
        v["package_roots"] = serde_json::json!(view.packages.iter().map(|p| serde_json::json!({
            "name":        p.name,
            "installed":   p.present,
            "deps_pulled": p.deps,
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

    fn selection(sets: &[&str], packages: &[&str]) -> Selection {
        Selection {
            sets: sets.iter().map(|s| (*s).to_string()).collect(),
            packages: packages.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    /// The `--collapse=sets` view: declared membership, no closure walked.
    fn view(sets: &[&str], published: &[(String, pkg_set::SetsJson)], rows: &[Row]) -> RootView {
        RootView::build(&selection(sets, &[]), published, rows, &[], None)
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
        let v = view(
            &["aaa", "zzz"],
            &published(&[("Common", "aaa", &["openssl"]), ("Common", "zzz", &["openssl", "zlib"])]),
            &rows,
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
        let v = view(
            &["aaa", "zzz"],
            &published(&[("Common", "aaa", &["openssl"]), ("Common", "zzz", &["openssl"])]),
            &rows,
        );
        let credited: usize = v.sets.iter().map(|s| s.present).sum();
        let hidden = (0..rows.len()).filter(|i| v.hidden(*i)).count();
        assert_eq!((credited, hidden), (2, 1));
    }

    // A member the listing does not hold counts against the total, so a
    // partially installed set reads as the fraction it is.
    #[test]
    fn a_partly_installed_set_reports_the_fraction() {
        let rows = vec![row("openssl", "bin")];
        let v = view(&["sys"], &published(&[("Common", "sys", &["openssl", "zlib", "curl"])]), &rows);
        assert_eq!((v.sets[0].present, v.sets[0].total), (1, 3));
        assert_eq!(v.set_lines()[0].bracket.as_deref(), Some("[1/3 members]"));
    }

    // Union across the chain, not shadowing: two repos defining the same set
    // are contributors, and both are named on the row.
    #[test]
    fn set_row_names_every_contributing_repo() {
        let rows = vec![row("openssl", "bin"), row("zlib", "lib")];
        let v = view(
            &["sys"],
            &published(&[("Base", "sys", &["zlib"]), ("Common", "sys", &["openssl"])]),
            &rows,
        );
        assert_eq!(v.sets[0].present, 2, "the union covers both members");
        let line = &v.set_lines()[0];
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
        let v = view(&["sys"], &published(&[("Common", "sys", &["openssl"])]), &rows);
        assert_eq!(v.set_lines()[0].bracket.as_deref(), Some("[1/1 members]"));
    }

    #[test]
    fn a_root_the_chain_no_longer_defines_covers_nothing() {
        let rows = vec![row("openssl", "bin")];
        let v = view(&["ghost"], &published(&[("Common", "sys", &["openssl"])]), &rows);
        assert!(v.covered_by[0].is_empty());
        let line = &v.set_lines()[0];
        assert_eq!(line.repo, "-");
        let bracket = line.bracket.clone().unwrap();
        assert!(bracket.contains("not defined by any repo"), "{bracket}");
    }

    // A dangling nested +ref: the set is defined but does not expand. The root
    // still gets a row, carrying the reason rather than a count.
    #[test]
    fn an_unexpandable_root_reports_why() {
        let rows = vec![row("openssl", "bin")];
        let v = view(&["sys"], &published(&[("Common", "sys", &["+missing"])]), &rows);
        assert!(v.covered_by[0].is_empty());
        assert!(v.sets[0].unresolved.is_some());
        let bracket = v.set_lines()[0].bracket.clone().unwrap();
        assert!(bracket.starts_with('('), "{bracket}");
    }

    #[test]
    fn no_roots_covers_nothing_and_adds_no_rows() {
        let rows = vec![row("openssl", "bin")];
        let v = view(&[], &published(&[("Common", "sys", &["openssl"])]), &rows);
        assert_eq!(v.covered_by, vec![Vec::<String>::new()]);
        assert!(v.set_lines().is_empty());
    }

    // ---- roots: coverage by closure, not by declared membership ----

    /// xorg-server links libX11, libX11 links libxcb; htop is beside them and
    /// unrelated. The set names only xorg-server, which is what a curated set
    /// is allowed to look like.
    fn x11_rows() -> Vec<Row> {
        vec![
            row("xorg-server", "bin"),
            row("libX11", "lib"),
            row("libX11", "dev"),
            row("libxcb", "lib"),
            row("htop", "bin"),
        ]
    }

    fn x11_graph() -> DepGraph {
        DepGraph::from_edges(&[
            ("xorg-server", "bin", &[], &["soname:libX11.so.6"]),
            ("libX11", "lib", &["soname:libX11.so.6"], &["soname:libxcb.so.1"]),
            ("libxcb", "lib", &["soname:libxcb.so.1"], &[]),
            ("htop", "bin", &[], &[]),
        ])
    }

    // The whole point of the level: libX11 is not a member of +xorg and never
    // will be, but +xorg is why it is on the machine.
    #[test]
    fn a_set_covers_what_its_members_pulled_in() {
        let rows = x11_rows();
        let v = RootView::build(
            &selection(&["xorg"], &[]),
            &published(&[("Common", "xorg", &["xorg-server"])]),
            &rows,
            &[],
            Some(&x11_graph()),
        );
        assert_eq!(v.pulled_by[1], vec!["+xorg".to_string()], "libX11/lib");
        assert_eq!(v.pulled_by[3], vec!["+xorg".to_string()], "libxcb/lib");
        assert!(v.pulled_by[4].is_empty(), "htop is nobody's dependency");
        assert!(v.hidden(1) && v.hidden(3), "the libraries collapse into the set row");
        assert!(!v.hidden(4), "an unexplained row stays on the listing");
        // Membership is still membership: the closure never inflates it.
        assert_eq!((v.sets[0].present, v.sets[0].total, v.sets[0].deps), (1, 1, Some(2)));
        assert_eq!(
            v.set_lines()[0].bracket.as_deref(),
            Some("[1/1 members, +2 dependencies]")
        );
    }

    // A dev subpkg is reached by no runtime edge, so it survives the collapse
    // -- the residue is what nothing accounts for, and headers are exactly
    // that on a machine that never asked for them.
    #[test]
    fn a_dev_subpkg_nothing_runtime_needs_stays_on_the_listing() {
        let rows = x11_rows();
        let v = RootView::build(
            &selection(&["xorg"], &[]),
            &published(&[("Common", "xorg", &["xorg-server"])]),
            &rows,
            &[],
            Some(&x11_graph()),
        );
        assert!(!v.hidden(2), "libX11/dev");
    }

    // Without a graph -- `--collapse=sets` -- the bracket is the fraction
    // alone, and the libraries stay visible. The two levels really do answer
    // different questions.
    #[test]
    fn without_a_closure_a_set_covers_only_what_it_names() {
        let rows = x11_rows();
        let v = view(&["xorg"], &published(&[("Common", "xorg", &["xorg-server"])]), &rows);
        assert!(!v.hidden(1), "libX11/lib is not a member");
        assert_eq!(v.sets[0].deps, None);
        assert_eq!(v.set_lines()[0].bracket.as_deref(), Some("[1/1 members]"));
    }

    // A package root is recorded intent with no row of its own to summarise
    // into, so its row stays and says so.
    #[test]
    fn a_package_root_keeps_its_row_and_reports_what_it_pulled() {
        let rows = vec![row("htop", "bin"), row("ncurses", "lib")];
        let graph = DepGraph::from_edges(&[
            ("htop", "bin", &[], &["soname:libncurses.so.6"]),
            ("ncurses", "lib", &["soname:libncurses.so.6"], &[]),
        ]);
        let v = RootView::build(&selection(&[], &["htop"]), &published(&[]), &rows, &[], Some(&graph));
        assert!(!v.hidden(0), "the root's own row is the intent");
        assert!(v.hidden(1), "its library collapses into it");
        assert_eq!(v.packages[0].deps, Some(1));
        let mut lines = collapse_main(&[&rows[0]]);
        v.mark_package_roots(&mut lines);
        assert_eq!(lines[0].note.as_deref(), Some("[root, +1 dependency]"));
    }

    // A root that pulled nothing in still has to be distinguishable from the
    // residue around it, so the marker is not conditional on the count.
    #[test]
    fn a_package_root_with_no_dependencies_is_still_marked() {
        let rows = vec![row("htop", "bin")];
        let graph = DepGraph::from_edges(&[("htop", "bin", &[], &[])]);
        let v = RootView::build(&selection(&[], &["htop"]), &published(&[]), &rows, &[], Some(&graph));
        let mut lines = collapse_main(&[&rows[0]]);
        v.mark_package_roots(&mut lines);
        assert_eq!(lines[0].note.as_deref(), Some("[root]"));
    }

    // roots.toml is full of subpkg-qualified roots (glibc/dev, util-linux-lib/dev,
    // kernel-headers/dev). Presence was tested against the bare-name set, so
    // every one of them read as absent and got a duplicate "(not installed)"
    // row beside the row proving it installed.
    #[test]
    fn a_subpkg_qualified_root_is_found_by_its_own_row() {
        let rows = vec![row("glibc", "dev")];
        let v = RootView::build(
            &selection(&[], &["glibc/dev"]),
            &published(&[]),
            &rows,
            &[],
            Some(&DepGraph::from_edges(&[])),
        );
        assert!(v.packages[0].present, "glibc/dev is installed");
        let mut lines = collapse_main(&[&rows[0]]);
        v.mark_package_roots(&mut lines);
        assert_eq!(lines.len(), 1, "no ghost row: {lines:?}");
        assert_eq!(lines[0].note.as_deref(), Some("[root]"));
        assert!(lines.iter().all(|l| l.bracket.as_deref() != Some("(not installed)")));
    }

    // `enhanced` is a runtime subpkg, so collapse_main folds it into the vim
    // row and there is no vim/enhanced line to find. The row that holds it is
    // the row that carries the mark.
    #[test]
    fn a_qualified_root_collapsed_into_its_package_row_marks_that_row() {
        let rows = vec![row("vim", "bin"), row("vim", "enhanced")];
        let v = RootView::build(
            &selection(&[], &["vim/enhanced"]),
            &published(&[]),
            &rows,
            &[],
            Some(&DepGraph::from_edges(&[])),
        );
        assert!(v.packages[0].present);
        let mut lines = collapse_main(&[&rows[0], &rows[1]]);
        v.mark_package_roots(&mut lines);
        assert!(
            lines.iter().all(|l| l.bracket.as_deref() != Some("(not installed)")),
            "{lines:?}"
        );
        let vim = lines.iter().find(|l| l.token == "vim").expect("the collapsed vim row");
        assert_eq!(vim.note.as_deref(), Some("[root]"));
    }

    // A qualified root whose subpkg really is missing still reports, even
    // though its package is installed. Presence is per-subpkg, not per-name.
    #[test]
    fn a_qualified_root_whose_subpkg_is_absent_still_gets_a_row() {
        let rows = vec![row("glibc", "bin")];
        let v = RootView::build(
            &selection(&[], &["glibc/dev"]),
            &published(&[]),
            &rows,
            &[],
            Some(&DepGraph::from_edges(&[])),
        );
        assert!(!v.packages[0].present, "glibc/dev is not installed; glibc/bin is");
        let mut lines = collapse_main(&[&rows[0]]);
        v.mark_package_roots(&mut lines);
        let ghost = lines
            .iter()
            .find(|l| l.token == "glibc/dev")
            .expect("a row for the absent root");
        assert_eq!(ghost.bracket.as_deref(), Some("(not installed)"));
    }

    // Intent that no longer has an installation behind it -- the package was
    // removed outside pkg. The row is the report.
    #[test]
    fn an_uninstalled_package_root_still_gets_a_row() {
        let rows = vec![row("openssl", "bin")];
        let v = RootView::build(
            &selection(&[], &["htop"]),
            &published(&[]),
            &rows,
            &[],
            Some(&DepGraph::from_edges(&[])),
        );
        assert!(!v.packages[0].present);
        let mut lines = collapse_main(&[&rows[0]]);
        v.mark_package_roots(&mut lines);
        let ghost = lines.iter().find(|l| l.token == "htop").expect("a row for the root");
        assert_eq!(ghost.bracket.as_deref(), Some("(not installed)"));
        assert_eq!(ghost.vr, "-");
    }

    // Same rule as members, and the same price: a library two roots both reach
    // is counted by both and hidden once. What a root pulled in is a fact
    // about that root, not about which root was considered first.
    #[test]
    fn a_shared_dependency_is_credited_to_every_root_that_reaches_it() {
        let rows = vec![row("htop", "bin"), row("vim", "bin"), row("ncurses", "lib")];
        let graph = DepGraph::from_edges(&[
            ("htop", "bin", &[], &["soname:libncurses.so.6"]),
            ("vim", "bin", &[], &["soname:libncurses.so.6"]),
            ("ncurses", "lib", &["soname:libncurses.so.6"], &[]),
        ]);
        let v = RootView::build(
            &selection(&[], &["htop", "vim"]),
            &published(&[]),
            &rows,
            &[],
            Some(&graph),
        );
        assert_eq!(v.pulled_by[2], vec!["htop".to_string(), "vim".to_string()]);
        assert_eq!((v.packages[0].deps, v.packages[1].deps), (Some(1), Some(1)));
        assert_eq!((0..rows.len()).filter(|i| v.hidden(*i)).count(), 1);
    }

    // Sets and packages share one namespace, so an attribution label that did
    // not carry the sigil could not say which kind of root it meant.
    #[test]
    fn attribution_labels_carry_the_set_sigil() {
        let rows = vec![row("openssl", "bin")];
        let v = RootView::build(
            &selection(&["openssl"], &["openssl"]),
            &published(&[("Common", "openssl", &["openssl"])]),
            &rows,
            &[],
            Some(&DepGraph::from_edges(&[("openssl", "bin", &[], &[])])),
        );
        assert_eq!(v.pulled_by[0], vec!["+openssl".to_string(), "openssl".to_string()]);
        // Named by a set AND a package root: the package root wins the row,
        // because the set has somewhere else to say it.
        assert!(!v.hidden(0));
    }
}
