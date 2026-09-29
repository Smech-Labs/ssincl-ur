//! `pkg license` -- what this machine, or the chain, is licensed under.
//!
//! Every input is already local. pkg-state holds each installed manifest;
//! `[license].spdx` is the recipe's `license_hint` carried verbatim and
//! authoritative; `[license].files` points at the text autobuilder-core
//! installed under `/usr/share/pkg-licenses/<pkg>/`, each entry carrying the
//! id askalono matched for *that file*. So the whole command is a state read
//! plus, for `--text`, a read of files this machine already has.
//!
//! Declared and detected are reported side by side and never reconciled. They
//! can disagree -- a vendored file under another license is ordinary -- and an
//! operator auditing a machine wants to see that rather than be handed one
//! blended answer.
//!
//! Every judgement about an expression goes through `pkg_format::spdx`, which
//! parses it into a tree. Nothing here tests the raw string: `Apache-2.0 OR
//! MIT` with Apache-2.0 denied is still installable and `GPL-2.0-only AND
//! MIT` with MIT denied is not, and only the parse can tell those apart.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use pkg_format::spdx::Expr;
use pkg_format::{LicenseFileEntry, Manifest};
use pkg_resolve::PackageId;

use crate::cli::{Collapse, LicenseArgs};
use crate::cmd::{Ctx, Error};
use crate::common::config::{LicenseConfig, Unknown};
use crate::common::{
    build_chain, collapse, repo, repo_labels,
    subpkg::{expand_installed, expand_repo},
    verbose,
};

/// Which set answered. Printed, because a name can be in both and the two
/// answers mean different things.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Subject {
    Installed,
    Chain,
}

impl Subject {
    fn as_str(self) -> &'static str {
        match self {
            Subject::Installed => "installed",
            Subject::Chain => "repo",
        }
    }
}

/// One subpackage's license facts.
struct Entry {
    name: String,
    subpkg: String,
    variant: Option<String>,
    version: String,
    release: u32,
    arch: String,
    declared: String,
    /// The parse of `declared`, or `None` when it does not parse.
    ///
    /// It always should: pkg-format validates the expression when it reads
    /// the manifest, so nothing unparseable reaches installed state or the
    /// index. A `None` here is therefore a pkg-format bug rather than a
    /// package problem -- but the report's job is to keep reporting, so it
    /// is folded into "unidentified" rather than aborting the listing.
    expr: Option<Expr>,
    text: Vec<LicenseFileEntry>,
}

impl Entry {
    fn of(name: &str, subpkg: &str, variant: Option<String>, m: &Manifest) -> Self {
        Entry {
            name: name.to_string(),
            subpkg: subpkg.to_string(),
            variant,
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            declared: m.license.spdx.clone(),
            expr: pkg_format::spdx::parse(&m.license.spdx).ok(),
            text: m.license.files.clone(),
        }
    }

    fn vr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }

    /// Every license id the expression names, in sorted order.
    fn ids(&self) -> Vec<String> {
        self.expr.as_ref().map(|e| e.ids().iter().map(|s| s.to_string()).collect()).unwrap_or_default()
    }

    /// The ids no choice through the expression can avoid.
    fn required(&self) -> Vec<String> {
        match &self.expr {
            Some(e) => e.ids().iter().filter(|id| e.is_required(id)).map(|s| s.to_string()).collect(),
            None => Vec::new(),
        }
    }

    fn unidentified(&self) -> bool {
        self.expr.as_ref().is_none_or(Expr::has_license_ref)
    }

    /// Terms the policy refuses that this expression actually names. Empty
    /// when the package passes, which is not the same as the policy having
    /// nothing to say about it.
    fn blocked_by(&self, cfg: &LicenseConfig) -> Vec<String> {
        match &self.expr {
            None => Vec::new(),
            Some(e) => e
                .ids()
                .iter()
                .chain(e.exceptions().iter())
                .filter(|t| !cfg.permits(t))
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Does the policy accept this package at all?
    fn passes(&self, cfg: &LicenseConfig) -> bool {
        if cfg.unknown == Unknown::Deny && self.unidentified() {
            return false;
        }
        match &self.expr {
            // Unparseable: nothing to evaluate. Only the unknown axis above
            // can refuse it, and if that is set to allow, so is this.
            None => true,
            Some(e) => e.satisfying_set(&|t: &str| cfg.permits(t)).is_some(),
        }
    }

    /// File ids the declared expression does not name, with the file each
    /// came from.
    ///
    /// Compared on the base license (`pkg_format::spdx::base_id`) and
    /// case-insensitively. A recipe declares the grant it makes
    /// (`GPL-2.0-or-later`) while the scanner reports the text it matched
    /// (`GPL-2.0-only`), and treating that pair as a disagreement reported
    /// 333 of 500 rows on a live install -- two thirds of the machine, all of
    /// it correct packaging. Neither is a spelling difference worth a
    /// human's attention; a genuinely different license is.
    fn undeclared_text(&self) -> Vec<(String, String)> {
        let declared: BTreeSet<String> = self
            .ids()
            .iter()
            .map(|i| pkg_format::spdx::base_id(i).to_ascii_lowercase())
            .collect();
        self.text
            .iter()
            .filter(|f| {
                !declared.contains(&pkg_format::spdx::base_id(&f.spdx).to_ascii_lowercase())
            })
            .map(|f| (f.spdx.clone(), f.path.clone()))
            .collect()
    }

    /// What two entries must agree on before one row may stand for both: the
    /// build and the license facts. A half-upgraded name holds two N-V-Rs, and
    /// folding them would claim one package's license for the other's bytes.
    fn key(&self) -> String {
        format!(
            "{} {} {}",
            self.vr(),
            self.declared,
            self.text.iter().map(|f| format!("{}={}", f.path, f.spdx)).collect::<Vec<_>>().join(",")
        )
    }
}

/// One report per invocation. `--match` is a filter rather than a report, so
/// it composes with all of them.
#[derive(PartialEq, Eq)]
enum Report {
    List,
    Summary,
    Unknown,
    Mismatch,
    Check,
}

pub fn run(ctx: &Ctx, args: LicenseArgs) -> Result<ExitCode, Error> {
    let level = collapse::package_level(ctx.collapse)?;
    let report = chosen_report(&args)?;
    let (subject, mut entries) = select(ctx, &args)?;
    if args.text && subject == Subject::Chain {
        return Err(Error::License(format!(
            "--text reads the installed license files; {} is not installed here -- \
             install it or drop --text",
            args.spec.as_deref().unwrap_or_default()
        )));
    }
    if let Some(glob) = &args.match_glob {
        entries.retain(|e| !matched_terms(e, glob).is_empty());
    }
    verbose::log(
        1,
        format!("license: {} {} subpackage(s)", entries.len(), subject.as_str()),
    );

    if ctx.json {
        if report == Report::Summary {
            emit_summary_json(subject, &entries, level);
        } else {
            emit_json(subject, &filtered(&entries, &report, &ctx.license), &args, &ctx.license);
        }
        // The verdict still rides on the exit code under --json: the document
        // reports what was found, and "found something" is not an error.
        return Ok(verdict(&entries, &report, &ctx.license));
    }
    if args.spec.is_some() {
        blocks(subject, &entries, level, &args)?;
        return Ok(ExitCode::SUCCESS);
    }
    match report {
        Report::List => listing(&entries, level, &args),
        Report::Summary => summary_report(&entries, level),
        Report::Unknown => filtered_report(&entries, level, why),
        Report::Mismatch => filtered_report(&entries, level, mismatch_why),
        Report::Check => return check_report(ctx, &entries, level),
    }
    Ok(ExitCode::SUCCESS)
}

/// Which report the flags asked for, refusing the combinations that would
/// have to answer two questions at once.
fn chosen_report(args: &LicenseArgs) -> Result<Report, Error> {
    if (args.text || args.files) && args.spec.is_none() {
        return Err(Error::License(format!(
            "--{} reports on one package; name it",
            if args.text { "text" } else { "files" }
        )));
    }
    let picked: Vec<(&str, Report)> = [
        ("--summary", Report::Summary),
        ("--unknown", Report::Unknown),
        ("--mismatch", Report::Mismatch),
        ("--check", Report::Check),
    ]
    .into_iter()
    .zip([args.summary, args.unknown, args.mismatch, args.check])
    .filter_map(|((flag, r), on)| on.then_some((flag, r)))
    .collect();
    if picked.len() > 1 {
        return Err(Error::License(format!(
            "{} are four different reports; ask for one",
            picked.iter().map(|(f, _)| *f).collect::<Vec<_>>().join(", ")
        )));
    }
    let Some((flag, report)) = picked.into_iter().next() else {
        if args.match_glob.is_some() && args.spec.is_some() {
            return Err(Error::License(
                "--match narrows a set; a named package is already one package".to_string(),
            ));
        }
        return Ok(Report::List);
    };
    if args.spec.is_some() {
        return Err(Error::License(format!(
            "{flag} reports over a whole set, so it takes no package argument; \
             `pkg license <name>` already says what that one declares"
        )));
    }
    Ok(report)
}

/// The subset a report is about. `--check` is the only one whose subset
/// depends on configuration rather than on the packages alone.
fn filtered<'a>(entries: &'a [Entry], report: &Report, cfg: &LicenseConfig) -> Vec<&'a Entry> {
    entries
        .iter()
        .filter(|e| match report {
            Report::List | Report::Summary => true,
            Report::Unknown => !why(e).is_empty(),
            Report::Mismatch => !e.undeclared_text().is_empty(),
            Report::Check => !e.passes(cfg),
        })
        .collect()
}

fn verdict(entries: &[Entry], report: &Report, cfg: &LicenseConfig) -> ExitCode {
    if *report == Report::Check && entries.iter().any(|e| !e.passes(cfg)) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// The entries the arguments name, and which set they came from.
///
/// With no package argument the subject is the whole installed set, or the
/// chain under `--all` -- the `pkg list` split. With one, the installed copy
/// is preferred and the chain is the fallback, because the usual question
/// about a name you have is what you are running; `--all` forces the other
/// answer. A name in neither reports both failures, since either one alone
/// reads as the wrong kind of typo.
fn select(ctx: &Ctx, args: &LicenseArgs) -> Result<(Subject, Vec<Entry>), Error> {
    let Some(spec) = args.spec.as_deref() else {
        return if args.all {
            Ok((Subject::Chain, chain_entries(ctx, None)?))
        } else {
            Ok((Subject::Installed, installed_entries(ctx, None)?))
        };
    };
    if args.all {
        return Ok((Subject::Chain, chain_entries(ctx, Some(spec))?));
    }
    match installed_entries(ctx, Some(spec)) {
        Ok(e) => Ok((Subject::Installed, e)),
        Err(Error::License(not_installed)) => match chain_entries(ctx, Some(spec)) {
            Ok(e) => Ok((Subject::Chain, e)),
            Err(Error::License(not_in_repo)) => {
                Err(Error::License(format!("{not_installed}, and {not_in_repo}")))
            }
            Err(other) => Err(other),
        },
        Err(other) => Err(other),
    }
}

fn installed_entries(ctx: &Ctx, spec: Option<&str>) -> Result<Vec<Entry>, Error> {
    let state = pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let wanted = match spec {
        None => None,
        Some(s) => {
            let installed: BTreeSet<PackageId> = state
                .list()
                .map(|(id, _)| PackageId::new(id.name.clone(), id.subpkg.clone()))
                .collect();
            Some(expand_installed(&installed, s).map_err(Error::License)?)
        }
    };
    Ok(state
        .list()
        .filter(|(id, _)| match &wanted {
            None => true,
            Some(w) => w.iter().any(|x| x.name == id.name && x.subpkg == id.subpkg),
        })
        .map(|(id, m)| Entry::of(&id.name, &id.subpkg, id.variant.clone(), m))
        .collect())
}

fn chain_entries(ctx: &Ctx, spec: Option<&str>) -> Result<Vec<Entry>, Error> {
    let idx = build_chain(ctx, false, repo::Facet::Resolve)?.shadowed_index();
    let wanted = match spec {
        None => None,
        Some(s) => Some(
            expand_repo(&idx, s, &repo_labels(ctx), &ctx.include_subpkgs).map_err(Error::License)?,
        ),
    };
    Ok(idx
        .manifests()
        .filter(|m| match &wanted {
            None => true,
            Some(w) => w
                .iter()
                .any(|x| x.name == m.package.name && x.subpkg == m.package.subpkg),
        })
        .map(|m| Entry::of(&m.package.name, &m.package.subpkg, None, m))
        .collect())
}

/// The trailing flag on a listing row. Never a second license -- silence
/// means the declared expression is an SPDX id and the text is on disk.
fn note(e: &Entry) -> String {
    match (e.unidentified(), e.text.is_empty()) {
        (true, true) => "unidentified, no text",
        (true, false) => "unidentified",
        (false, true) => "no text",
        (false, false) => "",
    }
    .to_string()
}

/// The same two facts as [`note`], said as a reason rather than a label.
fn why(e: &Entry) -> String {
    match (e.unidentified(), e.text.is_empty()) {
        (true, true) => "not an SPDX id, no text",
        (true, false) => "not an SPDX id",
        (false, true) => "no license text shipped",
        (false, false) => "",
    }
    .to_string()
}

/// Every id or exception `glob` names, matched case-insensitively.
fn matched_terms(e: &Entry, glob: &str) -> Vec<String> {
    let Some(expr) = &e.expr else {
        return Vec::new();
    };
    let g = glob.to_ascii_lowercase();
    expr.ids()
        .iter()
        .chain(expr.exceptions().iter())
        .filter(|t| {
            let t = t.to_ascii_lowercase();
            if crate::common::glob::is_pattern(&g) {
                crate::common::glob::matches(&g, &t)
            } else {
                g == t
            }
        })
        .map(|s| s.to_string())
        .collect()
}

/// What `--match` puts in the flag: which terms matched, and whether the
/// package is actually bound by them.
fn matched_note(e: &Entry, glob: &str) -> String {
    let hits = matched_terms(e, glob);
    if hits.is_empty() {
        return String::new();
    }
    let optional = e
        .expr
        .as_ref()
        .is_some_and(|x| hits.iter().all(|t| !x.is_required(t)));
    format!(
        "matched {}{}",
        hits.join(", "),
        if optional { ", optional" } else { "" }
    )
}

/// What `--mismatch` puts in the flag: each detected id the declared
/// expression does not name, and the file it came from.
fn mismatch_why(e: &Entry) -> String {
    e.undeclared_text()
        .iter()
        .map(|(spdx, path)| format!("{spdx} in {path}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn rows(entries: &[Entry], level: Collapse) -> Vec<collapse::Row<&Entry, String>> {
    match level {
        Collapse::None => entries
            .iter()
            .map(|e| collapse::Row {
                name: e.name.clone(),
                subpkg: Some(e.subpkg.clone()),
                key: e.key(),
                bracket: None,
                items: vec![e],
            })
            .collect(),
        _ => {
            let mut r = collapse::rows(entries.iter(), |e| (e.name.as_str(), e.subpkg.as_str()), |e| e.key());
            r.sort_by(|a, b| (&a.name, &a.subpkg, &a.key).cmp(&(&b.name, &b.subpkg, &b.key)));
            r
        }
    }
}

/// Render rows as `token  <expression>  [bracket]  (flag)`.
///
/// Deliberately not [`collapse::table`], which pads its detail column to the
/// widest row. A license expression is unbounded -- the installed set on this
/// machine already holds a 169-character `AND` chain -- so padding it would
/// indent all 665 other rows past it, and padding the bracket instead leaves
/// a 19-column gap on every row that has none. Only the token is padded,
/// which is what puts every expression at the same column to read down, and
/// the bracket then trails ragged exactly as `pkg list` leaves it.
///
/// The flag goes last and in parentheses: adjacent to the expression it
/// qualifies, and bracketed so `no text` cannot be misread as another term
/// of the expression.
fn table_lines(
    rows: &[collapse::Row<&Entry, String>],
    flag: impl Fn(&Entry) -> String,
) -> Vec<String> {
    let tokens: Vec<String> = rows.iter().map(collapse::Row::token).collect();
    let tw = tokens.iter().map(String::len).max().unwrap_or(0);
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let e = r.first();
            let mut line = format!("{:<tw$}  {}", tokens[i], e.declared);
            if let Some(b) = &r.bracket {
                line = format!("{line}  {b}");
            }
            let f = flag(e);
            if !f.is_empty() {
                line = format!("{line}  ({f})");
            }
            line
        })
        .collect()
}

fn listing(entries: &[Entry], level: Collapse, args: &LicenseArgs) {
    let rows = rows(entries, level);
    if rows.is_empty() {
        println!("(no packages)");
        return;
    }
    // Under --match the flag says what matched rather than what is missing:
    // the operator asked about one license, and every row is there because it
    // named it.
    let lines = match &args.match_glob {
        Some(g) => table_lines(&rows, |e| matched_note(e, g)),
        None => table_lines(&rows, note),
    };
    for line in lines {
        println!("{line}");
    }
}

/// A report that is a subset of the listing plus a reason per row: `--unknown`
/// and `--mismatch` differ only in which rows they keep and what they say
/// about them, and the denominator is every row the level produced.
fn filtered_report(entries: &[Entry], level: Collapse, reason: fn(&Entry) -> String) {
    let all = rows(entries, level);
    let total = all.len();
    let hits: Vec<collapse::Row<&Entry, String>> =
        all.into_iter().filter(|r| !reason(r.first()).is_empty()).collect();
    let n = hits.len();
    if !hits.is_empty() {
        for line in table_lines(&hits, reason) {
            println!("{line}");
        }
        println!("--");
    }
    println!("{n} of {total} packages");
}

/// Packages per license id, commonest first, with the count that are merely
/// offered it.
///
/// The `optional` column is the one that carries the report: without it a
/// dual-licensed corpus reads as far more encumbered than it is, because
/// every `A OR B` counts once under each. An id is optional for a package
/// when some choice through the expression avoids it.
fn summary_report(entries: &[Entry], level: Collapse) {
    let rows = rows(entries, level);
    let mut count: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let (mut unidentified, mut textless) = (0usize, 0usize);
    for r in &rows {
        let e = r.first();
        if e.unidentified() {
            unidentified += 1;
        }
        if e.text.is_empty() {
            textless += 1;
        }
        let required = e.required();
        for id in e.ids() {
            let slot = count.entry(id.clone()).or_default();
            slot.0 += 1;
            if !required.contains(&id) {
                slot.1 += 1;
            }
        }
    }
    let mut table: Vec<(&String, &(usize, usize))> = count.iter().collect();
    // Commonest first; ties by id, so the order is stable across runs.
    table.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(b.0)));
    if !table.is_empty() {
        let w = table.iter().map(|(id, _)| id.len()).max().unwrap_or(0);
        let cw = table.iter().map(|(_, c)| c.0.to_string().len()).max().unwrap_or(0);
        for (id, (packages, optional)) in &table {
            let mut line = format!("{:<w$}  {:>cw$}", id, packages);
            if *optional > 0 {
                line = format!("{line}  ({optional} optional)");
            }
            println!("{line}");
        }
        println!("--");
    }
    println!(
        "{} packages, {} distinct ids, {unidentified} unidentified, {textless} without text",
        rows.len(),
        table.len()
    );
}

/// Check the reported set against `[license]` in /etc/pkg.toml.
///
/// This is the only report with a verdict, and it exists because the
/// install-time gate never saw what was installed before the policy was
/// written. It reports and exits; what to do about a violation is the
/// operator's call, not this command's.
fn check_report(ctx: &Ctx, entries: &[Entry], level: Collapse) -> Result<ExitCode, Error> {
    let cfg = &ctx.license;
    if cfg.is_empty() {
        // Not an error, and emphatically not a clean bill of health: there
        // was nothing to check against.
        println!("no [license] policy configured; nothing to check");
        return Ok(ExitCode::SUCCESS);
    }
    let all = rows(entries, level);
    let total = all.len();
    let hits: Vec<collapse::Row<&Entry, String>> =
        all.into_iter().filter(|r| !r.first().passes(cfg)).collect();
    let n = hits.len();
    if hits.is_empty() {
        println!("0 of {total} packages violate [license]");
        return Ok(ExitCode::SUCCESS);
    }
    for line in table_lines(&hits, |e| refusal(e, cfg)) {
        println!("{line}");
    }
    println!("--");
    println!("{n} of {total} packages violate [license]");
    Ok(ExitCode::FAILURE)
}

/// Why the policy refused this package.
fn refusal(e: &Entry, cfg: &LicenseConfig) -> String {
    let blocked = e.blocked_by(cfg);
    let unknown = cfg.unknown == Unknown::Deny && e.unidentified();
    match (unknown, blocked.is_empty()) {
        (true, true) => "unidentified, and unknown = \"deny\"".to_string(),
        (true, false) => format!("unidentified, and denied: {}", blocked.join(", ")),
        (false, _) => format!("denied: {}", blocked.join(", ")),
    }
}

/// One block per distinct license fact, not per subpackage.
///
/// `[license]` is the same table across every subpackage of a source build,
/// and the listing rule that keeps `acl/doc` and `acl/man` on their own rows
/// is right for a listing -- they are content someone asked for by name --
/// but wrong here: it printed the same block three times for one package. So
/// the block view groups by name and license facts and names the subpackages
/// it covers. Two blocks for one name then means something real: a
/// half-upgraded package, or subpackages that genuinely differ.
///
/// `--collapse=none` is the way to ask for a block per subpackage anyway.
struct Block<'a> {
    name: String,
    subpkgs: Vec<String>,
    entry: &'a Entry,
}

impl Block<'_> {
    /// `name/subpkg` when the block stands for exactly one, else the bare
    /// name -- the `subpkgs:` line then says which.
    fn token(&self) -> String {
        match self.subpkgs.as_slice() {
            [only] => format!("{}/{only}", self.name),
            _ => self.name.clone(),
        }
    }
}

fn blocks_of(entries: &[Entry], level: Collapse) -> Vec<Block<'_>> {
    if level == Collapse::None {
        return entries
            .iter()
            .map(|e| Block { name: e.name.clone(), subpkgs: vec![e.subpkg.clone()], entry: e })
            .collect();
    }
    let mut by_key: std::collections::BTreeMap<(String, String), Vec<&Entry>> =
        std::collections::BTreeMap::new();
    for e in entries {
        by_key.entry((e.name.clone(), e.key())).or_default().push(e);
    }
    by_key
        .into_values()
        .map(|group| {
            let mut subpkgs: Vec<String> = group.iter().map(|e| e.subpkg.clone()).collect();
            subpkgs.sort();
            subpkgs.dedup();
            Block { name: group[0].name.clone(), subpkgs, entry: group[0] }
        })
        .collect()
}

fn blocks(
    subject: Subject,
    entries: &[Entry],
    level: Collapse,
    args: &LicenseArgs,
) -> Result<(), Error> {
    let blocks = blocks_of(entries, level);
    if args.text {
        return print_text(&blocks);
    }
    let multi = blocks.len() > 1;
    for b in &blocks {
        let e = b.entry;
        if args.files {
            if multi {
                println!("{}:", b.token());
            }
            print_files(&e.text, if multi { "  " } else { "" });
            continue;
        }
        println!("{} {}  ({})", b.token(), e.vr(), subject.as_str());
        if b.subpkgs.len() > 1 {
            println!(
                "subpkgs:   {}",
                b.subpkgs.iter().map(|s| format!("/{s}")).collect::<Vec<_>>().join(", ")
            );
        }
        println!("declared:  {}", e.declared);
        if e.text.is_empty() {
            println!("text:      none shipped");
            println!("           no license file matched in the source tree, so none was installed");
        } else {
            let w = e.text.iter().map(|f| f.path.len()).max().unwrap_or(0);
            for (i, f) in e.text.iter().enumerate() {
                let label = if i == 0 { "text:     " } else { "          " };
                println!("{label} {:<w$}  {}", f.path, f.spdx);
            }
        }
    }
    Ok(())
}

fn print_files(text: &[LicenseFileEntry], indent: &str) {
    let w = text.iter().map(|f| f.spdx.len()).max().unwrap_or(0);
    for f in text {
        println!("{indent}{:<w$}  {}", f.spdx, f.path);
    }
}

/// Cat every license file the selection ships, `head(1)`-style.
///
/// Fails when there is nothing to print. A caller that asked for the license
/// text must not read silence as a permissive license -- and a package with
/// `[license] files = []` is exactly the case where the declared expression
/// stands on the recipe's hint with no shipped text behind it.
fn print_text(blocks: &[Block]) -> Result<(), Error> {
    let mut printed = 0usize;
    let mut textless: Vec<String> = Vec::new();
    for b in blocks {
        let e = b.entry;
        if e.text.is_empty() {
            textless.push(format!("{} ({})", b.token(), e.declared));
            continue;
        }
        for f in &e.text {
            match std::fs::read(&f.path) {
                Ok(bytes) => {
                    if printed > 0 {
                        println!();
                    }
                    println!("==> {} <==", f.path);
                    print!("{}", String::from_utf8_lossy(&bytes));
                    printed += 1;
                }
                // One unreadable file must not cost the others.
                Err(err) => eprintln!("pkg: warning: {}: {err}", f.path),
            }
        }
    }
    if printed == 0 {
        return Err(Error::License(format!(
            "no license text to print for {}",
            if textless.is_empty() {
                "the named package".to_string()
            } else {
                textless.join(", ")
            }
        )));
    }
    for t in &textless {
        eprintln!("pkg: warning: {t} ships no license text");
    }
    Ok(())
}

/// One package's licence facts, the shape `pkg license --json` and the
/// composed-artifact report both carry.
///
/// `text` is `[]` rather than an absent key when nothing shipped: the absence
/// is the finding, and a consumer must be able to see it without inferring it
/// from a missing field. `ids` and `required` are the decomposition, so a
/// consumer never has to parse SPDX to ask "is there any GPL here" or "am I
/// actually bound by it".
fn package_json(e: &Entry, with_content: bool) -> serde_json::Value {
    serde_json::json!({
        "name":    e.name,
        "subpkg":  e.subpkg,
        "variant": e.variant,
        "version": e.version,
        "release": e.release,
        "arch":    e.arch,
        "declared": e.declared,
        "ids":      e.ids(),
        "required": e.required(),
        "unidentified": e.unidentified(),
        "text": e.text.iter().map(|f| {
            let mut o = serde_json::json!({ "path": f.path, "spdx": f.spdx });
            if with_content {
                let content = std::fs::read(&f.path)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .ok();
                o.as_object_mut().expect("object").insert(
                    "content".into(),
                    match content {
                        Some(c) => serde_json::Value::String(c),
                        None => serde_json::Value::Null,
                    },
                );
            }
            o
        }).collect::<Vec<_>>(),
    })
}

/// Always the flat per-subpackage list, whatever `--collapse` says.
fn emit_json(subject: Subject, entries: &[&Entry], args: &LicenseArgs, cfg: &LicenseConfig) {
    let packages: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            let mut v = package_json(e, args.text);
            let obj = v.as_object_mut().expect("object");
            if args.check {
                // Why the policy refused, not just that it did: a consumer
                // cannot recompute this without reimplementing the policy.
                obj.insert("blocked".into(), serde_json::json!(e.blocked_by(cfg)));
            }
            if args.mismatch {
                obj.insert(
                    "undeclared".into(),
                    serde_json::json!(e
                        .undeclared_text()
                        .into_iter()
                        .map(|(spdx, path)| serde_json::json!({ "spdx": spdx, "path": path }))
                        .collect::<Vec<_>>()),
                );
            }
            v
        })
        .collect();
    let v = serde_json::json!({
        "ok": true,
        "subject": subject.as_str(),
        "packages": packages,
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

/// The licence report that ships beside a composed artifact.
///
/// The SBOM already states every declared expression, exactly and in a
/// standard format. This is the detail that does not fit one: which file in
/// each package the scanner matched and what it matched it as, and the
/// running count of what could not be identified. Same per-package shape as
/// `pkg license --json`, so one parser reads both.
///
/// Licence *text* is deliberately not carried. It is in the image, at the
/// paths below.
pub fn composition_report(kind: &str, name: &str, manifests: &[(PackageId, Manifest)]) -> String {
    let entries: Vec<Entry> = manifests
        .iter()
        // pkg-resolve's id has no variant: a composed closure holds one build
        // per id, and a multi-installable name's variants are a property of
        // installed state rather than of a resolution.
        .map(|(id, m)| Entry::of(&id.name, &id.subpkg, None, m))
        .collect();
    let (unidentified, textless) = entries.iter().fold((0usize, 0usize), |(u, t), e| {
        (u + usize::from(e.unidentified()), t + usize::from(e.text.is_empty()))
    });
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    for e in &entries {
        for id in e.ids() {
            *ids.entry(id).or_default() += 1;
        }
    }
    let v = serde_json::json!({
        "schema": 1,
        "subject": kind,
        "name": name,
        "packages": entries.iter().map(|e| package_json(e, false)).collect::<Vec<_>>(),
        "licenses": ids
            .iter()
            .map(|(id, n)| serde_json::json!({ "id": id, "packages": n }))
            .collect::<Vec<_>>(),
        "totals": {
            "packages": entries.len(),
            "ids": ids.len(),
            "unidentified": unidentified,
            "without_text": textless,
        },
    });
    serde_json::to_string_pretty(&v).expect("json")
}

/// `--summary` is a different question, so it is a different document: the
/// per-package array would not answer it and the counts are not derivable
/// from it without redoing the required/optional split.
fn emit_summary_json(subject: Subject, entries: &[Entry], level: Collapse) {
    let rows = rows(entries, level);
    let mut count: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let (mut unidentified, mut textless) = (0usize, 0usize);
    for r in &rows {
        let e = r.first();
        if e.unidentified() {
            unidentified += 1;
        }
        if e.text.is_empty() {
            textless += 1;
        }
        let required = e.required();
        for id in e.ids() {
            let slot = count.entry(id.clone()).or_default();
            slot.0 += 1;
            if !required.contains(&id) {
                slot.1 += 1;
            }
        }
    }
    let licenses: Vec<serde_json::Value> = count
        .iter()
        .map(|(id, (packages, optional))| {
            serde_json::json!({ "id": id, "packages": packages, "optional": optional })
        })
        .collect();
    let v = serde_json::json!({
        "ok": true,
        "subject": subject.as_str(),
        "licenses": licenses,
        "totals": {
            "packages": rows.len(),
            "ids": count.len(),
            "unidentified": unidentified,
            "without_text": textless,
        },
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(declared: &str, text: &[(&str, &str)]) -> Entry {
        Entry {
            name: "x".into(),
            subpkg: "bin".into(),
            variant: None,
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
            declared: declared.into(),
            expr: pkg_format::spdx::parse(declared).ok(),
            text: text
                .iter()
                .map(|(p, s)| LicenseFileEntry { path: (*p).into(), spdx: (*s).into() })
                .collect(),
        }
    }

    fn cfg(deny: &[&str], allow: &[&str], unknown: Unknown) -> LicenseConfig {
        LicenseConfig {
            deny: deny.iter().map(|s| s.to_string()).collect(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            unknown,
        }
    }

    #[test]
    fn installed_variants_keep_their_variant() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = pkg_state::open(tmp.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        for version in ["6.9.0", "6.10.0"] {
            tx.add(pkg_format::Manifest {
                meta: Default::default(),
                package: pkg_format::PackageHeader {
                    name: "kernel".into(),
                    subpkg: "boot".into(),
                    version: version.into(),
                    release: 1,
                    arch: "x86_64".into(),
                },
                payload: pkg_format::PayloadRef {
                    algorithm: "tar.zst".into(),
                    sha256: "00".repeat(32),
                    size: 0,
                },
                deps: Default::default(),
                multi_installable: pkg_format::MultiInstallable { enabled: true },
                drops: Default::default(),
                license: pkg_format::License { spdx: "GPL-2.0-only".into(), files: Vec::new() },
                files: Vec::new(),
                signature: pkg_format::Signature {
                    algorithm: "ed25519".into(),
                    public_key: "00".repeat(32),
                    value: "00".repeat(64),
                },
            })
            .unwrap();
        }
        tx.commit().unwrap();
        drop(state);
        let ctx = Ctx {
            state_root: tmp.path().to_path_buf(),
            repo_dir: tmp.path().to_path_buf(),
            payload_dir: tmp.path().to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: std::path::PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        };
        let variants: Vec<Option<String>> =
            installed_entries(&ctx, None).unwrap().into_iter().map(|e| e.variant).collect();
        assert_eq!(variants.len(), 2);
        assert!(variants.contains(&Some("6.9.0-1".into())), "{variants:?}");
        assert!(variants.contains(&Some("6.10.0-1".into())), "{variants:?}");
    }

    #[test]
    fn the_escape_hatch_reads_as_unidentified() {
        assert!(!entry("MIT", &[]).unidentified());
        assert!(entry("MIT OR LicenseRef-vendor", &[]).unidentified());
    }

    // pkg-format validates the expression when it reads a manifest, so this
    // is unreachable through the front door -- but the report must still
    // report rather than panic on it, and an expression nothing can parse is
    // exactly an expression nothing can identify.
    #[test]
    fn an_unparseable_expression_is_unidentified_not_fatal() {
        let e = entry("Probably MIT or whatever", &[]);
        assert!(e.expr.is_none());
        assert!(e.unidentified());
        assert!(e.ids().is_empty());
        assert!(e.required().is_empty());
        assert_eq!(note(&e), "unidentified, no text");
    }

    #[test]
    fn note_says_only_what_is_wrong() {
        assert_eq!(note(&entry("MIT", &[("/a", "MIT")])), "");
        assert_eq!(note(&entry("MIT", &[])), "no text");
        assert_eq!(note(&entry("LicenseRef-x", &[("/a", "MIT")])), "unidentified");
        assert_eq!(note(&entry("LicenseRef-x", &[])), "unidentified, no text");
    }

    #[test]
    fn why_is_the_same_two_facts_as_a_reason() {
        assert_eq!(why(&entry("MIT", &[("/a", "MIT")])), "");
        assert_eq!(why(&entry("MIT", &[])), "no license text shipped");
        assert_eq!(why(&entry("LicenseRef-x", &[("/a", "MIT")])), "not an SPDX id");
        assert_eq!(why(&entry("LicenseRef-x", &[])), "not an SPDX id, no text");
    }

    #[test]
    fn ids_and_required_split_the_offered_from_the_binding() {
        let e = entry("MIT AND (GPL-2.0-only OR BSD-3-Clause)", &[]);
        assert_eq!(e.ids(), ["BSD-3-Clause", "GPL-2.0-only", "MIT"]);
        assert_eq!(e.required(), ["MIT"]);
    }

    #[test]
    fn match_is_case_insensitive_and_globs() {
        let e = entry("GPL-3.0-or-later WITH GCC-exception-3.1", &[]);
        assert_eq!(matched_terms(&e, "gpl-3.0-or-later"), ["GPL-3.0-or-later"]);
        assert_eq!(matched_terms(&e, "GPL-*"), ["GPL-3.0-or-later"]);
        // Exceptions are terms too, so a policy or a filter can name one.
        assert_eq!(matched_terms(&e, "*exception*"), ["GCC-exception-3.1"]);
        assert!(matched_terms(&e, "MIT").is_empty());
    }

    #[test]
    fn a_match_on_an_or_branch_reports_itself_optional() {
        assert_eq!(matched_note(&entry("Apache-2.0 OR MIT", &[]), "MIT"), "matched MIT, optional");
        assert_eq!(matched_note(&entry("Apache-2.0 AND MIT", &[]), "MIT"), "matched MIT");
        assert_eq!(matched_note(&entry("MIT", &[]), "Zlib"), "");
    }

    #[test]
    fn mismatch_names_the_file_the_id_came_from() {
        let e = entry("MIT", &[("/usr/share/pkg-licenses/x/COPYING", "ISC")]);
        assert_eq!(mismatch_why(&e), "ISC in /usr/share/pkg-licenses/x/COPYING");
        // A declared id is no mismatch, and case is not a difference.
        assert_eq!(mismatch_why(&entry("MIT", &[("/a", "mit")])), "");
        // Nor is the grant suffix: declaring "or later" over the bare text of
        // that license is how every GPL package in the corpus is shipped.
        assert_eq!(mismatch_why(&entry("GPL-2.0-or-later", &[("/a", "GPL-2.0-only")])), "");
        // A different license still is one.
        assert_eq!(
            mismatch_why(&entry("GPL-2.0-or-later", &[("/a", "LGPL-2.1-only")])),
            "LGPL-2.1-only in /a"
        );
    }

    // The reason the policy goes through the parse: an OR survives a denial
    // of one branch, an AND does not.
    #[test]
    fn a_denial_is_evaluated_over_the_expression_not_the_id_list() {
        let c = cfg(&["Apache-2.0"], &[], Unknown::Allow);
        assert!(entry("Apache-2.0 OR MIT", &[]).passes(&c));
        assert!(!entry("Apache-2.0 AND MIT", &[]).passes(&c));
        assert!(entry("MIT", &[]).passes(&c));
    }

    #[test]
    fn an_allowlist_refuses_what_it_does_not_name() {
        let c = cfg(&[], &["MIT", "BSD-*"], Unknown::Allow);
        assert!(entry("MIT AND BSD-3-Clause", &[]).passes(&c));
        assert!(!entry("MIT AND GPL-2.0-only", &[]).passes(&c));
    }

    #[test]
    fn the_unknown_axis_is_separate_from_the_lists() {
        let deny_unknown = cfg(&[], &[], Unknown::Deny);
        assert!(!entry("LicenseRef-vendor", &[]).passes(&deny_unknown));
        assert!(entry("MIT", &[]).passes(&deny_unknown));
        // With unknown = allow (the default), a LicenseRef passes unless a
        // list names it.
        assert!(entry("LicenseRef-vendor", &[]).passes(&cfg(&[], &[], Unknown::Allow)));
        assert!(!entry("LicenseRef-vendor", &[]).passes(&cfg(&["LicenseRef-*"], &[], Unknown::Allow)));
    }

    #[test]
    fn the_refusal_says_which_terms_were_refused() {
        let c = cfg(&["AGPL-3.0-only"], &[], Unknown::Deny);
        assert_eq!(refusal(&entry("AGPL-3.0-only", &[]), &c), "denied: AGPL-3.0-only");
        assert_eq!(
            refusal(&entry("LicenseRef-x", &[]), &c),
            "unidentified, and unknown = \"deny\""
        );
        assert_eq!(
            refusal(&entry("LicenseRef-x AND AGPL-3.0-only", &[]), &c),
            "unidentified, and denied: AGPL-3.0-only"
        );
    }

    // Two subpackages of one build share a key and fold; a differing N-V-R or
    // a differing license does not.
    #[test]
    fn the_row_key_covers_the_build_and_the_license() {
        let a = entry("MIT", &[("/a", "MIT")]);
        let mut b = entry("MIT", &[("/a", "MIT")]);
        b.subpkg = "lib".into();
        assert_eq!(a.key(), b.key());
        let mut c = entry("MIT", &[("/a", "MIT")]);
        c.release = 2;
        assert_ne!(a.key(), c.key());
        let d = entry("MIT AND Zlib", &[("/a", "MIT")]);
        assert_ne!(a.key(), d.key());
        let e = entry("MIT", &[("/a", "MIT"), ("/b", "Zlib")]);
        assert_ne!(a.key(), e.key());
    }

    #[test]
    fn collapse_none_keeps_one_row_per_subpackage() {
        let mut b = entry("MIT", &[]);
        b.subpkg = "lib".into();
        let entries = vec![entry("MIT", &[]), b];
        assert_eq!(rows(&entries, Collapse::None).len(), 2);
        assert_eq!(rows(&entries, Collapse::Main).len(), 1);
    }
}
