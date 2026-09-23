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
//! Two things this deliberately does not do, both waiting on a public parsed
//! SPDX expression in pkg-format: decompose an expression into its ids
//! (`--summary`, `--match`) and evaluate one against a policy (`--check`).
//! Everything here answers from the expression string verbatim; nothing
//! re-implements the parser pkg-format already owns.

use std::collections::BTreeSet;

use pkg_format::{LicenseFileEntry, Manifest};
use pkg_resolve::PackageId;

use crate::cli::{Collapse, LicenseArgs};
use crate::cmd::{Ctx, Error};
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
            text: m.license.files.clone(),
        }
    }

    fn vr(&self) -> String {
        format!("{}-{}", self.version, self.release)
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

pub fn run(ctx: &Ctx, args: LicenseArgs) -> Result<(), Error> {
    let level = collapse::package_level(ctx.collapse)?;
    if (args.text || args.files) && args.spec.is_none() {
        return Err(Error::License(format!(
            "--{} reports on one package; name it",
            if args.text { "text" } else { "files" }
        )));
    }
    if args.unknown && args.spec.is_some() {
        return Err(Error::License(
            "--unknown reports over a whole set, so it takes no package argument; \
             `pkg license <name>` already says whether that one is identified"
                .to_string(),
        ));
    }
    let (subject, entries) = select(ctx, &args)?;
    verbose::log(
        1,
        format!("license: {} {} subpackage(s)", entries.len(), subject.as_str()),
    );

    if ctx.json {
        emit_json(subject, &entries, args.text);
        return Ok(());
    }
    if args.spec.is_some() {
        return blocks(subject, &entries, level, &args);
    }
    if args.unknown {
        unknown_report(&entries, level);
        return Ok(());
    }
    listing(&entries, level);
    Ok(())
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

/// Does the expression name a license the SPDX list cannot? `LicenseRef-x`
/// and the cross-document `DocumentRef-a:LicenseRef-b` are the format's
/// escape hatch (docs/design/format.md) -- part of the standard, not a
/// workaround, but a package using one is a package whose license nothing
/// downstream can identify from the id alone.
///
/// A prefix scan over the expression's delimited tokens, not a parse: it
/// answers only "does any token name a ref", which every well-formed
/// expression spells the same way. Decomposing an expression into its ids is
/// pkg-format's job and lands with the public expression type.
fn unidentified(spdx: &str) -> bool {
    spdx.split(|c: char| c.is_ascii_whitespace() || c == '(' || c == ')')
        .any(|t| t.starts_with("LicenseRef-") || t.starts_with("DocumentRef-"))
}

/// The trailing flag on a listing row. Never a second license -- silence means
/// the declared expression is an SPDX id and the text is on disk.
fn note(e: &Entry) -> String {
    match (unidentified(&e.declared), e.text.is_empty()) {
        (true, true) => "unidentified, no text",
        (true, false) => "unidentified",
        (false, true) => "no text",
        (false, false) => "",
    }
    .to_string()
}

/// The same two facts as [`note`], said as a reason rather than a label.
fn why(e: &Entry) -> String {
    match (unidentified(&e.declared), e.text.is_empty()) {
        (true, true) => "not an SPDX id, no text",
        (true, false) => "not an SPDX id",
        (false, true) => "no license text shipped",
        (false, false) => "",
    }
    .to_string()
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

fn listing(entries: &[Entry], level: Collapse) {
    let rows = rows(entries, level);
    if rows.is_empty() {
        println!("(no packages)");
        return;
    }
    for line in table_lines(&rows, note) {
        println!("{line}");
    }
}

fn unknown_report(entries: &[Entry], level: Collapse) {
    let all = rows(entries, level);
    let total = all.len();
    let hits: Vec<collapse::Row<&Entry, String>> =
        all.into_iter().filter(|r| !why(r.first()).is_empty()).collect();
    let n = hits.len();
    if !hits.is_empty() {
        for line in table_lines(&hits, why) {
            println!("{line}");
        }
        println!("--");
    }
    println!("{n} of {total} packages");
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
                // One unreadable file must not cost the others: the likely
                // cause is a package installed into a root other than this
                // one, not a missing license.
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

/// Always the flat per-subpackage list, whatever `--collapse` says.
///
/// `text` is `[]` rather than an absent key when nothing shipped: the absence
/// is the finding, and a consumer must be able to see it without inferring it
/// from a missing field. There is deliberately no decomposition of `declared`
/// into ids here -- that needs the parse pkg-format has not published yet, and
/// a half-answer keyed the same way would be worse than none.
fn emit_json(subject: Subject, entries: &[Entry], with_text: bool) {
    let packages: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "name":    e.name,
                "subpkg":  e.subpkg,
                "variant": e.variant,
                "version": e.version,
                "release": e.release,
                "arch":    e.arch,
                "declared": e.declared,
                "unidentified": unidentified(&e.declared),
                "text": e.text.iter().map(|f| {
                    let mut o = serde_json::json!({ "path": f.path, "spdx": f.spdx });
                    if with_text {
                        let content = std::fs::read(&f.path)
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .ok();
                        o.as_object_mut().unwrap().insert(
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
        })
        .collect();
    let v = serde_json::json!({
        "ok": true,
        "subject": subject.as_str(),
        "packages": packages,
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
            text: text
                .iter()
                .map(|(p, s)| LicenseFileEntry { path: (*p).into(), spdx: (*s).into() })
                .collect(),
        }
    }

    #[test]
    fn a_plain_id_is_identified() {
        assert!(!unidentified("MIT"));
        assert!(!unidentified("Apache-2.0 OR MIT"));
        assert!(!unidentified("GPL-3.0-or-later WITH GCC-exception-3.1"));
    }

    #[test]
    fn the_escape_hatch_is_unidentified_wherever_it_sits() {
        assert!(unidentified("LicenseRef-intel-ucode"));
        assert!(unidentified("MIT AND LicenseRef-vendor"));
        assert!(unidentified("(MIT OR LicenseRef-vendor)"));
        assert!(unidentified("DocumentRef-spdx:LicenseRef-x"));
        assert!(unidentified("GPL-2.0-only WITH LicenseRef-custom-exception"));
    }

    // An id that merely contains the word must not trip the scan -- the
    // escape hatch is a prefix, and SPDX ids are free to contain anything.
    #[test]
    fn an_id_that_only_mentions_a_ref_is_not_one() {
        assert!(!unidentified("NotALicenseRef-x"));
        assert!(!unidentified("MIT-LicenseRef"));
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
