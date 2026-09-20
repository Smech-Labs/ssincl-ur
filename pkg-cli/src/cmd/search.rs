use crate::cli::{Collapse, SearchArgs};
use crate::cmd::{Ctx, Error};
use crate::common::{collapse, repo_index_for, repo_owners, verbose};

/// One matched capability: which relation it came from and its `ns:name` form.
struct CapHit {
    rel: &'static str,
    cap: String,
}

/// One package shipping a path the query names. `source` is the repo that
/// answers for the name, or `installed` when the hit came from pkg-state.
struct FileHit {
    source: String,
    name: String,
    subpkg: String,
    version: String,
    release: u32,
    path: String,
}

const INSTALLED: &str = "installed";

/// Does `path` match the query? Case-sensitive, unlike the name/capability
/// substring match: a path is an exact identifier, not prose.
///
/// The slash picks the subject -- a query containing `/` matches the whole
/// path, one without it matches the file name alone -- and `*`/`?` glob
/// whichever subject that chose. So `gzip` and `gz?p` and `*.so.6` all ask
/// about file names, while `/usr/bin/gzip` and `*/bin/gzip` ask about paths.
fn path_matches(query: &str, path: &str) -> bool {
    let subject =
        if query.contains('/') { path } else { path.rsplit('/').next().unwrap_or(path) };
    if query.contains('*') || query.contains('?') {
        glob_matches(query, subject)
    } else {
        query == subject
    }
}

/// `*` (any run of characters, including `/`) and `?` (exactly one) only --
/// no character classes, no brace expansion. Backtracking on the last star,
/// so it stays linear in practice and needs no dependency.
fn glob_matches(pattern: &str, s: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if let Some(s) = star {
            // The last star swallows one more character and we resume after it.
            pi = s + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// Every path in `m` the query names, in manifest order.
fn matched_paths(m: &pkg_format::Manifest, query: &str) -> Vec<String> {
    m.files
        .iter()
        .map(pkg_format::FileEntry::path)
        .filter(|p| path_matches(query, p))
        .map(str::to_string)
        .collect()
}

/// File hits from the repo chain, each attributed to the repo that answers for
/// the name (the cheap pin-file owner map, as `pkg list` uses).
fn repo_file_hits(
    idx: &pkg_resolve::RepoIndex,
    owners: &std::collections::BTreeMap<String, String>,
    query: &str,
) -> Vec<FileHit> {
    idx.manifests()
        .flat_map(|m| {
            matched_paths(m, query).into_iter().map(move |path| FileHit {
                source: owners.get(&m.package.name).cloned().unwrap_or_else(|| "-".to_string()),
                name: m.package.name.clone(),
                subpkg: m.package.subpkg.clone(),
                version: m.package.version.clone(),
                release: m.package.release,
                path,
            })
        })
        .collect()
}

/// File hits from an open pkg-state.
fn installed_file_hits(state: &pkg_state::State, query: &str) -> Vec<FileHit> {
    state
        .list()
        .flat_map(|(id, m)| {
            matched_paths(m, query).into_iter().map(move |path| FileHit {
                source: INSTALLED.to_string(),
                name: id.name.clone(),
                subpkg: id.subpkg.clone(),
                version: m.package.version.clone(),
                release: m.package.release,
                path,
            })
        })
        .collect()
}

/// Name and capability hits over any manifest source. `hits` is
/// `(name, subpkg, version, matched capabilities)`.
fn name_and_cap_hits<'a>(
    manifests: impl Iterator<Item = &'a pkg_format::Manifest>,
    args: &SearchArgs,
    q: &str,
) -> Vec<(String, String, String, Vec<CapHit>)> {
    manifests
        .filter_map(|m| {
            let name_hit = m.package.name.to_ascii_lowercase().contains(q)
                || m.package.subpkg.to_ascii_lowercase().contains(q);
            let mut caps = Vec::new();
            if args.provides {
                caps.extend(cap_hits(m.deps.provides.keys(), "provides", q));
            }
            if args.requires {
                caps.extend(cap_hits(m.deps.requires.keys(), "requires", q));
            }
            if args.conflicts {
                caps.extend(cap_hits(m.deps.conflicts.keys(), "conflicts", q));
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
        .collect()
}

/// Everything the query matches, from the repo chain and the installed set
/// both. `file_hits` stays empty unless `--file` was asked for; the chain
/// index is built either way, because the name/capability answer comes from
/// it.
fn chain_scope(
    ctx: &Ctx,
    args: &SearchArgs,
    q: &str,
) -> Result<(Vec<FileHit>, Vec<(String, String, String, Vec<CapHit>)>), Error> {
    // Only --file reads the file lists; every other dimension of a search is
    // answered from the head of each manifest.
    let facet = if args.file {
        crate::common::repo::Facet::Full
    } else {
        crate::common::repo::Facet::Resolve
    };
    let idx = repo_index_for(ctx, facet)?;
    let mut file_hits = Vec::new();
    if args.file {
        let p = verbose::phase("scan file lists");
        // An unreadable pkg-state is the ordinary non-root case here, so it
        // degrades to a warning and repo-only results rather than failing a
        // query the chain can still answer.
        match pkg_state::open_readonly(&ctx.state_root) {
            Ok(state) => file_hits = installed_file_hits(&state, &args.query),
            Err(e) => eprintln!("warning: cannot read installed state: {e}"),
        }
        verbose::log(2, format!("installed: {} file hit(s)", file_hits.len()));
        file_hits.extend(repo_file_hits(&idx, &repo_owners(ctx)?, &args.query));
        p.done_with(format!("{} hit(s)", file_hits.len()));
    }
    Ok((file_hits, name_and_cap_hits(idx.manifests(), args, q)))
}

/// `--installed`: answer from pkg-state alone. The point is what is *not*
/// here -- no `repo_index_for`, so none of the chain's current manifests are
/// parsed. That index build is the entire cost of a search (6.8s of a 7.3s
/// Common+Base query before this existed), and a question about what this
/// machine has does not need it.
///
/// Unlike the chain scope, an unreadable pkg-state is fatal rather than a
/// warning: there is no second source to fall back to, so degrading would
/// report "(no matches)" for a query that was never actually run.
fn installed_scope(
    ctx: &Ctx,
    args: &SearchArgs,
    q: &str,
) -> Result<(Vec<FileHit>, Vec<(String, String, String, Vec<CapHit>)>), Error> {
    let p = verbose::phase("scan installed set");
    let state =
        pkg_state::open_readonly(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let file_hits =
        if args.file { installed_file_hits(&state, &args.query) } else { Vec::new() };
    let hits = name_and_cap_hits(state.list().map(|(_, m)| m), args, q);
    p.done_with(format!("{} name hit(s), {} file hit(s)", hits.len(), file_hits.len()));
    Ok((file_hits, hits))
}

pub fn run(ctx: &Ctx, args: SearchArgs) -> Result<(), Error> {
    let q = args.query.to_ascii_lowercase();
    let (mut file_hits, mut hits) =
        if args.installed { installed_scope(ctx, &args, &q)? } else { chain_scope(ctx, &args, &q)? };
    if args.file {
        // Installed first (what this machine actually has), then the chain.
        file_hits.sort_by(|a, b| {
            let rank = |h: &FileHit| u8::from(h.source != INSTALLED);
            (rank(a), &a.name, &a.subpkg, &a.path, &a.source)
                .cmp(&(rank(b), &b.name, &b.subpkg, &b.path, &b.source))
        });
        file_hits.dedup_by(|a, b| {
            (&a.source, &a.name, &a.subpkg, &a.path) == (&b.source, &b.name, &b.subpkg, &b.path)
        });
    }
    hits.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    hits.dedup_by(|a, b| (&a.0, &a.1, &a.2) == (&b.0, &b.1, &b.2));
    verbose::log(
        1,
        format!("search: {} name/capability hit(s), {} file hit(s)", hits.len(), file_hits.len()),
    );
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
            "file_hits": file_hits.iter().map(|h| serde_json::json!({
                "source":  h.source,
                "name":    h.name,
                "subpkg":  h.subpkg,
                "version": h.version,
                "release": h.release,
                "path":    h.path,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if hits.is_empty() && file_hits.is_empty() {
        println!("(no matches)");
        return Ok(());
    }
    print_file_hits(&file_hits);
    for line in name_hit_lines(&hits, collapse::package_level(ctx.collapse)?) {
        println!("{line}");
    }
    Ok(())
}

/// Name and capability hits, collapsed as `level` says.
///
/// The matched capabilities are part of the collapse key, not a tail bolted
/// on after it: `soname:libssl.so.3` is provided by `openssl/lib` and by
/// nothing else, so a row folding several subpackages together is only ever
/// one that matched for the same reason. A plain name match -- the noisy case,
/// where searching `openssl` returned seven rows for one package -- has no
/// capabilities at all and folds to `openssl [/bin, /data, /lib]`.
fn name_hit_lines(hits: &[(String, String, String, Vec<CapHit>)], level: Collapse) -> Vec<String> {
    let tail = |caps: &[CapHit]| {
        if caps.is_empty() {
            return String::new();
        }
        let joined =
            caps.iter().map(|c| format!("{} {}", c.rel, c.cap)).collect::<Vec<_>>().join(", ");
        format!("({joined})")
    };
    if level == Collapse::None {
        return hits
            .iter()
            .map(|(n, s, ver, caps)| {
                let t = tail(caps);
                let sep = if t.is_empty() { "" } else { "  " };
                format!("{n}/{s}  {ver}{sep}{t}")
            })
            .collect();
    }
    let rows = collapse::rows(
        hits,
        |(n, s, _, _)| (n.as_str(), s.as_str()),
        |(_, _, ver, caps)| (ver.clone(), tail(caps)),
    );
    collapse::table(&rows, |r| r.key.0.clone(), |r| r.key.1.clone())
}

/// File hits get their own header'd table: the source column is what makes a
/// path answer useful ("installed, and it came from Base"), and it has no
/// counterpart in the name/capability lines.
fn print_file_hits(hits: &[FileHit]) {
    if hits.is_empty() {
        return;
    }
    let pkg = |h: &FileHit| format!("{}/{}", h.name, h.subpkg);
    let vr = |h: &FileHit| format!("{}-{}", h.version, h.release);
    let sw = hits.iter().map(|h| h.source.len()).max().unwrap().max("source".len());
    let pw = hits.iter().map(|h| pkg(h).len()).max().unwrap().max("package".len());
    let vw = hits.iter().map(|h| vr(h).len()).max().unwrap().max("version".len());
    println!("{:<sw$}  {:<pw$}  {:<vw$}  path", "source", "package", "version");
    for h in hits {
        println!("{:<sw$}  {:<pw$}  {:<vw$}  {}", h.source, pkg(h), vr(h), h.path);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_with_a_slash_is_an_exact_path() {
        assert!(path_matches("/usr/bin/gzip", "/usr/bin/gzip"));
        // Not a substring match: the debug copy of a binary is a different file.
        assert!(!path_matches("/usr/bin/gzip", "/usr/lib/debug/usr/bin/gzip.debug"));
        assert!(!path_matches("/bin/gzip", "/usr/bin/gzip"));
    }

    #[test]
    fn a_bare_token_matches_the_file_name() {
        assert!(path_matches("gzip", "/usr/bin/gzip"));
        assert!(!path_matches("gzip", "/usr/bin/gzip.1"));
        assert!(!path_matches("gzip", "/usr/share/doc/gzip/README"));
    }

    #[test]
    fn paths_match_case_sensitively() {
        assert!(!path_matches("/usr/bin/GZIP", "/usr/bin/gzip"));
        assert!(!path_matches("GZIP", "/usr/bin/gzip"));
    }

    #[test]
    fn a_metachar_globs_the_subject_the_slash_chose() {
        // With a `/`, the subject is the whole path.
        assert!(path_matches("/usr/lib64/*.so.6", "/usr/lib64/libc.so.6"));
        assert!(!path_matches("/usr/lib64/*.so.6", "/usr/lib64/libc.so.6.1"));
        // `*` spans `/`, so a leading star reaches any depth.
        assert!(path_matches("*/bin/gzip", "/usr/bin/gzip"));
        assert!(path_matches("/usr/*", "/usr/share/doc/gzip/README"));
        // Without one, it is the file name -- a glob there stays a file-name
        // question, so `*.so.6` finds every soname at any depth.
        assert!(path_matches("gz?p", "/usr/bin/gzip"));
        assert!(path_matches("*.so.6", "/usr/lib64/libc.so.6"));
        assert!(!path_matches("*.so.6", "/usr/lib64/libc.so.6.1"));
        assert!(!path_matches("gz?p", "/usr/share/doc/gzip/README"));
    }

    fn hit(
        name: &str,
        subpkg: &str,
        caps: &[(&'static str, &str)],
    ) -> (String, String, String, Vec<CapHit>) {
        (
            name.to_string(),
            subpkg.to_string(),
            "1.0".to_string(),
            caps.iter().map(|(rel, cap)| CapHit { rel, cap: cap.to_string() }).collect(),
        )
    }

    #[test]
    fn a_plain_name_match_collapses_to_one_row_per_package() {
        // The noisy case: `pkg search openssl` matched seven subpackages of
        // one package and printed seven rows.
        let hits = [
            hit("openssl", "bin", &[]),
            hit("openssl", "data", &[]),
            hit("openssl", "lib", &[]),
            hit("openssl", "dev", &[]),
            hit("openssl", "man", &[]),
        ];
        assert_eq!(
            name_hit_lines(&hits, Collapse::Main),
            [
                "openssl      1.0  [/bin, /data, /lib]",
                "openssl/dev  1.0",
                "openssl/man  1.0",
            ]
        );
    }

    #[test]
    fn a_capability_match_is_part_of_what_a_row_may_fold() {
        // Only openssl/lib provides the soname, so the collapsed row stands
        // for exactly the subpackage that matched -- and still says which.
        let hits = [hit("openssl", "lib", &[("provides", "soname:libssl.so.3")])];
        assert_eq!(
            name_hit_lines(&hits, Collapse::Main),
            ["openssl  1.0  [/lib]  (provides soname:libssl.so.3)"]
        );
        // Two subpackages matching for different reasons never share a row;
        // the matched capability is part of the key, so it also orders them.
        let split = [
            hit("openssl", "bin", &[("requires", "soname:libssl.so.3")]),
            hit("openssl", "lib", &[("provides", "soname:libssl.so.3")]),
        ];
        assert_eq!(
            name_hit_lines(&split, Collapse::Main),
            [
                "openssl  1.0  [/lib]  (provides soname:libssl.so.3)",
                "openssl  1.0  [/bin]  (requires soname:libssl.so.3)",
            ]
        );
    }

    #[test]
    fn the_flat_list_is_one_row_per_subpkg() {
        let hits = [hit("openssl", "lib", &[("provides", "soname:libssl.so.3")])];
        assert_eq!(
            name_hit_lines(&hits, Collapse::None),
            ["openssl/lib  1.0  (provides soname:libssl.so.3)"]
        );
    }

    #[test]
    fn glob_edges() {
        assert!(glob_matches("*", ""));
        assert!(glob_matches("**", "/a/b"));
        assert!(glob_matches("a*b*c", "axxbyyc"));
        assert!(!glob_matches("a*b*c", "axxbyy"));
        assert!(!glob_matches("?", ""));
        assert!(glob_matches("abc", "abc"));
        assert!(!glob_matches("abc", "abcd"));
        // Backtracking: the first star must give ground for the literal tail.
        assert!(glob_matches("*.so.6", "libc.so.6.so.6"));
    }
}
