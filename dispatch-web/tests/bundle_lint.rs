//! The SPA's security invariants, held by `cargo test` rather than by
//! convention. bundle.js keeps an Admin-capable bearer in localStorage and
//! renders upstream-chosen text; every DOM write going through `h()` as a
//! text node is what keeps that safe, and nothing else in the browser
//! enforces it. Same shape as refusal_wording.rs: the bundle read as text,
//! no JS toolchain needed (except the `node --check`, skipped without node).

use std::collections::BTreeMap;
use std::path::PathBuf;

fn read(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

/// Lines that are code, not comments: the bundle's comments name the
/// banned sinks to say they are not used.
fn code_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
    src.lines().enumerate().map(|(i, l)| (i + 1, l)).filter(|(_, l)| {
        let t = l.trim_start();
        !(t.starts_with("//") || t.starts_with('*') || t.starts_with("/*"))
    })
}

#[test]
fn no_html_sink_or_string_eval_in_the_bundle() {
    let bundle = read("static/bundle.js");
    let banned = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setTimeout(\"",
        "setInterval(\"",
        "setTimeout(`",
        "setInterval(`",
        "srcdoc",
        " html:",
        "{html:",
    ];
    let hits: Vec<String> = code_lines(&bundle)
        .flat_map(|(n, l)| banned.iter().filter(move |b| l.contains(*b)).map(move |b| format!("{n}: {b}: {}", l.trim())))
        .collect();
    assert!(hits.is_empty(), "bundle.js writes markup or runs a string:\n{}", hits.join("\n"));
}

/// The start of every `href:` value, `.href =` and `setAttribute("href"`
/// target. A hash route, a same-origin path, `safeUrl(...)` or a helper
/// that builds one of those is fine; anything else is a data value that
/// could be `javascript:`.
const SAFE_HREF_STARTS: &[&str] = &[
    "\"#", "`#", "\"/", "`/", "null", "safeUrl(", "searchHash(", "closureHref(", "nvrHref(", "scanHref(",
    "targetHref(", "repoHref(", "reproArtifactUrl(", "imageTestArtifactUrl(",
    // `#/test-runs...` routes and `/api/v1/<kind>-tests/runs/...` paths,
    // every part encoded; the kind indexes a fixed table.
    "testRunHref(", "testRunsHref(", "testRunApi(", "testRunArtifactUrl(",
];

/// Variables reviewed by hand: each is built from a hash route, a
/// same-origin path or one of the helpers above, a few lines up from its
/// use. A new entry here needs the same reading.
const REVIEWED_HREFS: &[&str] = &[
    "a.run_id ? `#/builds/",
    "a.target_id ? targetHref(",
    "anchorHref",
    "b.target_id ? targetHref(",
    "buildHref(",
    "entity.href || fallbackHref",
    "facetHref",
    "c.href || \"#\"",
    "toggled(",
    "`${path}?${q.toString()}`",
    "search.clearHref",
    "packageTestsHref(",
    "upstreamsHref(",
    "idInfo.href",
    "it.href",
    "href(rows[0])",
    "actFind(",
    "links[0].href",
    "actTarget(",
    "l.href",
    "linkable",
    "name ? `#/images/",
    "p.target_id ? targetHref(",
    "pkgHref",
    "proposalHref",
    "prov.closure_name ? closureHref(",
    "r.href || \"#\"",
    "r.href }",
    "ref.href",
    "t.href",
    "url",
];

fn href_values(src: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        for key in ["href:", ".href =", "setAttribute(\"href\","] {
            let Some(at) = l.find(key) else { continue };
            if key == "href:" && l[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let mut v = l[at + key.len()..].trim().to_string();
            if v.is_empty() {
                v = lines.get(i + 1).map(|n| n.trim().to_string()).unwrap_or_default();
            }
            out.push((i + 1, v));
        }
    }
    out
}

#[test]
fn every_link_target_is_a_route_a_same_origin_path_or_checked() {
    let bundle = read("static/bundle.js");
    let unsafe_hrefs: Vec<String> = href_values(&bundle)
        .into_iter()
        .filter(|(_, v)| {
            !SAFE_HREF_STARTS.iter().any(|s| v.starts_with(s)) && !REVIEWED_HREFS.iter().any(|r| v.starts_with(r))
        })
        .map(|(n, v)| format!("{n}: {v}"))
        .collect();
    assert!(
        unsafe_hrefs.is_empty(),
        "an href from data needs safeUrl(), or a reading and a REVIEWED_HREFS entry:\n{}",
        unsafe_hrefs.join("\n")
    );
}

/// The CSP's `script-src 'self'` only holds while the shell has no inline
/// script and no inline handler.
#[test]
fn index_html_has_no_inline_script_or_handler() {
    let index = read("static/index.html");
    let lower = index.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(at) = rest.find("<script") {
        let tag_end = rest[at..].find('>').expect("a closed <script> tag") + at;
        let close = rest[tag_end..].find("</script>").expect("</script>") + tag_end;
        assert!(rest[tag_end + 1..close].trim().is_empty(), "inline script in index.html");
        rest = &rest[close..];
    }
    for (n, l) in lower.lines().enumerate() {
        let inline = l.split_whitespace().any(|w| w.starts_with("on") && w.contains('='));
        assert!(!inline, "index.html:{}: an inline handler: {l}", n + 1);
    }
}

/// A function declared twice at the bundle's top level is legal, and the
/// second silently wins: an edit to the first does nothing.
#[test]
fn no_top_level_function_is_declared_twice() {
    let bundle = read("static/bundle.js");
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut twice = Vec::new();
    for (n, l) in bundle.lines().enumerate() {
        let decl = l.strip_prefix("  async function ").or_else(|| l.strip_prefix("  function "));
        let Some(name) = decl.and_then(|d| d.split('(').next()) else { continue };
        if let Some(first) = seen.insert(name, n + 1) {
            twice.push(format!("{name}: lines {first} and {}", n + 1));
        }
    }
    assert!(twice.is_empty(), "declared twice:\n{}", twice.join("\n"));
}

/// A syntax error in bundle.js ships as a blank page; only `node --check`
/// sees it. Skipped where node is not installed.
#[test]
fn the_bundle_parses() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static/bundle.js");
    match std::process::Command::new("node").arg("--check").arg(&p).output() {
        Ok(out) => assert!(out.status.success(), "node --check: {}", String::from_utf8_lossy(&out.stderr)),
        Err(e) => eprintln!("skipping: node not runnable: {e}"),
    }
}

/// The workspace is ASCII only; a glyph the UI draws is a `\uXXXX` escape.
#[test]
fn the_shell_and_bundle_are_ascii() {
    for rel in ["static/bundle.js", "static/index.html"] {
        let src = read(rel);
        let bad: Vec<String> = src
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.is_ascii())
            .map(|(n, l)| format!("{rel}:{}: {}", n + 1, l.trim()))
            .collect();
        assert!(bad.is_empty(), "non-ASCII:\n{}", bad.join("\n"));
    }
}

/// Every top-level route rendered in node against recorded responses,
/// plus a route race and the pure helpers: tests/js/smoke.mjs. Skipped
/// where node is not installed.
#[test]
fn every_route_renders_against_recorded_responses() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/js/smoke.mjs");
    match std::process::Command::new("node").arg(&p).output() {
        Ok(out) => assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => eprintln!("skipping: node not runnable: {e}"),
    }
}
