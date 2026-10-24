//! Release-history back-test (#[ignore], data-driven).
//!
//! Walks cached GitHub release histories for every GitHub-sourced
//! recipe in a registry and verifies, against REAL release
//! sequences:
//!
//!   - detection: for each adjacent transition tag_a -> tag_b, a
//!     recipe sitting at tag_a's version plans a bump to tag_b
//!     (including cross-branch "downgrades" -- the watcher
//!     over-fires on regressions by design, so those must plan
//!     mechanically too);
//!   - plan quality: the planned url changes and embeds the new
//!     version or tag; apply() performs and self-verifies the
//!     four-line rewrite;
//!   - idempotency: every tag against a recipe already at its own
//!     version plans to None.
//!
//! Inputs (the test is offline unless UW_BACKTEST_HEAD > 0):
//!
//!   UW_BACKTEST_RELEASES  dir of <name>.json (GitHub
//!                         /repos/O/R/releases?per_page=N payloads,
//!                         full or slimmed to tag_name / draft /
//!                         prerelease / published_at). Defaults to
//!                         the committed tests/data/backtest-releases
//!                         snapshot (taken 2026-06-07).
//!   UW_BACKTEST_REGISTRY  recipes dir (<name>/recipe.toml)
//!   UW_BACKTEST_HEAD      optional: HEAD-check the N newest
//!                         derived urls per repo (network)
//!
//! Run:
//!   UW_BACKTEST_RELEASES=... UW_BACKTEST_REGISTRY=... \
//!   cargo test -p upstream-watcher --test backtest -- \
//!     --ignored --nocapture

use std::fs;
use std::path::Path;

use serde::Deserialize;
use upstream_watcher::bump;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
}

const DUMMY_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Reconstruct what the recipe looked like at `tag`'s version, from
/// the real current recipe text. Recipes pin one artifact style, so
/// back-substituting the version/tag reproduces the historic file.
fn recipe_at(real_text: &str, tag: &str, name: &str) -> Result<String, String> {
    match bump::plan(real_text, Path::new(name), tag) {
        Ok(None) => Ok(real_text.to_string()),
        Ok(Some(p)) => bump::apply(real_text, Path::new(name), &p, DUMMY_SHA)
            .map_err(|e| format!("fixture apply({tag}): {e}")),
        Err(e) => Err(format!("fixture plan({tag}): {e}")),
    }
}

#[derive(Default)]
struct Tally {
    tags: usize,
    idem_ok: usize,
    transitions: usize,
    trans_ok: usize,
    head_ok: usize,
    head_tried: usize,
    failures: Vec<String>,
}

fn head_status(url: &str) -> u16 {
    match system_tls::apply(ureq::AgentBuilder::new()).build().head(url).call() {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(s, _)) => s,
        Err(_) => 0,
    }
}

#[test]
#[ignore = "data back-test: needs cached release JSONs + a registry"]
fn backtest_release_history() {
    let releases_dir = std::env::var("UW_BACKTEST_RELEASES").unwrap_or_else(|_| {
        format!(
            "{}/tests/data/backtest-releases",
            env!("CARGO_MANIFEST_DIR")
        )
    });
    let registry = std::env::var("UW_BACKTEST_REGISTRY")
        .expect("set UW_BACKTEST_REGISTRY to a recipes dir (<name>/recipe.toml)");
    let head_n: usize = std::env::var("UW_BACKTEST_HEAD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut entries: Vec<_> = fs::read_dir(&releases_dir)
        .expect("read releases dir")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "no release JSONs in {releases_dir}");

    let mut grand = Tally::default();
    println!(
        "{:<14} {:>4} {:>9} {:>11} {:>6}",
        "recipe", "tags", "idem", "transitions", "HEAD"
    );
    for path in entries {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let recipe_path = format!("{registry}/{name}/recipe.toml");
        let real_text = match fs::read_to_string(&recipe_path) {
            Ok(t) => t,
            Err(e) => {
                grand
                    .failures
                    .push(format!("{name}: read {recipe_path}: {e}"));
                continue;
            }
        };
        let raw: Vec<Release> =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).expect("release json");
        let mut releases: Vec<Release> = raw
            .into_iter()
            .filter(|r| !r.draft && !r.prerelease)
            .collect();
        releases.sort_by(|a, b| a.published_at.cmp(&b.published_at));
        let tags: Vec<&str> = releases.iter().map(|r| r.tag_name.as_str()).collect();

        let mut t = Tally {
            tags: tags.len(),
            ..Default::default()
        };
        for tag in &tags {
            match recipe_at(&real_text, tag, &name) {
                Ok(fixture) => match bump::plan(&fixture, Path::new(&name), tag) {
                    Ok(None) => t.idem_ok += 1,
                    Ok(Some(p)) => t.failures.push(format!(
                        "{name}: NOT idempotent at {tag}: planned {} -> {}",
                        p.old_version, p.new_version
                    )),
                    Err(e) => t.failures.push(format!("{name}: idem plan({tag}): {e}")),
                },
                Err(e) => t.failures.push(format!("{name}: {e}")),
            }
        }
        let mut newest_urls: Vec<String> = Vec::new();
        for pair in tags.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            t.transitions += 1;
            let fixture = match recipe_at(&real_text, a, &name) {
                Ok(f) => f,
                Err(e) => {
                    t.failures.push(format!("{name}: {e}"));
                    continue;
                }
            };
            match bump::plan(&fixture, Path::new(&name), b) {
                Ok(Some(p)) => {
                    let mut ok = true;
                    if p.new_url == p.old_url {
                        t.failures
                            .push(format!("{name}: {a} -> {b}: url did not change"));
                        ok = false;
                    }
                    if !p.new_url.contains(&p.new_version) && !p.new_url.contains(b) {
                        t.failures.push(format!(
                            "{name}: {a} -> {b}: derived url {} embeds neither {} nor {b}",
                            p.new_url, p.new_version
                        ));
                        ok = false;
                    }
                    if let Err(e) = bump::apply(&fixture, Path::new(&name), &p, DUMMY_SHA) {
                        t.failures.push(format!("{name}: {a} -> {b}: apply: {e}"));
                        ok = false;
                    }
                    if ok {
                        t.trans_ok += 1;
                        newest_urls.push(p.new_url);
                    }
                }
                Ok(None) => {
                    // Distinct tags mapping to one version (re-tag /
                    // re-publish) -- count as detection-correct.
                    t.trans_ok += 1;
                }
                Err(e) => t.failures.push(format!("{name}: {a} -> {b}: plan: {e}")),
            }
        }
        for url in newest_urls.iter().rev().take(head_n) {
            t.head_tried += 1;
            let status = head_status(url);
            if (200..400).contains(&status) {
                t.head_ok += 1;
            } else {
                println!("  [head {status}] {name}: {url}");
            }
        }
        println!(
            "{:<14} {:>4} {:>6}/{:<3} {:>7}/{:<3} {:>3}/{:<2}",
            name, t.tags, t.idem_ok, t.tags, t.trans_ok, t.transitions, t.head_ok, t.head_tried
        );
        grand.tags += t.tags;
        grand.idem_ok += t.idem_ok;
        grand.transitions += t.transitions;
        grand.trans_ok += t.trans_ok;
        grand.head_ok += t.head_ok;
        grand.head_tried += t.head_tried;
        grand.failures.extend(t.failures);
    }
    println!(
        "\nTOTAL: {} tags, idempotent {}/{}, transitions {}/{}, HEAD {}/{}",
        grand.tags,
        grand.idem_ok,
        grand.tags,
        grand.trans_ok,
        grand.transitions,
        grand.head_ok,
        grand.head_tried
    );
    for f in &grand.failures {
        println!("FAIL: {f}");
    }
    assert!(
        grand.failures.is_empty(),
        "{} back-test failures",
        grand.failures.len()
    );
}
