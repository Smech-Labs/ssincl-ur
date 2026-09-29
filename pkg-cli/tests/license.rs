//! `pkg license` -- the installed set's licenses, and one package's.

use std::path::Path;
use std::process::{Command, Output};

use pkg_format::{License, LicenseFileEntry, Manifest};

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn run(state_root: &Path, args: &[&str]) -> Output {
    run_with_config(state_root, support::empty_config(), args)
}

fn run_with_config(state_root: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(config)
        .arg("--state-root")
        .arg(state_root)
        .args(args)
        .output()
        .expect("spawn pkg")
}

/// A `/etc/pkg.toml` holding just a `[license]` table.
fn policy(dir: &Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("pkg.toml");
    std::fs::write(&p, format!("[license]\n{body}")).unwrap();
    p
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Column padding depends on the widest row, which is not what these tests
/// are about: squash runs of spaces so an assertion states the column order
/// and content without pinning every other row's width.
fn squash(s: &str) -> String {
    s.split('\n')
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A manifest for `name/subpkg` declaring `spdx` and shipping `text`
/// (`(path, spdx)` pairs).
fn pkg(name: &str, subpkg: &str, spdx: &str, text: &[(&str, &str)]) -> Manifest {
    let mut m = fixture_manifest(name, "1.0");
    m.package.subpkg = subpkg.into();
    m.license = License {
        spdx: spdx.into(),
        files: text
            .iter()
            .map(|(p, s)| LicenseFileEntry { path: (*p).into(), spdx: (*s).into() })
            .collect(),
    };
    m
}

fn install(state_root: &Path, manifests: &[Manifest]) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    for m in manifests {
        tx.add(m.clone()).unwrap();
    }
    tx.commit().unwrap();
}

/// gzip (bin+man, GPL with two license files on disk), fontconfig (lib+dev,
/// MIT with no text at all) and tzdata (data, the LicenseRef escape hatch).
/// Returns (state_root, license-file dir, tempdir guard).
fn machine() -> (std::path::PathBuf, std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let lic = tmp.path().join("licenses");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&lic).unwrap();
    let copying = lic.join("COPYING");
    let lgpl = lic.join("COPYING.LGPL");
    std::fs::write(&copying, "GNU GENERAL PUBLIC LICENSE\nVersion 3\n").unwrap();
    std::fs::write(&lgpl, "GNU LESSER GENERAL PUBLIC LICENSE\n").unwrap();
    let text: Vec<(&str, &str)> = vec![
        (copying.to_str().unwrap(), "GPL-3.0-only"),
        (lgpl.to_str().unwrap(), "LGPL-2.1-only"),
    ];
    install(
        &state_root,
        &[
            pkg("gzip", "bin", "GPL-3.0-or-later", &text),
            pkg("gzip", "man", "GPL-3.0-or-later", &text),
            pkg("fontconfig", "lib", "MIT", &[]),
            pkg("fontconfig", "dev", "MIT", &[]),
            pkg("tzdata", "data", "LicenseRef-public-domain", &[]),
        ],
    );
    (state_root, lic, tmp)
}

#[test]
fn the_listing_carries_the_expression_and_flags_only_what_is_wrong() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = squash(&stdout(&out));
    // A package with an SPDX id and text on disk carries no trailing flag.
    assert!(s.contains("gzip GPL-3.0-or-later [/bin]\n"), "{s}");
    // Missing text and an unidentifiable id are flagged, and separately.
    assert!(s.contains("fontconfig MIT [/lib] (no text)\n"), "{s}");
    assert!(
        s.contains("tzdata LicenseRef-public-domain [/data] (unidentified, no text)\n"),
        "{s}"
    );
    // The listing keeps every name on a row, non-runtime subpackages included.
    assert!(s.contains("gzip/man"), "{s}");
    assert!(s.contains("fontconfig/dev"), "{s}");
}

#[test]
fn collapse_none_is_one_row_per_subpackage() {
    let (state, _lic, _t) = machine();
    let s = stdout(&run(&state, &["license", "--collapse=none"]));
    assert_eq!(s.lines().count(), 5, "{s}");
    assert!(s.contains("gzip/bin"), "{s}");
    assert!(s.contains("fontconfig/lib"), "{s}");
    // No bracket at this level: each row is exactly one subpackage.
    assert!(!s.contains('['), "{s}");
}

#[test]
fn the_installed_set_collapse_levels_are_refused_here() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "--collapse=roots"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("pkg list"), "{}", stderr(&out));
}

#[test]
fn one_package_is_one_block_naming_the_subpackages_it_covers() {
    let (state, lic, _t) = machine();
    let out = run(&state, &["license", "gzip"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    // Not one block per subpackage: [license] is the same table across a
    // source build, so /bin and /man share one block.
    assert_eq!(s.matches("declared:").count(), 1, "{s}");
    assert!(s.contains("gzip 1.0-1  (installed)"), "{s}");
    assert!(s.contains("subpkgs:   /bin, /man"), "{s}");
    assert!(s.contains("declared:  GPL-3.0-or-later"), "{s}");
    // Declared and detected are both shown, unreconciled: the per-file ids
    // here disagree with the declared expression, which is ordinary.
    assert!(
        squash(&s).contains(&format!("{} GPL-3.0-only", lic.join("COPYING").display())),
        "{s}"
    );
    assert!(s.contains("LGPL-2.1-only"), "{s}");
}

#[test]
fn a_package_shipping_no_text_says_so_in_the_block() {
    let (state, _lic, _t) = machine();
    let s = stdout(&run(&state, &["license", "fontconfig"]));
    assert!(s.contains("text:      none shipped"), "{s}");
    assert!(s.contains("no license file matched in the source tree"), "{s}");
}

#[test]
fn two_licenses_under_one_name_stay_two_blocks() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    install(
        &state,
        &[pkg("split", "bin", "GPL-2.0-only", &[]), pkg("split", "lib", "MIT", &[])],
    );
    let s = stdout(&run(&state, &["license", "split"]));
    assert_eq!(s.matches("declared:").count(), 2, "{s}");
    assert!(s.contains("split/bin"), "{s}");
    assert!(s.contains("split/lib"), "{s}");
    // One subpackage each, so neither block needs a subpkgs line.
    assert!(!s.contains("subpkgs:"), "{s}");
}

#[test]
fn files_lists_the_per_file_evidence() {
    let (state, lic, _t) = machine();
    let s = stdout(&run(&state, &["license", "gzip", "--files"]));
    assert_eq!(
        s,
        format!(
            "GPL-3.0-only   {}\nLGPL-2.1-only  {}\n",
            lic.join("COPYING").display(),
            lic.join("COPYING.LGPL").display()
        ),
        "{s}"
    );
}

#[test]
fn text_cats_each_file_under_a_header() {
    let (state, lic, _t) = machine();
    let out = run(&state, &["license", "gzip", "--text"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains(&format!("==> {} <==", lic.join("COPYING").display())), "{s}");
    assert!(s.contains("GNU GENERAL PUBLIC LICENSE"), "{s}");
    assert!(s.contains("GNU LESSER GENERAL PUBLIC LICENSE"), "{s}");
}

// The whole point of the exit code: a caller that asked for license text must
// not be able to read silence as a permissive license.
#[test]
fn text_with_nothing_to_print_fails_rather_than_succeeding_quietly() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "fontconfig", "--text"]);
    assert!(!out.status.success());
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    let e = stderr(&out);
    assert!(e.contains("no license text to print for fontconfig (MIT)"), "{e}");
}

#[test]
fn an_unreadable_license_file_warns_and_the_others_still_print() {
    let (state, lic, _t) = machine();
    std::fs::remove_file(lic.join("COPYING")).unwrap();
    let out = run(&state, &["license", "gzip", "--text"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("GNU LESSER GENERAL PUBLIC LICENSE"), "{}", stdout(&out));
    assert!(stderr(&out).contains("warning:"), "{}", stderr(&out));
}

#[test]
fn unknown_reports_both_axes_with_a_reason_and_a_count() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "--unknown"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = squash(&stdout(&out));
    assert!(s.contains("fontconfig MIT [/lib] (no license text shipped)"), "{s}");
    assert!(s.contains("(not an SPDX id, no text)"), "{s}");
    // gzip is identified and ships text, so it is not in the report.
    assert!(!s.contains("gzip"), "{s}");
    // fontconfig, fontconfig/dev and tzdata, out of the five rows the level
    // produced -- the denominator is every row, not just the flagged ones.
    assert!(s.trim_end().ends_with("3 of 5 packages"), "{s}");
}

#[test]
fn unknown_on_a_clean_machine_still_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let f = tmp.path().join("COPYING");
    std::fs::write(&f, "MIT\n").unwrap();
    install(&state, &[pkg("clean", "bin", "MIT", &[(f.to_str().unwrap(), "MIT")])]);
    let s = stdout(&run(&state, &["license", "--unknown"]));
    assert_eq!(s, "0 of 1 packages\n", "{s}");
}

#[test]
fn json_is_the_flat_per_subpackage_list_whatever_collapse_says() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["--json", "license"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["subject"], "installed");
    let pkgs = v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 5);
    let fc = pkgs.iter().find(|p| p["name"] == "fontconfig" && p["subpkg"] == "lib").unwrap();
    // The absence is the finding, so it is an empty array and never a
    // missing key.
    assert_eq!(fc["text"].as_array().unwrap().len(), 0);
    assert_eq!(fc["unidentified"], false);
    let tz = pkgs.iter().find(|p| p["name"] == "tzdata").unwrap();
    assert_eq!(tz["unidentified"], true);
    assert_eq!(tz["declared"], "LicenseRef-public-domain");
}

#[test]
fn json_text_carries_the_content() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["--json", "license", "gzip", "--text"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let text = v["packages"][0]["text"].as_array().unwrap();
    assert!(text[0]["content"].as_str().unwrap().contains("GNU GENERAL PUBLIC LICENSE"));
}

#[test]
fn a_name_in_neither_set_reports_both_failures() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "nosuch"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("nosuch is not installed"), "{e}");
    assert!(e.contains("no package named nosuch"), "{e}");
}

#[test]
fn the_installed_copy_answers_first_and_all_forces_the_chain() {
    let (state, _lic, _t) = machine();
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // Same name, a different license in the repo: the machine is running the
    // installed one, and --all is how you ask what you would be agreeing to.
    let mut newer = pkg("fontconfig", "lib", "MIT AND Zlib", &[]);
    newer.package.version = "2.0".into();
    write_manifest_canonical(&repo, &newer);

    let installed = stdout(&run(&state, &["--repo", repo.to_str().unwrap(), "license", "fontconfig"]));
    assert!(installed.contains("(installed)"), "{installed}");
    assert!(installed.contains("declared:  MIT\n"), "{installed}");

    let chain = stdout(&run(
        &state,
        &["--repo", repo.to_str().unwrap(), "license", "fontconfig", "--all"],
    ));
    assert!(chain.contains("(repo)"), "{chain}");
    assert!(chain.contains("declared:  MIT AND Zlib"), "{chain}");
}

#[test]
fn a_package_only_the_chain_has_is_answered_from_the_chain() {
    let (state, _lic, _t) = machine();
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    write_manifest_canonical(&repo, &pkg("nano", "bin", "GPL-3.0-or-later", &[]));
    let s = stdout(&run(&state, &["--repo", repo.to_str().unwrap(), "license", "nano"]));
    assert!(s.contains("nano/bin 1.0-1  (repo)"), "{s}");
}

#[test]
fn text_refuses_a_package_that_is_not_installed() {
    let (state, _lic, _t) = machine();
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    write_manifest_canonical(&repo, &pkg("nano", "bin", "GPL-3.0-or-later", &[("/usr/share/nano/COPYING", "GPL-3.0-or-later")]));
    write_manifest_canonical(&repo, &pkg("fontconfig", "lib", "MIT", &[]));
    for extra in [&["nano"][..], &["fontconfig", "--all"][..]] {
        let mut args = vec!["--repo", repo.to_str().unwrap(), "license", "--text"];
        args.extend(extra);
        let out = run(&state, &args);
        assert!(!out.status.success(), "{extra:?}");
        let e = stderr(&out);
        assert!(e.contains("is not installed here"), "{e}");
        assert!(!e.contains("warning"), "{e}");
    }
}

#[test]
fn two_reports_at_once_are_refused_without_counting_them() {
    let (state, _lic, _t) = machine();
    let e = stderr(&run(&state, &["license", "--summary", "--check"]));
    assert!(e.contains("--summary, --check are different reports"), "{e}");
}

#[test]
fn text_and_files_need_a_package_and_unknown_refuses_one() {
    let (state, _lic, _t) = machine();
    for flag in ["--text", "--files"] {
        let out = run(&state, &["license", flag]);
        assert!(!out.status.success(), "{flag}");
        assert!(stderr(&out).contains("name it"), "{}", stderr(&out));
    }
    let out = run(&state, &["license", "gzip", "--unknown"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("takes no package argument"), "{}", stderr(&out));
}

#[test]
fn an_empty_machine_lists_nothing_without_pretending_otherwise() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    assert_eq!(stdout(&run(&state, &["license"])), "(no packages)\n");
}

#[test]
fn summary_counts_packages_per_id_and_marks_what_is_only_offered() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    install(
        &state,
        &[
            pkg("a", "bin", "MIT", &[]),
            pkg("b", "bin", "MIT AND Zlib", &[]),
            // MIT here is a choice, not an obligation.
            pkg("c", "bin", "Apache-2.0 OR MIT", &[]),
        ],
    );
    let out = run(&state, &["license", "--summary"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = squash(&stdout(&out));
    assert!(s.contains("MIT 3 (1 optional)\n"), "{s}");
    assert!(s.contains("Apache-2.0 1 (1 optional)\n"), "{s}");
    // Zlib is named by exactly one package and binds it.
    assert!(s.contains("Zlib 1\n"), "{s}");
    assert!(s.trim_end().ends_with("3 packages, 3 distinct ids, 0 unidentified, 3 without text"), "{s}");
}

#[test]
fn match_filters_and_says_what_it_matched() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "--match", "gpl-*"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = squash(&stdout(&out));
    assert!(s.contains("gzip GPL-3.0-or-later [/bin] (matched GPL-3.0-or-later)"), "{s}");
    // Case-insensitive and glob, but nothing else comes along.
    assert!(!s.contains("fontconfig"), "{s}");
    assert!(!s.contains("tzdata"), "{s}");
}

#[test]
fn a_match_on_one_branch_of_an_or_is_reported_optional() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    install(&state, &[pkg("dual", "bin", "Apache-2.0 OR MIT", &[])]);
    let s = squash(&stdout(&run(&state, &["license", "--match", "MIT"])));
    assert!(s.contains("(matched MIT, optional)"), "{s}");
}

#[test]
fn mismatch_ignores_a_grant_suffix_and_reports_a_different_license() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    install(
        &state,
        &[
            // The ordinary shape: declare the grant, ship the license text.
            pkg("ordinary", "bin", "GPL-2.0-or-later", &[("/l/COPYING", "GPL-2.0-only")]),
            pkg("vendored", "bin", "MIT", &[("/l/vendor/LICENSE", "ISC")]),
        ],
    );
    let out = run(&state, &["license", "--mismatch"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let s = squash(&stdout(&out));
    assert!(s.contains("vendored MIT [/bin] (ISC in /l/vendor/LICENSE)"), "{s}");
    assert!(!s.contains("ordinary"), "{s}");
    assert!(s.trim_end().ends_with("1 of 2 packages"), "{s}");
}

#[test]
fn check_without_a_policy_says_so_rather_than_passing() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "--check"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "no [license] policy configured; nothing to check\n");
}

#[test]
fn check_exits_nonzero_naming_the_refused_terms() {
    let (state, _lic, t) = machine();
    let cfg = policy(t.path(), "deny = [\"gpl-3.0-*\"]\n");
    let out = run_with_config(&state, &cfg, &["license", "--check"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let s = squash(&stdout(&out));
    assert!(s.contains("gzip GPL-3.0-or-later [/bin] (denied: GPL-3.0-or-later)"), "{s}");
    assert!(!s.contains("fontconfig"), "{s}");
    assert!(s.trim_end().ends_with("2 of 5 packages violate [license]"), "{s}");
}

// The reason the policy is evaluated over the parsed expression: an OR
// survives the denial of one branch.
#[test]
fn a_denied_branch_of_an_or_is_not_a_violation() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    install(
        &state,
        &[
            pkg("dual", "bin", "Apache-2.0 OR MIT", &[]),
            pkg("both", "bin", "Apache-2.0 AND MIT", &[]),
        ],
    );
    let cfg = policy(tmp.path(), "deny = [\"Apache-2.0\"]\n");
    let out = run_with_config(&state, &cfg, &["license", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let s = squash(&stdout(&out));
    assert!(s.contains("both"), "{s}");
    assert!(!s.contains("dual"), "{s}");
    assert!(s.trim_end().ends_with("1 of 2 packages violate [license]"), "{s}");
}

#[test]
fn a_clean_check_says_zero_and_exits_zero() {
    let (state, _lic, t) = machine();
    let cfg = policy(t.path(), "deny = [\"AGPL-3.0-only\"]\n");
    let out = run_with_config(&state, &cfg, &["license", "--check"]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(stdout(&out), "0 of 5 packages violate [license]\n");
}

#[test]
fn unknown_deny_refuses_a_licenseref() {
    let (state, _lic, t) = machine();
    let cfg = policy(t.path(), "unknown = \"deny\"\n");
    let out = run_with_config(&state, &cfg, &["license", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let s = squash(&stdout(&out));
    assert!(s.contains("tzdata LicenseRef-public-domain [/data] (unidentified, and unknown = \"deny\")"), "{s}");
    assert!(s.trim_end().ends_with("1 of 5 packages violate [license]"), "{s}");
}

#[test]
fn match_narrows_the_check_like_every_other_report() {
    let (state, _lic, t) = machine();
    let cfg = policy(t.path(), "unknown = \"deny\"\n");
    // tzdata is the only unidentified package, and this filter excludes it.
    let out = run_with_config(&state, &cfg, &["license", "--check", "--match", "GPL-*"]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(stdout(&out), "0 of 2 packages violate [license]\n");
}

#[test]
fn json_carries_the_decomposition_and_the_check_verdict_rides_the_exit_code() {
    let (state, _lic, t) = machine();
    let v: serde_json::Value =
        serde_json::from_str(&stdout(&run(&state, &["--json", "license", "gzip"]))).unwrap();
    let p = &v["packages"][0];
    assert_eq!(p["ids"], serde_json::json!(["GPL-3.0-or-later"]));
    assert_eq!(p["required"], serde_json::json!(["GPL-3.0-or-later"]));

    let cfg = policy(t.path(), "deny = [\"GPL-3.0-or-later\"]\n");
    let out = run_with_config(&state, &cfg, &["--json", "license", "--check"]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    // A found violation is not a failed command: ok stays true and the
    // exit code carries the verdict, as check-update does.
    assert_eq!(v["ok"], true);
    let pkgs = v["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2, "{v}");
    assert_eq!(pkgs[0]["blocked"], serde_json::json!(["GPL-3.0-or-later"]));
}

#[test]
fn json_summary_is_its_own_document() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["--json", "license", "--summary"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let ls = v["licenses"].as_array().unwrap();
    assert!(ls.iter().any(|l| l["id"] == "MIT" && l["packages"] == 2 && l["optional"] == 0), "{v}");
    assert_eq!(v["totals"]["packages"], 5);
    assert_eq!(v["totals"]["unidentified"], 1);
    assert_eq!(v["totals"]["without_text"], 3);
}

#[test]
fn human_and_json_summaries_count_the_same() {
    let (state, _lic, _t) = machine();
    let v: serde_json::Value =
        serde_json::from_str(&stdout(&run(&state, &["--json", "license", "--summary"]))).unwrap();
    let human = squash(&stdout(&run(&state, &["license", "--summary"])));
    for l in v["licenses"].as_array().unwrap() {
        let row = match l["optional"].as_u64().unwrap() {
            0 => format!("{} {}\n", l["id"].as_str().unwrap(), l["packages"]),
            n => format!("{} {} ({n} optional)\n", l["id"].as_str().unwrap(), l["packages"]),
        };
        assert!(human.contains(&row), "{row:?} missing from {human}");
    }
    let t = &v["totals"];
    let footer = format!(
        "{} packages, {} distinct ids, {} unidentified, {} without text",
        t["packages"], t["ids"], t["unidentified"], t["without_text"]
    );
    assert!(human.trim_end().ends_with(&footer), "{footer:?} vs {human}");
}

#[test]
fn two_reports_at_once_are_refused_by_name() {
    let (state, _lic, _t) = machine();
    let out = run(&state, &["license", "--summary", "--unknown"]);
    assert!(!out.status.success());
    let e = stderr(&out);
    assert!(e.contains("--summary, --unknown"), "{e}");
    assert!(e.contains("ask for one"), "{e}");
}

#[test]
fn a_set_report_refuses_a_package_argument() {
    let (state, _lic, _t) = machine();
    for flag in ["--summary", "--unknown", "--mismatch", "--check"] {
        let out = run(&state, &["license", "gzip", flag]);
        assert!(!out.status.success(), "{flag}");
        assert!(stderr(&out).contains("takes no package argument"), "{}", stderr(&out));
    }
    let out = run(&state, &["license", "gzip", "--match", "MIT"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("already one package"), "{}", stderr(&out));
}
