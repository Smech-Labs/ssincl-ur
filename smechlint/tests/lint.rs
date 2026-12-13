use std::fs;
use std::path::Path;

use smechlint::{Severity, find_packages, lint};
use spk_dir::{WriteOptions, write};

fn pkg(extra: &str, who: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let text = format!("[recipe]\nname = \"zlib\"\nversion = \"1.3.1\"\nrelease = 1\nlicense_hint = \"Zlib\"\n{extra}");
    let doc: toml::Table = text.parse().unwrap();
    let opts = WriteOptions { maintainer: who.into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    write(&doc, d.path(), &d.path().join("spk"), &opts).unwrap();
    d
}

fn codes(dir: &Path) -> Vec<&'static str> {
    lint(dir).into_iter().map(|f| f.code).collect()
}

const GOOD: &str = "Smech <smech@smech.xyz>";
const SHA: &str = "df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c";

fn with_source(url: &str, sha: &str) -> String {
    format!("[[source]]\nname = \"zlib\"\nurl = \"{url}\"\nsha256 = \"{sha}\"\nunpack_to = \".\"\n")
}

#[test]
fn a_clean_package_has_no_errors() {
    let d = pkg(&with_source("https://zlib.net/zlib-1.3.1.tar.xz", SHA), GOOD);
    let f = lint(d.path());
    assert!(f.iter().all(|x| x.severity < Severity::Warning), "{f:?}");
    assert!(f.iter().any(|x| x.code == "I011"), "missing watch is advice");
}

#[test]
fn ai_and_placeholder_identities_are_errors() {
    for who in ["Claude <noreply@anthropic.com>", "Example <noreply@example.com>"] {
        let d = pkg("", who);
        assert!(codes(d.path()).contains(&"E002"), "{who}");
    }
}

#[test]
fn forbidden_debian_files_and_bad_sources() {
    let d = pkg(&with_source("http://salsa.debian.org/x/y.tar.gz", SHA), GOOD);
    fs::write(d.path().join("spk/postinst"), "#!/bin/sh\n").unwrap();
    let c = codes(d.path());
    for want in ["E003", "E005", "W004"] {
        assert!(c.contains(&want), "{want} in {c:?}");
    }
}

#[test]
fn bad_sha_and_patch_problems() {
    let d = pkg(&with_source("https://x.org/a.tar.xz", "NOTHEX"), GOOD);
    assert_eq!(codes(d.path()), ["E006", "I011"]);
    let d = pkg("", GOOD);
    fs::create_dir_all(d.path().join("spk/patches")).unwrap();
    fs::write(d.path().join("spk/patches/series"), "missing.patch\n").unwrap();
    fs::write(d.path().join("spk/patches/orphan.patch"), "--- a\n+++ b\n").unwrap();
    let c = codes(d.path());
    assert_eq!(c, ["E001", "E007", "W009", "I011"], "the reader refuses the dir, and the lint says why");
}

#[test]
fn finds_packages_in_a_tree() {
    let d = pkg("", GOOD);
    let root = tempfile::tempdir().unwrap();
    let dst = root.path().join("rolling/zlib");
    fs::create_dir_all(&dst).unwrap();
    fs::rename(d.path().join("spk"), dst.join("spk")).unwrap();
    assert_eq!(find_packages(root.path()), vec![dst]);
}

#[test]
fn a_recipe_named_spk_is_not_mistaken_for_an_spk_directory() {
    let root = tempfile::tempdir().unwrap();
    let inner = pkg("", GOOD);
    // <root>/spk/ is a recipe directory (name `spk`) that holds <root>/spk/spk/ with the real files
    fs::create_dir_all(root.path().join("spk")).unwrap();
    fs::rename(inner.path().join("spk"), root.path().join("spk/spk")).unwrap();
    assert_eq!(find_packages(root.path()), vec![root.path().join("spk")]);
}

fn rolling(pin: &str) -> String {
    format!(
        "[[source]]\nname = \"kio\"\nunpack_to = \".\"\n\n[source.rolling]\nsteps = [\n  {{ index = \"https://download.kde.org/stable/frameworks/\", suffix = \"/\" }},\n  {{ index = \"https://download.kde.org/stable/frameworks/{{1}}/\", prefix = \"kio-\", suffix = \".tar.xz\" }},\n]\nurl = \"https://download.kde.org/stable/frameworks/{{1}}/kio-{{2}}.tar.xz\"\n{pin}"
    )
}

#[test]
fn rolling_sources_follow_upstream_and_a_stable_suite_demands_a_pin() {
    let d = pkg(&rolling(""), GOOD);
    let c = codes(d.path());
    assert!(c.contains(&"I012") && !c.contains(&"E013"), "{c:?}");
    let stable = smechlint::lint_with(d.path(), &smechlint::Options { stable: true });
    assert!(stable.iter().any(|x| x.code == "E013" && x.severity == Severity::Error));
}

#[test]
fn pinned_rolling_sources_are_checked_for_shape() {
    let ok = pkg(&rolling(&format!("pin = [\"6.20\", \"6.20.0\"]\nsha256 = \"{SHA}\"\n")), GOOD);
    let c = codes(ok.path());
    assert!(!c.iter().any(|x| x.starts_with('E') || x.starts_with('W')), "{c:?}");
    let stable = smechlint::lint_with(ok.path(), &smechlint::Options { stable: true });
    assert!(stable.iter().all(|x| x.severity < Severity::Warning), "pinned passes --stable: {stable:?}");

    let no_sha = pkg(&rolling("pin = [\"6.20\", \"6.20.0\"]\n"), GOOD);
    assert!(codes(no_sha.path()).contains(&"W015"));

    let wrong_len = pkg(&rolling(&format!("pin = [\"6.20\"]\nsha256 = \"{SHA}\"\n")), GOOD);
    assert!(codes(wrong_len.path()).contains(&"E014"));
}

#[test]
fn rolling_urls_get_the_same_scrutiny_as_plain_urls() {
    let text = rolling("").replace("https://download.kde.org/stable/frameworks/{1}/kio", "http://download.kde.org/stable/frameworks/{1}/kio");
    let d = pkg(&text, GOOD);
    assert!(codes(d.path()).contains(&"W004"));
}
