use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use deb2recipe::{Upstream, build_deps, document, find_stanza, upstream_version};

const SOURCES: &str = "Package: kio\nBinary: libkf6kio6, libkf6kio-dev\nVersion: 6.20.0-2\nHomepage: https://invent.kde.org/frameworks/kio\nBuild-Depends: debhelper-compat (= 13),\n cmake (>= 3.16) <!nocheck>,\n extra-cmake-modules (>= 6.20),\n libkf6coreaddons-dev (>= 6.20) [linux-any],\n qt6-base-dev | qt5-base-dev,\n libacl1-dev:native,\n pkgconf\n\nPackage: other\nVersion: 1:2.0+dfsg-1\n";

const SHA: &str = "df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c";

#[test]
fn versions_come_from_upstream_not_from_debian_revisions() {
    assert_eq!(upstream_version("6.20.0-2").unwrap(), "6.20.0");
    assert_eq!(upstream_version("1:2.0+dfsg-1").unwrap(), "2.0");
    assert_eq!(upstream_version("1.2.3-rc1-4").unwrap(), "1.2.3-rc1");
    for snap in ["1.0~git20260101-1", "0.9+git20250101.abc-2", "2.0+svn1234-1"] {
        assert!(upstream_version(snap).is_err(), "{snap}");
    }
}

#[test]
fn build_depends_are_cleaned_mapped_and_split() {
    let mut al = BTreeMap::new();
    al.insert("qt6-base-dev".to_string(), "qt6-base".to_string());
    al.insert("libkf6coreaddons-dev".to_string(), "kcoreaddons".to_string());
    al.insert("libacl1-dev".to_string(), "acl".to_string());
    let st = find_stanza(SOURCES, "kio").unwrap();
    let (needed, host) = build_deps(&st["Build-Depends"], &al);
    assert_eq!(needed, ["kcoreaddons", "qt6-base"], "debhelper dropped, alternatives take the first, versions stripped");
    assert_eq!(host, ["acl", "cmake", "extra-cmake-modules", "pkgconf"], ":native and build tools are host-only");
}

#[test]
fn stanza_lookup_by_package_or_binary() {
    assert_eq!(find_stanza(SOURCES, "libkf6kio6").unwrap()["Package"], "kio");
    assert_eq!(find_stanza(SOURCES, "other").unwrap()["Version"], "1:2.0+dfsg-1");
    assert!(find_stanza(SOURCES, "nothing").is_none());
}

#[test]
fn plain_rolling_and_pinned_documents() {
    let st = find_stanza(SOURCES, "kio").unwrap();
    let al = BTreeMap::new();
    let plain = Upstream { url: Some("https://download.kde.org/stable/frameworks/6.20/kio-6.20.0.tar.xz".into()), sha256: Some(SHA.into()), ..Upstream::default() };
    let d = document(&st, None, &plain, "LGPL-2.1-only", "KDE IO", &al).unwrap();
    assert_eq!(d["recipe"]["version"].as_str(), Some("6.20.0"));
    assert_eq!(d["source"][0]["sha256"].as_str(), Some(SHA));

    let steps = vec!["https://download.kde.org/stable/frameworks/ suffix=/".to_string(), "https://download.kde.org/stable/frameworks/{1}/ prefix=kio- suffix=.tar.xz".to_string()];
    let roll = Upstream { steps: steps.clone(), rolling_url: Some("https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz".into()), ..Upstream::default() };
    let d = document(&st, None, &roll, "NOASSERTION", "", &al).unwrap();
    assert_eq!(d["recipe"]["version"].as_str(), Some("rolling"));
    assert!(d["source"][0]["rolling"].get("pin").is_none());

    let pinned = Upstream { pin: vec!["6.20".into(), "6.20.0".into()], sha256: Some(SHA.into()), ..roll.clone() };
    let d = document(&st, None, &pinned, "NOASSERTION", "", &al).unwrap();
    assert_eq!(d["recipe"]["version"].as_str(), Some("6.20.0"));
    assert_eq!(d["source"][0]["rolling"]["sha256"].as_str(), Some(SHA));

    // refusals: Debian sources, both upstreams, wrong pin length, sha without a pin, snapshot version
    let deb = Upstream { url: Some("https://deb.debian.org/debian/pool/main/k/kio/kio_6.20.0.orig.tar.xz".into()), sha256: Some(SHA.into()), ..Upstream::default() };
    assert!(document(&st, None, &deb, "x", "", &al).is_err());
    assert!(document(&st, None, &Upstream { url: plain.url.clone(), sha256: Some(SHA.into()), ..roll.clone() }, "x", "", &al).is_err());
    assert!(document(&st, None, &Upstream { pin: vec!["6.20".into()], ..roll.clone() }, "x", "", &al).is_err());
    assert!(document(&st, None, &Upstream { sha256: Some(SHA.into()), ..roll.clone() }, "x", "", &al).is_err());
    let snap = find_stanza("Package: s\nVersion: 1.0~git1-1\n", "s").unwrap();
    assert!(document(&snap, None, &plain, "x", "", &al).is_err());
    assert!(document(&snap, Some("1.0"), &plain, "x", "", &al).is_ok(), "--version overrides");
}

#[test]
fn cli_writes_a_package_that_lints_clean_and_never_defaults_the_maintainer() {
    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("Sources"), SOURCES).unwrap();
    let run = |who: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_deb2recipe"));
        c.args(["--sources", t.path().join("Sources").to_str().unwrap(), "--package", "kio", "--out", t.path().join("out").to_str().unwrap()])
            .args(["--rolling-step", "https://download.kde.org/stable/frameworks/ suffix=/", "--rolling-step", "https://download.kde.org/stable/frameworks/{1}/ prefix=kio- suffix=.tar.xz"])
            .args(["--rolling-url", "https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz", "--license", "LGPL-2.1-only"])
            .env_remove("SPK_MAINTAINER");
        if let Some(w) = who {
            c.args(["--maintainer", w]);
        }
        c.output().unwrap()
    };
    let o = run(None);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("no maintainer"));
    let o = run(Some("Smech <smech@smech.xyz>"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let spk = t.path().join("out/kio/spk");
    assert!(fs::read_to_string(spk.join("sources")).unwrap().contains("Rolling-Url: https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz"));
    assert!(fs::read_to_string(spk.join("changelog")).unwrap().contains("Imported from Debian source package kio 6.20.0-2"));
    assert!(spk_dir::read(&spk).is_ok());
}
