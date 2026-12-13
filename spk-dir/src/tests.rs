use super::*;

const FULL: &str = r#"
[recipe]
name = "evolution-data-server"
version = "3.56.2"
release = 17
description = "Backend libraries for calendar, addressbook, and mail data"
homepage = "https://gitlab.gnome.org/GNOME/evolution-data-server"
license_hint = "LGPL-2.1-or-later"
arch = "x86_64"
summary = """
Evolution Data Server provides a unified backend.

  An indented line, and one with a comma, here.
"""

[[source]]
name = "main"
url = "https://download.gnome.org/sources/evolution-data-server/3.56/evolution-data-server-3.56.2.tar.xz"
sha256 = "df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c"
unpack_to = "."

[[source]]
name = "vendor"
path = "vendor"
unpack_to = "third_party"

[[patch]]
file = "0001-libical-4-api.patch"
stage = "pre-probe"

[[patch]]
file = "nested/0002-fix.patch"
strip = 0

[build_deps]
needed = ["glib", "zlib"]
host_only = ["meson", "pkgconf"]

[deps]
extra_requires = ["libical (>= 3.0)", "tzdata"]
extra_conflicts = ["evolution-data-server-legacy"]

[deps.subpackage_requires]
dev = ["evolution-data-server", "glib:dev"]
doc = []

[build]
serial = true
timeout_secs = 7200
hardening = false
lto = true
makefile = "GNUmakefile"
subdir = "src"
seccomp = "errno"
license_scan_exclude = ["tests/data/*"]
post_install = ["rm -f $DESTDIR/usr/lib/*.la", "ln -s a,b $DESTDIR/c"]
strip_exclude = ["usr/lib/firmware/{a,b}/*"]

[check]
enabled = true
required = true
command = "make"
args = ["check", "-j1"]
cwd = "build"
runner = "qemu"

[probes]
disabled = ["cmake"]
preferred = "meson"

[probe_args]
meson = ["-Dgtk3=false", "-Dc_link_args=-Wl,-z,now"]

[env]
LANG = "C.UTF-8"
CFLAGS = { append = "-fno-plt" }
PATH = { erase = "/usr/local/bin", prepend = "/usr/lib/llvm/bin" }

[rust]
features = ["vendored", "tls"]
default_features = false
crate_type = "cdylib"
crate_overrides = [{ name = "ring", version = "0.17.8", reason = "needs the asm feature" }]
dep_externs = { "openssl-sys" = "openssl" }

[rust.cdylib]
name = "foo"
soversion = "1"

[classify]
arch_neutral = ["usr/share/foo/*"]
arch_specific = ["usr/lib/foo/*.dat"]
prepend = [{ pattern = "usr/share/locale/*", target = "lang", locale = true }]

[[permissions]]
path = "/usr/bin/sudo"
mode = "4111"

[package]
exclude = ["usr/share/doc/foo/html/*"]
"#;

fn opts() -> WriteOptions {
    WriteOptions {
        maintainer: "Smech <smech@smech.xyz>".into(),
        timestamp: 951_782_400,
        distribution: "rolling".into(),
        changelog_message: "Converted from recipe.toml.".into(),
    }
}

fn recipe_root(doc: &str) -> (tempfile::TempDir, Table) {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("patches/nested")).unwrap();
    std::fs::write(
        d.path().join("patches/0001-libical-4-api.patch"),
        "Description: libical 4\nX-Spk-Stage: post-build\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
    )
    .unwrap();
    std::fs::write(d.path().join("patches/nested/0002-fix.patch"), "--- x\n+++ x\n").unwrap();
    (d, doc.parse::<Table>().unwrap())
}

#[test]
fn full_recipe_round_trips_exactly() {
    let (d, doc) = recipe_root(FULL);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let back = read(&spk).unwrap();
    assert_eq!(back, doc, "\nwritten:\n{}\nread back:\n{}", doc, back);
}

#[test]
fn written_files_look_like_debian() {
    let (d, doc) = recipe_root(FULL);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let control = std::fs::read_to_string(spk.join("control")).unwrap();
    assert!(control.starts_with("Source: evolution-data-server\nMaintainer: Smech <smech@smech.xyz>\n"));
    assert!(control.contains("Build-Depends:\n glib,\n zlib,\n meson:native,\n pkgconf:native\n"));
    assert!(control.contains("\nPackage: evolution-data-server-dev\nDepends:\n evolution-data-server,\n glib:dev\n"));
    assert!(control.contains(" Evolution Data Server provides a unified backend.\n .\n   An indented"));
    let changelog = std::fs::read_to_string(spk.join("changelog")).unwrap();
    assert_eq!(
        changelog,
        "evolution-data-server (3.56.2-17) rolling; urgency=medium\n\n  * Converted from recipe.toml.\n\n -- Smech <smech@smech.xyz>  Tue, 29 Feb 2000 00:00:00 +0000\n"
    );
    let series = std::fs::read_to_string(spk.join("patches/series")).unwrap();
    assert_eq!(series, "0001-libical-4-api.patch\nnested/0002-fix.patch -p0\n");
    // the stale post-build header was replaced by the recipe's stage
    let p = std::fs::read_to_string(spk.join("patches/0001-libical-4-api.patch")).unwrap();
    assert!(p.starts_with("X-Spk-Stage: pre-probe\nDescription: libical 4\n--- a/x\n"));
    assert!(!p.contains("post-build"));
    let copyright = std::fs::read_to_string(spk.join("copyright")).unwrap();
    assert!(copyright.contains("\nFiles: *\nCopyright: UNKNOWN\nLicense: LGPL-2.1-or-later\n"));
}

#[test]
fn minimal_recipe_round_trips() {
    let doc = "[recipe]\nname = \"zlib\"\nversion = \"1.3.1\"\nrelease = 1\nlicense_hint = \"Zlib\"\n";
    let (d, doc) = recipe_root(doc);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    assert!(!spk.join("rules").exists() && !spk.join("sources").exists() && !spk.join("patches").exists());
    assert_eq!(read(&spk).unwrap(), doc);
}

#[test]
fn unrepresentable_values_write_nothing() {
    for (bad, why) in [
        ("[env]\nCFLAGS = { append = \" -O2\" }\n", "leading space"),
        ("[build_deps]\nneeded = [\"a,b\"]\n", "comma in a dependency"),
        ("[build_deps]\nneeded = [\"gcc:native\"]\n", "reserved :native"),
        ("[future]\nx = 1\n", "unknown top-level table"),
        ("[build]\nwhatever = true\n", "unknown build key"),
    ] {
        let doc = format!("[recipe]\nname = \"a\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n{bad}");
        let (d, doc) = recipe_root(&doc);
        let spk = d.path().join("spk");
        assert!(matches!(write(&doc, d.path(), &spk, &opts()), Err(Error::Unrepresentable { .. })), "{why}");
        assert!(!spk.exists(), "{why}: left files behind");
    }
}

#[test]
fn refuses_to_overwrite() {
    let (d, doc) = recipe_root(FULL);
    std::fs::create_dir(d.path().join("spk")).unwrap();
    assert!(matches!(write(&doc, d.path(), &d.path().join("spk"), &opts()), Err(Error::Exists { .. })));
}

fn spk_with(control: &str, rules: Option<&str>, copyright: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("control"), control).unwrap();
    std::fs::write(d.path().join("changelog"), "foo (1.0-2) rolling; urgency=medium\n").unwrap();
    std::fs::write(d.path().join("copyright"), copyright).unwrap();
    if let Some(r) = rules {
        std::fs::write(d.path().join("rules"), r).unwrap();
    }
    d
}

const DEP5: &str = "Format: x\n\nFiles: *\nCopyright: me\nLicense: MIT\n";

#[test]
fn reader_rejects_inconsistent_dirs() {
    let cases: &[(&str, Option<&str>, &str, &str)] = &[
        ("Source: bar\n", None, DEP5, "Source/changelog mismatch"),
        ("Source: foo\nFrobnicate: yes\n", None, DEP5, "unknown source field"),
        ("Source: foo\n\nPackage: other\n", None, DEP5, "foreign binary package"),
        ("Source: foo\n\nPackage: foo-dev\nConflicts: x\n", None, DEP5, "Conflicts on a subpackage"),
        ("Source: foo\n", Some("Section: nonsense\n"), DEP5, "unknown rules section"),
        ("Source: foo\n", Some("Section: build\nSerial: maybe\n"), DEP5, "bad boolean"),
        ("Source: foo\n", Some("Section: build\n\nSection: build\n"), DEP5, "duplicate singleton"),
        ("Source: foo\n", None, "Format: x\n\nFiles: src/*\nLicense: MIT\n", "no Files: * stanza"),
    ];
    for (control, rules, copyright, why) in cases {
        let d = spk_with(control, *rules, copyright);
        assert!(read(d.path()).is_err(), "{why}");
    }
}

#[test]
fn reader_accepts_debian_informational_fields() {
    let d = spk_with(
        "Source: foo\nSection: libs\nPriority: optional\nMaintainer: A <a@b>\nStandards-Version: 4.7.0\nArchitecture: any\n\nPackage: foo\nSection: libs\nDescription: x\n",
        None,
        DEP5,
    );
    let doc = read(d.path()).unwrap();
    let r = doc["recipe"].as_table().unwrap();
    assert_eq!(r["license_hint"].as_str(), Some("MIT"));
    assert_eq!(r["release"].as_integer(), Some(2));
    assert!(!r.contains_key("arch"), "`Architecture: any` means no override");
}

fn entries(spk: &std::path::Path) -> usize {
    std::fs::read_to_string(spk.join("changelog")).unwrap().lines().filter(|l| l.contains("; urgency=")).count()
}

#[test]
fn update_keeps_history_and_round_trips() {
    let (d, doc) = recipe_root(FULL);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    assert_eq!(entries(&spk), 1);

    // A release bump adds an entry on top; the document still round-trips.
    let mut doc = read(&spk).unwrap();
    doc["recipe"].as_table_mut().unwrap().insert("release".into(), toml::Value::Integer(18));
    let mut o = opts();
    o.changelog_message = "Rebuild against libical 4.".into();
    update(&doc, &spk, &o).unwrap();
    assert_eq!(entries(&spk), 2);
    assert_eq!(read(&spk).unwrap(), doc);
    let log = std::fs::read_to_string(spk.join("changelog")).unwrap();
    assert!(log.starts_with("evolution-data-server (3.56.2-18) "), "{log}");
    assert!(log.contains("Rebuild against libical 4.") && log.contains("(3.56.2-17)"));

    // An edit that keeps version-release replaces the newest entry instead.
    doc["recipe"].as_table_mut().unwrap().insert("description".into(), toml::Value::String("New text".into()));
    update(&doc, &spk, &o).unwrap();
    assert_eq!(entries(&spk), 2);
    assert_eq!(read(&spk).unwrap(), doc);
    // patch files survive with exactly one stage header
    let p = std::fs::read_to_string(spk.join("patches/0001-libical-4-api.patch")).unwrap();
    assert_eq!(p.matches("X-Spk-Stage:").count(), 1, "{p}");
}

#[test]
fn update_removes_files_the_document_no_longer_needs() {
    let (d, doc) = recipe_root(FULL);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let mut doc = read(&spk).unwrap();
    for k in ["patch", "source", "build", "check", "probes", "deps", "build_deps"] {
        doc.remove(k);
    }
    update(&doc, &spk, &opts()).unwrap();
    assert!(!spk.join("patches").exists() && !spk.join("sources").exists());
    assert_eq!(read(&spk).unwrap(), doc);
}

const ROLLING: &str = r#"[recipe]
name = "kio"
version = "rolling"
release = 1
license_hint = "NOASSERTION"

[[source]]
name = "kio"
unpack_to = "."

[source.rolling]
steps = [
  { index = "https://download.kde.org/stable/frameworks/", suffix = "/" },
  { index = "https://download.kde.org/stable/frameworks/{1}/", prefix = "kio-", suffix = ".tar.xz", starts_with = "{1}." },
]
url = "https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz"
"#;

#[test]
fn rolling_source_round_trips_and_looks_like_debian() {
    let (d, doc) = recipe_root(ROLLING);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let text = std::fs::read_to_string(spk.join("sources")).unwrap();
    assert!(text.contains("Rolling-Steps:\n https://download.kde.org/stable/frameworks/ suffix=/\n"), "{text}");
    assert!(text.contains(" prefix=kio- suffix=.tar.xz starts-with={1}.\n"), "{text}");
    assert!(text.contains("Rolling-Url: https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz\n"));
    assert!(!text.contains("Pin:") && !text.contains("Sha256:"));
    assert_eq!(read(&spk).unwrap(), doc);
}

#[test]
fn pinned_rolling_source_round_trips() {
    let sha = "df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c";
    let pinned = ROLLING.replace(
        "url = \"https://download.kde.org/stable/frameworks/{1}/kio-{2}.tar.xz\"\n",
        &format!("url = \"https://download.kde.org/stable/frameworks/{{1}}/kio-{{2}}.tar.xz\"\npin = [\"6.20\", \"6.20.0\"]\nsha256 = \"{sha}\"\n"),
    );
    let (d, doc) = recipe_root(&pinned);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let text = std::fs::read_to_string(spk.join("sources")).unwrap();
    assert!(text.contains("Pin: 6.20 6.20.0\n"), "{text}");
    assert!(text.contains(&format!("Sha256: {sha}\n")), "{text}");
    assert_eq!(read(&spk).unwrap(), doc);
}

#[test]
fn rolling_source_errors() {
    // not representable: whitespace in a step value, empty prefix, a url beside rolling
    for (from, to, why) in [
        ("prefix = \"kio-\"", "prefix = \"k io\"", "space in prefix"),
        ("prefix = \"kio-\"", "prefix = \"\"", "empty prefix"),
        ("unpack_to = \".\"\n", "unpack_to = \".\"\nurl = \"https://x/y\"\n", "url beside rolling"),
    ] {
        let (d, doc) = recipe_root(&ROLLING.replacen(from, to, 1));
        let spk = d.path().join("spk");
        assert!(matches!(write(&doc, d.path(), &spk, &opts()), Err(Error::Unrepresentable { .. })), "{why}");
        assert!(!spk.exists(), "{why}: left files behind");
    }
    // reader: Rolling-Steps without Rolling-Url, an unknown step option
    let (d, doc) = recipe_root(ROLLING);
    let spk = d.path().join("spk");
    write(&doc, d.path(), &spk, &opts()).unwrap();
    let good = std::fs::read_to_string(spk.join("sources")).unwrap();
    for (bad, why) in [
        (good.replace("Rolling-Url:", "X-Rolling-Url:"), "missing Rolling-Url"),
        (good.replace("suffix=/", "sufix=/"), "unknown step option"),
        (good.replace("prefix=kio-", "prefix="), "empty option value"),
    ] {
        std::fs::write(spk.join("sources"), &bad).unwrap();
        assert!(read(&spk).is_err(), "{why}");
    }
}
