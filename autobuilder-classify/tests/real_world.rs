//! Hand-curated staging trees representing what `make install DESTDIR=...`
//! produces for ten real package shapes (zlib, openssl, gettext, coreutils,
//! systemd-mini, python3-foo, node-foo, cmake-foo, meson-foo, cargo-foo).
//!
//! Each fixture asserts the bucket each path lands in under
//! `default_classifier()`. The spec rule set is intentionally minimal, so a
//! few real-world cases (cmake config files, python site-packages, node
//! modules, systemd unit files) intentionally fall through to `data`. Those
//! are flagged in the fixture comments so a future override pass has a clean
//! shopping list -- not a code drift; spec is authoritative.

use std::collections::{BTreeMap, BTreeSet};

use autobuilder_classify::default_classifier;
use pkg_format::{FileEntry, RegularFile, SymlinkEntry};

fn reg(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.to_string(),
        mode: 0o644,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })
}

fn sym(path: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.to_string(),
        target: "x".to_string(),
        uid: 0,
        gid: 0,
    })
}

/// Fixture paths prefixed `@` are symlink entries (the unversioned
/// `.so` linker aliases real install trees ship as symlinks); the
/// expected lists use the bare path.
fn run(name: &str, files: &[&str], expected: &[(&str, &[&str])]) {
    let entries: Vec<FileEntry> = files
        .iter()
        .map(|p| match p.strip_prefix('@') {
            Some(rest) => sym(rest),
            None => reg(p),
        })
        .collect();
    let out = default_classifier().classify(&entries);

    let got: BTreeMap<String, BTreeSet<String>> = out
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().map(|e| e.path().to_string()).collect()))
        .collect();
    let want: BTreeMap<String, BTreeSet<String>> = expected
        .iter()
        .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
        .collect();

    if got != want {
        panic!(
            "fixture `{name}` split mismatch\n  got:  {got:#?}\n  want: {want:#?}",
        );
    }

    let total: usize = out.values().map(Vec::len).sum();
    assert_eq!(total, files.len(), "fixture `{name}` lost or duplicated entries");
}

#[test]
fn fixture_zlib_autotools() {
    run(
        "zlib",
        &[
            "/usr/lib64/libz.so.1.3.1",
            "/usr/lib64/libz.so.1",
            "@/usr/lib64/libz.so",
            "/usr/lib64/libz.a",
            "/usr/lib64/pkgconfig/zlib.pc",
            "/usr/include/zlib.h",
            "/usr/include/zconf.h",
            "/usr/share/man/man3/zlib.3",
        ],
        &[
            ("lib", &["/usr/lib64/libz.so.1.3.1", "/usr/lib64/libz.so.1"]),
            ("staticdev", &["/usr/lib64/libz.a"]),
            (
                "dev",
                &[
                    "/usr/lib64/libz.so",
                    "/usr/lib64/pkgconfig/zlib.pc",
                    "/usr/include/zlib.h",
                    "/usr/include/zconf.h",
                ],
            ),
            ("man", &["/usr/share/man/man3/zlib.3"]),
        ],
    );
}

#[test]
fn fixture_openssl_autotools() {
    run(
        "openssl",
        &[
            "/usr/bin/openssl",
            "/usr/lib64/libssl.so.3",
            "/usr/lib64/libcrypto.so.3",
            "/usr/lib64/libssl.a",
            "/usr/lib64/libcrypto.a",
            "/usr/lib64/pkgconfig/libssl.pc",
            "/usr/lib64/pkgconfig/libcrypto.pc",
            "/usr/include/openssl/ssl.h",
            "/usr/include/openssl/crypto.h",
            "/usr/share/man/man1/openssl.1",
            "/usr/share/man/man3/SSL_CTX_new.3",
            "/usr/share/doc/openssl/README",
        ],
        &[
            ("bin", &["/usr/bin/openssl"]),
            ("lib", &["/usr/lib64/libssl.so.3", "/usr/lib64/libcrypto.so.3"]),
            ("staticdev", &["/usr/lib64/libssl.a", "/usr/lib64/libcrypto.a"]),
            (
                "dev",
                &[
                    "/usr/lib64/pkgconfig/libssl.pc",
                    "/usr/lib64/pkgconfig/libcrypto.pc",
                    "/usr/include/openssl/ssl.h",
                    "/usr/include/openssl/crypto.h",
                ],
            ),
            (
                "man",
                &[
                    "/usr/share/man/man1/openssl.1",
                    "/usr/share/man/man3/SSL_CTX_new.3",
                ],
            ),
            ("doc", &["/usr/share/doc/openssl/README"]),
        ],
    );
}

#[test]
fn fixture_gettext_locale_heavy() {
    run(
        "gettext",
        &[
            "/usr/bin/gettext",
            "/usr/bin/msgfmt",
            "/usr/lib64/libintl.so.8",
            "/usr/include/libintl.h",
            "/usr/share/aclocal/gettext.m4",
            "/usr/share/aclocal/iconv.m4",
            "/usr/share/man/man1/gettext.1",
            "/usr/share/locale/en_US/LC_MESSAGES/gettext.mo",
            "/usr/share/locale/de/LC_MESSAGES/gettext.mo",
            "/usr/share/locale/fr/LC_MESSAGES/gettext.mo",
            "/usr/share/locale/zh_CN/LC_MESSAGES/gettext.mo",
            "/usr/share/locale/pt_BR/LC_MESSAGES/gettext.mo",
        ],
        &[
            ("bin", &["/usr/bin/gettext", "/usr/bin/msgfmt"]),
            ("lib", &["/usr/lib64/libintl.so.8"]),
            (
                "dev",
                &[
                    "/usr/include/libintl.h",
                    "/usr/share/aclocal/gettext.m4",
                    "/usr/share/aclocal/iconv.m4",
                ],
            ),
            ("man", &["/usr/share/man/man1/gettext.1"]),
            (
                "lang/en_US",
                &["/usr/share/locale/en_US/LC_MESSAGES/gettext.mo"],
            ),
            ("lang/de", &["/usr/share/locale/de/LC_MESSAGES/gettext.mo"]),
            ("lang/fr", &["/usr/share/locale/fr/LC_MESSAGES/gettext.mo"]),
            (
                "lang/zh_CN",
                &["/usr/share/locale/zh_CN/LC_MESSAGES/gettext.mo"],
            ),
            (
                "lang/pt_BR",
                &["/usr/share/locale/pt_BR/LC_MESSAGES/gettext.mo"],
            ),
        ],
    );
}

#[test]
fn fixture_coreutils_lots_of_bins() {
    run(
        "coreutils",
        &[
            "/usr/bin/ls",
            "/usr/bin/cp",
            "/usr/bin/mv",
            "/usr/bin/rm",
            "/usr/bin/cat",
            "/usr/share/man/man1/ls.1",
            "/usr/share/man/man1/cp.1",
            "/usr/share/locale/de/LC_MESSAGES/coreutils.mo",
        ],
        &[
            (
                "bin",
                &[
                    "/usr/bin/ls",
                    "/usr/bin/cp",
                    "/usr/bin/mv",
                    "/usr/bin/rm",
                    "/usr/bin/cat",
                ],
            ),
            ("man", &["/usr/share/man/man1/ls.1", "/usr/share/man/man1/cp.1"]),
            (
                "lang/de",
                &["/usr/share/locale/de/LC_MESSAGES/coreutils.mo"],
            ),
        ],
    );
}

#[test]
fn fixture_systemd_mini() {
    // systemd installs unit files under /usr/lib/systemd/system/. These have
    // no spec-default rule, so they fall to data. Recording this so a future
    // override pass can carve them into their own subpackage.
    run(
        "systemd-mini",
        &[
            "/usr/bin/systemctl",
            "/usr/lib/systemd/system/foo.service",
            "/usr/lib/systemd/system/foo.socket",
            "/usr/lib64/libsystemd.so.0",
            "/usr/include/systemd/sd-bus.h",
            "/usr/lib64/pkgconfig/libsystemd.pc",
            "/usr/share/man/man1/systemctl.1",
        ],
        &[
            ("bin", &["/usr/bin/systemctl"]),
            (
                "data",
                &[
                    "/usr/lib/systemd/system/foo.service",
                    "/usr/lib/systemd/system/foo.socket",
                ],
            ),
            ("lib", &["/usr/lib64/libsystemd.so.0"]),
            (
                "dev",
                &[
                    "/usr/include/systemd/sd-bus.h",
                    "/usr/lib64/pkgconfig/libsystemd.pc",
                ],
            ),
            ("man", &["/usr/share/man/man1/systemctl.1"]),
        ],
    );
}

#[test]
fn fixture_python3_module() {
    // Python site-packages have no spec-default rule and fall to data.
    run(
        "python3-foo",
        &[
            "/usr/lib/python3.12/site-packages/foo/__init__.py",
            "/usr/lib/python3.12/site-packages/foo/core.py",
            "/usr/lib/python3.12/site-packages/foo-0.1.dist-info/METADATA",
            "/usr/bin/foo",
        ],
        &[
            ("bin", &["/usr/bin/foo"]),
            (
                "data",
                &[
                    "/usr/lib/python3.12/site-packages/foo/__init__.py",
                    "/usr/lib/python3.12/site-packages/foo/core.py",
                    "/usr/lib/python3.12/site-packages/foo-0.1.dist-info/METADATA",
                ],
            ),
        ],
    );
}

#[test]
fn fixture_node_module() {
    // Node modules have no spec-default rule and fall to data.
    run(
        "node-foo",
        &[
            "/usr/lib/node_modules/foo/package.json",
            "/usr/lib/node_modules/foo/index.js",
            "/usr/bin/foo",
        ],
        &[
            ("bin", &["/usr/bin/foo"]),
            (
                "data",
                &[
                    "/usr/lib/node_modules/foo/package.json",
                    "/usr/lib/node_modules/foo/index.js",
                ],
            ),
        ],
    );
}

#[test]
fn fixture_cmake_built_library() {
    // CMake export config files are build-time find_package consumers;
    // they route to dev alongside the .so symlink, pkgconfig, and headers.
    run(
        "cmake-foo",
        &[
            "/usr/lib64/libfoo.so.1.0",
            "/usr/lib64/libfoo.so.1",
            "@/usr/lib64/libfoo.so",
            "/usr/lib64/cmake/foo/fooConfig.cmake",
            "/usr/lib64/cmake/foo/fooConfigVersion.cmake",
            "/usr/lib64/pkgconfig/foo.pc",
            "/usr/include/foo/foo.h",
        ],
        &[
            ("lib", &["/usr/lib64/libfoo.so.1.0", "/usr/lib64/libfoo.so.1"]),
            (
                "dev",
                &[
                    "/usr/lib64/libfoo.so",
                    "/usr/lib64/cmake/foo/fooConfig.cmake",
                    "/usr/lib64/cmake/foo/fooConfigVersion.cmake",
                    "/usr/lib64/pkgconfig/foo.pc",
                    "/usr/include/foo/foo.h",
                ],
            ),
        ],
    );
}

#[test]
fn fixture_meson_built_library() {
    run(
        "meson-foo",
        &[
            "/usr/lib64/libbar.so.0.1.0",
            "/usr/lib64/libbar.so.0",
            "@/usr/lib64/libbar.so",
            "/usr/lib64/pkgconfig/bar.pc",
            "/usr/include/bar.h",
            "/usr/share/man/man3/bar.3",
            "/usr/share/doc/bar/CHANGELOG",
        ],
        &[
            ("lib", &["/usr/lib64/libbar.so.0.1.0", "/usr/lib64/libbar.so.0"]),
            (
                "dev",
                &[
                    "/usr/lib64/libbar.so",
                    "/usr/lib64/pkgconfig/bar.pc",
                    "/usr/include/bar.h",
                ],
            ),
            ("man", &["/usr/share/man/man3/bar.3"]),
            ("doc", &["/usr/share/doc/bar/CHANGELOG"]),
        ],
    );
}

#[test]
fn fixture_cargo_binary() {
    run(
        "cargo-foo",
        &[
            "/usr/bin/foo",
            "/usr/share/man/man1/foo.1",
            "/usr/share/doc/foo/README.md",
            "/usr/share/bash-completion/completions/foo",
        ],
        &[
            ("bin", &["/usr/bin/foo"]),
            ("data", &["/usr/share/bash-completion/completions/foo"]),
            ("man", &["/usr/share/man/man1/foo.1"]),
            ("doc", &["/usr/share/doc/foo/README.md"]),
        ],
    );
}
