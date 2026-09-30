//! Integration tests for the default ruleset.
//!
//! Each test seeds a small FileEntry list, runs the default classifier, and
//! asserts which bucket each path landed in. These cover the spec's "every
//! default rule path" requirement and the "empty subpkgs not emitted" invariant.

use std::collections::{BTreeMap, HashSet};

use autobuilder_classify::{default_classifier, Classifier};
use pkg_format::{DirectoryEntry, FileEntry, RegularFile, SymlinkEntry};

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

fn elf(path: &str) -> FileEntry {
    FileEntry::Regular(RegularFile {
        path: path.to_string(),
        mode: 0o755,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: Some("abcdef0123456789".to_string()),
    })
}

fn sym(path: &str, target: &str) -> FileEntry {
    FileEntry::Symlink(SymlinkEntry {
        path: path.to_string(),
        target: target.to_string(),
        uid: 0,
        gid: 0,
    })
}

fn dir(path: &str) -> FileEntry {
    FileEntry::Directory(DirectoryEntry {
        path: path.to_string(),
        mode: 0o755,
        uid: 0,
        gid: 0,
    })
}

fn paths_in(by_pkg: &BTreeMap<String, Vec<FileEntry>>, name: &str) -> Vec<String> {
    by_pkg
        .get(name)
        .map(|v| v.iter().map(|f| f.path().to_string()).collect())
        .unwrap_or_default()
}

fn classify_all(c: &Classifier, files: &[FileEntry]) -> BTreeMap<String, Vec<FileEntry>> {
    // `elf()` marks an arch object by stamping a build-id; production
    // derives the same set from a content scan. Translate the marker into
    // the classifier's arch-object set so `fixed_elf` rules fire.
    let arch: HashSet<String> = files
        .iter()
        .filter_map(|f| match f {
            FileEntry::Regular(r) if r.build_id.is_some() => Some(r.path.clone()),
            _ => None,
        })
        .collect();
    c.clone().with_arch_objects(arch).classify(files)
}

#[test]
fn lib_versioned_so() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.so.1.2.3"),
        reg("/usr/lib/libssl.so.3"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(
        paths_in(&out, "lib"),
        vec![
            "/usr/lib64/libfoo.so.1",
            "/usr/lib64/libfoo.so.1.2.3",
            "/usr/lib/libssl.so.3",
        ]
    );
}

#[test]
fn dev_headers_and_pkgconfig() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/include/foo.h"),
        reg("/usr/include/sys/types.h"),
        reg("/usr/lib64/pkgconfig/foo.pc"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(
        paths_in(&out, "dev"),
        vec![
            "/usr/include/foo.h",
            "/usr/include/sys/types.h",
            "/usr/lib64/pkgconfig/foo.pc",
        ]
    );
}

#[test]
fn dev_datadir_pkgconfig() {
    // Arch-independent .pc files (xorgproto, wayland-protocols) install
    // to /usr/share/pkgconfig, not the libdir tree. Still dev.
    let c = default_classifier();
    let files = vec![reg("/usr/share/pkgconfig/xorgproto.pc")];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/share/pkgconfig/xorgproto.pc"]);
}

#[test]
fn aclocal_macros_land_in_dev() {
    // aclocal `.m4` macros are build-time-only: other packages'
    // autoreconf reads them. They ship in dev, not data.
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/aclocal/npth.m4"),
        reg("/usr/share/aclocal/gettext.m4"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "dev"),
        vec!["/usr/share/aclocal/npth.m4", "/usr/share/aclocal/gettext.m4"],
    );
    assert!(!out.contains_key("data"));
}

#[test]
fn static_archives_land_in_staticdev() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.a"),
        reg("/usr/lib/libbar.a"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "staticdev"), vec!["/usr/lib64/libfoo.a", "/usr/lib/libbar.a"]);
}

#[test]
fn unversioned_so_symlink_lands_in_dev() {
    // The unversioned `libfoo.so` SYMLINK is what the linker resolves
    // at build time; ships with the development headers, not the
    // runtime lib subpackage (which carries the versioned soname
    // `libfoo.so.N`).
    let c = default_classifier();
    let files = vec![
        sym("/usr/lib64/libcrypt.so", "libcrypt.so.2"),
        sym("/usr/lib/libfoo.so", "libfoo.so.1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "dev"),
        vec!["/usr/lib64/libcrypt.so", "/usr/lib/libfoo.so"],
    );
    assert!(!out.contains_key("data"));
    assert!(!out.contains_key("lib"));
}

#[test]
fn regular_unversioned_so_is_a_runtime_object_in_lib() {
    // libtool -release naming (gettext's libgettextlib-0.26.so) and
    // dlopen plugins produce REGULAR files named lib*.so: real runtime
    // objects carrying a DT_SONAME, not linker symlinks. They route to
    // lib; only symlinks take the dev rule.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libgettextlib-0.26.so"),
        sym("/usr/lib64/libgettextlib.so", "libgettextlib-0.26.so"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "lib"), vec!["/usr/lib64/libgettextlib-0.26.so"]);
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/lib64/libgettextlib.so"]);
}

#[test]
fn non_lib_prefixed_regular_so_routes_to_lib() {
    // gettext's LD_PRELOAD object has no lib prefix but carries a
    // DT_SONAME; a soname provider must never ship from data.
    let c = default_classifier();
    let files = vec![reg("/usr/lib64/preloadable_libintl.so")];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "lib"), vec!["/usr/lib64/preloadable_libintl.so"]);
    assert!(!out.contains_key("data"));
}

#[test]
fn libtool_archive_la_lands_in_dev() {
    // libtool `.la` archives are build-time artefacts; some
    // distributions strip them entirely. Ship in dev so they
    // travel with the rest of the link-time surface.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libcrypt.la"),
        reg("/usr/lib/libfoo.la"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "dev"),
        vec!["/usr/lib64/libcrypt.la", "/usr/lib/libfoo.la"],
    );
    assert!(!out.contains_key("data"));
}

#[test]
fn versioned_so_still_lands_in_lib_after_unversioned_dev_rule() {
    // Regression: the symlink `lib*.so` -> dev rule must not eat
    // versioned sonames -- `libfoo.so.1.2.3` is a runtime library
    // and belongs in lib, not dev.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.so.1.2.3"),
        sym("/usr/lib64/libfoo.so", "libfoo.so.1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "lib"),
        vec!["/usr/lib64/libfoo.so.1", "/usr/lib64/libfoo.so.1.2.3"],
    );
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/lib64/libfoo.so"]);
}

#[test]
fn doc_man_info_split() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/man/man1/foo.1"),
        reg("/usr/share/man/man3/bar.3"),
        reg("/usr/share/doc/foo/README"),
        reg("/usr/share/info/foo.info"),
        reg("/usr/share/info/foo.info-1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 3);
    assert_eq!(
        paths_in(&out, "man"),
        vec!["/usr/share/man/man1/foo.1", "/usr/share/man/man3/bar.3"],
    );
    assert_eq!(paths_in(&out, "doc"), vec!["/usr/share/doc/foo/README"]);
    assert_eq!(
        paths_in(&out, "info"),
        vec!["/usr/share/info/foo.info", "/usr/share/info/foo.info-1"],
    );
}

#[test]
fn locale_per_language_split() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/locale/en_US/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de/LC_MESSAGES/foo.mo"),
        reg("/usr/share/locale/de_DE/LC_MESSAGES/foo.mo"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 3);
    assert!(out.contains_key("lang/en_US"));
    assert!(out.contains_key("lang/de"));
    assert!(out.contains_key("lang/de_DE"));
}

#[test]
fn bin_bins_sbins_and_libexec() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/bin/foo"),
        reg("/usr/bin/bar"),
        reg("/usr/sbin/baz"),
        reg("/usr/libexec/foo/helper"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "bin"),
        vec!["/usr/bin/foo", "/usr/bin/bar", "/usr/sbin/baz", "/usr/libexec/foo/helper"],
    );
}

#[test]
fn elf_libexec_helper_routes_to_bin_not_lib() {
    // lib* matches libexec, so the /usr/lib*/** ELF backstop must not
    // claim an arch helper under /usr/libexec/ before the bin rule runs.
    let c = default_classifier();
    let files = vec![elf("/usr/libexec/foo/helper")];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "bin"), vec!["/usr/libexec/foo/helper"]);
    assert!(paths_in(&out, "lib").is_empty());
}

#[test]
fn unmatched_falls_to_data() {
    let c = default_classifier();
    let files = vec![
        reg("/etc/foo.conf"),
        reg("/usr/share/foo/data"),
        reg("/var/lib/foo/state"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert_eq!(out.get("data").unwrap().len(), 3);
}

#[test]
fn empty_buckets_not_emitted() {
    let c = default_classifier();
    let files = vec![reg("/usr/bin/only-thing")];
    let out = classify_all(&c, &files);
    assert_eq!(out.len(), 1);
    assert!(out.contains_key("bin"));
    assert!(!out.contains_key("lib"));
    assert!(!out.contains_key("dev"));
    assert!(!out.contains_key("doc"));
    assert!(!out.contains_key("data"));
}

#[test]
fn symlinks_and_directories_classify_by_path() {
    let c = default_classifier();
    let files = vec![
        sym("/usr/lib64/libfoo.so.1", "libfoo.so.1.2.3"),
        sym("/usr/lib64/libfoo.so", "libfoo.so.1"),
        dir("/usr/include/foo"),
        dir("/usr/share/doc/foo"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "lib"), vec!["/usr/lib64/libfoo.so.1"]);
    // Unversioned .so symlink is the linker target; dev ships it.
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/lib64/libfoo.so", "/usr/include/foo"]);
    assert_eq!(paths_in(&out, "doc"), vec!["/usr/share/doc/foo"]);
}

#[test]
fn first_match_wins_dev_pkgconfig_before_unrelated_lib() {
    let c = default_classifier();
    let files = vec![reg("/usr/lib64/pkgconfig/zlib.pc")];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/lib64/pkgconfig/zlib.pc"]);
}

#[test]
fn crt_objects_route_to_dev_not_data() {
    // glibc installs the C runtime startup objects at the libdir top
    // level; every link needs them, so they belong with the link-time
    // surface, not the data catch-all.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/crt1.o"),
        reg("/usr/lib64/crti.o"),
        reg("/usr/lib64/Scrt1.o"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "dev"),
        vec!["/usr/lib64/crt1.o", "/usr/lib64/crti.o", "/usr/lib64/Scrt1.o"],
    );
    assert!(!out.contains_key("data"));
}

#[test]
fn gdb_autoload_scripts_route_to_debug_not_lib() {
    // libtool installs gdb pretty-printer auto-load scripts next to
    // the shared object (isl, libstdc++). The versioned-soname glob
    // would happily match `libisl.so.23.4.0-gdb.py`; the dedicated
    // rule ahead of it routes them to the debug payload instead.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib64/libisl.so.23.4.0-gdb.py"),
        reg("/usr/lib64/libstdc++.so.6.0.34-gdb.py"),
        reg("/usr/lib64/libisl.so.23.4.0"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "debug"),
        vec![
            "/usr/lib64/libisl.so.23.4.0-gdb.py",
            "/usr/lib64/libstdc++.so.6.0.34-gdb.py",
        ],
    );
    assert_eq!(paths_in(&out, "lib"), vec!["/usr/lib64/libisl.so.23.4.0"]);
}

#[test]
fn debug_tree_routes_to_debug_and_wins_over_lib() {
    let c = default_classifier();
    let files = vec![
        // A library's separated debug data must not fall into `lib`.
        reg("/usr/lib/debug/usr/lib64/libfoo.so.1.debug"),
        reg("/usr/lib/debug/usr/bin/foo.debug"),
        // The build-id symlink lives in the same tree.
        sym("/usr/lib/debug/.build-id/ab/cdef.debug", "../../usr/bin/foo.debug"),
        // The stripped runtime binary still routes normally.
        reg("/usr/lib64/libfoo.so.1"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "debug"),
        vec![
            "/usr/lib/debug/usr/lib64/libfoo.so.1.debug",
            "/usr/lib/debug/usr/bin/foo.debug",
            "/usr/lib/debug/.build-id/ab/cdef.debug",
        ]
    );
    assert_eq!(paths_in(&out, "lib"), vec!["/usr/lib64/libfoo.so.1"]);
}

#[test]
fn debugsrc_tree_routes_to_debugsrc() {
    let c = default_classifier();
    let files = vec![
        // DWARF-referenced sources copied out by the debugsrc pass.
        reg("/usr/src/debug/bc-1.08.2/bc/main.c"),
        reg("/usr/src/debug/bc-1.08.2/lib/number.c"),
        // A normal binary still routes to bin, unaffected by the new rule.
        reg("/usr/bin/bc"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "debugsrc"),
        vec![
            "/usr/src/debug/bc-1.08.2/bc/main.c",
            "/usr/src/debug/bc-1.08.2/lib/number.c",
        ]
    );
    assert_eq!(paths_in(&out, "bin"), vec!["/usr/bin/bc"]);
}

#[test]
fn nested_module_elf_routes_to_lib_not_data() {
    // dlopen modules live in libdir subtrees the shallow .so rules
    // never reach. The arch-object predicate routes them to lib; a
    // hypothetical non-ELF file at the same path stays in data,
    // proving the predicate -- not the path -- does the work.
    let c = default_classifier();
    let files = vec![
        elf("/usr/lib64/security/pam_unix.so"),
        elf("/usr/lib64/gconv/UTF-16.so"),
        elf("/usr/lib64/pkcs11/p11-kit-trust.so"),
        elf("/usr/lib64/perl5/auto/Cwd/Cwd.so"),
        reg("/usr/lib64/security/not-elf.conf"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "lib"),
        vec![
            "/usr/lib64/security/pam_unix.so",
            "/usr/lib64/gconv/UTF-16.so",
            "/usr/lib64/pkcs11/p11-kit-trust.so",
            "/usr/lib64/perl5/auto/Cwd/Cwd.so",
        ],
    );
    assert_eq!(paths_in(&out, "data"), vec!["/usr/lib64/security/not-elf.conf"]);
}

#[test]
fn extensionless_elf_in_libdir_routes_to_lib() {
    // bash loadable builtins and e2initrd_helper are ELF with no `.so`
    // name, so the name-keyed rules miss them; the ELF predicate catches
    // them under the libdir.
    let c = default_classifier();
    let files = vec![
        elf("/usr/lib64/bash/mkdir"),
        elf("/usr/lib64/e2initrd_helper"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "lib"),
        vec!["/usr/lib64/bash/mkdir", "/usr/lib64/e2initrd_helper"],
    );
    assert!(!out.contains_key("data"));
}

#[test]
fn stray_elf_outside_libdir_routes_to_lib_via_net() {
    // binutils cross-tools install under /usr/<triple>/bin, not /usr/bin.
    // The trailing ELF safety net keeps them out of data.
    let c = default_classifier();
    let files = vec![
        elf("/usr/x86_64-pc-linux-gnu/bin/ar"),
        elf("/usr/x86_64-pc-linux-gnu/bin/ld"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "lib"),
        vec!["/usr/x86_64-pc-linux-gnu/bin/ar", "/usr/x86_64-pc-linux-gnu/bin/ld"],
    );
    assert!(!out.contains_key("data"));
}

#[test]
fn executable_elf_still_routes_to_bin() {
    // Ordering guard: the trailing ELF net sits after the /usr/bin rule,
    // so a normal ELF executable still lands in bin, not lib.
    let c = default_classifier();
    let files = vec![elf("/usr/bin/foo"), elf("/usr/sbin/bar")];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "bin"), vec!["/usr/bin/foo", "/usr/sbin/bar"]);
    assert!(!out.contains_key("lib"));
}

#[test]
fn dev_surface_unaffected_by_elf_rules() {
    // The link-time surface (symlinks, .o, .a) is claimed by the earlier
    // dev/staticdev rules, so the ELF backstop never steals it -- even when
    // the .o is itself an arch object (crt1.o is ET_REL ELF).
    let c = default_classifier();
    let files = vec![
        sym("/usr/lib64/libfoo.so", "libfoo.so.1"),
        elf("/usr/lib64/crt1.o"),
        reg("/usr/lib64/libfoo.a"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "dev"), vec!["/usr/lib64/libfoo.so", "/usr/lib64/crt1.o"]);
    assert_eq!(paths_in(&out, "staticdev"), vec!["/usr/lib64/libfoo.a"]);
    assert!(!out.contains_key("lib"));
}

#[test]
fn nested_gcc_private_tree_splits_by_kind() {
    // gcc installs its entire private toolchain tree one+ levels below the
    // libdir top, where the shallow .o/.a/soname rules don't reach. The
    // depth-aware rules route the link-time inputs (crt*.o -> dev, *.a ->
    // staticdev) and the content backstop catches the build-id-less plugin
    // sonames (-> lib). Nothing arch lands in data.
    let c = default_classifier();
    let g = "/usr/lib64/gcc/x86_64-pc-linux-gnu/15.2.0";
    let files = vec![
        elf(&format!("{g}/crtbegin.o")),
        elf(&format!("{g}/crtendS.o")),
        reg(&format!("{g}/libgcc.a")),
        reg(&format!("{g}/libgcc_eh.a")),
        elf(&format!("{g}/plugin/libcc1plugin.so.0.0.0")),
        reg(&format!("{g}/include/stddef.h")),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        paths_in(&out, "dev"),
        vec![format!("{g}/crtbegin.o"), format!("{g}/crtendS.o")],
    );
    assert_eq!(
        paths_in(&out, "staticdev"),
        vec![format!("{g}/libgcc.a"), format!("{g}/libgcc_eh.a")],
    );
    assert_eq!(
        paths_in(&out, "lib"),
        vec![format!("{g}/plugin/libcc1plugin.so.0.0.0")],
    );
    // The nested header still falls through to data: headers under the
    // libdir are a gcc-override concern, not an arch leak.
    assert_eq!(paths_in(&out, "data"), vec![format!("{g}/include/stddef.h")]);
}

#[test]
fn mixed_tree_split_sanity() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/bin/foo"),
        reg("/usr/lib64/libfoo.so.1"),
        reg("/usr/lib64/libfoo.a"),
        reg("/usr/include/foo.h"),
        reg("/usr/share/man/man1/foo.1"),
        reg("/usr/share/locale/fr/LC_MESSAGES/foo.mo"),
    ];
    let out = classify_all(&c, &files);
    let buckets: Vec<&str> = out.keys().map(String::as_str).collect();
    assert_eq!(buckets, vec!["bin", "dev", "lang/fr", "lib", "man", "staticdev"]);

    let total_in: usize = files.len();
    let total_out: usize = out.values().map(Vec::len).sum();
    assert_eq!(total_in, total_out);
}

#[test]
fn rustlib_crate_tree_routes_to_rustlib_not_data() {
    // .rlib/.rmeta under the rustlib sysroot are non-ELF (an .rlib is an ar
    // archive), so before the dedicated rule they fell to the data catch-all.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-8e10780bb61636e1.rlib"),
        reg("/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libserde-8e10780bb61636e1.rmeta"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        out.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["rustlib"],
        "crate tree lands only in rustlib"
    );
    assert_eq!(paths_in(&out, "rustlib").len(), 2);
    assert!(paths_in(&out, "data").is_empty());
}

#[test]
fn typelibs_route_to_lib_not_data() {
    // A typelib is arch-specific but carries no ELF header, so before the
    // dedicated rule it fell to the noarch data catch-all -- where nothing
    // pulls it, since consumers reach a library by soname and that drags
    // only `lib`. The .gir XML it is compiled from stays dev/data.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib/girepository-1.0/Pango-1.0.typelib"),
        reg("/usr/lib/girepository-1.0/PangoCairo-1.0.typelib"),
        reg("/usr/lib64/girepository-1.0/DBus-1.0.typelib"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        out.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["lib"],
        "typelibs land only in lib"
    );
    assert_eq!(paths_in(&out, "lib").len(), 3);
}

#[test]
fn typelib_rule_does_not_claim_the_gir_tree() {
    // Only the compiled blob moves: the scanner's own python tree under
    // /usr/lib/gobject-introspection and the .gir XML are build-time
    // surface and stay where they were.
    let c = default_classifier();
    let files = vec![
        reg("/usr/share/gir-1.0/Pango-1.0.gir"),
        reg("/usr/lib/gobject-introspection/giscanner/ast.py"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "lib"), Vec::<String>::new());
    assert_eq!(paths_in(&out, "data").len(), 2);
}

#[test]
fn qml_module_tree_routes_to_lib_as_a_whole() {
    let c = default_classifier();
    let files = vec![
        dir("/usr/lib/qt6/qml/org/kde/plasma/core"),
        reg("/usr/lib/qt6/qml/org/kde/plasma/core/qmldir"),
        reg("/usr/lib/qt6/qml/org/kde/plasma/core/corebindingsplugin.qmltypes"),
        reg("/usr/lib/qt6/qml/org/kde/plasma/core/DefaultToolTip.qml"),
        elf("/usr/lib/qt6/qml/org/kde/plasma/core/libcorebindingsplugin.so"),
        reg("/usr/lib64/qt6/qml/QtQuick/Controls/qmldir"),
    ];
    let by = classify_all(&c, &files);
    assert_eq!(by.keys().collect::<Vec<_>>(), vec!["lib"]);
    assert_eq!(paths_in(&by, "lib").len(), files.len());
}

#[test]
fn qml_tree_keeps_staticdev_and_object_rules_ahead() {
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib/qt6/qml/QtQuick/libqtquick2plugin.a"),
        elf("/usr/lib/qt6/qml/Qt/test/controls/objects-RelWithDebInfo/qrc_init.cpp.o"),
        reg("/usr/libexec/qt6/qml/helper"),
        reg("/usr/lib/qt6/mkspecs/features/qmltypes.prf"),
        reg("/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/qmldir"),
    ];
    let by = classify_all(&c, &files);
    assert_eq!(
        paths_in(&by, "staticdev"),
        vec!["/usr/lib/qt6/qml/QtQuick/libqtquick2plugin.a"]
    );
    assert_eq!(
        paths_in(&by, "dev"),
        vec!["/usr/lib/qt6/qml/Qt/test/controls/objects-RelWithDebInfo/qrc_init.cpp.o"]
    );
    assert_eq!(paths_in(&by, "bin"), vec!["/usr/libexec/qt6/qml/helper"]);
    assert_eq!(
        paths_in(&by, "data"),
        vec![
            "/usr/lib/qt6/mkspecs/features/qmltypes.prf",
            "/usr/share/plasma/shells/org.kde.plasma.desktop/contents/lockscreen/qmldir",
        ]
    );
    assert!(!by.contains_key("lib"));
}

#[test]
fn libdir_config_headers_land_in_dev() {
    // The arch-dependent config header a .pc points at with
    // -I${libdir}/<pkg>/include. No ELF and not under /usr/include, so before
    // this rule it fell to the data catch-all -- unreachable for a recipe that
    // build-deps the pkgconfig token, which pulls dev.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib/glib-2.0/include/glibconfig.h"),
        reg("/usr/lib/dbus-1.0/include/dbus/dbus-arch-deps.h"),
        reg("/usr/lib64/graphene-1.0/include/graphene-config.h"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(
        out.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["dev"],
        "libdir config headers land only in dev"
    );
    assert_eq!(paths_in(&out, "dev").len(), 3);
}

#[test]
fn deeper_libdir_include_trees_are_left_alone() {
    // One directory level before `include`: the clang resource headers and
    // python site-packages headers are a different question, and a runtime
    // plugin .so under a libdir subtree still routes to lib.
    let c = default_classifier();
    let files = vec![
        reg("/usr/lib/clang/21/include/stddef.h"),
        reg("/usr/lib/python3.14/site-packages/cairo/include/py3cairo.h"),
        elf("/usr/lib/gtk-4.0/4.0.0/media/libmedia-gstreamer.so"),
    ];
    let out = classify_all(&c, &files);
    assert_eq!(paths_in(&out, "dev"), Vec::<String>::new());
    assert_eq!(paths_in(&out, "data").len(), 2);
    assert_eq!(paths_in(&out, "lib").len(), 1);
}
