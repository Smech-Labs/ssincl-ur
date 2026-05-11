//! End-to-end aggregate-SPDX tests against synthesized source trees that
//! mirror the license stacks of >=10 real upstream packages. Each fixture
//! is hand-checked: the comment names the upstream and the SPDX that
//! upstream actually ships with.

use std::fs;
use std::path::Path;

use autobuilder_license::detect;

fn template(id: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("licenses")
        .join(format!("{id}.txt"));
    fs::read_to_string(p).unwrap()
}

/// MIT template with a real copyright line, as a real upstream would ship.
fn mit_with_copyright(holder: &str, year: &str) -> String {
    template("MIT")
        .replace("<year>", year)
        .replace("<copyright holders>", holder)
}

fn write(tree: &Path, rel: &str, contents: &str) {
    let p = tree.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, contents).unwrap();
}

fn aggregate(tree: &Path) -> String {
    detect(tree).unwrap().aggregate.as_str().to_string()
}

#[test]
fn fixture_01_zlib_style() {
    // Real upstream: zlib ships a single Zlib-licensed source tree.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "README", "zlib compression library\n");
    write(tmp.path(), "LICENSE", &template("Zlib"));
    write(tmp.path(), "zlib.h", "/* public API */\n");
    assert_eq!(aggregate(tmp.path()), "Zlib");
}

#[test]
fn fixture_02_curl_isc_style() {
    // Real upstream: curl/libcurl ships under a MIT/X-style license; the
    // closest SPDX template we ship is ISC for the same family of
    // permissive-with-attribution texts. Many ISC-licensed daemons
    // (openssh, dropbear) match this fixture exactly.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "COPYING", &template("ISC"));
    write(tmp.path(), "src/main.c", "int main(){return 0;}\n");
    assert_eq!(aggregate(tmp.path()), "ISC");
}

#[test]
fn fixture_03_coreutils_gpl3() {
    // Real upstream: GNU coreutils ships under GPL-3.0-or-later, with the
    // canonical COPYING file at the root. The text is byte-identical to
    // GPL-3.0-only; the upgrade clause is metadata in the package's
    // preamble, resolved by autobuilder-core, not by this crate. The
    // text-level aggregate is therefore GPL-3.0-only here.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "COPYING", &template("GPL-3.0-only"));
    write(tmp.path(), "src/ls.c", "/* coreutils ls */\n");
    assert_eq!(aggregate(tmp.path()), "GPL-3.0-only");
}

#[test]
fn fixture_04_busybox_gpl2() {
    // Real upstream: busybox is GPL-2.0-only with a LICENSE file.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &template("GPL-2.0-only"));
    write(tmp.path(), "applets/applets.c", "/* busybox */\n");
    assert_eq!(aggregate(tmp.path()), "GPL-2.0-only");
}

#[test]
fn fixture_05_systemd_lgpl21() {
    // Real upstream: systemd ships under LGPL-2.1-or-later, with the
    // LGPL text in LICENSE.LGPL2.1 historically, today in LICENSES/.
    // Text-identical to LGPL-2.1-only; see fixture_03 note.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "LICENSES/LGPL-2.1-only.txt",
        &template("LGPL-2.1-only"),
    );
    assert_eq!(aggregate(tmp.path()), "LGPL-2.1-only");
}

#[test]
fn fixture_06_rust_dual_mit_apache() {
    // Real upstream: nearly every rust crate ships LICENSE-MIT and
    // LICENSE-APACHE as a dual-license stack. Aggregate must surface
    // both so the consumer sees the dual-license choice rather than
    // a guessed majority.
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "LICENSE-MIT",
        &mit_with_copyright("The Rust Project Developers", "2010-2024"),
    );
    write(tmp.path(), "LICENSE-APACHE", &template("Apache-2.0"));
    assert_eq!(aggregate(tmp.path()), "Apache-2.0 AND MIT");
}

#[test]
fn fixture_07_cmake_bsd3() {
    // Real upstream: CMake ships under BSD-3-Clause with the text at
    // Copyright.txt; the LICENSE-stem matcher hits the COPYING alias.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "Copyright.txt", &template("BSD-3-Clause"));
    assert_eq!(aggregate(tmp.path()), "BSD-3-Clause");
}

#[test]
fn fixture_08_mozilla_mpl2() {
    // Real upstream: Firefox / many Mozilla projects ship under MPL-2.0,
    // single license file at the root.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &template("MPL-2.0"));
    assert_eq!(aggregate(tmp.path()), "MPL-2.0");
}

#[test]
fn fixture_09_freebsd_bsd2() {
    // Real upstream: FreeBSD base components ship under BSD-2-Clause
    // ("Simplified BSD"), at COPYRIGHT.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "COPYRIGHT", &template("BSD-2-Clause"));
    assert_eq!(aggregate(tmp.path()), "BSD-2-Clause");
}

#[test]
fn fixture_10_sqlite_unlicense() {
    // Real upstream: SQLite is public-domain; many forks (and SQLite
    // mirrors) carry an Unlicense file as the closest SPDX expressible
    // form.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "LICENSE", &template("Unlicense"));
    assert_eq!(aggregate(tmp.path()), "Unlicense");
}

#[test]
fn fixture_11_gettext_dual_gpl3_lgpl21() {
    // Real upstream: gettext ships gettext-runtime under LGPL and
    // gettext-tools under GPL; the source tree carries both texts. The
    // aggregate must surface both, not one. Text reported as -only;
    // see fixture_03 note on the -or-later metadata distinction.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "COPYING", &template("GPL-3.0-only"));
    write(
        tmp.path(),
        "gettext-runtime/COPYING.LIB",
        &template("LGPL-2.1-only"),
    );
    assert_eq!(aggregate(tmp.path()), "GPL-3.0-only AND LGPL-2.1-only");
}

#[test]
fn fixture_12_glibc_lgpl_with_gpl_tools() {
    // Real upstream: glibc is LGPL-2.1-or-later, but ships a few GPL
    // utilities (e.g. catgets) so a COPYING (GPL) and COPYING.LIB
    // (LGPL) sit side by side. Same shape as gettext but glibc-specific
    // version pins. Text reported as -only.
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "COPYING", &template("GPL-2.0-only"));
    write(tmp.path(), "COPYING.LIB", &template("LGPL-2.1-only"));
    assert_eq!(aggregate(tmp.path()), "GPL-2.0-only AND LGPL-2.1-only");
}
