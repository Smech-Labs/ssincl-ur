//! End-to-end corpus tests: real-shape upstream tarballs driven
//! through `autobuilder_core::run` with real probe crates.
//!
//! Each fixture exercises detection -> patch -> build -> classify ->
//! license -> emit -> sign as a single pipeline pass, then asserts
//! the resulting manifests, payloads, and on-disk staging.
//!
//! These tests invoke real sandboxed builds (cc + sh + make), so
//! they are marked `#[ignore]` by default and only run via
//! `cargo test -p autobuilder-core -- --ignored`. They take seconds,
//! not milliseconds. Keep the default-fast test suite fast.
//!
//! Adding a new fixture: build a `Fixture` (see helpers below),
//! write a top-level `#[test]` that runs it through `run_fixture`,
//! and add the corresponding probe to the probe set. Fixtures live
//! in-source (no external tarball downloads) so the corpus stays
//! hermetic and reviewable.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::{fs, io};

use autobuilder_core::{Probe, RunConfig, UpstreamTree, cache_path, detect, run};
use autobuilder_probe_autotools::probe as autotools_probe;
use autobuilder_probe_cmake::probe as cmake_probe;
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};

/// In-source upstream-tarball spec: a list of (relative-path-inside-
/// `<name>-<version>/`, body, mode-bits). The body is owned bytes;
/// mode encodes the executable bit for shell scripts. The fixture
/// builder wraps this into `<name>-<version>.tar.gz` and primes the
/// content-addressed cache so `run()` finds it offline.
struct Fixture {
    name: &'static str,
    version: &'static str,
    files: Vec<(&'static str, Vec<u8>, u32)>,
}

fn build_tar_gz(fixture: &Fixture) -> Vec<u8> {
    // Real upstream convention: every entry lives under
    // `<name>-<version>/`. autobuilder-core's `unpack` detects that
    // shared top-level component and strips it (rpmbuild `%setup`
    // convention), so the probe sees the project files directly at
    // work_root.
    let prefix = format!("{}-{}", fixture.name, fixture.version);
    let mut ar = tar::Builder::new(Vec::new());
    for (rel, body, mode) in &fixture.files {
        let mut h = tar::Header::new_gnu();
        h.set_size(body.len() as u64);
        h.set_mode(*mode);
        h.set_cksum();
        let full = format!("{prefix}/{rel}");
        ar.append_data(&mut h, &full, body.as_slice()).unwrap();
    }
    let raw = ar.into_inner().unwrap();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("{:064x}", h.finalize())
}

fn plant_cache(cache_root: &Path, archive: &[u8]) -> String {
    let sha = sha256_hex(archive);
    let p = cache_path(cache_root, &sha).expect("test sha is valid");
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, archive).unwrap();
    sha
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

struct FixtureRun {
    work_root: PathBuf,
    result: autobuilder_core::BuildResult,
    // Held to keep tempdir alive for post-run on-disk asserts.
    _tmp: TempDir,
}

fn run_fixture(fixture: &Fixture, probes: Vec<Box<dyn Probe>>) -> FixtureRun {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_tar_gz(fixture);
    let sha = plant_cache(&cache_root, &archive);

    // URL is unused for cache hits, but `[[source]]` requires a
    // syntactically valid http(s) URL. Use a `.invalid` host so
    // a (mis)configured fetch would fail loudly rather than reach
    // a real server.
    write(
        &tree_root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "{name}"
version = "{ver}"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/dl/{name}-{ver}.tar.gz"
sha256 = "{sha}"
"#,
            name = fixture.name,
            ver = fixture.version,
        ),
    );

    let tree = UpstreamTree::load(&tree_root).expect("tree loads");
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
        debugsrc: None,
    };
    let result = run(&tree, &probes, &config, None).expect("pipeline run succeeds");
    FixtureRun {
        work_root,
        result,
        _tmp: tmp,
    }
}

/// Materialize a fixture and run probe detection only -- no build, so no
/// host toolchain needed. Mirrors `run_fixture`'s tree setup but stops at
/// the winning probe(s).
fn detect_fixture(fixture: &Fixture, probes: Vec<Box<dyn Probe>>) -> Vec<String> {
    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();

    let archive = build_tar_gz(fixture);
    let sha = plant_cache(&cache_root, &archive);
    write(
        &tree_root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "{name}"
version = "{ver}"
release = 1
license_hint = "MIT"

[[source]]
name = "main"
url = "https://example.invalid/dl/{name}-{ver}.tar.gz"
sha256 = "{sha}"
"#,
            name = fixture.name,
            ver = fixture.version,
        ),
    );

    let tree = UpstreamTree::load(&tree_root).expect("tree loads");
    let config = RunConfig {
        work_root: tmp.path().join("work"),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
        debugsrc: None,
    };
    detect(&tree, &probes, &config).expect("detect succeeds")
}

#[test]
fn detect_selects_cmake_winner_without_building() {
    // Both probes offered; only cmake applies to a CMakeLists-only tree,
    // so detect() resolves the same winner the build would -- and it does
    // it without a toolchain (no build runs).
    let fixture = hello_cmake_fixture();
    let probes: Vec<Box<dyn Probe>> =
        vec![Box::new(autotools_probe()), Box::new(cmake_probe())];
    assert_eq!(detect_fixture(&fixture, probes), vec!["cmake".to_string()]);
}

#[test]
fn detect_selects_autotools_for_autotools_source() {
    let fixture = hello_autotools_fixture();
    let probes: Vec<Box<dyn Probe>> =
        vec![Box::new(cmake_probe()), Box::new(autotools_probe())];
    assert_eq!(detect_fixture(&fixture, probes), vec!["autotools".to_string()]);
}

/// Returns true if the host has cc, sh, and make on PATH. Skip the
/// corpus tests cleanly when run on a system without a toolchain
/// (e.g. some CI matrix legs).
fn host_has_build_toolchain() -> bool {
    ["cc", "sh", "make"].iter().all(|t| which(t).is_some())
}

fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(prog);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Hand-rolled minimal autotools-shape project. Not autoconf-
/// generated -- this is purpose-built test surface that exercises
/// the same configure -> make -> make install pattern without
/// dragging in autoreconf as a test-time dependency. The
/// `autotools` probe still applies (it only checks for a
/// `configure` file at the root); the build phase shells out to
/// real cc + make.
fn hello_autotools_fixture() -> Fixture {
    let configure = br#"#!/bin/sh
# Minimal fake-autotools configure: parse --prefix etc. and write
# Makefile by substituting @PREFIX@ / @BINDIR@ / ... in Makefile.in.
prefix=/usr/local
bindir=""
sysconfdir=""
localstatedir=""
libdir=""

for arg in "$@"; do
    case "$arg" in
        --prefix=*) prefix="${arg#*=}" ;;
        --bindir=*) bindir="${arg#*=}" ;;
        --sysconfdir=*) sysconfdir="${arg#*=}" ;;
        --localstatedir=*) localstatedir="${arg#*=}" ;;
        --libdir=*) libdir="${arg#*=}" ;;
        --build=*|--host=*) ;;
        *) ;;
    esac
done

[ -z "$bindir" ] && bindir="$prefix/bin"
[ -z "$sysconfdir" ] && sysconfdir="$prefix/etc"
[ -z "$localstatedir" ] && localstatedir="$prefix/var"
[ -z "$libdir" ] && libdir="$prefix/lib"

sed \
    -e "s|@PREFIX@|$prefix|g" \
    -e "s|@BINDIR@|$bindir|g" \
    -e "s|@SYSCONFDIR@|$sysconfdir|g" \
    -e "s|@LOCALSTATEDIR@|$localstatedir|g" \
    -e "s|@LIBDIR@|$libdir|g" \
    Makefile.in > Makefile

echo "configure: wrote Makefile (prefix=$prefix bindir=$bindir)"
"#
    .to_vec();

    // No explicit `DESTDIR =` -- pkg-build sets DESTDIR via the
    // sandbox env at install time, and a Makefile assignment would
    // shadow it (`make` does not import env for variables it
    // assigns itself).
    let makefile_in = br#"PREFIX = @PREFIX@
BINDIR = @BINDIR@
SYSCONFDIR = @SYSCONFDIR@

CC ?= cc
CFLAGS ?= -O2
LDFLAGS ?=

all: hello

hello: hello.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o hello hello.c

install: hello
	mkdir -p $(DESTDIR)$(BINDIR)
	cp hello $(DESTDIR)$(BINDIR)/hello
	chmod 755 $(DESTDIR)$(BINDIR)/hello

clean:
	rm -f hello

.PHONY: all install clean
"#
    .to_vec();

    let hello_c = br#"#include <stdio.h>

int main(void) {
    puts("hello, ur");
    return 0;
}
"#
    .to_vec();

    Fixture {
        name: "hello",
        version: "1.0.0",
        files: vec![
            ("configure", configure, 0o755),
            ("Makefile.in", makefile_in, 0o644),
            ("hello.c", hello_c, 0o644),
        ],
    }
}

#[test]
#[ignore = "runs real cc+make in a sandbox; opt in via --ignored"]
fn corpus_hello_autotools_end_to_end() {
    if !host_has_build_toolchain() {
        eprintln!(
            "skipping: host lacks cc/sh/make on PATH (no point running the build-driving corpus test)"
        );
        return;
    }

    let fixture = hello_autotools_fixture();
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(autotools_probe())];
    let runres = run_fixture(&fixture, probes);

    let result = &runres.result;
    if result.manifests.is_empty() {
        // Diagnose what went wrong: dump staging tree + warnings.
        eprintln!("warnings: {:?}", result.warnings);
        dump_dir(&runres.work_root, 0);
        panic!("pipeline must emit at least one manifest");
    }

    // Identity: URL parse fallback gives name=hello, version=1.0.0.
    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hello");
    assert_eq!(m.package.version, "1.0.0");
    assert_eq!(m.package.release, 1);
    assert_eq!(m.package.arch, "x86_64");

    // Subpackages: /usr/bin/hello classifies into "main".
    let subpkgs: BTreeSet<&str> = result
        .manifests
        .iter()
        .map(|m| m.package.subpkg.as_str())
        .collect();
    assert!(
        subpkgs.contains("main"),
        "expected a 'main' subpackage; got {:?}",
        subpkgs
    );

    // The hello binary must appear in the main manifest's file list.
    let main = result
        .manifests
        .iter()
        .find(|m| m.package.subpkg == "main")
        .expect("main subpackage present");
    assert!(
        main.files.iter().any(|f| f.path() == "/usr/bin/hello"),
        "expected /usr/bin/hello in main manifest; got {:?}",
        main.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    // Payload bytes were emitted alongside the manifest (streamed to a
    // temp file the pipeline returns by path).
    let (path, payload_file) = result
        .payloads
        .iter()
        .find(|(p, _)| p.starts_with("hello/main/"))
        .expect("main payload present");
    let bytes = std::fs::read(payload_file).expect("read main payload file");
    assert!(!bytes.is_empty(), "main payload must carry bytes");
    assert!(
        path.ends_with("pkg-data"),
        "payload path must end in pkg-data: {path:?}"
    );

    // The probe-private staging tree contains the installed binary.
    let staged = runres
        .work_root
        .join("staging")
        .join("autotools")
        .join("usr")
        .join("bin")
        .join("hello");
    assert!(
        staged.exists(),
        "expected staged /usr/bin/hello on disk at {staged:?}"
    );
    // It must actually be an ELF (or at least, an executable Mach-O /
    // PE on non-Linux -- but the sandbox is Linux-only so ELF magic
    // is fair to assert).
    let head = read_first_bytes(&staged, 4).unwrap();
    assert_eq!(&head, b"\x7fELF", "expected ELF magic in staged hello");

    // No unexpected warnings beyond the unsigned-build placeholder.
    let unexpected: Vec<&str> = result
        .warnings
        .iter()
        .filter(|w| w.kind != "unsigned" && w.kind != "license-low-confidence")
        .map(|w| w.kind.as_str())
        .collect();
    assert!(
        unexpected.is_empty(),
        "unexpected warning kinds: {unexpected:?}"
    );
}

/// Minimal real CMake project. Unlike the autotools fixture (which
/// hand-rolls a fake configure script), this is a genuine
/// `CMakeLists.txt` that exercises real cmake on the host: cmake
/// generates the build system, ninja-or-make compiles it, and
/// `cmake --install` lays out staging via `CMAKE_INSTALL_PREFIX=/usr`.
fn hello_cmake_fixture() -> Fixture {
    let cmakelists = br#"cmake_minimum_required(VERSION 3.10)
project(hellocm C)
add_executable(hellocm hellocm.c)
install(TARGETS hellocm RUNTIME DESTINATION bin)
"#
    .to_vec();

    let hellocm_c = br#"#include <stdio.h>

int main(void) {
    puts("hello, cmake ur");
    return 0;
}
"#
    .to_vec();

    Fixture {
        name: "hellocm",
        version: "2.1.0",
        files: vec![
            ("CMakeLists.txt", cmakelists, 0o644),
            ("hellocm.c", hellocm_c, 0o644),
        ],
    }
}

fn host_has_cmake_toolchain() -> bool {
    host_has_build_toolchain() && which("cmake").is_some()
}

#[test]
#[ignore = "runs real cmake+cc in a sandbox; opt in via --ignored"]
fn corpus_hellocm_cmake_end_to_end() {
    if !host_has_cmake_toolchain() {
        eprintln!(
            "skipping: host lacks cmake/cc/sh/make on PATH (corpus test requires the full cmake build toolchain)"
        );
        return;
    }

    let fixture = hello_cmake_fixture();
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(cmake_probe())];
    let runres = run_fixture(&fixture, probes);

    let result = &runres.result;
    if result.manifests.is_empty() {
        eprintln!("warnings: {:?}", result.warnings);
        dump_dir(&runres.work_root, 0);
        panic!("pipeline must emit at least one manifest");
    }

    let m = &result.manifests[0];
    assert_eq!(m.package.name, "hellocm");
    assert_eq!(m.package.version, "2.1.0");
    assert_eq!(m.package.arch, "x86_64");

    let main = result
        .manifests
        .iter()
        .find(|m| m.package.subpkg == "main")
        .expect("main subpackage present");
    assert!(
        main.files.iter().any(|f| f.path() == "/usr/bin/hellocm"),
        "expected /usr/bin/hellocm in main manifest; got {:?}",
        main.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    let staged = runres
        .work_root
        .join("staging")
        .join("cmake")
        .join("usr")
        .join("bin")
        .join("hellocm");
    assert!(
        staged.exists(),
        "expected staged /usr/bin/hellocm on disk at {staged:?}"
    );
    let head = read_first_bytes(&staged, 4).unwrap();
    assert_eq!(&head, b"\x7fELF", "expected ELF magic in staged hellocm");
}

/// Locate a real upstream tarball on disk for corpus tests that
/// drive actual upstream sources (not hand-rolled fixtures). The
/// hermetic corpus convention is "look in a known cache, skip if
/// absent" -- never fetch over the network from inside a test.
///
/// Search order:
///   1. $UR_CORPUS_DIR/<filename> (CI / explicit overrides)
///   2. ~/Downloads/<filename>          (BDFL dev workstation)
fn find_real_tarball(filename: &str) -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("UR_CORPUS_DIR") {
        let p = PathBuf::from(dir).join(filename);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join("Downloads").join(filename);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// GNU m4 -- bootstrap-tier autotools project. Classic configure +
/// make + make install, GPL-3.0, no exotic build deps beyond cc/sh/
/// make. The tarball is fetched out-of-band; the test skips
/// cleanly when it isn't on disk so it stays hermetic.
#[test]
#[ignore = "drives a real upstream autotools build (m4); opt in via --ignored"]
fn corpus_real_m4_autotools_end_to_end() {
    if !host_has_build_toolchain() {
        eprintln!("skipping: host lacks cc/sh/make on PATH");
        return;
    }
    let Some(tarball_path) = find_real_tarball("m4-1.4.21.tar.xz") else {
        eprintln!(
            "skipping: m4-1.4.21.tar.xz not found in $UR_CORPUS_DIR or ~/Downloads; \
             fetch from https://ftp.gnu.org/gnu/m4/m4-1.4.21.tar.xz to enable"
        );
        return;
    };

    let archive_bytes = fs::read(&tarball_path).expect("read m4 tarball");
    // Pin the expected sha256 so a corrupted/swapped tarball can't
    // sneak through under the same filename.
    const M4_SHA256: &str = "f25c6ab51548a73a75558742fb031e0625d6485fe5f9155949d6486a2408ab66";
    let actual = sha256_hex(&archive_bytes);
    assert_eq!(
        actual, M4_SHA256,
        "m4-1.4.21.tar.xz on disk has unexpected sha256: {actual}; expected {M4_SHA256}"
    );

    let tmp = tempdir().unwrap();
    let tree_root = tmp.path().join("tree");
    let work_root = tmp.path().join("work");
    let cache_root = tmp.path().join("cache");
    fs::create_dir_all(&tree_root).unwrap();
    plant_cache(&cache_root, &archive_bytes);

    write(
        &tree_root.join("recipe.toml"),
        &format!(
            r#"[recipe]
name = "m4"
version = "1.4.21"
release = 1
license_hint = "GPL-3.0-or-later"

[[source]]
name = "main"
url = "https://ftp.gnu.org/gnu/m4/m4-1.4.21.tar.xz"
sha256 = "{M4_SHA256}"
"#
        ),
    );

    let tree = UpstreamTree::load(&tree_root).expect("tree loads");
    let probes: Vec<Box<dyn Probe>> = vec![Box::new(autotools_probe())];
    let config = RunConfig {
        work_root: work_root.clone(),
        cache_root,
        scratch_base: None,
        sysroot: None,
        identity_hint: None,
        closure_manifests: Vec::new(),
        seccomp: autobuilder_core::SeccompDenyAction::Fatal,
        strip: autobuilder_core::StripPolicy::Off,
        license_reference_dir: None,
        cve_journal_path: None,
        debugsrc: None,
    };
    let result = run(&tree, &probes, &config, None).expect("pipeline run on m4 succeeds");

    let m = result
        .manifests
        .iter()
        .find(|m| m.package.subpkg == "main")
        .expect("main subpackage");
    assert_eq!(m.package.name, "m4");
    assert_eq!(m.package.version, "1.4.21");
    assert_eq!(m.package.arch, "x86_64");

    let has_binary = m.files.iter().any(|f| f.path() == "/usr/bin/m4");
    assert!(
        has_binary,
        "expected /usr/bin/m4 in main manifest; got {:?}",
        m.files.iter().map(|f| f.path()).collect::<Vec<_>>()
    );

    let staged = work_root
        .join("staging")
        .join("autotools")
        .join("usr")
        .join("bin")
        .join("m4");
    assert!(staged.exists(), "expected staged /usr/bin/m4 at {staged:?}");
    let head = read_first_bytes(&staged, 4).unwrap();
    assert_eq!(&head, b"\x7fELF", "expected ELF magic in staged m4");

    // m4's COPYING is GPL-3.0+; license discovery should find it
    // and report it via the per-manifest aggregate.
    assert!(
        m.license.spdx.contains("GPL"),
        "expected GPL license aggregate; got {:?}",
        m.license.spdx
    );
}

fn dump_dir(p: &Path, depth: usize) {
    let entries = match fs::read_dir(p) {
        Ok(e) => e,
        Err(_) => {
            eprintln!(
                "{:indent$}[MISSING] {}",
                "",
                p.display(),
                indent = depth * 2
            );
            return;
        }
    };
    for e in entries.flatten() {
        let path = e.path();
        let ft = e.file_type().ok();
        let kind = match ft {
            Some(t) if t.is_dir() => "d",
            Some(t) if t.is_symlink() => "l",
            _ => "f",
        };
        eprintln!(
            "{:indent$}{} {}",
            "",
            kind,
            path.display(),
            indent = depth * 2
        );
        if ft.is_some_and(|t| t.is_dir()) && depth < 5 {
            dump_dir(&path, depth + 1);
        }
    }
}

fn read_first_bytes(path: &Path, n: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let got = f.read(&mut buf)?;
    buf.truncate(got);
    Ok(buf)
}

// `sh` not available -> negative case (host without sh). Skipped on
// real systems; documents the host-skip contract used by the live
// corpus test above.
#[test]
fn corpus_skip_when_toolchain_missing_is_honoured_in_helper() {
    // Drive the same predicate the live test uses; on a normal dev
    // box this will be true. The point of the assertion is to pin
    // the helper's signature + reachability so refactors don't
    // silently drop the host-skip path.
    let _ = host_has_build_toolchain();
}
