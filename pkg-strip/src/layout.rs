//! Pure path computations for the build-id debug tree. No filesystem access.

/// Install-path prefixes whose ELF files must never be handed to `eu-strip`.
///
/// Both hold ELF that is not a host binary we own the debug story for, and in
/// both cases stripping silently destroys something a consumer needs rather
/// than failing loudly:
///
/// - `/usr/lib/rustlib/`: a proc-macro or dylib crate's `.so` carries its
///   crate metadata in a non-alloc `.rustc` section that a consumer's rustc
///   reads via `--extern`. eu-strip removes it and rustc then rejects the
///   crate with "no `.rustc` section" (E0786). (`.rlib` are `ar` archives, so
///   the scan never sees them.) See `docs/design/rust-packaging.md`.
/// - `/usr/lib/firmware/`: device firmware images are frequently ELF built for
///   the device's own CPU (xtensa, ARC, ARM), not ours. `scan` recognizes ELF
///   by magic alone and exempts only `ET_REL`, so an `ET_EXEC`/`ET_DYN` blob
///   would otherwise be stripped -- discarding sections the device loader
///   needs and yielding firmware that fails to load at runtime, with nothing
///   wrong at build time.
const STRIP_EXEMPT_PREFIXES: [&str; 2] = ["/usr/lib/rustlib/", "/usr/lib/firmware/"];

/// Whether an install path is exempt from stripping.
///
/// Prefix match against [`STRIP_EXEMPT_PREFIXES`], whose doc comment records
/// why each tree is listed. The path is the leading-slash install path
/// [`crate::ElfScan`] carries, not a host path.
pub fn is_strip_exempt(install_path: &str) -> bool {
    STRIP_EXEMPT_PREFIXES.iter().any(|p| install_path.starts_with(p))
}

/// The `.debug` file path mirroring an install path under `/usr/lib/debug`.
///
/// `/usr/lib64/libfoo.so.1` -> `/usr/lib/debug/usr/lib64/libfoo.so.1.debug`.
pub fn debug_file_path(install_path: &str) -> String {
    format!("/usr/lib/debug{install_path}.debug")
}

/// The `.build-id` symlink path for a build-id, or `None` when the id is too
/// short to split or is not lowercase hex.
///
/// `abcdef...` -> `/usr/lib/debug/.build-id/ab/cdef....debug`.
pub fn build_id_link_path(build_id: &str) -> Option<String> {
    if build_id.len() < 3 || !build_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let (prefix, rest) = build_id.split_at(2);
    Some(format!("/usr/lib/debug/.build-id/{prefix}/{rest}.debug"))
}

/// The relative symlink target from a `.build-id` link to its `.debug` file.
///
/// The link lives at `/usr/lib/debug/.build-id/<ab>/<rest>.debug`, two
/// directories below `/usr/lib/debug`, so the target climbs `../..` and
/// descends the mirrored install path.
/// `/usr/bin/foo` -> `../../usr/bin/foo.debug`.
pub fn build_id_link_target(install_path: &str) -> String {
    format!("../..{install_path}.debug")
}

/// The eu-strip invocation that separates debug data into `debug_out` and
/// strips `input` in place, leaving a `.gnu_debuglink`. Flags are provisional
/// until the strip phase is wired into pkg-build's sandbox.
pub fn eu_strip_argv(input: &str, debug_out: &str) -> Vec<String> {
    vec![
        "eu-strip".into(),
        "--remove-comment".into(),
        "-f".into(),
        debug_out.into(),
        input.into(),
    ]
}

/// The staging directory the `debugsrc` subpackage ships sources under.
///
/// `("bc", "1.08.2")` -> `/usr/src/debug/bc-1.08.2`.
pub fn debugsrc_dir(name: &str, version: &str) -> String {
    format!("/usr/src/debug/{name}-{version}")
}

/// The debugedit invocation that rewrites `DW_AT_comp_dir`/`DW_AT_name` in
/// `debug_file` from `base_dir` to `dest_dir` and writes the list of
/// DWARF-referenced source files (NUL-separated, absolute under `base_dir`)
/// to `list_out`. `-i` is deliberately omitted so debugedit leaves the
/// build-id note untouched -- the `.debug` build-id must stay equal to the
/// stripped binary's. Flags are provisional until the phase is wired into
/// pkg-build's sandbox.
pub fn debugedit_argv(debug_file: &str, base_dir: &str, dest_dir: &str, list_out: &str) -> Vec<String> {
    vec![
        "debugedit".into(),
        "-b".into(),
        base_dir.into(),
        "-d".into(),
        dest_dir.into(),
        "-l".into(),
        list_out.into(),
        debug_file.into(),
    ]
}

/// Map a debugedit-listed source path to its shipped install path under
/// `dest_dir`. debugedit's `-l` output has already stripped the `-b` base,
/// so `rel` is relative to the build-tree root.
///
/// `("/usr/src/debug/bc-1.08.2", "bc/main.c")`
/// -> `Some("/usr/src/debug/bc-1.08.2/bc/main.c")`.
///
/// `None` when `rel` is empty, absolute, or contains an empty or `..`
/// component -- the result is guaranteed to stay under `dest_dir`. The single
/// component check subsumes all three: an empty string splits to one empty
/// component, an absolute path to a leading empty component.
pub fn debugsrc_dest_path(dest_dir: &str, rel: &str) -> Option<String> {
    if rel.split('/').any(|c| c.is_empty() || c == "..") {
        return None;
    }
    Some(format!("{dest_dir}/{rel}"))
}
