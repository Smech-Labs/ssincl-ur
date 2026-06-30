//! Pure path computations for the build-id debug tree. No filesystem access.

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
    if build_id.len() < 3 || !build_id.bytes().all(|b| b.is_ascii_hexdigit()) {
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

/// Map a DWARF-recorded source path to its shipped install path under
/// `dest_dir`, mirroring the rewrite debugedit applies to the DWARF.
///
/// `("/usr/src/debug/bc-1.08.2", "/build", "/build/bc/main.c")`
/// -> `Some("/usr/src/debug/bc-1.08.2/bc/main.c")`.
///
/// `None` when `source_abs` is not a path-boundary child of `base_dir` (a raw
/// string prefix like `/buildx` under `/build` is rejected) or when the
/// remainder is empty or contains an empty or `..` component -- the result is
/// guaranteed to stay under `dest_dir`.
pub fn debugsrc_dest_path(dest_dir: &str, base_dir: &str, source_abs: &str) -> Option<String> {
    let base = base_dir.strip_suffix('/').unwrap_or(base_dir);
    let rel = source_abs.strip_prefix(base)?.strip_prefix('/')?;
    if rel.is_empty() || rel.split('/').any(|c| c.is_empty() || c == "..") {
        return None;
    }
    Some(format!("{dest_dir}/{rel}"))
}
