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
