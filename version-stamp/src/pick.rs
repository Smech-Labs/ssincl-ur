/// Choose the version string from the three sources, in order.
///
/// 1. `substituted`: the contents of `src/version.txt`, which `git archive`
///    rewrites via `export-subst`. A release tarball therefore carries its
///    version as source content -- no `.git` needed at build time, and
///    byte-identical across rebuilds, which the reproducibility gate wants.
///    In a checkout the file still holds the literal `$Format:...$`
///    placeholder, which means "not substituted, ask git".
/// 2. `described`: `git describe` in a working checkout, so a dev build says
///    which commit it is.
/// 3. `cargo`: the Cargo version, if this is neither.
///
/// Shared by `build.rs` (via `include!`) and the test suite.
pub fn pick(substituted: Option<&str>, described: Option<&str>, cargo: Option<&str>) -> String {
    let usable = |s: &Option<&str>| -> Option<String> {
        let t = s.as_ref()?.trim().lines().next()?.trim();
        if t.is_empty() { None } else { Some(t.to_string()) }
    };
    if let Some(v) = usable(&substituted).filter(|v| !v.starts_with("$Format")) {
        return v;
    }
    if let Some(v) = usable(&described) {
        return v;
    }
    usable(&cargo).unwrap_or_else(|| "unknown".to_string())
}
