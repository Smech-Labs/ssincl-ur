fn main() {
    println!("cargo::rerun-if-changed=src/afl_trace_pc.c");
    // The hook carries no_sanitize_coverage: CFLAGS instruments this file
    // too, and an instrumented hook recurses.
    cc::Build::new()
        .file("src/afl_trace_pc.c")
        .link_lib_modifier("+whole-archive")
        .compile("afl_trace_pc");
}
