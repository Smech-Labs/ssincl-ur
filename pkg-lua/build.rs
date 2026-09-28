use std::path::Path;

fn main() {
    let lua_src = Path::new("vendor/lua-5.4.7/src");

    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=vendor/lua-5.4.7/src");

    let core_and_aux = [
        "lapi.c", "lcode.c", "lctype.c", "ldebug.c", "ldo.c", "ldump.c",
        "lfunc.c", "lgc.c", "llex.c", "lmem.c", "lobject.c", "lopcodes.c",
        "lparser.c", "lstate.c", "lstring.c", "ltable.c", "ltm.c",
        "lundump.c", "lvm.c", "lzio.c",
        "lauxlib.c",
    ];

    // Safe-by-default stdlib pieces: pure-CPU primitives with no syscall
    // surface. `lbaselib` provides print/type/pairs/etc; `lcorolib`
    // coroutines; `lmathlib`/`lstrlib`/`ltablib`/`lutf8lib` pure math
    // and data transforms.
    let safe_stdlibs = [
        "lbaselib.c", "lcorolib.c", "lmathlib.c",
        "lstrlib.c", "ltablib.c", "lutf8lib.c",
    ];

    // Deliberately NOT compiled. Their `luaopen_*` entry points would
    // otherwise be linkable, even though the sandbox bootstrap never
    // calls them: omitting the translation units makes a stray future
    // `luaopen_io` call a link error rather than a runtime escape.
    //   ldblib.c  -- script-side `debug.*` surface; host uses lua_sethook directly
    //   liolib.c  -- filesystem I/O
    //   loadlib.c -- `package` / `require` / dlopen
    //   loslib.c  -- process/time/env access
    //   linit.c   -- bundles luaL_openlibs that opens every stdlib at once
    //   lua.c, luac.c -- interpreter and offline compiler entry points

    let mut build = cc::Build::new();
    build.include(lua_src);
    for f in core_and_aux.iter().chain(safe_stdlibs.iter()) {
        build.file(lua_src.join(f));
    }
    // lstate.c seeds string hashes from time(NULL) and ASLR, so pairs()
    // order differed between identical runs. Hash flooding is moot
    // under the sandbox caps; reproducible builds are not.
    build.define("luai_makeseed(L)", "0u");
    build
        .warnings(false)
        .flag_if_supported("-Wno-implicit-fallthrough")
        .flag_if_supported("-Wno-string-plus-int")
        .compile("lua");
}
