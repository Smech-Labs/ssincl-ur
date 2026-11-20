//! Real-ELF integration tests for the strip pass: scan -> debugedit ->
//! eu-strip -> verify, driven through `run_with_strip_cb`. Skip when userns,
//! gcc, eu-strip or debugedit is absent.

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use pkg_build::{
    BuildOutput, BuildPlan, Command, DebugsrcRequest, Error, NetMode, Phase, SeccompDenyAction,
    StripPolicy, run_with_strip_cb,
};
use pkg_format::FileEntry;

mod common;

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn prerequisites(bins: &[&str]) -> bool {
    if !userns_available() {
        eprintln!("skipping: unprivileged userns not available on this host");
        return false;
    }
    for b in bins {
        if !Path::new(b).exists() {
            eprintln!("skipping: {b} not present");
            return false;
        }
    }
    true
}

fn debugsrc(required: bool) -> Option<DebugsrcRequest> {
    Some(DebugsrcRequest {
        name: "hello".into(),
        version: "1".into(),
        required,
    })
}

fn compile_hello(src_dir: &Path) {
    std::fs::create_dir_all(src_dir.join("usr/bin")).unwrap();
    std::fs::write(src_dir.join("hello.c"), "int main(void) { return 0; }\n").unwrap();
    let st = StdCommand::new("/usr/bin/gcc")
        .current_dir(src_dir)
        .args(["-g", "-O0", "-Wl,--build-id", "-o", "usr/bin/hello", "hello.c"])
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed");
}

fn install_plan(source_tree: PathBuf, from: &str, to: &str) -> BuildPlan {
    BuildPlan {
        source_tree,
        phases: vec![Phase::Install(
            Command::new("/usr/bin/cp").arg("-r").arg(from).arg(to),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    }
}

fn run_strip(
    plan: BuildPlan,
    staging: &Path,
    strip: StripPolicy,
    req: Option<DebugsrcRequest>,
) -> Result<BuildOutput, Error> {
    run_with_strip_cb(
        plan,
        staging,
        None,
        None,
        strip,
        SeccompDenyAction::Fatal,
        req,
        None,
        None,
        None,
        None,
    )
}

fn regular<'a>(out: &'a BuildOutput, path: &str) -> Option<&'a pkg_format::RegularFile> {
    out.files.iter().find_map(|e| match e {
        FileEntry::Regular(r) if r.path == path => Some(r),
        _ => None,
    })
}

fn log_has_warning(out: &BuildOutput) -> bool {
    String::from_utf8_lossy(&out.log).contains("WARNING:")
}

#[test]
fn strip_with_debugsrc_ships_a_debug_file_whose_debuglink_crc_matches() {
    if !prerequisites(&["/usr/bin/gcc", "/usr/bin/eu-strip", "/usr/bin/debugedit"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    compile_hello(&src);
    let unstripped = std::fs::metadata(src.join("usr/bin/hello")).unwrap().len();

    let plan = install_plan(src.clone(), src.join("usr").to_str().unwrap(), staging.to_str().unwrap());
    let out = run_strip(plan, &staging, StripPolicy::SeparateRequired, debugsrc(true))
        .expect("strip pass should succeed");

    assert!(!log_has_warning(&out), "{}", String::from_utf8_lossy(&out.log));
    let bin = regular(&out, "/usr/bin/hello").expect("staged binary");
    assert!(bin.size < unstripped, "binary not stripped: {} >= {unstripped}", bin.size);
    let build_id = bin.build_id.clone().expect("build-id stamped");
    assert!(regular(&out, "/usr/lib/debug/usr/bin/hello.debug").is_some());
    assert!(
        out.files.iter().any(|e| e.path().starts_with("/usr/src/debug/hello-1/")
            && e.path().ends_with("/hello.c")),
        "debugsrc did not ship hello.c: {:?}",
        out.files.iter().map(|e| e.path()).collect::<Vec<_>>()
    );

    // The regression this guards: debugedit after the split rewrote the .debug and broke the CRC.
    let stripped = vec![pkg_strip::StrippedBinary {
        install_path: "/usr/bin/hello".into(),
        build_id: Some(build_id),
        debug_file: "/usr/lib/debug/usr/bin/hello.debug".into(),
    }];
    let problems = pkg_strip::verify_debug_links(&staging, &stripped).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
}

fn missing_tool_run(
    tools: &[&str],
    strip: StripPolicy,
    req: Option<DebugsrcRequest>,
) -> Option<Result<BuildOutput, Error>> {
    let mut need = vec!["/usr/bin/gcc", "/usr/bin/ldd", "/usr/bin/cp"];
    need.extend_from_slice(tools);
    if !prerequisites(&need) {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    let mut bins = vec!["/usr/bin/cp"];
    bins.extend_from_slice(tools);
    if !common::bare_sysroot(&sysroot, &bins) {
        eprintln!("skipping: could not assemble a minimal sysroot");
        return None;
    }
    let work = dir.path().join("work");
    let staging = work.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    compile_hello(&work.join("src"));
    let mut plan = install_plan(PathBuf::from("/build/src"), "/build/src/usr", "/build/staging");
    plan.sysroot = Some(sysroot);
    plan.work_dir = Some(work);
    let r = run_strip(plan, &staging, strip, req);
    Some(r)
}

#[test]
fn missing_eu_strip_under_separate_warns_and_ships_unstripped() {
    let Some(r) = missing_tool_run(&[], StripPolicy::Separate, None) else { return };
    let out = r.expect("Separate tolerates a missing eu-strip");
    let log = String::from_utf8_lossy(&out.log);
    assert!(log.contains("WARNING:") && log.contains("eu-strip is unavailable"), "{log}");
    assert!(regular(&out, "/usr/bin/hello").is_some());
    assert!(regular(&out, "/usr/lib/debug/usr/bin/hello.debug").is_none());
}

#[test]
fn missing_eu_strip_under_separate_required_is_strip_tool_unavailable() {
    let Some(r) = missing_tool_run(&[], StripPolicy::SeparateRequired, None) else { return };
    match r {
        Err(Error::StripToolUnavailable { count }) => assert_eq!(count, 1),
        other => panic!("expected StripToolUnavailable, got {:?}", other.map(|o| o.files)),
    }
}

#[test]
fn missing_debugedit_with_required_debugsrc_is_debugsrc_tool_unavailable() {
    let Some(r) =
        missing_tool_run(&["/usr/bin/eu-strip"], StripPolicy::SeparateRequired, debugsrc(true))
    else {
        return;
    };
    match r {
        Err(Error::DebugsrcToolUnavailable { count }) => assert_eq!(count, 1),
        other => panic!("expected DebugsrcToolUnavailable, got {:?}", other.map(|o| o.files)),
    }
}

#[test]
fn missing_debugedit_with_optional_debugsrc_warns_and_still_strips() {
    let Some(r) =
        missing_tool_run(&["/usr/bin/eu-strip"], StripPolicy::SeparateRequired, debugsrc(false))
    else {
        return;
    };
    let out = r.expect("optional debugsrc tolerates a missing debugedit");
    let log = String::from_utf8_lossy(&out.log);
    assert!(log.contains("WARNING:") && log.contains("debugedit is unavailable"), "{log}");
    assert!(regular(&out, "/usr/lib/debug/usr/bin/hello.debug").is_some());
    assert!(!out.files.iter().any(|e| e.path().starts_with("/usr/src/debug")));
}

// A `[build] subdir` recipe builds in /build/<subdir>; the sources debugsrc
// copies live in <work_dir>/<subdir> on the host, not in <work_dir> (icu).
#[test]
fn debugsrc_under_a_build_subdir_reads_the_host_subdir() {
    let tools = ["/usr/bin/eu-strip", "/usr/bin/debugedit"];
    let mut need = vec!["/usr/bin/gcc", "/usr/bin/ldd", "/usr/bin/cp"];
    need.extend_from_slice(&tools);
    if !prerequisites(&need) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    if !common::bare_sysroot(&sysroot, &["/usr/bin/cp", tools[0], tools[1]]) {
        eprintln!("skipping: could not assemble a minimal sysroot");
        return;
    }
    let work = dir.path().join("work");
    let staging = work.join("staging");
    let src = work.join("src");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(src.join("usr/bin")).unwrap();
    std::fs::write(src.join("hello.c"), "int main(void) { return 0; }\n").unwrap();
    let st = StdCommand::new("/usr/bin/gcc")
        .current_dir(&src)
        .arg(format!("-fdebug-prefix-map={}=/build/src", src.display()))
        .args(["-g", "-O0", "-Wl,--build-id", "-o", "usr/bin/hello", "hello.c"])
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed");

    let mut plan = install_plan(PathBuf::from("/build/src"), "/build/src/usr", "/build/staging");
    plan.sysroot = Some(sysroot);
    plan.work_dir = Some(work);
    let out = run_strip(plan, &staging, StripPolicy::SeparateRequired, debugsrc(true)).expect("strip pass");
    assert!(
        out.files.iter().any(|e| e.path() == "/usr/src/debug/hello-1/hello.c"),
        "debugsrc did not ship hello.c from the subdir: {}",
        String::from_utf8_lossy(&out.log)
    );
}

#[test]
fn strip_exempt_path_ships_byte_identical_with_no_debug() {
    if !prerequisites(&["/usr/bin/gcc", "/usr/bin/eu-strip", "/usr/bin/debugedit"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    compile_hello(&src);
    std::fs::copy(src.join("usr/bin/hello"), src.join("usr/bin/keep")).unwrap();
    let original = std::fs::read(src.join("usr/bin/keep")).unwrap();

    let plan = install_plan(src.clone(), src.join("usr").to_str().unwrap(), staging.to_str().unwrap());
    let exempt = |p: &str| p == "/usr/bin/keep";
    let out = run_with_strip_cb(
        plan,
        &staging,
        None,
        None,
        StripPolicy::SeparateRequired,
        SeccompDenyAction::Fatal,
        debugsrc(true),
        None,
        None,
        None,
        Some(&exempt),
    )
    .expect("strip pass should succeed");

    let keep = regular(&out, "/usr/bin/keep").expect("staged exempt binary");
    assert_eq!(std::fs::read(staging.join("usr/bin/keep")).unwrap(), original);
    assert_eq!(keep.build_id, None, "exempt files get no build-id, like rustlib/firmware");
    assert!(regular(&out, "/usr/lib/debug/usr/bin/keep.debug").is_none());
    // The sibling still goes through the full pass.
    assert!(regular(&out, "/usr/bin/hello").unwrap().build_id.is_some());
    assert!(regular(&out, "/usr/lib/debug/usr/bin/hello.debug").is_some());
}

fn compile_archive(src_dir: &Path, name: &str, flags: &[&str]) {
    let lib = src_dir.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let c = src_dir.join(format!("{name}.c"));
    std::fs::write(&c, "int triple(int x) { return x * 3; }\n").unwrap();
    let o = src_dir.join(format!("{name}.o"));
    let st = StdCommand::new("/usr/bin/gcc")
        .args(["-O2", "-g", "-c"])
        .args(flags)
        .arg(&c)
        .arg("-o")
        .arg(&o)
        .status()
        .unwrap();
    assert!(st.success(), "gcc failed");
    let st = StdCommand::new("/usr/bin/ar")
        .arg("crD")
        .arg(lib.join(format!("lib{name}.a")))
        .arg(&o)
        .status()
        .unwrap();
    assert!(st.success(), "ar failed");
}

fn has_lto_section(path: &Path) -> bool {
    let out = StdCommand::new("/usr/bin/readelf").args(["-S", "-W"]).arg(path).output().unwrap();
    String::from_utf8_lossy(&out.stdout).contains(".gnu.lto_")
}

#[test]
fn a_fat_lto_archive_ships_without_bytecode_and_a_plain_one_is_untouched() {
    if !prerequisites(&["/usr/bin/gcc", "/usr/bin/ar", "/usr/bin/objcopy", "/usr/bin/readelf", "/usr/bin/eu-strip"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    compile_archive(&src, "fat", &["-flto", "-ffat-lto-objects"]);
    compile_archive(&src, "plain", &[]);
    assert!(has_lto_section(&src.join("usr/lib/libfat.a")));
    let plain_before = std::fs::read(src.join("usr/lib/libplain.a")).unwrap();

    let plan = install_plan(src.clone(), src.join("usr").to_str().unwrap(), staging.to_str().unwrap());
    let out = run_strip(plan, &staging, StripPolicy::SeparateRequired, None)
        .expect("strip pass should succeed");
    let fat = staging.join("usr/lib/libfat.a");
    assert!(!has_lto_section(&fat), "LTO bytecode shipped");
    assert_eq!(std::fs::read(staging.join("usr/lib/libplain.a")).unwrap(), plain_before);
    assert_eq!(
        regular(&out, "/usr/lib/libfat.a").map(|r| r.size),
        Some(std::fs::metadata(&fat).unwrap().len()),
        "the manifest must describe the stripped archive"
    );

    let main = dir.path().join("main.c");
    std::fs::write(&main, "int triple(int);\nint main(void) { return triple(14) != 42; }\n").unwrap();
    let exe = dir.path().join("main");
    let st = StdCommand::new("/usr/bin/gcc").arg(&main).arg(&fat).arg("-o").arg(&exe).status().unwrap();
    assert!(st.success(), "link against the stripped archive failed");
    assert!(StdCommand::new(&exe).status().unwrap().success());
}

#[test]
fn a_fat_lto_archive_without_objcopy_is_lto_strip_tool_unavailable() {
    let need = ["/usr/bin/gcc", "/usr/bin/ar", "/usr/bin/ldd", "/usr/bin/cp", "/usr/bin/eu-strip"];
    if !prerequisites(&need) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    if !common::bare_sysroot(&sysroot, &["/usr/bin/cp", "/usr/bin/eu-strip"]) {
        eprintln!("skipping: could not assemble a minimal sysroot");
        return;
    }
    let work = dir.path().join("work");
    let staging = work.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    compile_archive(&work.join("src"), "fat", &["-flto", "-ffat-lto-objects"]);
    let mut plan = install_plan(PathBuf::from("/build/src"), "/build/src/usr", "/build/staging");
    plan.sysroot = Some(sysroot);
    plan.work_dir = Some(work);
    match run_strip(plan, &staging, StripPolicy::SeparateRequired, None) {
        Err(Error::LtoStripToolUnavailable { count }) => assert_eq!(count, 1),
        other => panic!("expected LtoStripToolUnavailable, got {:?}", other.map(|o| o.files)),
    }
}
