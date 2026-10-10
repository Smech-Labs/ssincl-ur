//! Real-kernel integration tests for `pkg_build::run`. Each test
//! actually drives `pkg-sandbox` (clone, unshare, landlock, seccomp,
//! exec). Tests skip cleanly when unprivileged userns is not available
//! on the host (CI pipeline rather than developer laptop), matching the
//! pkg-sandbox launcher and triggers-runner test conventions.

use std::path::PathBuf;
use std::process::Command as StdCommand;

use pkg_build::{BuildPlan, CheckPlan, Command, NetMode, Phase, SeccompDenyAction, run, run_check};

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

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

fn fresh_tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let source_tree = dir.path().join("src");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&source_tree).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    (dir, source_tree, staging)
}

#[test]
fn build_phase_running_true_succeeds() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = run(plan, &staging).expect("run should succeed");
    assert_eq!(out.staging, staging);
    assert!(
        out.files.is_empty(),
        "/usr/bin/true does not populate staging, expected no files"
    );
    assert_eq!(out.env_hash.0.len(), 32);
    assert_ne!(out.env_hash.0, [0u8; 32]);
    assert!(
        out.log.windows(b"=== phase: build ===\n".len())
            .any(|w| w == b"=== phase: build ===\n"),
        "log should contain the phase banner"
    );
}

#[test]
fn build_phase_runs_as_the_fixed_build_uid_whoever_calls() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Build(Command::new("/usr/bin/sh").arg("-c").arg(format!(
            "test \"$(id -u)\" = {} && test \"$(id -g)\" = {}",
            pkg_build::BUILD_UID,
            pkg_build::BUILD_GID
        )))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    run(plan, &staging).expect("build phase sees BUILD_UID:BUILD_GID");
}

#[test]
fn every_command_phase_sees_the_canonical_kernel_in_uname() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let check = format!(
        "test \"$(uname -r)\" = '{}' && test \"$(uname -v)\" = '{}'",
        pkg_build::CANONICAL_KERNEL_RELEASE,
        pkg_build::CANONICAL_KERNEL_VERSION
    );
    let cmd = || Command::new("/usr/bin/sh").arg("-c").arg(&check);
    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Configure(cmd()),
            Phase::Build(cmd()),
            Phase::Install(cmd()),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    run(plan, &staging).expect("configure, build and install see the canonical kernel");
}

#[test]
fn install_phase_sees_destdir_pointing_at_staging() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let staging_str = staging.to_string_lossy().to_string();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(
            Command::new("/usr/bin/sh")
                .arg("-c")
                .arg(format!("test \"$DESTDIR\" = \"{staging_str}\"")),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    run(plan, &staging).expect("install phase should see DESTDIR equal to staging");
}

#[test]
fn nonzero_exit_surfaces_phase_failed_for_every_command_phase() {
    skip_unless_userns!();
    for (ctor, expected_name) in [
        (Phase::Configure as fn(Command) -> Phase, "configure"),
        (Phase::Build, "build"),
        (Phase::Check, "check"),
        (Phase::Install, "install"),
    ] {
        let (_keep, source_tree, staging) = fresh_tree();
        let plan = BuildPlan {
            source_tree,
            phases: vec![ctor(Command::new("/usr/bin/false"))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, &staging) {
            Err(pkg_build::Error::PhaseFailed { phase, .. }) => {
                assert_eq!(phase, expected_name, "wrong phase name in PhaseFailed");
            }
            other => panic!("expected PhaseFailed({expected_name}), got {other:?}"),
        }
    }
}

#[test]
fn missing_program_surfaces_sandbox_launch_error() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Configure(Command::new(
            "/usr/bin/does-not-exist-here",
        ))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    // A non-existent program either surfaces as PhaseFailed (with the
    // exec failure in the log) or SandboxLaunch (if pkg-sandbox catches
    // it pre-clone). Both are acceptable; we only require that the
    // failure is named and the launch doesn't silently succeed.
    match run(plan, &staging) {
        Ok(_) => panic!("missing program must not silently succeed"),
        Err(pkg_build::Error::PhaseFailed { .. })
        | Err(pkg_build::Error::SandboxLaunch(_)) => {}
        other => panic!("expected PhaseFailed or SandboxLaunch, got {other:?}"),
    }
}

#[test]
fn install_phase_populates_staging_and_walk_captures_it() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(
            Command::new("/usr/bin/sh").arg("-c").arg(
                "mkdir -p $DESTDIR/usr/bin && \
                 printf 'hello\\n' > $DESTDIR/usr/bin/greet && \
                 chmod 0755 $DESTDIR/usr/bin/greet && \
                 ln -s greet $DESTDIR/usr/bin/hi",
            ),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = run(plan, &staging).expect("install should succeed");
    let paths: Vec<&str> = out.files.iter().map(|e| e.path()).collect();
    assert_eq!(paths, vec!["/usr", "/usr/bin", "/usr/bin/greet", "/usr/bin/hi"]);

    let greet = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Regular(r) if r.path == "/usr/bin/greet" => Some(r),
            _ => None,
        })
        .expect("regular file /usr/bin/greet");
    assert_eq!(greet.size, 6);
    assert_eq!(greet.mode, 0o755);
    assert_eq!(
        greet.sha256,
        "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
    );

    let hi = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Symlink(s) if s.path == "/usr/bin/hi" => Some(s),
            _ => None,
        })
        .expect("symlink /usr/bin/hi");
    assert_eq!(hi.target, "greet");
}

#[test]
fn lua_phase_runs_in_process_without_userns() {
    // No skip_unless_userns!: Lua runs in-process, not under pkg-sandbox.
    // pkg-lua opens the safe stdlib (base / coroutine / math / string /
    // table / utf8); pcall / xpcall / print / load / loadfile / dofile
    // are nil-stamped.
    let staging = tempfile::tempdir().unwrap();
    let source_tree = tempfile::tempdir().unwrap();
    let plan = BuildPlan {
        source_tree: source_tree.path().to_path_buf(),
        phases: vec![Phase::Lua(pkg_build::LuaScript {
            name: "compute".into(),
            source: "local s = 0\n\
                     for i = 1, 100 do s = s + i end\n\
                     assert(s == 5050, string.format('sum %d != 5050', s))\n"
                .into(),
        })],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = run(plan, staging.path()).expect("lua phase should succeed");
    assert!(out.files.is_empty());
    assert!(
        out.log
            .windows(b"=== phase: lua (compute) ===\n".len())
            .any(|w| w == b"=== phase: lua (compute) ===\n")
    );
}

#[test]
fn lua_phase_instruction_cap_terminates_infinite_loop() {
    let staging = tempfile::tempdir().unwrap();
    let source_tree = tempfile::tempdir().unwrap();
    let plan = BuildPlan {
        source_tree: source_tree.path().to_path_buf(),
        phases: vec![Phase::Lua(pkg_build::LuaScript {
            name: "looper".into(),
            source: "while true do end\n".into(),
        })],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    match run(plan, staging.path()) {
        Err(pkg_build::Error::LuaFailed {
            script,
            source: pkg_lua::Error::InstructionLimit,
        }) => assert_eq!(script, "looper"),
        other => panic!("expected LuaFailed(InstructionLimit), got {other:?}"),
    }
}

#[test]
fn lua_phase_runtime_error_surfaces() {
    let staging = tempfile::tempdir().unwrap();
    let source_tree = tempfile::tempdir().unwrap();
    let plan = BuildPlan {
        source_tree: source_tree.path().to_path_buf(),
        phases: vec![Phase::Lua(pkg_build::LuaScript {
            name: "boom".into(),
            source: "error('explicit failure')\n".into(),
        })],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    match run(plan, staging.path()) {
        Err(e @ pkg_build::Error::LuaFailed {
            source: pkg_lua::Error::Runtime(_),
            ..
        }) => {
            let shown = e.to_string();
            assert!(shown.starts_with("Phase::Lua \"boom\" failed: lua runtime error: "), "{shown}");
            assert!(shown.contains("explicit failure"), "{shown}");
        }
        other => panic!("expected LuaFailed(Runtime) for 'boom', got {other:?}"),
    }
}

#[test]
fn lua_phase_cannot_call_pcall_or_loadfile() {
    // pkg-lua's open_safe_stdlib nil-stamps these so a malicious script
    // cannot swallow the instruction-cap error via pcall, and cannot
    // reach the filesystem via loadfile / dofile / load. Calling a
    // nil value surfaces as a runtime error.
    for nilled in ["pcall", "xpcall", "load", "loadfile", "dofile", "print"] {
        let staging = tempfile::tempdir().unwrap();
        let source_tree = tempfile::tempdir().unwrap();
        let plan = BuildPlan {
            source_tree: source_tree.path().to_path_buf(),
            phases: vec![Phase::Lua(pkg_build::LuaScript {
                name: format!("call-{nilled}"),
                source: format!("{nilled}()\n"),
            })],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        match run(plan, staging.path()) {
            Err(pkg_build::Error::LuaFailed {
                source: pkg_lua::Error::Runtime(_),
                ..
            }) => {}
            other => panic!("expected LuaFailed(Runtime) for {nilled}, got {other:?}"),
        }
    }
}

#[test]
fn lua_phase_interleaves_with_install_phase() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Lua(pkg_build::LuaScript {
                name: "pre".into(),
                source: "assert(1 + 1 == 2)\n".into(),
            }),
            Phase::Install(Command::new("/usr/bin/sh").arg("-c").arg(
                "umask 022 && \
                 mkdir -p $DESTDIR/usr/bin && \
                 printf 'after lua\\n' > $DESTDIR/usr/bin/probe",
            )),
            Phase::Lua(pkg_build::LuaScript {
                name: "post".into(),
                source: "local t = {}\n\
                         for i = 1, 10 do t[i] = i end\n\
                         assert(#t == 10)\n"
                    .into(),
            }),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = run(plan, &staging).unwrap();
    let probe = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Regular(r) if r.path == "/usr/bin/probe" => Some(r),
            _ => None,
        })
        .expect("install phase between two lua phases must produce /usr/bin/probe");
    assert_eq!(probe.size, 10);
}

#[test]
fn pinned_files_hash_for_deterministic_install() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(Command::new("/usr/bin/sh").arg("-c").arg(
            "umask 022 && \
             mkdir -p $DESTDIR/usr/bin && \
             printf 'fixed content\\n' > $DESTDIR/usr/bin/tool && \
             chmod 0755 $DESTDIR/usr/bin/tool",
        ))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = run(plan, &staging).unwrap();
    let hex: String = out.files_hash().iter().map(|b| format!("{b:02x}")).collect();
    // Cross-host reproducibility canary: any drift in encoding, walk
    // semantics, mode masking, or content hashing will surface here.
    assert_eq!(
        hex,
        "9eaf6243b06a4d05646ef2b3aa7a90199876c31bb180fbc03d1441ab330e09a8"
    );
}

#[test]
fn reproducibility_gate_n_3_with_explicit_umask() {
    skip_unless_userns!();

    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().unwrap();
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        let plan = BuildPlan {
            source_tree,
            phases: vec![Phase::Install(Command::new("/usr/bin/sh").arg("-c").arg(
                "umask 022 && \
                 mkdir -p $DESTDIR/usr/bin && \
                 mkdir -p $DESTDIR/usr/share/doc && \
                 printf 'fixed content\\n' > $DESTDIR/usr/bin/tool && \
                 chmod 0755 $DESTDIR/usr/bin/tool && \
                 printf 'README\\n' > $DESTDIR/usr/share/doc/README && \
                 chmod 0644 $DESTDIR/usr/share/doc/README && \
                 ln -s tool $DESTDIR/usr/bin/tool-link",
            ))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, &staging).unwrap();
        std::mem::forget(dir);
        out
    }

    let a = run_once();
    let b = run_once();
    let c = run_once();

    assert_eq!(a.files, b.files, "files differ between run 1 and run 2");
    assert_eq!(b.files, c.files, "files differ between run 2 and run 3");
    assert_eq!(a.env_hash, b.env_hash);
    assert_eq!(b.env_hash, c.env_hash);

    let paths: Vec<&str> = a.files.iter().map(|e| e.path()).collect();
    assert_eq!(
        paths,
        vec![
            "/usr",
            "/usr/bin",
            "/usr/bin/tool",
            "/usr/bin/tool-link",
            "/usr/share",
            "/usr/share/doc",
            "/usr/share/doc/README",
        ]
    );
}

#[test]
fn back_to_back_install_runs_byte_compare_files_and_env_hash() {
    skip_unless_userns!();
    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().unwrap();
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        let plan = BuildPlan {
            source_tree,
            phases: vec![Phase::Install(
                Command::new("/usr/bin/sh").arg("-c").arg(
                    "mkdir -p $DESTDIR/usr/share && \
                     printf 'fixed bytes\\n' > $DESTDIR/usr/share/data",
                ),
            )],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, &staging).unwrap();
        std::mem::forget(dir);
        out
    }
    let a = run_once();
    let b = run_once();
    assert_eq!(a.env_hash, b.env_hash);
    assert_eq!(a.files, b.files, "files vector must be byte-identical");
}

#[test]
fn real_toolchain_make_cc_install_pipeline() {
    skip_unless_userns!();
    if !std::path::Path::new("/usr/bin/make").exists()
        || !std::path::Path::new("/usr/bin/cc").exists()
    {
        eprintln!("skipping: /usr/bin/make or /usr/bin/cc not present");
        return;
    }

    let (_keep, source_tree, staging) = fresh_tree();
    std::fs::write(
        source_tree.join("main.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("Makefile"),
        "all: hello\n\
         \n\
         hello: main.c\n\
         \tcc -O2 -o hello main.c\n\
         \n\
         install:\n\
         \tinstall -D -m 0755 hello $(DESTDIR)/usr/bin/hello\n\
         \n\
         .PHONY: all install\n",
    )
    .unwrap();

    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Build(Command::new("/usr/bin/make")),
            Phase::Install(Command::new("/usr/bin/make").arg("install")),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = match run(plan, &staging) {
        Ok(out) => out,
        Err(pkg_build::Error::PhaseFailed { phase, status, log }) => {
            panic!(
                "phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        Err(e) => panic!("unexpected error: {e:?}"),
    };

    let hello = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Regular(r) if r.path == "/usr/bin/hello" => Some(r),
            _ => None,
        })
        .expect("staged /usr/bin/hello");
    assert_eq!(hello.mode, 0o755);
    assert!(hello.size > 0, "compiled binary should not be empty");
    assert_eq!(hello.sha256.len(), 64);

    let dirs: Vec<&str> = out
        .files
        .iter()
        .filter_map(|e| match e {
            pkg_format::FileEntry::Directory(d) => Some(d.path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(dirs, vec!["/usr", "/usr/bin"]);
}

#[test]
fn env_hash_is_stable_across_back_to_back_runs() {
    skip_unless_userns!();
    let (_keep_a, source_a, staging_a) = fresh_tree();
    let (_keep_b, source_b, staging_b) = fresh_tree();
    let plan_a = BuildPlan {
        source_tree: source_a,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![
            ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
            ("CFLAGS".into(), "-O2".into()),
        ],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let plan_b = BuildPlan {
        source_tree: source_b,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![
            ("CFLAGS".into(), "-O2".into()),
            ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
        ],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let a = run(plan_a, &staging_a).unwrap();
    let b = run(plan_b, &staging_b).unwrap();
    assert_eq!(
        a.env_hash, b.env_hash,
        "env_hash must be stable under env reordering and per-source-tree differences"
    );
}

fn require_bins(paths: &[&str]) -> bool {
    for p in paths {
        if !std::path::Path::new(p).exists() {
            eprintln!("skipping: {p} not present");
            return false;
        }
    }
    true
}

fn expect_staged_hello(out: &pkg_build::BuildOutput) {
    let hello = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Regular(r) if r.path == "/usr/bin/hello" => Some(r),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "expected staged /usr/bin/hello in files: {:?}",
                out.files
                    .iter()
                    .map(|e| match e {
                        pkg_format::FileEntry::Regular(r) => r.path.clone(),
                        pkg_format::FileEntry::Symlink(s) => s.path.clone(),
                        pkg_format::FileEntry::Directory(d) => d.path.clone(),
                    })
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(hello.mode & 0o111, 0o111, "hello must be executable");
    assert!(hello.size > 0, "hello binary should not be empty");
    assert_eq!(hello.sha256.len(), 64);
}

// Each of the four MVP fixtures below drives a real build-system end-to-end
// through the sandbox.
//
//   - autotools: passes after a stack of pkg-sandbox widenings closed
//     splice/flock/fsync/fchmodat2/setpgid/rt_sigpending (20024ae),
//     gawk's getgroups startup pair, and finally renameat -- the last
//     bisected against coreutils mv in automake's `mv -f .deps/X.Tpo
//     .deps/X.Po` recipe step. The configure invocation passes
//     `--prefix=/usr` so install lands under /usr/bin (autoconf default
//     is /usr/local).
//   - cmake: passes after pkg-sandbox b5d4beb allowed the io_uring
//     trio in Build.
//   - meson: passes after pkg-sandbox 20024ae widened Build for the
//     configure-phase subprocess set.
//   - cargo: skipped on hosts without /usr/bin/cargo (this host has cargo
//     under ~/.cargo/bin, outside the sandbox fs_allow); even with cargo
//     at /usr/bin/cargo, --offline still needs a populated registry cache,
//     which is a separate operational concern (and not a pkg-sandbox bug).

#[test]
fn autotools_configure_build_install_pipeline() {
    skip_unless_userns!();
    if !require_bins(&[
        "/usr/bin/autoreconf",
        "/usr/bin/automake",
        "/usr/bin/make",
        "/usr/bin/cc",
        "/usr/bin/sh",
    ]) {
        return;
    }

    let (_keep, source_tree, staging) = fresh_tree();
    std::fs::write(
        source_tree.join("configure.ac"),
        "AC_INIT([hello], [1.0])\n\
         AM_INIT_AUTOMAKE([foreign -Wno-portability])\n\
         AC_PROG_CC\n\
         AC_CONFIG_FILES([Makefile])\n\
         AC_OUTPUT\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("Makefile.am"),
        "bin_PROGRAMS = hello\nhello_SOURCES = main.c\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("main.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();

    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Configure(
                Command::new("/usr/bin/autoreconf")
                    .arg("-fi"),
            ),
            Phase::Configure(
                Command::new("/usr/bin/sh")
                    .arg("-c")
                    .arg("./configure --prefix=/usr"),
            ),
            Phase::Build(Command::new("/usr/bin/make")),
            Phase::Install(Command::new("/usr/bin/make").arg("install")),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = match run(plan, &staging) {
        Ok(out) => out,
        Err(pkg_build::Error::PhaseFailed { phase, status, log }) => {
            panic!(
                "phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        Err(e) => panic!("unexpected error: {e:?}"),
    };
    expect_staged_hello(&out);
}

// N=3 reproducibility gate over the autotools fixture. Acceptance
// criterion in docs/components/pkg-build.md says the four build-system
// fixtures must build "reproducibly"; the other repro gates in this
// file (reproducibility_gate_n_3_with_explicit_umask, back_to_back_*)
// only exercise shell-only Install phases, not a real toolchain. This
// one drives autoreconf -> configure -> make -> make install three
// times from independently-tempdir'd source trees and asserts
// BuildOutput::files_hash matches byte-for-byte across all three runs.
//
// CFLAGS=-O2 (no -g) is set explicitly. automake's default is -g -O2,
// which would embed DWARF entries naming the source_tree path -- and
// each run uses a fresh tempdir, so the paths differ between runs and
// the binary would too. -O2 alone drops DWARF entirely; no path leak.
// ld's --build-id is content-derived (sha1 of code) and is therefore
// deterministic for deterministic input.
#[test]
fn autotools_reproducibility_gate_n_3() {
    skip_unless_userns!();
    if !require_bins(&[
        "/usr/bin/autoreconf",
        "/usr/bin/automake",
        "/usr/bin/make",
        "/usr/bin/cc",
        "/usr/bin/sh",
    ]) {
        return;
    }

    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().expect("tempdir");
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(
            source_tree.join("configure.ac"),
            "AC_INIT([hello], [1.0])\n\
             AM_INIT_AUTOMAKE([foreign -Wno-portability])\n\
             AC_PROG_CC\n\
             AC_CONFIG_FILES([Makefile])\n\
             AC_OUTPUT\n",
        )
        .unwrap();
        std::fs::write(
            source_tree.join("Makefile.am"),
            "bin_PROGRAMS = hello\nhello_SOURCES = main.c\n",
        )
        .unwrap();
        std::fs::write(
            source_tree.join("main.c"),
            "int main(void) { return 0; }\n",
        )
        .unwrap();
        let plan = BuildPlan {
            source_tree,
            phases: vec![
                Phase::Configure(Command::new("/usr/bin/autoreconf").arg("-fi")),
                Phase::Configure(Command::new("/usr/bin/sh").arg("-c").arg(
                    "CFLAGS=-O2 ./configure --prefix=/usr",
                )),
                Phase::Build(Command::new("/usr/bin/make")),
                Phase::Install(Command::new("/usr/bin/make").arg("install")),
            ],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, &staging).unwrap_or_else(|e| {
            panic!("autotools repro run failed: {e:?}");
        });
        std::mem::forget(dir);
        out
    }

    let a = run_once();
    let b = run_once();
    let c = run_once();

    let ah = a.files_hash();
    let bh = b.files_hash();
    let ch = c.files_hash();
    let hex = |h: &[u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        ah,
        bh,
        "files_hash drift between runs 1 and 2: {} vs {}",
        hex(&ah),
        hex(&bh),
    );
    assert_eq!(
        bh,
        ch,
        "files_hash drift between runs 2 and 3: {} vs {}",
        hex(&bh),
        hex(&ch),
    );

    expect_staged_hello(&a);
}

#[test]
fn cmake_configure_build_install_pipeline() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/cmake", "/usr/bin/make", "/usr/bin/cc"]) {
        return;
    }

    let (_keep, source_tree, staging) = fresh_tree();
    std::fs::write(
        source_tree.join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.10)\n\
         project(hello C)\n\
         add_executable(hello main.c)\n\
         install(TARGETS hello DESTINATION bin)\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("main.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();

    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Configure(
                Command::new("/usr/bin/cmake")
                    .arg("-B")
                    .arg("build")
                    .arg("-S")
                    .arg(".")
                    .arg("-DCMAKE_INSTALL_PREFIX=/usr"),
            ),
            Phase::Build(
                Command::new("/usr/bin/cmake")
                    .arg("--build")
                    .arg("build"),
            ),
            Phase::Install(
                Command::new("/usr/bin/cmake")
                    .arg("--install")
                    .arg("build"),
            ),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = match run(plan, &staging) {
        Ok(out) => out,
        Err(pkg_build::Error::PhaseFailed { phase, status, log }) => {
            panic!(
                "phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        Err(e) => panic!("unexpected error: {e:?}"),
    };
    expect_staged_hello(&out);
}

// N=3 repro gate over the cmake fixture. Mirrors the production cmake
// probe: CMAKE_BUILD_TYPE=RelWithDebInfo (-O2 -g) so DWARF ships, with
// CFLAGS=-ffile-prefix-map=<src>=. canonicalizing the per-run tempdir
// path out of the debug info (each run uses a fresh tempdir, so the
// raw paths differ). This proves byte-reproducibility WITH debuginfo,
// not just with symbols stripped. cmake also embeds the absolute
// build-dir path in build/CMakeCache.txt and some internal scripts,
// but those live in build/, not under staging/, so they do not affect
// files_hash.
#[test]
fn cmake_reproducibility_gate_n_3() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/cmake", "/usr/bin/make", "/usr/bin/cc"]) {
        return;
    }

    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().expect("tempdir");
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(
            source_tree.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.10)\n\
             project(hello C)\n\
             add_executable(hello main.c)\n\
             install(TARGETS hello DESTINATION bin)\n",
        )
        .unwrap();
        std::fs::write(
            source_tree.join("main.c"),
            "int main(void) { return 0; }\n",
        )
        .unwrap();
        let prefix_map = format!("-ffile-prefix-map={}=.", source_tree.display());
        let plan = BuildPlan {
            source_tree,
            phases: vec![
                Phase::Configure(
                    Command::new("/usr/bin/cmake")
                        .arg("-B")
                        .arg("build")
                        .arg("-S")
                        .arg(".")
                        .arg("-DCMAKE_INSTALL_PREFIX=/usr")
                        .arg("-DCMAKE_BUILD_TYPE=RelWithDebInfo"),
                ),
                Phase::Build(Command::new("/usr/bin/cmake").arg("--build").arg("build")),
                Phase::Install(Command::new("/usr/bin/cmake").arg("--install").arg("build")),
            ],
            env: vec![
                ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
                ("CFLAGS".into(), prefix_map),
            ],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, &staging).unwrap_or_else(|e| {
            panic!("cmake repro run failed: {e:?}");
        });
        std::mem::forget(dir);
        out
    }

    let a = run_once();
    let b = run_once();
    let c = run_once();

    let hex = |h: &[u8; 32]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ah = a.files_hash();
    let bh = b.files_hash();
    let ch = c.files_hash();
    assert_eq!(
        ah,
        bh,
        "files_hash drift between runs 1 and 2: {} vs {}",
        hex(&ah),
        hex(&bh),
    );
    assert_eq!(
        bh,
        ch,
        "files_hash drift between runs 2 and 3: {} vs {}",
        hex(&bh),
        hex(&ch),
    );

    expect_staged_hello(&a);
}

#[test]
fn meson_configure_build_install_pipeline() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/meson", "/usr/bin/ninja", "/usr/bin/cc"]) {
        return;
    }

    let (_keep, source_tree, staging) = fresh_tree();
    std::fs::write(
        source_tree.join("meson.build"),
        "project('hello', 'c')\n\
         executable('hello', 'main.c', install: true, install_dir: get_option('bindir'))\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("main.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();

    let plan = BuildPlan {
        source_tree,
        phases: vec![
            Phase::Configure(
                Command::new("/usr/bin/meson")
                    .arg("setup")
                    .arg("build")
                    .arg("--prefix=/usr"),
            ),
            Phase::Build(
                Command::new("/usr/bin/ninja")
                    .arg("-C")
                    .arg("build"),
            ),
            Phase::Install(
                Command::new("/usr/bin/meson")
                    .arg("install")
                    .arg("-C")
                    .arg("build"),
            ),
        ],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    let out = match run(plan, &staging) {
        Ok(out) => out,
        Err(pkg_build::Error::PhaseFailed { phase, status, log }) => {
            panic!(
                "phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        Err(e) => panic!("unexpected error: {e:?}"),
    };
    expect_staged_hello(&out);
}

// N=3 repro gate over the meson fixture. Mirrors the production meson
// probe: --buildtype=debugoptimized (-O2 -g) so DWARF ships, with
// CFLAGS=-ffile-prefix-map=<src>=. canonicalizing the per-run tempdir
// path out of the debug info (each run uses a fresh tempdir, so the
// raw paths differ). This proves byte-reproducibility WITH debuginfo.
// meson also embeds the absolute build-dir path in
// build/meson-info/intro-buildoptions.json and similar metadata, but
// those live in build/, not under staging/, so they do not affect
// files_hash.
#[test]
fn meson_reproducibility_gate_n_3() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/meson", "/usr/bin/ninja", "/usr/bin/cc"]) {
        return;
    }

    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().expect("tempdir");
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(
            source_tree.join("meson.build"),
            "project('hello', 'c')\n\
             executable('hello', 'main.c', install: true, install_dir: get_option('bindir'))\n",
        )
        .unwrap();
        std::fs::write(
            source_tree.join("main.c"),
            "int main(void) { return 0; }\n",
        )
        .unwrap();
        let prefix_map = format!("-ffile-prefix-map={}=.", source_tree.display());
        let plan = BuildPlan {
            source_tree,
            phases: vec![
                Phase::Configure(
                    Command::new("/usr/bin/meson")
                        .arg("setup")
                        .arg("build")
                        .arg("--prefix=/usr")
                        .arg("--buildtype=debugoptimized"),
                ),
                Phase::Build(Command::new("/usr/bin/ninja").arg("-C").arg("build")),
                Phase::Install(Command::new("/usr/bin/meson").arg("install").arg("-C").arg("build")),
            ],
            env: vec![
                ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
                ("CFLAGS".into(), prefix_map),
            ],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        };
        let out = run(plan, &staging).unwrap_or_else(|e| {
            panic!("meson repro run failed: {e:?}");
        });
        std::mem::forget(dir);
        out
    }

    let a = run_once();
    let b = run_once();
    let c = run_once();

    let hex = |h: &[u8; 32]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ah = a.files_hash();
    let bh = b.files_hash();
    let ch = c.files_hash();
    assert_eq!(
        ah,
        bh,
        "files_hash drift between runs 1 and 2: {} vs {}",
        hex(&ah),
        hex(&bh),
    );
    assert_eq!(
        bh,
        ch,
        "files_hash drift between runs 2 and 3: {} vs {}",
        hex(&bh),
        hex(&ch),
    );

    expect_staged_hello(&a);
}

fn cargo_hello_plan(source_tree: PathBuf) -> BuildPlan {
    std::fs::write(
        source_tree.join("Cargo.toml"),
        "[package]\n\
         name = \"hello\"\n\
         version = \"0.0.0\"\n\
         edition = \"2021\"\n\
         \n\
         [[bin]]\n\
         name = \"hello\"\n\
         path = \"src/main.rs\"\n",
    )
    .unwrap();
    std::fs::write(
        source_tree.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(source_tree.join("src")).unwrap();
    std::fs::write(source_tree.join("src/main.rs"), "fn main() {}\n").unwrap();
    let remap = format!("--remap-path-prefix={}=.", source_tree.display());
    let cargo_home = source_tree.join(".cargo-home").to_string_lossy().into_owned();
    BuildPlan {
        source_tree,
        phases: vec![
            Phase::Build(
                Command::new("/usr/bin/cargo")
                    .arg("build")
                    .arg("--release")
                    .arg("--offline")
                    .arg("--locked"),
            ),
            Phase::Install(
                Command::new("/usr/bin/sh")
                    .arg("-c")
                    .arg("install -D -m 0755 target/release/hello $DESTDIR/usr/bin/hello"),
            ),
        ],
        env: vec![
            ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
            ("CARGO_TARGET_DIR".into(), "target".into()),
            ("CARGO_HOME".into(), cargo_home),
            ("RUSTFLAGS".into(), remap),
        ],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    }
}

#[test]
fn cargo_build_install_pipeline() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/cargo", "/usr/bin/rustc", "/usr/bin/sh"]) {
        return;
    }
    let (_keep, source_tree, staging) = fresh_tree();
    let out = match run(cargo_hello_plan(source_tree), &staging) {
        Ok(out) => out,
        Err(pkg_build::Error::PhaseFailed { phase, status, log }) => {
            panic!(
                "phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(&log)
            );
        }
        Err(e) => panic!("unexpected error: {e:?}"),
    };
    expect_staged_hello(&out);
}

#[test]
fn cargo_reproducibility_gate_n_3() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/cargo", "/usr/bin/rustc", "/usr/bin/sh"]) {
        return;
    }
    let run_once = || {
        let (keep, source_tree, staging) = fresh_tree();
        let out = run(cargo_hello_plan(source_tree), &staging)
            .unwrap_or_else(|e| panic!("cargo repro run failed: {e:?}"));
        drop(keep);
        out
    };
    let hashes: Vec<[u8; 32]> = (0..3).map(|_| run_once().files_hash()).collect();
    assert_eq!(hashes[0], hashes[1], "files_hash drift between runs 1 and 2");
    assert_eq!(hashes[1], hashes[2], "files_hash drift between runs 2 and 3");
}

/// Regression gate for the `libxcrypt/static` reproducibility failure
/// observed via designer's scratch build on 2026-05-20: Fedora's
/// `ranlib` stamps the symbol-table member of a multi-object archive
/// with wall-clock mtime unless `-D` is passed explicitly. The
/// canonical base env pins `RANLIB="ranlib -D"` for that; `ar` member
/// determinism rides Fedora binutils' `--enable-deterministic-archives`
/// default (the env no longer pins ARFLAGS, which broke ncurses'
/// CF_AR_FLAGS probe). With ARFLAGS unset, `$(ARFLAGS)` here expands to
/// Make's built-in default `rv`, so the archive command is `ar rv ...`
/// with no `D` modifier -- exercising exactly that default. This test
/// builds the same archive twice with a 2s gap and asserts byte-
/// equality; if either the binutils default or the ranlib `-D` pin
/// regressed, the mtime would drift and `cmp` would fail the Build
/// phase.
#[test]
fn ar_ranlib_reproducibility_via_make_default_vars() {
    skip_unless_userns!();
    if !require_bins(&[
        "/usr/bin/make",
        "/usr/bin/cc",
        "/usr/bin/ar",
        "/usr/bin/ranlib",
        "/usr/bin/sh",
        "/usr/bin/sleep",
        "/usr/bin/cmp",
        "/usr/bin/mv",
        "/usr/bin/rm",
    ]) {
        return;
    }

    let (_keep, source_tree, staging) = fresh_tree();
    std::fs::write(source_tree.join("a.c"), "int a(void) { return 1; }\n").unwrap();
    std::fs::write(source_tree.join("b.c"), "int b(void) { return 2; }\n").unwrap();
    std::fs::write(
        source_tree.join("Makefile"),
        "foo.a: a.o b.o\n\
         \t$(AR) $(ARFLAGS) $@ $^\n\
         \t$(RANLIB) $@\n\
         %.o: %.c\n\
         \t$(CC) -c -o $@ $<\n",
    )
    .unwrap();

    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Build(
            Command::new("/usr/bin/sh").arg("-c").arg(
                "set -e; \
                 make foo.a; \
                 mv foo.a one.a; \
                 rm -f a.o b.o; \
                 sleep 2; \
                 make foo.a; \
                 mv foo.a two.a; \
                 cmp one.a two.a",
            ),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    if let Err(e) = run(plan, &staging) {
        if let pkg_build::Error::PhaseFailed { phase, status, log } = &e {
            panic!(
                "ar/ranlib repro phase {phase} failed ({status:?}); log:\n{}",
                String::from_utf8_lossy(log)
            );
        }
        panic!("ar/ranlib repro unexpected error: {e:?}");
    }
}

fn check_plan(source_tree: PathBuf, command: Command) -> CheckPlan {
    CheckPlan {
        source_tree,
        command,
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
        hostname: None,
        scratch_base: None,
    }
}

#[test]
fn run_check_rejects_reserved_env_before_launch() {
    let mut plan = check_plan(PathBuf::from("/build"), Command::new("/usr/bin/true"));
    plan.env.push(("PATH".into(), "/x".into()));
    match run_check(&plan, None, SeccompDenyAction::Fatal) {
        Err(pkg_build::Error::EnvOverridesReserved { key }) => assert_eq!(key, "PATH"),
        other => panic!("expected EnvOverridesReserved, got {other:?}"),
    }
}

#[test]
fn run_check_passing_suite_reports_success() {
    skip_unless_userns!();
    let (_keep, source_tree, _staging) = fresh_tree();
    let out = run_check(
        &check_plan(source_tree, Command::new("/usr/bin/true")),
        None,
        SeccompDenyAction::Fatal,
    )
        .expect("run_check launches the suite");
    assert!(out.success, "exit-0 suite must report success");
    assert_eq!(out.code, Some(0));
    assert!(!out.timed_out);
}

#[test]
fn run_check_sees_the_host_kernel_in_uname() {
    // A fixed kernel would take the one notify listener a suite may ask
    // for (libseccomp's own tests do), and the check feeds no artifact.
    skip_unless_userns!();
    let (_keep, source_tree, _staging) = fresh_tree();
    let host = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let out = run_check(
        &check_plan(
            source_tree,
            Command::new("/usr/bin/sh")
                .arg("-c")
                .arg(format!("test \"$(uname -r)\" = '{}'", host.trim())),
        ),
        None,
        SeccompDenyAction::Fatal,
    )
    .expect("run_check launches the suite");
    assert!(out.success, "check saw a kernel other than the host's");
}

#[test]
fn run_check_failing_suite_is_non_fatal() {
    skip_unless_userns!();
    let (_keep, source_tree, _staging) = fresh_tree();
    // A non-zero suite must come back as Ok(success=false), NOT as the
    // Error::PhaseFailed that the fatal build phases produce. This is the
    // whole point of run_check: a failing test suite never blocks a build.
    let out = run_check(
        &check_plan(source_tree, Command::new("/usr/bin/false")),
        None,
        SeccompDenyAction::Fatal,
    )
        .expect("a failing suite is recorded, not an error");
    assert!(!out.success, "exit-1 suite must report failure");
    assert_eq!(out.code, Some(1));
    assert!(!out.timed_out);
}

#[test]
fn run_check_captures_suite_stdout() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/sh"]) {
        return;
    }
    let (_keep, source_tree, _staging) = fresh_tree();
    let cmd = Command::new("/usr/bin/sh")
        .arg("-c")
        .arg("echo '# PASS: 7'; echo '# FAIL: 0'");
    let out =
        run_check(&check_plan(source_tree, cmd), None, SeccompDenyAction::Fatal).expect("run_check");
    assert!(out.success);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("# PASS: 7"),
        "expected suite stdout captured, got: {stdout:?}"
    );
}

// The component doc's sysroot-isolation check: a host-only binary must be unreachable once
// plan.sysroot is set, while the sysroot's own copy of the same tool runs.
#[test]
fn sysroot_hides_host_usr_from_the_build() {
    skip_unless_userns!();
    if !require_bins(&["/usr/bin/ldd", "/usr/bin/cp", "/usr/bin/true"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    if !common::bare_sysroot(&sysroot, &["/usr/bin/cp"]) {
        eprintln!("skipping: could not assemble a cp-only sysroot");
        return;
    }
    let plan = |phase: Phase| {
        let work = dir.path().join(format!("work-{}", next_work_id()));
        let staging = work.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let p = BuildPlan {
            source_tree: PathBuf::from("/build"),
            phases: vec![phase],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1".into())],
            net: NetMode::None,
            sysroot: Some(sysroot.clone()),
            work_dir: Some(work),
        };
        (p, staging)
    };

    let (p, staging) = plan(Phase::Build(
        Command::new("/usr/bin/cp").arg("/usr/bin/cp").arg("/build/seen-cp"),
    ));
    run(p, &staging).expect("the sysroot's own cp must be reachable");

    let (p, staging) = plan(Phase::Build(
        Command::new("/usr/bin/cp").arg("/usr/bin/true").arg("/build/seen-true"),
    ));
    match run(p, &staging) {
        Err(pkg_build::Error::PhaseFailed { phase: "build", .. }) => {}
        other => panic!("host-only /usr/bin/true was readable through the sysroot: {other:?}"),
    }

    let (p, staging) = plan(Phase::Build(Command::new("/usr/bin/true")));
    match run(p, &staging) {
        Err(pkg_build::Error::SandboxLaunch(_)) => {}
        other => panic!("host-only /usr/bin/true was executable through the sysroot: {other:?}"),
    }
}

fn next_work_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}
