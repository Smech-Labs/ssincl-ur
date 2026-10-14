//! Build-plan shape, ownership claims, and determinism.

use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_autotools::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

/// Pull the shell script the autotools probe wraps configure in.
/// Layout: program=/bin/sh, args=["-c", "<script>"]. The script
/// does `mkdir -p <build_dir> && cd <build_dir> && exec
/// <source_tree>/configure '<arg1>' '<arg2>' ...` -- single-quoted
/// args.
fn configure_script(cmd: &pkg_sandbox::Command) -> &str {
    assert_eq!(cmd.program, PathBuf::from("/bin/sh"));
    assert_eq!(cmd.args[0], "-c");
    cmd.args[1].as_str()
}

#[test]
fn build_plan_has_configure_build_install_in_order() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 3);
    assert!(matches!(p.phases[0], Phase::Configure(_)));
    assert!(matches!(p.phases[1], Phase::Build(_)));
    assert!(matches!(p.phases[2], Phase::Install(_)));
}

#[test]
fn build_plan_source_tree_is_absolute_and_validates() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    p.validate().expect("plan must validate");
    assert_eq!(p.source_tree, PathBuf::from("/src/foo"));
}

#[test]
fn build_plan_net_is_none() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(matches!(p.net, NetMode::None));
}

#[test]
fn build_plan_env_carries_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let sde = p
        .env
        .iter()
        .find(|(k, _)| k == "SOURCE_DATE_EPOCH")
        .expect("SOURCE_DATE_EPOCH must be propagated");
    assert_eq!(sde.1, "1700000000");
}

#[test]
fn build_plan_env_layers_extra_env_after_source_date_epoch() {
    // Non-conflicting extra env passes through verbatim.
    let mut e = env();
    e.extra_env
        .push(("MY_CUSTOM_VAR".to_string(), "yes".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    assert!(
        p.env
            .iter()
            .any(|(k, v)| k == "MY_CUSTOM_VAR" && v == "yes")
    );
}

#[test]
fn build_plan_injects_macro_prefix_map_into_cflags_by_default() {
    // With no user CFLAGS, the probe still emits CFLAGS carrying
    // its `-fmacro-prefix-map=<src>=. -g -O2` reproducibility default.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CFLAGS")
        .expect("CFLAGS must be set");
    assert_eq!(cflags.1, "-fmacro-prefix-map=/src/foo=. -frandom-seed=0 -g -O2 -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection");
}

#[test]
fn build_plan_injects_macro_prefix_map_into_cxxflags_by_default() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cxxflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CXXFLAGS")
        .expect("CXXFLAGS must be set");
    assert_eq!(cxxflags.1, "-fmacro-prefix-map=/src/foo=. -frandom-seed=0 -g -O2 -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection");
}

#[test]
fn build_plan_injects_build_id_sha1_into_ldflags_by_default() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let ldflags = p
        .env
        .iter()
        .find(|(k, _)| k == "LDFLAGS")
        .expect("LDFLAGS must be set");
    assert_eq!(ldflags.1, "-Wl,--build-id=sha1 -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs -Wl,-z,cet-report=warning -Wl,-z,relro -Wl,-z,now");
}

#[test]
fn build_plan_user_cflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("CFLAGS".to_string(), "-Werror -fno-omit-frame-pointer".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CFLAGS")
        .expect("CFLAGS must be set");
    // Probe default first (so user can override -O-level etc.);
    // user value second.
    assert_eq!(
        cflags.1,
        "-fmacro-prefix-map=/src/foo=. -frandom-seed=0 -Werror -fno-omit-frame-pointer -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection"
    );
    // The probe must NOT also emit a duplicate verbatim CFLAGS entry.
    let n = p.env.iter().filter(|(k, _)| k == "CFLAGS").count();
    assert_eq!(n, 1, "CFLAGS appears once, composed");
}

#[test]
fn build_plan_user_cxxflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("CXXFLAGS".to_string(), "-Werror -std=c++20".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cxxflags = p
        .env
        .iter()
        .find(|(k, _)| k == "CXXFLAGS")
        .expect("CXXFLAGS must be set");
    assert_eq!(cxxflags.1, "-fmacro-prefix-map=/src/foo=. -frandom-seed=0 -Werror -std=c++20 -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection");
    // User CXXFLAGS is composed, not passed through as a duplicate.
    let n = p.env.iter().filter(|(k, _)| k == "CXXFLAGS").count();
    assert_eq!(n, 1, "CXXFLAGS appears once, composed");
}

#[test]
fn build_plan_user_ldflags_are_appended_to_probe_default() {
    let mut e = env();
    e.extra_env
        .push(("LDFLAGS".to_string(), "-Wl,-z,now".to_string()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let ldflags = p
        .env
        .iter()
        .find(|(k, _)| k == "LDFLAGS")
        .expect("LDFLAGS must be set");
    assert_eq!(ldflags.1, "-Wl,--build-id=sha1 -Wl,-z,now -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs -Wl,-z,cet-report=warning -Wl,-z,relro -Wl,-z,now");
    let n = p.env.iter().filter(|(k, _)| k == "LDFLAGS").count();
    assert_eq!(n, 1);
}

#[test]
fn build_plan_hardening_opt_out_drops_security_keeps_baseline() {
    // `[build] hardening = false` (env.hardening = false): the security
    // floor (FORTIFY/stack-protector/stack-clash, relro/now) is
    // omitted, but the ISA baseline and the AND-merged link contract
    // (-fcf-protection) stay -- the toolchain core still builds for
    // x86-64-v2 and still emits the CET property its crt files hand to
    // every package that links them. The bootstrap escape hatch.
    let mut e = env();
    e.hardening = false;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cflags = p.env.iter().find(|(k, _)| k == "CFLAGS").expect("CFLAGS");
    assert_eq!(cflags.1, "-fmacro-prefix-map=/src/foo=. -frandom-seed=0 -g -O2 -march=x86-64-v2 -mtune=generic -fno-semantic-interposition -fcf-protection=full");
    assert!(cflags.1.contains("-march=x86-64-v2"));
    assert!(cflags.1.contains("-fcf-protection=full"));
    assert!(!cflags.1.contains("-fstack-protector-strong"));
    let ldflags = p.env.iter().find(|(k, _)| k == "LDFLAGS").expect("LDFLAGS");
    assert_eq!(ldflags.1, "-Wl,--build-id=sha1 -Wl,--hash-style=gnu -Wl,-z,pack-relative-relocs -Wl,-z,cet-report=warning");
}

#[test]
fn build_plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.source_tree, b.source_tree);
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
    for (pa, pb) in a.phases.iter().zip(b.phases.iter()) {
        match (pa, pb) {
            (Phase::Configure(ca), Phase::Configure(cb))
            | (Phase::Build(ca), Phase::Build(cb))
            | (Phase::Install(ca), Phase::Install(cb)) => {
                assert_eq!(ca, cb);
            }
            _ => panic!("phase shape diverged"),
        }
    }
}

#[test]
fn configure_phase_invokes_source_tree_configure_with_fhs_prefixes() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    // Out-of-tree: mkdir build && cd build && exec <src>/configure
    assert!(script.contains("mkdir -p '/src/foo/build'"));
    assert!(script.contains("cd '/src/foo/build'"));
    assert!(script.contains("exec '/src/foo/configure'"));
    assert!(script.contains("'--prefix=/usr'"));
    assert!(script.contains("'--sysconfdir=/etc'"));
    assert!(script.contains("'--localstatedir=/var'"));
    // Default env returns libdir=lib (the canonical libdir).
    assert!(script.contains("'--libdir=/usr/lib'"));
    // /usr-merge: bin/sbin forced under /usr so packages that hardcode
    // bindir=/bin in configure.ac (util-linux, shadow) do not collide
    // with filesystem's /bin,/sbin symlinks.
    assert!(script.contains("'--bindir=/usr/bin'"));
    assert!(script.contains("'--sbindir=/usr/sbin'"));
}

#[test]
fn configure_phase_threads_env_libdir() {
    // A non-default libdir (legacy multilib) threads through unchanged.
    let mut e = env();
    e.libdir = "lib64".into();
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    assert!(script.contains("'--libdir=/usr/lib64'"));
    assert!(!script.contains("'--libdir=/usr/lib'"));
}

#[test]
fn configure_phase_passes_build_and_host_triples_from_env_arch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    assert!(script.contains("'--build=x86_64-pc-linux-gnu'"));
    assert!(script.contains("'--host=x86_64-pc-linux-gnu'"));
}

#[test]
fn install_phase_runs_make_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(
        cmd.args,
        vec![
            "DESTDIR=/staging".to_string(),
            "-j4".to_string(),
            "install".to_string(),
        ]
    );
}

#[test]
fn build_phase_uses_minus_j4_by_default() {
    // Parallel-by-default: cuts gcc / glibc wall-clock by 5-8x.
    // Reproducibility gate catches races; designer's
    // `repro-retry-serial` mutation rule then forces serial on
    // a per-recipe basis.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(cmd.args, vec!["-j4".to_string()]);
}

#[test]
fn build_and_install_phases_omit_minus_j_when_env_serial_is_true() {
    // The repro-retry-serial path: designer flips env.serial
    // and the probe collapses to plain `make` + `make install`.
    let mut e = env();
    e.serial = true;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let build = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert!(
        build.args.is_empty(),
        "serial build must omit -j; got {:?}",
        build.args
    );
    let install = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(install.args, vec!["DESTDIR=/staging".to_string(), "install".to_string()]);
}

#[test]
fn configure_phase_appends_probe_args_after_defaults() {
    let mut e = env();
    e.probe_args = vec!["--disable-shared".to_string(), "--with-foo=bar".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    // probe_args land at the tail of the configure invocation,
    // after the FHS / triplet defaults.
    let prefix_pos = script.find("'--prefix=/usr'").expect("--prefix=/usr present");
    let disable_pos = script.find("'--disable-shared'").expect("--disable-shared present");
    let with_pos = script.find("'--with-foo=bar'").expect("--with-foo=bar present");
    assert!(prefix_pos < disable_pos);
    assert!(disable_pos < with_pos);
}

#[test]
fn configure_phase_empty_probe_args_is_no_op() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    // With no probe_args, --host=... is the final configure arg
    // (right before end-of-script).
    assert!(
        script.trim_end().ends_with("'--host=x86_64-pc-linux-gnu'"),
        "got: {script:?}",
    );
}

#[test]
fn build_and_install_phases_run_with_cwd_in_build_dir() {
    // Out-of-tree contract: make + make install must execute with
    // cwd = <source_tree>/build, not in source_tree itself. The
    // probe sets Command.cwd; pkg-sandbox picks it up via the
    // working_dir override path. Catches accidental regressions to
    // the legacy in-tree shape.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let make = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    let install = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    let expected_build_dir = PathBuf::from("/src/foo/build");
    assert_eq!(make.cwd.as_deref(), Some(expected_build_dir.as_path()));
    assert_eq!(install.cwd.as_deref(), Some(expected_build_dir.as_path()));
}

#[test]
fn configure_script_shell_quotes_args_containing_spaces() {
    // probe_args carrying shell metacharacters / spaces must
    // survive the /bin/sh wrapper without being re-tokenised.
    let mut e = env();
    e.probe_args = vec!["--with-foo=hello world".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    assert!(script.contains("'--with-foo=hello world'"), "got: {script:?}");
}

#[test]
fn configure_ac_only_tree_autoreconfs_before_exec_configure() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("configure.ac"), b"").unwrap();
    std::fs::write(t.path().join("Makefile.am"), b"").unwrap();
    assert!(probe().applies(t.path()));
    let p = probe().build_plan(t.path(), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let script = configure_script(cmd);
    let src = t.path().display();
    let guard = script
        .find("autoreconf -fiv")
        .unwrap_or_else(|| panic!("missing autoreconf: {script:?}"));
    let exec = script
        .find(&format!("exec '{src}/configure'"))
        .unwrap_or_else(|| panic!("missing exec configure: {script:?}"));
    assert!(script.contains(&format!("test -e '{src}'/configure")), "got: {script:?}");
    assert!(guard < exec, "autoreconf must precede exec configure: {script:?}");
}
