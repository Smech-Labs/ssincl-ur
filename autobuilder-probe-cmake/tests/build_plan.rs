use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::{Probe, ProbePolicy};
use autobuilder_probe_cmake::probe;
use pkg_build::{NetMode, Phase};

#[test]
fn plan_has_configure_build_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 3);
    assert!(matches!(p.phases[0], Phase::Configure(_)));
    assert!(matches!(p.phases[1], Phase::Build(_)));
    assert!(matches!(p.phases[2], Phase::Install(_)));
}

#[test]
fn plan_validates() {
    probe()
        .build_plan(&PathBuf::from("/src/foo"), &env())
        .validate()
        .unwrap();
}

#[test]
fn plan_net_is_none() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(matches!(p.net, NetMode::None));
}

#[test]
fn plan_propagates_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

#[test]
fn configure_passes_fhs_prefixes_and_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/cmake"));
    assert_eq!(
        cmd.args,
        [
            "-S",
            "/src/foo",
            "-B",
            "/src/foo/build",
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            "-DCMAKE_INSTALL_PREFIX=/usr",
            "-DCMAKE_INSTALL_SYSCONFDIR=/etc",
            "-DCMAKE_INSTALL_LOCALSTATEDIR=/var",
            "-DCMAKE_INSTALL_LIBDIR=lib",
            "-DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON",
        ]
    );
    assert_eq!(cmd.cwd, None);
}

#[test]
fn check_phase_runs_ctest_in_build_dir() {
    let cmd = ProbePolicy::active()
        .check_phase_for("cmake", &PathBuf::from("/src/foo"), &env())
        .expect("cmake has a check phase");
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/ctest"));
    assert_eq!(cmd.args, ["--output-on-failure"]);
    assert_eq!(cmd.cwd, Some(PathBuf::from("/src/foo/build")));
}

#[test]
fn build_phase_invokes_cmake_build_against_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/cmake"));
    assert_eq!(cmd.args, ["--build", "/src/foo/build", "-j", "4"]);
    assert_eq!(cmd.cwd, None);
}

#[test]
fn install_phase_invokes_cmake_install_against_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/cmake"));
    assert_eq!(cmd.args, ["--install", "/src/foo/build"]);
    assert_eq!(cmd.cwd, None);
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn configure_phase_appends_probe_args_after_defaults() {
    let mut e = env();
    e.probe_args = vec![
        "-DREDIS_STORAGE_BACKEND=OFF".to_string(),
        "-DENABLE_TESTING=OFF".to_string(),
    ];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let last_two = &cmd.args[cmd.args.len() - 2..];
    assert_eq!(
        last_two,
        &[
            "-DREDIS_STORAGE_BACKEND=OFF".to_string(),
            "-DENABLE_TESTING=OFF".to_string()
        ]
    );
    assert!(cmd.args.iter().any(|a| a == "-DCMAKE_INSTALL_PREFIX=/usr"));
}

#[test]
fn configure_phase_uses_env_libdir_default_lib() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(
        cmd.args
            .iter()
            .any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib")
    );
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
    assert!(cmd.args.iter().any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib64"));
    assert!(
        !cmd.args
            .iter()
            .any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib")
    );
}

#[test]
fn build_phase_parallel_by_default_serial_forces_single_job() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    let j = cmd
        .args
        .iter()
        .position(|a| a == "-j")
        .expect("-j must be present");
    assert_eq!(cmd.args[j + 1], "4");

    let mut e = env();
    e.serial = true;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    let j = cmd
        .args
        .iter()
        .position(|a| a == "-j")
        .expect("-j must be present");
    assert_eq!(cmd.args[j + 1], "1");
}

fn env_value<'a>(p: &'a pkg_build::BuildPlan, key: &str) -> Option<&'a str> {
    p.env
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[test]
fn plan_injects_hardening_and_baseline_floor() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    for key in ["CFLAGS", "CXXFLAGS"] {
        let v = env_value(&p, key).unwrap_or_else(|| panic!("{key} missing"));
        assert!(v.contains("-fstack-protector-strong"), "{key}={v}");
        assert!(v.contains("-march=x86-64-v2"), "{key}={v}");
    }
    let ld = env_value(&p, "LDFLAGS").expect("LDFLAGS missing");
    assert!(ld.contains("-Wl,-z,now"), "LDFLAGS={ld}");
}

#[test]
fn hardening_opt_out_keeps_the_isa_baseline() {
    let mut e = env();
    e.hardening = false;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    for key in ["CFLAGS", "CXXFLAGS"] {
        let v = env_value(&p, key).unwrap_or_else(|| panic!("{key} missing"));
        assert!(!v.contains("-fstack-protector-strong"), "{key}={v}");
        assert!(v.contains("-march=x86-64-v2"), "{key}={v}");
    }
}

#[test]
fn plan_carries_extra_env() {
    let mut e = env();
    e.extra_env = vec![("DEMO_KNOB".into(), "on".into())];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    assert_eq!(env_value(&p, "DEMO_KNOB"), Some("on"));
}

#[test]
fn source_path_with_space_stays_single_args() {
    let p = probe().build_plan(&PathBuf::from("/src/my foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.args[..4], ["-S", "/src/my foo", "-B", "/src/my foo/build"]);
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.args, ["--install", "/src/my foo/build"]);
}
