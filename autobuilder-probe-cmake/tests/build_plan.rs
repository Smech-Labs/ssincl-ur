use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_cmake::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

fn env() -> BuildEnv {
    BuildEnv {
        extra_env: Vec::new(),
        source_date_epoch: 1_700_000_000,
        arch: "x86_64".to_string(),
        staging: PathBuf::from("/staging"),
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib64".into(),
        serial: false,
        hardening: true,
    }
}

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
    assert!(cmd.args.iter().any(|a| a == "-S"));
    assert!(cmd.args.iter().any(|a| a == "/src/foo"));
    assert!(cmd.args.iter().any(|a| a == "-B"));
    assert!(cmd.args.iter().any(|a| a == "/src/foo/build"));
    assert!(cmd.args.iter().any(|a| a == "-DCMAKE_INSTALL_PREFIX=/usr"));
    assert!(cmd.args.iter().any(|a| a == "-DCMAKE_BUILD_TYPE=RelWithDebInfo"));
}

#[test]
fn build_phase_invokes_cmake_build_against_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.args[0], "--build");
    assert_eq!(cmd.args[1], "/src/foo/build");
}

#[test]
fn install_phase_invokes_cmake_install_against_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.args[0], "--install");
    assert_eq!(cmd.args[1], "/src/foo/build");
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
fn owned_files_covers_usr_and_etc() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/**")));
    assert!(claims.contains(&PathPattern::new("/etc/**")));
}

#[test]
fn configure_phase_uses_env_libdir_default_lib64() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(
        cmd.args
            .iter()
            .any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib64")
    );
}

#[test]
fn configure_phase_threads_env_libdir() {
    let mut e = env();
    e.libdir = "lib".into();
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib"));
    assert!(
        !cmd.args
            .iter()
            .any(|a| a == "-DCMAKE_INSTALL_LIBDIR=lib64")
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
