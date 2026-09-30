use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_meson::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

#[test]
fn plan_shape_is_configure_build_install() {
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
fn plan_pins_pythonhashseed() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "PYTHONHASHSEED" && v == "0"));
}

#[test]
fn setup_passes_fhs_prefixes_buildtype_and_no_wrap_download() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/meson"));
    assert_eq!(
        cmd.args,
        vec![
            "setup",
            "/src/foo/build",
            "/src/foo",
            "--prefix=/usr",
            "--sysconfdir=/etc",
            "--localstatedir=/var",
            "--libdir=lib",
            "--buildtype=debugoptimized",
            "--wrap-mode=nodownload",
        ]
    );
}

#[test]
fn setup_appends_probe_args_after_defaults() {
    let mut e = env();
    e.probe_args = vec!["-Dfoo=enabled".to_string(), "-Dbar=disabled".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    let last_two = &cmd.args[cmd.args.len() - 2..];
    assert_eq!(
        last_two,
        &["-Dfoo=enabled".to_string(), "-Dbar=disabled".to_string()]
    );
    assert!(cmd.args.iter().any(|a| a == "--wrap-mode=nodownload"));
}

#[test]
fn compile_targets_build_dir() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/meson"));
    assert_eq!(cmd.args, vec!["compile".to_string(), "-C".to_string(), "/src/foo/build".to_string()]);
}

#[test]
fn install_targets_build_dir_no_rebuild() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/meson"));
    assert_eq!(cmd.args, vec!["install", "-C", "/src/foo/build", "--no-rebuild"]);
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn setup_keeps_each_probe_arg_one_argv_element() {
    let mut e = env();
    e.probe_args = vec!["-Dname=a b".to_string(), "-Dx=$(y);z".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.args.len(), 11);
    assert_eq!(&cmd.args[9..], &["-Dname=a b".to_string(), "-Dx=$(y);z".to_string()]);
}

#[test]
fn setup_phase_uses_env_libdir_default_lib() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "--libdir=lib"));
}

#[test]
fn setup_phase_threads_env_libdir() {
    // A non-default libdir (legacy multilib) threads through unchanged.
    let mut e = env();
    e.libdir = "lib64".into();
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "--libdir=lib64"));
    assert!(!cmd.args.iter().any(|a| a == "--libdir=lib"));
}

#[test]
fn compile_parallel_by_default_serial_forces_single_job() {
    // Default: ninja parallel, no explicit -j pinned.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert!(
        !cmd.args.iter().any(|a| a == "-j"),
        "default must not pin jobs; got {:?}",
        cmd.args
    );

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
        .expect("-j must be present when serial");
    assert_eq!(cmd.args[j + 1], "1");
}
