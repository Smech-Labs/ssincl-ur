use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_maven::probe;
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
fn plan_shape_build_then_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 2);
    assert!(matches!(p.phases[0], Phase::Build(_)));
    assert!(matches!(p.phases[1], Phase::Install(_)));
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
fn plan_env_pins_local_m2_via_maven_opts() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let opts = p
        .env
        .iter()
        .find(|(k, _)| k == "MAVEN_OPTS")
        .expect("MAVEN_OPTS must be set");
    assert!(opts.1.contains("maven.repo.local=./.m2"));
}

#[test]
fn build_phase_runs_mvn_package_offline_batch_skip_tests() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/mvn"));
    assert_eq!(cmd.args[0], "package");
    assert!(cmd.args.iter().any(|a| a == "--offline"));
    assert!(cmd.args.iter().any(|a| a == "--batch-mode"));
    assert!(cmd.args.iter().any(|a| a == "-DskipTests"));
}

#[test]
fn install_phase_runs_mvn_install_offline_batch_skip_tests() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/mvn"));
    assert_eq!(cmd.args[0], "install");
    assert!(cmd.args.iter().any(|a| a == "--offline"));
    assert!(cmd.args.iter().any(|a| a == "-DskipTests"));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn owned_files_covers_usr_bin_and_usr_share_java() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/bin/**")));
    assert!(claims.contains(&PathPattern::new("/usr/share/java/**")));
}
