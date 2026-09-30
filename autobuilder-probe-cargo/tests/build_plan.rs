use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_cargo::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

#[test]
fn plan_has_build_then_install() {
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
fn plan_sets_cargo_term_color_never() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "CARGO_TERM_COLOR" && v == "never"));
}

#[test]
fn build_phase_invokes_cargo_build_locked_frozen_release() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/cargo"));
    assert_eq!(cmd.args[0], "build");
    assert!(cmd.args.iter().any(|a| a == "--release"));
    assert!(cmd.args.iter().any(|a| a == "--locked"));
    assert!(cmd.args.iter().any(|a| a == "--frozen"));
}

#[test]
fn install_phase_invokes_cargo_install_root_staging() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/cargo"));
    assert_eq!(cmd.args[0], "install");
    assert!(cmd.args.iter().any(|a| a == "--root=/staging/usr"));
    assert!(cmd.args.iter().any(|a| a == "--no-track"));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn an_applying_tree_yields_a_valid_locked_frozen_plan() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(t.path().join("Cargo.lock"), "version = 4\n").unwrap();
    std::fs::create_dir(t.path().join("src")).unwrap();
    std::fs::write(t.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    assert!(probe().applies(t.path()));
    let p = probe().build_plan(t.path(), &env());
    p.validate().unwrap();
    for phase in &p.phases {
        let cmd = match phase {
            Phase::Build(c) | Phase::Install(c) => c,
            _ => unreachable!(),
        };
        assert!(cmd.args.iter().any(|a| a == "--locked"));
        assert!(cmd.args.iter().any(|a| a == "--frozen"));
    }
}
