use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_go::probe;
use pkg_build::{NetMode, Phase};

#[test]
fn plan_is_single_install_phase() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 1);
    assert!(matches!(p.phases[0], Phase::Install(_)));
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
fn plan_env_pins_gobin_to_staging_usr_bin() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "GOBIN" && v == "/staging/usr/bin"));
}

#[test]
fn plan_env_disables_cgo_and_pins_vendor_mode() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p.env.iter().any(|(k, v)| k == "CGO_ENABLED" && v == "0"));
    assert!(p.env.iter().any(|(k, v)| k == "GOFLAGS" && v == "-mod=vendor"));
    assert!(p.env.iter().any(|(k, v)| k == "GO111MODULE" && v == "on"));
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
fn install_phase_invokes_go_install_with_trimpath_and_vendor() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/go"));
    assert_eq!(cmd.args[0], "install");
    assert!(cmd.args.iter().any(|a| a == "-trimpath"));
    assert!(cmd.args.iter().any(|a| a == "-mod=vendor"));
    assert!(cmd.args.iter().any(|a| a == "-buildvcs=false"));
    assert!(cmd.args.iter().any(|a| a == "./..."));
}

#[test]
fn install_phase_builds_pie() {
    // Go defaults to ET_EXEC, which would make a stock-probe package the
    // only non-PIE binary in the distribution. CGO_ENABLED = 0 keeps
    // this on internal linking, so it costs a PT_INTERP and no
    // DT_NEEDED.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "-buildmode=pie"));
}

#[test]
fn plan_env_pins_the_isa_baseline() {
    // Go ignores CFLAGS, so -march=x86-64-v2 never reaches it; GOAMD64
    // is the only way the floor's ISA posture lands in a Go binary.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p.env.iter().any(|(k, v)| k == "GOAMD64" && v == "v2"));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn plan_source_tree_follows_input() {
    for src in ["/src/foo", "/src/other bar"] {
        let p = probe().build_plan(&PathBuf::from(src), &env());
        assert_eq!(p.source_tree, PathBuf::from(src));
        let cmd = match &p.phases[0] {
            Phase::Install(c) => c,
            _ => unreachable!(),
        };
        assert_eq!(cmd.cwd, None);
        assert_eq!(cmd.args.last().map(String::as_str), Some("./..."));
    }
}
