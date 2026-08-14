use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::{PathPattern, Probe, ProbePolicy};
use autobuilder_probe_perl::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

fn plan() -> pkg_build::BuildPlan {
    probe().build_plan(&PathBuf::from("/src/foo"), &env())
}

#[test]
fn plan_shape_configure_build_install() {
    let p = plan();
    assert_eq!(p.phases.len(), 3);
    assert!(matches!(p.phases[0], Phase::Configure(_)));
    assert!(matches!(p.phases[1], Phase::Build(_)));
    assert!(matches!(p.phases[2], Phase::Install(_)));
}

#[test]
fn plan_validates() {
    plan().validate().unwrap();
}

#[test]
fn plan_net_is_none() {
    assert!(matches!(plan().net, NetMode::None));
}

#[test]
fn configure_runs_makefile_pl_with_the_vendor_install_layout() {
    let p = plan();
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/perl"));
    assert_eq!(
        cmd.args,
        vec![
            "Makefile.PL".to_string(),
            "INSTALLDIRS=vendor".to_string(),
            "NO_PACKLIST=1".to_string(),
            "NO_PERLLOCAL=1".to_string(),
        ]
    );
}

#[test]
fn build_runs_make_and_threads_the_floor_through_makemaker_knobs() {
    let p = plan();
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert!(cmd.args.iter().any(|a| a.starts_with("-j")), "{:?}", cmd.args);
    // Literal `$(...)` for make to expand from the environment, not a
    // flag list baked in at render time.
    assert!(cmd.args.contains(&"OPTIMIZE=$(URLINUX_CFLAGS)".to_string()));
    assert!(cmd
        .args
        .contains(&"OTHERLDFLAGS=$(URLINUX_LDFLAGS)".to_string()));
}

#[test]
fn install_runs_make_install_with_destdir_and_keeps_the_floor() {
    let p = plan();
    let cmd = match &p.phases[2] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(
        cmd.args,
        vec![
            "DESTDIR=/staging".to_string(),
            "OPTIMIZE=$(URLINUX_CFLAGS)".to_string(),
            "OTHERLDFLAGS=$(URLINUX_LDFLAGS)".to_string(),
            "install".to_string(),
        ]
    );
}

/// The knobs above are worthless if the mirror they name is not exported
/// or composes empty.
#[test]
fn plan_env_exports_the_mirror_with_the_repro_and_hardening_flags() {
    let p = plan();
    let get = |k: &str| {
        p.env
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let cflags = get("URLINUX_CFLAGS");
    assert!(cflags.contains("-frandom-seed=0"), "{cflags}");
    assert!(cflags.contains("-fstack-protector-strong"), "{cflags}");
    assert_eq!(cflags, get("CFLAGS"));
    let ldflags = get("URLINUX_LDFLAGS");
    assert!(ldflags.contains("--build-id=sha1"), "{ldflags}");
    assert_eq!(ldflags, get("LDFLAGS"));
}

#[test]
fn plan_propagates_source_date_epoch() {
    assert!(plan()
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

#[test]
fn serial_drops_the_jobs_flag() {
    let mut e = env();
    e.serial = true;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[1] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert!(!cmd.args.iter().any(|a| a.starts_with("-j")), "{:?}", cmd.args);
}

#[test]
fn probe_args_reach_the_configure_line() {
    let mut e = env();
    e.probe_args = vec!["EXPATLIBPATH=/usr/lib".to_string()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Configure(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "EXPATLIBPATH=/usr/lib"));
}

#[test]
fn check_phase_runs_make_test() {
    let cmd = ProbePolicy::active()
        .check_phase_for("perl", &PathBuf::from("/src/foo"), &env())
        .expect("perl declares a check command");
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
    assert_eq!(cmd.args, vec!["test".to_string()]);
}

/// Ranked below the C trio (a Makefile.PL beside a configure is a C
/// project with bindings) and above make (whose catch-all would
/// otherwise claim a dist that happens to ship a Makefile too).
#[test]
fn ranks_between_the_c_probes_and_make() {
    let order = ProbePolicy::active().probe_order();
    let rank = |n: &str| order.iter().position(|o| o == n).expect(n);
    assert!(rank("autotools") < rank("perl"));
    assert!(rank("cmake") < rank("perl"));
    assert!(rank("meson") < rank("perl"));
    assert!(rank("perl") < rank("make"));
}

#[test]
fn plan_is_deterministic() {
    let a = plan();
    let b = plan();
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
}

#[test]
fn owned_files_covers_both_libdirs_bin_and_man() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/bin/**")));
    assert!(claims.contains(&PathPattern::new("/usr/lib/perl5/**")));
    assert!(claims.contains(&PathPattern::new("/usr/lib64/perl5/**")));
    assert!(claims.contains(&PathPattern::new("/usr/share/man/**")));
}
