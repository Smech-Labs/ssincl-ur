use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::{PathPattern, Probe};
use autobuilder_probe_make::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;
use tempfile::TempDir;

#[test]
fn probe_name_is_make() {
    assert_eq!(probe().name(), "make");
}

#[test]
fn applies_when_only_makefile_at_root() {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), "install:\n\t@echo ok\n").unwrap();
    assert!(probe().applies(td.path()));
}

#[test]
fn does_not_apply_without_makefile() {
    let td = TempDir::new().unwrap();
    assert!(!probe().applies(td.path()));
}

#[test]
fn does_not_apply_when_makefile_is_a_directory() {
    let td = TempDir::new().unwrap();
    std::fs::create_dir(td.path().join("Makefile")).unwrap();
    assert!(!probe().applies(td.path()));
}

#[test]
fn backs_off_when_configure_present() {
    // Autotools owns this tree; make-probe declines.
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), "").unwrap();
    std::fs::write(td.path().join("configure"), "#!/bin/sh\n").unwrap();
    assert!(!probe().applies(td.path()));
}

#[test]
fn backs_off_when_cmake_present() {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), "").unwrap();
    std::fs::write(td.path().join("CMakeLists.txt"), "").unwrap();
    assert!(!probe().applies(td.path()));
}

#[test]
fn backs_off_when_meson_present() {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("Makefile"), "").unwrap();
    std::fs::write(td.path().join("meson.build"), "").unwrap();
    assert!(!probe().applies(td.path()));
}

#[test]
fn backs_off_when_cargo_or_go_present() {
    for marker in ["Cargo.toml", "go.mod", "configure.ac", "configure.in"] {
        let td = TempDir::new().unwrap();
        std::fs::write(td.path().join("Makefile"), "").unwrap();
        std::fs::write(td.path().join(marker), "").unwrap();
        assert!(
            !probe().applies(td.path()),
            "should back off when {marker} present"
        );
    }
}

#[test]
fn build_plan_has_build_and_install_no_configure() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 2);
    assert!(
        matches!(&p.phases[0], Phase::Build(_)),
        "expected Build first, got {:?}",
        p.phases[0]
    );
    assert!(
        matches!(&p.phases[1], Phase::Install(_)),
        "expected Install second, got {:?}",
        p.phases[1]
    );
    // No Configure phase -- this probe deliberately skips it.
    assert!(
        !p.phases.iter().any(|ph| matches!(ph, Phase::Configure(_))),
        "make probe must not emit a Configure phase"
    );
}

#[test]
fn build_phase_invokes_usr_bin_make() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    match &p.phases[0] {
        Phase::Build(cmd) => {
            assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
            // Parallel by default, then the forced deterministic-archive
            // toolchain; probe_args is empty here.
            assert_eq!(
                cmd.args,
                vec![
                    "-j4".to_string(),
                    "AR=ar -D".to_string(),
                    "RANLIB=ranlib -D".to_string(),
                ]
            );
        }
        other => panic!("expected Build, got {other:?}"),
    }
}

#[test]
fn install_phase_invokes_make_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    match &p.phases[1] {
        Phase::Install(cmd) => {
            assert_eq!(cmd.program, PathBuf::from("/usr/bin/make"));
            assert_eq!(
                cmd.args,
                vec![
                    "AR=ar -D".to_string(),
                    "RANLIB=ranlib -D".to_string(),
                    "DESTDIR=/staging".to_string(),
                    "install".to_string(),
                ]
            );
        }
        other => panic!("expected Install, got {other:?}"),
    }
}

#[test]
fn build_phase_threads_probe_args() {
    let mut e = env();
    e.probe_args = vec!["V=1".into(), "all".into()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    match &p.phases[0] {
        Phase::Build(cmd) => {
            // Injected -j4 and deterministic toolchain precede operator
            // probe_args (so an operator AR/RANLIB would still win).
            assert_eq!(
                cmd.args,
                vec![
                    "-j4".to_string(),
                    "AR=ar -D".to_string(),
                    "RANLIB=ranlib -D".to_string(),
                    "V=1".to_string(),
                    "all".to_string(),
                ]
            );
        }
        other => panic!("expected Build, got {other:?}"),
    }
}

#[test]
fn build_phase_omits_j_when_serial() {
    let mut e = env();
    e.serial = true;
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    match &p.phases[0] {
        Phase::Build(cmd) => assert!(
            !cmd.args.iter().any(|a| a.starts_with("-j")),
            "serial build must omit -j; got {:?}",
            cmd.args
        ),
        other => panic!("expected Build, got {other:?}"),
    }
}

#[test]
fn install_phase_never_parallel() {
    // -j is build-only; a parallel `make install` can race on shared dirs.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    match &p.phases[1] {
        Phase::Install(cmd) => assert!(
            !cmd.args.iter().any(|a| a.starts_with("-j")),
            "install must not be parallel; got {:?}",
            cmd.args
        ),
        other => panic!("expected Install, got {other:?}"),
    }
}

#[test]
fn plan_layers_extra_env_after_source_date_epoch() {
    let mut e = env();
    e.extra_env = vec![("CC".to_string(), "gcc".to_string())];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    // Position, not index: [env.always] gains keys over time (it now
    // carries the package identity beside the epoch), and the property
    // under test is the layering order, not a fixed slot.
    let at = |key: &str| p.env.iter().position(|(k, _)| k == key);
    let epoch = at("SOURCE_DATE_EPOCH").expect("SOURCE_DATE_EPOCH is always emitted");
    let cc = at("CC").expect("extra_env must reach plan_env");
    assert!(
        cc > epoch,
        "extra_env must layer after [env.always]; got {:?}",
        p.env
    );
    assert!(p.env.iter().any(|(k, v)| k == "CC" && v == "gcc"));
}

#[test]
fn install_phase_threads_variable_probe_args_before_destdir() {
    let mut e = env();
    e.probe_args = vec!["PREFIX=/usr".into(), "CFLAGS=-O2".into()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    match &p.phases[1] {
        Phase::Install(cmd) => {
            assert_eq!(
                cmd.args,
                vec![
                    "AR=ar -D".to_string(),
                    "RANLIB=ranlib -D".to_string(),
                    "PREFIX=/usr".to_string(),
                    "CFLAGS=-O2".to_string(),
                    "DESTDIR=/staging".to_string(),
                    "install".to_string(),
                ]
            );
        }
        other => panic!("expected Install, got {other:?}"),
    }
}

#[test]
fn install_phase_omits_flag_and_target_probe_args() {
    let mut e = env();
    e.probe_args = vec!["-j4".into(), "all".into(), "PREFIX=/usr".into()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    match &p.phases[1] {
        Phase::Install(cmd) => {
            // -j4 (flag) and `all` (bare target) stay build-only; only
            // the PREFIX= assignment carries into install, after the
            // forced deterministic toolchain.
            assert_eq!(
                cmd.args,
                vec![
                    "AR=ar -D".to_string(),
                    "RANLIB=ranlib -D".to_string(),
                    "PREFIX=/usr".to_string(),
                    "DESTDIR=/staging".to_string(),
                    "install".to_string(),
                ]
            );
        }
        other => panic!("expected Install, got {other:?}"),
    }
}

#[test]
fn plan_propagates_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let sde = p
        .env
        .iter()
        .find(|(k, _)| k == "SOURCE_DATE_EPOCH")
        .expect("SOURCE_DATE_EPOCH must be set");
    assert_eq!(sde.1, "1700000000");
}

#[test]
fn plan_threads_sysroot() {
    let mut e = env();
    let sysroot = PathBuf::from("/var/sysroots/stage1");
    e.sysroot = Some(sysroot.clone());
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    assert_eq!(p.sysroot, Some(sysroot));
}

#[test]
fn plan_uses_no_network() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(matches!(p.net, NetMode::None));
}

#[test]
fn owned_files_covers_fhs_roots() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/**")));
    assert!(claims.contains(&PathPattern::new("/etc/**")));
    assert!(claims.contains(&PathPattern::new("/var/**")));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
}

#[test]
fn both_phases_force_deterministic_ar_and_ranlib() {
    // Repro-gate fix: the staged binutils does not default to
    // deterministic archives, so the probe forces `ar -D` / `ranlib -D`
    // as make command-line assignments (which override a Makefile's
    // hardcoded AR=ar / RANLIB=ranlib -- env vars do not). Both build and
    // install phases carry them so any archive produced or re-indexed in
    // either phase is byte-stable.
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    for phase in &p.phases {
        let args = match phase {
            Phase::Build(cmd) | Phase::Install(cmd) => &cmd.args,
            other => panic!("make probe emits only Build/Install, got {other:?}"),
        };
        assert!(
            args.iter().any(|a| a == "AR=ar -D"),
            "phase missing AR=ar -D: {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "RANLIB=ranlib -D"),
            "phase missing RANLIB=ranlib -D: {args:?}"
        );
    }
}

#[test]
fn operator_probe_args_override_deterministic_toolchain() {
    // An operator-supplied AR via probe_args must still win: make uses
    // last-assignment-wins for command-line vars, and the deterministic
    // defaults are emitted before probe_args.
    let mut e = env();
    e.probe_args = vec!["AR=llvm-ar".into()];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    match &p.phases[0] {
        Phase::Build(cmd) => {
            let det = cmd.args.iter().position(|a| a == "AR=ar -D").unwrap();
            let op = cmd.args.iter().position(|a| a == "AR=llvm-ar").unwrap();
            assert!(det < op, "operator AR must follow the default: {:?}", cmd.args);
        }
        other => panic!("expected Build, got {other:?}"),
    }
}
